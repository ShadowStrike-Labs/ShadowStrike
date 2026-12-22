/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * Unit coverage for Core\Network\URLAnalyzer deterministic contracts.
 *
 * Focus:
 *   - URL parsing, normalization, utility helpers, and stable name lookups
 *   - local whitelist/blacklist, cache, callback, and diagnostics behavior
 *   - configuration/statistics contracts without external reputation backends
 */

#include "pch.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <regex>
#include <string>
#include <filesystem>
#include <system_error>

#include "../../../src/PhantomCore/Core/Network/URLAnalyzer.hpp"
#include "../../../src/PhantomCore/Utils/DomainUtils.hpp"
#include "CoreNetwork_TestUtils.hpp"

namespace ShadowStrike::Core::Network::Test {

// Locates the vendored Public Suffix List without assuming the working directory, matching
// the DomainUtils test fixture. ParseURL and the DGA scorer decompose through the list
// (task 261), so a unit run must have it loaded or it falls back to the last-two-labels
// approximation and the multi-label-suffix behaviour cannot be exercised.
inline std::wstring LocatePublicSuffixList() {
    std::error_code ec;
    std::filesystem::path here = std::filesystem::current_path(ec);
    for (int depth = 0; depth < 8 && !here.empty(); ++depth) {
        const std::filesystem::path candidate =
            here / L"content" / L"psl" / L"public_suffix_list.dat";
        if (std::filesystem::exists(candidate, ec)) {
            return candidate.wstring();
        }
        if (!here.has_parent_path() || here.parent_path() == here) {
            break;
        }
        here = here.parent_path();
    }
    return {};
}

class URLAnalyzerTest : public ::testing::Test {
protected:
    ScopedTempDir tempDir{L"ShadowStrike_URLAnalyzerTests_"};
    URLAnalyzer& analyzer = URLAnalyzer::Instance();

    static void SetUpTestSuite() {
        auto& psl = ShadowStrike::Utils::Domain::PublicSuffixList::Instance();
        if (!psl.IsLoaded()) {
            const std::wstring path = LocatePublicSuffixList();
            if (!path.empty()) {
                (void)psl.LoadFromFile(path);
            } else {
                (void)psl.EnsureLoaded();
            }
        }
    }

    void SetUp() override {
        analyzer.Shutdown();

        auto config = URLAnalyzerConfig::CreateDefault();
        config.whitelistedDomains = {"bootstrap.safe"};
        config.blacklistedDomains = {"bootstrap.bad"};
        ASSERT_TRUE(analyzer.Initialize(config));
        analyzer.ClearCache();
        analyzer.ResetStatistics();
    }

    void TearDown() override {
        analyzer.Shutdown();
    }
};

TEST_F(URLAnalyzerTest, ParseUrlExtractsComponentsAndSecurityFlagsConsistently) {
    const ParsedURL parsed = URLAnalyzer::ParseURL(
        "https://User:Pass@Sub.Example.com:8443/path/index.html?x=1#frag");

    EXPECT_TRUE(parsed.isValid);
    EXPECT_EQ(parsed.scheme, URLScheme::HTTPS);
    EXPECT_EQ(parsed.schemeString, "https");
    EXPECT_TRUE(parsed.hasCredentials);
    EXPECT_EQ(parsed.username, "User");
    EXPECT_EQ(parsed.password, "Pass");
    EXPECT_EQ(parsed.host, "Sub.Example.com");
    EXPECT_EQ(parsed.hostNormalized, "sub.example.com");
    EXPECT_EQ(parsed.port, 8443);
    EXPECT_TRUE(parsed.hasPort);
    EXPECT_EQ(parsed.path, "/path/index.html");
    EXPECT_EQ(parsed.query, "x=1");
    EXPECT_EQ(parsed.fragment, "frag");
    EXPECT_EQ(parsed.tld, "com");
    EXPECT_EQ(parsed.registeredDomain, "example.com");
    EXPECT_EQ(parsed.subdomain, "sub");
    ASSERT_EQ(parsed.labels.size(), 3u);
    EXPECT_EQ(parsed.labels[0], "sub");
    // WAS: EXPECT_EQ(parsed.normalizedUrl, "https://sub.example.com/path/index.html").
    // normalizedUrl now KEEPS a non-default port and collapses only the scheme's
    // default one (URLAnalyzer.cpp: `if (parsed.hasPort && parsed.port !=
    // parsed.defaultPort)`), so 8443 survives while an explicit :443 on https would
    // not. normalizedUrl is the verdict cache key (ScanURL uses it directly), which is
    // what makes this a security property rather than cosmetics: dropping the port
    // makes https://host:8443/path and https://host/path the same cache entry, so a
    // verdict earned by one service is served for a different service on the same
    // host - a cache-poisoning primitive, and one an attacker controls by choosing the
    // port they host on. Collapsing the DEFAULT port is safe and desirable for the
    // opposite reason: :443 and no port are genuinely the same endpoint, and treating
    // them as different lets the same URL be rescanned under two keys.
    // If someone reverts this expectation: the honest fix would be to drop the port
    // from normalizedUrl again, which reintroduces the cross-port verdict collision.
    EXPECT_EQ(parsed.normalizedUrl, "https://sub.example.com:8443/path/index.html");
    EXPECT_FALSE(parsed.isLocalhost);
    EXPECT_FALSE(parsed.isPrivateIP);
}

TEST_F(URLAnalyzerTest, ParseUrlCountsTheWholeCarrierGradeNatRangeAsPrivate) {
    // 100.64.0.0/10 (RFC 6598) is the shared address space of carrier-grade NAT and is no
    // more internet-routable than RFC 1918, so a URL naming such a host is scored like one
    // naming a private host (register 340 item 9). The /10 fixes ten bits: 100.64.0.0
    // through 100.127.255.255, and nothing on either side.
    EXPECT_FALSE(URLAnalyzer::ParseURL("http://100.63.255.255/").isPrivateIP) << "below 100.64/10";
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://100.64.0.0/").isPrivateIP) << "the first address";
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://100.100.100.100/x").isPrivateIP) << "inside the range";
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://100.127.255.255/").isPrivateIP) << "the last address";
    EXPECT_FALSE(URLAnalyzer::ParseURL("http://100.128.0.0/").isPrivateIP) << "above 100.64/10";

    // The ranges the analyzer already treated as private keep that answer.
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://10.0.0.1/").isPrivateIP);
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://127.0.0.1/").isPrivateIP);
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://169.254.1.1/").isPrivateIP);
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://172.31.255.255/").isPrivateIP);
    EXPECT_FALSE(URLAnalyzer::ParseURL("http://172.32.0.1/").isPrivateIP);
    EXPECT_TRUE(URLAnalyzer::ParseURL("http://192.168.1.1/").isPrivateIP);
    EXPECT_FALSE(URLAnalyzer::ParseURL("http://8.8.8.8/").isPrivateIP);
}

TEST_F(URLAnalyzerTest, ParseUrlRejectsUnsafeInputAndHandlesSpecialSchemes) {
    const ParsedURL javaScriptUrl = URLAnalyzer::ParseURL("  javascript:alert(1)");
    EXPECT_TRUE(javaScriptUrl.isValid);
    EXPECT_EQ(javaScriptUrl.scheme, URLScheme::JAVASCRIPT);
    EXPECT_TRUE(javaScriptUrl.hasJavaScript);
    EXPECT_TRUE(javaScriptUrl.host.empty());

    const ParsedURL dataUrl = URLAnalyzer::ParseURL("data:text/plain;base64,QQ==");
    EXPECT_TRUE(dataUrl.isValid);
    EXPECT_EQ(dataUrl.scheme, URLScheme::DATA);
    EXPECT_TRUE(dataUrl.hasDataUri);

    const ParsedURL mailtoUrl = URLAnalyzer::ParseURL("mailto:alerts@shadowstrike.dev");
    EXPECT_TRUE(mailtoUrl.isValid);
    EXPECT_EQ(mailtoUrl.scheme, URLScheme::MAILTO);
    EXPECT_EQ(mailtoUrl.schemeString, "mailto");
    EXPECT_TRUE(mailtoUrl.host.empty());
    EXPECT_EQ(mailtoUrl.path, "alerts@shadowstrike.dev");

    std::string embeddedNull("https://exa");
    embeddedNull.push_back('\0');
    embeddedNull += "mple.com";
    const ParsedURL invalid = URLAnalyzer::ParseURL(embeddedNull);
    EXPECT_FALSE(invalid.isValid);
}

TEST_F(URLAnalyzerTest, ParseUrlHandlesBareHostsIpv6AndLengthBoundaries) {
    const ParsedURL bareHost = URLAnalyzer::ParseURL("Example.com");
    EXPECT_TRUE(bareHost.isValid);
    EXPECT_EQ(bareHost.scheme, URLScheme::HTTP);
    EXPECT_EQ(bareHost.hostNormalized, "example.com");
    EXPECT_EQ(bareHost.path, "/");
    EXPECT_EQ(bareHost.normalizedUrl, "http://example.com/");

    const ParsedURL ipv6 = URLAnalyzer::ParseURL("http://[2001:db8::1]:8443");
    EXPECT_TRUE(ipv6.isValid);
    EXPECT_TRUE(ipv6.isIPv6);
    EXPECT_TRUE(ipv6.isIP);
    EXPECT_EQ(ipv6.host, "2001:db8::1");
    EXPECT_EQ(ipv6.port, 8443);
    EXPECT_TRUE(ipv6.hasPort);

    const ParsedURL hostOnlyQuery = URLAnalyzer::ParseURL("https://example.com?x=1#frag");
    EXPECT_TRUE(hostOnlyQuery.isValid);
    EXPECT_EQ(hostOnlyQuery.hostNormalized, "example.com");
    EXPECT_EQ(hostOnlyQuery.path, "/");
    EXPECT_EQ(hostOnlyQuery.query, "x=1");
    EXPECT_EQ(hostOnlyQuery.fragment, "frag");
    EXPECT_EQ(URLAnalyzer::ExtractDomain("https://example.com?x=1#frag"), "example.com");
    EXPECT_EQ(URLAnalyzer::NormalizeURL("https://example.com?x=1#frag"), "https://example.com/");

    const ParsedURL doubleEncoded = URLAnalyzer::ParseURL("http://example.com/%252e%252e");
    EXPECT_TRUE(doubleEncoded.hasEncodedChars);
    EXPECT_TRUE(doubleEncoded.hasDoubleEncoding);

    const std::string overlongHost(254, 'a');
    const ParsedURL tooLong = URLAnalyzer::ParseURL("http://" + overlongHost + ".com");
    EXPECT_FALSE(tooLong.isValid);
}

TEST_F(URLAnalyzerTest, UtilityHelpersNameLookupsAndEntropyContractsStayStable) {
    EXPECT_EQ(URLAnalyzer::NormalizeURL("http://Example.com/Path"), "http://example.com/Path");
    EXPECT_EQ(URLAnalyzer::ExtractDomain("https://Sub.Example.com/login"), "sub.example.com");
    EXPECT_EQ(URLAnalyzer::DecodePunycode("xn--paypa1-l2c.com"), L"xn--paypa1-l2c.com");
    EXPECT_DOUBLE_EQ(URLAnalyzer::CalculateEntropy(""), 0.0);
    EXPECT_LT(URLAnalyzer::CalculateEntropy("aaaaaaaa"), URLAnalyzer::CalculateEntropy("a9Z3xQ2p"));

    EXPECT_EQ(URLAnalyzer::GetCategoryName(URLCategory::MALWARE_DIST), "Malware Distribution");
    EXPECT_EQ(URLAnalyzer::GetCategoryName(URLCategory::ADULT), "Adult Content");
    EXPECT_EQ(URLAnalyzer::GetThreatTypeName(ThreatType::C2_BEACON), "C2 Beacon");
    EXPECT_EQ(URLAnalyzer::GetThreatTypeName(static_cast<ThreatType>(255)), "Unknown Threat");
}

TEST_F(URLAnalyzerTest, ConfigFactoriesAndStatisticsResetReflectExpectedProfiles) {
    const auto defaults = URLAnalyzerConfig::CreateDefault();
    const auto highSecurity = URLAnalyzerConfig::CreateHighSecurity();
    const auto performance = URLAnalyzerConfig::CreatePerformance();
    const auto contentFiltering = URLAnalyzerConfig::CreateContentFiltering();

    EXPECT_TRUE(defaults.enableDGADetection);
    EXPECT_FALSE(defaults.enableContentFiltering);
    EXPECT_TRUE(defaults.enableCaching);
    EXPECT_FALSE(defaults.followRedirects);

    EXPECT_TRUE(highSecurity.enableContentFiltering);
    EXPECT_TRUE(highSecurity.followRedirects);
    EXPECT_LT(highSecurity.blockThreshold, defaults.blockThreshold);
    EXPECT_FALSE(highSecurity.logBlockedOnly);

    EXPECT_FALSE(performance.enableDGADetection);
    EXPECT_FALSE(performance.enablePhishingDetection);
    EXPECT_FALSE(performance.enableMLClassification);
    EXPECT_EQ(performance.maxRedirectDepth, 0u);

    ASSERT_GE(contentFiltering.blockedCategories.size(), 6u);
    EXPECT_TRUE(std::find(contentFiltering.blockedCategories.begin(),
                          contentFiltering.blockedCategories.end(),
                          URLCategory::GAMBLING) != contentFiltering.blockedCategories.end());

    URLAnalyzerStatistics stats;
    stats.totalURLsAnalyzed = 9;
    stats.urlsBlocked = 3;
    stats.categoryHits[static_cast<size_t>(URLCategory::ADULT)] = 4;
    stats.cacheSize = 2;
    stats.analysisErrors = 1;
    stats.Reset();

    EXPECT_EQ(stats.totalURLsAnalyzed.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.urlsBlocked.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.categoryHits[static_cast<size_t>(URLCategory::ADULT)].load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.cacheSize.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.analysisErrors.load(std::memory_order_relaxed), 0u);
}

TEST_F(URLAnalyzerTest, LocalListsCacheCallbacksAndConfigUpdatesRemainConsistent) {
    EXPECT_TRUE(analyzer.IsInitialized());
    EXPECT_TRUE(analyzer.IsWhitelisted("bootstrap.safe"));
    EXPECT_TRUE(analyzer.IsBlacklisted("BOOTSTRAP.BAD"));

    EXPECT_TRUE(analyzer.AddToWhitelist("Trusted.Example"));
    EXPECT_TRUE(analyzer.IsWhitelisted("trusted.example"));
    EXPECT_TRUE(analyzer.RemoveFromWhitelist("TRUSTED.EXAMPLE"));
    EXPECT_FALSE(analyzer.IsWhitelisted("trusted.example"));

    EXPECT_TRUE(analyzer.AddToBlacklist("Blocked.Example", "UnitThreat"));
    EXPECT_TRUE(analyzer.IsBlacklisted("blocked.example"));
    EXPECT_TRUE(analyzer.RemoveFromBlacklist("BLOCKED.EXAMPLE"));
    EXPECT_FALSE(analyzer.IsBlacklisted("blocked.example"));

    const uint64_t analysisCallbackId = analyzer.RegisterAnalysisCallback(
        [](const std::string&, const URLVerdict&) {});
    const uint64_t threatCallbackId = analyzer.RegisterThreatCallback(
        [](const std::string&, ThreatType, const URLVerdict&) {});
    const uint64_t phishingCallbackId = analyzer.RegisterPhishingCallback(
        [](const std::string&, const BrandMatch&, const URLVerdict&) {});
    const uint64_t dgaCallbackId = analyzer.RegisterDGACallback(
        [](const std::string&, double, const std::string&) {});

    EXPECT_TRUE(analysisCallbackId < threatCallbackId);
    EXPECT_TRUE(threatCallbackId < phishingCallbackId);
    EXPECT_TRUE(phishingCallbackId < dgaCallbackId);
    EXPECT_TRUE(analyzer.UnregisterCallback(phishingCallbackId));
    EXPECT_FALSE(analyzer.UnregisterCallback(phishingCallbackId));

    EXPECT_FALSE(analyzer.QueryCache("https://cache.example").has_value());
    analyzer.InvalidateCache("https://cache.example");
    analyzer.ClearCache();
    EXPECT_EQ(analyzer.GetCacheSize(), 0u);

    auto updated = URLAnalyzerConfig::CreatePerformance();
    updated.whitelistedDomains = {"performance.safe"};
    ASSERT_TRUE(analyzer.UpdateConfig(updated));
    const auto current = analyzer.GetConfig();
    EXPECT_FALSE(current.enableDGADetection);
    EXPECT_EQ(current.whitelistedDomains.size(), 1u);
    EXPECT_EQ(current.whitelistedDomains.front(), "performance.safe");
}

TEST_F(URLAnalyzerTest, AnalysisGuardsCacheAndDomainVerdictsRemainConsistent) {
    const URLVerdict empty = analyzer.ScanURL("");

    // WAS: EXPECT_EQ(empty.category, URLCategory::UNKNOWN) and
    //      EXPECT_FALSE(empty.isBlocked).
    // ScanURL now fails CLOSED on malformed input. An empty URL - like an over-length
    // one, one with an embedded NUL, or one carrying CR/LF or control characters - is
    // returned as isBlocked = true, category SUSPICIOUS, severity HIGH, action BLOCK,
    // threatName "URL.Empty", and is counted in both parseErrors and urlsBlocked.
    // UNKNOWN + not-blocked was fail-open: it is the same verdict a URL gets when
    // there is simply no reputation data for it, so a caller could not distinguish
    // "nothing known about this site" from "this input is not a URL at all", and the
    // usual `if (!verdict.isBlocked) allow();` caller would let the malformed input
    // through. Input that cannot be parsed cannot be assessed, and unassessable input
    // on a filtering path must not be allowed - the parser confusion these guards
    // cover (NUL truncation, CRLF splitting) is exactly how a blocklist gets bypassed.
    // If someone reverts these two: they fail against the current product, and
    // honouring them would mean returning an allow-shaped verdict for unparseable
    // input again.
    EXPECT_EQ(empty.category, URLCategory::SUSPICIOUS);
    EXPECT_EQ(empty.recommendedAction, URLFilterAction::BLOCK);
    EXPECT_TRUE(empty.isBlocked);
    EXPECT_EQ(empty.threatName, "URL.Empty");
    EXPECT_EQ(analyzer.GetStatistics().parseErrors.load(std::memory_order_relaxed), 1u);

    const DomainVerdict whitelisted = analyzer.AnalyzeDomain("bootstrap.safe");
    EXPECT_FALSE(whitelisted.isBlocked);
    EXPECT_EQ(whitelisted.category, URLCategory::SAFE);
    EXPECT_EQ(whitelisted.confidenceScore, 100);
    EXPECT_EQ(whitelisted.reputationScore, 100);

    analyzer.AddToBlacklist("dangerous.example", "UnitThreat");
    const URLVerdict first = analyzer.ScanURL("http://dangerous.example/login");
    EXPECT_TRUE(first.isBlocked);
    EXPECT_FALSE(first.fromCache);
    EXPECT_EQ(first.threatName, "UnitThreat");

    const URLVerdict second = analyzer.ScanURL("http://dangerous.example/login");
    EXPECT_TRUE(second.isBlocked);
    EXPECT_TRUE(second.fromCache);
    EXPECT_EQ(second.threatName, "UnitThreat");

    EXPECT_FALSE(analyzer.RemoveFromWhitelist("missing.example"));
    EXPECT_FALSE(analyzer.RemoveFromBlacklist("missing.example"));
}

TEST_F(URLAnalyzerTest, ScanAndDiagnosticsContractsStayHealthyWithoutExternalFeeds) {
    analyzer.AddToBlacklist("dangerous.example", "UnitThreat");

    const DomainVerdict domainVerdict = analyzer.AnalyzeDomain("dangerous.example");
    EXPECT_TRUE(domainVerdict.isBlocked);
    EXPECT_EQ(domainVerdict.threatName, "UnitThreat");

    const URLVerdict urlVerdict = analyzer.ScanURL("http://dangerous.example/login", false, true);
    EXPECT_TRUE(urlVerdict.isBlocked);
    ASSERT_TRUE(urlVerdict.features.has_value());
    EXPECT_GT(urlVerdict.features->urlLength, 0u);

    EXPECT_TRUE(analyzer.PerformDiagnostics());
    EXPECT_FALSE(analyzer.ExportDiagnostics(L""));

    const auto diagnosticsPath = tempDir.File(L"url-diagnostics.json");
    ASSERT_TRUE(analyzer.ExportDiagnostics(diagnosticsPath.wstring()));
    const std::string report = ReadTextFile(diagnosticsPath);
    EXPECT_NE(report.find("\"module\": \"URLAnalyzer\""), std::string::npos);
    EXPECT_NE(report.find("\"initialized\": true"), std::string::npos);
}

// Task 261: ParseURL derives the registrable domain and subdomain from the Public Suffix
// List, so a multi-label suffix (co.uk) is no longer mistaken for a registrable domain.
TEST_F(URLAnalyzerTest, ParseUrlUsesThePublicSuffixListForMultiLabelSuffixes) {
    ASSERT_TRUE(ShadowStrike::Utils::Domain::PublicSuffixList::Instance().IsLoaded())
        << "the vendored Public Suffix List could not be loaded; the decomposition under "
           "test would silently fall back to the last-two-labels approximation";

    const ParsedURL p = URLAnalyzer::ParseURL("https://login.example.co.uk/account");
    EXPECT_EQ(p.tld, "uk");                         // final label, for IsSuspiciousTLD
    EXPECT_EQ(p.effectiveTld, "co.uk");             // the full public suffix
    EXPECT_EQ(p.registeredDomain, "example.co.uk");
    EXPECT_EQ(p.subdomain, "login");
    // Before the fix this parsed as registeredDomain "co.uk" with subdomain
    // "login.example", so the brand-in-subdomain check fired on a brand's own co.uk
    // address - a false positive this decomposition removes.

    const ParsedURL bare = URLAnalyzer::ParseURL("https://example.co.uk/");
    EXPECT_EQ(bare.registeredDomain, "example.co.uk");
    EXPECT_TRUE(bare.subdomain.empty())
        << "a registrable domain sitting directly on a multi-label suffix has no subdomain";

    // A single-label suffix is unchanged: the existing component test still expects
    // tld "com", registeredDomain "example.com", subdomain "sub" for sub.example.com.
    const ParsedURL dotCom = URLAnalyzer::ParseURL("https://a.b.example.com/");
    EXPECT_EQ(dotCom.registeredDomain, "example.com");
    EXPECT_EQ(dotCom.subdomain, "a.b");
}

// Task 261: the DGA scorer measures the registrant's own label, so neither a multi-label
// suffix nor a leading subdomain dilutes the character-distribution features, while a
// high-entropy SUBDOMAIN is still scored so subdomain-based generation is not lost.
TEST_F(URLAnalyzerTest, DgaScoreMeasuresTheRegistrableLabelAndStillSeesTheSubdomain) {
    ASSERT_TRUE(ShadowStrike::Utils::Domain::PublicSuffixList::Instance().IsLoaded());

    // A label the generic scorer rates above zero (digit ratio over threshold).
    const std::string label = "abcdefg1234";
    const double bare = analyzer.GetDGAScore(label + ".com").first;
    EXPECT_GT(bare, 0.0) << "the fixture label must score as DGA-like for this test to mean anything";

    // The public suffix does not enter the measurement: a .co.uk name scores exactly as
    // its .com twin. The old last-label strip measured "abcdefg1234.co", whose longer
    // string changes the ratios, so this equality is what the fix buys.
    EXPECT_DOUBLE_EQ(analyzer.GetDGAScore(label + ".co.uk").first, bare);

    // A leading subdomain does not dilute the registrable label.
    EXPECT_DOUBLE_EQ(analyzer.GetDGAScore("www." + label + ".com").first, bare);

    // Coverage preserved: a high-entropy label in the SUBDOMAIN is still scored (the
    // registrable label here, "example", is benign), so dropping the subdomain candidate
    // would lose subdomain-based DGA and fast-flux.
    EXPECT_DOUBLE_EQ(analyzer.GetDGAScore(label + ".example.com").first, bare);

    // A benign registrable label with no suspicious subdomain stays low.
    EXPECT_LT(analyzer.GetDGAScore("www.example.com").first, bare);
}

}  // namespace ShadowStrike::Core::Network::Test
