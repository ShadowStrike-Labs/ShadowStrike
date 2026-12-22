/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file ThreatIntelFeedSync_Tests.cpp
 * @brief A registered feed is downloaded soon, parsed by the right parser, and lands in the store
 *        with the feed's meaning attached (task 259).
 *
 * The field symptom was a ThreatIntelStore with 0 indicators after 18 minutes of uptime with three
 * feeds "active". Five defects stood between registration and a stored indicator: the first sync
 * was one full interval (1-6 h) away on every start; the store's feeds carried no protocol, so a
 * plain-text body went to the JSON parser; the manager had no target store and discarded what it
 * parsed; parsed entries carried no reputation, confidence or TTL; and nothing was logged. These
 * cases drive a real manager and a real store with a scripted HTTP client - no network.
 */

#include "pch.h"

#include <gtest/gtest.h>

#include "PhantomCore/ThreatIntel/ThreatIntelFeedManager.hpp"
#include "PhantomCore/ThreatIntel/ThreatIntelStore.hpp"

#include "nlohmann/json.hpp"

#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace ShadowStrike::ThreatIntel;

namespace {

/// Answers every request with one scripted status and body, and counts requests.
class ScriptedHttpClient final : public IHttpClient {
public:
    ScriptedHttpClient(int status, std::string body) : m_status(status), m_body(std::move(body)) {}

    HttpResponse Execute(const HttpRequest&) override {
        ++requests;
        HttpResponse r;
        r.statusCode = m_status;
        r.statusMessage = m_status == 200 ? "OK" : "Service Unavailable";
        r.body.assign(m_body.begin(), m_body.end());
        return r;
    }
    std::future<HttpResponse> ExecuteAsync(const HttpRequest& request) override {
        std::promise<HttpResponse> p;
        p.set_value(Execute(request));
        return p.get_future();
    }
    void SetDefaultHeaders(const std::unordered_map<std::string, std::string>&) override {}
    void SetProxy(const std::string&) override {}
    std::string GetLastError() const override { return {}; }

    std::atomic<int> requests{0};

private:
    int m_status;
    std::string m_body;
};

/// Placeholder abuse.ch key: letters and digits, so the URLhaus export path accepts it.
constexpr const char* kTestAbuseChKey = "0123456789abcdefTEST";
// Routable addresses on purpose. Feed ingestion drops reserved and documentation ranges
// (TEST-NET included) as known-good infrastructure (task 253), so a TEST-NET placeholder
// would never reach the store.
constexpr const char* kFeodoBody = "# Feodo Tracker recommended blocklist\n45.33.32.156\n45.33.32.44\n";
constexpr const char* kUrlhausBody =
    "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    "\"1\",\"2026-10-25 10:00:00\",\"http://malware.example/a.exe\",\"online\",\"\",\"malware_download\",\"\",\"\",\"x\"\n"
    "\"2\",\"2026-10-25 10:01:00\",\"http://malware.example/b.exe\",\"online\",\"\",\"malware_download\",\"\",\"\",\"x\"\n";

uint64_t Now() { return static_cast<uint64_t>(std::time(nullptr)); }

// Serves each feed its own body, chosen by the requested host.
class RoutedHttpClient final : public IHttpClient {
public:
    HttpResponse Execute(const HttpRequest& request) override {
        HttpResponse r;
        r.statusCode = 200;
        r.statusMessage = "OK";
        const std::string body = request.url.find("urlhaus") != std::string::npos ? kUrlhausBody : kFeodoBody;
        r.body.assign(body.begin(), body.end());
        return r;
    }
    std::future<HttpResponse> ExecuteAsync(const HttpRequest& request) override {
        std::promise<HttpResponse> p;
        p.set_value(Execute(request));
        return p.get_future();
    }
    void SetDefaultHeaders(const std::unordered_map<std::string, std::string>&) override {}
    void SetProxy(const std::string&) override {}
    std::string GetLastError() const override { return {}; }
};

class ScratchDir {
public:
    ScratchDir()
        : path(std::filesystem::temp_directory_path() /
               ("ss_feedsync_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directories(path);
    }
    ~ScratchDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::filesystem::path path;
};

std::shared_ptr<ThreatIntelStore> OpenStore(const ScratchDir& dir) {
    auto store = std::make_shared<ThreatIntelStore>();
    StoreConfig cfg;
    cfg.databasePath = (dir.path / "ti.db").wstring();
    cfg.enableCache = true;
    cfg.enableAutoFeedUpdate = false;
    return store->Initialize(cfg) ? store : nullptr;
}

std::unique_ptr<ThreatIntelFeedManager> StartedManager(std::shared_ptr<IHttpClient> http, uint32_t initialDelay = 60) {
    auto mgr = std::make_unique<ThreatIntelFeedManager>();
    ThreatIntelFeedManager::Config cfg;
    cfg.initialSyncDelaySeconds = initialDelay;
    cfg.enableHealthMonitoring = false;
    if (!mgr->Initialize(cfg)) return nullptr;
    mgr->SetHttpClient(std::move(http));
    return mgr;
}

ThreatFeedConfig Feodo(uint32_t intervalSeconds = 7200) {
    auto cfg = ThreatFeedConfig::CreateFeodoTracker();
    cfg.syncIntervalSeconds = intervalSeconds;
    return cfg;
}

}  // namespace

// ============================================================================
// When a feed syncs
// ============================================================================

TEST(FeedSyncSchedule, TheFirstSyncIsDueShortlyAfterStartNotAfterAFullInterval) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http, 60);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));
    const uint64_t before = Now();
    ASSERT_TRUE(mgr->Start());

    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    const uint64_t due = stats->nextScheduledSync.load();
    EXPECT_GE(due, before + 60);
    EXPECT_LE(due, Now() + 120) << "the first sync was scheduled " << (due - before)
                                << " s out; a full interval means a short-lived service never syncs";
    (void)mgr->Stop(5000);
}

TEST(FeedSyncSchedule, AFailedSyncIsRetriedWithinMinutesAndBacksOff) {
    auto http = std::make_shared<ScriptedHttpClient>(503, "");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));

    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    const uint64_t first = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load() - Now();
    EXPECT_GE(first, 295u);
    EXPECT_LE(first, 300u) << "a failure waited " << first << " s instead of the 300 s retry";

    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    const uint64_t second = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load() - Now();
    EXPECT_GE(second, 595u);
    EXPECT_LE(second, 600u) << "the second consecutive failure should double the delay";
}

TEST(FeedSyncSchedule, ARecentSuccessKeepsTheRegularScheduleAcrossARestart) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(7200)));
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);

    ASSERT_TRUE(mgr->Start());
    const uint64_t due = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load();
    EXPECT_GE(due, Now() + 7000) << "a feed that just synced must not download again at start";
    (void)mgr->Stop(5000);
}

TEST(FeedSyncSchedule, TheSchedulerSyncsAFeedAgainAfterStopAndStart) {
    // Stop() cancels every feed so a download in flight ends quickly. The flag must be cleared
    // by Start(), or WorkerThread skips every task of that feed for the rest of the process.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http, 0);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(7200)));

    const auto waitForRequests = [&](int n) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (http->requests.load() < n && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        return http->requests.load() >= n;
    };

    ASSERT_TRUE(mgr->Start());
    ASSERT_TRUE(waitForRequests(1)) << "the scheduler never ran the first sync";
    ASSERT_TRUE(mgr->Stop(5000));

    // Make the feed due again: a fresh success would otherwise keep its 2 h schedule.
    const_cast<FeedStats*>(mgr->GetFeedStats("feodotracker"))->lastSuccessfulSync.store(0);
    ASSERT_TRUE(mgr->Start());
    EXPECT_TRUE(waitForRequests(2)) << "after Stop and Start the feed never synced again";
    (void)mgr->Stop(5000);
}

// ============================================================================
// What a sync stores
// ============================================================================

TEST(FeedSyncStore, AnIpBlocklistLandsInTheStoreAsMalicious) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    ASSERT_TRUE(mgr->AddFeed(Feodo()));

    const auto result = mgr->SyncFeed("feodotracker");
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(2u, result.totalFetched);
    EXPECT_EQ(2u, result.newIOCs);

    const auto hit = store->LookupIPv4("45.33.32.156");
    ASSERT_TRUE(hit.found) << "a synced indicator is not in the store";
    EXPECT_EQ(ReputationLevel::Malicious, hit.reputation)
        << "the feed's default reputation was not applied, so the hit means nothing";
    EXPECT_FALSE(store->LookupIPv4("192.0.2.1").found);

    mgr.reset();
    store->Shutdown();
}

// Task 253: a feed sync applies the same warninglist the importer does. A feed that lists a
// private address or a public resolver as malicious would otherwise store a blockable
// indicator for traffic every endpoint generates; only the routable address may land.
TEST(FeedSyncStore, AFeedListingKnownGoodAddressesStoresOnlyTheRoutableOne) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    auto http = std::make_shared<ScriptedHttpClient>(
        200, "# mixed blocklist\n10.20.30.40\n8.8.8.8\n45.33.32.156\n");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    ASSERT_TRUE(mgr->AddFeed(Feodo()));

    const auto result = mgr->SyncFeed("feodotracker");
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(3u, result.totalFetched);
    EXPECT_EQ(1u, result.newIOCs);
    EXPECT_EQ(2u, result.invalidIOCs) << "the dropped known-good entries must be counted";

    EXPECT_TRUE(store->LookupIPv4("45.33.32.156").found);
    EXPECT_FALSE(store->LookupIPv4("10.20.30.40").found) << "a private address was stored as an IOC";
    EXPECT_FALSE(store->LookupIPv4("8.8.8.8").found) << "a public resolver was stored as an IOC";

    mgr.reset();
    store->Shutdown();
}

// Task 345: URL indicators from a feed are stored as text and found by a lookup of the URL.
TEST(FeedSyncStore, UrlIndicatorsFromAFeedAreStoredAndFound) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    auto http = std::make_shared<ScriptedHttpClient>(200, kUrlhausBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    ASSERT_TRUE(mgr->AddFeed(ThreatFeedConfig::CreateURLhaus(kTestAbuseChKey)));

    const auto result = mgr->SyncFeed("urlhaus");
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(2u, result.totalFetched);
    EXPECT_EQ(2u, result.newIOCs);
    EXPECT_EQ(0u, result.invalidIOCs);

    const auto hit = store->LookupURL("http://malware.example/a.exe");
    ASSERT_TRUE(hit.found) << "a URL from the feed is not in the store";
    EXPECT_EQ(ReputationLevel::Malicious, hit.reputation);
    EXPECT_TRUE(store->LookupURL("http://MALWARE.example/b.exe").found) << "the host is case-insensitive";
    EXPECT_FALSE(store->LookupURL("http://malware.example/c.exe").found)
        << "a URL of the same length that the feed never listed was found";

    mgr.reset();
    store->Shutdown();
}

// A feed that is synced again reports its indicators as updated, not new and not failed. The
// update path used to hand the ID-less feed entry to UpdateIOC, which rejected ID 0.
TEST(FeedSyncStore, ASecondSyncUpdatesWhatTheFirstStored) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    auto mgr = StartedManager(std::make_shared<RoutedHttpClient>());
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    ASSERT_TRUE(mgr->AddFeed(ThreatFeedConfig::CreateURLhaus(kTestAbuseChKey)));
    ASSERT_TRUE(mgr->AddFeed(Feodo()));

    ASSERT_EQ(2u, mgr->SyncFeed("urlhaus").newIOCs);
    ASSERT_EQ(2u, mgr->SyncFeed("feodotracker").newIOCs);
    const auto firstSeen = store->LookupIPv4("45.33.32.156").firstSeen;
    ASSERT_NE(0u, firstSeen);
    // Timestamps are in seconds: the re-sync must happen in a later second for a reset of
    // first-seen to be visible.
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    for (const char* feed : {"urlhaus", "feodotracker"}) {
        const auto again = mgr->SyncFeed(feed);
        ASSERT_TRUE(again.success) << feed << ": " << again.errorMessage;
        EXPECT_EQ(0u, again.newIOCs) << feed << ": a re-synced indicator was counted as new";
        EXPECT_EQ(2u, again.updatedIOCs) << feed << ": a re-synced indicator was not updated";
    }
    EXPECT_TRUE(store->LookupURL("http://malware.example/a.exe").found);
    EXPECT_EQ(firstSeen, store->LookupIPv4("45.33.32.156").firstSeen) << "a re-sighting reset first-seen";

    mgr.reset();
    store->Shutdown();
}

// A row whose value is not a URL is rejected by the text store, not stored without text.
TEST(FeedSyncStore, AFeedValueThatIsNotAValidUrlIsNotStored) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    const std::string body = std::string(kUrlhausBody) +
        "\"3\",\"2026-10-25 10:02:00\",\"not a url at all\",\"online\",\"\",\"malware_download\",\"\",\"\",\"x\"\n";
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, body));
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    ASSERT_TRUE(mgr->AddFeed(ThreatFeedConfig::CreateURLhaus(kTestAbuseChKey)));
    const auto result = mgr->SyncFeed("urlhaus");
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(2u, result.newIOCs);

    mgr.reset();
    store->Shutdown();
}

// Used on its own, a parser has no text store: it leaves the reference empty instead of putting
// a hash of the text where the offset of the text belongs.
TEST(FeedParsers, WithoutATextStoreAStringIndicatorHasNoReference) {
    CsvFeedParser parser;
    const auto config = ThreatFeedConfig::CreateURLhaus(kTestAbuseChKey).parser;
    std::vector<IOCEntry> entries;
    const std::string body = kUrlhausBody;
    ASSERT_TRUE(parser.Parse(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
                             entries, config));
    ASSERT_EQ(2u, entries.size());
    for (const auto& entry : entries) {
        EXPECT_EQ(IOCType::URL, entry.type);
        EXPECT_EQ(0u, entry.value.stringRef.stringOffset) << "a parser put something other than a text offset here";
    }
}

TEST(FeedSyncStore, TheStoreRegistersItsDefaultFeedsAndSchedulesThemSoon) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    EXPECT_GE(store->RegisterDefaultFeeds(), 2u);
    EXPECT_TRUE(store->GetFeedStatus("feodotracker").has_value());
    EXPECT_TRUE(store->GetFeedStatus("etopen-compromised-ips").has_value());
    // URLhaus is not asserted here: abuse.ch retired its key-free download (410 Gone,
    // task 18), so it registers only when this machine has an abuse.ch key. The
    // registration rule is pinned by the contract suite.

    store->StartFeedUpdates();
    const auto status = store->GetFeedStatus("feodotracker");
    ASSERT_TRUE(status.has_value());
    const auto wait = std::chrono::duration_cast<std::chrono::seconds>(
        status->nextUpdateTime - std::chrono::system_clock::now()).count();
    EXPECT_LE(wait, 125) << "the shared store's first sync is " << wait << " s away";
    store->Shutdown();
}

// ============================================================================
// Which parser a store-level feed gets
// ============================================================================

TEST(FeedManagerConfigMapping, TheFeedTypeChoosesTheParser) {
    FeedConfiguration plain;
    plain.feedId = "plain";
    plain.url = "https://feeds.example/list.txt";
    plain.type = FeedType::PlainText;
    const auto p = ToFeedManagerConfig(plain);
    ASSERT_TRUE(p.has_value());
    EXPECT_EQ(FeedProtocol::CSV_HTTP, p->protocol) << "plain text went to the JSON parser";
    EXPECT_EQ('\0', p->parser.csvDelimiter);
    EXPECT_FALSE(p->parser.csvHasHeader);
    EXPECT_EQ("https://feeds.example/list.txt", p->endpoint.baseUrl);

    plain.type = FeedType::CSV;
    EXPECT_EQ(FeedProtocol::CSV_HTTP, ToFeedManagerConfig(plain)->protocol);
    plain.type = FeedType::JSON;
    EXPECT_EQ(FeedProtocol::JSON_HTTP, ToFeedManagerConfig(plain)->protocol);
    plain.type = FeedType::STIX_TAXII;
    EXPECT_EQ(FeedProtocol::STIX_TAXII, ToFeedManagerConfig(plain)->protocol);
    plain.type = FeedType::YARA;
    EXPECT_FALSE(ToFeedManagerConfig(plain).has_value()) << "no parser reads YARA";
    plain.type = FeedType::Unknown;
    EXPECT_FALSE(ToFeedManagerConfig(plain).has_value()) << "an unstated format is not guessed as JSON";
}

TEST(FeedManagerConfigMapping, AuthenticationIsMappedByNameNotByValue) {
    FeedConfiguration c;
    c.feedId = "auth";
    c.url = "https://feeds.example/x";
    c.type = FeedType::JSON;
    c.authType = FeedAuthType::Custom;   // 6, which is AuthMethod::HMAC by value
    EXPECT_EQ(AuthMethod::Custom, ToFeedManagerConfig(c)->auth.method);
    c.authType = FeedAuthType::APIKey;
    EXPECT_EQ(AuthMethod::ApiKey, ToFeedManagerConfig(c)->auth.method);
}

TEST(FeedParsers, AParsedEntryStartsUnknownNotSafeOrIndeterminate) {
    // Reputation 0 is Safe, so a zeroed entry is not neutral either.
    CsvFeedParser parser;
    ParserConfig cfg;
    cfg.csvDelimiter = '\0';
    cfg.csvHasHeader = false;
    const std::string body = "203.0.113.7\n";
    std::vector<IOCEntry> out;
    ASSERT_TRUE(parser.Parse(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
                             out, cfg));
    ASSERT_EQ(1u, out.size());
    EXPECT_EQ(ReputationLevel::Unknown, out[0].reputation);
    EXPECT_EQ(ConfidenceLevel::None, out[0].confidence);
    EXPECT_EQ(0u, out[0].expirationTime);
    EXPECT_EQ(0u, out[0].entryId);
}

// ============================================================================
// URLhaus export URL (task 18): abuse.ch answers the key-free path with 410 Gone.
// ============================================================================

TEST(FeedUrlhausEndpoint, TheKeyedExportIsRequestedAndRedactedFromLogs) {
    const auto cfg = ThreatFeedConfig::CreateURLhaus(kTestAbuseChKey);
    EXPECT_TRUE(cfg.enabled);
    EXPECT_EQ(cfg.endpoint.GetFullUrl(),
              std::string("https://urlhaus-api.abuse.ch/v2/files/exports/") + kTestAbuseChKey + "/recent.csv");
    EXPECT_TRUE(cfg.endpoint.pathContainsCredentials);
    EXPECT_EQ(cfg.endpoint.GetSafeLogUrl().find(kTestAbuseChKey), std::string::npos)
        << "the key would be written to the log";
}

TEST(FeedUrlhausEndpoint, AKeyThatCouldAlterTheUrlDisablesTheFeed) {
    const std::vector<std::string> badKeys = {"", "abc/../x", "abc?x=1", "abc def", "abc%2F", std::string(129, 'a')};
    for (const auto& bad : badKeys) {
        const auto cfg = ThreatFeedConfig::CreateURLhaus(bad);
        EXPECT_FALSE(cfg.enabled) << "key '" << bad << "'";
        EXPECT_EQ(cfg.endpoint.path.find("exports"), std::string::npos) << "key '" << bad << "'";
    }
    EXPECT_TRUE(ThreatFeedConfig::IsUrlPathSafeKey(std::string(128, 'Z')));
}

// ============================================================================
// AbuseIPDB (task 398): the free plan serves the blacklist 5 times a day.
// ============================================================================

TEST(FeedAbuseIpdbSchedule, ScheduledSyncsLeaveRoomInTheFreeDailyBlacklistQuota) {
    const auto cfg = ThreatFeedConfig::CreateAbuseIPDB("test-key");
    ASSERT_EQ("/api/v2/blacklist", cfg.endpoint.path) << "the quota below belongs to the blacklist endpoint";
    EXPECT_LE(cfg.rateLimit.requestsPerDay, 5u) << "more than the free plan serves";
    ASSERT_GT(cfg.syncIntervalSeconds, 0u);
    EXPECT_LT(86400u / cfg.syncIntervalSeconds, cfg.rateLimit.requestsPerDay)
        << "every request of the day is scheduled, so a failed sync has none left for its retry";
}

// ============================================================================
// Botvrij.eu (task 398): the SHA-256 list it publishes, stored as Suspicious.
// ============================================================================

namespace {
// The first two lines of https://www.botvrij.eu/data/misp.sha256.ADMIN.txt as served on
// 2026-12-18: one lower-case SHA-256 per line, LF line ends, no header.
constexpr const char* kBotvrijFirst = "6ea86b944c8b5a9b02adc7aac80e0f33217b28103b70153710c1f6da76e36081";
constexpr const char* kBotvrijSecond = "71be8bb45dfe360ee6076ed34fde12a382fe9d7922bd11b179ca773be12fa54c";
}  // namespace

TEST(FeedBotvrij, ThePublishedSha256ListIsRequestedWithoutAKey) {
    const auto cfg = ThreatFeedConfig::CreateBotvrij();
    EXPECT_EQ("https://www.botvrij.eu/data/misp.sha256.ADMIN.txt", cfg.endpoint.GetFullUrl())
        << "the hashes.txt the factory named answers 404";
    EXPECT_EQ(AuthMethod::None, cfg.auth.method);
    EXPECT_EQ(std::vector<IOCType>{IOCType::FileHash}, cfg.allowedTypes);
}

TEST(FeedBotvrij, AListedFileIsStoredAsSuspiciousNotMalicious) {
    // Botvrij.eu advises against blocking on its lists alone. A Suspicious match is
    // reported, and blocked only at BLOCK_SUSPICIOUS.
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    auto http = std::make_shared<ScriptedHttpClient>(
        200, std::string(kBotvrijFirst) + "\n" + kBotvrijSecond + "\n");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    mgr->SetTargetStore(store);
    const auto cfg = ThreatFeedConfig::CreateBotvrij();
    ASSERT_TRUE(mgr->AddFeed(cfg));

    const auto result = mgr->SyncFeed(cfg.feedId);
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(2u, result.newIOCs);

    const auto hit = store->LookupHash("SHA256", kBotvrijSecond);
    ASSERT_TRUE(hit.found) << "a listed hash is not in the store";
    EXPECT_EQ(ReputationLevel::Suspicious, hit.reputation);
    EXPECT_FALSE(hit.IsMalicious()) << "a match would be convicted as malware";
    EXPECT_TRUE(hit.IsSuspicious());
    EXPECT_FALSE(store->LookupHash("SHA256", std::string(64, 'a')).found);

    mgr.reset();
    store->Shutdown();
}

TEST(FeedBotvrij, AFeedAProductRegistersOnceUpdatesRunIsScheduledSoon) {
    ScratchDir dir;
    auto store = OpenStore(dir);
    ASSERT_TRUE(store);
    ASSERT_GE(store->RegisterDefaultFeeds(), 2u);
    store->StartFeedUpdates();

    ASSERT_TRUE(store->RegisterFeed(ThreatFeedConfig::CreateBotvrij()));
    const auto status = store->GetFeedStatus("botvrij-osint");
    ASSERT_TRUE(status.has_value()) << "the feed was not registered";
    const auto wait = std::chrono::duration_cast<std::chrono::seconds>(
        status->nextUpdateTime - std::chrono::system_clock::now()).count();
    EXPECT_GE(wait, 30) << "the feed was registered but its first sync never scheduled";
    EXPECT_LE(wait, 125) << "the first sync of a feed added while updates run is " << wait << " s away";
    EXPECT_FALSE(store->RegisterFeed(ThreatFeedConfig::CreateBotvrij())) << "registered twice";
    store->Shutdown();
}

// ============================================================================
// Feed sync history across a restart (task 413): every start used to download every feed.
// ============================================================================

namespace {
std::string ReadAll(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void WriteAll(const std::filesystem::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

/// Seconds until the store's next sync of @p feedId; very negative when none is scheduled.
long long SecondsToNextSync(ThreatIntelStore& store, const char* feedId) {
    const auto status = store.GetFeedStatus(feedId);
    if (!status) {
        return -1000000;
    }
    return std::chrono::duration_cast<std::chrono::seconds>(
        status->nextUpdateTime - std::chrono::system_clock::now()).count();
}

/// A store that registered its default feeds and shut down, its history then edited by
/// @p edit (the first run never synced, so the test gives Feodo the success a run that
/// did sync would have left), reopened with its default feeds registered and running.
std::shared_ptr<ThreatIntelStore> ReopenedWithHistory(const ScratchDir& dir,
                                                      const std::function<void(nlohmann::json&)>& edit) {
    const std::filesystem::path state = FeedStatePathFor((dir.path / "ti.db").wstring());
    {
        auto first = OpenStore(dir);
        if (!first || first->RegisterDefaultFeeds() < 2) {
            return nullptr;
        }
        first->Shutdown();
    }
    if (!std::filesystem::exists(state)) {
        ADD_FAILURE() << "shutting down wrote no feed history";
        return nullptr;
    }
    auto document = nlohmann::json::parse(ReadAll(state));
    if (!document.contains("feeds") || !document["feeds"].contains("feodotracker")) {
        ADD_FAILURE() << "the written history does not name the registered feeds: " << document.dump();
        return nullptr;
    }
    edit(document);
    WriteAll(state, document.dump());

    auto store = OpenStore(dir);
    if (!store || store->RegisterDefaultFeeds() < 2) {
        return nullptr;
    }
    store->StartFeedUpdates();
    return store;
}
}  // namespace

TEST(FeedSyncHistory, ARestoredSuccessKeepsTheRegularScheduleInTheNextProcess) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    std::string history;
    {
        auto first = StartedManager(http);
        ASSERT_TRUE(first);
        ASSERT_TRUE(first->AddFeed(Feodo(7200)));
        ASSERT_TRUE(first->SyncFeed("feodotracker").success);
        history = first->CaptureState();
    }

    auto next = StartedManager(http);
    ASSERT_TRUE(next);
    ASSERT_TRUE(next->RestoreState(history));
    ASSERT_TRUE(next->AddFeed(Feodo(7200)));  // added after the restore, as the store does
    ASSERT_TRUE(next->Start());
    const auto* stats = next->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_GE(stats->nextScheduledSync.load(), Now() + 7000)
        << "a feed that synced before the restart downloads again at start";
    EXPECT_EQ(1u, stats->totalSuccessfulSyncs.load());
    (void)next->Stop(5000);
}

TEST(FeedSyncHistory, AFeedAddedBeforeTheRestoreTakesItToo) {
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, kFeodoBody));
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(7200)));
    const uint64_t synced = Now() - 60;
    ASSERT_TRUE(mgr->RestoreState(R"({"feodotracker":{"lastSync":)" + std::to_string(synced) + "}}"));
    EXPECT_EQ(synced, mgr->GetFeedStats("feodotracker")->lastSuccessfulSync.load());
}

TEST(FeedSyncHistory, HistoryThatCannotBeTrueIsNotRestored) {
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, kFeodoBody));
    ASSERT_TRUE(mgr);
    EXPECT_FALSE(mgr->RestoreState("[1,2]"));
    EXPECT_FALSE(mgr->RestoreState("not json"));
    ASSERT_TRUE(mgr->RestoreState(R"({"feodotracker":{"lastSync":)" + std::to_string(Now() + 86400) + "}}"));
    ASSERT_TRUE(mgr->AddFeed(Feodo(7200)));
    EXPECT_EQ(0u, mgr->GetFeedStats("feodotracker")->lastSuccessfulSync.load())
        << "a success in the future would hold the next sync back indefinitely";
}

TEST(FeedSyncHistory, TheDocumentIsReadOnlyForTheDatabaseItDescribes) {
    const std::string document = FeedStateDocument("0011", R"({"feodotracker":{"lastSync":5}})");
    ASSERT_FALSE(document.empty());
    const auto same = FeedStateFromDocument(document, "0011");
    ASSERT_TRUE(same.has_value());
    EXPECT_NE(std::string::npos, same->find("feodotracker"));
    EXPECT_FALSE(FeedStateFromDocument(document, "0012").has_value()) << "another database's history";
    EXPECT_FALSE(FeedStateFromDocument(document, "").has_value());
    EXPECT_FALSE(FeedStateFromDocument("{}", "0011").has_value());
    EXPECT_FALSE(FeedStateFromDocument("garbage", "0011").has_value());
}

TEST(FeedSyncHistory, TheStoreKeepsAFeedScheduleAcrossARestart) {
    ScratchDir dir;
    auto store = ReopenedWithHistory(dir, [](nlohmann::json& document) {
        document["feeds"]["feodotracker"]["lastSync"] = Now() - 60;
    });
    ASSERT_TRUE(store);
    EXPECT_GE(SecondsToNextSync(*store, "feodotracker"), 7000)
        << "the restored success did not keep Feodo's 2 h schedule";
    const auto etOpen = SecondsToNextSync(*store, "etopen-compromised-ips");
    EXPECT_GE(etOpen, 30);
    EXPECT_LE(etOpen, 125) << "a feed with no history must sync soon";
    store->Shutdown();
}

TEST(FeedSyncHistory, EveryDatabaseIsNamedByItsOwnIdentity) {
    const auto idOf = [](const ScratchDir& dir) -> std::string {
        auto store = OpenStore(dir);
        if (!store) {
            return {};
        }
        (void)store->RegisterDefaultFeeds();
        store->Shutdown();
        const auto document = nlohmann::json::parse(ReadAll(FeedStatePathFor((dir.path / "ti.db").wstring())));
        return document.value("database", std::string{});
    };
    ScratchDir first;
    ScratchDir second;
    const std::string a = idOf(first);
    const std::string b = idOf(second);
    ASSERT_EQ(32u, a.size()) << "the database identity is not a 128-bit id: '" << a << "'";
    EXPECT_NE(std::string(32, '0'), a) << "a zero identity names every database alike";
    EXPECT_NE(a, b) << "two databases share an identity, so either one's history fits the other";
    EXPECT_EQ(a, idOf(first)) << "reopening a database changed its identity";
}

TEST(FeedSyncHistory, ADatabaseWithoutAnIdentityKeepsNoHistory) {
    // Databases created before task 416 all carry the zero identity, so history written
    // for one would be accepted by any other.
    EXPECT_EQ("", DatabaseIdentity(std::array<uint8_t, 16>{}));
    std::array<uint8_t, 16> uuid{};
    uuid[0] = 0x01;
    uuid[15] = 0xAB;
    EXPECT_EQ("010000000000000000000000000000ab", DatabaseIdentity(uuid));
    EXPECT_FALSE(FeedStateFromDocument(FeedStateDocument("", "{}"), "").has_value());
}

TEST(FeedSyncHistory, AStoreOpenedAgainNamesItsDatabaseOnce) {
    ScratchDir dir;
    StoreConfig cfg;
    cfg.databasePath = (dir.path / "ti.db").wstring();
    cfg.enableCache = true;
    cfg.enableAutoFeedUpdate = false;
    ThreatIntelStore store;
    for (int run = 0; run < 2; ++run) {
        ASSERT_TRUE(store.Initialize(cfg)) << "run " << run;
        ASSERT_GE(store.RegisterDefaultFeeds(), 2u);
        store.Shutdown();
    }
    const auto document = nlohmann::json::parse(ReadAll(FeedStatePathFor(cfg.databasePath)));
    EXPECT_EQ(32u, document.value("database", std::string{}).size())
        << "a second Initialize appended another identity to the first";
}

TEST(FeedSyncHistory, AnotherDatabasesHistoryIsNotRestored) {
    // A replaced, recreated or set-aside database lost the indicators the history counts.
    ScratchDir dir;
    auto store = ReopenedWithHistory(dir, [](nlohmann::json& document) {
        document["feeds"]["feodotracker"]["lastSync"] = Now() - 60;
        document["database"] = std::string(32, 'f');
    });
    ASSERT_TRUE(store);
    const auto feodo = SecondsToNextSync(*store, "feodotracker");
    EXPECT_GE(feodo, 30);
    EXPECT_LE(feodo, 125) << "history of another database held the sync back";
    store->Shutdown();
}

// ============================================================================
// Request quotas (task 413b): requestsPerHour and requestsPerDay were declared and never read,
// so nothing held a feed to its provider's quota - AbuseIPDB serves its blacklist 5 times a day.
// ============================================================================

namespace {
constexpr uint64_t kHourMs = FeedRequestWindow::kHourMs;
constexpr uint64_t kDayMs = FeedRequestWindow::kDayMs;
/// A fixed instant for the window's own cases, which take the time as an argument.
constexpr uint64_t kT0 = 1'800'000'000'000ULL;

uint64_t NowMs() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

ThreatFeedConfig FeodoWithQuota(uint32_t perHour, uint32_t perDay) {
    auto cfg = Feodo();
    cfg.rateLimit.requestsPerHour = perHour;
    cfg.rateLimit.requestsPerDay = perDay;
    return cfg;
}

/// The scheduler's whole second for a window that frees at @p freesAtMs.
uint64_t SecondOf(uint64_t freesAtMs) {
    return (freesAtMs + 999) / 1000;
}

/// A feed history holding only the times the feed sent requests at.
std::string RequestHistory(const char* feedId, std::initializer_list<uint64_t> sentMs) {
    nlohmann::json document;
    document[feedId]["requestTimesMs"] = std::vector<uint64_t>(sentMs);
    return document.dump();
}
}  // namespace

TEST(FeedRequestQuota, TheRequestAfterTheDailyQuotaIsNotSent) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(FeodoWithQuota(1000, 3)));
    const uint64_t before = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const uint64_t after = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);

    const auto refused = mgr->SyncFeed("feodotracker");
    EXPECT_FALSE(refused.success);
    EXPECT_EQ(3, http->requests.load()) << "a fourth request went out against a quota of three a day";
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerDay 3")) << refused.errorMessage;
    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_EQ(FeedSyncStatus::RateLimited, stats->status.load());
    EXPECT_EQ(0u, stats->consecutiveErrors.load()) << "a request held back is not a failed sync";
    const uint64_t next = stats->nextScheduledSync.load();
    EXPECT_GE(next, SecondOf(before + kDayMs)) << "the next attempt is due before the first request is a day old";
    EXPECT_LE(next, SecondOf(after + kDayMs)) << "the next attempt waits past the time the window frees";
}

TEST(FeedRequestQuota, TheRequestAfterTheHourlyQuotaIsNotSent) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(FeodoWithQuota(2, 10)));
    const uint64_t before = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const uint64_t after = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);

    const auto refused = mgr->SyncFeed("feodotracker");
    EXPECT_FALSE(refused.success);
    EXPECT_EQ(2, http->requests.load()) << "a third request went out against a quota of two an hour";
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerHour 2")) << refused.errorMessage;
    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_EQ(FeedSyncStatus::RateLimited, stats->status.load());
    const uint64_t next = stats->nextScheduledSync.load();
    EXPECT_GE(next, SecondOf(before + kHourMs));
    EXPECT_LE(next, SecondOf(after + kHourMs)) << "an hourly quota held the feed back for more than an hour";
}

TEST(FeedRequestQuota, TheWindowFreesWhenItsOldestRequestLeavesIt) {
    FeedRequestWindow window;
    window.Record(kT0, 2);
    window.Record(kT0 + 1000, 2);
    EXPECT_EQ(0u, window.FullUntil(kT0 + 2000, kDayMs, 3)) << "two requests filled a quota of three";
    EXPECT_EQ(0u, window.FullUntil(kT0 + 2000, kDayMs, 0)) << "a limit of 0 is no limit";
    EXPECT_EQ(kT0 + kHourMs, window.FullUntil(kT0 + 2000, kHourMs, 2));
    EXPECT_EQ(kT0 + kDayMs, window.FullUntil(kT0 + 2000, kDayMs, 2));
    EXPECT_EQ(0u, window.FullUntil(kT0 + kHourMs, kHourMs, 2)) << "a request an hour old still counted for the hour";
    EXPECT_EQ(kT0 + 1000 + kHourMs, window.FullUntil(kT0 + kHourMs, kHourMs, 1));
    EXPECT_EQ(kT0 + kDayMs, window.FullUntil(kT0 + kDayMs - 1, kDayMs, 2)) << "the day freed before it had passed";
    EXPECT_EQ(0u, window.FullUntil(kT0 + kDayMs, kDayMs, 2)) << "a request a day old still counted";
    EXPECT_EQ(std::vector<uint64_t>{kT0 + 1000}, window.Snapshot(kT0 + kDayMs))
        << "a request a day old is still kept, and the feed state would carry it";
}

TEST(FeedRequestQuota, ARequestADayOldNoLongerCounts) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    const uint64_t nowMs = NowMs();
    const uint64_t dayOld = nowMs - kDayMs - 1000;
    const uint64_t dayOldInAMinute = nowMs - kDayMs + 60000;
    ASSERT_TRUE(mgr->RestoreState(RequestHistory("feodotracker", {dayOld, dayOldInAMinute})));
    ASSERT_TRUE(mgr->AddFeed(FeodoWithQuota(1000, 2)));

    EXPECT_TRUE(mgr->SyncFeed("feodotracker").success) << "a request more than a day old still counted";
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    EXPECT_EQ(1, http->requests.load());
    EXPECT_EQ(SecondOf(dayOldInAMinute + kDayMs), mgr->GetFeedStats("feodotracker")->nextScheduledSync.load())
        << "the next attempt is not when the older request that still counts is a day old";
}

TEST(FeedRequestQuota, ARequestRejectedBeforeItIsSentIsNotCounted) {
    // The SSRF check refuses this address before any transport sees the request. Counted, the
    // feed's real error would turn into a quota after a sync or two.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    auto cfg = FeodoWithQuota(1000, 1);
    cfg.endpoint.baseUrl = "https://127.0.0.1";
    ASSERT_TRUE(mgr->AddFeed(cfg));
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto result = mgr->SyncFeed("feodotracker");
        EXPECT_FALSE(result.success);
        EXPECT_NE(std::string::npos, result.errorMessage.find("SSRF"))
            << "attempt " << attempt << ": " << result.errorMessage;
    }
    EXPECT_EQ(0, http->requests.load());
}

TEST(FeedRequestQuota, TheCountSurvivesCaptureAndRestore) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    std::string history;
    {
        auto first = StartedManager(http);
        ASSERT_TRUE(first);
        ASSERT_TRUE(first->AddFeed(FeodoWithQuota(1000, 2)));
        ASSERT_TRUE(first->SyncFeed("feodotracker").success);
        ASSERT_TRUE(first->SyncFeed("feodotracker").success);
        history = first->CaptureState();
    }
    const auto captured = nlohmann::json::parse(history);
    ASSERT_EQ(2u, captured.at("feodotracker").value("requestTimesMs", nlohmann::json::array()).size()) << history;

    auto next = StartedManager(http);
    ASSERT_TRUE(next);
    ASSERT_TRUE(next->RestoreState(history));
    ASSERT_TRUE(next->AddFeed(FeodoWithQuota(1000, 2)));  // added after the restore, as the store does
    EXPECT_FALSE(next->SyncFeed("feodotracker").success);
    EXPECT_EQ(2, http->requests.load()) << "a restart gave the feed a fresh day";
}

TEST(FeedRequestQuota, ARestoredRequestTimeInTheFutureCountsAsSentNow) {
    // Taken at its word, a time ten days ahead would hold the feed back for eleven days.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    const uint64_t before = NowMs();
    ASSERT_TRUE(mgr->RestoreState(RequestHistory("feodotracker", {before + 10 * kDayMs})));
    const uint64_t after = NowMs();
    ASSERT_TRUE(mgr->AddFeed(FeodoWithQuota(1000, 1)));

    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success) << "a request on record was not counted";
    EXPECT_EQ(0, http->requests.load());
    const uint64_t next = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load();
    EXPECT_GE(next, SecondOf(before + kDayMs));
    EXPECT_LE(next, SecondOf(after + kDayMs)) << "a time in the future held the feed back past a day";
}

TEST(FeedRequestQuota, AFeedNotRegisteredThisRunKeepsItsRequests) {
    // AbuseIPDB is registered only while its key is readable; a start without the key must
    // not give the next start a fresh day.
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, kFeodoBody));
    ASSERT_TRUE(mgr);
    const uint64_t sentMs = NowMs() - 60000;
    ASSERT_TRUE(mgr->RestoreState(RequestHistory("abuseipdb", {sentMs})));
    const auto captured = nlohmann::json::parse(mgr->CaptureState());
    ASSERT_TRUE(captured.contains("abuseipdb")) << captured.dump();
    EXPECT_EQ(nlohmann::json::array({sentMs}),
              captured.at("abuseipdb").value("requestTimesMs", nlohmann::json::array()))
        << captured.dump();
}

TEST(FeedRequestQuota, HistoryWrittenBeforeRequestsWereKeptStillLoads) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    const uint64_t synced = Now() - 60;
    ASSERT_TRUE(mgr->RestoreState(R"({"feodotracker":{"lastSync":)" + std::to_string(synced) +
                                  R"(,"totalSyncs":4,"totalIOCs":8}})"));
    ASSERT_TRUE(mgr->AddFeed(FeodoWithQuota(1000, 1)));
    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_EQ(synced, stats->lastSuccessfulSync.load()) << "a task 413 document lost its history";
    EXPECT_EQ(4u, stats->totalSuccessfulSyncs.load());
    EXPECT_TRUE(mgr->SyncFeed("feodotracker").success) << "with no request on record the quota has room";
    EXPECT_EQ(1, http->requests.load());
}

TEST(FeedRequestQuota, TheStoreKeepsAFeedsRequestsAcrossARestart) {
    ScratchDir dir;
    const uint64_t sentMs = NowMs() - 60000;
    auto store = ReopenedWithHistory(dir, [sentMs](nlohmann::json& document) {
        document["feeds"]["feodotracker"]["requestTimesMs"] = nlohmann::json::array({sentMs});
    });
    ASSERT_TRUE(store);
    store->Shutdown();
    const auto document = nlohmann::json::parse(ReadAll(FeedStatePathFor((dir.path / "ti.db").wstring())));
    const auto& feodo = document.at("feeds").at("feodotracker");
    EXPECT_EQ(nlohmann::json::array({sentMs}), feodo.value("requestTimesMs", nlohmann::json::array()))
        << "the request Feodo sent before the restart is gone from its history: " << document.dump();
}

TEST(FeedRequestQuota, AWindowKeepsNoMoreTimesThanItsLargerLimitNeeds) {
    FeedRequestWindow window;
    for (uint64_t i = 0; i < 10; ++i) {
        window.Record(kT0 + i, 3);
    }
    EXPECT_EQ((std::vector<uint64_t>{kT0 + 7, kT0 + 8, kT0 + 9}), window.Snapshot(kT0 + 10))
        << "the window kept more than the newest three a limit of three can be decided by";
    const std::vector<uint64_t> older(50, kT0 + 5);
    window.Restore(older, kT0 + 10, 3);
    EXPECT_EQ((std::vector<uint64_t>{kT0 + 7, kT0 + 8, kT0 + 9}), window.Snapshot(kT0 + 10));
}

TEST(FeedRequestQuota, ARequestThatNeverReachedTheProviderIsTakenBack) {
    // FetchFeedData takes a request back when WinINet reports a host name that did not resolve
    // or a connection never made (pinned by test_feed_state_persisted).
    FeedRequestWindow window;
    window.Record(kT0, 5);
    window.Record(kT0 + 10, 5);
    window.Forget(kT0 + 10);
    window.Forget(kT0 + 99);  // never counted: nothing to take back
    EXPECT_EQ(std::vector<uint64_t>{kT0}, window.Snapshot(kT0 + 20));
}

// ============================================================================
// The minute limit (task 431a): every factory sets requestsPerMinute, and nothing read it.
// Manual syncs and failure retries come on top of a feed's schedule.
// ============================================================================

namespace {
constexpr uint64_t kMinuteMs = FeedRequestWindow::kMinuteMs;

ThreatFeedConfig FeodoWithLimits(uint32_t perMinute, uint32_t perHour, uint32_t perDay) {
    auto cfg = FeodoWithQuota(perHour, perDay);
    cfg.rateLimit.requestsPerMinute = perMinute;
    return cfg;
}
}  // namespace

TEST(FeedRequestQuota, TheRequestAfterThePerMinuteLimitIsNotSent) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(FeodoWithLimits(2, 1000, 10000)));
    const uint64_t before = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const uint64_t after = NowMs();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);

    const auto refused = mgr->SyncFeed("feodotracker");
    EXPECT_FALSE(refused.success);
    EXPECT_EQ(2, http->requests.load()) << "a third request went out against a limit of two a minute";
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerMinute 2")) << refused.errorMessage;
    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_EQ(FeedSyncStatus::RateLimited, stats->status.load());
    EXPECT_EQ(0u, stats->consecutiveErrors.load()) << "a request held back is not a failed sync";
    const uint64_t next = stats->nextScheduledSync.load();
    EXPECT_GE(next, SecondOf(before + kMinuteMs)) << "the next attempt is due before the first request is a minute old";
    EXPECT_LE(next, SecondOf(after + kMinuteMs)) << "a minute limit held the feed back for more than a minute";
}

TEST(FeedRequestQuota, AMinuteLimitHoldsWithoutAnHourOrDayLimit) {
    // The window keeps only as many times as the largest limit can be decided by.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(FeodoWithLimits(1, 0, 0)));
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const auto refused = mgr->SyncFeed("feodotracker");
    EXPECT_FALSE(refused.success);
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerMinute 1")) << refused.errorMessage;
    EXPECT_EQ(1, http->requests.load()) << "with no hour or day limit the window kept no request to count";
}

TEST(FeedRequestQuota, ARestartWithinTheMinuteKeepsItsCount) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    std::string history;
    {
        auto first = StartedManager(http);
        ASSERT_TRUE(first);
        ASSERT_TRUE(first->AddFeed(FeodoWithLimits(2, 1000, 10000)));
        ASSERT_TRUE(first->SyncFeed("feodotracker").success);
        ASSERT_TRUE(first->SyncFeed("feodotracker").success);
        history = first->CaptureState();
    }
    auto next = StartedManager(http);
    ASSERT_TRUE(next);
    ASSERT_TRUE(next->RestoreState(history));
    ASSERT_TRUE(next->AddFeed(FeodoWithLimits(2, 1000, 10000)));
    const auto refused = next->SyncFeed("feodotracker");
    EXPECT_FALSE(refused.success);
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerMinute 2")) << refused.errorMessage;
    EXPECT_EQ(2, http->requests.load()) << "a restart gave the feed a fresh minute";
}

TEST(FeedRequestQuota, TheLimitThatFreesLastIsTheOneNamed) {
    // Full for the minute and the day: the day frees later, so the day is what the log names.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(FeodoWithLimits(1, 1000, 1)));
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const auto refused = mgr->SyncFeed("feodotracker");
    EXPECT_NE(std::string::npos, refused.errorMessage.find("requestsPerDay 1")) << refused.errorMessage;
    EXPECT_GT(mgr->GetFeedStats("feodotracker")->nextScheduledSync.load(), SecondOf(NowMs() + kHourMs))
        << "the feed was scheduled for when the minute frees, and would be refused again";
}

// ============================================================================
// Retry-After (task 431b): WaitForRateLimit waited at most five minutes for it and then sent
// anyway, WinINet's parse cut it to an hour, and the injected transport ignored it.
// ============================================================================

namespace {
/// Answers the first @p refusals requests with @p status and Retry-After: @p retryAfter, every
/// later one with 200; every answer carries the Feodo list. Counts requests.
class RetryAfterHttpClient final : public IHttpClient {
public:
    RetryAfterHttpClient(int status, std::string retryAfter, int refusals = 1)
        : m_status(status), m_retryAfter(std::move(retryAfter)), m_refusals(refusals) {}

    HttpResponse Execute(const HttpRequest&) override {
        HttpResponse r;
        if (requests.fetch_add(1) < m_refusals) {
            r.statusCode = m_status;
            r.statusMessage = m_status == 200 ? "OK" : "Too Many Requests";
            r.headers["Retry-After"] = m_retryAfter;
        } else {
            r.statusCode = 200;
            r.statusMessage = "OK";
        }
        const std::string body = kFeodoBody;
        r.body.assign(body.begin(), body.end());
        return r;
    }
    std::future<HttpResponse> ExecuteAsync(const HttpRequest& request) override {
        std::promise<HttpResponse> p;
        p.set_value(Execute(request));
        return p.get_future();
    }
    void SetDefaultHeaders(const std::unordered_map<std::string, std::string>&) override {}
    void SetProxy(const std::string&) override {}
    std::string GetLastError() const override { return {}; }

    std::atomic<int> requests{0};

private:
    int m_status;
    std::string m_retryAfter;
    int m_refusals;
};

/// The feed history document that holds only a Retry-After for @p feedId.
std::string RetryAfterHistory(const char* feedId, uint64_t untilMs) {
    nlohmann::json document;
    document[feedId]["retryAfterMs"] = untilMs;
    return document.dump();
}
}  // namespace

TEST(FeedRetryAfter, ALongRetryAfterDefersTheFeedInsteadOfSendingEarly) {
    // An hour and a half: past both the five-minute wait and the one-hour parse of old.
    auto http = std::make_shared<RetryAfterHttpClient>(429, "5400");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));
    const uint64_t before = Now();
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    const uint64_t after = Now();
    const auto* stats = mgr->GetFeedStats("feodotracker");
    ASSERT_NE(nullptr, stats);
    EXPECT_GE(stats->nextScheduledSync.load(), before + 5400) << "the retry is due before the provider's Retry-After";
    EXPECT_LE(stats->nextScheduledSync.load(), after + 5401);

    const auto started = std::chrono::steady_clock::now();
    const auto early = mgr->SyncFeed("feodotracker");
    const auto took = std::chrono::steady_clock::now() - started;
    EXPECT_FALSE(early.success);
    EXPECT_EQ(1, http->requests.load()) << "a request went out before the provider's Retry-After";
    EXPECT_NE(std::string::npos, early.errorMessage.find("Retry-After")) << early.errorMessage;
    EXPECT_EQ(FeedSyncStatus::RateLimited, stats->status.load());
    EXPECT_EQ(1u, stats->consecutiveErrors.load()) << "the sync that sent nothing counted as a failure";
    EXPECT_LT(took, std::chrono::seconds(5)) << "the sync waited for the Retry-After instead of refusing";
    EXPECT_GE(stats->nextScheduledSync.load(), before + 5400) << "the refused sync was rescheduled early";
}

TEST(FeedRetryAfter, ARestartKeepsTheProvidersRetryAfter) {
    auto http = std::make_shared<RetryAfterHttpClient>(429, "3600");
    std::string history;
    uint64_t heldUntil = 0;
    {
        auto first = StartedManager(http);
        ASSERT_TRUE(first);
        ASSERT_TRUE(first->AddFeed(Feodo()));
        const uint64_t before = NowMs();
        EXPECT_FALSE(first->SyncFeed("feodotracker").success);
        const uint64_t after = NowMs();
        history = first->CaptureState();
        heldUntil = nlohmann::json::parse(history).at("feodotracker").value("retryAfterMs", uint64_t{0});
        EXPECT_GE(heldUntil, before + kHourMs) << history;
        EXPECT_LE(heldUntil, after + kHourMs) << history;
    }
    auto next = StartedManager(http);
    ASSERT_TRUE(next);
    ASSERT_TRUE(next->RestoreState(history));
    ASSERT_TRUE(next->AddFeed(Feodo()));  // added after the restore, as the store does
    EXPECT_FALSE(next->SyncFeed("feodotracker").success);
    EXPECT_EQ(1, http->requests.load()) << "a restart sent a request before the provider's Retry-After";
    EXPECT_EQ(SecondOf(heldUntil), next->GetFeedStats("feodotracker")->nextScheduledSync.load());
}

TEST(FeedRetryAfter, AFeedNotRegisteredThisRunKeepsItsRetryAfter) {
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, kFeodoBody));
    ASSERT_TRUE(mgr);
    const uint64_t heldUntil = NowMs() + 600000;
    ASSERT_TRUE(mgr->RestoreState(RetryAfterHistory("abuseipdb", heldUntil)));
    const auto captured = nlohmann::json::parse(mgr->CaptureState());
    ASSERT_TRUE(captured.contains("abuseipdb")) << captured.dump();
    EXPECT_EQ(heldUntil, captured.at("abuseipdb").value("retryAfterMs", uint64_t{0})) << captured.dump();
}

TEST(FeedRetryAfter, ARetryAfterLongerThanADayIsHeldToADay) {
    auto http = std::make_shared<RetryAfterHttpClient>(429, "99999999999999999999");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));
    const uint64_t before = Now();
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    const uint64_t after = Now();
    const uint64_t next = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load();
    EXPECT_GE(next, before + 86400) << "the provider's Retry-After was cut short";
    EXPECT_LE(next, after + 86401) << "one answer held the feed back for more than a day";
}

TEST(FeedRetryAfter, ARestoredRetryAfterIsHeldToADay) {
    // Ten days ahead can only come from a clock that was set back since it was written.
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    const uint64_t before = NowMs();
    ASSERT_TRUE(mgr->RestoreState(RetryAfterHistory("feodotracker", before + 10 * kDayMs)));
    const uint64_t after = NowMs();
    ASSERT_TRUE(mgr->AddFeed(Feodo()));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success) << "the restored Retry-After was not held";
    EXPECT_EQ(0, http->requests.load());
    const uint64_t next = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load();
    EXPECT_GE(next, SecondOf(before + kDayMs));
    EXPECT_LE(next, SecondOf(after + kDayMs)) << "a Retry-After ten days ahead held the feed past a day";
}

TEST(FeedRetryAfter, AShortRetryAfterKeepsTheBackoffAndThenLetsTheFeedAsk) {
    auto http = std::make_shared<RetryAfterHttpClient>(503, "1");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    EXPECT_GE(mgr->GetFeedStats("feodotracker")->nextScheduledSync.load(), Now() + 295)
        << "a one-second Retry-After shortened the 300 s failure backoff";
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    EXPECT_TRUE(mgr->SyncFeed("feodotracker").success) << "the feed was held past its Retry-After";
    EXPECT_EQ(2, http->requests.load());
}

TEST(FeedRetryAfter, ANewConfigurationKeepsTheProvidersRetryAfter) {
    auto http = std::make_shared<RetryAfterHttpClient>(429, "3600");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo()));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    ASSERT_TRUE(mgr->UpdateFeed("feodotracker", Feodo()));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    EXPECT_EQ(1, http->requests.load()) << "UpdateFeed let a request out before the provider's Retry-After";
}

TEST(FeedRetryAfter, ARetryAfterOnASuccessHoldsNothing) {
    // The header has a meaning on a refusal or an outage; a served list is not either.
    auto http = std::make_shared<RetryAfterHttpClient>(200, "3600");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo()));
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    EXPECT_TRUE(mgr->SyncFeed("feodotracker").success) << "a successful answer held the feed";
    EXPECT_EQ(2, http->requests.load());
}

TEST(FeedRetryAfter, TheHeaderIsFoundInAnyCaseAndItsSecondsAreRead) {
    const auto wait = [](const char* name, const char* value) {
        HttpResponse response;
        response.statusCode = 429;
        response.headers[name] = value;
        return response.GetRetryAfter();
    };
    EXPECT_EQ(std::optional<uint32_t>(120), wait("Retry-After", "120"));
    EXPECT_EQ(std::optional<uint32_t>(30), wait("retry-after", " 30\t")) << "HTTP/2 names its fields in lower case";
    EXPECT_EQ(std::optional<uint32_t>(0), wait("RETRY-AFTER", "0"));
    EXPECT_EQ(std::optional<uint32_t>(5400), wait("Retry-after", "5400")) << "a wait past an hour was cut short";
    EXPECT_EQ(std::optional<uint32_t>(HttpResponse::kMaxRetryAfterSeconds), wait("Retry-After", "86401"));
    EXPECT_EQ(std::optional<uint32_t>(HttpResponse::kMaxRetryAfterSeconds),
              wait("Retry-After", "99999999999999999999")) << "a wait too long for an integer was dropped";
    EXPECT_EQ(std::nullopt, wait("Retry-After", "-5"));
    EXPECT_EQ(std::nullopt, wait("Retry-After", "1.5"));
    EXPECT_EQ(std::nullopt, wait("Retry-After", "12 34"));
    EXPECT_EQ(std::nullopt, wait("Retry-After", " "));
    EXPECT_EQ(std::nullopt, wait("X-Retry-After", "60")) << "another field was read as Retry-After";
    EXPECT_EQ(std::nullopt, HttpResponse{}.GetRetryAfter());
}

TEST(FeedRetryAfter, AHistoryRestoredLaterDoesNotShortenTheHold) {
    // A restore that names no Retry-After for the feed holds it for no less than it is held.
    auto http = std::make_shared<RetryAfterHttpClient>(429, "3600");
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo()));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    ASSERT_TRUE(mgr->RestoreState(R"({"feodotracker":{"lastSync":5}})"));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    EXPECT_EQ(1, http->requests.load()) << "the restore released the provider's Retry-After";
}

// ============================================================================
// The request interval (task 431c): WaitForRateLimit cut a minIntervalMs above a minute to a
// minute and then sent the request.
// ============================================================================

TEST(FeedRequestQuota, AnIntervalTheWaitWouldCutShortIsRefusedAtConfiguration) {
    auto cfg = Feodo();
    cfg.rateLimit.minIntervalMs = RateLimitConfig::kMaxMinIntervalMs + 1;
    std::string error;
    EXPECT_FALSE(cfg.Validate(&error));
    EXPECT_NE(std::string::npos, error.find("Minimum request interval")) << error;
    auto mgr = StartedManager(std::make_shared<ScriptedHttpClient>(200, kFeodoBody));
    ASSERT_TRUE(mgr);
    EXPECT_FALSE(mgr->AddFeed(cfg)) << "a feed whose interval the wait would cut short was added";
    ASSERT_TRUE(mgr->AddFeed(Feodo()));
    EXPECT_FALSE(mgr->UpdateFeed("feodotracker", cfg)) << "a configuration the wait would cut short was installed";
    cfg.rateLimit.minIntervalMs = RateLimitConfig::kMaxMinIntervalMs;
    EXPECT_TRUE(cfg.Validate(&error)) << error;
}

TEST(FeedRequestQuota, TheIntervalIsWaitedOutBeforeTheNextRequest) {
    auto http = std::make_shared<ScriptedHttpClient>(200, kFeodoBody);
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    auto cfg = Feodo();
    cfg.rateLimit.minIntervalMs = 1500;
    ASSERT_TRUE(mgr->AddFeed(cfg));
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    const auto started = std::chrono::steady_clock::now();
    ASSERT_TRUE(mgr->SyncFeed("feodotracker").success);
    EXPECT_GE(std::chrono::steady_clock::now() - started, std::chrono::milliseconds(1300))
        << "the second request did not wait out the interval";
    EXPECT_EQ(2, http->requests.load());
}

// ============================================================================
// Retry-After as a date (task 431d): only delay-seconds was read, so a provider that named the
// time as an HTTP-date held nothing and was asked again on the failed-sync backoff.
// ============================================================================

namespace {
/// @p unixSeconds as an IMF-fixdate, the form an HTTP server writes.
std::string ImfFixdate(uint64_t unixSeconds) {
    const std::time_t time = static_cast<std::time_t>(unixSeconds);
    std::tm utc{};
    gmtime_s(&utc, &time);
    char text[64] = {};
    std::strftime(text, sizeof(text), "%a, %d %b %Y %H:%M:%S GMT", &utc);
    return text;
}
}  // namespace

TEST(FeedRetryAfter, AnImfFixdateIsReadAsTheTimeItNames) {
    EXPECT_EQ(std::optional<uint64_t>(784111777), HttpResponse::ParseHttpDate("Sun, 06 Nov 1994 08:49:37 GMT"));
    EXPECT_EQ(std::optional<uint64_t>(1798761600), HttpResponse::ParseHttpDate("Fri, 01 Jan 2027 00:00:00 GMT"));
    EXPECT_EQ(std::optional<uint64_t>(1798761600), HttpResponse::ParseHttpDate(ImfFixdate(1798761600)))
        << ImfFixdate(1798761600);
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sunday, 06-Nov-94 08:49:37 GMT")) << "RFC 850 form";
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sun Nov  6 08:49:37 1994")) << "asctime form";
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sun, 31 Feb 2026 08:49:37 GMT")) << "no such day";
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sun, 06 Nov 1994 24:00:00 GMT"));
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("sun, 06 nov 1994 08:49:37 GMT")) << "day and month names are case-sensitive";
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sun, 06 Nov 1994 08:49:37 UTC"));
    EXPECT_EQ(std::nullopt, HttpResponse::ParseHttpDate("Sun, 06 Nov 1994 08:49:3x GMT"));
}

TEST(FeedRetryAfter, ARetryAfterGivenAsADateDefersTheFeedToIt) {
    const uint64_t until = Now() + 7200;
    auto http = std::make_shared<RetryAfterHttpClient>(503, ImfFixdate(until));
    auto mgr = StartedManager(http);
    ASSERT_TRUE(mgr);
    ASSERT_TRUE(mgr->AddFeed(Feodo(6 * 3600)));
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    const uint64_t next = mgr->GetFeedStats("feodotracker")->nextScheduledSync.load();
    EXPECT_GE(next, until) << "the feed is due before the date its provider named";
    EXPECT_LE(next, until + 2);
    EXPECT_FALSE(mgr->SyncFeed("feodotracker").success);
    EXPECT_EQ(1, http->requests.load()) << "a request went out before the date its provider named";
}

TEST(FeedRetryAfter, ADateThatHasPassedHoldsNothing) {
    HttpResponse response;
    response.statusCode = 503;
    response.headers["Retry-After"] = "Sun, 06 Nov 1994 08:49:37 GMT";
    EXPECT_EQ(std::optional<uint32_t>(0), response.GetRetryAfter());
    response.headers["Retry-After"] = ImfFixdate(Now() + 30 * 86400);
    EXPECT_EQ(std::optional<uint32_t>(HttpResponse::kMaxRetryAfterSeconds), response.GetRetryAfter())
        << "a date a month ahead held the feed for longer than a day";
}
