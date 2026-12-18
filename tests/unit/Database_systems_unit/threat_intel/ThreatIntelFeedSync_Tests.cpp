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
