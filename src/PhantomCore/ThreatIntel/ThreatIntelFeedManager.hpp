/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
/**
 * @file ThreatIntelFeedManager.hpp
 * @brief Enterprise-Grade Threat Intelligence Feed Management System
 *
 * High-performance feed management supporting multiple commercial and open-source
 * threat intelligence providers with automatic synchronization, rate limiting,
 * deduplication, and intelligent caching.
 *
 * Supported Feed Sources:
 * - Commercial: VirusTotal, enterprise-grade, Recorded Future, Mandiant, Shodan
 * - Open Source: AlienVault OTX, AbuseIPDB, MISP, ThreatFox, URLhaus, MalwareBazaar
 * - Government: CISA, MITRE ATT&CK, NIST NVD
 * - Custom: STIX/TAXII, CSV, JSON feeds
 *
 * Features:
 * - Concurrent feed synchronization with thread pool
 * - Automatic rate limiting per provider
 * - OAuth2/API key authentication
 * - Exponential backoff with jitter for retries
 * - Delta/incremental updates
 * - Feed health monitoring and alerting
 * - Deduplication across multiple feeds
 * - Priority-based scheduling
 * - Bandwidth throttling
 *
 * Performance Targets:
 * - Feed sync: 100K+ IOCs/second ingestion
 * - API response parsing: < 1ms per response
 * - Rate limit compliance: 100% accuracy
 * - Memory efficiency: Streaming parsing for large feeds
 *
 * @author ShadowStrike Security Team
 * @copyright 2024-2025 ShadowStrike Project
 * @version 1.0.0
 */

#pragma once

#include "ThreatIntelFormat.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <memory>
#include <optional>
#include <functional>
#include <chrono>
#include <atomic>
#include <mutex>
#include <shared_mutex>
#include <condition_variable>
#include <thread>
#include <future>
#include <queue>
#include <unordered_map>
#include <unordered_set>
#include <filesystem>
#include <variant>
#include <span>

namespace ShadowStrike {
namespace ThreatIntel {

// Forward declarations
class ThreatIntelDatabase;
class ThreatIntelStore;

// ============================================================================
// FEED CONFIGURATION ENUMERATIONS
// ============================================================================

/**
 * @brief Feed synchronization status
 */
enum class FeedSyncStatus : uint8_t {
    Unknown = 0,        ///< Status not determined
    Disabled = 1,       ///< Feed is disabled
    Idle = 2,           ///< Feed is idle, waiting for next sync
    Syncing = 3,        ///< Currently synchronizing
    Parsing = 4,        ///< Parsing received data
    Storing = 5,        ///< Storing parsed IOCs
    Error = 6,          ///< Feed in error state
    RateLimited = 7,    ///< Currently rate limited
    Paused = 8,         ///< Manually paused
    Initializing = 9    ///< Initial setup in progress
};

/**
 * @brief Convert FeedSyncStatus to string
 */
[[nodiscard]] constexpr const char* FeedStatusToString(FeedSyncStatus status) noexcept {
    switch (status) {
        case FeedSyncStatus::Unknown:       return "Unknown";
        case FeedSyncStatus::Disabled:      return "Disabled";
        case FeedSyncStatus::Idle:          return "Idle";
        case FeedSyncStatus::Syncing:       return "Syncing";
        case FeedSyncStatus::Parsing:       return "Parsing";
        case FeedSyncStatus::Storing:       return "Storing";
        case FeedSyncStatus::Error:         return "Error";
        case FeedSyncStatus::RateLimited:   return "Rate Limited";
        case FeedSyncStatus::Paused:        return "Paused";
        case FeedSyncStatus::Initializing:  return "Initializing";
        default:                        return "Unknown";
    }
}

/**
 * @brief Feed protocol/format type
 */
enum class FeedProtocol : uint8_t {
    REST_API = 0,       ///< Standard REST API (JSON/XML)
    STIX_TAXII = 1,     ///< STIX/TAXII 2.x protocol
    MISP_API = 2,       ///< MISP REST API
    CSV_HTTP = 3,       ///< CSV over HTTP
    JSON_HTTP = 4,      ///< JSON over HTTP
    RSS_ATOM = 5,       ///< RSS/Atom feed
    SYSLOG = 6,         ///< Syslog ingestion
    FILE_WATCH = 7,     ///< Local file monitoring
    WEBHOOK = 8,        ///< Incoming webhook
    CUSTOM = 9          ///< Custom protocol handler
};

/**
 * @brief Convert FeedProtocol to string
 */
[[nodiscard]] constexpr const char* FeedProtocolToString(FeedProtocol protocol) noexcept {
    switch (protocol) {
        case FeedProtocol::REST_API:    return "REST API";
        case FeedProtocol::STIX_TAXII:  return "STIX/TAXII";
        case FeedProtocol::MISP_API:    return "MISP API";
        case FeedProtocol::CSV_HTTP:    return "CSV over HTTP";
        case FeedProtocol::JSON_HTTP:   return "JSON over HTTP";
        case FeedProtocol::RSS_ATOM:    return "RSS/Atom";
        case FeedProtocol::SYSLOG:      return "Syslog";
        case FeedProtocol::FILE_WATCH:  return "File Watch";
        case FeedProtocol::WEBHOOK:     return "Webhook";
        case FeedProtocol::CUSTOM:      return "Custom";
        default:                        return "Unknown";
    }
}

/**
 * @brief Authentication method for feed access
 */
enum class AuthMethod : uint8_t {
    None = 0,           ///< No authentication required
    ApiKey = 1,         ///< API key in header/query
    BasicAuth = 2,      ///< HTTP Basic Authentication
    BearerToken = 3,    ///< OAuth2 Bearer Token
    OAuth2 = 4,         ///< Full OAuth2 flow
    Certificate = 5,    ///< Client certificate
    HMAC = 6,           ///< HMAC signature
    Custom = 7          ///< Custom authentication
};

/**
 * @brief Convert AuthMethod to string
 */
[[nodiscard]] constexpr const char* AuthMethodToString(AuthMethod method) noexcept {
    switch (method) {
        case AuthMethod::None:          return "None";
        case AuthMethod::ApiKey:        return "API Key";
        case AuthMethod::BasicAuth:     return "Basic Auth";
        case AuthMethod::BearerToken:   return "Bearer Token";
        case AuthMethod::OAuth2:        return "OAuth2";
        case AuthMethod::Certificate:   return "Certificate";
        case AuthMethod::HMAC:          return "HMAC";
        case AuthMethod::Custom:        return "Custom";
        default:                        return "Unknown";
    }
}

/**
 * @brief Feed priority level for scheduling
 */
enum class FeedPriority : uint8_t {
    Critical = 0,       ///< Highest priority (e.g., active threat)
    High = 1,           ///< High priority feeds
    Normal = 2,         ///< Default priority
    Low = 3,            ///< Low priority/bulk feeds
    Background = 4      ///< Background sync only
};

/**
 * @brief Sync trigger type
 */
enum class SyncTrigger : uint8_t {
    Scheduled = 0,      ///< Regular scheduled sync
    Manual = 1,         ///< User-initiated sync
    Webhook = 2,        ///< Triggered by webhook
    Alert = 3,          ///< Triggered by alert
    Startup = 4,        ///< Initial startup sync
    Recovery = 5        ///< Error recovery sync
};

// ============================================================================
// FEED CONFIGURATION STRUCTURES
// ============================================================================

/**
 * @brief Rate limiting configuration
 */
struct RateLimitConfig {
    /// Max requests in any minute; 0 = no limit. Enforced as requestsPerHour is (task 431a).
    uint32_t requestsPerMinute = 60;
    /// Max requests in any hour; 0 = no limit. Enforced with requestsPerMinute and
    /// requestsPerDay by the feed's FeedRequestWindow: each request is counted as it is handed
    /// to a transport (one that never connected is taken back), and a sync whose request any
    /// of them has no room for sends nothing, ends RateLimited and is scheduled for when the
    /// window frees. The window is kept with the feed's sync history, so a restart does not
    /// reset it (task 413b).
    uint32_t requestsPerHour = 1000;
    /// Max requests in any 24 hours; 0 = no limit. Enforced as requestsPerHour is.
    uint32_t requestsPerDay = 10000;
    /// Least time between two requests of the feed (ms), waited out before the second. At
    /// most kMaxMinIntervalMs (ThreatFeedConfig::Validate), so the wait holds a worker for a
    /// minute at most and is never cut short (task 431c); a longer spacing is a quota above.
    uint32_t minIntervalMs = 100;
    static constexpr uint32_t kMaxMinIntervalMs = 60 * 1000;
    
    // Runtime state (not persisted). The minute, hour and day counts are the feed's
    // FeedRequestWindow and a provider's Retry-After is its FeedContext::retryAfterUntilMs,
    // which a new configuration does not reset. The Retry-After holds every feed: no
    // configuration may ignore it.
    mutable std::atomic<uint64_t> lastRequestTime{0};
    
    // Default constructor
    RateLimitConfig() = default;
    
    // Copy constructor - copies config but resets runtime state
    RateLimitConfig(const RateLimitConfig& other) noexcept
        : requestsPerMinute(other.requestsPerMinute)
        , requestsPerHour(other.requestsPerHour)
        , requestsPerDay(other.requestsPerDay)
        , minIntervalMs(other.minIntervalMs)
        , lastRequestTime(0) {}
    
    // Copy assignment - copies config but resets runtime state
    RateLimitConfig& operator=(const RateLimitConfig& other) noexcept {
        if (this != &other) {
            requestsPerMinute = other.requestsPerMinute;
            requestsPerHour = other.requestsPerHour;
            requestsPerDay = other.requestsPerDay;
            minIntervalMs = other.minIntervalMs;
            lastRequestTime.store(0, std::memory_order_relaxed);
        }
        return *this;
    }
    
    // Move constructor
    RateLimitConfig(RateLimitConfig&& other) noexcept
        : requestsPerMinute(other.requestsPerMinute)
        , requestsPerHour(other.requestsPerHour)
        , requestsPerDay(other.requestsPerDay)
        , minIntervalMs(other.minIntervalMs)
        , lastRequestTime(other.lastRequestTime.load(std::memory_order_relaxed)) {}
    
    // Move assignment
    RateLimitConfig& operator=(RateLimitConfig&& other) noexcept {
        if (this != &other) {
            requestsPerMinute = other.requestsPerMinute;
            requestsPerHour = other.requestsPerHour;
            requestsPerDay = other.requestsPerDay;
            minIntervalMs = other.minIntervalMs;
            lastRequestTime.store(other.lastRequestTime.load(std::memory_order_relaxed), std::memory_order_relaxed);
        }
        return *this;
    }
};

/**
 * @brief The requests one feed sent in the last 24 hours, held against its
 *        RateLimitConfig::requestsPerMinute, requestsPerHour and requestsPerDay (tasks 413b,
 *        431a).
 *
 * The window slides: a request is refused while the minute, the hour or the 24 hours before
 * it already hold the limit, so every such span holds at most the limit, whatever hour a
 * provider starts its own day at. Counters reset at a fixed boundary would let twice the
 * limit through across it, and a token bucket its burst on top of its rate. Only the newest
 * max(requestsPerMinute, requestsPerHour, requestsPerDay) times can decide, so no more are
 * kept. Times are milliseconds since the Unix epoch and are passed in: the window reads no
 * clock. Thread-safe.
 */
class FeedRequestWindow {
public:
    static constexpr uint64_t kMinuteMs = 60ULL * 1000;
    static constexpr uint64_t kHourMs = 60 * kMinuteMs;
    static constexpr uint64_t kDayMs = 24 * kHourMs;

    /// @brief 0 when a request at @p nowMs leaves at most @p limit requests in the @p spanMs
    ///        (up to kDayMs) before it, or @p limit is 0 (no limit); otherwise the time it would.
    [[nodiscard]] uint64_t FullUntil(uint64_t nowMs, uint64_t spanMs, uint32_t limit);

    /// @brief Count a request sent at @p nowMs, keeping the newest @p keep times.
    void Record(uint64_t nowMs, uint32_t keep);

    /// @brief Take back the request Record counted at @p sentAtMs, one that provably never
    ///        reached the provider.
    void Forget(uint64_t sentAtMs);

    /// @brief The times that still count at @p nowMs, oldest first.
    [[nodiscard]] std::vector<uint64_t> Snapshot(uint64_t nowMs);

    /// @brief Add the times an earlier run recorded (any order), keeping the newest @p keep.
    void Restore(std::span<const uint64_t> sentMs, uint64_t nowMs, uint32_t keep);

    /// @brief @p sentMs as they count at @p nowMs, oldest first: a time a day old is dropped,
    ///        and a time later than @p nowMs is taken as @p nowMs.
    [[nodiscard]] static std::vector<uint64_t> Settled(std::vector<uint64_t> sentMs, uint64_t nowMs);

private:
    /// Drops all but the newest @p keep times. Caller holds m_mutex.
    void KeepNewest(uint32_t keep);

    std::mutex m_mutex;
    std::vector<uint64_t> m_sentMs;  ///< Oldest first; guarded by m_mutex
};

/**
 * @brief Retry/backoff configuration
 */
struct RetryConfig {
    uint32_t maxRetries = 5;                ///< Maximum retry attempts
    uint32_t initialDelayMs = 1000;         ///< Initial retry delay (ms)
    uint32_t maxDelayMs = 300000;           ///< Maximum retry delay (5 min)
    double backoffMultiplier = 2.0;         ///< Exponential backoff factor
    double jitterFactor = 0.25;             ///< Random jitter factor (0-1)
    bool retryOnTimeout = true;             ///< Retry on timeout errors
    bool retryOnServerError = true;         ///< Retry on 5xx errors
    bool retryOnRateLimit = true;           ///< Retry after rate limit
    
    /// @brief Calculate delay for given attempt with jitter
    [[nodiscard]] uint32_t CalculateDelay(uint32_t attempt) const noexcept;
};

/**
 * @brief Authentication credentials (encrypted at rest)
 */
struct AuthCredentials {
    AuthMethod method = AuthMethod::None;
    
    // API Key authentication
    std::string apiKey;
    std::string apiKeyHeader = "X-Api-Key";  ///< Header name for API key
    bool apiKeyInQuery = false;              ///< Put API key in query string
    std::string apiKeyQueryParam = "apikey"; ///< Query parameter name
    
    // Basic authentication
    std::string username;
    std::string password;
    
    // OAuth2 configuration
    std::string clientId;
    std::string clientSecret;
    std::string tokenUrl;
    std::string scope;
    std::string accessToken;                 ///< Current access token
    uint64_t tokenExpiry = 0;               ///< Token expiration timestamp
    std::string refreshToken;               ///< OAuth2 refresh token
    
    // Certificate authentication
    std::string certPath;
    std::string keyPath;
    std::string keyPassword;
    
    // HMAC authentication
    std::string hmacSecret;
    std::string hmacAlgorithm = "SHA256";
    
    /// @brief Check if credentials are configured
    [[nodiscard]] bool IsConfigured() const noexcept;
    
    /// @brief Check if token needs refresh
    [[nodiscard]] bool NeedsTokenRefresh() const noexcept;
    
    /// @brief Clear sensitive data
    void Clear() noexcept;
};

/**
 * @brief Feed endpoint configuration
 */
struct FeedEndpoint {
    std::string baseUrl;                    ///< Base URL for the feed
    std::string path;                       ///< API path/endpoint
    std::string method = "GET";             ///< HTTP method
    std::unordered_map<std::string, std::string> headers;  ///< Additional headers
    std::unordered_map<std::string, std::string> queryParams; ///< Query parameters
    std::string requestBody;                ///< Request body template (for POST)
    std::string contentType = "application/json";
    bool pathContainsCredentials = false;    ///< True if path embeds API key (redact from logs)
    
    /// @brief Get full URL with parameters
    [[nodiscard]] std::string GetFullUrl() const;
    
    /// @brief Get URL safe for logging (credentials redacted if pathContainsCredentials)
    [[nodiscard]] std::string GetSafeLogUrl() const;
    
    /// @brief Build URL with pagination
    [[nodiscard]] std::string GetPaginatedUrl(uint64_t offset, uint32_t limit) const;
};

/**
 * @brief Parser configuration for feed responses
 */
struct ParserConfig {
    std::string iocPath;                    ///< JSON path to IOC array (e.g., "$.data.indicators")
    std::string valuePath;                  ///< Path to IOC value field
    std::string typePath;                   ///< Path to IOC type field
    std::string confidencePath;             ///< Path to confidence score
    std::string reputationPath;             ///< Path to reputation/severity
    std::string categoryPath;               ///< Path to threat category
    std::string firstSeenPath;              ///< Path to first seen timestamp
    std::string lastSeenPath;               ///< Path to last seen timestamp
    std::string descriptionPath;            ///< Path to description
    std::string tagsPath;                   ///< Path to tags array
    
    // Pagination support
    std::string nextPagePath;               ///< Path to next page URL/token
    std::string totalCountPath;             ///< Path to total count
    std::string hasMorePath;                ///< Path to "has more" boolean
    
    // Type mapping
    std::unordered_map<std::string, IOCType> typeMapping;  ///< Source type -> IOCType
    
    // Value transformation
    bool lowercaseValues = false;           ///< Convert values to lowercase
    bool trimWhitespace = true;             ///< Trim whitespace from values
    bool skipInvalid = true;                ///< Skip invalid entries
    
    // CSV-specific
    char csvDelimiter = ',';
    char csvQuote = '"';
    bool csvHasHeader = true;
    int csvValueColumn = 0;
    int csvTypeColumn = -1;

    /// Stores the text of a string-valued indicator (Domain, URL, Email) and sets the entry's
    /// string reference to it; false rejects the value. Set by the feed manager for one sync,
    /// never part of a persisted feed configuration. Without it a parser leaves the reference
    /// empty and the feed manager drops the entry, because a reference that names no text
    /// matches the wrong indicators (task 345).
    std::function<bool(IOCType type, std::string_view value, IOCEntry& entry)> storeIndicatorText;
};

/**
 * @brief Complete feed configuration
 */
struct ThreatFeedConfig {
    /// @brief Unique feed identifier
    std::string feedId;
    
    /// @brief Human-readable feed name
    std::string name;
    
    /// @brief Feed description
    std::string description;
    
    /// @brief Associated threat intel source
    ThreatIntelSource source = ThreatIntelSource::CustomFeed;
    
    /// @brief Feed protocol type
    FeedProtocol protocol = FeedProtocol::REST_API;
    
    /// @brief Feed priority
    FeedPriority priority = FeedPriority::Normal;
    
    /// @brief Whether feed is enabled
    bool enabled = true;
    
    /// @brief Endpoint configuration
    FeedEndpoint endpoint;
    
    /// @brief Authentication credentials
    AuthCredentials auth;
    
    /// @brief Rate limiting configuration
    RateLimitConfig rateLimit;
    
    /// @brief Retry configuration
    RetryConfig retry;
    
    /// @brief Parser configuration
    ParserConfig parser;
    
    /// @brief Sync interval in seconds (0 = manual only)
    uint32_t syncIntervalSeconds = 3600;    ///< Default: 1 hour
    
    /// @brief Minimum sync interval (prevents too-frequent syncs)
    uint32_t minSyncIntervalSeconds = 60;   ///< Default: 1 minute
    
    /// @brief Maximum IOCs to fetch per sync
    uint32_t maxIOCsPerSync = 100000;
    
    /// @brief Connection timeout in milliseconds
    uint32_t connectionTimeoutMs = 30000;
    
    /// @brief Read timeout in milliseconds
    uint32_t readTimeoutMs = 60000;
    
    /// @brief Whether to use delta/incremental updates
    bool deltaUpdates = true;
    
    /// @brief Whether to verify SSL certificates
    bool verifySsl = true;
    
    /// @brief Proxy configuration (empty = no proxy)
    std::string proxyUrl;
    
    /// @brief User agent string
    std::string userAgent = "ShadowStrike-ThreatIntel/1.0";
    
    /// @brief Default TTL for IOCs from this feed (seconds)
    uint32_t defaultTtlSeconds = 86400;     ///< Default: 24 hours
    
    /// @brief Default confidence level for IOCs from this feed
    ConfidenceLevel defaultConfidence = ConfidenceLevel::Medium;
    
    /// @brief Default reputation for IOCs from this feed
    ReputationLevel defaultReputation = ReputationLevel::Suspicious;
    
    /// @brief IOC types to fetch (empty = all)
    std::vector<IOCType> allowedTypes;
    
    /// @brief Tags to apply to all IOCs from this feed
    std::vector<std::string> defaultTags;
    
    /// @brief Created timestamp
    uint64_t createdTime = 0;
    
    /// @brief Last modified timestamp
    uint64_t modifiedTime = 0;
    
    /// @brief Validate configuration
    [[nodiscard]] bool Validate(std::string* errorMsg = nullptr) const;
    
    /// @brief Create default config for known source
    [[nodiscard]] static ThreatFeedConfig CreateDefault(ThreatIntelSource source);
    
    /// @brief Create AlienVault OTX feed config
    [[nodiscard]] static ThreatFeedConfig CreateAlienVaultOTX(const std::string& apiKey);
    
    /// @brief Create AbuseIPDB feed config
    [[nodiscard]] static ThreatFeedConfig CreateAbuseIPDB(const std::string& apiKey);
    
    /// @brief Create URLhaus feed config.
    /// @param authKey abuse.ch Auth-Key. abuse.ch retired the key-free download path
    ///        (it answers 410 Gone); the export URL now carries the key. A key that is
    ///        not plain letters and digits yields a disabled config with no path.
    [[nodiscard]] static ThreatFeedConfig CreateURLhaus(const std::string& authKey);

    /// @brief True when @p key is 1-128 ASCII letters or digits, safe to place in a URL path.
    [[nodiscard]] static bool IsUrlPathSafeKey(std::string_view key) noexcept;
    
    /// @brief Create MalwareBazaar feed config
    [[nodiscard]] static ThreatFeedConfig CreateMalwareBazaar(const std::string& authKey = "");
    
    /// @brief Create ThreatFox feed config
    [[nodiscard]] static ThreatFeedConfig CreateThreatFox(const std::string& apiKey = "");
    
    /// @brief Create Feodo Tracker feed config (C2 botnet IPs, no auth)
    [[nodiscard]] static ThreatFeedConfig CreateFeodoTracker();
    
    /// @brief Create Emerging Threats Open feed config (IP reputation, no auth)
    [[nodiscard]] static ThreatFeedConfig CreateETOpen();
    
    /// @brief Create the Botvrij.eu OSINT feed config: SHA-256 file hashes, no auth.
    /// Botvrij.eu's terms forbid reselling its data, on its own or as part of a larger
    /// package: only a product that is given away may register it (task 398).
    [[nodiscard]] static ThreatFeedConfig CreateBotvrij();
    
    /// @brief Create MISP feed config
    [[nodiscard]] static ThreatFeedConfig CreateMISP(const std::string& baseUrl, const std::string& apiKey);
    
    /// @brief Create generic STIX/TAXII feed config
    [[nodiscard]] static ThreatFeedConfig CreateSTIXTAXII(
        const std::string& discoveryUrl,
        const std::string& apiRoot,
        const std::string& collectionId
    );
    
    /// @brief Create generic CSV feed config
    [[nodiscard]] static ThreatFeedConfig CreateCSVFeed(
        const std::string& url,
        int valueColumn,
        IOCType iocType
    );
};

// ============================================================================
// FEED STATISTICS & MONITORING
// ============================================================================

/**
 * @brief Statistics for a single feed
 */
struct FeedStats {
    /// @brief Current status
    std::atomic<FeedSyncStatus> status{FeedSyncStatus::Unknown};
    
    /// @brief Last successful sync timestamp
    std::atomic<uint64_t> lastSuccessfulSync{0};
    
    /// @brief Last sync attempt timestamp
    std::atomic<uint64_t> lastSyncAttempt{0};
    
    /// @brief Last error timestamp
    std::atomic<uint64_t> lastErrorTime{0};
    
    /// @brief Last error message
    std::string lastErrorMessage;
    mutable std::mutex errorMutex;
    
    /// @brief Total successful syncs
    std::atomic<uint64_t> totalSuccessfulSyncs{0};
    
    /// @brief Total failed syncs
    std::atomic<uint64_t> totalFailedSyncs{0};
    
    /// @brief Total IOCs fetched all-time
    std::atomic<uint64_t> totalIOCsFetched{0};
    
    /// @brief IOCs fetched in last sync
    std::atomic<uint64_t> lastSyncIOCCount{0};
    
    /// @brief New IOCs in last sync (not duplicates)
    std::atomic<uint64_t> lastSyncNewIOCs{0};
    
    /// @brief Updated IOCs in last sync
    std::atomic<uint64_t> lastSyncUpdatedIOCs{0};
    
    /// @brief Total bytes downloaded
    std::atomic<uint64_t> totalBytesDownloaded{0};
    
    /// @brief Last sync duration in milliseconds
    std::atomic<uint64_t> lastSyncDurationMs{0};
    
    /// @brief Average sync duration in milliseconds
    std::atomic<uint64_t> avgSyncDurationMs{0};
    
    /// @brief Current consecutive error count
    std::atomic<uint32_t> consecutiveErrors{0};
    
    /// @brief Current retry attempt
    std::atomic<uint32_t> currentRetryAttempt{0};
    
    /// @brief Next scheduled sync timestamp
    std::atomic<uint64_t> nextScheduledSync{0};
    
    /// @brief Sync progress (0-100)
    std::atomic<uint8_t> syncProgress{0};
    
    /// @brief Current sync phase description
    std::string currentPhase;
    mutable std::mutex phaseMutex;
    
    // Default constructor
    FeedStats() = default;
    
    // Copy constructor - copies atomics and strings
    FeedStats(const FeedStats& other)
        : status(other.status.load(std::memory_order_relaxed))
        , lastSuccessfulSync(other.lastSuccessfulSync.load(std::memory_order_relaxed))
        , lastSyncAttempt(other.lastSyncAttempt.load(std::memory_order_relaxed))
        , lastErrorTime(other.lastErrorTime.load(std::memory_order_relaxed))
        , totalSuccessfulSyncs(other.totalSuccessfulSyncs.load(std::memory_order_relaxed))
        , totalFailedSyncs(other.totalFailedSyncs.load(std::memory_order_relaxed))
        , totalIOCsFetched(other.totalIOCsFetched.load(std::memory_order_relaxed))
        , lastSyncIOCCount(other.lastSyncIOCCount.load(std::memory_order_relaxed))
        , lastSyncNewIOCs(other.lastSyncNewIOCs.load(std::memory_order_relaxed))
        , lastSyncUpdatedIOCs(other.lastSyncUpdatedIOCs.load(std::memory_order_relaxed))
        , totalBytesDownloaded(other.totalBytesDownloaded.load(std::memory_order_relaxed))
        , lastSyncDurationMs(other.lastSyncDurationMs.load(std::memory_order_relaxed))
        , avgSyncDurationMs(other.avgSyncDurationMs.load(std::memory_order_relaxed))
        , consecutiveErrors(other.consecutiveErrors.load(std::memory_order_relaxed))
        , currentRetryAttempt(other.currentRetryAttempt.load(std::memory_order_relaxed))
        , nextScheduledSync(other.nextScheduledSync.load(std::memory_order_relaxed))
        , syncProgress(other.syncProgress.load(std::memory_order_relaxed)) {
        std::lock_guard<std::mutex> lock1(other.errorMutex);
        lastErrorMessage = other.lastErrorMessage;
        std::lock_guard<std::mutex> lock2(other.phaseMutex);
        currentPhase = other.currentPhase;
    }
    
    // Copy assignment
    FeedStats& operator=(const FeedStats& other) {
        if (this != &other) {
            status.store(other.status.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSuccessfulSync.store(other.lastSuccessfulSync.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncAttempt.store(other.lastSyncAttempt.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastErrorTime.store(other.lastErrorTime.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalSuccessfulSyncs.store(other.totalSuccessfulSyncs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalFailedSyncs.store(other.totalFailedSyncs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalIOCsFetched.store(other.totalIOCsFetched.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncIOCCount.store(other.lastSyncIOCCount.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncNewIOCs.store(other.lastSyncNewIOCs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncUpdatedIOCs.store(other.lastSyncUpdatedIOCs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalBytesDownloaded.store(other.totalBytesDownloaded.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncDurationMs.store(other.lastSyncDurationMs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            avgSyncDurationMs.store(other.avgSyncDurationMs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            consecutiveErrors.store(other.consecutiveErrors.load(std::memory_order_relaxed), std::memory_order_relaxed);
            currentRetryAttempt.store(other.currentRetryAttempt.load(std::memory_order_relaxed), std::memory_order_relaxed);
            nextScheduledSync.store(other.nextScheduledSync.load(std::memory_order_relaxed), std::memory_order_relaxed);
            syncProgress.store(other.syncProgress.load(std::memory_order_relaxed), std::memory_order_relaxed);
            // Deadlock-free paired lock acquisition: scoped_lock uses std::lock
            // internally to avoid AB/BA lock-order inversion when two threads
            // perform `a = b` and `b = a` concurrently.
            {
                std::scoped_lock lk(other.errorMutex, errorMutex);
                lastErrorMessage = other.lastErrorMessage;
            }
            {
                std::scoped_lock lk(other.phaseMutex, phaseMutex);
                currentPhase = other.currentPhase;
            }
        }
        return *this;
    }
    
    // Move constructor
    // Not noexcept: we must hold `other`'s mutexes while moving its string
    // members, because GetFeedStats()/callers may race with SetLastError().
    // Moving a std::string read by another thread is UB without a lock.
    FeedStats(FeedStats&& other)
        : status(other.status.load(std::memory_order_relaxed))
        , lastSuccessfulSync(other.lastSuccessfulSync.load(std::memory_order_relaxed))
        , lastSyncAttempt(other.lastSyncAttempt.load(std::memory_order_relaxed))
        , lastErrorTime(other.lastErrorTime.load(std::memory_order_relaxed))
        , totalSuccessfulSyncs(other.totalSuccessfulSyncs.load(std::memory_order_relaxed))
        , totalFailedSyncs(other.totalFailedSyncs.load(std::memory_order_relaxed))
        , totalIOCsFetched(other.totalIOCsFetched.load(std::memory_order_relaxed))
        , lastSyncIOCCount(other.lastSyncIOCCount.load(std::memory_order_relaxed))
        , lastSyncNewIOCs(other.lastSyncNewIOCs.load(std::memory_order_relaxed))
        , lastSyncUpdatedIOCs(other.lastSyncUpdatedIOCs.load(std::memory_order_relaxed))
        , totalBytesDownloaded(other.totalBytesDownloaded.load(std::memory_order_relaxed))
        , lastSyncDurationMs(other.lastSyncDurationMs.load(std::memory_order_relaxed))
        , avgSyncDurationMs(other.avgSyncDurationMs.load(std::memory_order_relaxed))
        , consecutiveErrors(other.consecutiveErrors.load(std::memory_order_relaxed))
        , currentRetryAttempt(other.currentRetryAttempt.load(std::memory_order_relaxed))
        , nextScheduledSync(other.nextScheduledSync.load(std::memory_order_relaxed))
        , syncProgress(other.syncProgress.load(std::memory_order_relaxed)) {
        {
            std::lock_guard<std::mutex> lk(other.errorMutex);
            lastErrorMessage = std::move(other.lastErrorMessage);
        }
        {
            std::lock_guard<std::mutex> lk(other.phaseMutex);
            currentPhase = std::move(other.currentPhase);
        }
    }
    
    // Move assignment
    // Not noexcept: see move constructor rationale.
    FeedStats& operator=(FeedStats&& other) {
        if (this != &other) {
            status.store(other.status.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSuccessfulSync.store(other.lastSuccessfulSync.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncAttempt.store(other.lastSyncAttempt.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastErrorTime.store(other.lastErrorTime.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalSuccessfulSyncs.store(other.totalSuccessfulSyncs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalFailedSyncs.store(other.totalFailedSyncs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalIOCsFetched.store(other.totalIOCsFetched.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncIOCCount.store(other.lastSyncIOCCount.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncNewIOCs.store(other.lastSyncNewIOCs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncUpdatedIOCs.store(other.lastSyncUpdatedIOCs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            totalBytesDownloaded.store(other.totalBytesDownloaded.load(std::memory_order_relaxed), std::memory_order_relaxed);
            lastSyncDurationMs.store(other.lastSyncDurationMs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            avgSyncDurationMs.store(other.avgSyncDurationMs.load(std::memory_order_relaxed), std::memory_order_relaxed);
            consecutiveErrors.store(other.consecutiveErrors.load(std::memory_order_relaxed), std::memory_order_relaxed);
            currentRetryAttempt.store(other.currentRetryAttempt.load(std::memory_order_relaxed), std::memory_order_relaxed);
            nextScheduledSync.store(other.nextScheduledSync.load(std::memory_order_relaxed), std::memory_order_relaxed);
            syncProgress.store(other.syncProgress.load(std::memory_order_relaxed), std::memory_order_relaxed);
            {
                std::scoped_lock lk(other.errorMutex, errorMutex);
                lastErrorMessage = std::move(other.lastErrorMessage);
            }
            {
                std::scoped_lock lk(other.phaseMutex, phaseMutex);
                currentPhase = std::move(other.currentPhase);
            }
        }
        return *this;
    }
    
    /// @brief Get error message thread-safely
    [[nodiscard]] std::string GetLastError() const;
    
    /// @brief Set error message thread-safely
    void SetLastError(const std::string& error);
    
    /// @brief Get current phase thread-safely
    [[nodiscard]] std::string GetCurrentPhase() const;
    
    /// @brief Set current phase thread-safely
    void SetCurrentPhase(const std::string& phase);
    
    /// @brief Calculate success rate
    [[nodiscard]] double GetSuccessRate() const noexcept;
    
    /// @brief Check if feed is healthy
    [[nodiscard]] bool IsHealthy() const noexcept;
    
    /// @brief Reset statistics
    void Reset() noexcept;
};

/**
 * @brief Aggregated statistics for all feeds
 */
struct FeedManagerStats {
    /// @brief Total configured feeds
    std::atomic<uint32_t> totalFeeds{0};
    
    /// @brief Currently enabled feeds
    std::atomic<uint32_t> enabledFeeds{0};
    
    /// @brief Currently syncing feeds
    std::atomic<uint32_t> syncingFeeds{0};
    
    /// @brief Feeds in error state
    std::atomic<uint32_t> errorFeeds{0};
    
    /// @brief Total syncs completed
    std::atomic<uint64_t> totalSyncsCompleted{0};
    
    /// @brief Total IOCs fetched across all feeds
    std::atomic<uint64_t> totalIOCsFetched{0};
    
    /// @brief Total bytes downloaded across all feeds
    std::atomic<uint64_t> totalBytesDownloaded{0};
    
    /// @brief Uptime in seconds
    std::atomic<uint64_t> uptimeSeconds{0};
    
    /// @brief Start timestamp
    uint64_t startTime = 0;
};

// ============================================================================
// SYNC RESULT & EVENTS
// ============================================================================

/**
 * @brief Result of a feed synchronization
 */
struct SyncResult {
    bool success = false;
    std::string feedId;
    SyncTrigger trigger = SyncTrigger::Scheduled;
    
    // Timing
    uint64_t startTime = 0;
    uint64_t endTime = 0;
    uint64_t durationMs = 0;
    
    // Counts
    uint64_t totalFetched = 0;
    uint64_t newIOCs = 0;
    uint64_t updatedIOCs = 0;
    uint64_t duplicateIOCs = 0;
    uint64_t invalidIOCs = 0;
    uint64_t expiredIOCs = 0;
    
    // Network stats
    uint64_t bytesDownloaded = 0;
    uint32_t httpRequests = 0;
    uint32_t httpErrors = 0;
    
    // Error info
    std::string errorCode;
    std::string errorMessage;
    uint32_t retryAttempts = 0;
    
    // Pagination info
    bool hasMore = false;
    std::string nextPageToken;
    
    /// @brief Check if sync was successful
    [[nodiscard]] bool IsSuccess() const noexcept { return success; }
    
    /// @brief Get IOCs per second rate
    [[nodiscard]] double GetIOCsPerSecond() const noexcept;
};

/**
 * @brief Progress information for sync operations
 * 
 * Used by progress callbacks to report detailed status during
 * long-running sync operations (fetch, parse, store).
 */
struct SyncProgress {
    std::string feedId;             ///< Feed identifier
    std::string phase;              ///< Current phase (Fetching, Parsing, Storing, Complete)
    
    size_t totalItems = 0;          ///< Total items to process
    size_t processedItems = 0;      ///< Items processed so far
    uint32_t percentComplete = 0;   ///< Progress percentage (0-100)
    
    uint64_t newItems = 0;          ///< New items added
    uint64_t updatedItems = 0;      ///< Existing items updated
    uint64_t skippedItems = 0;      ///< Items skipped (invalid/filtered)
    
    uint64_t bytesDownloaded = 0;   ///< Bytes downloaded so far
    uint64_t estimatedTimeMs = 0;   ///< Estimated time remaining (ms)
};

/**
 * @brief Result of bulk IOC add operation
 * 
 * Returned by ThreatIntelStore::BulkAddIOCsWithStats to provide
 * accurate statistics without heuristics.
 */
struct BulkAddResult {
    size_t totalProcessed = 0;      ///< Total entries processed
    size_t newEntries = 0;          ///< New unique entries added
    size_t updatedEntries = 0;      ///< Existing entries updated
    size_t skippedEntries = 0;      ///< Entries skipped (filtered/invalid)
    size_t errorCount = 0;          ///< Entries that failed to add
    
    /// @brief Total successful (new + updated)
    [[nodiscard]] size_t GetSuccessCount() const noexcept {
        return newEntries + updatedEntries;
    }
};

/**
 * @brief Feed event type for notifications
 */
enum class FeedEventType : uint8_t {
    SyncStarted = 0,
    SyncCompleted = 1,
    SyncFailed = 2,
    SyncProgress = 3,
    RateLimited = 4,
    ErrorRecovered = 5,
    FeedEnabled = 6,
    FeedDisabled = 7,
    FeedAdded = 8,
    FeedRemoved = 9,
    FeedConfigChanged = 10,
    AuthRefreshed = 11,
    HealthWarning = 12
};

/**
 * @brief Feed event notification
 */
struct FeedEvent {
    FeedEventType type;
    std::string feedId;
    uint64_t timestamp;
    std::string message;
    std::optional<SyncResult> syncResult;
    
    /// @brief Create event
    static FeedEvent Create(FeedEventType type, const std::string& feedId, const std::string& msg = "");
};

// ============================================================================
// CALLBACK TYPES
// ============================================================================

/**
 * @brief Sync progress callback for detailed progress reporting
 * @param progress SyncProgress struct with detailed progress info
 * @return true to continue, false to cancel
 * 
 * The callback receives comprehensive progress information including:
 * - Feed ID and current phase (Fetching, Parsing, Storing)
 * - Total and processed item counts
 * - New/updated/skipped item counts
 * - Estimated time remaining
 * 
 * Return false from the callback to request cancellation.
 */
using SyncProgressCallback = std::function<bool(const SyncProgress& progress)>;

/// @brief Legacy sync progress callback (simple version)
using LegacySyncProgressCallback = std::function<bool(
    const std::string& feedId,
    uint64_t processed,
    uint64_t total,
    const std::string& phase
)>;

/// @brief Sync completion callback
using SyncCompletionCallback = std::function<void(const SyncResult& result)>;

/// @brief Feed event callback
using FeedEventCallback = std::function<void(const FeedEvent& event)>;

/// @brief IOC received callback (for streaming)
using IOCReceivedCallback = std::function<bool(const IOCEntry& entry)>;

/// @brief Authentication refresh callback
using AuthRefreshCallback = std::function<bool(AuthCredentials& credentials)>;

// ============================================================================
// FEED PARSER INTERFACE
// ============================================================================

/**
 * @brief Abstract interface for feed parsers
 */
class IFeedParser {
public:
    virtual ~IFeedParser() = default;
    
    /// @brief Parse feed response and extract IOCs
    [[nodiscard]] virtual bool Parse(
        std::span<const uint8_t> data,
        std::vector<IOCEntry>& outEntries,
        const ParserConfig& config
    ) = 0;
    
    /// @brief Parse streaming response
    [[nodiscard]] virtual bool ParseStreaming(
        std::span<const uint8_t> data,
        IOCReceivedCallback callback,
        const ParserConfig& config
    ) = 0;
    
    /// @brief Get pagination info from response
    [[nodiscard]] virtual std::optional<std::string> GetNextPageToken(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) = 0;
    
    /// @brief Get total count from response
    [[nodiscard]] virtual std::optional<uint64_t> GetTotalCount(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) = 0;
    
    /// @brief Get last error
    [[nodiscard]] virtual std::string GetLastError() const = 0;
};

/**
 * @brief JSON feed parser implementation
 */
class JsonFeedParser : public IFeedParser {
public:
    JsonFeedParser() = default;
    ~JsonFeedParser() override = default;
    
    [[nodiscard]] bool Parse(
        std::span<const uint8_t> data,
        std::vector<IOCEntry>& outEntries,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] bool ParseStreaming(
        std::span<const uint8_t> data,
        IOCReceivedCallback callback,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<std::string> GetNextPageToken(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<uint64_t> GetTotalCount(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::string GetLastError() const override { return m_lastError; }
    
private:
    std::string m_lastError;
    
    /// @brief Parse IOC entry from JSON object
    [[nodiscard]] bool ParseIOCEntry(
        const void* jsonObject,
        IOCEntry& entry,
        const ParserConfig& config
    );
    
    /// @brief Extract value at JSON path
    [[nodiscard]] std::optional<std::string> ExtractJsonPath(
        const void* root,
        const std::string& path
    );
};

/**
 * @brief CSV feed parser implementation
 */
class CsvFeedParser : public IFeedParser {
public:
    CsvFeedParser() = default;
    ~CsvFeedParser() override = default;
    
    [[nodiscard]] bool Parse(
        std::span<const uint8_t> data,
        std::vector<IOCEntry>& outEntries,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] bool ParseStreaming(
        std::span<const uint8_t> data,
        IOCReceivedCallback callback,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<std::string> GetNextPageToken(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<uint64_t> GetTotalCount(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::string GetLastError() const override { return m_lastError; }
    
private:
    std::string m_lastError;
    
    /// @brief Parse single CSV line
    [[nodiscard]] std::vector<std::string> ParseLine(
        std::string_view line,
        char delimiter,
        char quote
    );
};

/**
 * @brief STIX 2.1 feed parser implementation
 */
class StixFeedParser : public IFeedParser {
public:
    StixFeedParser() = default;
    ~StixFeedParser() override = default;
    
    [[nodiscard]] bool Parse(
        std::span<const uint8_t> data,
        std::vector<IOCEntry>& outEntries,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] bool ParseStreaming(
        std::span<const uint8_t> data,
        IOCReceivedCallback callback,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<std::string> GetNextPageToken(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::optional<uint64_t> GetTotalCount(
        std::span<const uint8_t> data,
        const ParserConfig& config
    ) override;
    
    [[nodiscard]] std::string GetLastError() const override { return m_lastError; }
    
private:
    std::string m_lastError;
    
    /// @brief Parse STIX indicator pattern
    [[nodiscard]] bool ParseSTIXPattern(
        const std::string& pattern,
        IOCEntry& entry,
        const ParserConfig& config
    );
    
    /// @brief Map STIX type to IOCType
    [[nodiscard]] std::optional<IOCType> MapSTIXTypeToIOCType(const std::string& stixType);
};

// ============================================================================
// HTTP CLIENT INTERFACE
// ============================================================================

/**
 * @brief HTTP response structure
 */
struct HttpResponse {
    int statusCode = 0;
    std::string statusMessage;
    std::unordered_map<std::string, std::string> headers;
    std::vector<uint8_t> body;
    std::string error;
    uint64_t downloadTimeMs = 0;
    uint64_t contentLength = 0;
    
    /// @brief Check if response is successful (2xx)
    [[nodiscard]] bool IsSuccess() const noexcept {
        return statusCode >= 200 && statusCode < 300;
    }
    
    /// @brief Check if rate limited (429)
    [[nodiscard]] bool IsRateLimited() const noexcept {
        return statusCode == 429;
    }
    
    /// @brief Check if server error (5xx)
    [[nodiscard]] bool IsServerError() const noexcept {
        return statusCode >= 500 && statusCode < 600;
    }
    
    /// The longest wait a Retry-After is held to (task 431b). A daily quota frees within a
    /// day; a longer value, from a broken server or proxy, would stop the feed for good, and
    /// a provider that still wants the wait repeats it.
    static constexpr uint32_t kMaxRetryAfterSeconds = 24 * 60 * 60;
    
    /// @brief The wait in seconds a Retry-After header asks for: its delay-seconds, or the
    ///        time from now to its HTTP-date (0 for a date that has passed). The header is
    ///        found whatever the letter case of its name, blanks around the value are ignored,
    ///        and a longer wait is held to kMaxRetryAfterSeconds. nullopt when there is no such
    ///        header or its value is neither form.
    [[nodiscard]] std::optional<uint32_t> GetRetryAfter() const;
    
    /// @brief Seconds since the Unix epoch of an HTTP-date in IMF-fixdate form, such as
    ///        "Sun, 06 Nov 1994 08:49:37 GMT"; nullopt for anything else (task 431d).
    [[nodiscard]] static std::optional<uint64_t> ParseHttpDate(std::string_view text) noexcept;
};

/**
 * @brief HTTP request configuration
 */
struct HttpRequest {
    std::string url;
    std::string method = "GET";
    std::unordered_map<std::string, std::string> headers;
    std::vector<uint8_t> body;
    uint32_t timeoutMs = 30000;
    bool followRedirects = true;
    uint32_t maxRedirects = 5;
    bool verifySsl = true;
    std::string proxyUrl;
    std::string userAgent;
    
    /// @brief Create GET request
    [[nodiscard]] static HttpRequest Get(const std::string& url);
    
    /// @brief Create POST request
    [[nodiscard]] static HttpRequest Post(const std::string& url, const std::string& body);
};

/**
 * @brief Abstract HTTP client interface
 */
class IHttpClient {
public:
    virtual ~IHttpClient() = default;
    
    /// @brief Execute HTTP request
    [[nodiscard]] virtual HttpResponse Execute(const HttpRequest& request) = 0;
    
    /// @brief Execute request asynchronously
    [[nodiscard]] virtual std::future<HttpResponse> ExecuteAsync(const HttpRequest& request) = 0;
    
    /// @brief Set default headers
    virtual void SetDefaultHeaders(const std::unordered_map<std::string, std::string>& headers) = 0;
    
    /// @brief Set proxy
    virtual void SetProxy(const std::string& proxyUrl) = 0;
    
    /// @brief Get last error
    [[nodiscard]] virtual std::string GetLastError() const = 0;
};

// ============================================================================
// FEED MANAGER CLASS
// ============================================================================

/**
 * @brief Enterprise-grade Threat Intelligence Feed Manager
 *
 * Thread-safe feed management with concurrent synchronization,
 * automatic rate limiting, and comprehensive monitoring.
 *
 * @example
 * @code
 * ThreatIntelFeedManager manager;
 * 
 * // Configure and start
 * FeedManagerConfig config;
 * config.maxConcurrentSyncs = 4;
 * manager.Initialize(config);
 * 
 * // Add feeds
 * manager.AddFeed(ThreatFeedConfig::CreateAlienVaultOTX("your-otx-key"));
 * manager.AddFeed(ThreatFeedConfig::CreateURLhaus(abuseChAuthKey));
 * 
 * // Set event callback
 * manager.SetEventCallback([](const FeedEvent& event) {
 *     std::cout << "Feed event: " << event.message << std::endl;
 * });
 * 
 * // Start automatic synchronization
 * manager.Start();
 * 
 * // Manual sync specific feed
 * auto result = manager.SyncFeed("virustotal");
 * 
 * // Stop
 * manager.Stop();
 * @endcode
 */
class ThreatIntelFeedManager {
public:
    /**
     * @brief Manager configuration
     */
    struct Config {
        /// @brief Maximum concurrent feed syncs
        uint32_t maxConcurrentSyncs = 4;
        
        /// @brief Worker thread count (0 = auto)
        uint32_t workerThreads = 0;
        
        /// @brief Global rate limit (requests/minute, 0 = unlimited)
        uint32_t globalRateLimitPerMinute = 0;
        
        /// @brief Maximum total IOCs to store
        uint64_t maxTotalIOCs = 100000000;  // 100 million
        
        /// @brief Enable automatic cleanup of expired IOCs
        bool autoCleanupExpired = true;
        
        /// @brief Cleanup interval in seconds
        uint32_t cleanupIntervalSeconds = 3600;
        
        /// @brief Enable feed health monitoring
        bool enableHealthMonitoring = true;
        
        /// @brief Health check interval in seconds
        uint32_t healthCheckIntervalSeconds = 300;
        
        /// @brief Maximum consecutive errors before disabling feed
        uint32_t maxConsecutiveErrors = 10;
        
        /// @brief Data directory for feed cache
        std::filesystem::path dataDirectory;
        
        /// @brief Enable persistent feed state
        bool persistState = true;
        
        /// @brief Seconds before a feed's first sync once it is running (Start, or AddFeed /
        ///        EnableFeed on a running manager). Each feed adds a random share of the same
        ///        delay again so feeds do not start together. 0 = due at the next scheduler tick.
        ///        A full sync interval here meant a service restarted more often than hourly
        ///        never synced at all (task 259).
        uint32_t initialSyncDelaySeconds = 60;
        
        /// @brief Seconds before retrying a failed sync, doubled per consecutive failure and
        ///        capped at the feed's own interval, so a feed that fails at boot (network not up
        ///        yet) is retried within minutes rather than after its 1-6 hour interval.
        uint32_t failedSyncRetrySeconds = 300;
        
        /// @brief Validate configuration
        [[nodiscard]] bool Validate(std::string* errorMsg = nullptr) const;
    };
    
    // ========================================================================
    // CONSTRUCTORS & LIFECYCLE
    // ========================================================================
    
    /**
     * @brief Default constructor
     */
    ThreatIntelFeedManager();
    
    /**
     * @brief Destructor - ensures clean shutdown
     */
    ~ThreatIntelFeedManager();
    
    // Non-copyable, movable
    ThreatIntelFeedManager(const ThreatIntelFeedManager&) = delete;
    ThreatIntelFeedManager& operator=(const ThreatIntelFeedManager&) = delete;
    // Move operations deleted: the previous implementation transferred only a
    // subset of members (m_feeds, m_parsers, atomics) and left worker/scheduler/
    // health threads, queues, callbacks, and dependency shared_ptrs unmoved,
    // resulting in a corrupted target instance whenever `other` was running.
    // The manager owns long-lived threads bound to `this` and is fundamentally
    // not move-safe; callers should hold it by pointer/reference.
    ThreatIntelFeedManager(ThreatIntelFeedManager&&) = delete;
    ThreatIntelFeedManager& operator=(ThreatIntelFeedManager&&) = delete;
    
    // ========================================================================
    // INITIALIZATION & LIFECYCLE
    // ========================================================================
    
    /**
     * @brief Initialize feed manager with configuration
     * @param config Manager configuration
     * @return true if initialized successfully
     */
    [[nodiscard]] bool Initialize(const Config& config);
    
    /**
     * @brief Start automatic feed synchronization
     * @return true if started successfully
     */
    [[nodiscard]] bool Start();
    
    /**
     * @brief Stop feed synchronization gracefully
     * @param timeoutMs Maximum wait time for ongoing syncs
     * @return true if stopped cleanly
     */
    bool Stop(uint32_t timeoutMs = 30000);
    
    /**
     * @brief Check if manager is running
     */
    [[nodiscard]] bool IsRunning() const noexcept;
    
    /**
     * @brief Shutdown and release resources
     */
    void Shutdown();
    
    // ========================================================================
    // FEED MANAGEMENT
    // ========================================================================
    
    /**
     * @brief Add new feed configuration
     * @param config Feed configuration
     * @return true if added successfully
     */
    [[nodiscard]] bool AddFeed(const ThreatFeedConfig& config);
    
    /**
     * @brief Add multiple feeds
     * @param configs Feed configurations
     * @return Number of feeds added successfully
     */
    uint32_t AddFeeds(std::span<const ThreatFeedConfig> configs);
    
    /**
     * @brief Remove feed by ID
     * @param feedId Feed identifier
     * @return true if removed
     */
    bool RemoveFeed(const std::string& feedId);
    
    /**
     * @brief Update feed configuration
     * @param feedId Feed identifier
     * @param config New configuration
     * @return true if updated
     */
    bool UpdateFeed(const std::string& feedId, const ThreatFeedConfig& config);
    
    /**
     * @brief Get feed configuration
     * @param feedId Feed identifier
     * @return Feed configuration if found
     */
    [[nodiscard]] std::optional<ThreatFeedConfig> GetFeedConfig(const std::string& feedId) const;
    
    /**
     * @brief Get all feed configurations
     */
    [[nodiscard]] std::vector<ThreatFeedConfig> GetAllFeedConfigs() const;
    
    /**
     * @brief Get feed IDs
     */
    [[nodiscard]] std::vector<std::string> GetFeedIds() const;
    
    /**
     * @brief Check if feed exists
     */
    [[nodiscard]] bool HasFeed(const std::string& feedId) const;
    
    /**
     * @brief Enable feed
     */
    bool EnableFeed(const std::string& feedId);
    
    /**
     * @brief Disable feed
     */
    bool DisableFeed(const std::string& feedId);
    
    /**
     * @brief Check if feed is enabled
     */
    [[nodiscard]] bool IsFeedEnabled(const std::string& feedId) const;
    
    // ========================================================================
    // SYNCHRONIZATION
    // ========================================================================
    
    /**
     * @brief Manually sync specific feed
     * @param feedId Feed identifier
     * @param progressCallback Optional progress callback
     * @return Sync result
     */
    [[nodiscard]] SyncResult SyncFeed(
        const std::string& feedId,
        SyncProgressCallback progressCallback = nullptr
    );
    
    /**
     * @brief Sync feed asynchronously
     * @param feedId Feed identifier
     * @param completionCallback Callback on completion
     * @return Future with sync result
     */
    [[nodiscard]] std::future<SyncResult> SyncFeedAsync(
        const std::string& feedId,
        SyncCompletionCallback completionCallback = nullptr
    );
    
    /**
     * @brief Sync all enabled feeds
     * @param progressCallback Optional progress callback
     * @return Map of feed ID to sync result
     */
    [[nodiscard]] std::unordered_map<std::string, SyncResult> SyncAllFeeds(
        SyncProgressCallback progressCallback = nullptr
    );
    
    /**
     * @brief Sync all feeds asynchronously
     */
    void SyncAllFeedsAsync(SyncCompletionCallback completionCallback = nullptr);
    
    /**
     * @brief Cancel ongoing sync for feed
     */
    bool CancelSync(const std::string& feedId);
    
    /**
     * @brief Cancel all ongoing syncs
     */
    void CancelAllSyncs();
    
    /**
     * @brief Check if feed is currently syncing
     */
    [[nodiscard]] bool IsSyncing(const std::string& feedId) const;
    
    /**
     * @brief Get currently syncing feed count
     */
    [[nodiscard]] uint32_t GetSyncingCount() const noexcept;
    
    // ========================================================================
    // STATISTICS & MONITORING
    // ========================================================================
    
    /**
     * @brief Get statistics for specific feed
     */
    [[nodiscard]] const FeedStats* GetFeedStats(const std::string& feedId) const;
    
    /**
     * @brief Get aggregated manager statistics
     */
    [[nodiscard]] const FeedManagerStats& GetManagerStats() const noexcept;
    
    /**
     * @brief Get feed status
     */
    [[nodiscard]] FeedSyncStatus GetFeedStatus(const std::string& feedId) const;
    
    /**
     * @brief Get all feeds with specific status
     */
    [[nodiscard]] std::vector<std::string> GetFeedsByStatus(FeedSyncStatus status) const;
    
    /**
     * @brief Check overall health
     */
    [[nodiscard]] bool IsHealthy() const noexcept;
    
    /**
     * @brief Get health report
     */
    [[nodiscard]] std::string GetHealthReport() const;
    
    // ========================================================================
    // CALLBACKS & EVENTS
    // ========================================================================
    
    /**
     * @brief Set event callback for all feed events
     */
    void SetEventCallback(FeedEventCallback callback);
    
    /**
     * @brief Set progress callback for sync operations
     */
    void SetProgressCallback(SyncProgressCallback callback);
    
    /**
     * @brief Set custom authentication refresh callback
     */
    void SetAuthRefreshCallback(AuthRefreshCallback callback);
    
    // ========================================================================
    // DATA ACCESS
    // ========================================================================
    
    /**
     * @brief Set target database for storing IOCs
     */
    void SetTargetDatabase(std::shared_ptr<ThreatIntelDatabase> database);
    
    /**
     * @brief Set target store for storing IOCs
     */
    void SetTargetStore(std::shared_ptr<ThreatIntelStore> store);
    
    /**
     * @brief Set custom HTTP client
     */
    void SetHttpClient(std::shared_ptr<IHttpClient> client);
    
    /**
     * @brief Register custom parser for protocol
     */
    void RegisterParser(FeedProtocol protocol, std::shared_ptr<IFeedParser> parser);
    
    // ========================================================================
    // PERSISTENCE
    // ========================================================================
    
    /**
     * @brief Save feed configurations to file
     */
    [[nodiscard]] bool SaveConfigs(const std::filesystem::path& path) const;
    
    /**
     * @brief Load feed configurations from file
     */
    [[nodiscard]] bool LoadConfigs(const std::filesystem::path& path);
    
    /**
     * @brief Every feed's sync history - last success, success count, indicator count, the
     *        requests of the last day its minute, hour and day quotas count (tasks 413b, 431a),
     *        and a provider's Retry-After still running (task 431b) - as a JSON object keyed
     *        by feed id, for the store to keep with its database.
     */
    [[nodiscard]] std::string CaptureState() const;
    
    /**
     * @brief Restore sync history that CaptureState produced in an earlier process.
     *
     * A feed already added takes its entry at once; a feed added later takes it when
     * AddFeed adds it. Either way a feed that synced less than one interval ago keeps
     * its regular schedule instead of downloading again at every start (task 413), and
     * the requests it sent still count against its quotas (task 413b). A last success
     * later than now is not restored; a request time later than now counts as sent now.
     * History written before request times were kept restores with none on record. A
     * provider's Retry-After still holds the feed (task 431b), at most
     * HttpResponse::kMaxRetryAfterSeconds from now.
     *
     * @return false when @p json is not such an object; nothing is restored then.
     */
    bool RestoreState(std::string_view json);
    
    /**
     * @brief Export configuration to JSON
     */
    [[nodiscard]] std::string ExportConfigsToJson() const;
    
    /**
     * @brief Import configuration from JSON
     */
    [[nodiscard]] bool ImportConfigsFromJson(const std::string& json);
    
private:
    // ========================================================================
    // INTERNAL TYPES
    // ========================================================================
    
    struct FeedContext {
        ThreatFeedConfig config;
        FeedStats stats;
        std::unique_ptr<RateLimitConfig> rateLimit;
        /// Requests of the last day, held against config.rateLimit's minute, hour and day quotas.
        /// Kept here, not in rateLimit, so the configuration UpdateFeed installs keeps the count.
        FeedRequestWindow requests;
        /// No request before this time (ms since the epoch): the provider's Retry-After
        /// (task 431b). Kept here for the same reason as requests.
        std::atomic<uint64_t> retryAfterUntilMs{0};
        std::atomic<bool> cancelRequested{false};
        std::atomic<bool> syncInProgress{false};
        std::chrono::steady_clock::time_point lastSyncStart;
    };
    
    /// Sync history from an earlier process (RestoreState).
    struct RestoredFeedState {
        uint64_t lastSuccessfulSync = 0;
        uint64_t totalSuccessfulSyncs = 0;
        uint64_t totalIOCsFetched = 0;
        std::vector<uint64_t> requestTimesMs;  ///< FeedRequestWindow::Settled, oldest first
        uint64_t retryAfterUntilMs = 0;        ///< Later than the restore, at most a day after it
    };
    
    struct SyncTask {
        std::string feedId;
        SyncTrigger trigger;
        FeedPriority priority;
        SyncProgressCallback progressCallback;
        SyncCompletionCallback completionCallback;
        std::chrono::steady_clock::time_point scheduledTime;
        
        bool operator<(const SyncTask& other) const {
            if (priority != other.priority) {
                return priority > other.priority;  // Lower enum = higher priority
            }
            return scheduledTime > other.scheduledTime;
        }
    };
    
    // ========================================================================
    // INTERNAL METHODS
    // ========================================================================
    
    /// @brief Worker thread main loop
    void WorkerThread();
    
    /// @brief Scheduler thread main loop
    void SchedulerThread();
    
    /// @brief Health monitor thread main loop
    void HealthMonitorThread();
    
    /// @brief Execute sync for feed
    [[nodiscard]] SyncResult ExecuteSync(
        FeedContext& context,
        SyncTrigger trigger,
        SyncProgressCallback progressCallback
    );
    
    /// @brief Fetch data from feed endpoint
    [[nodiscard]] HttpResponse FetchFeedData(
        FeedContext& context,
        const std::string& url,
        uint64_t offset = 0
    );
    
    /// @brief Parse feed response
    [[nodiscard]] bool ParseFeedResponse(
        FeedContext& context,
        const HttpResponse& response,
        std::vector<IOCEntry>& outEntries
    );
    
    /**
     * @brief Store parsed IOCs to threat intelligence store
     * @param context Feed context
     * @param entries IOC entries to store
     * @param result Sync result to update with statistics
     * @param progressCallback Optional callback for progress reporting
     * @return true if storage succeeded
     * 
     * @note Uses BulkAddIOCsWithStats for accurate statistics,
     *       performs deduplication via FindEntry before add,
     *       and reports progress through callback if provided.
     */
    [[nodiscard]] bool StoreIOCs(
        FeedContext& context,
        const std::vector<IOCEntry>& entries,
        SyncResult& result,
        SyncProgressCallback progressCallback = nullptr
    );
    
    /// @brief Wait out what is left of minIntervalMs since the feed's last request, a minute
    ///        at most; false when the sync is cancelled meanwhile. The quotas and the
    ///        provider's Retry-After are RequestQuotaFullUntil's, which refuses the request
    ///        instead of waiting.
    [[nodiscard]] bool WaitForRateLimit(FeedContext& context);
    
    /// @brief 0 when the feed may send a request at @p nowMs: its minute, hour and day quotas
    ///        have room and its provider's Retry-After has passed; otherwise the time (ms) it
    ///        may, @p reason naming what frees last.
    [[nodiscard]] static uint64_t RequestQuotaFullUntil(FeedContext& context, uint64_t nowMs,
                                                        std::string& reason);
    
    /// @brief Count the request the feed hands to a transport now against its minute, hour
    ///        and day quotas. Returns the time it was counted at.
    static uint64_t CountRequestSent(FeedContext& context);
    
    /// @brief Hold every request of the feed until @p untilMs, the time (ms) its provider's
    ///        Retry-After named. A hold that runs longer is kept.
    static void HoldRequestsUntil(FeedContext& context, uint64_t untilMs);
    
    /// @brief Handle authentication
    [[nodiscard]] bool PrepareAuthentication(FeedContext& context, HttpRequest& request);
    
    /// @brief Refresh OAuth2 token if needed
    [[nodiscard]] bool RefreshOAuth2Token(FeedContext& context);
    
    /// @brief Calculate retry delay with jitter
    [[nodiscard]] uint32_t CalculateRetryDelay(const FeedContext& context, uint32_t attempt);
    
    /// @brief Get or create parser for protocol
    [[nodiscard]] IFeedParser* GetParser(FeedProtocol protocol);
    
    /// @brief Emit feed event
    void EmitEvent(FeedEventType type, const std::string& feedId, const std::string& message = "");
    
    /// @brief Schedule next sync for feed
    void ScheduleNextSync(FeedContext& context);
    
    /// @brief Schedule a feed's first sync after it starts running (Config::initialSyncDelaySeconds),
    ///        or its regular next sync if it already synced more recently than one interval ago.
    void ScheduleInitialSync(FeedContext& context);
    
    /// @brief Schedule the retry of a failed sync (Config::failedSyncRetrySeconds, doubled per
    ///        consecutive failure, capped at the feed's interval), and not before the
    ///        provider's Retry-After.
    void ScheduleRetryAfterFailure(FeedContext& context);
    
    /// @brief Schedule the next attempt of a sync that one of its quotas or its provider's
    ///        Retry-After refused for when a request may go out (@p freesAtMs), rounded up to
    ///        the scheduler's whole seconds.
    static void ScheduleWhenQuotaFrees(FeedContext& context, uint64_t freesAtMs);
    
    /// @brief Give a feed the sync history RestoreState read for it: its requests of the last
    ///        day in any case, its last success and counts unless it already synced in this
    ///        run. Caller holds m_feedsMutex.
    static void ApplyRestoredState(FeedContext& context, const RestoredFeedState& restored);
    
    /// @brief Give parsed entries the feed's identity: source, default reputation, confidence and
    ///        TTL where the parser set none, dropping entries outside allowedTypes and string
    ///        indicators the feed path cannot store. Returns the number dropped.
    size_t ApplyFeedDefaults(const ThreatFeedConfig& config, std::vector<IOCEntry>& entries) const;
    
    /// @brief Update manager statistics
    void UpdateManagerStats();
    
    // ========================================================================
    // MEMBER VARIABLES
    // ========================================================================
    
    /// @brief Configuration
    Config m_config;
    
    /// @brief Feed contexts (feedId -> context).
    /// Held by shared_ptr so that long-running operations (SyncFeed,
    /// EnableFeed re-schedule, WorkerThread::ExecuteSync) can copy the
    /// pointer under shared_lock and keep the FeedContext alive even if
    /// RemoveFeed erases the map entry concurrently.
    std::unordered_map<std::string, std::shared_ptr<FeedContext>> m_feeds;
    mutable std::shared_mutex m_feedsMutex;
    
    /// @brief Restored sync history of feeds not added yet (RestoreState), taken by AddFeed.
    /// Guarded by m_feedsMutex.
    std::unordered_map<std::string, RestoredFeedState> m_restoredState;
    
    /// @brief Sync task queue
    std::priority_queue<SyncTask> m_taskQueue;
    std::mutex m_queueMutex;
    std::condition_variable m_queueCondition;
    
    /// @brief Worker threads
    std::vector<std::thread> m_workerThreads;
    
    /// @brief Scheduler thread
    std::thread m_schedulerThread;
    
    /// @brief Health monitor thread
    std::thread m_healthThread;
    
    /// @brief Running flag
    std::atomic<bool> m_running{false};
    
    /// @brief Shutdown flag
    std::atomic<bool> m_shutdown{false};
    
    /// @brief Initialized flag
    std::atomic<bool> m_initialized{false};
    
    /// @brief Manager statistics
    FeedManagerStats m_stats;
    
    /// @brief Guards reads/writes of m_database, m_store, m_httpClient.
    /// Non-atomic assignment to a std::shared_ptr from one thread while
    /// another thread copies it is a data race on the pointer slot (the
    /// control-block refcount is atomic, but the raw pointer member is not).
    mutable std::shared_mutex m_depsMutex;
    
    /// @brief Target database (read/write under m_depsMutex)
    std::shared_ptr<ThreatIntelDatabase> m_database;
    
    /// @brief Target store (read/write under m_depsMutex)
    std::shared_ptr<ThreatIntelStore> m_store;
    
    /// @brief HTTP client (read/write under m_depsMutex)
    std::shared_ptr<IHttpClient> m_httpClient;
    
    /// @brief Parsers by protocol
    std::unordered_map<FeedProtocol, std::shared_ptr<IFeedParser>> m_parsers;
    std::mutex m_parsersMutex;
    
    /// @brief Event callback
    FeedEventCallback m_eventCallback;
    std::mutex m_eventMutex;
    
    /// @brief Progress callback
    SyncProgressCallback m_progressCallback;
    std::mutex m_progressMutex;
    
    /// @brief Auth refresh callback
    AuthRefreshCallback m_authRefreshCallback;
    std::mutex m_authMutex;
    
    /// @brief Active sync count
    std::atomic<uint32_t> m_activeSyncCount{0};
    
    /// @brief Absolute ceiling on concurrent syncs (Config::maxConcurrentSyncs
    /// is further clamped to this value). 32 mirrors Config::Validate.
    static constexpr uint32_t MAX_CONCURRENT_SYNCS_CEILING = 32;
    
    /// @brief Sync concurrency limiter mutex
    std::mutex m_syncLimiterMutex;
    
    /// @brief Serializes dedup+insert operations against ThreatIntelDatabase
    std::mutex m_dbStoreMutex;
    
    /// @brief Sync concurrency condition variable
    std::condition_variable m_syncLimiterCv;
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * @brief Get current Unix timestamp in seconds
 */
[[nodiscard]] inline uint64_t GetCurrentTimestamp() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );
}

/**
 * @brief Parse duration string (e.g., "1h", "30m", "1d")
 */
[[nodiscard]] std::optional<uint32_t> ParseDurationString(std::string_view duration);

/**
 * @brief Format duration for display
 */
[[nodiscard]] std::string FormatDuration(uint64_t seconds);

/**
 * @brief Validate URL format
 */
[[nodiscard]] bool IsValidUrl(std::string_view url);

/**
 * @brief Detect IOC type from string value
 */
[[nodiscard]] std::optional<IOCType> DetectIOCType(std::string_view value);

} // namespace ThreatIntel
} // namespace ShadowStrike
