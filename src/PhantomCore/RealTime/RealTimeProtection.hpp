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
 * ============================================================================
 * ShadowStrike Real-Time Protection - SERVICE MODULE (The Orchestrator)
 * ============================================================================
 *
 * @file RealTimeProtection.hpp
 * @brief Enterprise-grade real-time protection orchestration system.
 *
 * This module serves as the central orchestrator for all real-time protection
 * components. It acts as the "heartbeat" of the active protection system,
 * coordinating kernel driver communication, scan engine integration, policy
 * enforcement, and threat response.
 *
 * Key Responsibilities:
 * =====================
 * 1. KERNEL EVENT COORDINATION
 *    - Initializes and manages communication with the minifilter driver
 *    - Receives file I/O, process, registry, and network events
 *    - Routes events to appropriate analysis modules
 *    - Returns verdicts to kernel for enforcement
 *
 * 2. SCAN ENGINE INTEGRATION
 *    - Coordinates with ScanEngine for file analysis
 *    - Manages scan priorities and queuing
 *    - Handles scan timeouts and failures
 *    - Caches scan results for performance
 *
 * 3. POLICY ENFORCEMENT
 *    - Implements protection policies (block, quarantine, monitor)
 *    - Handles fail-open vs fail-closed decisions
 *    - Manages exclusions and exceptions
 *    - Enforces real-time protection modes
 *
 * 4. COMPONENT ORCHESTRATION
 *    - Coordinates FileSystemFilter, ProcessCreationMonitor, etc.
 *    - Manages component lifecycle and health
 *    - Handles inter-component communication
 *    - Balances load across protection modules
 *
 * 5. THREAT RESPONSE
 *    - Coordinates immediate threat response
 *    - Manages quarantine operations
 *    - Triggers remediation workflows
 *    - Notifies users and administrators
 *
 * 6. TELEMETRY AND MONITORING
 *    - Collects and aggregates protection statistics
 *    - Monitors system health and performance impact
 *    - Detects protection failures and escalates
 *    - Provides real-time status to management console
 *
 * Architecture Position:
 * ======================
 *   ┌─────────────────────────────────────────────────────────────────────┐
 *   │                     Kernel Minifilter Driver                        │
 *   │  (ShadowStrikeFlt.sys - File I/O, Process, Registry, Network)       │
 *   └────────────────────────────┬────────────────────────────────────────┘
 *                                │ Filter Communication Port
 *                                ▼
 *   ┌─────────────────────────────────────────────────────────────────────┐
 *   │                         IPCManager                                  │
 *   │        (FilterConnectCommunicationPort, Message Handling)           │
 *   └────────────────────────────┬────────────────────────────────────────┘
 *                                │
 *                                ▼
 *   ┌─────────────────────────────────────────────────────────────────────┐
 *   │                   ┌─────────────────────────┐                       │
 *   │                   │  RealTimeProtection     │                       │
 *   │                   │     (Orchestrator)      │                       │
 *   │                   └────────────┬────────────┘                       │
 *   │                                │                                     │
 *   │     ┌──────────────┬───────────┼───────────┬──────────────┐        │
 *   │     ▼              ▼           ▼           ▼              ▼        │
 *   │ ┌────────┐    ┌────────┐  ┌────────┐  ┌────────┐    ┌────────┐    │
 *   │ │FileSystem│  │Process │  │Memory  │  │Network │    │Behavior│    │
 *   │ │ Filter  │  │Creation│  │Protect │  │Traffic │    │Blocker │    │
 *   │ └────────┘    │Monitor │  └────────┘  │Filter  │    └────────┘    │
 *   │               └────────┘              └────────┘                   │
 *   │                                                                     │
 *   │     ┌──────────────┬───────────┬───────────┬──────────────┐        │
 *   │     ▼              ▼           ▼           ▼              ▼        │
 *   │ ┌────────┐    ┌────────┐  ┌────────┐  ┌────────┐    ┌────────┐    │
 *   │ │Exploit │    │File    │  │Access  │  │ZeroHour│    │Integrity│   │
 *   │ │Prevent │    │Integr  │  │Control │  │Protect │    │Monitor  │   │
 *   │ └────────┘    └────────┘  └────────┘  └────────┘    └────────┘    │
 *   └─────────────────────────────────────────────────────────────────────┘
 *                                │
 *                                ▼
 *   ┌─────────────────────────────────────────────────────────────────────┐
 *   │                          ScanEngine                                 │
 *   │    (Signature, Heuristic, Behavioral, ML Analysis)                  │
 *   └─────────────────────────────────────────────────────────────────────┘
 *                                │
 *         ┌──────────────────────┼──────────────────────┐
 *         ▼                      ▼                      ▼
 *   ┌──────────┐          ┌──────────┐          ┌──────────┐
 *   │HashStore │          │PatternDB │          │ThreatIntel│
 *   └──────────┘          └──────────┘          └──────────┘
 *
 * Workflow Examples:
 * ==================
 *
 * File Access Workflow:
 * ---------------------
 * 1. User opens file → Kernel traps PreCreate
 * 2. IPCManager receives FileScanRequest
 * 3. RealTimeProtection::OnFileAccess() called
 * 4. Check exclusions → If excluded, return ALLOW
 * 5. Check cache → If cached clean, return ALLOW
 * 6. ScanEngine::ScanFile() called
 * 7. Verdict mapped: Clean→ALLOW, Infected→BLOCK
 * 8. If BLOCK: trigger quarantine, notify user
 * 9. Return verdict to kernel
 *
 * Process Creation Workflow:
 * --------------------------
 * 1. Process created → Kernel notifies via PsSetCreateProcessNotifyRoutine
 * 2. IPCManager receives ProcessNotifyRequest
 * 3. RealTimeProtection::OnProcessCreate() called
 * 4. ProcessCreationMonitor validates parent-child relationship
 * 5. ScanEngine scans process image (if not cached)
 * 6. BehaviorMonitor starts tracking if suspicious
 * 7. Verdict returned: ALLOW (with monitoring) or BLOCK
 *
 * MITRE ATT&CK Coverage:
 * ======================
 * - T1059: Command and Scripting Interpreter (Block/Monitor)
 * - T1204: User Execution (Scan on access)
 * - T1566: Phishing (Email attachment scanning)
 * - T1055: Process Injection (Process monitoring)
 * - T1547: Boot/Logon Autostart (Registry monitoring)
 * - T1071: Application Layer Protocol (Network filtering)
 *
 * Thread Safety:
 * ==============
 * - All public methods are thread-safe
 * - Event handlers may be called concurrently from multiple kernel threads
 * - Component access protected by appropriate synchronization
 * - Statistics use atomic operations
 *
 * Performance Considerations:
 * ===========================
 * - Pre-scan filtering to reduce scan volume
 * - Result caching with configurable TTL
 * - Async scanning for non-blocking operation
 * - Priority queuing for execution attempts
 * - Batch processing for bulk operations
 *
 * @author ShadowStrike Security Team
 * @version 3.0.0
 * @date 2026
 * @copyright 2026 ShadowStrike Security Suite
 *
 * @see Communication/IPCManager.hpp for kernel communication
 * @see Core/Engine/ScanEngine.hpp for scanning infrastructure
 * @see Core/Engine/QuarantineManager.hpp for quarantine operations
 */

#pragma once

// ============================================================================
// INFRASTRUCTURE INCLUDES
// ============================================================================
#include "../Utils/ProcessUtils.hpp"          // Process context
#include "../Utils/FileUtils.hpp"             // File operations
#include "../Utils/CacheManager.hpp"          // Scan result caching
#include "../ThreatIntel/ThreatIntelLookup.hpp"  // IOC correlation
#include "../Whitelist/WhiteListStore.hpp"    // Exclusions
#include "../HashStore/HashStore.hpp"         // Hash-based blocking

// ============================================================================
// STANDARD LIBRARY INCLUDES
// ============================================================================
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <set>
#include <queue>
#include <deque>
#include <optional>
#include <variant>
#include <memory>
#include <functional>
#include <chrono>
#include <atomic>
#include <shared_mutex>
#include <future>
#include <thread>
#include <condition_variable>
#include <span>

// Undefine Windows macros that clash with enum values exposed by this API.
#ifdef ERROR
#undef ERROR
#endif

namespace ShadowStrike {
namespace RealTime {

// ============================================================================
// FORWARD DECLARATIONS
// ============================================================================
class RealTimeProtectionImpl;  // PIMPL implementation

// Forward declare other RealTime components
class FileSystemFilter;
class ProcessCreationMonitor;
class MemoryProtection;
class BehaviorBlocker;
class NetworkTrafficFilter;
class ExploitPrevention;
class FileIntegrityMonitor;
class AccessControlManager;
class ZeroHourProtection;

// ============================================================================
// NAMESPACE CONSTANTS
// ============================================================================
namespace RTPConstants {

    // Version information
    constexpr uint32_t VERSION_MAJOR = 3;
    constexpr uint32_t VERSION_MINOR = 0;
    constexpr uint32_t VERSION_PATCH = 0;

    // Timing constants
    constexpr uint32_t DEFAULT_SCAN_TIMEOUT_MS = 60000;          // 1 minute
    constexpr uint32_t QUICK_SCAN_TIMEOUT_MS = 5000;             // 5 seconds
    constexpr uint32_t KERNEL_REPLY_TIMEOUT_MS = 30000;          // 30 seconds

    // The budget for a scan performed while the minifilter holds a file operation open.
    //
    // NOT KERNEL_REPLY_TIMEOUT_MS. That constant is the IPC wait and is also the
    // RTPConfig default; using it here handed the engine 29,900 ms for work the kernel
    // abandons after PC_SCAN_TIMEOUT_READ_MS 50, PC_SCAN_TIMEOUT_WRITE_MS 150 or
    // PC_SCAN_TIMEOUT_EXECUTE_MS 500. A verdict produced after the kernel has stopped
    // waiting is discarded, so the only thing the extra time bought was 129 reply
    // timeouts in a twelve-minute field run, and the circuit-breaker trips those caused.
    //
    // 400 ms fits inside the kernel's execute timeout with margin, and matches
    // kProcessNotifyReplyHorizonMs which already governs the process-notification path
    // in this product for the same reason.
    constexpr uint32_t ON_ACCESS_SCAN_BUDGET_MS = 400;
    static_assert(ON_ACCESS_SCAN_BUDGET_MS < 500,
                  "must fit inside PC_SCAN_TIMEOUT_EXECUTE_MS or the verdict is "
                  "produced after the kernel has already allowed the file");
    constexpr uint32_t HEALTH_CHECK_INTERVAL_MS = 60000;         // 1 minute
    constexpr uint32_t STATS_UPDATE_INTERVAL_MS = 5000;          // 5 seconds
    constexpr uint32_t COMPONENT_INIT_TIMEOUT_MS = 30000;        // 30 seconds

    // Cache settings
    constexpr size_t VERDICT_CACHE_SIZE = 100000;                // 100K entries
    constexpr uint32_t VERDICT_CACHE_TTL_CLEAN_MS = 3600000;     // 1 hour for clean
    constexpr uint32_t VERDICT_CACHE_TTL_MALICIOUS_MS = 86400000; // 24 hours for malware
    constexpr size_t PROCESS_CACHE_SIZE = 10000;                 // 10K processes
    constexpr size_t PENDING_SCAN_QUEUE_SIZE = 10000;            // Max pending scans

    // Performance thresholds
    constexpr uint32_t MAX_SCAN_QUEUE_DEPTH = 1000;
    constexpr uint32_t HIGH_CPU_THRESHOLD_PERCENT = 80;
    constexpr uint32_t LOW_MEMORY_THRESHOLD_MB = 512;
    constexpr double MAX_SCAN_LATENCY_MS = 100.0;

    // File size limits
    constexpr uint64_t MAX_REALTIME_SCAN_SIZE = 500ULL * 1024 * 1024;  // 500 MB
    constexpr uint64_t QUICK_SCAN_SIZE_THRESHOLD = 10ULL * 1024 * 1024; // 10 MB

    // Component count
    constexpr size_t MAX_PROTECTION_COMPONENTS = 16;
    constexpr size_t MAX_WORKER_THREADS = 32;

}  // namespace RTPConstants

// ============================================================================
// ENUMERATIONS
// ============================================================================

/**
 * @enum ProtectionState
 * @brief Overall state of real-time protection.
 */
enum class ProtectionState : uint8_t {
    UNINITIALIZED = 0,       ///< Not yet initialized
    INITIALIZING = 1,        ///< Initialization in progress
    ACTIVE = 2,              ///< Fully operational
    PAUSED = 3,              ///< Temporarily paused
    DEGRADED = 4,            ///< Partial functionality
    ERROR = 5,               ///< Error state
    SHUTTING_DOWN = 6,       ///< Shutdown in progress
    DISABLED = 7             ///< Disabled by policy/user
};

/**
 * @enum ProtectionMode
 * @brief Operating mode for real-time protection.
 */
enum class ProtectionMode : uint8_t {
    MONITOR_ONLY = 0,        ///< Detect but don't block
    BLOCK_KNOWN = 1,         ///< Block only known threats
    BLOCK_SUSPICIOUS = 2,    ///< Block known + suspicious
    BLOCK_UNKNOWN = 3,       ///< Block all unknowns (paranoid mode)
    CUSTOM = 4               ///< Custom policy
};

/**
 * @enum VulnerableDriverPolicy
 * @brief User-settable response to a known-vulnerable (BYOVD) driver load.
 *
 * OFF by default: many BYOVD drivers are legitimate software (RTCore64.sys in MSI
 * Afterburner, DBUtil in Dell tooling), so the product does not touch them unless
 * the user opts in. Owner decision 2026-11-27, task 252.
 */
enum class VulnerableDriverPolicy : uint8_t {
    Off = 0,        ///< Do nothing about vulnerable drivers (default).
    AlertOnly = 1,  ///< Detect and alert, never remediate.
    Block = 2       ///< Block the vulnerable driver's load.
};

/// @brief What a BYOVD detection should trigger, given the configured policy.
enum class ByovdAction : uint8_t { None, Alert, Block };

/**
 * @brief Pure policy decision for a vulnerable-driver detection.
 * @param policy The configured VulnerableDriverPolicy.
 * @param detected True if the loaded driver matched the vulnerable-driver set.
 * @return The action to take. A detection acts ONLY per the policy: Off never acts.
 */
[[nodiscard]] constexpr ByovdAction DecideByovdAction(VulnerableDriverPolicy policy,
                                                      bool detected) noexcept {
    if (!detected) return ByovdAction::None;
    switch (policy) {
        case VulnerableDriverPolicy::AlertOnly: return ByovdAction::Alert;
        case VulnerableDriverPolicy::Block:     return ByovdAction::Block;
        case VulnerableDriverPolicy::Off:
        default:                                return ByovdAction::None;
    }
}

// Compile-time contract for the policy (no runtime harness needed).
static_assert(DecideByovdAction(VulnerableDriverPolicy::Off, true) == ByovdAction::None,
              "Off must never act on a vulnerable-driver detection");
static_assert(DecideByovdAction(VulnerableDriverPolicy::AlertOnly, true) == ByovdAction::Alert);
static_assert(DecideByovdAction(VulnerableDriverPolicy::Block, true) == ByovdAction::Block);
static_assert(DecideByovdAction(VulnerableDriverPolicy::AlertOnly, false) == ByovdAction::None,
              "no detection must never act, whatever the policy");
static_assert(DecideByovdAction(VulnerableDriverPolicy::Block, false) == ByovdAction::None);

/**
 * @brief Map a persisted configuration value to a VulnerableDriverPolicy.
 *
 * The setting is stored as an unsigned integer (0..2) that mirrors the enum's
 * underlying values. Any value outside that range is treated as Off, so a
 * corrupted or future-versioned configuration fails safe to "do nothing"
 * rather than to an unintended Block. The product's config layer owns the key
 * string; this helper keeps the uint-to-enum parse in one tier-agnostic place
 * that EDR/XDR can reuse.
 */
[[nodiscard]] constexpr VulnerableDriverPolicy
MapConfigValueToVulnerableDriverPolicy(uint32_t value) noexcept {
    switch (value) {
        case static_cast<uint32_t>(VulnerableDriverPolicy::AlertOnly):
            return VulnerableDriverPolicy::AlertOnly;
        case static_cast<uint32_t>(VulnerableDriverPolicy::Block):
            return VulnerableDriverPolicy::Block;
        case static_cast<uint32_t>(VulnerableDriverPolicy::Off):
        default:
            return VulnerableDriverPolicy::Off;
    }
}

// Compile-time contract: the three valid values map 1:1, everything else is Off.
static_assert(MapConfigValueToVulnerableDriverPolicy(0) == VulnerableDriverPolicy::Off);
static_assert(MapConfigValueToVulnerableDriverPolicy(1) == VulnerableDriverPolicy::AlertOnly);
static_assert(MapConfigValueToVulnerableDriverPolicy(2) == VulnerableDriverPolicy::Block);
static_assert(MapConfigValueToVulnerableDriverPolicy(3) == VulnerableDriverPolicy::Off,
              "out-of-range config must fail safe to Off");
static_assert(MapConfigValueToVulnerableDriverPolicy(0xFFFFFFFFu) == VulnerableDriverPolicy::Off);

/**
 * @enum KernelVerdict
 * @brief Verdict returned to kernel driver.
 */
enum class KernelVerdict : uint8_t {
    ALLOW = 0,               ///< Allow operation to proceed
    BLOCK = 1,               ///< Block operation
    QUARANTINE = 2,          ///< Block and quarantine
    MONITOR = 3,             ///< Allow but monitor closely
    DELAY = 4,               ///< Delay decision (async scan)
    ERROR = 5                ///< Error processing request
};

/**
 * @enum ScanPriority
 * @brief Priority level for scan requests.
 */
enum class ScanPriority : uint8_t {
    LOW = 0,                 ///< Background scan
    NORMAL = 1,              ///< Standard priority
    HIGH = 2,                ///< User-initiated
    CRITICAL = 3,            ///< Execution attempt
    EMERGENCY = 4            ///< Outbreak response
};

/**
 * @enum EventType
 * @brief Type of kernel event.
 */
enum class EventType : uint8_t {
    FileCreate = 0,          ///< File creation
    FileOpen = 1,            ///< File open
    FileWrite = 2,           ///< File write/modify
    FileRename = 3,          ///< File rename
    FileDelete = 4,          ///< File deletion
    FileExecute = 5,         ///< File execution
    ProcessCreate = 6,       ///< Process creation
    ProcessTerminate = 7,    ///< Process termination
    ThreadCreate = 8,        ///< Thread creation
    ImageLoad = 9,           ///< DLL/module load
    RegistryCreateKey = 10,  ///< Registry key creation
    RegistrySetValue = 11,   ///< Registry value modification
    RegistryDelete = 12,     ///< Registry deletion
    NetworkConnect = 13,     ///< Network connection
    NetworkListen = 14,      ///< Network listen
    MemoryAllocate = 15,     ///< Memory allocation (RWX)
    MemoryProtect = 16       ///< Memory protection change
};

/**
 * @enum FailurePolicy
 * @brief Policy for handling failures.
 */
enum class FailurePolicy : uint8_t {
    FAIL_OPEN = 0,           ///< Allow on failure (availability)
    FAIL_CLOSED = 1,         ///< Block on failure (security)
    ASK_USER = 2,            ///< Prompt user on failure
    LOG_ONLY = 3             ///< Log and allow
};

/**
 * @enum ComponentType
 * @brief Types of protection components.
 */
enum class ComponentType : uint8_t {
    FILE_SYSTEM_FILTER = 0,
    PROCESS_MONITOR = 1,
    MEMORY_PROTECTION = 2,
    BEHAVIOR_BLOCKER = 3,
    NETWORK_FILTER = 4,
    EXPLOIT_PREVENTION = 5,
    FILE_INTEGRITY = 6,
    ACCESS_CONTROL = 7,
    ZERO_HOUR = 8,
    SCAN_ENGINE = 9,
    IPC_MANAGER = 10,
    QUARANTINE_MANAGER = 11,
    COMPONENT_COUNT = 12
};

/**
 * @enum ProtectionComponentState
 * @brief Orchestrator-owned state of a RealTimeProtection managed component.
 */
enum class ProtectionComponentState : uint8_t {
    UNINITIALIZED = 0,
    INITIALIZING = 1,
    RUNNING = 2,
    PAUSED = 3,
    ERROR = 4,
    STOPPED = 5
};

/**
 * @enum NotificationSeverity
 * @brief Severity level for user notifications.
 */
enum class NotificationSeverity : uint8_t {
    INFO = 0,
    WARNING = 1,
    THREAT_BLOCKED = 2,
    THREAT_DETECTED = 3,
    CRITICAL = 4
};

/**
 * @enum RemediationAction
 * @brief Actions taken for threat remediation.
 */
enum class RemediationAction : uint8_t {
    NONE = 0,
    BLOCKED = 1,
    QUARANTINED = 2,
    DELETED = 3,
    CLEANED = 4,
    PROCESS_TERMINATED = 5,
    NETWORK_BLOCKED = 6,
    REGISTRY_RESTORED = 7,
    ROLLBACK = 8
};

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/**
 * @struct RTPConfig
 * @brief Configuration specific to Real-Time Protection behavior.
 */
struct alignas(64) RTPConfig {
    // Core settings
    bool enabled{ true };
    ProtectionMode mode{ ProtectionMode::BLOCK_KNOWN };
    FailurePolicy failurePolicy{ FailurePolicy::FAIL_OPEN };

    // Scan triggers
    bool scanOnOpen{ true };
    bool scanOnExecute{ true };
    bool scanOnWrite{ false };               ///< High performance impact
    bool scanOnRename{ false };
    bool scanArchives{ true };
    bool scanScripts{ true };
    bool scanDocuments{ true };
    bool scanNetworkFiles{ true };
    bool scanRemovableMedia{ true };

    // Process protection
    bool monitorProcessCreation{ true };
    bool monitorThreadCreation{ false };
    bool monitorImageLoads{ true };
    bool blockSuspiciousProcesses{ true };

    // Memory protection
    bool monitorMemoryAllocation{ true };
    bool blockRWXAllocation{ true };
    bool monitorCodeInjection{ true };

    // Network protection
    bool filterNetworkTraffic{ true };
    bool blockMaliciousConnections{ true };
    bool inspectDNS{ true };
    bool inspectHTTPS{ false };              ///< Requires certificate installation

    // Registry protection
    bool monitorRegistry{ true };
    bool protectAutostart{ true };
    bool protectServices{ true };

    // Behavior
    bool enableBehaviorBlocking{ true };
    bool enableExploitPrevention{ true };
    bool enableFileIntegrity{ true };
    bool enableZeroHourProtection{ true };

    // Performance
    uint32_t scanTimeoutMs{ RTPConstants::DEFAULT_SCAN_TIMEOUT_MS };
    uint32_t maxConcurrentScans{ 4 };
    uint32_t maxPendingScans{ RTPConstants::MAX_SCAN_QUEUE_DEPTH };
    uint64_t maxFileSizeBytes{ RTPConstants::MAX_REALTIME_SCAN_SIZE };
    bool throttleOnHighCPU{ true };
    bool throttleOnLowMemory{ true };

    // Caching
    bool useVerdictCache{ true };
    uint32_t cleanCacheTTLMs{ RTPConstants::VERDICT_CACHE_TTL_CLEAN_MS };
    uint32_t maliciousCacheTTLMs{ RTPConstants::VERDICT_CACHE_TTL_MALICIOUS_MS };
    size_t maxCacheSize{ RTPConstants::VERDICT_CACHE_SIZE };

    // Exclusions
    std::vector<std::wstring> excludedPaths;
    std::vector<std::wstring> excludedExtensions;
    std::vector<std::wstring> excludedProcesses;
    std::vector<uint32_t> excludedPids;
    std::vector<std::wstring> excludedHashes;
    std::vector<std::wstring> excludedPublishers;

    // Notifications
    bool notifyOnThreat{ true };
    bool notifyOnQuarantine{ true };
    bool notifyOnBlock{ true };
    NotificationSeverity minNotificationSeverity{ NotificationSeverity::WARNING };

    // Self-protection
    bool enableSelfProtection{ true };
    bool protectShadowStrikeProcesses{ true };
    bool protectShadowStrikeFiles{ true };
    bool protectShadowStrikeRegistry{ true };

    // Logging
    bool logAllEvents{ false };
    bool logBlockedOnly{ true };
    bool logPerformanceMetrics{ true };

    // Factory methods
    static RTPConfig CreateDefault() noexcept;
    static RTPConfig CreateHighSecurity() noexcept;
    static RTPConfig CreateHighPerformance() noexcept;
    static RTPConfig CreateServerOptimized() noexcept;
    static RTPConfig CreateWorkstationOptimized() noexcept;
};

/**
 * @struct RTPFileScanRequest
 * @brief Request to scan a file from kernel.
 */
struct alignas(64) RTPFileScanRequest {
    // File information
    std::wstring filePath;
    std::wstring dosPath;                    ///< DOS device path from kernel
    uint64_t fileId{ 0 };                    ///< File ID for deduplication
    uint64_t fileSize{ 0 };

    // Hash (may be pre-computed by driver)
    std::array<uint8_t, 32> sha256{ 0 };
    bool hashValid{ false };

    // Operation context
    EventType eventType{ EventType::FileOpen };
    uint32_t desiredAccess{ 0 };
    uint32_t createDisposition{ 0 };
    uint32_t createOptions{ 0 };

    // Process context
    uint32_t pid{ 0 };
    uint32_t tid{ 0 };
    std::wstring processName;
    std::wstring processPath;
    uint64_t processStartTime{ 0 };

    // User context
    std::wstring userSid;
    std::wstring userName;

    // Request metadata
    uint64_t requestId{ 0 };
    uint64_t timestamp{ 0 };
    ScanPriority priority{ ScanPriority::NORMAL };
    bool isBlocking{ true };                 ///< Kernel waiting for reply
    uint32_t timeoutMs{ RTPConstants::KERNEL_REPLY_TIMEOUT_MS };
};

/**
 * @struct RTPProcessNotifyRequest
 * @brief Process creation/termination notification from kernel.
 */
struct alignas(64) RTPProcessNotifyRequest {
    // Process information
    uint32_t pid{ 0 };
    uint32_t parentPid{ 0 };
    std::wstring imagePath;
    std::wstring commandLine;
    std::wstring currentDirectory;

    // Hashes
    std::array<uint8_t, 32> imageSha256{ 0 };
    bool hashValid{ false };

    // Creation flags
    bool isCreation{ true };                 ///< True = create, False = terminate
    uint64_t createTime{ 0 };
    uint64_t exitTime{ 0 };
    uint32_t exitCode{ 0 };

    // User context
    std::wstring userSid;
    std::wstring userName;
    uint32_t sessionId{ 0 };
    bool isElevated{ false };

    // Environment
    std::vector<std::pair<std::wstring, std::wstring>> environment;

    // Request metadata
    uint64_t requestId{ 0 };
    uint64_t timestamp{ 0 };
};

/**
 * @struct ImageLoadRequest
 * @brief Image (DLL) load notification from kernel.
 */
struct alignas(64) ImageLoadRequest {
    // Image information
    std::wstring imagePath;
    uint64_t imageBase{ 0 };
    uint64_t imageSize{ 0 };

    // Hashes
    std::array<uint8_t, 32> sha256{ 0 };
    bool hashValid{ false };

    // Process context
    uint32_t pid{ 0 };
    std::wstring processName;

    // Load context
    bool isSystemImage{ false };
    bool isKernelMode{ false };

    // Signature info
    bool isSigned{ false };
    std::wstring publisher;
    bool isValidSignature{ false };

    // Request metadata
    uint64_t requestId{ 0 };
    uint64_t timestamp{ 0 };
};

/**
 * @struct RegistryNotifyRequest
 * @brief Registry operation notification from kernel.
 */
struct alignas(64) RegistryNotifyRequest {
    // Operation
    EventType eventType{ EventType::RegistrySetValue };

    // Key information
    std::wstring keyPath;
    std::wstring valueName;
    uint32_t valueType{ 0 };
    std::vector<uint8_t> valueData;
    std::vector<uint8_t> previousData;

    // Process context
    uint32_t pid{ 0 };
    std::wstring processName;
    std::wstring processPath;

    // Classification
    bool isAutostartLocation{ false };
    bool isServiceLocation{ false };
    bool isSecuritySetting{ false };

    // Request metadata
    uint64_t requestId{ 0 };
    uint64_t timestamp{ 0 };
};

/**
 * @struct NetworkNotifyRequest
 * @brief Network operation notification from kernel.
 */
struct alignas(64) NetworkNotifyRequest {
    // Operation
    EventType eventType{ EventType::NetworkConnect };

    // Connection information
    std::wstring localAddress;
    uint16_t localPort{ 0 };
    std::wstring remoteAddress;
    uint16_t remotePort{ 0 };
    uint8_t protocol{ 0 };                   ///< TCP=6, UDP=17

    // DNS (if available)
    std::wstring hostName;

    // Process context
    uint32_t pid{ 0 };
    std::wstring processName;
    std::wstring processPath;

    // Classification
    bool isOutbound{ true };
    bool isInbound{ false };

    // Request metadata
    uint64_t requestId{ 0 };
    uint64_t timestamp{ 0 };
};

/**
 * @struct ScanResult
 * @brief Result of a file scan.
 */
struct alignas(64) ScanResult {
    // Primary result
    KernelVerdict verdict{ KernelVerdict::ALLOW };
    bool isThreat{ false };
    std::wstring threatName;
    std::wstring threatCategory;

    // Confidence
    uint8_t confidence{ 0 };                 ///< 0-100

    // Detection sources
    bool detectedBySignature{ false };
    bool detectedByHeuristic{ false };
    bool detectedByBehavior{ false };
    bool detectedByML{ false };
    bool detectedByCloud{ false };

    // Additional info
    std::vector<std::wstring> mitreIds;
    std::wstring description;
    uint8_t severity{ 0 };                   ///< 1-10

    // Remediation
    RemediationAction action{ RemediationAction::NONE };
    std::wstring quarantinePath;
    bool remediationSuccessful{ false };

    // Performance
    std::chrono::microseconds scanDuration{ 0 };
    bool fromCache{ false };

    // Error handling
    uint32_t errorCode{ 0 };
    std::wstring errorMessage;
};

/**
 * @struct ComponentStatus
 * @brief Status of a protection component.
 */
struct alignas(8) ComponentStatus {
    ComponentType type{ ComponentType::COMPONENT_COUNT };
    ProtectionComponentState state{ ProtectionComponentState::UNINITIALIZED };
    uint32_t errorCode{ 0 };
    std::wstring errorMessage;
    std::chrono::system_clock::time_point lastStateChange;
    uint64_t eventsProcessed{ 0 };
    uint64_t eventsBlocked{ 0 };
    bool isHealthy{ false };
};

/**
 * @struct ProtectionStatus
 * @brief Overall protection status.
 */
struct alignas(64) ProtectionStatus {
    // Overall state
    ProtectionState state{ ProtectionState::UNINITIALIZED };
    ProtectionMode mode{ ProtectionMode::BLOCK_KNOWN };
    bool isProtected{ false };

    // Component status
    std::array<ComponentStatus, static_cast<size_t>(ComponentType::COMPONENT_COUNT)> components;

    // Kernel driver status
    bool driverLoaded{ false };
    bool driverConnected{ false };
    std::wstring driverVersion;

    // Performance metrics
    uint32_t cpuUsagePercent{ 0 };
    uint64_t memoryUsageBytes{ 0 };
    uint32_t pendingScanCount{ 0 };
    double avgScanLatencyMs{ 0 };

    // Timestamps
    std::chrono::system_clock::time_point startTime;
    std::chrono::system_clock::time_point lastUpdate;
    std::chrono::seconds uptime{ 0 };

    // Issues
    std::vector<std::wstring> activeIssues;
    bool hasWarnings{ false };
    bool hasErrors{ false };
};

/**
 * @struct ThreatEvent
 * @brief Record of a threat detection event.
 */
struct alignas(64) ThreatEvent {
    // Event identity
    uint64_t eventId{ 0 };
    std::chrono::system_clock::time_point timestamp;

    // Threat details
    std::wstring threatName;
    std::wstring threatCategory;
    std::wstring threatFamily;
    uint8_t severity{ 0 };
    std::vector<std::wstring> mitreIds;

    // Target
    std::wstring filePath;
    std::array<uint8_t, 32> fileHash{ 0 };
    uint64_t fileSize{ 0 };

    // Context
    uint32_t pid{ 0 };
    std::wstring processName;
    std::wstring processPath;
    std::wstring userName;
    std::wstring machineName;

    // Response
    RemediationAction action{ RemediationAction::NONE };
    bool actionSuccessful{ false };
    std::wstring quarantinePath;

    // Detection method
    std::wstring detectionMethod;
    uint8_t confidence{ 0 };
};

/**
 * @struct PerformanceMetrics
 * @brief Real-time performance metrics.
 */
struct alignas(64) PerformanceMetrics {
    // Scan performance
    std::atomic<uint64_t> totalScans{ 0 };
    std::atomic<uint64_t> scansPerSecond{ 0 };
    std::atomic<uint64_t> avgScanTimeUs{ 0 };
    std::atomic<uint64_t> maxScanTimeUs{ 0 };
    std::atomic<uint64_t> scanTimeouts{ 0 };

    // Queue metrics
    std::atomic<uint32_t> pendingScanQueue{ 0 };
    std::atomic<uint32_t> maxQueueDepth{ 0 };
    std::atomic<uint64_t> queueWaitTimeUs{ 0 };

    // Cache metrics
    std::atomic<uint64_t> cacheHits{ 0 };
    std::atomic<uint64_t> cacheMisses{ 0 };
    std::atomic<uint32_t> cacheSize{ 0 };
    std::atomic<uint64_t> cacheEvictions{ 0 };

    // Resource usage
    std::atomic<uint32_t> cpuUsagePercent{ 0 };
    std::atomic<uint64_t> memoryUsageBytes{ 0 };
    std::atomic<uint32_t> threadCount{ 0 };
    std::atomic<uint64_t> handleCount{ 0 };

    // Kernel communication
    std::atomic<uint64_t> kernelMessages{ 0 };
    std::atomic<uint64_t> kernelReplies{ 0 };
    std::atomic<uint64_t> kernelTimeouts{ 0 };
    std::atomic<uint64_t> kernelErrors{ 0 };

    void Reset() noexcept;
};

/**
 * @struct RTPStatistics
 * @brief Comprehensive runtime statistics.
 */
struct alignas(64) RTPStatistics {
    // Event counts
    std::atomic<uint64_t> totalEvents{ 0 };
    std::atomic<uint64_t> fileEvents{ 0 };
    std::atomic<uint64_t> processEvents{ 0 };
    std::atomic<uint64_t> registryEvents{ 0 };
    std::atomic<uint64_t> networkEvents{ 0 };
    std::atomic<uint64_t> memoryEvents{ 0 };

    // Scan statistics
    std::atomic<uint64_t> totalScans{ 0 };
    std::atomic<uint64_t> cleanFiles{ 0 };
    std::atomic<uint64_t> infectedFiles{ 0 };
    std::atomic<uint64_t> suspiciousFiles{ 0 };
    std::atomic<uint64_t> puaFiles{ 0 };
    std::atomic<uint64_t> scanErrors{ 0 };

    /// @brief Files not examined because their content is not resident locally.
    /// Counted apart from scanErrors because a cloud placeholder is a platform
    /// constraint rather than a fault: a session-0 service cannot hydrate one, so
    /// the open fails with ERROR_CLOUD_FILE_ACCESS_DENIED every time. A non-zero
    /// value means files on this endpoint are going unexamined, which is a
    /// COVERAGE number, not an error rate.
    std::atomic<uint64_t> contentNotLocalNotExamined{ 0 };

    /// Files not examined because another process held them open.
    ///
    /// Counted apart from scanErrors for the same reason as the counter
    /// above: a sharing violation is a platform condition, not a fault in
    /// this product. In the 1.0.109 field run this class was 16,175 of the
    /// 16,348 error records, 15,979 of them from three ESE transaction logs
    /// held open by the BITS downloader, the WebCache and Windows Update -
    /// one of which was re-attempted 1,725 times. Folding those into
    /// scanErrors made that number meaningless and hid the 173 records that
    /// were genuine faults.
    std::atomic<uint64_t> lockedNotExamined{ 0 };

    /// Attempts skipped because the path was already known to be held open.
    ///
    /// This is a SUBSET of lockedNotExamined, not a separate class of file - the
    /// two must be read together. lockedNotExamined counts files not examined;
    /// this counts how many of those cost nothing to establish because the
    /// condition had already been proven within HELD_OPEN_TTL.
    ///
    /// It exists to make the TTL tunable against evidence rather than taste. In
    /// the 1.0.109 run one file was attempted 1,726 times at about 2.6 attempts
    /// per second and each attempt cost roughly 21 ms across six subsystems, so
    /// this number is what the five-second window is expected to remove - about
    /// 92 percent of them. If it stays near zero while lockedNotExamined is
    /// large, the suppression is not engaging and the TTL is too short; if the
    /// ratio approaches one, the window could be shortened at no cost.
    std::atomic<uint64_t> lockedAttemptsSuppressed{ 0 };

    /// How often the bounded held-open path set was dropped wholesale.
    ///
    /// Expected to stay at zero: 32 distinct paths hit the condition in the
    /// field run against a bound of 512. A non-zero value means either an
    /// unexpectedly wide population or a process cycling paths it holds open,
    /// and it matters because each clear costs one real re-attempt per path -
    /// so a climbing number is the suppression paying for itself and then
    /// throwing the result away.
    std::atomic<uint64_t> lockedPathSetCleared{ 0 };

    /// On-access requests answered without examination because the path did not
    /// exist and the access could not create content (read, execute, delete) -
    /// mostly the loader's search-order probes. See OnAccessPathState.hpp.
    std::atomic<uint64_t> absentPathsNotExamined{ 0 };

    /// On-access requests for a directory's own name, which has no content
    /// stream. Streams on a directory are not counted here: they are examined.
    std::atomic<uint64_t> directoriesNotExamined{ 0 };

    /// Deferred deep scans dropped because the file was gone or had become a
    /// directory by the time the scan ran - temporary files deleted after their
    /// create request was queued.
    std::atomic<uint64_t> deferredTargetsGone{ 0 };

    // Blocking statistics
    std::atomic<uint64_t> filesBlocked{ 0 };
    std::atomic<uint64_t> processesBlocked{ 0 };
    std::atomic<uint64_t> connectionsBlocked{ 0 };
    std::atomic<uint64_t> registryBlocked{ 0 };

    // Remediation statistics
    std::atomic<uint64_t> filesQuarantined{ 0 };
    std::atomic<uint64_t> filesDeleted{ 0 };
    std::atomic<uint64_t> filesCleaned{ 0 };
    std::atomic<uint64_t> processesTerminated{ 0 };

    /// @brief task 215: a process terminated because the off-hot-path signature
    ///        worker returned a full-strength Revoked verdict for the image a
    ///        responder had withheld action on, and the pid still ran that exact
    ///        image. Counted distinctly from processesTerminated so the revoked-
    ///        certificate response is visible on its own on the capacity line.
    std::atomic<uint64_t> revokedProcessTerminations{ 0 };

    /// @brief task 215: a Revoked verdict carried a withheld pid, but by the time
    ///        the worker reached it the pid had exited or been reused for a
    ///        different image, so nothing was terminated. A healthy, non-alarming
    ///        number; its absence would hide the PID-recycling guard never firing.
    std::atomic<uint64_t> revokedTerminationStalePid{ 0 };

    /// @brief Detections on files carrying a valid operating-system signature
    ///        where the DESTRUCTIVE action was withheld because the only
    ///        evidence was inferential (a heuristic, packer, polymorphism,
    ///        emulation or ML score) rather than an identification (a hash,
    ///        signature or threat-intel match).
    ///
    /// The detection itself is still counted in threatsDetected and still
    /// reported. This counts only the cases where we declined to quarantine.
    ///
    /// A non-zero value is NOT automatically good news: it means the heuristics
    /// are firing on signed operating-system binaries, which is worth
    /// investigating on its own. It exists so that condition is VISIBLE rather
    /// than either silently destructive or silently ignored. In the 1.0.93 field
    /// run this would have read 14, with five of them being repeat attempts on
    /// System32\urlmon.dll.
    std::atomic<uint64_t> signedFileRemediationWithheld{ 0 };

    /// @brief Deferred-deep-scan remediations withheld because the target was the
    ///        product's own verified intact binary matched by an IDENTIFICATION
    ///        (task 385). The shipped binaries carry the detection content the
    ///        shipped rules match, so a deep-scan tier self-matches them; this
    ///        counts how often a quarantine/terminate of our OWN binary was
    ///        withheld. Read in the periodic capacity log so a field run can tell
    ///        "the engine never self-matched" from "the withhold never ran" - the
    ///        signedFileRemediationWithheld lesson, a counter nobody read.
    std::atomic<uint64_t> ownBinaryIdentificationWithheld{ 0 };

    /// @brief Registry writes under a watched security key whose VALUE does not
    ///        impair any protection, so they were not reported as defense evasion.
    ///
    /// Reported so a field run can tell "no tampering occurred" from "the rule
    /// never ran". In the 1.0.113 run, before value qualification existed, this
    /// population was 257 log lines - 26 percent of every warning - and every one
    /// of them was Windows Defender maintaining its own configuration.
    std::atomic<uint64_t> defenderOperationalWritesIgnored{ 0 };

    /// Times a process-creation BLOCK was withheld because the configured
    /// protection mode is below BLOCK_SUSPICIOUS and the evidence was inferential
    /// (the OR of the five evasion detectors, which is a score with no named
    /// referent). This is the measurement that does not exist yet: until the
    /// verdict reply was wired, returning Block on that path did nothing, so no
    /// block has ever taken effect and there is no field data on how often those
    /// detectors fire on legitimate software. A high value on a real endpoint means
    /// raising the mode would start blocking that many process creations, and is
    /// the number to look at BEFORE recommending anyone raise it.
    std::atomic<uint64_t> processBlocksWithheldByMode{ 0 };

    /// Times an inference-only BLOCK was withheld because the target was one of our
    /// own installed binaries. Separate from the remediation counter above because
    /// it is a different action on a different path: this one is the on-access
    /// kernel verdict, so a non-zero value means our own heuristics tried to stop
    /// our own product from running. At zero it costs nothing; above zero it is the
    /// number that would have named the 1.0.93 UI outage directly, instead of
    /// leaving it to be inferred from an absence of IPC requests.
    std::atomic<uint64_t> ownBinaryBlockWithheld{ 0 };

    // Exclusion statistics
    std::atomic<uint64_t> excludedByPath{ 0 };
    std::atomic<uint64_t> excludedByExtension{ 0 };
    std::atomic<uint64_t> excludedByProcess{ 0 };
    std::atomic<uint64_t> excludedByHash{ 0 };

    // ------------------------------------------------------------------------
    // Capacity and deferral statistics
    //
    // Everything the fast paths move off the blocking path is counted here.
    // These are grouped deliberately: read on their own each one is just a
    // number, but read together they answer the only question that matters
    // when this product misbehaves - is work being DEFERRED, or DROPPED?
    // Deferral is a design choice; dropping is lost coverage. The pair of
    // queue-drop counters below is the boundary between the two.
    // ------------------------------------------------------------------------

    /// @brief Scans whose deep stages were handed to the background deep-scan
    ///        queue instead of holding the originating file operation open.
    ///        Counts EVERY deferral, not only budget overruns: the on-access
    ///        path defers the expensive stages by design, so this is the measure
    ///        of how much analysis moved off the blocking path rather than a
    ///        measure of how often the path ran late.
    std::atomic<uint64_t> scansDeferred{ 0 };

    /// @brief Microsoft-signature trust verdicts established off the kernel-reply
    ///        path and published to the file verdict cache.
    ///        This is the evidence that the trust fast path is actually warming.
    ///        If it stays at zero while scans climb, the tier is inert and every
    ///        file is taking the full pipeline on every access - which would look
    ///        identical to a working product from the outside, only slower, so it
    ///        needs its own number rather than being inferred from CPU use.
    std::atomic<uint64_t> signatureVerdictsCached{ 0 };

    /// @brief On-access metamorphic analyses that hit their time budget and were
    ///        therefore requeued for a full off-path examination.
    ///        Worth its own number: if this climbs steadily the in-line budget is
    ///        too tight for real files and the deferred queue is carrying the
    ///        actual detection work, which is a very different operating regime
    ///        from the budget rarely being reached.
        std::atomic<uint64_t> metamorphicTruncated{ 0 };
        std::atomic<uint64_t> vmEvasionAnalysisTruncated{ 0 };
        std::atomic<uint64_t> debuggerEvasionAnalysisTruncated{ 0 };

        /**
         * @brief Times the process evasion analysis hit its deadline.
         *
         * NOT requeued, unlike its four siblings, and that is deliberate rather than
         * an omission: the requeue those stages perform buys the deferred FILE tiers
         * and cannot finish an evasion analysis, because ScanEngine references none of
         * these detectors. For a process-subject analysis there is no equivalent
         * deferred route at all, so this counter is a pure measure of coverage cut
         * short - if it is ever non-trivial in the field, the answer is to move the
         * analysis off this thread, not to raise the budget.
         */
        std::atomic<uint64_t> processEvasionAnalysisTruncated{ 0 };

        /// @brief Times the environment evasion analysis hit its deadline and was requeued.
        std::atomic<uint64_t> environmentEvasionAnalysisTruncated{ 0 };

        /// @brief Times the network evasion analysis hit its deadline and was requeued.
        std::atomic<uint64_t> networkEvasionAnalysisTruncated{ 0 };

    /// @brief Target processes found to carry sandbox-evasion capability.
        ///
    /// Produced by the deferred deep-scan thread, which is the only caller of
    /// SandboxEvasionDetector's target analysis. Before that wiring the analysis
    /// had NO production caller, so this product's only T1012 and T1057
    /// attributions had never been produced on an endpoint. A zero here means
    /// either that nothing analysed carries the capability or that the feed has
    /// stopped; the detector's own totalScans distinguishes the two.
    std::atomic<uint64_t> sandboxEvasionCapabilityDetected{ 0 };

    /// @brief On-access packer analyses that did not complete in line - budget
    ///        exhausted or file over the in-line size bound - and were requeued
    ///        for full off-path analysis. Same reasoning as metamorphicTruncated:
    ///        it distinguishes "the bound is rarely reached" from "the deferred
    ///        queue is quietly doing all the real work".
    std::atomic<uint64_t> packerDeferred{ 0 };

    /// @brief Process creations where the synchronous evasion suite ran out of its
    ///        time budget and later detectors were skipped.
    ///        This number is the whole justification for the budget being a chosen
    ///        value rather than a measured one: at zero, the bound costs nothing and
    ///        no detection is being skipped. Above zero it is evidence that either
    ///        the budget is too tight or a detector is misbehaving, and it names the
    ///        stage in the log so the next question is answerable.
    std::atomic<uint64_t> processNotifyBudgetExceeded{ 0 };

    /// @brief Process creations where the handler passed the point at which its
    ///        verdict can still reach the driver, so remaining work whose ONLY
    ///        product is that verdict was skipped.
    ///
    ///        A SEPARATE NUMBER FROM processNotifyBudgetExceeded ON PURPOSE, and
    ///        the two mean materially different things. That one says the
    ///        inference-class evasion detectors ran out of their sub-budget and
    ///        the remainder was deferred - recoverable, and expected to happen
    ///        occasionally under load. This one says the driver is about to give
    ///        up waiting and fail open, which means every process creation in
    ///        that window starts without our answer. Folding them into one
    ///        counter would let the serious condition hide inside the routine
    ///        one, and a number that does not distinguish them cannot answer the
    ///        question it exists for.
    std::atomic<uint64_t> processNotifyReplyHorizonExceeded{ 0 };

    /// @brief Cost of the two UNBOUNDED stages that run on OnKernelProcessNotify
    ///        BEFORE any deadline exists (task 185): AntiDebug::OnKernelProcess-
    ///        Notify, and CertificateValidator::OnKernelProcessCreate - the
    ///        latter opens the process image to build a certificate chain on
    ///        EVERY creation, on the callback the kernel blocks CreateProcess on.
    ///        Recorded as count, summed microseconds and worst-case microseconds
    ///        per stage, so a field run can choose between an internal deadline,
    ///        moving the work to a worker, or accepting it as measured-cheap.
    ///        MEASUREMENT ONLY: neither stage is gated or changed by this.
    std::atomic<uint64_t> antiDebugProcNotifyCount{ 0 };
    std::atomic<uint64_t> antiDebugProcNotifyTotalUs{ 0 };
    std::atomic<uint64_t> antiDebugProcNotifyMaxUs{ 0 };
    std::atomic<uint64_t> certProcCreateCount{ 0 };
    std::atomic<uint64_t> certProcCreateTotalUs{ 0 };
    std::atomic<uint64_t> certProcCreateMaxUs{ 0 };

    /**
     * @brief Blocks a registrant asked for on process TERMINATION, which cannot
     *        be honoured.
     *
     * Above zero means a registered process-notify callback set shouldBlock on
     * the exit branch, where the driver arms no verdict wait and the process is
     * already leaving. That is a defect in the registrant, not in this module,
     * and it is counted because the alternative is discarding the request in
     * silence - which is how a caller keeps believing it is enforcing something.
     */
    std::atomic<uint64_t> processExitBlockRequestsIgnored{ 0 };

    /// @brief Files whose content exceeded the configured real-time scan size
    ///        bound and were handed to the background deep-scan worker instead
    ///        of being read on the blocking path.
    ///        Its own counter because the bound is operator-configurable: if this
    ///        climbs on a normal workload the bound is set too low for this
    ///        machine and real analysis is being pushed off the fast path
    ///        wholesale, which is a different regime from it engaging rarely.
    std::atomic<uint64_t> oversizeDeferred{ 0 };

    /// @brief Deep-scan deferrals discarded because the queue was already full.
    ///        THIS IS THE ONE COUNTER HERE THAT MEANS LOST COVERAGE. Every other
    ///        number in this block records analysis that moved in time; this one
    ///        records analysis that will not happen at all, because the file was
    ///        evicted before a worker reached it. It existed only as a log line
    ///        before, which meant the question "did we drop any?" could only be
    ///        answered by grepping and counting text - and a burst of drops is
    ///        exactly when nobody is reading the log.
    std::atomic<uint64_t> deepScanQueueDropped{ 0 };

    /// @brief Signature-trust determinations discarded because the queue was full.
    ///        Less severe than a dropped deep scan: nothing is unexamined, the
    ///        trust cache simply warms more slowly and those files take the full
    ///        local pipeline again on their next access. Counted separately for
    ///        exactly that reason - conflating it with lost coverage would
    ///        overstate the harm and hide the one number that does mean harm.
    std::atomic<uint64_t> sigDetermQueueDropped{ 0 };

    /// @brief Process-notify fan-out events discarded because the off-thread queue
    ///        was already full. Lost coverage of the SAME class as a dropped deep
    ///        scan: the ransomware/script fan-out for that event - a VSS-delete
    ///        classification, a script-launch detection, a per-pid state erase -
    ///        will not run. Zero under normal load, where the worker empties the
    ///        queue far faster than it fills; non-zero only under a process storm,
    ///        where the synchronous predecessor FROZE every process creation
    ///        instead. A counted drop is the strictly better failure, so it is
    ///        counted, never silent, and reported at a bounded rate like the
    ///        deep-scan queue.
    std::atomic<uint64_t> processNotifyQueueDropped{ 0 };

    /// @brief Threats THIS PRODUCT identified.
    ///
    ///        Incremented only where analysis reached a conviction: a scan
    ///        returning Infected, a metamorphic or malware-specific packer block,
    ///        a vulnerable or unsigned driver refused at image load, a script
    ///        scanner block, a suspicious IOCTL. One increment means one thing
    ///        this product decided was a threat.
    ///
    ///        IT USED TO MEAN LESS THAN THAT. The declaration here read "unified
    ///        across all detection methods", and five sites in
    ///        OnKernelGenericEvent incremented it on the mere ARRIVAL of a kernel
    ///        message - a named-pipe create, a file rollback - with no analysis
    ///        between the message and the count. A named pipe existing is not a
    ///        threat. The 1.0.99 field log shows the consequence: threats=34933
    ///        alongside infected=0 suspicious=0 blocked=0, and one interval where
    ///        it advanced by 8,492 while scans advanced by ZERO. A detection
    ///        counter that moves while nothing is scanned is not reporting
    ///        detections, and next to three zeroes it is actively misleading.
    ///
    ///        The three counters below are deliberately not summed into one. They
    ///        answer different questions - what did we convict, what did the
    ///        driver convict, and is the telemetry feed alive - and a reader
    ///        cannot recover any of them from a total.
    std::atomic<uint64_t> threatsDetected{ 0 };

    /// @brief Threats the KERNEL identified and reported to us.
    ///
    ///        The driver's own ransomware heuristics, its behavioural engine and
    ///        its self-protection denials are real detections, but they are made
    ///        below us and correspond to no file we scanned. Counting them in
    ///        threatsDetected made that counter unable to answer "how much did
    ///        our own pipeline find", and counting them nowhere would have hidden
    ///        the driver's contribution entirely.
    std::atomic<uint64_t> kernelThreatAlerts{ 0 };

    /// @brief Kernel events forwarded for correlation that are NOT detections.
    ///
    ///        A named-pipe create or connect is ordinary Windows behaviour routed
    ///        to BehaviorBlocker as context (T1570 / T1021.002 correlation). A
    ///        file-rollback notification reports a recovery the kernel already
    ///        performed, and the alert that triggered it was counted when it
    ///        arrived - counting the rollback as well would double-count one
    ///        incident.
    ///
    ///        Worth its own number rather than none: this is the counter that
    ///        distinguishes "the kernel telemetry feed is alive" from "the feed is
    ///        dead", and a dead feed is invisible in every other statistic here.
    std::atomic<uint64_t> kernelTelemetryEvents{ 0 };

    /// @brief Kernel handle alerts whose SOURCE was this process, not reported as
    ///        suspicious.
    ///
    ///        This service opens full-access handles to system processes by
    ///        design - ProcessProtection hardening them, memory scanning, trust
    ///        determination - and the kernel's object callback scores exactly that
    ///        shape as suspicious. The 1.0.99 field log shows the result: all
    ///        EIGHT "Suspicious handle operation" warnings named our own pid as
    ///        the source, with scores of 110 and 135 and PROCESS_ALL_ACCESS.
    ///
    ///        Not merely log noise. The alert was routed on to ProcessProtection,
    ///        which filters it against the protected-process set and can raise a
    ///        blocked-access alert - so the product could accuse itself of
    ///        attacking itself. Feeding our own activity into a suspicion score is
    ///        also how 1.0.95 terminated 37 process trees.
    ///
    ///        Counted rather than silently dropped: a self-exemption that grows
    ///        without anybody seeing it is the failure mode this project has paid
    ///        for repeatedly.
    std::atomic<uint64_t> ownHandleOperationsNotFlagged{ 0 };

    // Performance metrics
    PerformanceMetrics performance;

    // Timestamps
    std::chrono::system_clock::time_point startTime;
    std::chrono::system_clock::time_point lastReset;

    void Reset() noexcept;
};

// ============================================================================
// CALLBACK TYPE DEFINITIONS
// ============================================================================

/**
 * @brief Callback for file scan requests (can override verdict).
 * @param request The scan request
 * @param result The scan result (can be modified)
 * @return True to use modified result, false to use original
 */
using RTPFileScanCallback = std::function<bool(
    const RTPFileScanRequest& request,
    ScanResult& result
)>;

/**
 * @brief Callback for process creation AND termination events.
 *
 * NAMED FOR WHAT IT CARRIES. This is dispatched on both branches of the kernel
 * process notification, not on creation alone, and the request already says which
 * via RTPProcessNotifyRequest::isCreation. The former name said "Create", which
 * made the termination dispatch read as an oversight when it is deliberate: an
 * exit notification is genuinely useful to a registrant doing per-process state
 * cleanup, and that is why the exit branch is not gated by the reply horizon.
 *
 * @param request The process notification; test request.isCreation to tell the
 *        two apart, because the same callback receives both.
 * @param shouldBlock Set to true to block process CREATION. IGNORED ON
 *        TERMINATION, and that is a platform fact rather than a policy choice:
 *        the driver arms a verdict wait only inside its IsCreation branch
 *        (ProcessNotify.c), so a block requested for an exiting process cannot
 *        be delivered anywhere, and the process it names is already leaving.
 *        Such requests are counted and reported, never honoured, so this seam
 *        cannot appear to offer enforcement it is unable to perform.
 */
using RTPProcessNotifyCallback = std::function<void(
    const RTPProcessNotifyRequest& request,
    bool& shouldBlock
)>;

/**
 * @brief Callback for threat detection events.
 * @param event The threat event details
 */
using ThreatDetectionCallback = std::function<void(
    const ThreatEvent& event
)>;

/**
 * @brief Callback for protection state changes.
 * @param previousState Previous state
 * @param newState New state
 * @param reason Reason for change
 */
using StateChangeCallback = std::function<void(
    ProtectionState previousState,
    ProtectionState newState,
    std::wstring_view reason
)>;

/**
 * @brief Callback for component status changes.
 * @param component The component
 * @param previousState Previous state
 * @param newState New state
 */
using ComponentStatusCallback = std::function<void(
    ComponentType component,
    ProtectionComponentState previousState,
    ProtectionComponentState newState
)>;

/**
 * @brief Callback for user notifications.
 * @param severity Notification severity
 * @param title Notification title
 * @param message Notification message
 * @param threatEvent Associated threat event (if any)
 */
using UserNotificationCallback = std::function<void(
    NotificationSeverity severity,
    std::wstring_view title,
    std::wstring_view message,
    const std::optional<ThreatEvent>& threatEvent
)>;

// ============================================================================
// MAIN CLASS DEFINITION
// ============================================================================

/**
 * @class RealTimeProtection
 * @brief Singleton controller for the active protection service.
 *
 * This class serves as the central orchestrator for all real-time protection
 * functionality. It manages the lifecycle of protection components, handles
 * kernel communication, coordinates scanning, and enforces security policies.
 *
 * Thread Safety:
 * All public methods are thread-safe. Event handlers may be called concurrently
 * from multiple kernel threads.
 *
 * Usage Example:
 * @code
 * auto& rtp = RealTimeProtection::Instance();
 * 
 * // Configure with high security settings
 * auto config = RTPConfig::CreateHighSecurity();
 * rtp.UpdateConfig(config);
 * 
 * // Register threat callback
 * rtp.RegisterThreatDetectionCallback([](const ThreatEvent& event) {
 *     LogThreat(event);
 *     NotifySOC(event);
 * });
 * 
 * // Start protection
 * if (!rtp.Start()) {
 *     HandleStartupFailure();
 * }
 * 
 * // Check status periodically
 * auto status = rtp.GetStatus();
 * if (!status.isProtected) {
 *     AlertAdministrators(status);
 * }
 * @endcode
 */

// ============================================================================
// OFF-THREAD PROCESS-NOTIFY FAN-OUT (task 186)
// ============================================================================
//
// The ransomware (and, once task 177 lands, script) process-notify fan-out must
// not run on the thread the kernel blocks CreateProcess on. Its results are
// reply-independent: the dispatch is void and OnKernelProcessNotify returns
// Allow on the next statement, so the kernel owes it nothing. Yet it ran
// synchronously and unbounded on the one path that must stay bounded (the 500 ms
// PN_VERDICT_REPLY_TIMEOUT_MS reply horizon). It is moved behind a bounded
// hand-off: the kernel handler copies the event and returns, and a single worker
// thread drains the queue and runs the fan-out off the reply path.
//
// These two declarations are the pure, lock-free core of that hand-off, kept out
// of the .cpp Impl so the admission policy can be unit-tested without standing up
// the service.

/// A kernel process create/exit event captured BY VALUE for off-thread fan-out.
/// The strings are OWNED copies on purpose: the originals are stack locals in
/// OnKernelProcessNotify (imagePath, commandLine) and are gone by the time the
/// worker thread runs, so a reference or a view would dangle.
struct ProcessNotifyEvent {
    std::uint32_t pid{ 0 };
    std::uint32_t parentPid{ 0 };
    std::wstring  imagePath;
    std::wstring  commandLine;
    bool          isCreation{ false };
};

namespace Detail {

/// Admit one event into a bounded FIFO, mirroring the deferred deep-scan queue's
/// drop-oldest-and-count policy (QueueDeferredDeepScan in RealTimeProtection.cpp).
///
/// Returns true iff the queue was already at @p capacity and the OLDEST entry had
/// to be evicted to make room - the caller counts that drop and reports it at a
/// bounded rate, exactly as the deep-scan path does. Returns false when the event
/// was admitted without loss.
///
/// NO DEDUPLICATION, unlike the deep-scan queue. That queue keys on path because
/// one busy file produces many identical opens; here every event is a distinct
/// point in a pid's lifecycle, and collapsing two would drop a create or an exit.
/// The exit is what erases per-pid detector state, so dropping it would leak that
/// state rather than merely delay analysis.
///
/// Pure: no locking, no threads, deterministic. The caller holds the queue mutex;
/// this function only mutates @p queue and reports whether it dropped.
inline bool AdmitProcessNotifyEvent(std::deque<ProcessNotifyEvent>& queue,
                                    ProcessNotifyEvent ev,
                                    std::size_t capacity) noexcept {
    if (capacity == 0) {
        // A zero-capacity queue can hold nothing; admitting would grow it without
        // bound, the exact failure the bound exists to prevent. Report a drop and
        // queue nothing. Never reached in the product (capacity is a positive
        // compile-time constant); this only keeps the function total.
        return true;
    }
    bool dropped = false;
    if (queue.size() >= capacity) {
        queue.pop_front();  // drop the OLDEST; size >= capacity >= 1, so non-empty
        dropped = true;
    }
    queue.push_back(std::move(ev));
    return dropped;
}

/// Extract a wide (UTF-16) path that trails a fixed-size kernel message header,
/// bounding it by BOTH the declared length and what was actually delivered.
///
/// This is the parse used for FilterMessageType_DeferredScanRequest (task 376),
/// factored out so the bounds arithmetic is unit-testable without a kernel
/// message struct in this header. @p declaredPathBytes is the length the frame
/// claims (FILE_SCAN_REQUEST::PathLength); it is NEVER trusted on its own -
/// trusting it would read past the payload for any frame whose claim exceeds its
/// delivered size, the defect class behind task 91's malformed frames.
///
/// Returns nullopt for: null buffer, a payload shorter than the fixed header, a
/// usable path under one wchar_t, or an all-NUL/empty path. Otherwise the path
/// with any trailing NULs removed. An odd declared length is floored to even,
/// because a UTF-16 path cannot occupy an odd number of bytes.
///
/// Pure: no allocation beyond the returned string, no locking, deterministic.
inline std::optional<std::wstring> ExtractBoundedWidePath(
        const std::uint8_t* payload,
        std::size_t payloadSize,
        std::size_t fixedHeaderSize,
        std::size_t declaredPathBytes) {
    if (payload == nullptr || payloadSize < fixedHeaderSize) {
        return std::nullopt;
    }
    const std::size_t availableBytes = payloadSize - fixedHeaderSize;
    std::size_t pathBytes = declaredPathBytes;
    if (pathBytes > availableBytes) {
        pathBytes = availableBytes;   // clamp the claim to what arrived
    }
    pathBytes &= ~static_cast<std::size_t>(1);   // UTF-16: even bytes only
    if (pathBytes < sizeof(wchar_t)) {
        return std::nullopt;
    }
    const auto* chars = reinterpret_cast<const wchar_t*>(payload + fixedHeaderSize);
    std::wstring path(chars, pathBytes / sizeof(wchar_t));
    while (!path.empty() && path.back() == L'\0') {
        path.pop_back();
    }
    if (path.empty()) {
        return std::nullopt;
    }
    return path;
}

/// Task 385 follow-up 3. Pure policy for the deferred-deep-scan remediation gate:
/// given the three independent proofs that a remediation target is the product's
/// OWN verified intact binary, decide whether an IDENTIFICATION-class detection's
/// DESTRUCTIVE action (quarantine / terminate) must be withheld. Detection itself
/// is never affected - it has already been counted and is still logged; only the
/// destructive action is in question here.
///
/// The product's shipped service and driver legitimately carry the very strings
/// the shipped rules detect (metsrv, ReflectiveLoader, the DITEKSHEN
/// Defender-disable value names, the VM-evasion driver names), so a deep-scan tier
/// self-matches them - field-measured as 14 YARA convictions of
/// ShadowStrikePhantomService.exe in 22 minutes, which tried to quarantine and
/// terminate the service (task 385). Quarantining our own binary is never a
/// correct response to the engine recognising its own detection content.
///
/// All three proofs must hold, and each is necessary so a planted or trojanised
/// file at our own path stays fully covered and remediates as before:
///   @p isOwnInstalledBinary     the path is one of our install-tree binaries;
///   @p firstPartyVerifiedSigner it carries a VALID signature from our own
///                               code-signing identity (chain verified, not a
///                               stolen certificate) - a replacement is unsigned
///                               or foreign-signed and fails here;
///   @p baselineContradicts      TRUE iff tamper-protection tracks a baseline for
///                               this path AND the on-disk bytes no longer match
///                               it (Modified / Corrupted / Unauthorized); such a
///                               file was replaced since install and is NOT exempt
///                               even at our own path. An absent or indeterminate
///                               baseline does NOT contradict, so a
///                               tamper-protection outage cannot turn this into
///                               self-quarantine of a genuine binary.
///
/// Pure: no allocation, no locking, deterministic.
[[nodiscard]] inline bool WithholdOwnBinaryIdentificationRemediation(
        bool isOwnInstalledBinary,
        bool firstPartyVerifiedSigner,
        bool baselineContradicts) noexcept {
    return isOwnInstalledBinary && firstPartyVerifiedSigner && !baselineContradicts;
}

/// Map the kernel's thread-injection verdict (forwarded in the tail of
/// SHADOWSTRIKE_THREAD_NOTIFICATION, task 130) to a user-mode alert decision.
/// Pure and free of AlertSystem and driver types so the mapping is unit-testable
/// in isolation.
///
/// The driver already analysed the thread start address (unbacked / RWX /
/// shellcode) and scored it; TnpCalculateRiskLevel maps score >= 500 to High and
/// >= 700 to Critical, which is exactly the kernel's own actionable threshold
/// (TN_INJECTION_SCORE_THRESHOLD = 500). An alert is therefore raised only at
/// High or above: a benign process-startup remote thread scores about 100 (Low)
/// and is never surfaced. severityRank mirrors TN_RISK_LEVEL (3 High, 4 Critical).
struct ThreadInjectionVerdict {
    bool shouldAlert{ false };
    int severityRank{ 0 };
    std::string details;
};

inline ThreadInjectionVerdict EvaluateThreadInjection(std::uint32_t creatorPid,
                                                      std::uint32_t targetPid,
                                                      std::uint32_t injectionScore,
                                                      std::uint32_t indicators,
                                                      std::uint32_t riskLevel,
                                                      std::uint64_t startAddress) {
    ThreadInjectionVerdict v;
    v.shouldAlert = (riskLevel >= 3u);              // TnRiskHigh
    v.severityRank = (riskLevel >= 4u) ? 4 : (v.shouldAlert ? 3 : 0);
    if (!v.shouldAlert) {
        return v;
    }

    // Decode the security-relevant indicator bits. The values mirror
    // TN_INJECTION_INDICATOR in PhantomSensor ThreadNotify.h; it is a stable wire
    // ABI, so the small duplication here is intentional and low-risk.
    std::string ind;
    const auto add = [&ind](bool set, const char* name) {
        if (set) { if (!ind.empty()) { ind += ","; } ind += name; }
    };
    add((indicators & 0x00000001u) != 0u, "remote-thread");
    add((indicators & 0x00000002u) != 0u, "suspended-start");
    add((indicators & 0x00000004u) != 0u, "unbacked-start");
    add((indicators & 0x00000008u) != 0u, "rwx-start");
    add((indicators & 0x00000080u) != 0u, "cross-session");
    add((indicators & 0x00004000u) != 0u, "shellcode");

    // Format the start address as hex without pulling in <cstdio>.
    std::string hex;
    {
        std::uint64_t x = startAddress;
        if (x == 0u) {
            hex = "0x0";
        } else {
            static const char* const kDigits = "0123456789ABCDEF";
            while (x != 0u) { hex.insert(hex.begin(), kDigits[x & 0xFu]); x >>= 4; }
            hex = "0x" + hex;
        }
    }

    v.details = "Remote-thread injection (T1055.001): injector PID " +
                std::to_string(creatorPid) + " -> target PID " +
                std::to_string(targetPid) + " | start: " + hex +
                " | score: " + std::to_string(injectionScore);
    if (!ind.empty()) {
        v.details += " | indicators: " + ind;
    }
    return v;
}

/// Most characters of one detection's technical details that a log line carries.
inline constexpr std::size_t kDetectionDetailsLogLimit = 512;

/// Render untrusted text as one log field: at most @p limit characters, then a marker.
///
/// A detection's technical details can quote text the analysed process controls - its
/// command line, its image path, a handle holder's image path - so the field must not be
/// able to end or forge a log line, or to disappear in the UTF-8 conversion:
///   - control characters (U+0000-U+001F, U+007F-U+009F), the line and paragraph
///     separators (U+2028, U+2029) and the bidirectional controls (U+061C, U+200E,
///     U+200F, U+202A-U+202E, U+2066-U+2069) are written as \uXXXX;
///   - so is an unpaired surrogate. Utils::StringUtils::ToNarrow converts with
///     WC_ERR_INVALID_CHARS and returns an empty string for the whole input otherwise,
///     which a cut through a surrogate pair would also cause;
///   - a cut never splits a surrogate pair or an escape, and is followed by
///     "...[+N chars]", N counting the input characters left out.
///
/// Pure: no locking, deterministic.
[[nodiscard]] inline std::wstring BoundedLogField(std::wstring_view text, std::size_t limit) {
    const auto escaped = [](wchar_t c) noexcept {
        return c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == 0x2028 || c == 0x2029 ||
               c == 0x061C || c == 0x200E || c == 0x200F || (c >= 0x202A && c <= 0x202E) ||
               (c >= 0x2066 && c <= 0x2069);
    };
    const auto isHigh = [](wchar_t c) noexcept { return c >= 0xD800 && c <= 0xDBFF; };
    const auto isLow = [](wchar_t c) noexcept { return c >= 0xDC00 && c <= 0xDFFF; };
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";

    std::wstring out;
    std::size_t next = 0;
    while (next < text.size()) {
        const wchar_t c = text[next];
        wchar_t piece[6] = {};
        std::size_t pieceLength = 1;
        std::size_t consumed = 1;
        if (isHigh(c) && next + 1 < text.size() && isLow(text[next + 1])) {
            piece[0] = c;
            piece[1] = text[next + 1];
            pieceLength = 2;
            consumed = 2;
        } else if (isHigh(c) || isLow(c) || escaped(c)) {
            piece[0] = L'\\';
            piece[1] = L'u';
            piece[2] = kHex[(c >> 12) & 0xF];
            piece[3] = kHex[(c >> 8) & 0xF];
            piece[4] = kHex[(c >> 4) & 0xF];
            piece[5] = kHex[c & 0xF];
            pieceLength = 6;
        } else {
            piece[0] = c;
        }
        if (out.size() + pieceLength > limit) {
            break;
        }
        out.append(piece, pieceLength);
        next += consumed;
    }
    if (next < text.size()) {
        out += L"...[+" + std::to_wstring(text.size() - next) + L" chars]";
    }
    return out;
}

}  // namespace Detail

class RealTimeProtection {
public:
    // ========================================================================
    // SINGLETON ACCESS
    // ========================================================================

    /**
     * @brief Gets the singleton instance of RealTimeProtection.
     * @return Reference to the singleton instance.
     */
    static RealTimeProtection& Instance();

    // ========================================================================
    // LIFECYCLE MANAGEMENT
    // ========================================================================

    /**
     * @brief Starts the Real-Time Protection service.
     * 
     * This initializes all protection components, connects to the kernel
     * driver, and begins active monitoring.
     * 
     * @return True if protection is active.
     */
    bool Start();

    /**
     * @brief Stops the service and disconnects from the kernel.
     * 
     * Gracefully shuts down all components and releases resources.
     */
    void Stop();

    /**
     * @brief Restarts the protection service.
     * @return True if restart succeeded.
     */
    bool Restart();

    /**
     * @brief Pauses protection temporarily.
     * @param durationMs Duration to pause in milliseconds (0 = indefinite).
     * @param reason Reason for pausing.
     * @return True if pause succeeded.
     */
    bool Pause(uint32_t durationMs = 0, std::wstring_view reason = L"");

    /**
     * @brief Resumes protection after pause.
     * @return True if resume succeeded.
     */
    bool Resume();

    /**
     * @brief Checks if protection is currently active.
     * @return True if fully operational.
     */
    [[nodiscard]] bool IsActive() const noexcept;

    /**
     * @brief Gets the current protection state.
     * @return Current state.
     */
    [[nodiscard]] ProtectionState GetState() const noexcept;

    // ========================================================================
    // CONFIGURATION
    // ========================================================================

    /**
     * @brief Updates runtime configuration.
     * @param config New configuration settings.
     * @return True if update succeeded.
     * @note Some changes may require restart to take effect.
     */
    bool UpdateConfig(const RTPConfig& config);

    /**
     * @brief Gets the current configuration.
     * @return Current configuration (copy for thread safety).
     */
    [[nodiscard]] RTPConfig GetConfig() const;

    /**
     * @brief Sets the protection mode.
     * @param mode New protection mode.
     */
    void SetProtectionMode(ProtectionMode mode);

    /**
     * @brief Gets the current protection mode.
     * @return Current mode.
     */
    [[nodiscard]] ProtectionMode GetProtectionMode() const noexcept;

    /**
     * @brief Sets the vulnerable-driver (BYOVD) response policy.
     * @param policy Off (default), AlertOnly, or Block. Owner decision, task 252.
     */
    void SetVulnerableDriverPolicy(VulnerableDriverPolicy policy) noexcept;

    /**
     * @brief Gets the current vulnerable-driver (BYOVD) response policy.
     */
    [[nodiscard]] VulnerableDriverPolicy GetVulnerableDriverPolicy() const noexcept;

    /**
     * @brief Enable or disable automatic quarantine of detected threats
     *        (the "Automatically quarantine threats" Home setting).
     *
     * On by default. When disabled, detection is unchanged - threats are still
     * identified, counted, logged and blocked on-access by the kernel verdict -
     * but the engine's automatic quarantine MOVE is withheld so the user can
     * review and quarantine manually. Detection is never weakened by this
     * setting; only the destructive auto-action is gated. Thread-safe and
     * order-immune (a process-wide atomic).
     */
    void SetAutoQuarantineEnabled(bool enabled) noexcept;

    /**
     * @brief Whether automatic quarantine of detected threats is enabled.
     */
    [[nodiscard]] bool IsAutoQuarantineEnabled() const noexcept;

    /**
     * @brief Enable or disable real-time file protection (the "Real-time file
     *        protection" Home setting).
     *
     * On by default. When disabled, the kernel's on-access file-scan requests are
     * answered Allow without scanning, so no file is scanned or blocked in real
     * time. This gates ONLY the file path: process, image-load, registry and
     * network monitoring continue, and manual/on-demand scans are unaffected.
     * Off is the user's explicit choice; a corrupt config fails safe to on.
     * Thread-safe and order-immune (a process-wide atomic).
     */
    void SetRealtimeFileProtectionEnabled(bool enabled) noexcept;

    /**
     * @brief Whether real-time file protection is enabled.
     */
    [[nodiscard]] bool IsRealtimeFileProtectionEnabled() const noexcept;

    /**
     * @brief Enable or disable blocking of potentially-unwanted programs (the
     *        "Detect potentially unwanted programs" Home setting; ON = block).
     *
     * On by default. When enabled, a PUA/PUP detection is blocked on-access. When
     * disabled, a PUA is still detected, counted, logged and reported to the user
     * (a notification is raised), but it is NOT blocked. This never affects
     * malware - an Infected verdict always blocks regardless - and never suppresses
     * the detection itself; it gates only the block action on a PUA verdict.
     * Thread-safe and order-immune (a process-wide atomic).
     */
    void SetBlockPotentiallyUnwanted(bool enabled) noexcept;

    /**
     * @brief Whether blocking of potentially-unwanted programs is enabled.
     */
    [[nodiscard]] bool IsBlockPotentiallyUnwantedEnabled() const noexcept;

    // ========================================================================
    // EXCLUSION MANAGEMENT
    // ========================================================================

    /**
     * @brief Adds a path exclusion.
     * @param path Path to exclude (supports wildcards).
     * @return True if added successfully.
     */
    bool AddPathExclusion(const std::wstring& path);

    /**
     * @brief Removes a path exclusion.
     * @param path Path to remove.
     * @return True if removed.
     */
    bool RemovePathExclusion(const std::wstring& path);

    /**
     * @brief Adds a process exclusion.
     * @param processName Process name or path.
     * @return True if added.
     */
    bool AddProcessExclusion(const std::wstring& processName);

    /**
     * @brief Removes a process exclusion.
     * @param processName Process name or path.
     * @return True if removed.
     */
    bool RemoveProcessExclusion(const std::wstring& processName);

    /**
     * @brief Adds a hash exclusion.
     * @param hash SHA256 hash to exclude.
     * @return True if added.
     */
    bool AddHashExclusion(const std::wstring& hash);

    /**
     * @brief Removes a hash exclusion.
     * @param hash SHA256 hash.
     * @return True if removed.
     */
    bool RemoveHashExclusion(const std::wstring& hash);

    /**
     * @brief Adds a temporary PID exclusion.
     * @param pid Process ID to exclude.
     * @param durationMs Duration in milliseconds.
     * @return True if added.
     */
    bool AddTemporaryPidExclusion(uint32_t pid, uint32_t durationMs);

    /**
     * @brief Clears all exclusions.
     */
    void ClearAllExclusions();

    /**
     * @brief Gets all current exclusions.
     * @return Map of exclusion type to list of exclusions.
     */
    [[nodiscard]] std::unordered_map<std::wstring, std::vector<std::wstring>> GetExclusions() const;

    // ========================================================================
    // STATUS AND MONITORING
    // ========================================================================

    /**
     * @brief Gets comprehensive protection status.
     * @return Current status.
     */
    [[nodiscard]] ProtectionStatus GetStatus() const;

    /**
     * @brief Gets status of a specific component.
     * @param component The component type.
     * @return Component status.
     */
    [[nodiscard]] ComponentStatus GetComponentStatus(ComponentType component) const;

    /**
     * @brief Gets all components' health status.
     * @return Map of component to health status.
     */
    [[nodiscard]] std::unordered_map<ComponentType, bool> GetComponentHealth() const;

    /**
     * @brief Performs a health check on all components.
     * @return True if all components are healthy.
     */
    [[nodiscard]] bool PerformHealthCheck() const;

    /**
     * @brief Gets recent threat events.
     * @param maxEvents Maximum events to return.
     * @param sinceTim Only events after this time.
     * @return Vector of threat events.
     */
    [[nodiscard]] std::vector<ThreatEvent> GetRecentThreats(
        size_t maxEvents = 100,
        std::chrono::system_clock::time_point sinceTime = {}
    ) const;

    // ========================================================================
    // MANUAL OPERATIONS
    // ========================================================================

    /**
     * @brief Manually scans a file.
     * @param filePath Path to file.
     * @param priority Scan priority.
     * @return Scan result.
     */
    [[nodiscard]] ScanResult ScanFile(
        const std::wstring& filePath,
        ScanPriority priority = ScanPriority::HIGH
    );

    /**
     * @brief Manually scans a process.
     * @param pid Process ID.
     * @return Scan result for process image.
     */
    [[nodiscard]] ScanResult ScanProcess(uint32_t pid);

    /**
     * @brief Blocks a process on a stated class of evidence.
     *
     * SAFETY CONTRACT. This is the only entry point that can stop a process
     * without arriving through one of the two guarded detection paths, so it
     * applies equivalent controls itself rather than trusting its caller:
     *
     *   1. never the current process, the System process or the idle process;
     *   2. the protection mode must permit acting at this evidence's class -
     *      BLOCK_KNOWN for an identification, BLOCK_SUSPICIOUS for an
     *      inference, which is what those two modes are documented to mean;
     *   3. never an image inside our own installation directory;
     *   4. for INFERENCE-class evidence only, the image must be resolvable and
     *      must not be Microsoft-signed. An UNDETERMINED signature withholds
     *      as well: unknown must never authorise an irreversible action.
     *
     * @param pid Process to act on.
     * @param terminate True terminates the process. False SUSPENDS it, which is
     *        reversible through Utils::ProcessUtils::ResumeProcess. There is
     *        deliberately NO DEFAULT ARGUMENT - an irreversible action must be
     *        asked for explicitly, never inherited from a signature.
     * @param detectionSource The evidence justifying the action, in the same
     *        vocabulary as Core::Engine::EngineResult::detectionSource (for
     *        example "HashStore", "SignatureStore", "Heuristic"). Classified by
     *        DetectionSourceIdentifiesThreat; anything unrecognised counts as
     *        inference, which is the safe direction.
     * @return True only if the process was actually terminated or suspended.
     */
    bool BlockProcess(uint32_t pid, bool terminate,
                      const std::string& detectionSource);

    /**
     * @brief Manually quarantines a file.
     * @param filePath Path to file.
     * @param threatName Associated threat name.
     * @return True if quarantined successfully.
     */
    bool QuarantineFile(const std::wstring& filePath, std::wstring_view threatName = L"");

    /**
     * @brief Does this detection source IDENTIFY a known-bad thing, or merely
     *        INFER badness from a score?
     *
     * This is the remediation policy that decides whether a detection carries
     * enough authority to destroy a file the operating system vouches for.
     * Identification (a hash, shipped signature or threat-intel match) does;
     * inference (heuristic, packer, polymorphism, emulation, ML or similarity
     * scoring) does not, because in the 1.0.93 field run every one of fourteen
     * inferential detections was a Microsoft or OneDrive binary and one of them
     * was called for remediation five times.
     *
     * PUBLIC AND STATIC ON PURPOSE. It is a pure function of the source string
     * with no state, and it is the single most safety-critical branch in the
     * remediation path: too permissive and we delete parts of Windows, too strict
     * and we decline to remove real malware. A security policy that cannot be
     * tested or read from outside the class is a policy nobody can verify, and
     * this one is exercised directly by
     * tests/unit/trust_determination/TrustDetermination_Tests.cpp.
     *
     * An unknown or unlisted source returns false, because the safe default for
     * a destructive action is to require the stronger evidence rather than
     * assume it.
     */
    [[nodiscard]] static bool DetectionSourceIdentifiesThreat(
        const std::string& detectionSource) noexcept;

    /**
     * @brief Manually blocks a network connection.
     * @param address IP address or hostname.
     * @param port Port number (0 = all ports).
     * @param durationMs Block duration (0 = permanent).
     * @return True if blocked.
     */
    bool BlockNetworkAddress(
        const std::wstring& address,
        uint16_t port = 0,
        uint32_t durationMs = 0
    );

    // ========================================================================
    // VERDICT CACHE MANAGEMENT
    // ========================================================================

    /**
     * @brief Queries the verdict cache.
     * @param hash File hash.
     * @return Cached result, or nullopt if not cached.
     */
    [[nodiscard]] std::optional<ScanResult> QueryVerdictCache(
        const std::array<uint8_t, 32>& hash
    ) const;

    /**
     * @brief Invalidates a specific cache entry.
     * @param hash File hash.
     */
    void InvalidateCacheEntry(const std::array<uint8_t, 32>& hash);

    /**
     * @brief Drops a cached verdict identified by its SHA-256 hex digest.
     *
     * The verdict cache is keyed on the lowercase hex digest, so callers holding
     * a hex string - QuarantineManager records hashes that way - can invalidate
     * without a hex-to-bytes-to-hex round trip that could only introduce a
     * formatting mismatch.
     *
     * WHY THIS EXISTS. Restoring a file from quarantine is an operator saying
     * "that detection was wrong". While its verdict stays cached, the next access
     * re-serves that verdict from memory and the restore is undone without any
     * file being re-examined. The array overload above had existed with no
     * production caller at all.
     *
     * Accepts any case and normalises, because a caller should not have to know
     * which case the cache happens to use.
     */
    void InvalidateCacheEntry(const std::string& sha256Hex);

    /**
     * @brief Clears the entire verdict cache.
     */
    void ClearVerdictCache();

    /**
     * @brief Gets the current cache size.
     * @return Number of cached entries.
     */
    [[nodiscard]] size_t GetCacheSize() const noexcept;

    // ========================================================================
    // CALLBACK REGISTRATION
    // ========================================================================

    /**
     * @brief Registers a callback for file scan events.
     * @param callback The callback function.
     * @return Callback ID for unregistration.
     */
    [[nodiscard]] uint64_t RegisterFileScanCallback(RTPFileScanCallback callback);

    /**
     * @brief Registers a callback for process creation and termination events.
     *
     * The callback is invoked on BOTH branches of the kernel process
     * notification; RTPProcessNotifyRequest::isCreation distinguishes them. A
     * block requested on the termination branch is counted and discarded - see
     * RTPProcessNotifyCallback for why it cannot be delivered.
     *
     * @param callback The callback function. An empty callback is refused.
     * @return Callback ID for unregistration, or 0 if the callback was refused.
     */
    [[nodiscard]] uint64_t RegisterProcessNotifyCallback(RTPProcessNotifyCallback callback);

    /**
     * @brief Registers a callback for threat detection events.
     * @param callback The callback function.
     * @return Callback ID for unregistration.
     */
    [[nodiscard]] uint64_t RegisterThreatDetectionCallback(ThreatDetectionCallback callback);

    /**
     * @brief Registers a callback for state changes.
     * @param callback The callback function.
     * @return Callback ID for unregistration.
     */
    [[nodiscard]] uint64_t RegisterStateChangeCallback(StateChangeCallback callback);

    /**
     * @brief Registers a callback for component status changes.
     * @param callback The callback function.
     * @return Callback ID for unregistration.
     */
    [[nodiscard]] uint64_t RegisterComponentStatusCallback(ComponentStatusCallback callback);

    /**
     * @brief Registers a callback for user notifications.
     * @param callback The callback function.
     * @return Callback ID for unregistration.
     */
    [[nodiscard]] uint64_t RegisterNotificationCallback(UserNotificationCallback callback);

    /**
     * @brief Unregisters a callback.
     * @param callbackId The callback ID.
     * @return True if unregistered.
     */
    bool UnregisterCallback(uint64_t callbackId);

    // ========================================================================
    // STATISTICS
    // ========================================================================

    /**
     * @brief Gets current runtime statistics.
     * @return Reference to statistics structure.
     */
    [[nodiscard]] const RTPStatistics& GetStatistics() const noexcept;

    /**
     * @brief Gets current performance metrics.
     * @return Reference to performance metrics.
     */
    [[nodiscard]] const PerformanceMetrics& GetPerformanceMetrics() const noexcept;

    /**
     * @brief Resets all statistics counters.
     */
    void ResetStatistics() noexcept;

    // ========================================================================
    // DIAGNOSTICS
    // ========================================================================

    /**
     * @brief Performs comprehensive diagnostic check.
     * @return True if all systems pass.
     */
    [[nodiscard]] bool PerformDiagnostics() const;

    /**
     * @brief Exports diagnostic report.
     * @param outputPath Output file path.
     * @return True if export succeeded.
     */
    bool ExportDiagnostics(const std::wstring& outputPath) const;

    /**
     * @brief Gets diagnostic summary.
     * @return Diagnostic summary string.
     */
    [[nodiscard]] std::wstring GetDiagnosticSummary() const;

    // ========================================================================
    // COMPONENT ACCESS (Advanced)
    // ========================================================================

    /**
     * @brief Gets the FileSystemFilter component.
     * @return Reference to FileSystemFilter.
     */
    [[nodiscard]] FileSystemFilter& GetFileSystemFilter();

    /**
     * @brief Gets the ProcessCreationMonitor component.
     * @return Reference to ProcessCreationMonitor.
     */
    [[nodiscard]] ProcessCreationMonitor& GetProcessCreationMonitor();

    /**
     * @brief Gets the MemoryProtection component.
     * @return Reference to MemoryProtection.
     */
    [[nodiscard]] MemoryProtection& GetMemoryProtection();

    /**
     * @brief Gets the BehaviorBlocker component.
     * @return Reference to BehaviorBlocker.
     */
    [[nodiscard]] BehaviorBlocker& GetBehaviorBlocker();

    /**
     * @brief Gets the NetworkTrafficFilter component.
     * @return Reference to NetworkTrafficFilter.
     */
    [[nodiscard]] NetworkTrafficFilter& GetNetworkTrafficFilter();

    /**
     * @brief Gets the ExploitPrevention component.
     * @return Reference to ExploitPrevention.
     */
    [[nodiscard]] ExploitPrevention& GetExploitPrevention();

    /**
     * @brief Gets the FileIntegrityMonitor component.
     * @return Reference to FileIntegrityMonitor.
     */
    [[nodiscard]] FileIntegrityMonitor& GetFileIntegrityMonitor();

    /**
     * @brief Gets the AccessControlManager component.
     * @return Reference to AccessControlManager.
     */
    [[nodiscard]] AccessControlManager& GetAccessControlManager();

    /**
     * @brief Gets the ZeroHourProtection component.
     * @return Reference to ZeroHourProtection.
     */
    [[nodiscard]] ZeroHourProtection& GetZeroHourProtection();

private:
    // ========================================================================
    // PRIVATE CONSTRUCTOR (Singleton)
    // ========================================================================
    RealTimeProtection();
    ~RealTimeProtection();

    // Non-copyable, non-movable
    RealTimeProtection(const RealTimeProtection&) = delete;
    RealTimeProtection& operator=(const RealTimeProtection&) = delete;
    RealTimeProtection(RealTimeProtection&&) = delete;
    RealTimeProtection& operator=(RealTimeProtection&&) = delete;

    // ========================================================================
    // PIMPL IMPLEMENTATION
    // ========================================================================
    std::unique_ptr<RealTimeProtectionImpl> m_impl;

    // ========================================================================
    // LEGACY MEMBERS (For backward compatibility)
    // ========================================================================
    std::atomic<bool> m_active{ false };
    RTPConfig m_config;
    mutable std::shared_mutex m_configMutex;
};

}  // namespace RealTime
}  // namespace ShadowStrike
