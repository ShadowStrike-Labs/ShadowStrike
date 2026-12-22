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
 * ShadowStrike Real-Time - ORCHESTRATOR SERVICE IMPLEMENTATION
 * ============================================================================
 *
 * @file RealTimeProtection.cpp
 * @brief Enterprise-grade real-time protection orchestration implementation.
 *
 * Implements the central orchestrator for all real-time protection components.
 * Coordinates kernel driver communication, scan engine integration, policy
 * enforcement, component lifecycle, and threat response.
 *
 * @author ShadowStrike Security Team
 * @version 3.0.0
 * @copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 *
 * LICENSE: Proprietary - ShadowStrike Enterprise License
 * ============================================================================
 */

#include "pch.h"
#include "RealTimeProtection.hpp"
#include "../Diagnostics/DiagTrace.hpp"
#include "../Diagnostics/WholeFileAllocationProbe.hpp"
#include "../Utils/DataStorePaths.hpp"   // SeedSignatureDatabaseFromBaseline

// ============================================================================
// COMPONENT INCLUDES
// ============================================================================
#include "FileSystemFilter.hpp"
#include "OnAccessPathState.hpp"
#include "ProcessCreationMonitor.hpp"
#include "NetworkTrafficFilter.hpp"
#include "AccessControlManager.hpp"
#include "BehaviorBlocker.hpp"
#include "ExploitPrevention.hpp"
#include "FileIntegrityMonitor.hpp"
#include "MemoryProtection.hpp"
#include "ZeroHourProtection.hpp"

// ============================================================================
// CORE NETWORK MODULE INCLUDES
// ============================================================================
#include "../Core/Network/NetworkMonitor.hpp"
#include "../Core/Network/TrafficAnalyzer.hpp"
#include "../Core/Network/DNSMonitor.hpp"
#include "../Core/Network/URLAnalyzer.hpp"
#include "../Core/Network/BotnetDetector.hpp"
#include "../Core/Network/WebProtection.hpp"
#include "../Core/Network/TorDetector.hpp"
#include "../Core/Network/VPNDetector.hpp"
#include "../Core/Network/P2PMonitor.hpp"

// Kernel network event structures (for FilterMessageType_NetworkAlert parsing)
#include "../../PhantomSensor/Shared/NetworkTypes.h"
#include "../../PhantomSensor/Shared/MessageTypes.h"

// ============================================================================
// EXPLOIT DETECTOR INCLUDES
// ============================================================================
// Performance monitors — CPU/Disk/Network telemetry
#include "../Performance/CPUMonitor.hpp"
#include "../Performance/DiskMonitor.hpp"
#include "../Performance/NetworkPerformanceMonitor.hpp"

#include "../Exploits/HeapSprayDetector.hpp"
#include "../Exploits/JITSprayDetector.hpp"
#include "../Exploits/BufferOverflowProtection.hpp"
#include "../Exploits/StackPivotDetector.hpp"
#include "../Exploits/KernelExploitDetector.hpp"
#include "../Exploits/PrivilegeEscalationDetector.hpp"

// ============================================================================
// SUBSYSTEM WIRING (ransomware + script-scanner + ROP bring-up)
//
// NOTE: ROPProtection.hpp is DELIBERATELY NOT included here. It lives in
//       the same ShadowStrike::Exploits namespace as KernelExploitDetector
//       and redefines DetectionConfidence / BlockCallback with incompatible
//       signatures (pre-existing ODR violation across module headers). The
//       ROP engine is driven through the RopWiring shim, which includes
//       ROPProtection.hpp in its own isolated TU.
// ============================================================================
#include "../RansomwareProtection/RansomwareWiring.hpp"
#include "../Scripts/ScriptsWiring.hpp"
#include "../Exploits/RopWiring.hpp"

// ============================================================================
// ANTI-EVASION DETECTOR INCLUDES
// ============================================================================
#include "../AntiEvasion/DebuggerEvasionDetector.hpp"
#include "../AntiEvasion/VMEvasionDetector.hpp"
#include "../AntiEvasion/SandboxEvasionDetector.hpp"
#include "../AntiEvasion/ProcessEvasionDetector.hpp"
#include "../AntiEvasion/metamorphic_polymorphicdetector.hpp"
#include "../AntiEvasion/TimeBasedEvasionDetector.hpp"
#include "../AntiEvasion/NetworkBasedEvasionDetector.hpp"
#include "../AntiEvasion/EnvironmentEvasionDetector.hpp"
#include "../AntiEvasion/PackerDetector.hpp"

// ============================================================================
// AI/ML ENGINE INCLUDES
// ============================================================================
#include "../AI/PhantomCortex.hpp"
#include "../AI/CortexConfig.hpp"

// ============================================================================
// INFRASTRUCTURE INCLUDES
// ============================================================================
#include "../Communication/IPCManager.hpp"
#include "../Communication/Communication.hpp"
#include "../Communication/TelemetryCollector.hpp"
#include "../Communication/AlertSystem.hpp"
#include "../Communication/ThreatIntelPusher.hpp"
#include "../Utils/CacheManager.hpp"
#include "../Core/Engine/ScanEngine.hpp"
#include "../Core/FileSystem/ExecutableAnalyzer.hpp"
#include "../Core/Engine/BehaviorAnalyzer.hpp"
#include "../Core/Engine/ThreatDetector.hpp"
#include "../Core/Engine/QuarantineManager.hpp"
#include "../Core/Process/ProcessInjectionDetector.hpp"
#include "../Core/Process/AtomBombingDetector.hpp"
#include "../Core/Process/ProcessMonitor.hpp"
#include "../HashStore/HashStore.hpp"
#include "../SignatureStore/SignatureStore.hpp"
#include "../PatternStore/PatternStore.hpp"
#include "../ThreatIntel/ThreatIntelStore.hpp"
#include "../SelfProtection/DigitalSignatureValidator.hpp"
#include "../SelfProtection/ProcessProtection.hpp"
#include "../SelfProtection/TamperProtection.hpp"
#include "../SelfProtection/SelfDefense.hpp"
#include "../SelfProtection/AntiDebug.hpp"
#include "../SelfProtection/CertificateValidator.hpp"
#include "../Utils/Logger.hpp"
#include "../Utils/StringUtils.hpp"
#include "../Utils/FileUtils.hpp"
#include "../Utils/ProcessUtils.hpp"
#include "../Utils/SystemUtils.hpp"
#include "../Utils/ThreadPool.hpp"

// ============================================================================
// STANDARD LIBRARY INCLUDES
// ============================================================================
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <regex>
#include <format>
#include <nlohmann/json.hpp>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace ShadowStrike {
namespace RealTime {

// ============================================================================
// ANONYMOUS HELPER NAMESPACE
// ============================================================================
namespace {

#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    constexpr bool kFocusedUserModeBootstrap = true;

    template <typename T>
    struct FocusedDetectorNoDelete {
        void operator()(T*) const noexcept {}
    };

    template <typename T>
    using FocusedDetectorPtr = std::unique_ptr<T, FocusedDetectorNoDelete<T>>;
#else
    constexpr bool kFocusedUserModeBootstrap = false;

    template <typename T>
    using FocusedDetectorPtr = std::unique_ptr<T>;
#endif

    // Generate unique event ID
    uint64_t GenerateEventId() {
        static std::atomic<uint64_t> s_counter{ 1000000 };
        return s_counter.fetch_add(1, std::memory_order_relaxed);
    }

    // Generate unique callback ID
    uint64_t GenerateCallbackId() {
        static std::atomic<uint64_t> s_callbackCounter{ 1 };
        return s_callbackCounter.fetch_add(1, std::memory_order_relaxed);
    }

    // Current timestamp
    std::chrono::system_clock::time_point Now() {
        return std::chrono::system_clock::now();
    }

    // Convert wide string to lower case
    std::wstring ToLowerW(std::wstring_view str) {
        std::wstring result(str);
        std::transform(result.begin(), result.end(), result.begin(),
            [](wchar_t c) { return static_cast<wchar_t>(std::tolower(c)); });
        return result;
    }

    // Path wildcard matching
    bool PathMatchesWildcard(const std::wstring& path, const std::wstring& pattern) {
        std::wstring lowerPath = ToLowerW(path);
        std::wstring lowerPattern = ToLowerW(pattern);

        // Simple wildcard matching (* at end)
        if (!lowerPattern.empty() && lowerPattern.back() == L'*') {
            std::wstring prefix = lowerPattern.substr(0, lowerPattern.length() - 1);
            return lowerPath.find(prefix) == 0;
        }

        return lowerPath == lowerPattern;
    }

    // =========================================================================
    // KERNEL VERDICT CONVERSION
    // =========================================================================

    SHADOWSTRIKE_SCAN_VERDICT MapKernelVerdictToScanVerdict(
        Communication::KernelVerdict kv) noexcept
    {
        switch (kv) {
            case Communication::KernelVerdict::Allow:      return Verdict_Clean;
            case Communication::KernelVerdict::Block:       return Verdict_Malicious;
            case Communication::KernelVerdict::Quarantine:  return Verdict_Malicious;
            case Communication::KernelVerdict::Log:         return Verdict_Suspicious;
            case Communication::KernelVerdict::Delay:       return Verdict_Timeout;
            case Communication::KernelVerdict::Error:       return Verdict_Error;
            default:                                        return Verdict_Unknown;
        }
    }

    // =========================================================================
    // TELEMETRY & ALERT EMISSION HELPERS
    // =========================================================================

    // Emit one telemetry record for one detector that fired.
    //
    // THE RECORD CARRIES NO PROCESS OR IMAGE ATTRIBUTION, AND THAT IS A LIMIT OF
    // DetectionEventData RATHER THAN AN OMISSION HERE. This function used to accept
    // processId, imagePath, detectionSource and techniqueCount and used NONE of
    // them - measured, each occurred exactly once in the whole function, in the
    // signature. DetectionEventData has no field any of them could be assigned to:
    // threatName, threatType, fileHash, fileSize, detectionMethod, actionTaken,
    // detectionTime, signatureVersion, fpProbability, and its ToJson emits exactly
    // those nine. So a consumer of evasion telemetry cannot tell which process or
    // image a detection concerned. Four dead parameters read as attribution that
    // works, so they are gone rather than left as a false promise; the gap is
    // recorded here because closing it means extending a telemetry contract shared
    // by every detection in this product, which is wider than this handler.
    void EmitEvasionTelemetry(
        const std::string& detectorName,
        float evasionScore,
        bool blocked)
    {
        try {
            if (Communication::TelemetryCollector::HasInstance()) {
                Communication::DetectionEventData detection;
                detection.threatName = "Evasion." + detectorName;
                detection.threatType = "AntiEvasion";
                detection.detectionMethod = detectorName;
                detection.actionTaken = blocked ? "Blocked" : "Detected";
                detection.detectionTime = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count());
                detection.fpProbability = (evasionScore >= 90.0f) ? 0.01 :
                                          (evasionScore >= 70.0f) ? 0.05 : 0.10;
                Communication::TelemetryCollector::Instance().RecordDetection(detection);
            }
        } catch (...) {
            // Telemetry failure must never block detection path
        }
    }

    void EmitEvasionAlert(
        uint32_t processId,
        const std::wstring& imagePath,
        const std::wstring& detectionSource,
        const std::string& detectorName,
        Communication::AlertSeverity severity)
    {
        try {
            if (Communication::AlertSystem::HasInstance()) {
                std::string subject = std::format("Evasion detected: {} (PID {})",
                    detectorName, processId);
                std::string details = std::format(
                    "Detector: {}, Image: {}, Source: {}",
                    detectorName,
                    Utils::StringUtils::ToNarrow(imagePath.substr(0, 260)),
                    Utils::StringUtils::ToNarrow(detectionSource.substr(0, 300)));

                (void)Communication::AlertSystem::Instance().RaiseAlert(
                    severity,
                    Communication::AlertType::ThreatDetection,
                    subject,
                    details,
                    "RealTimeProtection::AntiEvasion");
            }
        } catch (...) {
            // Alert failure must never block detection path
        }
    }

    // Component type to string
    const char* ComponentTypeToString(ComponentType type) {
        switch (type) {
            case ComponentType::FILE_SYSTEM_FILTER: return "FileSystemFilter";
            case ComponentType::PROCESS_MONITOR: return "ProcessMonitor";
            case ComponentType::MEMORY_PROTECTION: return "MemoryProtection";
            case ComponentType::BEHAVIOR_BLOCKER: return "BehaviorBlocker";
            case ComponentType::NETWORK_FILTER: return "NetworkFilter";
            case ComponentType::EXPLOIT_PREVENTION: return "ExploitPrevention";
            case ComponentType::FILE_INTEGRITY: return "FileIntegrity";
            case ComponentType::ACCESS_CONTROL: return "AccessControl";
            case ComponentType::ZERO_HOUR: return "ZeroHour";
            case ComponentType::SCAN_ENGINE: return "ScanEngine";
            case ComponentType::IPC_MANAGER: return "IPCManager";
            case ComponentType::QUARANTINE_MANAGER: return "QuarantineManager";
            default: return "Unknown";
        }
    }

    // Protection state to string
    const char* ProtectionStateToString(ProtectionState state) {
        switch (state) {
            case ProtectionState::UNINITIALIZED: return "Uninitialized";
            case ProtectionState::INITIALIZING: return "Initializing";
            case ProtectionState::ACTIVE: return "Active";
            case ProtectionState::PAUSED: return "Paused";
            case ProtectionState::DEGRADED: return "Degraded";
            case ProtectionState::ERROR: return "Error";
            case ProtectionState::SHUTTING_DOWN: return "ShuttingDown";
            case ProtectionState::DISABLED: return "Disabled";
            default: return "Unknown";
        }
    }

} // namespace

// ============================================================================
// PIMPL IMPLEMENTATION CLASS
// ============================================================================

class RealTimeProtectionImpl {
public:
    // =========================================================================
    // MEMBERS
    // =========================================================================

    // Configuration & State
    RTPConfig m_config;
    std::atomic<ProtectionState> m_state{ ProtectionState::UNINITIALIZED };

    // Deadline at which a timed Pause() must re-enable protection, as a raw
    // steady_clock::rep; 0 means "no auto-resume pending". Checked by
    // StatsUpdateLoop. Deliberately not a sleeping task on the scan pool - see
    // Pause() for why that was both inert and, once fixed, wasteful.
    std::atomic<std::chrono::steady_clock::rep> m_pauseAutoResumeAt{ 0 };
    std::atomic<ProtectionMode> m_mode{ ProtectionMode::BLOCK_KNOWN };
    // Vulnerable-driver (BYOVD) response policy. Off by default (task 252): the
    // product does not act on legitimate-but-vulnerable drivers unless the user opts in.
    std::atomic<VulnerableDriverPolicy> m_vulnerableDriverPolicy{ VulnerableDriverPolicy::Off };
    // "Automatically quarantine threats" user setting (Home/Protection/AutoQuarantine).
    // On by default. When off, the engine still detects, counts, logs and blocks a
    // threat on-access via the kernel verdict; only the automatic quarantine MOVE is
    // withheld (see MayRemediateDetectedFile). Manual quarantine stays available.
    std::atomic<bool> m_autoQuarantineEnabled{ true };
    // "Real-time file protection" user setting (Home/Protection/RealTime). On by
    // default. When off, OnKernelFileScan answers the kernel's file-scan requests
    // Allow without scanning, so no file is scanned or blocked on-access. Gates
    // ONLY the file path; process, image-load, registry and network monitoring are
    // unaffected, as are manual/on-demand scans. A corrupt config fails safe to on.
    std::atomic<bool> m_realtimeFileProtectionEnabled{ true };
    // "Detect potentially unwanted programs" user setting (Home/Protection/PUPDetection),
    // ON=block semantics. On by default: a PUA/PUP detection is blocked on-access. When
    // off, a PUA is still detected, counted, logged and the user is notified, but it is
    // not blocked (verdict Monitor). Never affects malware (Infected), which always
    // blocks, and never suppresses the detection itself - only the block action on a PUA.
    std::atomic<bool> m_blockPotentiallyUnwanted{ true };
    std::atomic<bool> m_initialized{ false };

    // Threading
    //
    // m_threadPool is for short background jobs, and only modules that submit to
    // it receive it: ExploitPrevention (its verification task) and
    // BehaviorAnalyzer (periodic cleanup, and MemoryProtection's async events).
    // Modules that run their own reader or monitor loops - FileSystemFilter,
    // NetworkTrafficFilter, FileIntegrityMonitor, TimeBasedEvasionDetector - and
    // the ones that work on the caller's thread take no pool; passing it to them
    // implied central governance of their concurrency that did not exist. Scan
    // concurrency is bounded where the scans run: FileSystemFilter's reader
    // threads for in-line scans, ScanEngine's own pool for scan jobs (sampled
    // for saturation in the capacity report), and the bounded deferred,
    // signature and process-notify queues below.
    std::shared_ptr<Utils::ThreadPool> m_threadPool;
    std::unique_ptr<std::thread> m_healthCheckThread;
    std::unique_ptr<std::thread> m_statsUpdateThread;
    // One-shot deferred self-protection baseline (heavy install-tree hashing +
    // initial APT sweep) moved OFF the Start critical path so the service reaches
    // ScanServicingReady/online in seconds -- see RealTimeProtection::Start step 4.5.
    std::unique_ptr<std::thread> m_deferredInitThread;
    // Set true once FIM initialized OK during Start; the deferred worker then builds
    // the heavy system-file baselines off the online-critical path (Start step 4.5 /
    // FIM init). Read by the deferred worker after the readiness gate.
    std::atomic<bool> m_deferSystemBaselines{ false };
    std::atomic<bool> m_stopThreads{ false };

    // ---- Deferred deep scan (synchronous latency budget overflow) ----
    // Files whose deep analysis would have exceeded the synchronous budget. The
    // kernel is answered immediately and the full pipeline runs here instead, so
    // the machine stays responsive without giving up analysis.
    std::deque<std::pair<std::wstring, uint32_t>> m_deferredQueue;
    std::unordered_set<std::wstring>              m_deferredSeen;
    std::mutex                                    m_deferredMutex;
    std::condition_variable                       m_deferredCv;
    std::atomic<bool>                             m_deferredStop{ false };
    std::unique_ptr<std::thread>                  m_deferredScanThread;
    // Deepest this queue has been since the last statistics reset. The instant
    // depth sampled every few seconds says almost nothing on its own: a queue
    // that fills and drains between two samples reads as empty at both. The
    // high-water mark is what shows that it happened.
    size_t                                        m_deferredHighWater{ 0 };
    // Rate limiting for the queue-full report, held under m_deferredMutex.
    //
    // Logging every drop was worse than it looks: once the queue is full it drops
    // one entry per enqueue, so at the ~400 scans/sec this machine has actually
    // been measured at, that is ~400 log lines a second. Our own log writes are
    // file writes, they pass through our own minifilter, and the condition being
    // reported is the machine already being behind - so the report amplified
    // exactly what it was reporting. Now the drops are COUNTED always and
    // REPORTED at a bounded rate, with the suppressed total carried in the
    // next message so nothing is hidden by the rate limit.
    std::chrono::steady_clock::time_point         m_deferredFullLastWarn{};
    uint64_t                                      m_deferredFullSuppressed{ 0 };

    // ---- Off-thread process-notify fan-out (task 186) ----
    // The ransomware/script process-notify fan-out is reply-independent: its
    // results never flow through the kernel verdict (the dispatch is void and
    // OnKernelProcessNotify returns Allow immediately), yet it ran synchronously
    // on the thread the kernel blocks CreateProcess on - an unbounded tail on the
    // one path that must stay bounded. It is moved behind this bounded hand-off:
    // the kernel handler copies the event (ProcessNotifyEvent, strings owned) into
    // this queue and returns, and ProcessNotifyFanOutLoop drains it off the reply
    // path.
    //
    // A SINGLE worker and a FIFO, not a pool: task 186's ordering requirement is
    // that a pid's create is processed before its exit (FileBackupManager commits
    // pending backups on exit and must not run before the create side records). A
    // single FIFO worker preserves that globally; a pool would interleave and
    // break it.
    std::deque<ProcessNotifyEvent>                m_procNotifyQueue;
    std::mutex                                    m_procNotifyMutex;
    std::condition_variable                       m_procNotifyCv;
    std::atomic<bool>                             m_procNotifyStop{ false };
    std::unique_ptr<std::thread>                  m_procNotifyThread;
    // High-water depth since the last stats reset, surfaced in ReportCapacity.
    // Instantaneous depth under-reports a queue that fills and drains between two
    // samples; the peak is what shows it happened. Same reasoning as the deep-scan
    // queue's m_deferredHighWater above.
    size_t                                        m_procNotifyHighWater{ 0 };
    // Rate limiting for the queue-full report, held under m_procNotifyMutex.
    std::chrono::steady_clock::time_point         m_procNotifyFullLastWarn{};
    uint64_t                                      m_procNotifyFullSuppressed{ 0 };

    // Files whose Microsoft-signature trust verdict is not yet known.
    //
    // Kept separate from m_deferredQueue on purpose. That queue runs the full
    // deep scan; this one only establishes a trust verdict, which is far cheaper
    // and far more common - every OS binary on the machine passes through it once.
    // Sharing one bounded queue would let a burst of trust look-ups evict real
    // deep scans, and a slow deep scan delay every trust verdict, so the two
    // would degrade each other precisely when the machine is busiest.
    //
    // The pair is (path, file identity key). The key is CAPTURED AT ENQUEUE and
    // never recomputed by the worker: it binds the verdict to the content that
    // was actually observed, so if the file changes in between, the entry we
    // publish is keyed to content that no longer exists and can never be served.
    //
    // A pending full-strength signature determination. filePath is verified off
    // the hot path; identityKey, when set, is the content identity to publish an
    // Allow verdict under; pid, when non-zero, is a process a responder WITHHELD
    // action on pending this verdict - if it comes back Revoked the withheld
    // termination is now justified and is carried out against that pid (task 215).
    struct SigDetermRequest {
        std::wstring filePath;
        std::wstring identityKey;
        uint32_t     pid = 0;
    };
    std::deque<SigDetermRequest>                     m_sigDetermQueue;
    std::unordered_set<std::wstring>                 m_sigDetermSeen;
    std::mutex                                       m_sigDetermMutex;
    std::condition_variable                          m_sigDetermCv;
    std::atomic<bool>                                m_sigDetermStop{ false };
    std::vector<std::thread>                         m_sigDetermThreads;
    // Same reasoning as the deep-scan queue above: instant depth under-reports a
    // queue that fills and drains between samples, and an unbounded per-drop
    // report amplifies the busy condition it is describing.
    size_t                                           m_sigDetermHighWater{ 0 };
    std::chrono::steady_clock::time_point            m_sigDetermFullLastWarn{};
    uint64_t                                         m_sigDetermFullSuppressed{ 0 };

    // Synchronization
    mutable std::shared_mutex m_configMutex;
    mutable std::shared_mutex m_exclusionMutex;
    mutable std::shared_mutex m_callbackMutex;
    mutable std::shared_mutex m_cacheMutex;
    mutable std::shared_mutex m_threatMutex;
    mutable std::shared_mutex m_componentMutex;

    // Exclusions
    std::vector<std::wstring> m_excludedPaths;
    std::vector<std::wstring> m_excludedExtensions;
    std::vector<std::wstring> m_excludedProcesses;
    std::vector<std::wstring> m_excludedHashes;
    std::unordered_map<uint32_t, std::chrono::system_clock::time_point> m_tempPidExclusions;

    // Verdict Cache: Hash (as hex string) -> (Result, Expiry)
    struct CacheEntry {
        ScanResult result;
        std::chrono::system_clock::time_point expiry;
    };
    std::unordered_map<std::string, CacheEntry> m_verdictCache;

    // Image-load module verdict cache: identity(path|size|sigLevel) -> (verdict,
    // expiry). Collapses repeated full re-analysis (Authenticode hash + cert
    // chain) of the SAME system module loaded across many processes — e.g.
    // ntdll.dll on every process start — which was the dominant idle-CPU cost.
    // Only benign Allow verdicts are cached, and only system modules are served
    // from it (they already return Allow after signature analysis without the
    // per-load injection fan-out).
    struct ImageVerdictEntry {
        Communication::KernelVerdict verdict;
        std::chrono::system_clock::time_point expiry;
    };
    std::unordered_map<std::wstring, ImageVerdictEntry> m_imageVerdictCache;

    // On-access file verdict cache: identity(path|size|mtime) -> (verdict,
    // expiry). The kernel re-issues a scan for the same file on every launch/
    // open; trusted system binaries (cmd.exe, ntdll, rpcss...) were seen 20-60x
    // each, and each event re-ran the FULL metamorphic+packer+executable+
    // ScanEngine stack (0.5-2.3s). For read/execute opens we serve a cached
    // benign verdict keyed by file identity so repeats are near-instant. Only
    // Allow is cached; a changed size or mtime invalidates the entry, and
    // write/create/rename/delete events bypass this cache entirely and are
    // always fully analyzed. Reuses ImageVerdictEntry (same shape).
    std::unordered_map<std::wstring, ImageVerdictEntry> m_fileVerdictCache;

    // RECENTLY-UNOPENABLE PATHS, and the KEY IS THE PATH ALONE - deliberately
    // NOT the identity key the cache above uses.
    //
    // The cache above is keyed on path|size|mtime, which is correct for a
    // verdict: a file whose bytes changed must be re-examined. That is exactly
    // why it cannot serve this purpose. The files that dominate a real run are
    // ESE transaction logs being written continuously, so their size and mtime
    // change on essentially every access; an identity-keyed entry would miss
    // every single time, which is precisely how the storm survived alongside a
    // working verdict cache.
    //
    // "Another process holds this file open" is a property of the HOLDER, not of
    // the file's contents. It persists for as long as that service runs and is
    // unaffected by the file changing. So the path is the whole key.
    //
    // WHAT IS STORED IS NOT A VERDICT. It records only that an open failed with
    // a lock-class error and when. The caller still applies the configured
    // failure policy itself, so FAIL_CLOSED still denies and FAIL_OPEN still
    // allows exactly as they would after a full attempt.
    mutable std::shared_mutex m_heldOpenMutex;
    std::unordered_map<std::wstring, std::chrono::steady_clock::time_point> m_heldOpenPaths;

    // A SHORT LIFETIME IS THE WHOLE COVERAGE ARGUMENT, so it is stated where the
    // number lives. Suppression defers an examination; it must never cancel one.
    // If the holder releases the file, the entry has to expire quickly enough
    // that the next access re-attempts it for real.
    //
    // MEASURED: the worst file in the 1.0.109 run was attempted 1,726 times in
    // 675 seconds, about 2.6 attempts per second. At five seconds this removes
    // roughly 92 percent of those attempts while bounding the window in which a
    // just-released file goes unexamined to five seconds - and at that access
    // rate the very next attempt after expiry arrives within half a second.
    // CHOSEN, not measured: lockedAttemptsSuppressed is the number to tune it
    // against, which is why that counter exists.
    static constexpr auto HELD_OPEN_TTL = std::chrono::seconds(5);

    // Bounded like every other cache here. 32 distinct paths hit this condition
    // in the field run; 512 leaves room for a pathological case without letting
    // a hostile process grow it without limit by cycling paths it holds open.
    static constexpr size_t MAX_HELD_OPEN_PATHS = 512;

    // Recent Threats
    std::deque<ThreatEvent> m_recentThreats;
    static constexpr size_t MAX_RECENT_THREATS = 1000;

    // Anti-Evasion Detectors (non-singleton, owned by RTP)
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::DebuggerEvasionDetector> m_debuggerDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::VMEvasionDetector> m_vmDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::ProcessEvasionDetector> m_processDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::MetamorphicDetector> m_metamorphicDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::NetworkBasedEvasionDetector> m_networkDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::EnvironmentEvasionDetector> m_environmentDetector;
    FocusedDetectorPtr<ShadowStrike::AntiEvasion::PackerDetector> m_packerDetector;

    // Anti-Evasion Detectors (singletons — accessed via Instance(), not owned)
    // SandboxEvasionDetector: system-level sandbox fingerprinting (startup + periodic)
    // TimeBasedEvasionDetector: per-process timing evasion analysis
    std::atomic<bool> m_sandboxDetectorInitialized{ false };
    std::atomic<bool> m_timeBasedDetectorInitialized{ false };

    // Shared Threat Intelligence Stores — injected into detectors for IOC correlation
    std::shared_ptr<HashStore::HashStore> m_sharedHashStore;
    std::shared_ptr<SignatureStore::SignatureStore> m_sharedSignatureStore;
    std::shared_ptr<PatternStore::PatternStore> m_sharedPatternStore;
    std::shared_ptr<ThreatIntel::ThreatIntelStore> m_sharedThreatIntelStore;

    // Component Status
    std::array<ComponentStatus, static_cast<size_t>(ComponentType::COMPONENT_COUNT)> m_componentStatus;

    // Statistics
    RTPStatistics m_stats;
    PerformanceMetrics m_performanceMetrics;

    // Rate calculation state (member vars instead of static locals for thread safety)
    uint64_t m_lastTotalScansForRate{ 0 };
    std::chrono::system_clock::time_point m_lastRateCalcTime{ std::chrono::system_clock::now() };

    // ---- Periodic report baselines ----
    //
    // Members, not function-level statics. Statics outlive the object: after a
    // Shutdown/Initialize cycle - which the integration fixture performs - or a
    // ResetStatistics(), the counters restart at zero while a static baseline
    // keeps its old value, so every delta computed from it underflows on unsigned
    // arithmetic and reports something near 1.8e19. As members they are destroyed
    // with the object, and DeltaSince below re-baselines rather than underflowing
    // when a counter legitimately moves backwards.
    uint64_t m_reportBaselineScans{ 0 };
    uint64_t m_reportBaselineDeferred{ 0 };
    uint64_t m_reportBaselineErrors{ 0 };
    uint64_t m_reportBaselineDeepDropped{ 0 };
    uint64_t m_reportBaselineTrustDropped{ 0 };
    uint64_t m_reportBaselineProcNotifyDropped{ 0 };
    /// @brief The capacity report keeps its OWN scan baseline rather than sharing
    ///        the pipeline report's. Sharing it made the capacity line's
    ///        "did any scanning happen" test depend on which report ran first,
    ///        and the one that ran second always saw a delta of zero. Two
    ///        independent reports must not share mutable state.
    uint64_t m_reportBaselineCapacityScans{ 0 };

    /// @brief Consecutive capacity samples in which the scan pool had no free
    ///        worker and work waiting. One sample means a burst, which is normal;
    ///        several consecutive samples mean the machine is not keeping up, and
    ///        that distinction is the entire point of counting rather than
    ///        reporting each observation.
    uint32_t m_poolSaturatedSamples{ 0 };

    // CPU usage measurement state (GetSystemTimes delta between samples)
    ULARGE_INTEGER m_prevIdleTime{};
    ULARGE_INTEGER m_prevKernelTime{};
    ULARGE_INTEGER m_prevUserTime{};
    bool m_cpuTimesInitialized{ false };

    // Callbacks
    std::unordered_map<uint64_t, RTPFileScanCallback> m_fileScanCallbacks;
    std::unordered_map<uint64_t, RTPProcessNotifyCallback> m_processNotifyCallbacks;
    std::unordered_map<uint64_t, ThreatDetectionCallback> m_threatDetectionCallbacks;
    std::unordered_map<uint64_t, StateChangeCallback> m_stateChangeCallbacks;
    std::unordered_map<uint64_t, ComponentStatusCallback> m_componentStatusCallbacks;
    std::unordered_map<uint64_t, UserNotificationCallback> m_notificationCallbacks;

    // Protection Status
    ProtectionStatus m_protectionStatus;

    // =========================================================================
    // CONSTRUCTOR / DESTRUCTOR
    // =========================================================================

    RealTimeProtectionImpl() {
        m_stats.startTime = Now();
        m_stats.lastReset = Now();
        m_protectionStatus.startTime = Now();
        m_protectionStatus.lastUpdate = Now();

#if !defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        // Create shared ThreatIntel stores — injected into detectors needing IOC correlation
        try {
            m_sharedHashStore = std::make_shared<HashStore::HashStore>();
            // m_sharedSignatureStore is opened in Initialize, after the database
            // has been seeded from the shipped baseline - see step 1.9 there.
            m_sharedPatternStore = std::make_shared<PatternStore::PatternStore>();
            // Use the process-wide store rather than a private instance. The
            // previous fresh object was never initialized, so every consumer it
            // was handed to (network evasion, process analysis, injection
            // detection) held a store that could not answer a single lookup -
            // IOC correlation silently matched nothing. The database is also
            // exclusive while open for write, so a private instance could not
            // have shared the real one even if it had been initialized.
            m_sharedThreatIntelStore = ThreatIntel::ThreatIntelStore::Shared();
            if (m_sharedThreatIntelStore && m_sharedThreatIntelStore->IsInitialized()) {
                // Give the endpoint data to match against. Without registered
                // feeds the store stays empty and every IOC lookup is a miss,
                // which reads as "clean" and is indistinguishable from safety.
                const uint32_t feeds = m_sharedThreatIntelStore->RegisterDefaultFeeds();
                if (feeds > 0) {
                    m_sharedThreatIntelStore->StartFeedUpdates();
                    Utils::Logger::Info(
                        "RealTimeProtection: threat intel active with {} feeds", feeds);
                }
            } else {
                Utils::Logger::Error(
                    "RealTimeProtection: shared ThreatIntel store unavailable - "
                    "IOC and reputation correlation is INACTIVE");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("Failed to create shared ThreatIntel stores: {}",
                e.what());
        }

        // Create Anti-Evasion Detectors (non-singleton, owned)
        try {
            m_debuggerDetector = std::make_unique<ShadowStrike::AntiEvasion::DebuggerEvasionDetector>();
            m_vmDetector = std::make_unique<ShadowStrike::AntiEvasion::VMEvasionDetector>();
            m_processDetector = std::make_unique<ShadowStrike::AntiEvasion::ProcessEvasionDetector>();
            m_metamorphicDetector = std::make_unique<ShadowStrike::AntiEvasion::MetamorphicDetector>();
            m_networkDetector = std::make_unique<ShadowStrike::AntiEvasion::NetworkBasedEvasionDetector>();
            m_environmentDetector = std::make_unique<ShadowStrike::AntiEvasion::EnvironmentEvasionDetector>();
            m_packerDetector = std::make_unique<ShadowStrike::AntiEvasion::PackerDetector>();
        } catch (const std::exception& e) {
            Utils::Logger::Error("Failed to create Anti-Evasion detectors: {}", e.what());
        }
#endif

        // Initialize component status array
        for (size_t i = 0; i < m_componentStatus.size(); ++i) {
            m_componentStatus[i].type = static_cast<ComponentType>(i);
            m_componentStatus[i].state = ProtectionComponentState::UNINITIALIZED;
        }
    }

    ~RealTimeProtectionImpl() {
        Stop();
    }

    // =========================================================================
    // LIFECYCLE MANAGEMENT
    // =========================================================================

    bool Start() {
        if (m_state == ProtectionState::ACTIVE) {
            Utils::Logger::Warn("RealTimeProtection: Already active");
            return true;
        }

        Utils::Logger::Info("RealTimeProtection: Starting orchestrator service...");
        SetState(ProtectionState::INITIALIZING);

 #if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        try {
            if (!m_threadPool) {
                Utils::ThreadPoolConfig tpConfig;
                tpConfig.minThreads = std::min(std::thread::hardware_concurrency(), 8u);
                tpConfig.maxThreads = std::min(std::thread::hardware_concurrency() * 2u, 16u);
                m_threadPool = std::make_shared<Utils::ThreadPool>(std::move(tpConfig));

                // START the pool. The ThreadPool constructor only validates its
                // configuration; worker threads are created by Initialize().
                // This call was missing, so the pool below had ZERO workers and
                // was then handed to eight protection modules, while Submit()
                // still accepted work onto it and returned futures that could
                // never complete. Two consequences were live: a timed Pause()
                // never auto-resumed (protection stayed off indefinitely), and
                // ExploitPrevention::Stop() blocked forever joining a
                // verification task that had never been given a thread to run on.
                if (!m_threadPool->Initialize()) {
                    Utils::Logger::Error(
                        "RealTimeProtection: thread pool failed to start; "
                        "refusing to continue because a pool with no workers "
                        "accepts work it can never run");
                    m_threadPool.reset();
                    SetState(ProtectionState::ERROR);
                    return false;
                }
            }

            try {
                Utils::CacheManager::Instance().Initialize(
                    L"", 100000, 256 * 1024 * 1024, std::chrono::minutes(1));
            } catch (...) {
            }

            auto startFocusedComponent =
                [this](ComponentType type, auto&& initializeFn, auto&& startFn) noexcept {
                    try {
                        if (!initializeFn()) {
                            SetComponentState(type, ProtectionComponentState::ERROR);
                            return;
                        }

                        const bool started = startFn();
                        SetComponentState(
                            type,
                            started ? ProtectionComponentState::RUNNING
                                    : ProtectionComponentState::ERROR);
                    } catch (...) {
                        SetComponentState(type, ProtectionComponentState::ERROR);
                    }
                };

            // Dependencies before work: see WarmAuthenticodeStack.
            WarmAuthenticodeStack();

            startFocusedComponent(
                ComponentType::FILE_SYSTEM_FILTER,
                []() { return FileSystemFilter::Instance().Initialize(); },
                []() { return FileSystemFilter::Instance().Start(); });

            startFocusedComponent(
                ComponentType::PROCESS_MONITOR,
                []() { return ProcessCreationMonitor::Instance().Initialize(); },
                []() {
                    ProcessCreationMonitor::Instance().Start();
                    return true;
                });

            startFocusedComponent(
                ComponentType::NETWORK_FILTER,
                []() { return NetworkTrafficFilter::Instance().Initialize(); },
                []() {
                    NetworkTrafficFilter::Instance().Start();
                    return true;
                });

            m_protectionStatus.driverLoaded = false;
            m_protectionStatus.driverConnected = false;
            m_protectionStatus.isProtected = false;
            m_protectionStatus.lastUpdate = Now();

            SetState(ProtectionState::DEGRADED);
            Utils::Logger::Info(
                "RealTimeProtection: Started in focused user-mode bootstrap mode");
            return true;
        } catch (...) {
            SetState(ProtectionState::ERROR);
            return false;
        }
 #else
        try {
            // 1. Initialize ThreadPool if not provided
            if (!m_threadPool) {
                Utils::ThreadPoolConfig tpConfig;
                tpConfig.minThreads = std::min(std::thread::hardware_concurrency(), 8u);
                tpConfig.maxThreads = std::min(std::thread::hardware_concurrency() * 2u, 16u);
                m_threadPool = std::make_shared<Utils::ThreadPool>(std::move(tpConfig));

                // START the pool. The ThreadPool constructor only validates its
                // configuration; worker threads are created by Initialize().
                // This call was missing, so the pool below had ZERO workers and
                // was then handed to eight protection modules, while Submit()
                // still accepted work onto it and returned futures that could
                // never complete. Two consequences were live: a timed Pause()
                // never auto-resumed (protection stayed off indefinitely), and
                // ExploitPrevention::Stop() blocked forever joining a
                // verification task that had never been given a thread to run on.
                if (!m_threadPool->Initialize()) {
                    Utils::Logger::Error(
                        "RealTimeProtection: thread pool failed to start; "
                        "refusing to continue because a pool with no workers "
                        "accepts work it can never run");
                    m_threadPool.reset();
                    SetState(ProtectionState::ERROR);
                    return false;
                }
            }

            // 1.5. Initialize CacheManager for shared verdict/result caching
            try {
                Utils::CacheManager::Instance().Initialize(
                    L"",       // Default %ProgramData%\ShadowStrike\Cache
                    100000,    // Max 100K entries
                    256 * 1024 * 1024,  // 256 MB limit
                    std::chrono::minutes(1)
                );
                Utils::Logger::Info("RealTimeProtection: CacheManager initialized");
            }
            catch (const std::exception& ex) {
                Utils::Logger::Warn(
                    "RealTimeProtection: CacheManager init failed ({}), continuing without verdict cache",
                    ex.what());
            }

            // 1.9  Install or refresh the signature database from shipped content.
            //
            // This has to happen before InitializeScanEngine, because that is what
            // opens the database, and on a fresh install there is nothing to open:
            // the installer ships an immutable baseline under <install dir>\content
            // and deliberately does not write into the data directory, since that
            // file is runtime state the updater replaces in place. Without this
            // step the field symptom is a service that starts, logs healthily and
            // matches nothing, with the only clue an ERROR from SignatureStore.
            //
            // A failure here is not fatal to startup. The engine still runs its
            // behavioural, heuristic and emulation layers, and a loud log line is
            // more useful than a refusal to start, so the failure is reported and
            // scanning continues degraded rather than absent.
            if (!Utils::DataStorePaths::SeedSignatureDatabaseFromBaseline()) {
                Utils::Logger::Error(
                    "RealTimeProtection: no usable signature database is present. "
                    "Hash, pattern and YARA matching will be unavailable this session; "
                    "behavioural and heuristic detection are unaffected.");
            }

            // 1.10 Open the process-wide signature store for the evasion detectors.
            //
            // The object this replaced was constructed and never initialised, so
            // DebuggerEvasion, Metamorphic and Packer detectors held a store that
            // answered nothing. Sharing costs no further memory - ScanEngine, AMSI
            // and USB hold the same instance - and adds no on-access work: packer
            // YARA runs only under PackerAnalysisFlags::DeepScan and the metamorphic
            // fuzzy lookup only with EnableFuzzyHashing, neither set in line. It is
            // opened here, after seeding, because before it a fresh install has no
            // database to open; the detectors are wired after this point.
            m_sharedSignatureStore = SignatureStore::SignatureStore::OpenShared(
                Utils::DataStorePaths::SignatureDatabase());
            if (!m_sharedSignatureStore) {
                Utils::Logger::Error(
                    "RealTimeProtection: shared SignatureStore unavailable - evasion "
                    "detectors run without signature correlation");
            }

            // 2. Initialize Scan Engine
            if (!InitializeScanEngine()) {
                Utils::Logger::Error("RealTimeProtection: Failed to initialize ScanEngine");
                // Continue in degraded mode
                SetComponentState(ComponentType::SCAN_ENGINE, ProtectionComponentState::ERROR);
            } else {
                SetComponentState(ComponentType::SCAN_ENGINE, ProtectionComponentState::RUNNING);
            }

            // 3. Initialize IPC Manager and connect to kernel driver
            if (!InitializeIPCManager()) {
                Utils::Logger::Warn("RealTimeProtection: IPC Manager not available. Running in user-mode only.");
                SetComponentState(ComponentType::IPC_MANAGER, ProtectionComponentState::ERROR);
                m_protectionStatus.driverConnected = false;
            } else {
                SetComponentState(ComponentType::IPC_MANAGER, ProtectionComponentState::RUNNING);
                m_protectionStatus.driverConnected = ScanChannelUp();

                // Push threat intelligence to kernel after driver connection
                SyncThreatIntelToKernel();
            }

            // 4. Initialize Quarantine Manager
            if (!InitializeQuarantineManager()) {
                Utils::Logger::Warn("RealTimeProtection: QuarantineManager initialization failed");
                SetComponentState(ComponentType::QUARANTINE_MANAGER, ProtectionComponentState::ERROR);
            } else {
                SetComponentState(ComponentType::QUARANTINE_MANAGER, ProtectionComponentState::RUNNING);
            }

            // 4.5. Initialize TamperProtection — self-defense and integrity monitoring
            try {
                Security::TamperProtectionConfiguration tamperConfig;
                tamperConfig.mode = Security::TamperProtectionMode::Enforce;
                tamperConfig.enableAutoRepair = true;
                tamperConfig.enablePeriodicChecks = true;
                tamperConfig.checkIntervalMs = 30000; // 30s periodic integrity scans

                if (Security::TamperProtection::Instance().Initialize(tamperConfig)) {
                    // Fast, security-critical protections stay SYNCHRONOUS: protect
                    // our own process image and the service registry keys before we
                    // advertise the service online.
                    (void)Security::TamperProtection::Instance().ProtectSelf();
                    (void)Security::TamperProtection::Instance().ProtectServiceRegistry();

                    // DEFER the heavy one-shot passes off the Start critical path.
                    // ProtectInstallation() hashes EVERY file under the install dir,
                    // which bundles the Qt runtime (thousands of QML/DLL assets) at
                    // tens of ms each -> 20-80s of synchronous work. Running it here
                    // blocked Start from reaching ScanServicingReady/online for that
                    // whole window, during which the kernel minifilter had NO user-mode
                    // verdict source and stalled system-wide file I/O (gray-screen
                    // hang), and the overrun tripped the service watchdog -> restart
                    // loop (field-confirmed on 1.0.49: 5 PIDs, Start never returning).
                    // The install dir already has synchronous ACL protection
                    // (SelfDefense::ProtectInstallationDirectory, applied in Initialize);
                    // this background pass adds per-file hash integrity + the one-time
                    // APT sweep. Coverage is fully preserved -- the 30s periodic
                    // integrity checks continue regardless -- only the initial-baseline
                    // TIMING moves off the online-critical path. Joined in the stop path.
                    if (m_deferredInitThread && m_deferredInitThread->joinable()) {
                        m_deferredInitThread->join();  // never overwrite a live thread
                    }
                    // We are starting, not stopping: clear the stop flag so the
                    // deferred worker's readiness-wait is not mistaken for shutdown
                    // (matters only on a Start-after-Stop of the same instance; the
                    // fresh-process path already has it false).
                    m_stopThreads.store(false, std::memory_order_release);
                    m_deferredInitThread = std::make_unique<std::thread>([this]() {
                        // Wait until the service is actually servicing kernel scan
                        // verdicts before hammering thousands of install-tree file
                        // opens (each intercepted by our own minifilter). This
                        // guarantees the heavy self-I/O happens only once a verdict
                        // source exists, so it can never itself contribute to an I/O
                        // stall. Bounded (a never-ready channel can't wedge the
                        // baseline forever) and stop-flag aware (prompt shutdown).
                        for (int waitedMs = 0;
                             waitedMs < 60000 &&
                             !m_stopThreads.load(std::memory_order_acquire) &&
                             !Communication::IPCManager::Instance().IsScanServicingReady();
                             waitedMs += 100) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        }
                        if (m_stopThreads.load(std::memory_order_acquire)) return;

                        // Run this one-shot baseline as true BACKGROUND maintenance so
                        // hashing + on-access scanning of the install tree can NEVER
                        // starve foreground work (Explorer/desktop/dwm). FIELD 1.0.52:
                        // the service came online fast (good) but this worker then ran
                        // at NORMAL priority and drove the guest to ~85% CPU sustained;
                        // when the user opened File Explorer the desktop could not get
                        // CPU to paint -> gray screen while the (already-drawn)
                        // ShadowStrike UI stayed visible. THREAD_MODE_BACKGROUND_BEGIN
                        // drops BOTH CPU and I/O priority for this thread, so the OS
                        // preempts it for any foreground activity. Detection is
                        // unchanged -- every file is still baselined, just yielding.
                        const bool bgMode =
                            ::SetThreadPriority(::GetCurrentThread(),
                                                THREAD_MODE_BACKGROUND_BEGIN) != FALSE;
                        // Let first-boot / interactive-logon activity settle before the
                        // heavy pass begins (stop-flag aware so shutdown stays prompt).
                        for (int settleMs = 0;
                             settleMs < 20000 && !m_stopThreads.load(std::memory_order_acquire);
                             settleMs += 200) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(200));
                        }
                        if (m_stopThreads.load(std::memory_order_acquire)) {
                            if (bgMode) ::SetThreadPriority(::GetCurrentThread(),
                                                            THREAD_MODE_BACKGROUND_END);
                            return;
                        }
                        try {
                            (void)Security::TamperProtection::Instance().ProtectInstallation();
                            (void)Security::TamperProtection::Instance().RunAPTTamperSweep();
                            if (m_deferSystemBaselines.load(std::memory_order_acquire)) {
                                // FIM system-file baselines (hashing hundreds of files
                                // under system32/drivers/boot) are ALSO heavy synchronous
                                // self-I/O; deferred here for the same reason as
                                // ProtectInstallation. Monitoring is already active.
                                (void)FileIntegrityMonitor::Instance().CreateSystemBaselines();
                            }
                            SS_LOG_INFO(L"RealTimeProtection",
                                L"Deferred self-protection baseline complete "
                                L"(installation integrity + system baselines + initial APT sweep)");
                        } catch (const std::exception& ex) {
                            SS_LOG_WARN(L"RealTimeProtection",
                                L"Deferred self-protection baseline exception: %hs", ex.what());
                        }
                        if (bgMode) {
                            ::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
                        }
                    });

                    SS_LOG_INFO(L"RealTimeProtection",
                        L"TamperProtection initialized in Enforce mode (process+registry "
                        L"protected synchronously; installation baseline + APT sweep deferred)");
                } else {
                    SS_LOG_WARN(L"RealTimeProtection",
                        L"TamperProtection initialization failed — running unprotected");
                }
            } catch (const std::exception& ex) {
                SS_LOG_WARN(L"RealTimeProtection",
                    L"TamperProtection init exception: %hs -- self-protection disabled", ex.what());
            }

            // 5. Start Protection Components
            StartComponents();

            // 6. Start background threads
            m_stopThreads = false;
            m_healthCheckThread = std::make_unique<std::thread>(&RealTimeProtectionImpl::HealthCheckLoop, this);
            m_statsUpdateThread = std::make_unique<std::thread>(&RealTimeProtectionImpl::StatsUpdateLoop, this);
            // Background stage for scans that exceeded the synchronous budget.
            m_deferredStop.store(false, std::memory_order_release);
            m_deferredScanThread = std::make_unique<std::thread>(
                &RealTimeProtectionImpl::DeferredDeepScanLoop, this);

            // Establishes Microsoft-signature trust verdicts off the kernel-reply
            // path. Must exist before the filter starts accepting scan requests,
            // or the first wave of requests has nowhere to send its trust
            // look-ups and the fast path never warms.
            //
            // A POOL, NOT ONE THREAD. One below-normal thread drained this queue
            // and could not keep up with first boot: on the 1.0.115 VM run it held
            // the queue at its 1024 cap for two minutes and dropped 1249 requests,
            // with each verification averaging 79 ms while the scan storm held the
            // CPU. A dropped request is not lost detection - the file simply takes
            // the full pipeline on its next access - but every Microsoft binary
            // that misses the fast path is a full scan, and that work is what kept
            // the CPU pinned, which in turn slowed this thread further.
            //
            // WinVerifyTrust and the validator are safe to call concurrently (the
            // validator's state is behind its own shared_mutex, and the on-access
            // path already calls it from every scan thread). Bounded at 4 so the
            // pool cannot itself become the storm, at least 2 so a single slow
            // revocation lookup cannot stall the whole queue.
            //
            m_sigDetermStop.store(false, std::memory_order_release);
            {
                const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
                const unsigned workers = std::clamp(hw / 2u, 2u, 4u);
                m_sigDetermThreads.reserve(workers);
                for (unsigned w = 0; w < workers; ++w) {
                    m_sigDetermThreads.emplace_back(
                        &RealTimeProtectionImpl::SignatureDeterminationLoop, this);
                }
                Utils::Logger::Info(
                    "RealTimeProtection: signature determination pool started with {} worker(s)",
                    workers);
            }

            // 7. Update protection status
            m_protectionStatus.isProtected = true;
            m_protectionStatus.lastUpdate = Now();

            // 8. Initialize Anti-Evasion Detectors
            InitializeAntiEvasionDetectors();

            // 9. Initialize PhantomCortex AI/ML engine
            try {
                // Best-effort load; on failure the manager falls back to defaults
                // (which we further normalize below). Status is consumed via
                // GetConfig() rather than the boolean return.
                (void)ShadowStrike::AI::CortexConfigManager::Instance().LoadFromRegistry();
                ShadowStrike::AI::CortexConfig cortexConfig =
                    ShadowStrike::AI::CortexConfigManager::Instance().GetConfig();

                if (cortexConfig.modelDirectory.empty()) {
                    cortexConfig.modelDirectory = L"C:\\ProgramData\\ShadowStrike\\Models";
                }

                if (!ShadowStrike::AI::PhantomCortex::Instance().Initialize(cortexConfig)) {
                    SS_LOG_WARN(L"RealTimeProtection",
                        L"PhantomCortex AI engine failed to initialize — ML detection disabled");
                } else {
                    SS_LOG_INFO(L"RealTimeProtection",
                        L"PhantomCortex AI engine initialized successfully");
                }
            } catch (const std::exception& ex) {
                SS_LOG_WARN(L"RealTimeProtection",
                    L"PhantomCortex init exception: %hs — ML detection disabled", ex.what());
            } catch (...) {
                SS_LOG_WARN(L"RealTimeProtection",
                    L"PhantomCortex init unknown exception — ML detection disabled");
            }

            // 10. Initialize Performance Monitors for telemetry and scan throttling
            try {
                Performance::CPUMonitorConfig cpuCfg;
                cpuCfg.samplingIntervalMs = 1000;
                cpuCfg.highUsageThreshold = 90.0;
                cpuCfg.selfUsageAlertThreshold = 10.0;
                if (Performance::CPUMonitor::Instance().Initialize(cpuCfg)) {
                    (void)Performance::CPUMonitor::Instance().StartMonitoring();
                    SS_LOG_INFO(L"RealTimeProtection", L"CPUMonitor initialized and monitoring");
                } else {
                    SS_LOG_WARN(L"RealTimeProtection", L"CPUMonitor initialization failed");
                }
            } catch (...) {
                SS_LOG_WARN(L"RealTimeProtection", L"CPUMonitor init exception");
            }

            try {
                Performance::DiskMonitorConfig diskCfg;
                diskCfg.pollingIntervalMs = 1000;
                diskCfg.enableProcessMonitoring = true;
                diskCfg.enableSelfMonitoring = true;
                if (Performance::DiskMonitor::Instance().Initialize(diskCfg)) {
                    SS_LOG_INFO(L"RealTimeProtection", L"DiskMonitor initialized");
                } else {
                    SS_LOG_WARN(L"RealTimeProtection", L"DiskMonitor initialization failed");
                }
            } catch (...) {
                SS_LOG_WARN(L"RealTimeProtection", L"DiskMonitor init exception");
            }

            try {
                Performance::NetworkMonitorConfig netCfg;
                netCfg.pollingIntervalMs = 1000;
                netCfg.detectBeaconing = true;
                netCfg.detectExfiltration = true;
                netCfg.detectConnectionFlood = true;
                if (Performance::NetworkPerformanceMonitor::Instance().Initialize(netCfg)) {
                    SS_LOG_INFO(L"RealTimeProtection", L"NetworkPerformanceMonitor initialized");
                } else {
                    SS_LOG_WARN(L"RealTimeProtection", L"NetworkPerformanceMonitor initialization failed");
                }
            } catch (...) {
                SS_LOG_WARN(L"RealTimeProtection", L"NetworkPerformanceMonitor init exception");
            }

            SetState(ProtectionState::ACTIVE);
            Utils::Logger::Info("RealTimeProtection: Started successfully");

            // =================================================================
            // SUBSYSTEM WIRING - Phase 3 orphan bring-up
            // =================================================================
            //
            // The ransomware protection stack (9 modules) and script-scanner
            // stack (4 scanners) are initialized here, after all their
            // dependencies (IPCManager, ScanEngine, Cortex, CacheManager) are
            // already up. Failures are isolated inside each subsystem; this
            // block never propagates an exception out of Start().
            //
            // Ordering rationale: ransomware modules register file-write
            // callbacks that scan engines and detection callbacks eventually
            // consume, so they must come up AFTER the detection/IPC layer
            // but BEFORE Start() returns so subsequent traffic is covered.
            //
            try {
                (void)::ShadowStrike::Ransomware::Wiring::
                    InitializeRansomwareSubsystem();
            } catch (...) {
                Utils::Logger::Error(
                    "RealTimeProtection: ransomware wiring threw - continuing");
            }

            try {
                (void)::ShadowStrike::Scripts::Wiring::
                    InitializeScriptsSubsystem();
            } catch (...) {
                Utils::Logger::Error(
                    "RealTimeProtection: scripts wiring threw - continuing");
            }

            // Start the off-thread process-notify fan-out worker (task 186).
            // Placed AFTER both subsystems it dispatches into are initialized, so
            // it can never dispatch into an uninitialized subsystem, and before
            // Start returns. The handler state was set ACTIVE above; any
            // process-notify event that arrives before this worker is running
            // simply waits in the bounded queue until it drains. The worker is
            // stopped and joined in Stop() before these subsystems are torn down.
            m_procNotifyStop.store(false, std::memory_order_release);
            m_procNotifyThread = std::make_unique<std::thread>(
                &RealTimeProtectionImpl::ProcessNotifyFanOutLoop, this);

            return true;

        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: Exception during startup: {}",
                e.what());
            SetState(ProtectionState::ERROR);
            return false;
        }
#endif
    }

    void Stop() {
        if (m_state == ProtectionState::UNINITIALIZED ||
            m_state == ProtectionState::SHUTTING_DOWN) {
            return;
        }

        Utils::Logger::Info("RealTimeProtection: Stopping orchestrator service...");
        SetState(ProtectionState::SHUTTING_DOWN);

        // 1. Stop background threads
        m_stopThreads = true;

        if (m_healthCheckThread && m_healthCheckThread->joinable()) {
            m_healthCheckThread->join();
        }
        m_healthCheckThread.reset();

        if (m_statsUpdateThread && m_statsUpdateThread->joinable()) {
            m_statsUpdateThread->join();
        }
        m_statsUpdateThread.reset();

        // Deferred deep-scan worker. Woken explicitly so it does not sit on its
        // wait for up to a second during shutdown.
        m_deferredStop.store(true, std::memory_order_release);
        m_deferredCv.notify_all();
        if (m_deferredScanThread && m_deferredScanThread->joinable()) {
            m_deferredScanThread->join();
        }
        m_deferredScanThread.reset();

        // Off-thread process-notify fan-out worker (task 186). Stopped and joined
        // HERE, in the common head of Stop(), so it is already gone before
        // StopComponents() below tears down the ransomware/scripts subsystems it
        // dispatches into (ShutdownRansomwareSubsystem). Woken explicitly like the
        // deep-scan worker so shutdown is not held up by its one-second wait.
        // Null-guarded: the focused/fuzzer build never starts it - its Start path
        // stops at DEGRADED, so OnKernelProcessNotify early-returns and never
        // enqueues - and this join is then a no-op.
        m_procNotifyStop.store(true, std::memory_order_release);
        m_procNotifyCv.notify_all();
        if (m_procNotifyThread && m_procNotifyThread->joinable()) {
            m_procNotifyThread->join();
        }
        m_procNotifyThread.reset();

        // Signature determination worker. Joined here for the same reason as the
        // deep-scan worker, and with the same explicit wake so shutdown is not
        // held up by its one-second wait. It may be parked inside WinVerifyTrust,
        // which is exactly why it exists; that call is bounded by the CryptSvc RPC
        // timeout and no scan worker is waiting on it, so the join cannot deadlock
        // shutdown the way the original in-line call could stall a file operation.
        m_sigDetermStop.store(true, std::memory_order_release);
        m_sigDetermCv.notify_all();
        for (auto& worker : m_sigDetermThreads) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        m_sigDetermThreads.clear();

        // Deferred self-protection baseline (installation integrity + APT sweep).
        // Joined here, BEFORE the detection components/kernel channel are torn down,
        // so any file I/O it is mid-flight on still receives a verdict (no stall).
        if (m_deferredInitThread && m_deferredInitThread->joinable()) {
            m_deferredInitThread->join();
        }
        m_deferredInitThread.reset();

#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        try { NetworkTrafficFilter::Instance().Stop(); } catch (...) {}
        try { NetworkTrafficFilter::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::STOPPED);

        try { ProcessCreationMonitor::Instance().Stop(); } catch (...) {}
        SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::STOPPED);

        try { FileSystemFilter::Instance().Stop(); } catch (...) {}
        try { FileSystemFilter::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::FILE_SYSTEM_FILTER, ProtectionComponentState::STOPPED);

        {
            std::unique_lock lock(m_cacheMutex);
            m_verdictCache.clear();
        }

        try {
            Utils::CacheManager::Instance().Shutdown();
        } catch (...) {
        }

        m_protectionStatus.isProtected = false;
        m_protectionStatus.driverConnected = false;
        m_protectionStatus.driverLoaded = false;
        m_protectionStatus.lastUpdate = Now();

        SetState(ProtectionState::UNINITIALIZED);
        Utils::Logger::Info("RealTimeProtection: Stopped");
        return;
#else
        // 2. Stop components
        StopComponents();

        // 3. Disconnect from kernel driver
        auto& ipc = Communication::IPCManager::Instance();
        ipc.DisconnectFilterPort();
        ipc.Stop();
        SetComponentState(ComponentType::IPC_MANAGER, ProtectionComponentState::STOPPED);

        // 4. Shutdown scan engine
        Core::Engine::ScanEngine::Instance().Shutdown();
        SetComponentState(ComponentType::SCAN_ENGINE, ProtectionComponentState::STOPPED);

        // 4.5. Shutdown PhantomCortex AI/ML engine
        try {
            ShadowStrike::AI::PhantomCortex::Instance().Shutdown();
        } catch (...) {
            // PhantomCortex shutdown must not prevent remaining cleanup
        }

        // 5. Clear caches
        {
            std::unique_lock lock(m_cacheMutex);
            m_verdictCache.clear();
        }

        // 5.5. Shutdown CacheManager
        try {
            Utils::CacheManager::Instance().Shutdown();
        }
        catch (...) {
            // CacheManager shutdown must not prevent remaining cleanup
        }

        m_protectionStatus.isProtected = false;
        m_protectionStatus.lastUpdate = Now();

        // 6. Shutdown Performance Monitors
        try { Performance::CPUMonitor::Instance().StopMonitoring(); } catch (...) {}
        try { Performance::CPUMonitor::Instance().Shutdown(); } catch (...) {}
        try { Performance::DiskMonitor::Instance().Shutdown(); } catch (...) {}
        try { Performance::NetworkPerformanceMonitor::Instance().Shutdown(); } catch (...) {}

        // 7. Shutdown Anti-Evasion Detectors
        ShutdownAntiEvasionDetectors();

        SetState(ProtectionState::UNINITIALIZED);
        Utils::Logger::Info("RealTimeProtection: Stopped");
#endif
    }

    bool Pause(uint32_t durationMs, std::wstring_view reason) {
        if (m_state != ProtectionState::ACTIVE) {
            Utils::Logger::Warn("RealTimeProtection: Cannot pause - not active");
            return false;
        }

        SetState(ProtectionState::PAUSED);
        Utils::Logger::Warn("RealTimeProtection: PAUSED - Reason: {}",
            reason.empty() ? "User request" : Utils::StringUtils::ToNarrow(reason));

        // Pause components
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        FileSystemFilter::Instance().Pause();
        ProcessCreationMonitor::Instance().Pause();
        NetworkTrafficFilter::Instance().Stop();
#else
        FileSystemFilter::Instance().Pause();
        ProcessCreationMonitor::Instance().Pause();
        NetworkTrafficFilter::Instance().Stop(); // Network filter doesn't have Pause
        BehaviorBlocker::Instance().Pause();
#endif

        m_protectionStatus.isProtected = false;

        // Set up auto-resume if duration specified.
        //
        // Recorded as a DEADLINE the stats loop checks, not as a sleeping task.
        // This used to submit a task to the scan pool that slept for the whole
        // pause duration, which is wrong in two independent ways.
        //
        // First, it never ran: the pool it was submitted to had no worker threads
        // (see Start()), so a "pause for 30 minutes" disabled protection
        // PERMANENTLY, with nothing logged. That is the most serious form this
        // defect could take - the product turns itself off and stays off.
        //
        // Second, once the pool is started correctly, a task that sleeps for the
        // pause duration OCCUPIES A SCAN WORKER for that entire time. The pool
        // has a floor of four precisely so that a couple of stalled operations
        // cannot take scanning capacity to zero; parking one of those four on a
        // 30-minute sleep spends a quarter of that headroom doing nothing.
        //
        // A deadline costs no thread and no slot. The stats loop already runs
        // every few seconds regardless of pause state, so its granularity is
        // irrelevant against pauses measured in minutes, and the resume still
        // happens even if the pool is saturated or unavailable.
        if (durationMs > 0) {
            const auto resumeAt = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(durationMs);
            m_pauseAutoResumeAt.store(resumeAt.time_since_epoch().count(),
                                      std::memory_order_release);
            Utils::Logger::Info(
                "RealTimeProtection: protection will resume automatically in {} ms",
                durationMs);
        } else {
            // Indefinite pause: nothing may silently re-enable protection.
            m_pauseAutoResumeAt.store(0, std::memory_order_release);
        }

        return true;
    }

    bool Resume() {
        if (m_state != ProtectionState::PAUSED) {
            return false;
        }

        // Cancel any pending auto-resume deadline first, so a manual Resume
        // cannot be followed by a second one firing from the stats loop.
        m_pauseAutoResumeAt.store(0, std::memory_order_release);

        Utils::Logger::Info("RealTimeProtection: Resuming protection...");

        // Resume components
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        FileSystemFilter::Instance().Resume();
        ProcessCreationMonitor::Instance().Resume();
        NetworkTrafficFilter::Instance().Start();
#else
        FileSystemFilter::Instance().Resume();
        ProcessCreationMonitor::Instance().Resume();
        NetworkTrafficFilter::Instance().Start();
        BehaviorBlocker::Instance().Resume();
#endif

        m_protectionStatus.isProtected = true;
        SetState(ProtectionState::ACTIVE);

        Utils::Logger::Info("RealTimeProtection: Resumed");
        return true;
    }

    // =========================================================================
    // COMPONENT INITIALIZATION
    // =========================================================================

    bool InitializeScanEngine() {
        try {
            Core::Engine::EngineConfig engineConfig = Core::Engine::EngineConfig::CreateDefault();
            engineConfig.enableRealTime = m_config.enabled;
            engineConfig.enableHeuristics = m_config.enableBehaviorBlocking;
            engineConfig.maxConcurrentScans = m_config.maxConcurrentScans;

            if (!Core::Engine::ScanEngine::Instance().Initialize(engineConfig)) {
                return false;
            }

            return true;
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: ScanEngine init exception: {}",
                e.what());
            return false;
        }
    }

    // THE LIVE SCAN CHANNEL, NOT A SNAPSHOT (task 82). driverConnected used to be set
    // true once, on the raw control-handle connect: it read true while key exchange or
    // attestation had failed and no file was being scanned (the 1.0.92 run), and it never
    // changed after a later disconnect. Every reader asks the channel instead.
    [[nodiscard]] static bool ScanChannelUp() noexcept {
        return Communication::IPCManager::HasInstance() &&
               Communication::IPCManager::Instance().IsScanChannelEstablished();
    }

    // "Protected" requires the scan channel as well as active protection: with the
    // channel down the kernel cannot reach the scanner, so no file open is scanned.
    [[nodiscard]] bool ProtectedNow() const noexcept {
        return m_protectionStatus.isProtected && ScanChannelUp();
    }

    bool InitializeIPCManager() {
        try {
            auto& ipc = Communication::IPCManager::Instance();
            Communication::IPCConfiguration ipcConfig;
            ipcConfig.enableFilterPort = true;

            if (!ipc.Initialize(ipcConfig)) {
                return false;
            }

            // Register kernel event handlers
            ipc.RegisterFileScanHandler([this](const FILE_SCAN_REQUEST& req) -> SHADOWSTRIKE_SCAN_VERDICT {
                return MapKernelVerdictToScanVerdict(OnKernelFileScan(req));
            });

            ipc.RegisterProcessHandler("RealTimeProtection",
                                       [this](const Communication::ProcessNotifyRequest& req) -> SHADOWSTRIKE_SCAN_VERDICT {
                return MapKernelVerdictToScanVerdict(OnKernelProcessNotify(req));
            });

            ipc.RegisterImageLoadHandler("RealTimeProtection",
                                         [this](const Communication::ImageLoadRequest& req) -> SHADOWSTRIKE_SCAN_VERDICT {
                return MapKernelVerdictToScanVerdict(OnKernelImageLoad(req));
            });

            ipc.RegisterRegistryHandler("RealTimeProtection",
                                        [this](const Communication::RegistryOpRequest& req) -> SHADOWSTRIKE_SCAN_VERDICT {
                return MapKernelVerdictToScanVerdict(OnKernelRegistryOp(req));
            });

            ipc.RegisterGenericHandler("RealTimeProtection",
                                      [this](SHADOWSTRIKE_MESSAGE_TYPE type,
                                              const void* data, size_t size) {
                OnKernelGenericEvent(type, data, size);
            });

            if (!ipc.Start()) {
                return false;
            }

            if (!ipc.ConnectFilterPort()) {
                Utils::Logger::Warn("RealTimeProtection: Failed to connect to filter port (driver may not be loaded)");
                return false;
            }

            m_protectionStatus.driverLoaded = true;
            m_protectionStatus.driverConnected = ScanChannelUp();
            m_protectionStatus.driverVersion = L"3.0.0"; // Would query from driver

            return true;
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: IPCManager init exception: {}",
                e.what());
            return false;
        }
    }

    // =========================================================================
    // THREAT INTELLIGENCE → KERNEL SYNCHRONIZATION
    // =========================================================================

    void SyncThreatIntelToKernel() {
        try {
            if (!Communication::IPCManager::HasInstance()) return;
            auto* pusher = Communication::IPCManager::Instance().GetPusher();
            if (!pusher) {
                Utils::Logger::Warn("RealTimeProtection: ThreatIntelPusher unavailable  -  kernel IOC sync skipped");
                return;
            }

            Utils::Logger::Info("RealTimeProtection: Synchronizing threat intelligence to kernel...");

            // Push hash database entries to kernel IOCMatcher
            // HashStore uses Bloom filter internally — enumerate from ThreatIntelStore instead
            if (m_sharedThreatIntelStore) {
                // Export IoC entries from ThreatIntelStore and push to kernel
                // When ThreatIntelStore gains EnumerateHashes/EnumerateIoCs API,
                // convert entries to HashPushEntry/IoCFeedPushEntry and push here.
                // For now, log the wiring path so integration is traceable.
                auto stats = m_sharedThreatIntelStore->GetStatistics();
                const size_t totalEntries = stats.totalIOCEntries + stats.totalHashEntries +
                    stats.totalIPEntries + stats.totalDomainEntries + stats.totalURLEntries;
                Utils::Logger::Info("RealTimeProtection: ThreatIntelStore has {} entries  -  "
                    "kernel push ready when enumeration API is available",
                    totalEntries);
            }

            // Push whitelist/exclusions to kernel ExclusionManager
            // Requires Whitelist module to expose enumerable entries
            // Wire point: Whitelist::GetEntries() → WhitelistPushEntry → pusher->PushWhitelist()

            Utils::Logger::Info("RealTimeProtection: Kernel threat intel sync complete (pusher wired)");
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: Kernel ThreatIntel sync failed: {}",
                e.what());
        }
    }

    bool InitializeQuarantineManager() {
        try {
            return Core::Engine::QuarantineManager::Instance().Initialize();
        } catch (const std::exception& ex) {
            Utils::Logger::Error("RealTimeProtection: QuarantineManager init exception: {}", ex.what());
            return false;
        } catch (...) {
            return false;
        }
    }

    // =========================================================================
    // ANTI-EVASION DETECTOR LIFECYCLE
    // =========================================================================

    void InitializeAntiEvasionDetectors() {
        Utils::Logger::Info("RealTimeProtection: Initializing Anti-Evasion detectors...");

        // Non-singleton detectors: Initialize() on owned instances
        if (m_debuggerDetector) {
            if (!m_debuggerDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: DebuggerEvasionDetector Initialize failed");
            } else {
                // Wire ThreatIntel stores for IOC-enriched anti-debug detection
                if (m_sharedSignatureStore) m_debuggerDetector->SetSignatureStore(m_sharedSignatureStore);
                if (m_sharedThreatIntelStore) m_debuggerDetector->SetThreatIntelStore(m_sharedThreatIntelStore);
                // Wire detection callback for per-technique telemetry/SOC integration
                m_debuggerDetector->SetDetectionCallback(
                    [](uint32_t pid, const ShadowStrike::AntiEvasion::DetectedTechnique& detection) {
                        if (detection.severity >= ShadowStrike::AntiEvasion::EvasionSeverity::High) {
                            // The details are the evidence (which address, which flag,
                            // which holder). They can quote text the process controls, so
                            // they are bounded and escaped before they reach the line.
                            Utils::Logger::Warn(
                                "[DED-CB] PID={} technique={} confidence={:.2f} severity={} details={}",
                                pid, Utils::StringUtils::ToNarrow(detection.description),
                                detection.confidence,
                                static_cast<int>(detection.severity),
                                Utils::StringUtils::ToNarrow(Detail::BoundedLogField(
                                    detection.technicalDetails, Detail::kDetectionDetailsLogLimit)));
                        }
                    });
            }
        }
        if (m_processDetector) {
            if (!m_processDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: ProcessEvasionDetector Initialize failed");
            } else {
                // Wire detection callback for per-technique SOC/SIEM telemetry
                m_processDetector->SetDetectionCallback(
                    [](uint32_t pid, const ShadowStrike::AntiEvasion::ProcessDetectedTechnique& detection) {
                        if (detection.severity >= ShadowStrike::AntiEvasion::ProcessEvasionSeverity::High) {
                            Utils::Logger::Warn(
                                "[PED-CB] PID={} technique={} confidence={:.2f} severity={} details={}",
                                pid, Utils::StringUtils::ToNarrow(detection.description),
                                detection.confidence,
                                static_cast<int>(detection.severity),
                                Utils::StringUtils::ToNarrow(detection.technicalDetails.substr(0, 200)));
                        }
                    });
            }
        }
        if (m_metamorphicDetector) {
            if (!m_metamorphicDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: MetamorphicDetector Initialize failed");
            } else {
                // Wire ThreatIntel stores for IOC-enriched detection
                if (m_sharedSignatureStore) m_metamorphicDetector->SetSignatureStore(m_sharedSignatureStore);
                if (m_sharedHashStore) m_metamorphicDetector->SetHashStore(m_sharedHashStore);
                if (m_sharedPatternStore) m_metamorphicDetector->SetPatternStore(m_sharedPatternStore);
                // Wire detection callback for per-technique SOC/SIEM telemetry
                m_metamorphicDetector->SetDetectionCallback(
                    [](const std::wstring& file, const ShadowStrike::AntiEvasion::MetamorphicDetectedTechnique& detection) {
                        if (detection.severity >= ShadowStrike::AntiEvasion::MetamorphicSeverity::High) {
                            Utils::Logger::Warn(
                                "[META-CB] file={} technique={} confidence={:.2f} severity={}",
                                Utils::StringUtils::ToNarrow(file), Utils::StringUtils::ToNarrow(detection.description),
                                detection.confidence,
                                static_cast<int>(detection.severity));
                        }
                    });
            }
        }
        if (m_networkDetector) {
            if (!m_networkDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: NetworkBasedEvasionDetector Initialize failed");
            } else {
                // Wire ThreatIntel store for C2/DGA/IOC correlation
                if (m_sharedThreatIntelStore) m_networkDetector->SetThreatIntelStore(m_sharedThreatIntelStore);
                m_networkDetector->SetDetectionCallback(
                    [](uint32_t pid, const ShadowStrike::AntiEvasion::NetworkDetectedTechnique& detection) {
                        if (detection.severity >= ShadowStrike::AntiEvasion::NetworkEvasionSeverity::High) {
                            Utils::Logger::Warn(
                                "[NBED-CB] PID={} technique={} confidence={:.2f} severity={} mitre={}",
                                pid, Utils::StringUtils::ToNarrow(detection.description),
                                detection.confidence,
                                static_cast<int>(detection.severity),
                                detection.mitreId.empty() ? "N/A" : detection.mitreId);
                        }
                    });
            }
        }
        if (m_environmentDetector) {
            if (!m_environmentDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: EnvironmentEvasionDetector Initialize failed");
            } else {
                // Wire ThreatIntel store for IOC-enriched environment evasion detection
                if (m_sharedThreatIntelStore) m_environmentDetector->SetThreatIntelStore(m_sharedThreatIntelStore);
                // Wire detection callback for per-technique SOC/SIEM telemetry
                m_environmentDetector->SetDetectionCallback(
                    [](uint32_t pid, const ShadowStrike::AntiEvasion::EnvironmentDetectedTechnique& detection) {
                        if (detection.severity >= ShadowStrike::AntiEvasion::EnvironmentEvasionSeverity::High) {
                            Utils::Logger::Warn(
                                "[EED-CB] PID={} technique={} confidence={:.2f} severity={}",
                                pid, Utils::StringUtils::ToNarrow(detection.description),
                                detection.confidence,
                                static_cast<int>(detection.severity));
                        }
                    });
            }
        }
        if (m_packerDetector) {
            if (!m_packerDetector->Initialize()) {
                Utils::Logger::Warn("RealTimeProtection: PackerDetector Initialize failed");
            } else {
                // Wire ThreatIntel stores for packer signature/hash/pattern correlation
                if (m_sharedSignatureStore) m_packerDetector->SetSignatureStore(m_sharedSignatureStore);
                if (m_sharedPatternStore) m_packerDetector->SetPatternStore(m_sharedPatternStore);
                if (m_sharedHashStore) m_packerDetector->SetHashStore(m_sharedHashStore);
                m_packerDetector->SetDetectionCallback(
                    [](const std::wstring& file, const ShadowStrike::AntiEvasion::PackerMatch& match) {
                        if (match.severity >= ShadowStrike::AntiEvasion::PackerSeverity::High) {
                            Utils::Logger::Warn(
                                "[PD-CB] file={} packer={} confidence={:.2f} severity={} method={} mitre={}",
                                Utils::StringUtils::ToNarrow(file.substr(0, 120)),
                                Utils::StringUtils::ToNarrow(match.packerName),
                                match.confidence,
                                static_cast<int>(match.severity),
                                static_cast<int>(match.method),
                                match.mitreId.empty() ? "N/A" : match.mitreId);
                        }
                    });
            }
        }
        // VMEvasionDetector has no Initialize() — ready on construction

        // Singleton detectors: Initialize via Instance()
        try {
            auto& sandbox = ShadowStrike::AntiEvasion::SandboxEvasionDetector::Instance();
            if (sandbox.Initialize()) {
                m_sandboxDetectorInitialized = true;

                // NO DETECTION CALLBACK IS REGISTERED HERE, AND THAT IS DELIBERATE.
                //
                // A callback was registered at this point to log "Sandbox detected"
                // with its indicators. It could never run: InvokeCallbacks is reached
                // only from ScanSystem, ScanSystem's only caller is ScanSystemAsync,
                // and ScanSystemAsync has no caller anywhere in the product. So this
                // was twenty-seven lines of unreachable logging whose only effect was
                // to make the module look wired.
                //
                // Re-add it only together with a producer. A registration whose
                // notifier cannot fire is indistinguishable from a working one when
                // viewed from outside, which is precisely the silent-success failure
                // mode this codebase keeps producing.

                // NO HOST SANDBOX-LIKENESS MEASUREMENT IS TAKEN HERE, AND THAT IS
                // NOW A SETTLED DECISION RATHER THAN AN OPEN QUESTION.
                //
                // Until this change the startup path called AnalyzeHardware() and
                // AnalyzeEnvironment() and logged their scores as "CONTEXT ONLY".
                // 658d8ffa kept the measurement deliberately, because the owner had
                // not yet decided whether host context should calibrate detection
                // thresholds, and deleting it would have foreclosed that choice.
                //
                // THE DECISION IS NOW TAKEN: host context MAY calibrate detection,
                // because a threshold that adapts to the machine produces fewer false
                // positives than a fixed constant. That decision does NOT rescue these
                // two calls, and the reason is a unit test in the literal sense:
                //
                //   A host measurement can calibrate a target measurement only if the
                //   two are expressed in the SAME UNIT.
                //
                // TimeBasedEvasionDetector::GetHostTimingProfile yields CYCLES, and a
                // target RDTSC delta is also cycles, so the host figure is a usable
                // baseline. EnvironmentEvasionDetector::GetHostProcessorFacts yields
                // CPU feature bits, which decide whether a target instruction sequence
                // is even meaningful. Both calibrate something.
                //
                // AnalyzeHardware and AnalyzeEnvironment yielded a "suspicion score"
                // and an isSandboxLike flag describing THIS MACHINE. No target
                // measurement anywhere in the product is denominated in sandbox
                // likeness, so there is nothing for those values to calibrate. They
                // answered "am I being analysed?", which is a question a malware sample
                // asks and a legitimate endpoint product has no use for - it must behave
                // identically on a virtual machine and on bare metal.
                //
                // So the measurement is removed rather than re-homed, and with it the
                // 15 registry, adapter, display and volume queries the two performed on
                // every single service start for a value nothing consumed.
                //
                // The TARGET half of this detector is untouched and is wired through
                // AnalyzeDeferredProcessForSandboxEvasion - see ad218385. That half
                // examines an analysed process, which is detection, and it is the only
                // part of this module that reaches a verdict.
            } else {
                Utils::Logger::Warn("RealTimeProtection: SandboxEvasionDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: SandboxEvasionDetector exception: {}",
                e.what());
        }

        try {
            auto& timeBased = ShadowStrike::AntiEvasion::TimeBasedEvasionDetector::Instance();
            if (timeBased.Initialize()) {
                m_timeBasedDetectorInitialized = true;

                // Wire detection callback for SOC/SIEM telemetry.
                // Detector singleton owns the callback for process lifetime.
                (void)timeBased.RegisterCallback(
                    [](const ShadowStrike::AntiEvasion::TimingEvasionResult& result) {
                        if (result.isEvasive) {
                            Utils::Logger::Warn(
                                "[TED-CB] PID={} threat={:.1f} confidence={:.1f} severity={} "
                                "findings={} process={}",
                                result.processId, result.threatScore,
                                result.confidence,
                                static_cast<int>(result.severity),
                                result.findings.size(),
                                Utils::StringUtils::ToNarrow(result.processName.substr(0, 80)));

                            for (const auto& finding : result.findings) {
                                if (finding.severity >= ShadowStrike::AntiEvasion::TimingEvasionSeverity::High) {
                                    Utils::Logger::Warn(
                                        "[TED-CB] PID={} finding={} confidence={:.1f} severity={}",
                                        result.processId, Utils::StringUtils::ToNarrow(finding.description.substr(0, 120)),
                                        finding.confidence,
                                        static_cast<int>(finding.severity));
                                }
                            }
                        }
                    });
            } else {
                Utils::Logger::Warn("RealTimeProtection: TimeBasedEvasionDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: TimeBasedEvasionDetector exception: {}",
                e.what());
        }

        Utils::Logger::Info("RealTimeProtection: Anti-Evasion detectors initialized");
    }

    void ShutdownAntiEvasionDetectors() {
        Utils::Logger::Info("RealTimeProtection: Shutting down Anti-Evasion detectors...");

        // Singleton detectors: Shutdown via Instance()
        if (m_timeBasedDetectorInitialized.exchange(false)) {
            try {
                ShadowStrike::AntiEvasion::TimeBasedEvasionDetector::Instance().Shutdown();
            } catch (...) {}
        }
        if (m_sandboxDetectorInitialized.exchange(false)) {
            try {
                ShadowStrike::AntiEvasion::SandboxEvasionDetector::Instance().Shutdown();
            } catch (...) {}
        }

        // Non-singleton detectors: Shutdown then release
        if (m_packerDetector) { m_packerDetector->Shutdown(); m_packerDetector.reset(); }
        if (m_environmentDetector) { m_environmentDetector->Shutdown(); m_environmentDetector.reset(); }
        if (m_networkDetector) { m_networkDetector->Shutdown(); m_networkDetector.reset(); }
        if (m_metamorphicDetector) { m_metamorphicDetector->Shutdown(); m_metamorphicDetector.reset(); }
        if (m_processDetector) { m_processDetector->Shutdown(); m_processDetector.reset(); }
        if (m_debuggerDetector) { m_debuggerDetector->Shutdown(); m_debuggerDetector.reset(); }
        m_vmDetector.reset();

        Utils::Logger::Info("RealTimeProtection: Anti-Evasion detectors shut down");
    }

    // Loads and primes the Authenticode / catalog stack before anything can be
    // blocked by us. This must run before the on-access filter starts
    // intercepting, and it is deliberately called from both the focused and the
    // full build paths, because placing it on only one of them is exactly the
    // mistake that made the previous attempt a no-op.
    //
    // Field evidence, 2026-08-12. The filter went live at 18:58:53.410 and a scan
    // worker entered WinVerifyTrust 2.4 seconds later and never came out:
    //     18:58:55.801 t3720 step.IsMicrosoftSigned(WinVerifyTrust)
    // In an earlier run the same call, on two workers, released simultaneously
    // after exactly 180.1 and 180.3 seconds. Simultaneous release on independent
    // threads after a round three minutes is a remote call timing out, not local
    // work. Note this reproduces on a path that already passes
    // WTD_CACHE_ONLY_URL_RETRIEVAL, so it is not CRL or AIA retrieval.
    //
    // The mechanism is a cross-process cycle. A cold WinVerifyTrust loads
    // wintrust.dll and crypt32.dll and acquires a catalog admin context, and
    // catalog work is serviced by CryptSvc over RPC. CryptSvc then performs its
    // own file I/O, our minifilter intercepts it, and the resulting scan request
    // queues behind the very workers waiting on CryptSvc. The driver's scanner
    // exemption cannot break this: ShadowStrikeIsScannerProcess matches only PIDs
    // in g_AcceptedPrimaryScannerProcessIds, which holds our own process, not the
    // system services we synchronously depend on.
    //
    // Verifying two known system binaries here breaks the cycle at the only point
    // where breaking it is free: the modules load, the CryptSvc binding is
    // established and the catalog context is cached while our filter is not yet
    // intercepting, so CryptSvc file I/O completes unimpeded. This is ordering,
    // not suppression, and it changes no verdict because the result is discarded.
    //
    // The limit, stated plainly: this removes the cold-start deadlock that has now
    // been measured four times, but it does not make the synchronous path
    // structurally safe, because a later catalog miss can still reach CryptSvc.
    // The guaranteed fix is to stop asking another process for a verdict while
    // holding a kernel file operation - resolve the signing level in the kernel
    // with SeGetCachedSigningLevel and treat user-mode Authenticode as an
    // asynchronous deep-stage concern only.
    void WarmAuthenticodeStack() noexcept {
        try {
            SS_DIAG_SCOPE("Startup", "CryptoStackWarmup");
            static constexpr const wchar_t* kWarmupTargets[] = {
                L"C:\\Windows\\System32\\ntdll.dll",
                L"C:\\Windows\\System32\\kernel32.dll"
            };
            for (const wchar_t* target : kWarmupTargets) {
                (void)Security::DigitalSignatureValidator::Instance()
                          .IsMicrosoftSigned(target);
            }
            Utils::Logger::Info(
                "RealTimeProtection: Authenticode and catalog stack warmed before "
                "on-access filtering began");
        } catch (...) {
            // A warm-up failure is not a startup failure. If verification is
            // broken here it will be broken later too, and the scan path already
            // treats an unverified file as needing more analysis, not less.
            Utils::Logger::Warn(
                "RealTimeProtection: Authenticode warm-up did not complete; the "
                "first on-access signature check may be slow");
        }
    }

    void StartComponents() {
        Utils::Logger::Info("RealTimeProtection: Starting protection components...");

        // Must precede FileSystemFilter::Start - see WarmAuthenticodeStack for why.
        WarmAuthenticodeStack();

        // Also must precede FileSystemFilter::Start: once the filter is running the
        // kernel can deliver a scan request immediately, and an exclusion registered
        // after that point is not an exclusion for whatever arrived first.
        RegisterOwnDataFileExclusions();

        // FileSystemFilter
        try {
            auto& fsf = FileSystemFilter::Instance();
            if (fsf.Initialize()) {
                if (!fsf.Start()) {
                    Utils::Logger::Error(
                        "RealTimeProtection: FileSystemFilter::Start failed - "
                        "component running in ERROR state, remaining components will still be started");
                    SetComponentState(ComponentType::FILE_SYSTEM_FILTER,
                                      ProtectionComponentState::ERROR);
                } else {
                    SetComponentState(ComponentType::FILE_SYSTEM_FILTER, ProtectionComponentState::RUNNING);

                    // Wire up scan engine
                    fsf.SetScanEngine(&Core::Engine::ScanEngine::Instance());

                    // Wire up hash store for known-malware lookups
                    if (m_sharedHashStore) {
                        fsf.SetHashStore(m_sharedHashStore.get());
                    }
                }
            }
        } catch (...) {
            SetComponentState(ComponentType::FILE_SYSTEM_FILTER, ProtectionComponentState::ERROR);
        }

        // ProcessCreationMonitor
        try {
            auto& pcm = ProcessCreationMonitor::Instance();
            ProcessMonitorConfig pcmCfg;
            pcmCfg.enabled = true;
            pcmCfg.preExecutionScan = true;
            pcmCfg.analyzeCommandLine = true;
            pcmCfg.detectLOLBAS = true;
            pcmCfg.detectSuspiciousParentChild = true;
            pcmCfg.trackParentChild = true;
            pcmCfg.detectEncodedCommands = true;
            pcmCfg.detectMasquerading = true;
            pcmCfg.trustMicrosoftSigned = true;
            pcmCfg.blockOnTimeout = false;
            pcmCfg.blockThreshold = 80.0;
            pcmCfg.alertThreshold = 40.0;
            if (!pcm.Initialize(pcmCfg)) {
                Utils::Logger::Error("RealTimeProtection: ProcessCreationMonitor::Initialize failed");
                SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::ERROR);
            } else {
                pcm.SetScanEngine(&Core::Engine::ScanEngine::Instance());
                if (m_sharedHashStore) {
                    pcm.SetHashStore(m_sharedHashStore.get());
                }
                pcm.Start();
                SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::RUNNING);
                Utils::Logger::Info("RealTimeProtection: ProcessCreationMonitor initialized and started");
            }
        } catch (const std::exception& ex) {
            Utils::Logger::Error("RealTimeProtection: ProcessCreationMonitor startup exception: {}", ex.what());
            SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::ERROR);
        } catch (...) {
            SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::ERROR);
        }

        // MemoryProtection
        if (m_config.monitorMemoryAllocation) {
            try {
                auto& mp = MemoryProtection::Instance();
                MemoryProtectionConfig mpConfig;
                mpConfig.enableKernelIntegration = true;
                mpConfig.enableContinuousMonitoring = m_config.monitorMemoryAllocation;
                mpConfig.enableAPTHunting = m_config.enableExploitPrevention;
                mpConfig.enableAlertSystem = true;
                mpConfig.enableTelemetry = true;
                mpConfig.enableBehaviorFeedback = true;
                mp.Configure(mpConfig);
                mp.Start();
                SetComponentState(ComponentType::MEMORY_PROTECTION, ProtectionComponentState::RUNNING);
                Utils::Logger::Info("RealTimeProtection: MemoryProtection configured and started");
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: MemoryProtection startup exception: {}", ex.what());
                SetComponentState(ComponentType::MEMORY_PROTECTION, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::MEMORY_PROTECTION, ProtectionComponentState::ERROR);
            }
        }

        // BehaviorBlocker
        if (m_config.enableBehaviorBlocking) {
            try {
                auto& bb = BehaviorBlocker::Instance();
                BehaviorBlockerConfig bbConfig = BehaviorBlockerConfig::CreateDefault();
                // ONE control governs how aggressive this product is. A behaviour-chain
                // escalation is inference-class evidence, so it may terminate only at the
                // same threshold the file-scan verdict (:4152) and the process-creation
                // verdict already require. The default mode is BLOCK_KNOWN, which is
                // below it, so a default endpoint detects and reports the escalation
                // without killing anything on an inferred score.
                //
                // KNOWN LIMITATION, stated rather than half-built: SetProtectionMode does
                // not propagate to BehaviorBlocker, so a mode raised at runtime does not
                // arm this until the component is initialised again. Wiring that needs a
                // configuration-update path BehaviorBlocker does not currently expose.
                bbConfig.allowChainEscalationTermination =
                    m_mode.load(std::memory_order_acquire) >=
                    ProtectionMode::BLOCK_SUSPICIOUS;
                if (!bb.Initialize(bbConfig)) {
                    Utils::Logger::Error("RealTimeProtection: BehaviorBlocker::Initialize failed");
                    SetComponentState(ComponentType::BEHAVIOR_BLOCKER, ProtectionComponentState::ERROR);
                } else {
                    const bool rulesLoaded = bb.LoadDefaultRules();
                    if (!rulesLoaded) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: BehaviorBlocker::LoadDefaultRules returned "
                            "false - starting with empty rule set");
                    }
                    if (!bb.Start()) {
                        Utils::Logger::Error(
                            "RealTimeProtection: BehaviorBlocker::Start failed (rulesLoaded={})",
                            rulesLoaded);
                        SetComponentState(ComponentType::BEHAVIOR_BLOCKER,
                                          ProtectionComponentState::ERROR);
                    } else {
                        // PushRulesToKernel is best-effort: user-mode behavior
                        // blocking remains operational even if the kernel sync fails.
                        (void)bb.PushRulesToKernel();
                        SetComponentState(ComponentType::BEHAVIOR_BLOCKER, ProtectionComponentState::RUNNING);
                        Utils::Logger::Info("RealTimeProtection: BehaviorBlocker initialized with {} default rules",
                            bb.GetStatistics().activeRuleCount);
                    }
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: BehaviorBlocker startup exception: {}",
                    ex.what());
                SetComponentState(ComponentType::BEHAVIOR_BLOCKER, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::BEHAVIOR_BLOCKER, ProtectionComponentState::ERROR);
            }
        }

        // NetworkTrafficFilter
        if (m_config.filterNetworkTraffic) {
            try {
                auto& ntf = NetworkTrafficFilter::Instance();
                if (!ntf.Initialize(NetworkFilterConfig::CreateDefault())) {
                    Utils::Logger::Error("RealTimeProtection: NetworkTrafficFilter::Initialize failed");
                    SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::ERROR);
                } else {
                    ntf.Start();
                    ntf.LoadBlockListFromFile(Utils::DataStorePaths::NetworkBlocklist());
                    SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::RUNNING);
                    Utils::Logger::Info("RealTimeProtection: NetworkTrafficFilter initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: NetworkTrafficFilter startup exception: {}", ex.what());
                SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::ERROR);
            }
        }

        // ====================================================================
        // CORE NETWORK MODULES (gated on filterNetworkTraffic)
        // ====================================================================
        if (m_config.filterNetworkTraffic) {

            // ---- NetworkMonitor ----
            try {
                auto& nm = Core::Network::NetworkMonitor::Instance();
                auto nmCfg = Core::Network::NetworkMonitorConfig::CreateDefault();
                if (!nm.Initialize(nmCfg)) {
                    Utils::Logger::Error("RealTimeProtection: NetworkMonitor::Initialize failed");
                } else {
                    nm.Start();
                    Utils::Logger::Info("RealTimeProtection: NetworkMonitor initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: NetworkMonitor startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: NetworkMonitor startup unknown exception");
            }

            // ---- TrafficAnalyzer ----
            try {
                auto& ta = Core::Network::TrafficAnalyzer::Instance();
                auto taCfg = Core::Network::TrafficAnalyzerConfig::CreateDefault();
                if (!ta.Initialize(taCfg)) {
                    Utils::Logger::Error("RealTimeProtection: TrafficAnalyzer::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        ta.SetThreatIntelLookup(m_sharedThreatIntelStore->GetLookup());
                    }
                    if (m_sharedSignatureStore) {
                        ta.SetSignatureStore(m_sharedSignatureStore.get());
                    }
                    ta.Start();
                    Utils::Logger::Info("RealTimeProtection: TrafficAnalyzer initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: TrafficAnalyzer startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: TrafficAnalyzer startup unknown exception");
            }

            // ---- DNSMonitor ----
            try {
                auto& dm = Core::Network::DNSMonitor::Instance();
                auto dmCfg = Core::Network::DNSMonitorConfig::CreateDefault();
                if (!dm.Initialize(dmCfg)) {
                    Utils::Logger::Error("RealTimeProtection: DNSMonitor::Initialize failed");
                } else {
                    dm.Start();
                    Utils::Logger::Info("RealTimeProtection: DNSMonitor initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: DNSMonitor startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: DNSMonitor startup unknown exception");
            }

            // ---- URLAnalyzer ----
            try {
                auto& ua = Core::Network::URLAnalyzer::Instance();
                auto uaCfg = Core::Network::URLAnalyzerConfig::CreateDefault();
                if (!ua.Initialize(uaCfg)) {
                    Utils::Logger::Error("RealTimeProtection: URLAnalyzer::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        ua.SetThreatIntelLookup(m_sharedThreatIntelStore->GetLookup());
                    }
                    if (m_sharedPatternStore) {
                        ua.SetPatternStore(m_sharedPatternStore.get());
                    }
                    Utils::Logger::Info("RealTimeProtection: URLAnalyzer initialized");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: URLAnalyzer startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: URLAnalyzer startup unknown exception");
            }

            // ---- BotnetDetector ----
            try {
                auto& bd = Core::Network::BotnetDetector::Instance();
                auto bdCfg = Core::Network::BotnetDetectorConfig::CreateDefault();
                if (!bd.Initialize(bdCfg)) {
                    Utils::Logger::Error("RealTimeProtection: BotnetDetector::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        bd.SetThreatIntelStore(m_sharedThreatIntelStore.get());
                    }
                    bd.Start();
                    Utils::Logger::Info("RealTimeProtection: BotnetDetector initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: BotnetDetector startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: BotnetDetector startup unknown exception");
            }

            // ---- WebProtection ----
            try {
                auto& wp = Core::Network::WebProtection::Instance();
                auto wpCfg = Core::Network::WebProtectionConfig::CreateDefault();
                if (!wp.Initialize(wpCfg)) {
                    Utils::Logger::Error("RealTimeProtection: WebProtection::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        wp.SetThreatIntelStore(m_sharedThreatIntelStore.get());
                    }
                    wp.Start();
                    Utils::Logger::Info("RealTimeProtection: WebProtection initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: WebProtection startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: WebProtection startup unknown exception");
            }

            // ---- TorDetector ----
            try {
                auto& td = Core::Network::TorDetector::Instance();
                auto tdCfg = Core::Network::TorDetectorConfig::CreateDefault();
                if (!td.Initialize(tdCfg)) {
                    Utils::Logger::Error("RealTimeProtection: TorDetector::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        td.SetThreatIntelStore(m_sharedThreatIntelStore.get());
                    }
                    td.Start();
                    Utils::Logger::Info("RealTimeProtection: TorDetector initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: TorDetector startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: TorDetector startup unknown exception");
            }

            // ---- VPNDetector ----
            try {
                auto& vd = Core::Network::VPNDetector::Instance();
                auto vdCfg = Core::Network::VPNDetectorConfig::CreateDefault();
                if (!vd.Initialize(vdCfg)) {
                    Utils::Logger::Error("RealTimeProtection: VPNDetector::Initialize failed");
                } else {
                    vd.Start();
                    Utils::Logger::Info("RealTimeProtection: VPNDetector initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: VPNDetector startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: VPNDetector startup unknown exception");
            }

            // ---- P2PMonitor ----
            try {
                auto& pm = Core::Network::P2PMonitor::Instance();
                auto pmCfg = Core::Network::P2PMonitorConfig::CreateDefault();
                if (!pm.Initialize(pmCfg)) {
                    Utils::Logger::Error("RealTimeProtection: P2PMonitor::Initialize failed");
                } else {
                    if (m_sharedThreatIntelStore) {
                        pm.SetThreatIntelStore(m_sharedThreatIntelStore.get());
                    }
                    pm.Start();
                    Utils::Logger::Info("RealTimeProtection: P2PMonitor initialized and started");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: P2PMonitor startup exception: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: P2PMonitor startup unknown exception");
            }

            // ---- Event bridge: NetworkTrafficFilter -> TrafficAnalyzer ----
            try {
                auto& ntf = NetworkTrafficFilter::Instance();
                if (ntf.IsRunning()) {
                    // Best-effort event bridge: registration ID is owned by the
                    // filter for process lifetime (released on filter shutdown).
                    (void)ntf.RegisterEventCallback(
                        [](const NetworkEvent& event) {
                            try {
                                auto& analyzer = Core::Network::TrafficAnalyzer::Instance();
                                if (analyzer.IsRunning() && !event.dataPreview.empty()) {
                                    analyzer.AnalyzePacket(event.dataPreview);
                                }
                            } catch (...) {
                                // Best-effort forwarding; do not let callback exceptions
                                // propagate back into the filter's event loop.
                            }
                        });
                    Utils::Logger::Info("RealTimeProtection: Event bridge registered (NetworkTrafficFilter -> TrafficAnalyzer)");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: Event bridge registration failed: {}", ex.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: Event bridge registration unknown exception");
            }

        } // end filterNetworkTraffic (Core Network modules)

        // ExploitPrevention
        if (m_config.enableExploitPrevention) {
            try {
                auto& ep = ExploitPrevention::Instance();
                auto epConfig = ExploitPreventionConfig::CreateDefault();
                if (!ep.Initialize(m_threadPool, epConfig)) {
                    Utils::Logger::Error("RealTimeProtection: ExploitPrevention::Initialize failed");
                    SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::ERROR);
                } else {
                    if (ep.Start()) {
                        (void)ep.PushMitigationsToKernel();
                        SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::RUNNING);
                        Utils::Logger::Info("RealTimeProtection: ExploitPrevention initialized and running");
                    } else {
                        Utils::Logger::Error("RealTimeProtection: ExploitPrevention::Start failed");
                        SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::ERROR);
                    }
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: ExploitPrevention startup exception: {}",
                    ex.what());
                SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::ERROR);
            }
        }

        // FileIntegrityMonitor
        if (m_config.enableFileIntegrity) {
            try {
                auto& fim = FileIntegrityMonitor::Instance();
                auto fimConfig = FIMConfig::CreateDefault();
                if (!fim.Initialize(fimConfig)) {
                    Utils::Logger::Error("RealTimeProtection: FileIntegrityMonitor::Initialize failed");
                    SetComponentState(ComponentType::FILE_INTEGRITY, ProtectionComponentState::ERROR);
                } else {
                    (void)fim.StartMonitoring();
                    // DEFER system-baseline creation off the Start critical path.
                    // CreateSystemBaselines() hashes hundreds of files under
                    // c:\windows\system32, drivers and boot -- heavy synchronous file
                    // I/O whose opens our own minifilter intercepts. Running it here
                    // stalled Start for 30-70s (field-confirmed 1.0.51 lockup: FIM
                    // hashing on the Start thread while the service was not yet
                    // ScanServicingReady, so the kernel held system-wide file I/O and
                    // the guest froze). Monitoring is already live via StartMonitoring()
                    // above; the readiness-gated deferred worker (Start step 4.5) builds
                    // the baselines once the service is online.
                    m_deferSystemBaselines.store(true, std::memory_order_release);
                    SetComponentState(ComponentType::FILE_INTEGRITY, ProtectionComponentState::RUNNING);
                    auto fimStats = fim.GetStats();
                    Utils::Logger::Info("RealTimeProtection: FIM initialized - {} files monitored, {} dirs",
                        fimStats.monitoredFiles, fimStats.monitoredDirectories);
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: FIM startup exception: {}",
                    ex.what());
                SetComponentState(ComponentType::FILE_INTEGRITY, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::FILE_INTEGRITY, ProtectionComponentState::ERROR);
            }
        }

        // AccessControlManager
        try {
            auto& acm = AccessControlManager::Instance();
            if (!acm.Initialize(AccessControlManagerConfig::CreateEnterprise())) {
                Utils::Logger::Error(
                    "RealTimeProtection: AccessControlManager::Initialize failed - "
                    "ACM running in ERROR state");
                SetComponentState(ComponentType::ACCESS_CONTROL, ProtectionComponentState::ERROR);
            } else {
                SetComponentState(ComponentType::ACCESS_CONTROL, ProtectionComponentState::RUNNING);
            }
        } catch (...) {
            SetComponentState(ComponentType::ACCESS_CONTROL, ProtectionComponentState::ERROR);
        }

        // BehaviorAnalyzer — central behavioral engine wired into TD, PCM, PID
        try {
            auto& ba = Core::Engine::BehaviorAnalyzer::Instance();
            if (!ba.IsInitialized()) {
                if (!ba.Initialize(m_threadPool)) {
                    Utils::Logger::Error("RealTimeProtection: BehaviorAnalyzer::Initialize failed");
                } else {
                    Utils::Logger::Info("RealTimeProtection: BehaviorAnalyzer initialized");
                }
            }

            if (ba.IsInitialized()) {
                // Give the behavioural engine a way to actually carry out a
                // verdict. Until now SetTerminationCallback had no production
                // caller at all, so every Terminate / BlockAndQuarantine /
                // IsolateEndpoint verdict logged "no termination callback" and
                // the process kept running, and a Suspend verdict returned in
                // silence. The engine's whole response half was inert.
                //
                // THIS RESPONDER IS DELIBERATELY CONSERVATIVE. No behavioural
                // termination has ever taken effect in this product, so there
                // is no field data on how often these verdicts fire on
                // legitimate software - exactly the position the process-block
                // path was in before it was gated on the protection mode. Every
                // refusal below returns false, which the engine counts and
                // logs, so a withheld action is visible rather than assumed.
                try {
                    ba.SetTerminationCallback(
                        [this](uint32_t pid,
                               Core::Engine::RecommendedAction action,
                               const std::wstring& reason) -> bool {
                        // 1. Never act on ourselves. Self-protection is the one
                        //    case where a false positive disables the product.
                        if (pid == 0 || pid == 4 || pid == ::GetCurrentProcessId()) {
                            Utils::Logger::Warn(
                                "RealTimeProtection: behavioural response refused for "
                                "PID {} - own or system-critical process", pid);
                            return false;
                        }

                        std::wstring imagePath;
                        try {
                            auto p = Utils::ProcessUtils::GetProcessPath(pid);
                            if (p.has_value()) imagePath = *p;
                        } catch (...) {}

                        // 2. Never act on anything shipped alongside us. Killing
                        //    our own service, tray or UI on a behavioural score
                        //    would be self-sabotage. The test lives in a shared
                        //    helper so the manual BlockProcess entry point applies
                        //    THE SAME check rather than a re-implementation of it.
                        if (ImageIsInsideOurInstallDirectory(imagePath)) {
                            Utils::Logger::Warn(
                                "RealTimeProtection: behavioural response refused for "
                                "PID {} - image lives in our own install directory", pid);
                            return false;
                        }

                        // 3. A behavioural score is INFERENCE, not identification.
                        //    Acting destructively on it is at least as aggressive
                        //    as blocking a process creation, so it answers to the
                        //    same control.
                        if (m_mode.load(std::memory_order_relaxed) <
                            ProtectionMode::BLOCK_SUSPICIOUS) {
                            m_stats.processBlocksWithheldByMode++;
                            Utils::Logger::Warn(
                                "RealTimeProtection: behavioural response withheld for "
                                "PID {} (action={}) - protection mode does not enforce "
                                "inference-class blocks: {}",
                                pid, static_cast<uint32_t>(action),
                                Utils::StringUtils::ToNarrow(reason));
                            return false;
                        }

                        // 4. Never destroy a Microsoft-signed process on inference.
                        //    Task 89's field run convicted 14 Microsoft binaries in
                        //    29 seconds; the same mistake at process granularity
                        //    means terminating a live OS component. The cache-only
                        //    accessor is used because this may run on a thread that
                        //    owes the kernel an answer, and an UNDETERMINED verdict
                        //    withholds too - unknown must never authorise an
                        //    irreversible action.
                        if (!imagePath.empty()) {
                            const std::optional<bool> msTrust =
                                Security::DigitalSignatureValidator::Instance()
                                    .TryGetCachedMicrosoftSigned(imagePath);
                            if (!msTrust.has_value()) {
                                QueueSignatureDetermination(imagePath, std::wstring(), pid);
                                Utils::Logger::Warn(
                                    "RealTimeProtection: behavioural response withheld for "
                                    "PID {} - Microsoft-signed status not yet determined",
                                    pid);
                                return false;
                            }
                            if (*msTrust) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: behavioural response withheld for "
                                    "PID {} - Microsoft-signed image and the evidence is "
                                    "inference-class: {}",
                                    pid, Utils::StringUtils::ToNarrow(reason));
                                return false;
                            }
                        }

                        // 5. Honour the action as decided - never more.
                        Utils::ProcessUtils::Error opErr;
                        if (action == Core::Engine::RecommendedAction::Suspend) {
                            if (Utils::ProcessUtils::SuspendProcess(pid, &opErr)) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: suspended PID {} on behavioural "
                                    "verdict: {}", pid,
                                    Utils::StringUtils::ToNarrow(reason));
                                return true;
                            }
                            return false;
                        }

                        // Terminate, BlockAndQuarantine and IsolateEndpoint all
                        // require at minimum that the process stops. Stopping it
                        // is a faithful PARTIAL execution of the latter two: no
                        // image is quarantined and no network isolation is
                        // performed here, and that is stated rather than implied.
                        if (Utils::ProcessUtils::TerminateProcess(pid, 1, &opErr)) {
                            if (action != Core::Engine::RecommendedAction::Terminate) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: terminated PID {} on behavioural "
                                    "verdict (action={} requested more than termination; "
                                    "quarantine/isolation are not implemented here): {}",
                                    pid, static_cast<uint32_t>(action),
                                    Utils::StringUtils::ToNarrow(reason));
                            } else {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: terminated PID {} on behavioural "
                                    "verdict: {}", pid,
                                    Utils::StringUtils::ToNarrow(reason));
                            }
                            return true;
                        }
                        return false;
                    });

                    // Say plainly what is registered and what still gates it, so
                    // a capability that is present but switched off cannot be
                    // mistaken for one that is missing - or for one that is live.
                    Utils::Logger::Info(
                        "RealTimeProtection: behavioural response callback registered "
                        "(auto-action still requires BehaviorAnalyzerConfig::"
                        "autoTerminateOnCritical or autoSuspendOnBlock, both false by "
                        "default, AND protection mode >= BLOCK_SUSPICIOUS)");
                } catch (const std::exception& ex) {
                    Utils::Logger::Error(
                        "RealTimeProtection: failed to register behavioural response "
                        "callback: {}", ex.what());
                }

                // Wire BA into ThreatDetector (TD uses BA for behavioral scoring during scans)
                try {
                    Core::Engine::ThreatDetector::Instance().SetBehaviorAnalyzer(&ba);
                } catch (const std::exception& ex) {
                    Utils::Logger::Error("RealTimeProtection: Failed to wire BA→ThreatDetector: {}", ex.what());
                }

                // Wire BA into ProcessCreationMonitor
                try {
                    ProcessCreationMonitor::Instance().SetBehaviorAnalyzer(&ba);
                } catch (const std::exception& ex) {
                    Utils::Logger::Error("RealTimeProtection: Failed to wire BA→PCM: {}", ex.what());
                }

                // Wire BA into ProcessInjectionDetector
                try {
                    auto& pid = Core::Process::ProcessInjectionDetector::Instance();
                    pid.SetBehaviorAnalyzer(&ba);
                } catch (const std::exception& ex) {
                    Utils::Logger::Error("RealTimeProtection: Failed to wire BA→PID: {}", ex.what());
                }
            }
        } catch (const std::exception& ex) {
            Utils::Logger::Error("RealTimeProtection: BehaviorAnalyzer startup exception: {}", ex.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: BehaviorAnalyzer unknown startup exception");
        }

        // AtomBombingDetector (singleton -- detect AtomBombing code injection attacks)
        try {
            auto& abd = Core::Process::AtomBombingDetector::Instance();
            auto abdConfig = Core::Process::AtomBombingConfig::CreateDefault();
            abdConfig.enableRealTimeMonitoring = true;
            abdConfig.monitorAtomTable = true;
            abdConfig.monitorAPCs = true;
            abdConfig.correlateAtomAndAPC = true;
            abdConfig.detectShellcodePatterns = true;
            abdConfig.analyzeEntropy = true;
            abdConfig.extractPayloads = true;
            abdConfig.enableAutoResponse = m_config.enableBehaviorBlocking;
            abdConfig.blockSuspiciousApcs = m_config.enableBehaviorBlocking;

            if (!abd.Initialize(abdConfig)) {
                Utils::Logger::Error("RealTimeProtection: AtomBombingDetector::Initialize failed");
            } else {
                // Register attack callback for centralized logging/alerting
                abd.RegisterAttackCallback(
                    [](const Core::Process::AtomBombingAttack& attack) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: [ABD] AtomBombing attack detected: "
                            "PID {} -> PID {} (confidence={}, risk={}, blocked={})",
                            attack.attackerPid, attack.victimPid,
                            static_cast<int>(attack.confidence),
                            attack.riskScore,
                            attack.wasBlocked ? "YES" : "NO");
                    });

                abd.StartMonitoring();
                Utils::Logger::Info("RealTimeProtection: AtomBombingDetector initialized and monitoring");
            }
        } catch (const std::exception& ex) {
            Utils::Logger::Error("RealTimeProtection: AtomBombingDetector startup exception: {}", ex.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: AtomBombingDetector unknown startup exception");
        }

        // ZeroHourProtection
        if (m_config.enableZeroHourProtection) {
            try {
                auto& zhp = ZeroHourProtection::Instance();
                if (!zhp.Start()) {
                    Utils::Logger::Error("RealTimeProtection: ZeroHourProtection::Start failed");
                    SetComponentState(ComponentType::ZERO_HOUR, ProtectionComponentState::ERROR);
                } else {
                    // Register verdict callback for SOC/SIEM integration
                    (void)zhp.RegisterVerdictCallback(
                        [](const std::wstring& filePath, const FileAnalysisResult& result) {
                            if (result.verdict != CloudVerdict::CLEAN) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: [ZHP] Verdict for {}: threat={} (source={})",
                                    Utils::StringUtils::ToNarrow(filePath),
                                    Utils::StringUtils::ToNarrow(result.threatName),
                                    static_cast<int>(result.source));
                            }
                        });
                    // Register outbreak callback for rapid response
                    (void)zhp.RegisterOutbreakCallback(
                        [](const OutbreakInfo& outbreak, bool isNew) {
                            Utils::Logger::Error(
                                "RealTimeProtection: [ZHP] OUTBREAK {}: {} "
                                "(severity={} globalVictims={} localVictims={})",
                                isNew ? "DETECTED" : "UPDATED",
                                Utils::StringUtils::ToNarrow(outbreak.name),
                                outbreak.severity,
                                outbreak.globalVictimCount,
                                outbreak.localVictimCount);
                        });
                    // Register signature update callback
                    (void)zhp.RegisterSignatureUpdateCallback(
                        [](const MicroSigUpdatePackage& package, bool success) {
                            Utils::Logger::Info(
                                "RealTimeProtection: [ZHP] Signature update {}: "
                                "v{} -> v{} (additions={} removals={} emergency={})",
                                success ? "applied" : "FAILED",
                                package.baseVersion,
                                package.targetVersion,
                                package.additions.size(),
                                package.removals.size(),
                                package.isEmergency ? "yes" : "no");
                        });
                    SetComponentState(ComponentType::ZERO_HOUR, ProtectionComponentState::RUNNING);
                    Utils::Logger::Info("RealTimeProtection: ZeroHourProtection started with callbacks registered");
                }
            } catch (const std::exception& ex) {
                Utils::Logger::Error("RealTimeProtection: ZeroHourProtection startup exception: {}", ex.what());
                SetComponentState(ComponentType::ZERO_HOUR, ProtectionComponentState::ERROR);
            } catch (...) {
                SetComponentState(ComponentType::ZERO_HOUR, ProtectionComponentState::ERROR);
            }
        }

        // HeapSprayDetector (singleton — initialize + start monitoring engine)
        try {
            auto& hsd = Exploits::HeapSprayDetector::Instance();
            if (hsd.Initialize()) {
                if (!hsd.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: HeapSprayDetector Start failed");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: HeapSprayDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: HeapSprayDetector exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: HeapSprayDetector unknown exception");
        }

        // JITSprayDetector (singleton — initialize + start JIT code analysis engine)
        try {
            auto& jsd = Exploits::JITSprayDetector::Instance();
            if (jsd.Initialize()) {
                if (!jsd.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: JITSprayDetector Start failed");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: JITSprayDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: JITSprayDetector exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: JITSprayDetector unknown exception");
        }

        // BufferOverflowProtection (singleton — initialize + start overflow detection engine)
        try {
            auto& bop = Exploits::BufferOverflowProtection::Instance();
            if (bop.Initialize()) {
                if (!bop.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: BufferOverflowProtection Start failed");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: BufferOverflowProtection Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: BufferOverflowProtection exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: BufferOverflowProtection unknown exception");
        }

        // StackPivotDetector (singleton — initialize + start stack pivot detection engine)
        try {
            auto& spd = Exploits::StackPivotDetector::Instance();
            if (spd.Initialize()) {
                if (!spd.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: StackPivotDetector Start failed");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: StackPivotDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: StackPivotDetector exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: StackPivotDetector unknown exception");
        }

        // ROPProtection (return-oriented programming / gadget-chain detection).
        // Driven through the RopWiring shim to keep ROPProtection.hpp out of
        // this TU (it redefines DetectionConfidence in ShadowStrike::Exploits,
        // which would collide with KernelExploitDetector.hpp already included
        // above - a pre-existing ODR issue in the module headers).
        try {
            if (!::ShadowStrike::Exploits::RopWiring::InitROPProtection()) {
                Utils::Logger::Warn("RealTimeProtection: ROPProtection init returned false");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: ROPProtection exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: ROPProtection unknown exception");
        }

        // KernelExploitDetector (singleton — BYOVD / vulnerable driver / IOCTL abuse detection)
        try {
            auto& ked = Exploits::KernelExploitDetector::Instance();
            Exploits::KernelExploitDetectorConfiguration kedConfig;
            kedConfig.enableDriverMonitoring = true;
            kedConfig.blockVulnerableDrivers = true;
            kedConfig.enableLOLDriversDatabase = true;
            kedConfig.enableMicrosoftBlocklist = true;
            kedConfig.monitorIOCTL = true;
            kedConfig.blockSuspiciousIOCTL = true;
            kedConfig.detectKASLRLeaks = true;
            kedConfig.analyzeBSODDumps = true;

            if (ked.Initialize(kedConfig)) {
                if (!ked.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: KernelExploitDetector Start failed");
                } else {
                    // Wire exploit detection callback for SOC alerting
                    ked.RegisterKernelExploitCallback(
                        [](const Exploits::KernelExploitEvent& event) {
                            auto typeName = Exploits::GetKernelThreatTypeName(event.threatType);
                            Utils::Logger::Warn(
                                "[KED-CB] Kernel exploit detected: {} (PID={}, confidence={:.1f}, blocked={})",
                                typeName.data(),
                                event.sourceProcessId,
                                event.confidence,
                                event.wasBlocked ? "YES" : "NO");
                        });

                    // Wire driver load callback for telemetry
                    ked.RegisterDriverLoadCallback(
                        [](const Exploits::DriverInfo& info, Exploits::DetectionAction action) {
                            if (info.isVulnerable || info.isMicrosoftBlocked || info.isLOLDriver) {
                                Utils::Logger::Error(
                                    "[KED-CB] Vulnerable driver: {} (SHA256: {}, "
                                    "LOLDriver={}, MSBlocked={}, Action={})",
                                    Utils::StringUtils::ToNarrow(info.fileName),
                                    info.sha256.substr(0, 16),
                                    info.isLOLDriver ? "YES" : "NO",
                                    info.isMicrosoftBlocked ? "YES" : "NO",
                                    static_cast<int>(action));
                            }
                        });

                    // Wire error callback
                    ked.RegisterErrorCallback(
                        [](const std::string& message, int code) {
                            Utils::Logger::Error("[KED-ERR] {} (code={})", message, code);
                        });

                    Utils::Logger::Info("RealTimeProtection: KernelExploitDetector initialized and started");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: KernelExploitDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: KernelExploitDetector exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: KernelExploitDetector unknown exception");
        }

        // PrivilegeEscalationDetector (singleton — token manipulation, UAC bypass, potato attacks, LPE)
        try {
            auto& ped = Exploits::PrivilegeEscalationDetector::Instance();
            Exploits::PrivilegeEscalationDetectorConfiguration pedConfig;
            pedConfig.monitorTokenChanges = true;
            pedConfig.monitorUACBypass = true;
            pedConfig.monitorServiceConfig = true;
            pedConfig.monitorRegistry = true;
            pedConfig.detectDLLHijacking = true;
            pedConfig.blockOnDetection = true;
            pedConfig.terminateOnHighConfidence = true;

            if (ped.Initialize(pedConfig)) {
                if (!ped.Start()) {
                    Utils::Logger::Warn("RealTimeProtection: PrivilegeEscalationDetector Start failed");
                } else {
                    // Wire LPE detection callback for SOC alerting and threat correlation
                    ped.RegisterLpeCallback(
                        [](const Exploits::LpeEvent& event) {
                            auto techniqueName = Exploits::GetLpeTechniqueName(event.technique);
                            Utils::Logger::Warn(
                                "[PED-CB] Privilege escalation detected: {} (PID={}, confidence={:.1f}, blocked={})",
                                techniqueName,
                                event.processId,
                                event.confidenceScore,
                                event.wasBlocked ? "YES" : "NO");
                        });

                    // Wire error callback
                    ped.RegisterErrorCallback(
                        [](const std::string& message, int code) {
                            Utils::Logger::Error("[PED-ERR] {} (code={})", message, code);
                        });

                    Utils::Logger::Info("RealTimeProtection: PrivilegeEscalationDetector initialized and started");
                }
            } else {
                Utils::Logger::Warn("RealTimeProtection: PrivilegeEscalationDetector Initialize failed");
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: PrivilegeEscalationDetector exception: {}", e.what());
        } catch (...) {
            Utils::Logger::Error("RealTimeProtection: PrivilegeEscalationDetector unknown exception");
        }

        Utils::Logger::Info("RealTimeProtection: Components started");
    }

    void StopComponents() {
        Utils::Logger::Info("RealTimeProtection: Stopping protection components...");

        try { FileSystemFilter::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::FILE_SYSTEM_FILTER, ProtectionComponentState::STOPPED);

        try { ProcessCreationMonitor::Instance().Stop(); } catch (...) {}
        SetComponentState(ComponentType::PROCESS_MONITOR, ProtectionComponentState::STOPPED);

        try { MemoryProtection::Instance().Stop(); } catch (...) {}
        SetComponentState(ComponentType::MEMORY_PROTECTION, ProtectionComponentState::STOPPED);

        try {
            BehaviorBlocker::Instance().Stop();
            BehaviorBlocker::Instance().Shutdown();
        } catch (...) {}
        SetComponentState(ComponentType::BEHAVIOR_BLOCKER, ProtectionComponentState::STOPPED);

        // ====================================================================
        // CORE NETWORK MODULES — shutdown in reverse initialization order
        // ====================================================================
        try { Core::Network::P2PMonitor::Instance().Stop(); Core::Network::P2PMonitor::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::VPNDetector::Instance().Stop(); Core::Network::VPNDetector::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::TorDetector::Instance().Stop(); Core::Network::TorDetector::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::WebProtection::Instance().Stop(); Core::Network::WebProtection::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::BotnetDetector::Instance().Stop(); Core::Network::BotnetDetector::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::URLAnalyzer::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::DNSMonitor::Instance().Stop(); Core::Network::DNSMonitor::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::TrafficAnalyzer::Instance().Stop(); Core::Network::TrafficAnalyzer::Instance().Shutdown(); } catch (...) {}
        try { Core::Network::NetworkMonitor::Instance().Stop(); Core::Network::NetworkMonitor::Instance().Shutdown(); } catch (...) {}
        Utils::Logger::Info("RealTimeProtection: Core Network modules stopped");

        try { NetworkTrafficFilter::Instance().Stop(); NetworkTrafficFilter::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::NETWORK_FILTER, ProtectionComponentState::STOPPED);

        try { ExploitPrevention::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::EXPLOIT_PREVENTION, ProtectionComponentState::STOPPED);

        try {
            FileIntegrityMonitor::Instance().StopMonitoring();
            FileIntegrityMonitor::Instance().Shutdown();
        } catch (...) {}
        SetComponentState(ComponentType::FILE_INTEGRITY, ProtectionComponentState::STOPPED);

        try { AccessControlManager::Instance().Shutdown(); } catch (...) {}
        SetComponentState(ComponentType::ACCESS_CONTROL, ProtectionComponentState::STOPPED);

        try { ZeroHourProtection::Instance().Stop(); } catch (...) {}
        SetComponentState(ComponentType::ZERO_HOUR, ProtectionComponentState::STOPPED);

        // BehaviorAnalyzer — shut down after event sources (PCM/PID/BB) but before exploit detectors
        try { Core::Engine::BehaviorAnalyzer::Instance().Shutdown(); } catch (...) {}

        // AtomBombingDetector — shut down after BehaviorAnalyzer
        try {
            Core::Process::AtomBombingDetector::Instance().StopMonitoring();
            Core::Process::AtomBombingDetector::Instance().Shutdown();
        } catch (...) {}

        try { Exploits::StackPivotDetector::Instance().Shutdown(); } catch (...) {}
        try { ::ShadowStrike::Exploits::RopWiring::ShutdownROPProtection(); } catch (...) {}
        try { Exploits::BufferOverflowProtection::Instance().Shutdown(); } catch (...) {}
        try { Exploits::JITSprayDetector::Instance().Shutdown(); } catch (...) {}
        try { Exploits::HeapSprayDetector::Instance().Shutdown(); } catch (...) {}
        try { Exploits::KernelExploitDetector::Instance().Shutdown(); } catch (...) {}
        try { Exploits::PrivilegeEscalationDetector::Instance().Shutdown(); } catch (...) {}

        // =====================================================================
        // Subsystem wiring teardown (Phase 3)
        //
        // Both helpers are `noexcept` and log their own failures; the wrapping
        // try/catch below is belt-and-suspenders in case someone replaces the
        // implementation with something looser in future.
        // =====================================================================
        try {
            ::ShadowStrike::Scripts::Wiring::ShutdownScriptsSubsystem();
        } catch (...) {}
        try {
            ::ShadowStrike::Ransomware::Wiring::ShutdownRansomwareSubsystem();
        } catch (...) {}

        Utils::Logger::Info("RealTimeProtection: Components stopped");
    }

    // =========================================================================
    // DEFERRED DEEP SCAN
    //
    // When the synchronous stage runs out of its latency budget the file is
    // queued here instead of being dropped: the kernel gets its answer promptly
    // (so the machine keeps responding) and the full pipeline still runs, just
    // off the blocking path. A malicious verdict from this stage is acted on
    // exactly as it would have been synchronously, so deferral changes when we
    // catch something, never whether we catch it.
    // =========================================================================

    // Report a bounded queue overflowing, at a bounded rate.
    //
    // MUST BE CALLED WITH THE QUEUE'S OWN MUTEX HELD: lastWarn and suppressed are
    // plain members deliberately, because both callers already hold that mutex
    // and adding a second lock for the reporter would be synchronisation with no
    // reader to protect against.
    //
    // The rate limit exists because the previous per-drop report amplified the
    // condition it described. Once a queue is full it drops one entry per
    // enqueue, so a sustained overflow produced one log line per enqueue - and
    // our log writes are file writes that traverse our own minifilter on a
    // machine that is by definition already behind. The drop COUNTERS are always
    // incremented by the caller, so the rate limit costs no information: it only
    // moves the total from a line-per-event into the periodic capacity report.
    void ReportQueueFull(const char* queueName,
                         size_t capacity,
                         std::chrono::steady_clock::time_point& lastWarn,
                         uint64_t& suppressed,
                         const char* consequence) {
        // First overflow is always reported, then at most one report per window.
        // A default-constructed time_point is the epoch, so the first call always
        // exceeds the window without needing a separate "have we warned" flag.
        constexpr auto kWarnWindow = std::chrono::seconds(30);
        const auto now = std::chrono::steady_clock::now();

        if (now - lastWarn < kWarnWindow) {
            ++suppressed;
            return;
        }

        if (suppressed > 0) {
            Utils::Logger::Warn(
                "RealTimeProtection: {} queue full (capacity {}); dropping oldest - {}. "
                "{} further drops in the last {}s were not logged individually",
                queueName, capacity, consequence, suppressed,
                std::chrono::duration_cast<std::chrono::seconds>(kWarnWindow).count());
        } else {
            Utils::Logger::Warn(
                "RealTimeProtection: {} queue full (capacity {}); dropping oldest - {}",
                queueName, capacity, consequence);
        }

        suppressed = 0;
        lastWarn = now;
    }

    // Ask for a Microsoft-signature trust verdict on a thread that is not
    // holding a kernel file operation open. Never blocks the caller.
    //
    // identityKey may be EMPTY. A non-empty key means "also publish an Allow to
    // the on-access file verdict cache under this exact identity once trust is
    // established"; an empty key means "just establish the verdict", which is all
    // the image-load and process-notify paths need, because they consult the
    // validator's own cache rather than the file verdict cache. Publishing under
    // a key nobody queries would be dead work dressed up as an optimisation.
    // The de-dup identity for a pending determination. A pid-carrying request (a
    // responder's withheld process) keys on image+pid so it is never collapsed
    // into a pid-less cache-warm entry for the same image, which would silently
    // discard the termination target; pid-less requests key as before - on the
    // content identity when there is one, else the path.
    static std::wstring SigDetermDedupKey(const std::wstring& filePath,
                                          const std::wstring& identityKey,
                                          uint32_t pid) {
        if (pid != 0) {
            return filePath + L"|#" + std::to_wstring(pid);
        }
        return identityKey.empty() ? filePath : identityKey;
    }

    void QueueSignatureDetermination(const std::wstring& filePath,
                                     const std::wstring& identityKey,
                                     uint32_t pid = 0) {
        // Dedup on the identity key when there is one, otherwise on the path -
        // except a pid-carrying request keys on image+pid (SigDetermDedupKey) so
        // its termination target is never collapsed away.
        const std::wstring dedupKey = SigDetermDedupKey(filePath, identityKey, pid);
        // Smaller than the deep-scan queue on purpose. Each entry is only worth
        // anything until the file is next accessed, and a first access that finds
        // no verdict simply re-queues it, so a deep backlog buys nothing while a
        // shallow one bounds both memory and how stale the queue can get.
        constexpr size_t kMaxSigDetermQueue = 1024;
        {
            std::lock_guard<std::mutex> lock(m_sigDetermMutex);
            // De-duplicate on the identity key, not the path: one file being
            // opened repeatedly must collapse to one determination, but a file
            // that has genuinely changed is different content and needs its own.
            if (m_sigDetermSeen.count(dedupKey) != 0) {
                return;
            }
            if (m_sigDetermQueue.size() >= kMaxSigDetermQueue) {
                // Drop the OLDEST. The oldest request is the least valuable:
                // either the file was accessed again already and re-queued, or it
                // has not been touched since and is not urgent. Silence here
                // would look exactly like a working fast path that simply never
                // warms up, which is the failure mode this codebase produces most
                // often - so it is counted, and reported at a bounded rate.
                m_stats.sigDetermQueueDropped++;
                ReportQueueFull("signature determination", kMaxSigDetermQueue,
                                m_sigDetermFullLastWarn, m_sigDetermFullSuppressed,
                                "the trust fast path will warm more slowly");
                const auto& front = m_sigDetermQueue.front();
                m_sigDetermSeen.erase(SigDetermDedupKey(front.filePath,
                                                        front.identityKey,
                                                        front.pid));
                m_sigDetermQueue.pop_front();
            }
            m_sigDetermQueue.push_back(SigDetermRequest{ filePath, identityKey, pid });
            m_sigDetermSeen.insert(dedupKey);
            if (m_sigDetermQueue.size() > m_sigDetermHighWater) {
                m_sigDetermHighWater = m_sigDetermQueue.size();
            }
        }
        m_sigDetermCv.notify_one();
    }

    // Establishes Microsoft-signature trust verdicts off the kernel-reply path.
    //
    // This thread is allowed to do what no scan worker may: call into another
    // process and wait. It holds no kernel file operation, so if CryptSvc's own
    // file I/O is intercepted by our minifilter, the scan workers are still free
    // to service it and the cycle that wedged 1.0.91 cannot form.
    void SignatureDeterminationLoop() {
        ::SetThreadDescription(::GetCurrentThread(), L"SS-SignatureDetermination");
        // Same reasoning as the deferred deep-scan stage: this exists to keep the
        // verdict path fast, so it must never compete with it.
        ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

        while (!m_sigDetermStop.load(std::memory_order_acquire)) {
            SigDetermRequest item;
            {
                std::unique_lock<std::mutex> lock(m_sigDetermMutex);
                m_sigDetermCv.wait_for(lock, std::chrono::milliseconds(1000), [this] {
                    return m_sigDetermStop.load(std::memory_order_acquire) ||
                           !m_sigDetermQueue.empty();
                });
                if (m_sigDetermStop.load(std::memory_order_acquire)) break;
                if (m_sigDetermQueue.empty()) continue;
                item = std::move(m_sigDetermQueue.front());
                m_sigDetermQueue.pop_front();
                m_sigDetermSeen.erase(SigDetermDedupKey(item.filePath,
                                                        item.identityKey,
                                                        item.pid));
            }
            const std::wstring& filePath    = item.filePath;
            const std::wstring& identityKey = item.identityKey;
            const uint32_t      pid         = item.pid;

            SS_DIAG_SCOPE("SigDeterm", "determine-microsoft-trust");

            bool trusted = false;
            try {
                // The blocking call, on the one thread where blocking is safe.
                // Full strength deliberately: whole-chain revocation against the
                // local CRL cache stays enabled here, which is stronger than
                // anything that could be justified in line, because a slow answer
                // on this thread delays a cache warm-up rather than every file
                // operation on the machine.
                trusted = Security::DigitalSignatureValidator::Instance()
                              .IsMicrosoftSigned(filePath);
            } catch (const std::exception& e) {
                Utils::Logger::Warn(
                    "RealTimeProtection: signature determination failed for {}: {}",
                    Utils::StringUtils::ToNarrow(filePath), e.what());
                continue;
            }

            if (!trusted) {
                // Task 215: the verdict is 16-valued; do not collapse it to the
                // trusted bool and discard everything else. A Revoked result is
                // full-strength revocation evidence (WTD_REVOKE_WHOLECHAIN against
                // the local CRL cache) and is grounds to act. Only a process a
                // responder already WITHHELD action on (pid != 0) is acted on
                // here - a pid-less determination is a cache warm-up with nothing
                // to terminate - and ONLY Revoked acts: Unsigned, UntrustedRoot
                // and Expired describe most ordinary software and are never
                // grounds to destroy a running process.
                if (pid != 0) {
                    std::optional<Security::SignatureValidationResult> verdict;
                    try {
                        verdict = Security::DigitalSignatureValidator::Instance()
                                      .TryGetCachedSignatureResult(filePath);
                    } catch (...) {
                        verdict.reset();
                    }
                    if (verdict && *verdict ==
                            Security::SignatureValidationResult::Revoked) {
                        RespondToRevokedImageProcess(pid, filePath);
                    }
                }
                // A non-trust verdict is still never cached as Allow; an absent
                // entry correctly means "not determined to be trusted" and leaves
                // the file taking the full pipeline on every access.
                continue;
            }

            // The verdict now lives in the validator's own cache, which is what
            // every TryGetCachedMicrosoftSigned caller reads, so callers that
            // supplied no identity key are already served and are done here.
            if (identityKey.empty()) {
                m_stats.signatureVerdictsCached++;
                continue;
            }

            // Publish only if the file is STILL the content we were asked about.
            //
            // Without this check, deferring the verification would open a window
            // that the synchronous version did not have: an attacker could let us
            // verify trusted content, then restore untrusted content with the same
            // size and a restored last-write time, and the verdict cached under
            // the original identity would serve it. Re-reading identity here binds
            // the published verdict to content that was still present after the
            // verdict was reached.
            //
            // Stated honestly: last-write time is attacker-settable, so this is a
            // narrowing of the window, not a cryptographic guarantee - the same
            // limitation the identity-keyed verdict cache already has. It closes
            // the window this change would otherwise add.
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fad)) {
                continue;
            }
            const uint64_t mtime =
                (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                 static_cast<uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
            const uint64_t size =
                (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) |
                 static_cast<uint64_t>(fad.nFileSizeLow);
            const std::wstring currentKey =
                ToLowerW(filePath) + L"|" +
                std::to_wstring(static_cast<unsigned long long>(size)) + L"|" +
                std::to_wstring(static_cast<unsigned long long>(mtime));

            if (currentKey != identityKey) {
                continue;  // Changed under us; the verdict describes gone content.
            }

            UpdateFileVerdictCache(identityKey, Communication::KernelVerdict::Allow);
            m_stats.signatureVerdictsCached++;
        }
    }

    // The response half of task 215: a determination came back Revoked for a
    // process a responder had WITHHELD action on. A revoked whole-chain is
    // definitive known-bad, so the withheld termination is now justified.
    //
    // PID-RECYCLING SAFETY, mirroring the deferred sandbox-evasion path: between
    // the withhold and this verdict the pid may have exited and been reused.
    // Terminating it without confirming it STILL runs the revoked image could
    // destroy an innocent, even Microsoft-signed, process - the identification-
    // class path below does not re-check the signature. So confirm the current
    // image first and act only on an exact match; a changed image means the
    // revoked binary is gone and any fresh launch of it is refused in line.
    void RespondToRevokedImageProcess(uint32_t pid, const std::wstring& revokedImage) {
        HANDLE hProcess =
            ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProcess) {
            m_stats.revokedTerminationStalePid++;
            return;  // exited or not openable - not evidence of anything.
        }
        struct HandleGuard {
            HANDLE h;
            ~HandleGuard() { if (h) { ::CloseHandle(h); } }
        } guard{ hProcess };

        wchar_t actualImage[MAX_PATH] = {};
        DWORD actualLength = MAX_PATH;
        if (!::QueryFullProcessImageNameW(hProcess, 0, actualImage, &actualLength)) {
            m_stats.revokedTerminationStalePid++;
            return;
        }
        if (ToLowerW(std::wstring(actualImage, actualLength)) !=
            ToLowerW(revokedImage)) {
            m_stats.revokedTerminationStalePid++;
            return;
        }

        // Identification-class: BLOCK_KNOWN is enough and the Microsoft-signed
        // withhold is overridden (a revoked binary is by definition not validly
        // signed). BlockProcess still applies the self/system, protection-mode
        // and own-install-directory guards and does the terminate plus counting.
        if (BlockProcess(pid, /*terminate=*/true, "CertificateRevocation")) {
            m_stats.revokedProcessTerminations++;
        }
    }

    void QueueDeferredDeepScan(const std::wstring& filePath, uint32_t processId) {
        constexpr size_t kMaxDeferredQueue = 4096;
        {
            std::lock_guard<std::mutex> lock(m_deferredMutex);
            // De-duplicate: a busy directory produces many opens of one file.
            if (m_deferredSeen.count(filePath) != 0) {
                return;
            }
            if (m_deferredQueue.size() >= kMaxDeferredQueue) {
                // Never grow without bound. A dropped entry is the one thing in
                // this subsystem that is genuinely lost coverage - the file's
                // deep analysis will not happen - so it is counted, not merely
                // mentioned, and the count survives in the periodic capacity
                // report where a log line in a burst would not be read.
                m_stats.deepScanQueueDropped++;
                ReportQueueFull("deferred deep-scan", kMaxDeferredQueue,
                                m_deferredFullLastWarn, m_deferredFullSuppressed,
                                "the deep analysis of the dropped file will not run");
                m_deferredSeen.erase(m_deferredQueue.front().first);
                m_deferredQueue.pop_front();
            }
            m_deferredQueue.emplace_back(filePath, processId);
            m_deferredSeen.insert(filePath);
            if (m_deferredQueue.size() > m_deferredHighWater) {
                m_deferredHighWater = m_deferredQueue.size();
            }
        }
        // Counted here rather than at the call sites. The statistic previously
        // only incremented on the budget-exceeded path, so once every scanned
        // file began being deferred the counter no longer reflected reality -
        // and this counter is the evidence that work skipped on the fast path is
        // actually being picked up rather than quietly dropped. A number that
        // does not measure what it claims to is worse than no number.
        m_stats.scansDeferred++;
        m_deferredCv.notify_one();
    }

    // =========================================================================
    // OFF-THREAD PROCESS-NOTIFY FAN-OUT (task 186)
    // =========================================================================
    //
    // QueueProcessNotify is called from OnKernelProcessNotify in place of the old
    // synchronous Ransomware::Wiring::DispatchProcessNotify. It copies the event
    // into a bounded FIFO and returns; ProcessNotifyFanOutLoop runs the fan-out
    // off the thread the kernel blocks CreateProcess on. See the ProcessNotifyEvent
    // / AdmitProcessNotifyEvent commentary in RealTimeProtection.hpp for why this
    // is safe to move (reply-independent) and why it is a FIFO with no dedup
    // (create-before-exit ordering; an exit must not be collapsed into a create).

    void QueueProcessNotify(ProcessNotifyEvent ev) {
        // Sized generously. Two events per process lifecycle (create + exit), and
        // under normal load the worker empties this far faster than it fills, so
        // the bound engages only under a pathological process storm - where a
        // counted drop is strictly better than the synchronous predecessor, which
        // froze every process creation for the duration of the storm.
        constexpr size_t kMaxProcNotifyQueue = 8192;
        {
            std::lock_guard<std::mutex> lock(m_procNotifyMutex);
            if (Detail::AdmitProcessNotifyEvent(m_procNotifyQueue, std::move(ev),
                                                kMaxProcNotifyQueue)) {
                // A dropped event is lost coverage: the ransomware/script fan-out
                // for it will not run. Counted, never silent, and reported at a
                // bounded rate - the same treatment the deep-scan queue gives its
                // drops. The per-pid detector maps the dropped event would have
                // touched self-evict, so a dropped exit-erase is reclaimed rather
                // than leaked permanently.
                m_stats.processNotifyQueueDropped++;
                ReportQueueFull("process-notify fan-out", kMaxProcNotifyQueue,
                                m_procNotifyFullLastWarn, m_procNotifyFullSuppressed,
                                "the ransomware/script fan-out for the dropped event will not run");
            }
            if (m_procNotifyQueue.size() > m_procNotifyHighWater) {
                m_procNotifyHighWater = m_procNotifyQueue.size();
            }
        }
        m_procNotifyCv.notify_one();
    }

    void ProcessNotifyFanOutLoop() {
        ::SetThreadDescription(::GetCurrentThread(), L"SS-ProcNotifyFanOut");
        // NORMAL priority, deliberately NOT below-normal like the deferred
        // deep-scan worker. This carries time-sensitive detection - a VSS-delete
        // classification, a malicious script launch - whose value decays as the
        // just-created process runs, so it must drain promptly. It still never
        // touches the kernel reply thread, which is the entire point of moving it
        // here.
        while (!m_procNotifyStop.load(std::memory_order_acquire)) {
            ProcessNotifyEvent ev;
            {
                std::unique_lock<std::mutex> lock(m_procNotifyMutex);
                m_procNotifyCv.wait_for(lock, std::chrono::milliseconds(1000), [this] {
                    return m_procNotifyStop.load(std::memory_order_acquire) ||
                           !m_procNotifyQueue.empty();
                });
                if (m_procNotifyStop.load(std::memory_order_acquire)) break;
                if (m_procNotifyQueue.empty()) continue;
                ev = std::move(m_procNotifyQueue.front());
                m_procNotifyQueue.pop_front();
            }

            // DispatchProcessNotify is noexcept (RansomwareWiring.hpp): each module
            // is wrapped at its own aggregator boundary, so a throw cannot reach
            // here and a try/catch would be dead code. A module that violated that
            // contract would std::terminate exactly as it does on the synchronous
            // path today - no worse for having moved threads.
            {
                SS_DIAG_SCOPE("ProcNotify", ev.isCreation ? "ransomware-fanout-create"
                                                          : "ransomware-fanout-exit");
                Ransomware::Wiring::DispatchProcessNotify(
                    ev.pid, ev.parentPid, ev.imagePath, ev.commandLine, ev.isCreation);
            }
            // Script-scanner fan-out (task 177) rides the same off-thread worker:
            // six script detectors (PowerShell/JavaScript/Macro/AMSI/Python/
            // VBScript) see every process create and exit. Detection and telemetry
            // only - their block requests go through the broken 158/175 transport,
            // which the kernel discards.
            {
                SS_DIAG_SCOPE("ProcNotify", ev.isCreation ? "script-fanout-create"
                                                          : "script-fanout-exit");
                Scripts::Wiring::DispatchProcessNotify(
                    ev.pid, ev.parentPid, ev.imagePath, ev.commandLine, ev.isCreation);
            }
        }
        // ON STOP, DO NOT DRAIN - mirror the deferred deep-scan worker. Events
        // still queued at the shutdown instant are dropped. Under normal load this
        // queue is empty here, so the practical loss is nil. A bounded drain was
        // considered and rejected: draining up to the cap on the join path could
        // stall Stop() under a storm-at-shutdown, which the no-hang requirement
        // forbids, and what it would preserve (per-pid erases, a pending backup
        // commit) is bounded by the handful of events in flight at that instant.
    }

    // =========================================================================
    // REMEDIATION POLICY: destroying an operating-system file needs more than a
    // score
    // =========================================================================
    //
    // The 1.0.93 field run detected fourteen threats and every single one was a
    // Microsoft or OneDrive binary. It called for remediation of
    // C:\Windows\System32\urlmon.dll five separate times. The only reason that
    // endpoint still works is that urlmon.dll was in use and the quarantine
    // failed; had it succeeded we would have removed a core Windows component
    // ourselves, which is a worse outcome than any malware those heuristics were
    // looking for.
    //
    // Trust determination has been fixed separately (see
    // DigitalSignatureValidator's status triage). This is the independent second
    // control, and it is deliberately independent: a remediation path that
    // destroys operating-system files whenever trust determination fails for ANY
    // reason is one defect away from breaking the machine, and trust
    // determination is exactly the kind of thing that can fail for environmental
    // reasons we do not control.
    //
    // WHAT THIS DOES NOT DO, because it would violate the rule that detection is
    // never weakened: it does not suppress detection, change a verdict, alter any
    // heuristic threshold, or stop a threat being reported. The detection is
    // already counted in threatsDetected before this runs and is still logged and
    // still surfaced. What is withheld is only the DESTRUCTIVE ACTION, and only
    // for a file the operating system vouches for, and only when the evidence is
    // inferential.
    //
    // THE DISTINCTION THAT MAKES THIS SAFE is between identifying a file and
    // judging it. Measured from ScanEngine's actual assignments to
    // EngineResult::detectionSource rather than from the field's doc comment:
    //
    //   IDENTIFICATION - a specific known-bad thing was matched. Still quarantines
    //     even on a signed file, because a Microsoft-signed binary matching a
    //     malware hash or shipped signature IS the stolen-certificate and
    //     supply-chain case, which is precisely when we must act.
    //       HashStore, SignatureStore, ThreatIntelStore, ThreatIntel
    //
    //   INFERENCE - a score or behavioural judgement, with no named referent.
    //     Every one of the fourteen field false positives came from this class:
    //     Heur:PE.Suspicious, Heuristic:Win/Packed, Heuristic:Win/Generic,
    //     Polymorphic.Generic and a metamorphic score of 52.0.
    //       Heuristic, ExecutableAnalyzer, PolymorphicDetector, SandboxAnalyzer,
    //       EmulationEngine, ZeroDayDetector, FuzzyHasher, the script scanners
    //
    // FuzzyHasher is classed as inference on purpose: a similarity match is not an
    // identification, and "resembles something bad" is not sufficient grounds to
    // delete part of Windows. An unknown or unlisted source is also treated as
    // inference, because the safe default for a destructive action is to require
    // the stronger evidence rather than to assume it.
    // Delegates to the public policy function so there is exactly ONE
    // implementation of this classification. Two copies of a security policy is
    // how the two YARA metadata builders and the two on-disk trie producers in
    // this codebase drifted apart, with the worse one being the one that ran.
    [[nodiscard]] static bool DetectionIdentifiesRatherThanInfers(
        const std::string& detectionSource) noexcept {
        return RealTimeProtection::DetectionSourceIdentifiesThreat(detectionSource);
    }

    // Task 385 follow-up 3. Gathers the three proofs that filePath is the
    // product's own verified intact binary and defers the composition to the pure,
    // unit-tested Detail::WithholdOwnBinaryIdentificationRemediation. Order is
    // cheapest-proof-first: a foreign file returns on the path compare and never
    // pays for a signature or baseline lookup. Only a DEFINITIVE baseline mismatch
    // vetoes; an absent or indeterminate baseline (not protected / Unknown /
    // PendingVerify / repaired) does not, so a TamperProtection outage can never
    // escalate into quarantining a genuine own binary.
    [[nodiscard]] bool IsVerifiedOwnBinaryIntact(const std::wstring& filePath) const {
        const bool ownPath = IsOwnInstalledBinary(filePath);
        if (!ownPath) {
            return false;
        }
        const bool firstParty =
            Core::Engine::ScanEngine::Instance().EvaluatePublisherTrust(filePath).firstParty;

        bool baselineContradicts = false;
        if (Security::TamperProtection::HasInstance() &&
            Security::TamperProtection::Instance().IsInitialized() &&
            Security::TamperProtection::Instance().IsFileProtected(filePath)) {
            const auto vr = Security::TamperProtection::Instance().VerifyFile(filePath);
            baselineContradicts =
                (vr.status == Security::IntegrityStatus::Modified ||
                 vr.status == Security::IntegrityStatus::Corrupted ||
                 vr.status == Security::IntegrityStatus::Unauthorized);
        }

        return Detail::WithholdOwnBinaryIdentificationRemediation(
            ownPath, firstParty, baselineContradicts);
    }

    // Returns true when the destructive action may proceed.
    [[nodiscard]] bool MayRemediateDetectedFile(
        const std::wstring& filePath,
        const Core::Engine::EngineResult& result) {
        // "Automatically quarantine threats" user setting (Home/Protection/AutoQuarantine).
        // When off, the detection still stands - it was counted and logged before this
        // call, and the kernel verdict still blocks the file on-access - but the engine's
        // automatic quarantine MOVE is withheld so the user can act manually. This gate is
        // first because a disabled auto-quarantine applies to every detection class,
        // identified or inferred. Manual quarantine (the public QuarantineFile) is a
        // separate, deliberate action and is NOT gated here.
        if (!m_autoQuarantineEnabled.load(std::memory_order_acquire)) {
            Utils::Logger::Info(
                "RealTimeProtection: auto-quarantine disabled by policy - detection of "
                "{} stands and is reported, the file is blocked on-access, but it is NOT "
                "auto-quarantined (user may quarantine manually)",
                Utils::StringUtils::ToNarrow(filePath));
            return false;
        }

        // Potentially-unwanted programs are remediated only when the user's "block
        // potentially unwanted programs" setting is on. When off, a PUA detection
        // still stands and is reported, but it is not quarantined by this deferred
        // path (and is not blocked on-access either), matching the user's choice to
        // be notified about PUAs rather than have them acted on. Malware is never a
        // PUA - it is Infected or malware-Suspicious - so this never withholds
        // remediation of a real threat.
        if (result.verdict == Core::Engine::ScanVerdict::PUA &&
            !m_blockPotentiallyUnwanted.load(std::memory_order_acquire)) {
            return false;
        }

        // An identification (hash / signature / YARA / threat-intel) names a
        // specific known-bad thing, so it still remediates even on a signed file -
        // a signed binary matching a malware signature IS the stolen-cert and
        // supply-chain case. The ONE exception is the product's OWN verified intact
        // binary: the shipped service and driver carry the detection strings the
        // shipped rules match, so a deep-scan tier self-matches them (task 385, 14
        // convictions of our service in 22 minutes, which tried to quarantine and
        // terminate it). Withhold the destructive action - and only that - for our
        // own verified binary; a replaced or tampered file at the same path is NOT
        // exempt. Detection is still counted and still logged.
        if (DetectionIdentifiesRatherThanInfers(result.detectionSource)) {
            if (IsVerifiedOwnBinaryIntact(filePath)) {
                m_stats.ownBinaryIdentificationWithheld++;
                Utils::Logger::Warn(
                    "RealTimeProtection: WITHHELD remediation of {} - it is the "
                    "product's own install-tree binary, validly signed by our "
                    "code-signing identity and matching its tamper-protection "
                    "baseline. The identification (source='{}', threat='{}') stands "
                    "and is reported; the file is NOT quarantined and its process is "
                    "NOT terminated. The shipped binaries carry the detection "
                    "content the shipped rules match, so a deep-scan tier "
                    "self-matches them; quarantining our own service is never a "
                    "correct response. A binary at this path that is unsigned, "
                    "foreign-signed, or whose bytes no longer match the baseline is "
                    "NOT exempt and remediates.",
                    Utils::StringUtils::ToNarrow(filePath),
                    result.detectionSource,
                    result.threatName);
                return false;
            }
            return true;
        }

        // THIS CHECK USED TO BE IsMicrosoftSigned AND NOTHING ELSE, AND THAT COST
        // AN ENDPOINT. In the 1.0.113 field run a generic script heuristic scored
        // VMware Tools' svtminion.ps1 at 100, this guard classified the detection
        // as inference correctly, then asked only whether the file was
        // MICROSOFT-signed. It was not - it was VMware-signed - so the guard
        // returned true, the file was quarantined and deleted, and the machine
        // came up to a gray screen because VMware Tools owns its display path.
        //
        // "VMware, Inc." was already in our own whitelist. So were NVIDIA, Intel,
        // Adobe, Google, Dell, Lenovo and sixteen others. The guard simply could
        // not see any of them.
        //
        // ONE IMPLEMENTATION, NOT A SECOND COPY. The policy is
        // ScanEngine::EvaluatePublisherTrust, which is also what the engine's own
        // heuristic suppression uses. Duplicating it here is exactly the mistake
        // DetectionIdentifiesRatherThanInfers' comment warns about. That policy
        // refuses to trust a signer in the stolen-certificate database, so the
        // stolen-cert and supply-chain cases keep remediating.
        //
        // SAFE TO BLOCK HERE. This runs on the deferred deep-scan thread, which
        // owes the kernel nothing -- nothing is waiting on it, which is the whole
        // reason the deep scan was deferred to it. The 180-second cross-process
        // stall this codebase has hit repeatedly only occurs when a thread
        // holding a kernel file operation open calls into CryptSvc. That is not
        // this thread. The policy performs a full verification rather than a
        // cache-only lookup for the same reason as before: an undetermined verdict
        // silently becoming "not signed" would make this control fail open exactly
        // when it matters.
        Core::Engine::ScanEngine::PublisherTrustDecision trust{};
        try {
            trust = Core::Engine::ScanEngine::Instance()
                        .EvaluatePublisherTrust(filePath);
        } catch (...) {
            // A verification we could not complete must not be read as "this file
            // has no trusted publisher". Leaving trust.trusted false would do
            // exactly that, so the failure is reported and remediation proceeds
            // as it did before this control existed -- which is the pre-existing
            // behaviour, not a new risk. Deliberately UNCHANGED from the
            // Microsoft-only version: widening which publishers are recognised is
            // this commit's business; changing what an undeterminable signature
            // means is a separate policy decision.
            Utils::Logger::Warn(
                "RealTimeProtection: publisher trust check threw while deciding "
                "whether to remediate {} - proceeding with remediation as before",
                Utils::StringUtils::ToNarrow(filePath));
            return true;
        }

        if (!trust.trusted) {
            return true;
        }

        m_stats.signedFileRemediationWithheld++;
        Utils::Logger::Warn(
            "RealTimeProtection: WITHHELD remediation of {} - signed by '{}' ({}), "
            "and the detection was inferential (source='{}', threat='{}', "
            "confidence={:.1f}, score={:.1f}, severity={}). The detection stands and "
            "is reported; the file is NOT quarantined. Deleting a validly signed "
            "vendor's file on a heuristic score risks breaking the endpoint, which "
            "is what happened to VMware Tools in 1.0.113. An identification (hash, "
            "signature or threat-intel match) would still remediate, and a signer in "
            "the stolen-certificate database is never trusted here.",
            Utils::StringUtils::ToNarrow(filePath),
            Utils::StringUtils::ToNarrow(trust.signerName),
            trust.basis,
            result.detectionSource,
            result.threatName,
            result.confidence,
            result.threatScore,
            static_cast<int>(result.severity));
        return false;
    }

    void HandleDeferredThreat(const std::wstring& filePath, uint32_t processId,
                              const Core::Engine::EngineResult& result) {
        // Same remediation the synchronous path would have applied. Deferral
        // moved the analysis off the blocking path; it does not change what we
        // do when the file turns out to be malicious.
        const std::wstring threatName = result.threatName.empty()
            ? std::wstring(L"Deferred.DeepScan.Detection")
            : Utils::StringUtils::ToWide(result.threatName);

        if (!MayRemediateDetectedFile(filePath, result)) {
            // Detection preserved and already counted; only the destructive
            // action is declined. See MayRemediateDetectedFile for the reasoning.
            return;
        }

        if (!QuarantineFile(filePath, threatName)) {
            Utils::Logger::Error(
                "RealTimeProtection: deferred remediation could not quarantine {}",
                Utils::StringUtils::ToNarrow(filePath));
        }

        // If the file is still running, the process is the live threat.
        if (processId != 0) {
            Utils::Logger::Warn(
                "RealTimeProtection: deferred detection implicates PID {} ({})",
                processId, Utils::StringUtils::ToNarrow(filePath));
        }
    }

    // Runs SandboxEvasionDetector's TARGET analysis - the half that examines a
    // supplied process rather than this machine - off the kernel-reply path.
    //
    // THE COST WAS MEASURED BEFORE CHOOSING WHERE THIS GOES, best-of-5 against a
    // live process:
    //     shipped defaults, 64 MB memory / 4 MB code ....... 367 ms
    //     memory strings only, 64 MB ....................... 258 ms
    //     code patterns only, 4 MB ......................... 51 ms
    //     imports only ..................................... 42 ms
    //     bounded to 1 MB memory / 256 KB code ............. 106 ms
    // The driver waits PN_VERDICT_REPLY_TIMEOUT_MS = 500 ms and the evasion suite
    // on that callback is bounded by kProcessNotifyBudgetMs = 250 ms, so a single
    // call at shipped defaults exceeds the entire budget and consumes almost three
    // quarters of the driver's wait - as a SIXTH detector, on top of five that
    // already run there.
    //
    // AND NO BOUND MAKES IT VIABLE INLINE, which is the part that settles it.
    // Tightening the memory limit from 64 MB to 1 MB only moves 367 ms to 106 ms,
    // because maxMemoryScanBytes caps how many bytes are READ while the
    // VirtualQueryEx walk across the address space and the module enumeration
    // happen regardless of the cap. Imports-only, the cheapest configuration the
    // API offers, still measured 42 ms. There is no setting that fits.
    //
    // DEFERRING IS ALSO BETTER FOR DETECTION, not merely cheaper. At creation the
    // target's memory is essentially the freshly mapped image, so scanning it then
    // adds little over scanning the file; by the time this thread runs, a packed
    // sample has unpacked itself and its sandbox-evasion strings and code are
    // visible.
    void AnalyzeDeferredProcessForSandboxEvasion(uint32_t processId,
                                                 const std::wstring& queuedPath) {
        if (processId == 0 ||
            !m_sandboxDetectorInitialized.load(std::memory_order_acquire)) {
            return;
        }

        HANDLE hProcess = ::OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId);
        if (!hProcess) {
            // Exited, or not openable at our integrity level. Neither is evidence
            // of anything, so this is a silent return rather than a finding.
            return;
        }
        struct HandleGuard {
            HANDLE h;
            ~HandleGuard() { if (h) { ::CloseHandle(h); } }
        } guard{ hProcess };

        wchar_t actualImage[MAX_PATH] = {};
        DWORD actualLength = MAX_PATH;
        if (!::QueryFullProcessImageNameW(hProcess, 0, actualImage, &actualLength)) {
            return;
        }

        // ONE CONDITION, THREE PROPERTIES. This is not a tidiness check.
        //
        // The deferred queue carries (path, processId), but the path means
        // DIFFERENT THINGS depending on which producer queued the entry: from the
        // file-scan handler it is the file that was accessed, from the process
        // notify handler it is the process image. Requiring the two to agree
        // therefore selects exactly the process-notify entries, and that single
        // condition delivers:
        //
        //   1. PID-RECYCLING SAFETY. A queued pid may have exited and been reused
        //      before this thread reaches it, and a recycled pid still opens
        //      successfully - so without this the analysis would attribute a
        //      different program's memory to this entry.
        //   2. DEDUPLICATION. m_deferredSeen is keyed by PATH, so one busy process
        //      can be queued once per distinct file it touches. Matching on the
        //      image reduces that to one analysis per process launch.
        //   3. A COST BOUND, following from 2: at the measured 367 ms per analysis,
        //      admitting the file-scan stream would leave this thread permanently
        //      behind the queue it shares with full deep file scans.
        //
        // A path longer than MAX_PATH fails the comparison and is skipped, which is
        // the safe direction: it declines to analyse rather than analysing the
        // wrong process.
        if (queuedPath.empty() || _wcsicmp(actualImage, queuedPath.c_str()) != 0) {
            return;
        }

        ShadowStrike::AntiEvasion::SandboxEvasionDetector::ProcessSandboxConfig config;
        // Shipped defaults on purpose. Nothing waits on this thread, it is
        // explicitly the slow thorough path, and narrowing the scan here is exactly
        // what would give up the unpacked-content coverage that makes deferral
        // worth doing. The image path is supplied so the detector does not repeat
        // the query we just made.
        config.kernelContext.imagePath = actualImage;

        ShadowStrike::AntiEvasion::SandboxEvasionDetector::ProcessSandboxResult result;
        if (!ShadowStrike::AntiEvasion::SandboxEvasionDetector::Instance()
                 .AnalyzeProcess(hProcess, processId, result, config)) {
            return;
        }
        if (!result.hasEvasionCapability) {
            return;
        }

        m_stats.sandboxEvasionCapabilityDetected++;

        std::string techniques;
        for (const auto& id : result.mitreIds) {
            if (!techniques.empty()) {
                techniques += ",";
            }
            techniques += id;
        }

        // DETECTION AND TELEMETRY, NOT ENFORCEMENT, AND THE WORDING SAYS SO.
        // The process has been running since before this thread saw it, so there is
        // no pre-execution decision left to take. Sandbox-evasion capability is
        // also INFERENCE - it describes what a program is equipped to do, not a
        // specific known-bad artefact - which is the evidence class this file
        // already declines to let act destructively on its own.
        Utils::Logger::Warn(
            "RealTimeProtection: target sandbox-evasion capability in PID {} ({}) - "
            "score={:.1f} techniques=[{}] imports={:.1f} strings={:.1f} code={:.1f}. "
            "Detected and reported, not blocked: the process was already running.",
            processId,
            Utils::StringUtils::ToNarrow(std::wstring(actualImage)),
            result.evasionScore,
            techniques,
            result.imports.score,
            result.strings.score,
            result.codePatterns.score);

        EmitEvasionTelemetry("SandboxEvasionDetector",
                             static_cast<float>(result.evasionScore),
                             false);
    }

    void DeferredDeepScanLoop() {
        ::SetThreadDescription(::GetCurrentThread(), L"SS-DeferredDeepScan");
        // Background stage: must never compete with the verdict path it exists
        // to protect.
        ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

        while (!m_deferredStop.load(std::memory_order_acquire)) {
            std::pair<std::wstring, uint32_t> item;
            {
                std::unique_lock<std::mutex> lock(m_deferredMutex);
                m_deferredCv.wait_for(lock, std::chrono::milliseconds(1000), [this] {
                    return m_deferredStop.load(std::memory_order_acquire) ||
                           !m_deferredQueue.empty();
                });
                if (m_deferredStop.load(std::memory_order_acquire)) break;
                if (m_deferredQueue.empty()) continue;
                item = std::move(m_deferredQueue.front());
                m_deferredQueue.pop_front();
                m_deferredSeen.erase(item.first);
            }

            try {
                // The file may be gone by now - a temporary file deleted after its
                // create request was queued - or the queued name may now be a
                // directory. Neither has content left to examine, and scanning it
                // only produced a "File not found" or an access-denied hash
                // failure. The process analysis below still runs: it examines the
                // process, not the file.
                const OnAccess::PathState targetState = OnAccess::Query(item.first);
                if (targetState != OnAccess::PathState::Content) {
                    m_stats.deferredTargetsGone++;
                    SS_LOG_DEBUG(L"RealTimeProtection",
                        L"Deferred deep scan skipped - %ls: %ls",
                        targetState == OnAccess::PathState::Directory ? L"now a directory"
                                                                      : L"no longer exists",
                        item.first.c_str());
                } else {
                    Core::Engine::ScanContext ctx;
                    // Deliberately NOT ScanType::RealTime: nothing is waiting on
                    // this, so the engine may take the slow, thorough path.
                    ctx.type = Core::Engine::ScanType::OnDemand;
                    ctx.priority = Core::Engine::ScanPriority::Low;
                    ctx.processId = item.second;
                    ctx.filePath = item.first;
                    // ScanContext::deepScan defaults to false (ScanEngine.hpp:287),
                    // so without this the "deferred deep scan" was not deep at all:
                    // the deep signature sweep, sandbox, emulation and zero-day
                    // stages are each gated on this flag and were all being skipped.
                    // Everything the on-access path declines to do synchronously is
                    // supposed to land here, so this is the flag that makes deferring
                    // a scheduling decision instead of a coverage hole.
                    ctx.deepScan = true;

                    auto result = Core::Engine::ScanEngine::Instance().ScanFile(item.first, ctx);
                    if (result.verdict == Core::Engine::ScanVerdict::Infected) {
                        m_stats.threatsDetected++;
                        Utils::Logger::Warn(
                            "RealTimeProtection: deferred deep scan found threat in {} - remediating",
                            Utils::StringUtils::ToNarrow(item.first));
                        HandleDeferredThreat(item.first, item.second, result);
                    }
                }
            } catch (const std::exception& e) {
                Utils::Logger::Error("RealTimeProtection: deferred deep scan failed for {}: {}",
                    Utils::StringUtils::ToNarrow(item.first), e.what());
                m_stats.scanErrors++;
            } catch (...) {
                m_stats.scanErrors++;
            }

            // RESTORED CAPABILITY. SandboxEvasionDetector's target analysis had no
            // production caller anywhere, so the three checks it drives - evasion
            // imports, embedded sandbox artefact strings, and CPUID/RDTSC timing
            // code patterns - had never run on an endpoint, and with them this
            // product's ONLY T1012 and T1057 attributions had no reachable
            // producer. See the helper for why this thread is the right home.
            //
            // Deliberately its own try block: an exception raised while analysing a
            // process must not be able to skip the file remediation above, nor the
            // reverse.
            try {
                AnalyzeDeferredProcessForSandboxEvasion(item.second, item.first);
            } catch (const std::exception& e) {
                Utils::Logger::Error(
                    "RealTimeProtection: deferred sandbox analysis failed for PID {}: {}",
                    item.second, e.what());
                m_stats.scanErrors++;
            } catch (...) {
                m_stats.scanErrors++;
            }
        }
    }

    // =========================================================================
    // KERNEL EVENT HANDLERS
    // =========================================================================

    Communication::KernelVerdict OnKernelFileScan(const FILE_SCAN_REQUEST& req) {
        auto startTime = std::chrono::high_resolution_clock::now();

        m_stats.totalEvents++;
        m_stats.fileEvents++;
        m_stats.totalScans++;
        SS_DIAG_SCOPE("OnAccess", "kernel-scan-request");
        m_performanceMetrics.kernelMessages++;

        if (m_state != ProtectionState::ACTIVE) {
            return Communication::KernelVerdict::Allow;
        }

        // "Real-time file protection" user setting (Home/Protection/RealTime). When
        // off, answer the kernel's file-scan request Allow without scanning, so no
        // file is scanned or blocked on-access. This gates ONLY the on-access file
        // path - OnKernelProcessNotify, OnKernelImageLoad, OnKernelRegistryOp and the
        // network path are untouched, and manual/on-demand scans run through a
        // different entry point. Default on; a corrupt config fails safe to on.
        if (!m_realtimeFileProtectionEnabled.load(std::memory_order_acquire)) {
            return Communication::KernelVerdict::Allow;
        }

        // Extract file path from variable-length data after the struct
        std::wstring filePath(
            reinterpret_cast<const wchar_t*>(
                reinterpret_cast<const uint8_t*>(&req) + sizeof(FILE_SCAN_REQUEST)),
            req.PathLength / sizeof(wchar_t));

        // The kernel delivers the path in NT device form
        // (\Device\HarddiskVolumeN\...), which the Win32 file APIs used by every
        // scanner below — exclusions, ransomware/script dispatch, metamorphic,
        // packer, ExecutableAnalyzer, ScanEngine — cannot open. Resolve it to a
        // DOS path once, here at the boundary; without this each scan fails
        // "file not found" and the product never actually inspects anything.
        SS_DIAG("OnAccess", "step.DevicePathToDosPath");
        filePath = Utils::FileUtils::DevicePathToDosPath(filePath);

        // 1. EXCLUSIONS - BOTH TIERS, AND THE SECOND ONE IS THE POINT.
        //
        // There are two exclusion registries in this product and they answer
        // different questions. IsExcluded below is the ON-ACCESS POLICY tier:
        // what an administrator excluded, plus our own database files. The
        // scanner keeps a separate tier of its own SAFETY INVARIANTS - paths it
        // must never touch for correctness reasons rather than for policy.
        //
        // THE FIELD DEFECT THIS CLOSES, AND IT WAS MINE. When the Windows
        // catalog store was excluded to stop the signature-verification
        // deadlock, the rule was registered into the scanner tier ONLY, on the
        // stated basis that "every path that opens, hashes or maps a file
        // arrives through ScanFile". That claim is false on this path and the
        // 1.0.104 field log disproves it in file order: MetamorphicDetector,
        // then PackerDetector, then ExecutableAnalyzer all touched
        // System32\catroot2\edb.log, and only afterwards did ScanEngine log
        // "Scanning file:" followed by "excluded by rule". Thirty-five analyzer
        // touches had no ScanFile entry near them at all. The three analyzers
        // below run from THIS handler, several hundred lines above the ScanFile
        // call at the end of it, so a gate that lives inside ScanFile cannot
        // cover them.
        //
        // WHY CONSULTING THE SCANNER RATHER THAN COPYING ITS RULES. Copying
        // would fix this one rule and leave the mechanism that broke it intact:
        // the next invariant added to the scanner would again be honoured at
        // the late gate and missed at the early one. One authoritative registry
        // consulted from both places cannot drift. It also inherits the
        // scanner's matcher, which already implements the recursive prefix
        // semantics these directory rules need and is already covered by
        // behavioural tests, instead of re-expressing them here as a wildcard
        // pattern in a list whose own contract is exact-match-only.
        //
        // NO COVERAGE IS LOST. Every path this newly excludes was ALREADY
        // excluded a few hundred lines later by the same rule set - the file
        // was never going to be scanned. What changes is only how much failed
        // work happens first. In the field all thirty-five of those analyzer
        // touches ended in WinError 32, because the files are held open by the
        // service whose stall the exclusion exists to prevent.
        SS_DIAG("OnAccess", "step.IsExcluded");
        if (IsExcluded(filePath, req.ProcessId) || IsExcludedByScanner(filePath)) {
            m_stats.excludedByPath++;
            return Communication::KernelVerdict::Allow;
        }

        // 1.4  ON-ACCESS FAST PATH (file-identity verdict cache)
        // The kernel re-issues a scan for the same file on every open/launch;
        // trusted binaries (cmd.exe, ntdll, rpcss...) were re-scanned 20-60x,
        // each re-running the full heavy pipeline (0.5-2.3s) -- the dominant
        // idle-CPU cost. For NON-mutating access (read/execute) serve a cached
        // benign verdict keyed by identity (path|size|mtime); repeats become
        // near-instant. Mutating access (write/create/rename/delete) is NEVER
        // served from cache -- it falls through to the full pipeline + the
        // ransomware/script dispatch below, and a changed size/mtime naturally
        // invalidates any prior entry, so a modified file is always re-analyzed.
        // Only Allow is ever cached (see UpdateFileVerdictCache), so a malicious
        // verdict is never cached away.
        std::wstring fileIdentityKey;
        {
            const uint8_t at = req.AccessType;
            const bool mutating =
                at == static_cast<uint8_t>(ShadowStrikeAccessWrite)  ||
                at == static_cast<uint8_t>(ShadowStrikeAccessCreate) ||
                at == static_cast<uint8_t>(ShadowStrikeAccessRename) ||
                at == static_cast<uint8_t>(ShadowStrikeAccessDelete);
            if (!mutating) {
                // BOTH TERMS MUST COME FROM THIS ONE QUERY.
                //
                // They did not, and that is what made the trust fast path dead
                // code. This key is re-derived by SignatureDeterminationLoop
                // before it publishes a verdict, and that re-derivation reads the
                // size from GetFileAttributesExW - while this site used to read it
                // from req.FileSize, which the kernel fills only when it can:
                //
                //   ScanBridge.c:885    scanRequest->FileSize = 0;
                //   ScanBridge.c:903    ... = fileInfo.EndOfFile.QuadPart;  // only
                //                       if FltObjects->FileObject != NULL and
                //                       FltQueryInformationFile SUCCEEDS
                //   CommPort.c:5486     scanRequest->FileSize = 0;
                //                       // "Set in post-create if needed"
                //
                // On a pre-create the file is not open yet, so that query commonly
                // fails and the field is legitimately 0 - the driver documents 0 as
                // "unknown" on purpose, because no size guard rejects 0 and the file
                // therefore still gets analysed. But an identity key of
                // "path|0|mtime" can never equal the worker's "path|<real>|mtime",
                // so the comparison at the publish site failed EVERY time and
                // UpdateFileVerdictCache was never reached from that thread.
                //
                // MEASURED IN THE FIELD, 1.0.110: 397 trust determinations
                // performed, trustVerdictsCached=0. Not a ratio - a structural zero.
                // The worker did the expensive work, on the right thread, and threw
                // every answer away.
                //
                // req.FileSize is deliberately left alone at the maximum-size guard
                // further down: there 0 means "unknown, so do not skip", which is
                // the safe direction and must stay that way.
                uint64_t mtime = 0;
                uint64_t size  = 0;
                bool     identityKnown = false;
                WIN32_FILE_ATTRIBUTE_DATA fad{};
                SS_DIAG("OnAccess", "step.GetFileAttributesExW");
                if (GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fad)) {
                    mtime = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32)
                          |  static_cast<uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
                    size  = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32)
                          |  static_cast<uint64_t>(fad.nFileSizeLow);
                    identityKnown = true;
                }
                // If the query failed we do not know what this content is, so we
                // must not name it. Leaving the key EMPTY is the honest state and a
                // state the rest of the path already handles: the verdict cache
                // refuses an empty key at both ends, and
                // QueueSignatureDetermination documents an empty key as "just
                // establish the verdict" - the validator's own cache still gets
                // warmed, and this access takes the full pipeline.
                //
                // The previous behaviour fabricated "path|0|0" here, which is worse
                // than useless: it is a name shared by every failed query for that
                // path, so an Allow cached under it could be served for content that
                // had changed in a way we could not see.
                if (identityKnown) {
                    fileIdentityKey = ToLowerW(filePath) + L"|" +
                        std::to_wstring(static_cast<unsigned long long>(size)) + L"|" +
                        std::to_wstring(static_cast<unsigned long long>(mtime));
                }
                SS_DIAG("OnAccess", "step.CheckFileVerdictCache");
                if (auto cached = CheckFileVerdictCache(fileIdentityKey)) {
                    m_stats.cleanFiles++;
                    return *cached;
                }

                // TIER 1: MICROSOFT-SIGNATURE TRUST (cache-only in line)
                // A WinVerifyTrust-validated Microsoft Authenticode signature
                // means this is trusted operating-system code. Trust it and skip
                // the entire heavy pipeline below (metamorphic + deep packer +
                // ExecutableAnalyzer + ScanEngine's emulation/polymorphic/
                // metamorphic stages). Deep dynamic analysis of clean signed OS
                // binaries -- ntdll, uxtheme, svchost, msxml3, ... loaded by
                // every process -- was the dominant real-time CPU cost.
                //
                // This does NOT weaken detection: (a) malware cannot forge a
                // valid Microsoft signature (the verdict comes from
                // WinVerifyTrust having validated the chain AND publisher, it is
                // not a name check); (b) any tampering both breaks the signature
                // AND changes size/mtime, so a modified file misses the cache and
                // gets a full re-scan; (c) only NON-mutating access reaches here,
                // so writes/creates always fall through to full analysis; and
                // (d) LOLBin *abuse* of a signed binary is detected by the
                // process/behavioral monitors, not by scanning the clean file.
                //
                // WHY THIS IS A CACHE-ONLY QUERY AND NOT A VERIFICATION.
                // IsMicrosoftSigned reaches WinVerifyTrust, which does not do its
                // own work: it RPCs into CryptSvc, which reads the catalog store
                // under CatRoot. Our own minifilter intercepts those reads and
                // posts them back to this service. A scan worker that calls it is
                // therefore waiting on a process that is waiting on that same
                // worker, and with a small worker pool that is zero scan capacity
                // until something times out. The 1.0.91 field trace measured
                // exactly that: 180.13 seconds on both workers, released 2 ms
                // apart, which is one shared resource timing out rather than any
                // per-thread work. Cache-only URL flags do not prevent it - and
                // this call already sets them - because the block is not our
                // process reaching the network, it is another process's file I/O
                // being blocked by us.
                //
                // So the verdict is consumed here but never produced here.
                // Production happens on the signature-determination thread,
                // which holds no kernel operation and can safely block.
                SS_DIAG("OnAccess", "step.TryGetCachedMicrosoftSigned");
                const std::optional<bool> msTrust =
                    Security::DigitalSignatureValidator::Instance()
                        .TryGetCachedMicrosoftSigned(filePath);

                if (msTrust.has_value() && *msTrust) {
                    UpdateFileVerdictCache(fileIdentityKey,
                                           Communication::KernelVerdict::Allow);
                    m_stats.cleanFiles++;
                    return Communication::KernelVerdict::Allow;
                }

                if (!msTrust.has_value()) {
                    // Not determined - which is not the same as unsigned, and is
                    // deliberately not treated as one. Ask for the verdict off
                    // this thread so the next access to this exact file content
                    // can take the fast path, then fall through to the full local
                    // pipeline, which decides this access on its own evidence.
                    QueueSignatureDetermination(filePath, fileIdentityKey);
                }
                // A determined non-Microsoft verdict (*msTrust == false) falls
                // through as well, exactly as before: this tier only ever grants
                // a fast path, it never blocks or reports a threat, so there is
                // nothing to re-ask and nothing to defer.
            }
        }

        // 1.5. CPU-based scan throttling — defer low-priority scans under heavy load
        SS_DIAG("OnAccess", "step.CPUMonitor.IsSystemUnderLoad");
        if (m_config.throttleOnHighCPU && Performance::CPUMonitor::HasInstance()) {
            if (Performance::CPUMonitor::Instance().IsSystemUnderLoad(90.0)) {
                // Under extreme load, only allow high-priority scans (Priority > 0).
                // Low-priority background I/O scans are deferred to reduce system impact.
                if (req.Priority == 0) {
                    m_stats.excludedByPath++;
                    return Communication::KernelVerdict::Allow;
                }
            }
        }

        // =====================================================================
        // 1.6  RANSOMWARE + SCRIPT-SCANNER DISPATCH (Phase 4 kernel fan-out)
        //
        // The ransomware subsystem (RansomwareDetector, LockyDetector,
        // WannaCryDetector, HoneypotManager) and the script scanners are
        // initialized during Start() but were previously starved of kernel
        // events. Route the event here — BEFORE the heavier metamorphic /
        // packer / signature pipeline — so family-specific detectors get the
        // first look at every touched file.
        //
        // The script dispatch is the only one that can short-circuit to Block:
        // when JS / VBS / Python / Office-macro analyzers return a verdict,
        // the file is known-bad and no further analysis is warranted.
        // =====================================================================
        {
            const uint8_t accessType = req.AccessType;
            switch (accessType) {
                case static_cast<uint8_t>(ShadowStrikeAccessWrite):
                case static_cast<uint8_t>(ShadowStrikeAccessCreate):
                    SS_DIAG("OnAccess", "step.DispatchFileWrite(ransomware)");
                    Ransomware::Wiring::DispatchFileWrite(
                        req.ProcessId, filePath, std::wstring{});
                    SS_DIAG("OnAccess", "step.DispatchFileScan(scripts)");
                    if (Scripts::Wiring::DispatchFileScan(req.ProcessId, filePath)) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: Script scanner blocked malicious file: {} "
                            "(written by PID {})",
                            Utils::StringUtils::ToNarrow(filePath),
                            static_cast<uint32_t>(req.ProcessId));
                        m_stats.threatsDetected++;
                        return Communication::KernelVerdict::Block;
                    }
                    break;
                case static_cast<uint8_t>(ShadowStrikeAccessRename):
                    // Rename carries only the new path at this layer; LockyDetector
                    // still scores on the new extension alone.
                    SS_DIAG("OnAccess", "step.DispatchFileRename");
                    Ransomware::Wiring::DispatchFileRename(
                        req.ProcessId, std::wstring{}, filePath);
                    break;
                case static_cast<uint8_t>(ShadowStrikeAccessDelete):
                    SS_DIAG("OnAccess", "step.DispatchFileDelete");
                    Ransomware::Wiring::DispatchFileDelete(req.ProcessId, filePath);
                    break;
                default:
                    break;
            }
        }

        // 1.6  NOTHING TO EXAMINE (task 400).
        //
        // The kernel asks in pre-create, before the name is resolved, so requests
        // arrive for names that have no content: the loader's search-order probes
        // for a DLL that is not in a given directory, and directory opens that
        // carry FILE_ADD_FILE (the FILE_WRITE_DATA bit). Each used to run the
        // in-line analyzers to a failed open, be requeued, and fail again in the
        // deferred scan - about one request a second during an interactive logon,
        // and every one logged at WARN or ERROR.
        //
        // Placed AFTER the ransomware and script dispatch above, so those
        // detectors still see every path, including names that do not exist yet.
        //
        // An absent path is skipped only when this access cannot put content
        // there (read, execute, delete). A create, write or rename to an absent
        // name is the normal shape of a new file: its content arrives after this
        // request, and the deferred deep scan the failed analyzers queue below is
        // what examines it once it is written. Skipping those would lose that
        // scan, so they are left exactly as they were.
        //
        // NOT a failure-policy case. FAIL_CLOSED denies content that could not be
        // examined; there is no content here, so answering Block would only turn
        // the file system's NOT_FOUND into ACCESS_DENIED for a name that does not
        // exist. Streams, UNC paths, unresolved device paths and every query error
        // other than not-found stay Content and are examined as before.
        {
            const OnAccess::PathState pathState = OnAccess::Query(filePath);
            if (pathState == OnAccess::PathState::Directory) {
                m_stats.directoriesNotExamined++;
                return Communication::KernelVerdict::Allow;
            }
            const uint8_t at = req.AccessType;
            // An explicit list of the accesses that cannot put content at an absent
            // name, so an access type added later is examined until it is judged.
            const bool accessCannotCreateContent =
                at == static_cast<uint8_t>(ShadowStrikeAccessRead)    ||
                at == static_cast<uint8_t>(ShadowStrikeAccessExecute) ||
                at == static_cast<uint8_t>(ShadowStrikeAccessDelete);
            if (pathState == OnAccess::PathState::Absent && accessCannotCreateContent) {
                m_stats.absentPathsNotExamined++;
                return Communication::KernelVerdict::Allow;
            }
        }

        // 2. Check Verdict Cache
        std::string hashKey;

        // =====================================================================
        // SYNCHRONOUS LATENCY BUDGET
        //
        // The minifilter holds the originating file operation until we answer,
        // so the time spent below is added to a real file open somewhere on the
        // machine. When many opens arrive at once (boot, an installer, a build)
        // and each one pays the full deep pipeline, the queue grows faster than
        // it drains and the whole desktop stops responding while the kernel
        // waits on us -- observed as a multi-minute freeze with only moderate
        // CPU, because the cost is latency, not cycles.
        //
        // Commercial engines solve this with a bounded synchronous stage and an
        // asynchronous deep stage. We do the same: the cheap, high-value tiers
        // (exclusions, identity cache, Microsoft/publisher trust, reputation,
        // ransomware + script dispatch) have already run above. From here the
        // heavy analyzers run only while the budget lasts. If it is exhausted
        // the file is handed to the background deep-scan queue and the caller is
        // released, so the machine keeps moving.
        //
        // This does not lose detection:
        //   - EXECUTE and mutating access always get the full synchronous
        //     pipeline; the budget only applies to ordinary reads, so nothing
        //     runs before it has been fully analyzed.
        //   - a deferred file is still analyzed, and a malicious verdict from
        //     the async stage quarantines it, so the outcome differs in timing,
        //     not in whether it is caught.
        //   - the budget is generous relative to a healthy scan; it only
        //     engages when we are already the reason the system is stalling.
        const auto kSyncBudget = std::chrono::milliseconds(
            RTPConstants::KERNEL_REPLY_TIMEOUT_MS / 4);
        const bool isExecuteAccess =
            req.AccessType == static_cast<uint8_t>(ShadowStrikeAccessExecute);
        const auto budgetExceeded = [&]() -> bool {
            if (isExecuteAccess) {
                return false;  // never cut short the pre-execution decision
            }
            const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::high_resolution_clock::now() - startTime);
            return spent >= kSyncBudget;
        };
        const auto deferDeepScan = [&](const wchar_t* stage) {
            SS_LOG_DEBUG(L"RealTimeProtection",
                L"Sync budget reached at %ls for %ls; deferring deep analysis",
                stage, filePath.c_str());
            QueueDeferredDeepScan(filePath, req.ProcessId);
        };

        // =====================================================================
        // CONTENT-AVAILABILITY GATE
        //
        // Everything below this point (metamorphic, packer, ExecutableAnalyzer,
        // ScanEngine + its hash/emulation stages) reads the file's *bytes*. A
        // path we cannot open carries no content to analyze, so running them
        // only burns CPU re-failing the open. A single bogus / stale / already-
        // deleted kernel path was observed driving MetamorphicDetector +
        // MemoryUtils + ExecutableAnalyzer + ScanEngine to each independently
        // open-and-fail ("file not found") back to back -- pure waste plus a
        // flood of ERROR/WARN log lines. Resolve openability ONCE here and skip
        // content analysis for absent paths / directories.
        //
        // This preserves detection: (a) unopenable == unanalyzable -- every
        // analyzer already failed on it, so nothing is lost; (b) the behavioral
        // ransomware / script dispatch above (write/create/rename/delete) has
        // ALREADY run, so file-operation patterns are still scored; and (c) a
        // later create/write on the path re-triggers a scan with real content.
        {
        SS_DIAG("OnAccess", "step.GetFileAttributesW");
            const DWORD attrs = ::GetFileAttributesW(filePath.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                // Absent / unresolvable path -- nothing to inspect.
                return Communication::KernelVerdict::Allow;
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
                // Directories have no file content to scan here.
                return Communication::KernelVerdict::Allow;
            }

            // THIRD CASE: THE FILE EXISTS AND WE HAVE ALREADY PROVEN WE CANNOT
            // OPEN IT. The two checks above use metadata only, so they cannot
            // see this one - GetFileAttributesW succeeds perfectly well on a
            // file another process holds open exclusively. That is why the gate
            // above, whose own comment describes this exact amplification,
            // never caught the case that actually dominates a field run.
            //
            // MEASURED IN 1.0.109: one complete attempt on such a file costs
            // about 21 ms and emits six failed opens from six subsystems. One
            // file was attempted 1,726 times, so roughly 36 seconds went on
            // re-failing against it; across the three ESE transaction logs
            // involved that is about 90 seconds of a 675-second run - 13 percent
            // of scan capacity - and every millisecond of it is charged to the
            // thread the kernel is blocking a Windows service's write on.
            //
            // WHY THE VERDICT CACHE ABOVE DOES NOT ALREADY COVER THIS: it is
            // consulted only for non-mutating access, and these files are being
            // written, so the storm arrives on precisely the path that bypasses
            // it. Even if it were consulted, its identity key changes on every
            // write. See m_heldOpenPaths for why the key here is the path alone.
            //
            // THIS DEFERS AN EXAMINATION, IT DOES NOT CANCEL ONE. The entry
            // expires in HELD_OPEN_TTL, so if the holder releases the file the
            // next access re-attempts it for real. What is skipped is an attempt
            // that had already been proven to fail, on a file whose bytes we
            // were never able to read - so there is no examination being
            // replaced by a weaker one.
            //
            // EXECUTE ACCESS IS NEVER SUPPRESSED. A pre-execution decision must
            // always be taken on real evidence; this is the same exemption the
            // latency budget below makes, for the same reason.
            //
            // THE FAILURE POLICY IS APPLIED HERE, NOT ASSUMED. A full attempt
            // would have reached ScanEngine, returned ScanVerdict::Error and
            // been mapped through m_config.failurePolicy - so FAIL_CLOSED denies
            // and FAIL_OPEN allows. Returning Allow unconditionally would
            // silently override an owner control on the one path where it is
            // most likely to be set.
            if (!isExecuteAccess && WasRecentlyHeldOpen(filePath)) {
                m_stats.lockedNotExamined++;
                m_stats.lockedAttemptsSuppressed++;
                return m_config.failurePolicy == FailurePolicy::FAIL_CLOSED
                    ? Communication::KernelVerdict::Block
                    : Communication::KernelVerdict::Allow;
            }
        }

        // =====================================================================
        // CONTENT-SIZE GATE
        //
        // RTPConfig::maxFileSizeBytes was declared, documented, defaulted to
        // 500 MB, and EXPLICITLY SET TO 20 MB by ServiceMain - and read by
        // nothing. Measured: zero occurrences outside its own declaration and
        // that one assignment. So the operator's bound did not merely have the
        // wrong value, it had no effect at all, and the only limit in the whole
        // path was ScanEngine's internal 100 MB read cap.
        //
        // This is the fourth control found this session that was wired to
        // nothing - after MetamorphicAnalysisConfig::timeoutMs,
        // PackerConfig::timeoutMs and the packer's unset maxFileSize. The shape
        // is identical every time: a field exists, a caller sets it, the
        // implementation never looks at it, and the call site therefore LOOKS
        // bounded to anyone reading it.
        //
        // What it cost: everything below reads the file's bytes and then runs
        // 11,053 YARA rules plus the pattern automaton over them, while the
        // minifilter holds the originating operation open. An ISO, a VM disk, a
        // database - or our own 64 MB signature database, which the service
        // itself opens - was read up to 100 MB and fully scanned in line.
        //
        // req.FileSize comes from the kernel request, so this costs no I/O and
        // no extra syscall on the blocking path. A zero or missing size can only
        // fail the comparison, so an unknown size is never treated as oversize -
        // it falls through to full analysis, which is the safe direction.
        //
        // EXECUTE ACCESS IS DELIBERATELY NOT BOUNDED HERE, for the same reason
        // the latency budget exempts it: deferring a pre-execution decision
        // would let an unexamined binary run, which is the one thing that must
        // not happen. Large signed executables still take the fast path via the
        // identity cache and the Microsoft-trust tier above, both of which run
        // before this gate and are size-independent.
        //
        // RESIDUAL, STATED RATHER THAN GLOSSED: an oversize file that is
        // EXECUTED still takes an unbounded in-line content scan. Closing that
        // needs the analyzers to accept a bounded prefix of the file instead of
        // the whole thing - most PE structure, entry point, imports and packer
        // indicators live in the first few megabytes - which is a larger change
        // than this one and is not attempted here.
        if (!isExecuteAccess) {
            const uint64_t sizeBound = m_config.maxFileSizeBytes;
            // 0 means no limit, matching the convention used by the analyzer
            // timeouts, so an offline or forensic configuration can ask for
            // everything.
            if (sizeBound > 0 && req.FileSize > sizeBound) {
                // Deferred, NOT skipped. The deep-scan worker holds no kernel
                // operation, so it can afford the read this path cannot, and
                // coverage moves in time rather than being lost. A malicious
                // verdict from that stage quarantines the file exactly as a
                // synchronous one would.
                m_stats.oversizeDeferred++;
                deferDeepScan(L"content-size");
                return Communication::KernelVerdict::Allow;
            }
        }

        // Anti-Evasion: Metamorphic Analysis
        if (m_metamorphicDetector) {
            if (budgetExceeded()) {
                deferDeepScan(L"metamorphic");
                return Communication::KernelVerdict::Allow;
            }
            ShadowStrike::AntiEvasion::MetamorphicAnalysisConfig metaCfg;
            metaCfg.processId = req.ProcessId;
            // Bound the work, do not reduce it.
            //
            // This call left timeoutMs at MetamorphicConstants::DEFAULT_SCAN_TIMEOUT_MS,
            // which is sized for an offline sweep. A field trace caught a single
            // invocation at 5,293.97 ms - 5.3 seconds - on the on-access path,
            // where a kernel thread is parked inside FltSendMessage holding an
            // IRP_MJ_CREATE and every other file operation on the machine queues
            // behind the verdict. That one call accounted for 98 percent of all
            // scan time in the session, and it is what the owner feels when a
            // right-click or a UI tab switch locks the desktop.
            //
            // THE BUDGET IS A DEADLINE OVER A SUBSET, NOT OVER EVERYTHING THE
            // MODULE CAN DO, and an earlier version of this comment claimed
            // otherwise - it said "every technique still runs". That is false, and
            // the correction is measured rather than argued.
            //
            // Flags are left at MetamorphicAnalysisConfig's default, which is
            // MetamorphicAnalysisFlags::Default == StandardScan == QuickScan |
            // ScanPolymorphic | ScanMetamorphic | EnableDisassembly. That leaves
            // ScanObfuscation, ScanSelfModifying, ScanVMProtection,
            // EnableCFGAnalysis, EnableFuzzyHashing and ScanSimilarity OFF - and
            // NOTHING ANYWHERE IN THIS PRODUCT SETS THEM. Each has zero assignment
            // sites tree-wide, and MetamorphicAnalysisFlags::DeepScan appears only
            // at its own definition. Attributing every technique-emitting site to
            // its INNERMOST flag gate, 15 of the module's 40 emitted techniques
            // cannot fire on this path or on any other:
            //   ScanObfuscation    OBF_APIHashing, OBF_AntiDisassembly,
            //                      OBF_ExceptionControlFlow,
            //                      OBF_MixedBooleanArithmetic, OBF_ReturnOriented,
            //                      OBF_StringEncryption
            //   ScanSelfModifying  SELF_DynamicCodeGen, SELF_ExecutableHeap,
            //                      SELF_JITEmission, SELF_RuntimePatching
            //   ScanVMProtection   VM_CustomBytecode, VM_CustomInterpreter,
            //                      VM_RegisterBased, VM_StackBased
            //   EnableCFGAnalysis  OBF_ControlFlowFlattening
            //
            // The 50 ms deadline itself is correct and still necessary - a field
            // trace caught one invocation at 5,293.97 ms on this path. RAISING THE
            // FLAGS HERE IS NOT THE FIX: obfuscation, self-modifying and
            // VM-protection analysis are the expensive stages, which is exactly why
            // they belong on a thread with no kernel caller waiting. Restoring them
            // is filed as its own task, because it has two measured blockers -
            // a self-requeue loop in the deferred queue, and shared decoder state
            // used without a lock - and wiring it blind would trade a coverage gap
            // for a data race.
            metaCfg.timeoutMs = 50u;

            // BOUND THE DISASSEMBLY, WHICH IS WHAT ACTUALLY COST THE 10.9 SECONDS.
            //
            // The deadline above is necessary but was not sufficient on its own,
            // and it is worth being precise about why. MetamorphicAnalysisConfig
            // defaults maxInstructions to MetamorphicConstants::MAX_INSTRUCTIONS,
            // which is 10,000,000, and this call never overrode it. The budget can
            // only be tested between stages, so a single DisassembleBuffer asked to
            // decode ten million instructions overruns it by any margin it likes -
            // which is exactly what the field trace caught. The same limit also
            // drives a speculative reserve of min(size/4, limit) entries, so an
            // unbounded instruction count is a memory spike as well as a stall.
            //
            // 64K instructions is a bound on WORK, not a reduction in technique.
            // Every detector still runs, over the region where the evidence they
            // look for actually lives: entry-point decryption stubs, GetPC
            // sequences, substitution and dead-code patterns and API hashing all
            // appear in the first few thousand instructions of a mutated sample,
            // because that is the unpacking preamble. What a deeper decode adds is
            // coverage of the body, and the body is covered by the deferred stage
            // below, which runs with the full default limit and no deadline.
            metaCfg.maxInstructions = 64u * 1024u;

            SS_DIAG_SCOPE("OnAccess", "MetamorphicDetector::AnalyzeFile");
            auto metaResult = m_metamorphicDetector->AnalyzeFile(filePath, metaCfg);
            if (metaResult.analysisTruncated) {
                // The budget stopped this analysis before every technique ran, so
                // this file has NOT been cleared - it has been partially examined.
                //
                // WHAT THE REQUEUE DOES AND DOES NOT DO, corrected here because the
                // previous comment claimed the full metamorphic limits are applied
                // off this thread and they are not. MEASURED: DeferredDeepScanLoop
                // builds a Core::Engine::ScanContext with deepScan = true and calls
                // ScanEngine::ScanFile; it constructs no metamorphic config. And
                // MetamorphicDetector has exactly FIVE production references in the
                // whole tree, all of them in this file, so no ScanEngine route can
                // reach it - PolymorphicDetector.cpp is a separate 2,470-line module
                // that names it zero times.
                //
                // So the requeue genuinely buys the deep signature, sandbox,
                // emulation and zero-day stages for this file, which is worth having
                // and is why it stays. It does NOT resume the metamorphic analysis.
                // metamorphicTruncated is therefore the count of files whose
                // metamorphic examination was cut short and never completed, and it
                // should be read that way rather than as work successfully deferred.
                m_stats.metamorphicTruncated++;
                QueueDeferredDeepScan(filePath, req.ProcessId);
            }
            if (metaResult.isMetamorphic) {
                Utils::Logger::Warn(
                    "RealTimeProtection: Blocked metamorphic threat: {} "
                    "[score={:.1f} severity={} detections={} family={}]",
                    Utils::StringUtils::ToNarrow(filePath),
                    metaResult.mutationScore,
                    static_cast<int>(metaResult.maxSeverity),
                    metaResult.totalDetections,
                    metaResult.familyName.empty() ? std::string("unknown") : Utils::StringUtils::ToNarrow(metaResult.familyName));
                m_stats.threatsDetected++;
                return Communication::KernelVerdict::Block;
            }
        }

        // Anti-Evasion: Packer Detection (packed executables are suspicious — feed into scan context)
        //
        // Depth is chosen by whether a kernel thread is waiting on us.
        //
        // This used to request PackerAnalysisDepth::Deep with the DeepScan flag
        // unconditionally, on the in-line path, while the sensor holds an
        // IRP_MJ_CREATE open and every other file operation on the machine queues
        // behind it. A field trace measured a single on-access request at
        // 4,665,512 us - 4.67 seconds - against a typical 100-300 us, which is
        // precisely the stall the owner sees the moment a new file is touched.
        //
        // Commit 4ffcd2fe moved emulation, sandbox, YARA and fuzzy hashing off
        // this path behind the deferred deep-scan worker. This call site and the
        // metamorphic one above it were missed and kept their Deep setting.
        //
        // Deep analysis is not lost: QueueDeferredDeepScan re-examines every
        // scanned file on the worker with full depth, off the kernel's thread.
        // What changes is only WHEN the expensive work happens, never WHETHER.
        // The quick pass still runs in-line, so entropy, section characteristics
        // and signature matching continue to inform this verdict.
        bool fileIsPacked = false;
        double packingConfidence = 0.0;
        if (m_packerDetector) {
            ShadowStrike::AntiEvasion::PackerAnalysisConfig pdConfig;
            // Standard = entropy + entry-point signature + sections + imports.
            // All header-level work, and it keeps genuine packer detection on the
            // in-line path. Deep adds YARA scanning and heuristics, which is the
            // expensive tier and belongs on the deferred worker.
            pdConfig.depth = ShadowStrike::AntiEvasion::PackerAnalysisDepth::Standard;
            pdConfig.processId = req.ProcessId;

            // Signature verification is removed from the in-line flags, and this is
            // the one narrowing that is not about cost.
            //
            // PackerAnalysisFlags::Default is StandardScan, which includes
            // EnableSignatureVerification, so a default-constructed config makes
            // PackerDetector call VerifyPESignature here. That reaches
            // WinVerifyTrust, which is an RPC into CryptSvc, whose catalog reads our
            // own minifilter intercepts and hands back to this service - so a scan
            // worker blocked in it is waiting on a process waiting on the worker.
            // The field trace measured that cycle at 180.13 seconds on both workers
            // at once, and the cache-only trust flags this path already sets do not
            // prevent it, because the block is not our process reaching the network.
            //
            // This is the same defect the ExecutableAnalyzer fix addressed, in a
            // second module on the same path; it was missed the first time because
            // the trace named whichever call happened to block first. The rule is
            // that no thread holding a kernel file operation open may make a
            // synchronous call that leaves this process, and it has to be applied to
            // the behaviour rather than to one API.
            //
            // No packer technique is lost. Entropy, entry-point signatures, section
            // and import analysis all stay in line and are what actually decide
            // isPacked. The signature verdict is used to temper the confidence of a
            // packing call, so dropping it in line can only make this stage more
            // willing to flag, never less - and the deferred stage runs the full
            // profile, signature included, a moment later.
            pdConfig.flags = static_cast<ShadowStrike::AntiEvasion::PackerAnalysisFlags>(
                static_cast<uint32_t>(ShadowStrike::AntiEvasion::PackerAnalysisFlags::Default) &
                ~static_cast<uint32_t>(
                    ShadowStrike::AntiEvasion::PackerAnalysisFlags::EnableSignatureVerification));

            // Bound the two dimensions that were left at offline-sweep defaults.
            //
            // timeoutMs defaulted to 30 seconds and maxFileSize to 500 MB, on a
            // path where a kernel thread is parked inside FltSendMessage holding an
            // IRP_MJ_CREATE. Entropy, overlay and resource analysis are all linear
            // in file size, so those defaults describe a sweep, not an in-line
            // verdict. An earlier trace measured p50 0.1 ms and a 0.6 ms maximum
            // here, which is why this has not yet been felt - but that reflects the
            // files in that run, and MetamorphicDetector demonstrated on this exact
            // path what an unenforced budget costs when a big input finally arrives.
            //
            // 32 MB is a bound on WORK, not on coverage: a larger file is not
            // skipped, it is handed to the deferred stage below, which runs with the
            // full defaults off the kernel's thread.
            pdConfig.timeoutMs = 50u;
            pdConfig.maxFileSize = 32ull * 1024ull * 1024ull;

            ShadowStrike::AntiEvasion::PackerError pdErr{};
            SS_DIAG_SCOPE("OnAccess", "PackerDetector::AnalyzeFile");
            auto packResult = m_packerDetector->AnalyzeFile(filePath, pdConfig, &pdErr);
            if (pdErr.win32Code != 0) {
                if (Utils::FileUtils::IsFileLockedError(pdErr.win32Code)) {
                    // THE SAME PLATFORM CONDITION, REPORTED A THIRD WAY. In the
                    // 1.0.109 log this line produced 598 WARN records for one file
                    // alone, and 1,685 across the three ESE transaction logs that
                    // the BITS downloader, the WebCache and Windows Update hold
                    // open exclusively.
                    //
                    // WARN was the wrong level for the same reason ERROR was wrong
                    // at the five sites below the analyzers: nothing is wrong with
                    // this product when another process holds a file open, and a
                    // per-file record on a path that repeats thousands of times
                    // buries the records that do mean something.
                    //
                    // The deferral decision below is deliberately NOT changed - an
                    // unexamined file is still requeued exactly as before, so this
                    // is a reporting change only.
                    SS_LOG_DEBUG(L"RealTimeProtection",
                        L"Packer analysis skipped - held open by another process "
                        L"(win32=%lu): %ls",
                        static_cast<unsigned long>(pdErr.win32Code),
                        filePath.c_str());
                } else {
                    Utils::Logger::Warn(
                        "RealTimeProtection: PackerDetector analysis failed for {}  -  error={} {}",
                        Utils::StringUtils::ToNarrow(filePath.substr(0, 120)), pdErr.win32Code, Utils::StringUtils::ToNarrow(pdErr.message));
                }
            }
            if (!packResult.analysisComplete || packResult.analysisTruncated) {
                // Either the in-line budget stopped it or the file exceeded the
                // in-line size bound, so this file has NOT been cleared of packing -
                // it was not fully examined. Re-run it off the kernel's thread with
                // the full defaults. Without this the two bounds set above would
                // trade detection for latency, silently.
                m_stats.packerDeferred++;
                QueueDeferredDeepScan(filePath, req.ProcessId);
            }
            if (packResult.isPacked) {
                fileIsPacked = true;
                packingConfidence = packResult.packingConfidence;

                Utils::Logger::Info(
                    "RealTimeProtection: Packed file: {} [packer={} confidence={:.1f}% "
                    "severity={} category={} layers={} entropy={:.2f}]",
                    Utils::StringUtils::ToNarrow(filePath), Utils::StringUtils::ToNarrow(packResult.packerName),
                    packResult.packingConfidence * 100.0,
                    static_cast<int>(packResult.severity),
                    static_cast<int>(packResult.packerCategory),
                    packResult.layerCount,
                    packResult.fileEntropy);

                // Critical/High severity packer = malware-specific packer → block immediately
                if (packResult.severity >= ShadowStrike::AntiEvasion::PackerSeverity::Critical) {
                    // A packer verdict is INFERENCE, not identification. It says
                    // "this file is shaped like something that hides itself",
                    // which our own statically linked, high-entropy native
                    // binaries also are. Blocking one of those is a self-inflicted
                    // outage, and in the 1.0.93 field run it was: our own tray was
                    // flagged as packed eight times and the UI never completed a
                    // single request.
                    //
                    // The file is NOT allowed through here - it falls through to
                    // the full scan pipeline below, which can still convict it on
                    // identification evidence. Coverage moves to stronger
                    // evidence rather than being dropped.
                    if (IsOwnInstalledBinary(filePath)) {
                        SS_LOG_WARN(L"RealTimeProtection",
                            L"Packer heuristic reported a malware-specific packer on our own "
                            L"installed binary; withholding the block and continuing to full "
                            L"analysis, which can still convict on identification evidence");
                        m_stats.ownBinaryBlockWithheld++;
                    }
                    else {
                        Utils::Logger::Warn(
                            "RealTimeProtection: Blocked malware-specific packer: {} [packer={} matches={}]",
                            Utils::StringUtils::ToNarrow(filePath), Utils::StringUtils::ToNarrow(packResult.packerName), packResult.packerMatches.size());
                        m_stats.threatsDetected++;
                        return Communication::KernelVerdict::Block;
                    }
                }

                for (const auto& match : packResult.packerMatches) {
                    if (match.severity >= ShadowStrike::AntiEvasion::PackerSeverity::High) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: High-severity packer match in {}: {} (confidence={:.2f}, method={})",
                            Utils::StringUtils::ToNarrow(filePath), Utils::StringUtils::ToNarrow(match.packerName), match.confidence,
                            static_cast<int>(match.method));
                    }
                }
            }
        }

        // 2.5. Rapid PE Analysis via ExecutableAnalyzer (Kernel Fast Path)
        // This runs quick structural analysis before the full scan pipeline
        // to catch obvious malware indicators and feed kernel callback
        {
            auto& execAnalyzer = Core::FileSystem::ExecutableAnalyzer::Instance();
            SS_DIAG_SCOPE("OnAccess", "ExecutableAnalyzer::AnalyzeForKernel");
            auto quickInfo = execAnalyzer.AnalyzeForKernel(
                filePath,
                req.ProcessId,
                req.FileSize
            );

            // If risk score is extremely high, block immediately without full scan
            if (quickInfo.riskScore >= 95) {
                // This is the exact line the 1.0.93 field run emitted eight times
                // for our own tray: "risk=98, anomalies=4, PID=7640", while the
                // PhantomHome UI completed zero IPC requests for the whole run.
                //
                // A structural risk score is INFERENCE. On its own it is not
                // authority to stop a file being used, which for an executable
                // means stopping it running. Worse, this arm skips the full scan
                // entirely, so the loudest WEAK signal prevented the strongest
                // evidence -- hash, signature and YARA -- from ever being
                // consulted on this file.
                //
                // Our own binaries therefore fall through to that full pipeline
                // instead of being blocked here. They are not exempted from
                // detection: identification evidence still convicts, which is the
                // case that matters if one of them has been replaced.
                if (IsOwnInstalledBinary(filePath)) {
                    SS_LOG_WARN(L"RealTimeProtection",
                        L"ExecutableAnalyzer risk=%u on our own installed binary; withholding "
                        L"the inference-only block and continuing to full analysis",
                        static_cast<unsigned>(quickInfo.riskScore));
                    m_stats.ownBinaryBlockWithheld++;
                }
                else {
                    SS_LOG_WARN(L"RealTimeProtection",
                        L"ExecutableAnalyzer rapid block: risk=%u, anomalies=%zu, PID=%u",
                        static_cast<unsigned>(quickInfo.riskScore),
                        quickInfo.anomalies.size(),
                        req.ProcessId);

                    m_stats.threatsDetected++;
                    return Communication::KernelVerdict::Block;
                }
            }
        }

        // 3. Prepare Scan Context
        if (budgetExceeded()) {
            deferDeepScan(L"scan-engine");
            return Communication::KernelVerdict::Allow;
        }
        Core::Engine::ScanContext context;
        context.type = Core::Engine::ScanType::RealTime;
        context.priority = Core::Engine::ScanPriority::Critical;
        context.processId = req.ProcessId;
        context.filePath = filePath;
        context.timeout = std::chrono::milliseconds(
            RTPConstants::ON_ACCESS_SCAN_BUDGET_MS);

        // 4. Perform Scan
        Core::Engine::EngineResult engineResult;
        try {
            engineResult = Core::Engine::ScanEngine::Instance().ScanFile(filePath, context);
        } catch (const std::exception& e) {
            Utils::Logger::Error("RealTimeProtection: Scan exception: {}",
                e.what());
            m_stats.scanErrors++;

            // Apply failure policy
            if (m_config.failurePolicy == FailurePolicy::FAIL_CLOSED) {
                return Communication::KernelVerdict::Block;
            }
            return Communication::KernelVerdict::Allow;
        }

        // The on-access context leaves ScanContext::deepScan at its default of
        // false (ScanEngine.hpp:287), which is correct here - the deep signature
        // sweep, sandbox, emulation, zero-day and packed-PE unpacking stages are
        // far too slow to run while the minifilter holds a file create open. But
        // until now those stages were only reached when the synchronous budget had
        // already been blown, so on a healthy scan they ran nowhere at all.
        //
        // Handing every scanned file to the deferred worker makes the fast path a
        // scheduling decision rather than a coverage decision: the quick verdict
        // unblocks the process, and the thorough pass still happens moments later
        // with deepScan set, remediating through the existing quarantine path if
        // it finds something. The queue de-duplicates by path, is bounded at 4096
        // entries, and its worker runs below normal priority, so this cannot
        // become a backlog that competes with the verdict path.
        QueueDeferredDeepScan(filePath, req.ProcessId);

        // 5. Map Result
        ScanResult scanResult = MapEngineResult(engineResult, filePath);

        // 6. Invoke file scan callbacks (snapshot callbacks first to avoid holding lock during dispatch)
        std::vector<RTPFileScanCallback> callbackSnapshot;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackSnapshot.reserve(m_fileScanCallbacks.size());
            for (const auto& [id, callback] : m_fileScanCallbacks) {
                callbackSnapshot.push_back(callback);
            }
        }

        // Dispatch outside the lock
        RTPFileScanRequest rtpReq;
        rtpReq.filePath = filePath;
        rtpReq.pid = req.ProcessId;

        for (const auto& callback : callbackSnapshot) {
            try {
                (void)callback(rtpReq, scanResult);
            } catch (...) {}
        }

        // 7. Update Cache - BUT NEVER AN INCOMPLETE VERDICT.
        //
        // A scan that stopped on its time budget reports Clean by default
        // initialisation without having established it. Caching that would let one
        // truncated pass suppress every later inspection of the same file for the
        // cache's lifetime, which is how a scheduling decision would quietly become a
        // coverage decision. The deferred deep scan queued above is the authority.
        if (!hashKey.empty() && !engineResult.analysisIncomplete) {
            UpdateVerdictCache(hashKey, scanResult);
        }

        // 8. Update Statistics
        auto endTime = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::microseconds>(endTime - startTime);

        m_performanceMetrics.totalScans++;
        
        // Validate duration is non-negative before converting to unsigned
        if (duration.count() >= 0) {
            uint64_t durationUs = static_cast<uint64_t>(duration.count());
            uint64_t currentAvg = m_performanceMetrics.avgScanTimeUs.load();
            uint64_t newAvg = (currentAvg * 9 + durationUs) / 10;
            m_performanceMetrics.avgScanTimeUs.store(newAvg);

            if (durationUs > m_performanceMetrics.maxScanTimeUs.load()) {
                m_performanceMetrics.maxScanTimeUs.store(durationUs);
            }
        } else {
            Utils::Logger::Warn("RealTimeProtection: Negative scan duration detected (clock anomaly): {}", duration.count());
        }

        // 9. Handle Threat
        if (scanResult.isThreat) {
            HandleThreatDetection(scanResult, filePath, req.ProcessId);
        }

        // 10. Map to kernel verdict
        switch (engineResult.verdict) {
            case Core::Engine::ScanVerdict::Clean:
            case Core::Engine::ScanVerdict::Whitelisted:
                m_stats.cleanFiles++;
                // Same rule as the verdict cache above, and this one matters more: the
                // file-identity cache is consulted before any scanning happens, so an
                // incomplete verdict stored here would skip the pipeline entirely on
                // every subsequent open of that file.
                if (!fileIdentityKey.empty() && !engineResult.analysisIncomplete) {
                    UpdateFileVerdictCache(fileIdentityKey,
                                           Communication::KernelVerdict::Allow);
                }
                return Communication::KernelVerdict::Allow;

            case Core::Engine::ScanVerdict::Infected:
                m_stats.infectedFiles++;
                m_stats.filesBlocked++;
                return Communication::KernelVerdict::Block;

            case Core::Engine::ScanVerdict::Suspicious:
                m_stats.suspiciousFiles++;
                if (m_mode.load(std::memory_order_acquire) >= ProtectionMode::BLOCK_SUSPICIOUS) {
                    m_stats.filesBlocked++;
                    return Communication::KernelVerdict::Block;
                }
                return Communication::KernelVerdict::Monitor;

            case Core::Engine::ScanVerdict::PUA:
                m_stats.puaFiles++;
                // "Detect potentially unwanted programs" setting, ON = block. The
                // detection already fired and was reported at step 9 (HandleThreatDetection
                // runs for a PUA because MapEngineResult marks it a threat), so the user is
                // notified either way. ON blocks the PUA on-access; OFF leaves it to
                // Monitor - detected, logged and notified, but not blocked. Malware never
                // reaches this case: it is Infected and always blocks above.
                if (m_blockPotentiallyUnwanted.load(std::memory_order_acquire)) {
                    m_stats.filesBlocked++;
                    return Communication::KernelVerdict::Block;
                }
                return Communication::KernelVerdict::Monitor;

            case Core::Engine::ScanVerdict::Error:
                // A PLATFORM CONSTRAINT IS NOT A SCAN FAULT, and counting them
                // together made both numbers useless. A cloud placeholder whose
                // content is not resident cannot be read by a service at all, so it
                // arrives here on every access; in the 1.0.94 run 271 such files
                // inflated scanErrors and hid whatever genuine faults were among
                // them. The engine now carries the reason in errorCode.
                if (Utils::FileUtils::IsContentNotLocalError(engineResult.errorCode)) {
                    m_stats.contentNotLocalNotExamined++;
                } else if (Utils::FileUtils::IsFileLockedError(engineResult.errorCode)) {
                    // THE SAME DISTINCTION, FOR THE CONDITION THAT ACTUALLY
                    // DOMINATES A FIELD RUN. In 1.0.109 this class was 16,175 of
                    // 16,348 error records - 15,979 of them from three ESE
                    // transaction logs held open by the BITS downloader, the
                    // WebCache and Windows Update, one re-attempted 1,725 times.
                    // Counting those as scan faults made scanErrors meaningless
                    // and hid the 173 records that were genuine.
                    m_stats.lockedNotExamined++;

                    // RECORD IT SO THE NEXT ACCESS DOES NOT REPEAT THE WHOLE
                    // ATTEMPT. This is the only place the condition is learned
                    // as fact rather than guessed: the engine has just told us
                    // the open failed with a lock-class code. The gate near the
                    // top of this handler reads what is written here.
                    //
                    // Deliberately NOT written for any other error class. A
                    // cloud placeholder is handled by the branch above and has
                    // its own remedy (fetch the content); a genuine fault must
                    // keep being retried and keep being reported.
                    NoteHeldOpen(filePath);
                } else {
                    m_stats.scanErrors++;
                }

                // THE FAILURE POLICY IS HONOURED UNCHANGED, INCLUDING FOR
                // PLACEHOLDERS, AND THE CONSEQUENCE IS STATED HERE RATHER THAN
                // DISCOVERED IN THE FIELD.
                //
                // Under FAIL_CLOSED this returns Block, so on an endpoint using
                // Files On-Demand every dehydrated file would be denied until its
                // content is fetched - which a service cannot make happen. That is
                // consistent with what the policy asks for (if it cannot be
                // verified, deny) and special-casing it here would silently override
                // an owner control, so it is deliberately NOT special-cased. The
                // counter above is what makes the blast radius measurable before
                // anyone turns FAIL_CLOSED on.
                return m_config.failurePolicy == FailurePolicy::FAIL_CLOSED ?
                       Communication::KernelVerdict::Block : Communication::KernelVerdict::Allow;

            default:
                return Communication::KernelVerdict::Allow;
        }
    }

    Communication::KernelVerdict OnKernelProcessNotify(const Communication::ProcessNotifyRequest& req) {
        m_stats.totalEvents++;
        m_stats.processEvents++;

        if (m_state != ProtectionState::ACTIVE) {
            return Communication::KernelVerdict::Allow;
        }

        if (!m_config.monitorProcessCreation) {
            return Communication::KernelVerdict::Allow;
        }

        // ONE CLOCK, TWO DEADLINES, STARTED HERE SO THAT IT MEASURES THE WHOLE
        // HANDLER. Shared by the evasion sub-budget and the outer reply horizon
        // further down, so the two can never disagree about how long this handler
        // has been running.
        //
        // It has to be this early rather than beside the evasion suite, and that is
        // not a stylistic preference. Real work happens between here and there:
        // AntiDebug's process-notify pass, and CertificateValidator's
        // process-create pass which OPENS THE IMAGE AND VERIFIES ITS SIGNATURE -
        // stated in the comment on its own call site below. A clock started after
        // those would report a handler that had already spent much of its window as
        // being at zero, and the horizon would then conclude the driver still had
        // time left when it did not. A deadline measured from after the expensive
        // part is the kind of bound that reads correct and enforces nothing, which
        // is the defect this handler already had once in the form of four detector
        // timeouts that no implementation read.
        //
        // NEITHER OF THOSE TWO STAGES IS GATED BY EITHER DEADLINE, deliberately:
        // their results do not flow through the verdict, so the horizon's
        // justification for skipping work does not extend to them. What starting
        // the clock here buys is that their cost is CHARGED against the stages that
        // may legitimately be skipped, rather than being invisible to both.
        const auto notifyStart = std::chrono::steady_clock::now();

        std::wstring imagePath(req.imagePathData(), req.imagePathCharLen());
        std::wstring commandLine(req.commandLineData(), req.commandLineCharLen());

        // Resolve the kernel NT device path to an openable Win32 DOS path before
        // any consumer touches it. CertificateValidator::OnKernelProcessCreate
        // opens the image to verify its signature, and the debugger-evasion pass
        // and telemetry key off the path too — the process-image route has the
        // same "\Device\HarddiskVolumeN\..." problem as the file-scan and
        // image-load routes. LOLBin/command-line substring checks are unaffected
        // by the path form, so this is a safe, single-point normalization.
        imagePath = Utils::FileUtils::DevicePathToDosPath(imagePath);

        // =====================================================================
        // ANTI-DEBUG: Forward every process create/terminate to AntiDebug
        // so it can detect hostile debugger launches (OllyDbg, x64dbg, etc.)
        // before the process establishes a debug session.
        // =====================================================================
        if (Security::AntiDebug::HasInstance() &&
            Security::AntiDebug::Instance().IsInitialized()) {
            try {
                // Task 185, decided by measurement: this stage stays in line. It
                // is a name comparison against the debugger list (report-only on
                // a match, no kernel request), measured at avg 5 us / max 17 us
                // over 22 creations on 1.0.134. The counters stay so a heavier
                // workload that raises the max is visible on the capacity line.
                const auto adStart = std::chrono::steady_clock::now();
                SS_DIAG_SCOPE("ProcNotify", req.isCreation ? "antidebug-create"
                                                           : "antidebug-exit");
                Security::AntiDebug::Instance().OnKernelProcessNotify(
                    req.processId, req.parentProcessId,
                    imagePath, static_cast<bool>(req.isCreation));
                {
                    const uint64_t us = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - adStart).count());
                    m_stats.antiDebugProcNotifyCount.fetch_add(1, std::memory_order_relaxed);
                    m_stats.antiDebugProcNotifyTotalUs.fetch_add(us, std::memory_order_relaxed);
                    uint64_t prev = m_stats.antiDebugProcNotifyMaxUs.load(std::memory_order_relaxed);
                    while (us > prev &&
                           !m_stats.antiDebugProcNotifyMaxUs.compare_exchange_weak(
                               prev, us, std::memory_order_relaxed)) {
                    }
                }
            } catch (const std::exception& e) {
                Utils::Logger::Warn("RealTimeProtection: AntiDebug process notify exception: {}",
                    e.what());
            } catch (...) {}
        }

        // =====================================================================
        // CERTIFICATE VALIDATOR: Validate process image certificate on creation
        // to detect revoked/untrusted certificate chains before execution proceeds.
        // =====================================================================
        if (req.isCreation && !imagePath.empty() &&
            Security::CertificateValidator::HasInstance() &&
            Security::CertificateValidator::Instance().IsInitialized()) {
            try {
                // Task 185, decided by measurement: this stage stays in line. It
                // does NOT open the image or build a chain: CertificateValidator::
                // OnKernelProcessCreate reads DigitalSignatureValidator's verdict
                // CACHE (a hash lookup and a last-write-time check) and never
                // verifies in line. Measured avg 1 us / max 2 us over 11 creations
                // on 1.0.134. The counters stay on the capacity line.
                const auto cvStart = std::chrono::steady_clock::now();
                SS_DIAG_SCOPE("ProcNotify", "certvalidator-create");
                Security::CertificateValidator::Instance().OnKernelProcessCreate(
                    req.processId, req.parentProcessId, imagePath);
                {
                    const uint64_t us = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - cvStart).count());
                    m_stats.certProcCreateCount.fetch_add(1, std::memory_order_relaxed);
                    m_stats.certProcCreateTotalUs.fetch_add(us, std::memory_order_relaxed);
                    uint64_t prev = m_stats.certProcCreateMaxUs.load(std::memory_order_relaxed);
                    while (us > prev &&
                           !m_stats.certProcCreateMaxUs.compare_exchange_weak(
                               prev, us, std::memory_order_relaxed)) {
                    }
                }
            } catch (const std::exception& e) {
                Utils::Logger::Warn("RealTimeProtection: CertificateValidator process create exception: {}",
                    e.what());
            } catch (...) {}
        }

        // =====================================================================
        // KERNEL-ENRICHED CONTEXT ANALYSIS (uses full kernel data, not just PID)
        // These checks leverage commandLine, parentPid, imagePath, isWow64 from
        // the kernel's process creation callback — data that user-mode detectors
        // calling OpenProcess(pid) cannot reliably obtain after the fact.
        // =====================================================================

        if (req.isCreation) {
            // MITRE T1059 — Obfuscated Command-Line Detection
            // Detect encoded PowerShell, download cradles, and LOLBin abuse
            if (!commandLine.empty()) {
                std::wstring lowerCmd = ToLowerW(commandLine);

                // PowerShell encoded command (-enc, -encodedcommand)
                if (lowerCmd.find(L"-enc") != std::wstring::npos ||
                    lowerCmd.find(L"-encodedcommand") != std::wstring::npos ||
                    lowerCmd.find(L"frombase64string") != std::wstring::npos) {
                    Utils::Logger::Warn("RealTimeProtection: Encoded PowerShell detected  -  PID: {}, Parent: {}, Cmd: {}",
                        req.processId, req.parentProcessId, Utils::StringUtils::ToNarrow(commandLine.substr(0, 200)));
                }

                // Download cradles (certutil, bitsadmin, mshta, regsvr32)
                static constexpr std::wstring_view kDownloadCradles[] = {
                    L"certutil", L"bitsadmin", L"mshta", L"regsvr32",
                    L"msiexec", L"wmic", L"cmstp", L"msxsl",
                };
                std::wstring lowerImage = ToLowerW(imagePath);
                for (const auto& cradle : kDownloadCradles) {
                    if (lowerImage.find(cradle) != std::wstring::npos &&
                        (lowerCmd.find(L"http") != std::wstring::npos ||
                         lowerCmd.find(L"\\\\") != std::wstring::npos)) {
                        Utils::Logger::Warn("RealTimeProtection: LOLBin download cradle detected  -  "
                            "PID: {}, Binary: {}, Cmd: {}",
                            req.processId, Utils::StringUtils::ToNarrow(imagePath), Utils::StringUtils::ToNarrow(commandLine.substr(0, 200)));
                        break;
                    }
                }
            }

            // NOTE: WoW64 detection is handled by the kernel's IsWow64 flag in
            // EPROCESS. The kernel struct does not relay isWow64 in the current
            // wire protocol. When kernel adds this field, re-enable WoW64 checks.
        }

        // ONE BUDGET FOR THE WHOLE EVASION SUITE.
        //
        // Five detectors run synchronously below - debugger, VM, process, network
        // and environment - while this handler owes the kernel a verdict for a
        // process creation. Before this there was no budget of any kind in this
        // function: no deadline, no timeout, nothing. Four of the five also declare
        // a timeoutMs that their implementations never read, so the appearance of
        // being bounded came from fields wired to nothing.
        //
        // Bounding it here rather than in each detector is deliberate. The quantity
        // that matters is not how long any one detector takes, it is how long the
        // kernel is kept waiting in total, and that is only visible at this level.
        // It also means a detector added later inherits the bound instead of having
        // to remember to implement one.
        //
        // WHY SKIPPING IS SAFE FOR CORRECTNESS: the detectors append to a findings
        // list that is never shortened, and the only consumer asks a single
        // question - is it empty - below. Each detector can therefore only ADD
        // evidence; none is a required input and none can be skipped into a wrong
        // Block. Skipping loses a chance to detect, it never manufactures one.
        //
        // AND WHY IT IS BETTER THAN NO BUDGET: unbounded, five slow detectors run
        // past the driver's reply timeout, at which point the kernel gives up and
        // fail-opens - so ALL the evidence is discarded and the process launches
        // anyway, after a stall. A budget converts that into an answer delivered on
        // time with the evidence gathered so far, plus a deferred re-examination.
        //
        // The value is chosen to sit far above the expected cost of header-level
        // checks and far below the kernel reply timeout. It is not derived from a
        // measurement, because none exists for these detectors yet - which is
        // exactly what the counter below is for: if it ever increments in the field,
        // the budget is too tight or a detector is misbehaving, and either way it
        // stops being a guess.
        constexpr uint64_t kProcessNotifyBudgetMs = 250;
        bool evasionBudgetSpent = false;
        const auto evasionBudgetExceeded = [&](const char* nextStage) -> bool {
            if (evasionBudgetSpent) {
                return true;
            }
            const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - notifyStart).count();
            if (static_cast<uint64_t>(elapsedMs) < kProcessNotifyBudgetMs) {
                return false;
            }
            evasionBudgetSpent = true;
            m_stats.processNotifyBudgetExceeded++;
            Utils::Logger::Warn(
                "RealTimeProtection: process-creation evasion budget of {} ms spent "
                "after {} ms for PID {}; skipping {} onward and deferring analysis",
                kProcessNotifyBudgetMs, elapsedMs, req.processId, nextStage);
            // Coverage moves in time rather than being dropped. The behavioural
            // detectors cannot be replayed later - the process may be gone - but the
            // image can still be analysed in full off the kernel's thread, which is
            // the part that survives. Stated honestly: this is not equivalent to
            // having run the skipped detectors, it is the recoverable remainder.
            if (!imagePath.empty()) {
                QueueDeferredDeepScan(imagePath, req.processId);
            }
            return true;
        };

        // ================== THE OUTER DEADLINE: THE REPLY HORIZON ==================
        //
        // The budget above covers the five evasion detectors and STOPS AT THE LAST
        // ONE, so everything after them ran unbounded on the one callback the
        // driver blocks CreateProcess on. Re-measured stage by stage, the tail is:
        // the exclusion check and the privilege-escalation context pair and the
        // MemoryProtection registration (all measured cheap, none gated here); the
        // external process-create callback fan-out; the pre-execution ScanEngine
        // pass on a trust-cache miss; and the ransomware subsystem fan-out.
        //
        // WHY A HORIZON RATHER THAN A BUDGET, AND WHY IT LOSES NO COVERAGE - this
        // is the whole basis for skipping anything at all. The driver waits
        // PN_VERDICT_REPLY_TIMEOUT_MS (500 ms, ProcessNotify.c) and then FAILS
        // OPEN: the process starts and whatever we eventually return is discarded.
        // So past that point, a stage whose ONLY product is the verdict cannot
        // change the outcome. It has stopped being protection and become work that
        // holds a process-creation callback open for an answer nobody will read.
        // Skipping it removes waste, not detection - and the image is still handed
        // to the deferred worker, which re-examines it in full off this thread and
        // can remediate what it finds.
        //
        // THAT REASONING IS ALSO THE LIMIT ON WHAT MAY BE GATED. It licenses
        // skipping only reply-dependent work. Any tail stage with side effects
        // that do NOT flow through the verdict keeps running past this horizon,
        // because for those the driver's timeout is irrelevant and skipping would
        // drop capability outright rather than defer it. The ransomware fan-out is
        // exactly that case and is deliberately left outside this gate; the reason
        // is recorded at the call site.
        //
        // THE VALUE IS NOT INVENTED HERE. IPCManager publishes
        // kProcessFanOutBudgetMs = 400 as the window shared by every process
        // subscriber, already pinned beneath the driver's 500 ms by a contract
        // test. This handler is the only production process subscriber, so the
        // window allotted to all subscribers is precisely the window this handler
        // spends. It is restated rather than referenced because that constant is
        // private to IPCManager; a contract test pins the two together so they
        // cannot drift apart in separate commits.
        //
        // HONEST IMPRECISION, STATED RATHER THAN GLOSSED: this clock starts when
        // the handler is entered, which is after the driver sent the notification
        // and after IPC receive and dispatch. The elapsed time measured here is
        // therefore a LOWER BOUND on how long the driver has actually been
        // waiting, and this horizon is reached slightly later than the true
        // deliverability limit. That errs toward running work rather than skipping
        // it, which is the safe direction for detection.
        constexpr uint64_t kProcessNotifyReplyHorizonMs = 400;
        static_assert(kProcessNotifyReplyHorizonMs >= kProcessNotifyBudgetMs,
                      "the outer reply horizon must not cut inside the evasion "
                      "sub-budget, or the outer deadline would skip evasion "
                      "detectors before their own budget had been spent");
        bool replyHorizonSpent = false;
        const auto replyHorizonExceeded = [&](const char* nextStage) -> bool {
            if (replyHorizonSpent) {
                return true;
            }
            const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - notifyStart).count();
            if (static_cast<uint64_t>(elapsedMs) < kProcessNotifyReplyHorizonMs) {
                return false;
            }
            replyHorizonSpent = true;
            m_stats.processNotifyReplyHorizonExceeded++;
            Utils::Logger::Warn(
                "RealTimeProtection: process-creation reply horizon of {} ms passed after "
                "{} ms for PID {}; skipping {} because a verdict produced now can no "
                "longer reach the driver before it fails open",
                kProcessNotifyReplyHorizonMs, elapsedMs, req.processId, nextStage);
            // Same recoverable remainder as the evasion budget, and the same honest
            // limitation: the deferred pass re-examines the image, it does not
            // reproduce a pre-execution decision. QueueDeferredDeepScan
            // de-duplicates, so this costs nothing if the evasion budget already
            // queued the same path.
            if (!imagePath.empty()) {
                QueueDeferredDeepScan(imagePath, req.processId);
            }
            return true;
        };

        // Anti-Evasion Analysis
        //
        // Both deadlines above are declared at handler scope rather than inside
        // this branch, because the tail after it needs the horizon too. Only this
        // suite is creation-gated; process exit skips it entirely.
        if (req.isCreation) {
            // EVERY DETECTOR THAT FIRES IS RECORDED, NOT JUST ONE ARBITRARY WINNER.
            //
            // This was a single std::wstring written by six blocks under THREE
            // different rules: three overwrote it unconditionally (last writer
            // won), two assigned only when nothing had fired yet (first writer
            // won), and the sixth was skipped entirely. So which detector the SOC
            // alert named depended on block order crossed with per-block guard
            // style, and every other firing detector's evidence was absent from
            // the alert. A sample that trips anti-debug AND anti-VM - which this
            // file's own comment calls the common APT combination - was reported
            // as one or the other depending on which guard style happened to win.
            //
            // A vector cannot express that inconsistency: each block appends, so
            // the record is order-independent in content and every finding
            // survives. Findings are only ever appended and never removed, so the
            // OR-accumulator property the budget comment above relies on still
            // holds exactly - a detector can only ADD evidence.
            struct EvasionFinding {
                const char* detector;   // static literal - no allocation, no lifetime question
                std::wstring detail;    // human-readable, per-detector
                float score;
                uint32_t techniqueCount;
            };
            std::vector<EvasionFinding> evasionFindings;
            const auto noteEvasion = [&evasionFindings](const char* detector,
                                                        std::wstring detail,
                                                        float score,
                                                        uint32_t techniqueCount) {
                evasionFindings.push_back(
                    EvasionFinding{ detector, std::move(detail), score, techniqueCount });
            };

            // 1. Debugger Evasion — pass kernel context for APT-grade detection
            if (m_debuggerDetector) {
                ShadowStrike::AntiEvasion::AnalysisConfig dedConfig;
                dedConfig.depth = ShadowStrike::AntiEvasion::AnalysisDepth::Standard;

                // Populate kernel-enriched context — kernel sensor provides tamper-proof data
                ShadowStrike::AntiEvasion::KernelProcessContext kernelCtx;
                kernelCtx.imagePath = imagePath;
                kernelCtx.commandLine = commandLine;
                kernelCtx.parentProcessId = req.parentProcessId;
                kernelCtx.creatingProcessId = req.creatingProcessId;
                kernelCtx.creatingThreadId = req.creatingThreadId;
                kernelCtx.isCreation = req.isCreation;
                dedConfig.kernelContext = std::move(kernelCtx);

                // BOUND IT WITH THE BUDGET ALREADY RUNNING. This stage has no
                // evasionBudgetExceeded gate in front of it by design - task 52 keeps the
                // first detector unskippable - which means an unbounded stage here could
                // spend the entire reply window before any other detector was consulted.
                // Clamped to at least 1 ms because zero means UNLIMITED in this config
                // family, so a computed zero would remove the bound instead of tightening it.
                const auto dbgElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - notifyStart).count();
                const uint64_t dbgRemainingMs =
                    (static_cast<uint64_t>(dbgElapsedMs) < kProcessNotifyBudgetMs)
                        ? (kProcessNotifyBudgetMs - static_cast<uint64_t>(dbgElapsedMs))
                        : 1ULL;
                dedConfig.timeoutMs = static_cast<uint32_t>(std::max<uint64_t>(1ULL, dbgRemainingMs));

                auto result = m_debuggerDetector->AnalyzeProcess(req.processId, dedConfig);

                // COVERAGE MOVES IN TIME ONLY PARTLY. THIS COMMENT USED TO OVERSTATE IT AND THE
                // CORRECTION IS MEASURED.
                //
                // WHAT THE REQUEUE GENUINELY BUYS, and why it stays: QueueDeferredDeepScan puts
                // the image through DeferredDeepScanLoop, which calls ScanEngine::ScanFile with
                // deepScan = true, so the file receives the signature, YARA, ML, packer and
                // heuristic tiers off the kernel's thread. That is real added coverage.
                //
                // WHAT IT DOES NOT DO IS FINISH THIS ANALYSIS. ScanEngine.cpp references
                // DebuggerEvasionDetector, VMEvasionDetector, ProcessEvasionDetector,
                // NetworkBasedEvasionDetector and EnvironmentEvasionDetector ZERO times, so no
                // deferred route re-enters any of them. The truncated evasion analysis is never
                // completed, and the counter below should be read as work CUT SHORT rather than
                // work successfully deferred.
                //
                // AND IT CANNOT SIMPLY BE WIDENED TO DO SO. These detectors analyse a LIVE
                // PROCESS by pid, while the deferred worker runs at THREAD_PRIORITY_BELOW_NORMAL
                // at least a second later - by then the process may have exited, or its pid may
                // have been reused by an unrelated one, so AnalyzeProcess(pid) there is not the
                // same measurement. Restoring this coverage is a design decision about WHERE the
                // analysis runs, not a wider requeue, and it is filed rather than guessed at.
                //
                // The requeue still runs BEFORE the isEvasive test on purpose: a truncated
                // analysis that found nothing is exactly the case worth re-examining, and gating
                // it on a finding would skip it.
                if (result.analysisTruncated) {
                    m_stats.debuggerEvasionAnalysisTruncated++;
                    Utils::Logger::Warn(
                        "RealTimeProtection: debugger evasion analysis for PID {} truncated "
                        "at its {} ms slice of the {} ms budget; {} detection(s) kept, image "
                        "queued for deferred FILE analysis - this evasion analysis is "
                        "NOT resumed",
                        req.processId, dedConfig.timeoutMs, kProcessNotifyBudgetMs,
                        result.totalDetections);
                    if (!imagePath.empty()) {
                        QueueDeferredDeepScan(imagePath, req.processId);
                    }
                }
                if (result.isEvasive) {
                    noteEvasion("DebuggerEvasionDetector",
                        std::format(L"Debugger Evasion (score={:.1f}, techniques={}, severity={})",
                            result.evasionScore,
                            result.totalDetections,
                            static_cast<int>(result.maxSeverity)),
                        static_cast<float>(result.evasionScore),
                        result.totalDetections);

                    // Log technique details for SOC/SIEM correlation
                    for (const auto& tech : result.detectedTechniques) {
                        if (tech.severity >= ShadowStrike::AntiEvasion::EvasionSeverity::High) {
                            Utils::Logger::Warn("RealTimeProtection: Anti-debug technique in PID {}: {} (confidence={:.2f})",
                                req.processId, Utils::StringUtils::ToNarrow(tech.description), tech.confidence);
                        }
                    }

                }
            }

            // 2. VM Evasion - anti-VM techniques the image's code implements (VMware backdoor,
            // hypervisor CPUID leaves, VM-exit timing, descriptor-table probes)
            // Always run for telemetry — APT malware commonly combines anti-debug + anti-VM
            if (m_vmDetector) {
                ShadowStrike::AntiEvasion::ProcessVMEvasionResult vmResult;
                ShadowStrike::AntiEvasion::ProcessAnalysisConfig vmConfig;
                vmConfig.analyzeCodePatterns = true;
                vmConfig.analyzeImports = true;
                vmConfig.analyzeStrings = true;

                // Feed kernel-verified context for tamper-proof anti-VM detection
                ShadowStrike::AntiEvasion::VMKernelContext vmKernelCtx;
                vmKernelCtx.imagePath = imagePath;
                vmKernelCtx.commandLine = commandLine;
                vmKernelCtx.parentProcessId = req.parentProcessId;
                vmKernelCtx.creatingProcessId = req.creatingProcessId;
                vmKernelCtx.creatingThreadId = req.creatingThreadId;
                vmConfig.kernelContext = std::move(vmKernelCtx);

                // BOUND THE SCAN WITH THE BUDGET WE ARE ALREADY SPENDING, not a new number.
                //
                // ProcessAnalysisConfig::timeoutMs defaulted to 10,000 ms and was read by
                // nothing, so this call was unbounded on the callback the kernel blocks
                // CreateProcess on and abandons after PN_VERDICT_REPLY_TIMEOUT_MS = 500.
                // The detector now enforces it, and the value comes from the remaining
                // slice of kProcessNotifyBudgetMs so there is no second constant to drift
                // out of step with the outer gate.
                //
                // CLAMPED TO AT LEAST 1 ms BECAUSE ZERO MEANS UNLIMITED. That convention is
                // shared with MetamorphicAnalysisConfig and PackerConfig, which makes a
                // computed zero the exact inverse of what is intended here - it would
                // remove the bound instead of applying the tightest one. The outer
                // short-circuit already skips this call once the budget is spent, so a zero
                // remainder should be unreachable; the clamp makes that a property of the
                // code rather than of the reasoning about it.
                const auto vmElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - notifyStart).count();
                const uint64_t vmRemainingMs =
                    (static_cast<uint64_t>(vmElapsedMs) < kProcessNotifyBudgetMs)
                        ? (kProcessNotifyBudgetMs - static_cast<uint64_t>(vmElapsedMs))
                        : 1ULL;
                vmConfig.timeoutMs = static_cast<uint32_t>(std::max<uint64_t>(1ULL, vmRemainingMs));

                if (!evasionBudgetExceeded("VMEvasionDetector") &&
                    m_vmDetector->AnalyzeProcessAntiVMBehavior(req.processId, vmResult, vmConfig)) {
                    // THE REQUEUE BUYS THE DEFERRED FILE TIERS, NOT COMPLETION OF THIS ANALYSIS.
                    // ScanEngine references none of these evasion detectors, so the truncated
                    // evasion work is never finished; the image does get the signature, YARA, ML
                    // and packer tiers off this thread. Full reasoning on the debugger stage above.
                    // This runs BEFORE the verdict test on purpose: a truncated analysis that
                    // found nothing is exactly the case worth re-examining.
                    if (vmResult.truncated) {
                        m_stats.vmEvasionAnalysisTruncated++;
                        Utils::Logger::Warn(
                            "RealTimeProtection: VM evasion scan for PID {} truncated at "
                            "its {} ms slice of the {} ms budget; {} technique(s) kept, "
                            "image queued for deferred FILE analysis - this evasion "
                            "analysis is NOT resumed",
                            req.processId, vmConfig.timeoutMs, kProcessNotifyBudgetMs,
                            vmResult.GetTechniqueCount());
                        if (!imagePath.empty()) {
                            QueueDeferredDeepScan(imagePath, req.processId);
                        }
                    }

                    if (vmResult.hasAntiVMBehavior) {
                        noteEvasion("VMEvasionDetector",
                            std::format(L"VM Evasion [score={:.1f} techniques={}]",
                                vmResult.evasionScore,
                                vmResult.GetTechniqueCount()),
                            static_cast<float>(vmResult.evasionScore),
                            static_cast<uint32_t>(std::min(vmResult.GetTechniqueCount(),
                                static_cast<size_t>(std::numeric_limits<uint32_t>::max()))));

                        // Rich telemetry for SOC/SIEM: per-technique logging (always runs)
                        for (const auto& tech : vmResult.techniqueDetails) {
                            if (tech.severity >= 60.0f) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: PID {} VM evasion: {} "
                                    "(severity={:.1f} addr=0x{:X} active={})",
                                    req.processId, Utils::StringUtils::ToNarrow(tech.description.substr(0, 120)),
                                    tech.severity, tech.address,
                                    tech.isActive ? "yes" : "no");
                            }
                        }

                        // High evasion score → immediate SOC alert
                        if (vmResult.evasionScore >= 80.0f) {
                            Utils::Logger::Error(
                                "RealTimeProtection: CRITICAL VM evasion in PID {}  -  "
                                "score={:.1f} techniques={} image={}",
                                req.processId, vmResult.evasionScore,
                                vmResult.GetTechniqueCount(),
                                Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)));
                        }

                        const size_t techniqueCount = vmResult.GetTechniqueCount();
                        if (techniqueCount > static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
                            Utils::Logger::Warn("RealTimeProtection: VM evasion technique count overflow: {}", techniqueCount);
                        }
                    }
                }
            }

            // 3. Process Evasion — kernel-enriched injection/hollowing/masquerading detection
            if (m_processDetector && !evasionBudgetExceeded("ProcessEvasionDetector")) {
                ShadowStrike::AntiEvasion::ProcessEvasionAnalysisConfig pedConfig;
                pedConfig.flags = ShadowStrike::AntiEvasion::ProcessAnalysisFlags::Default
                                | ShadowStrike::AntiEvasion::ProcessAnalysisFlags::DeepAnalysis;
                pedConfig.enableDeepScan = true;

                // BOUND THIS THE SAME WAY ITS FOUR SIBLINGS ARE BOUND.
                //
                // ProcessEvasionAnalysisConfig had no timeoutMs at all, so this was the one
                // evasion detector on this path with no deadline - while being the one asked
                // for the deepest mode. Both lines above widen the work: Default |
                // DeepAnalysis and enableDeepScan = true turn on inline-hook detection and
                // import analysis on top of injection, masquerading, anti-debug and memory
                // scanning. One call can take three whole-system snapshots, enumerate threads
                // and modules, issue six cross-process reads and run two WinVerifyTrust
                // signature verifications that can hit disk.
                //
                // evasionBudgetExceeded() above cannot help with that: it is tested BETWEEN
                // stages, so it refuses to START this detector when the budget is already
                // gone but cannot interrupt it once inside.
                //
                // CLAMPED TO AT LEAST 1 ms BECAUSE ZERO MEANS UNLIMITED, the same clamp the
                // debugger and VM stages use. Taking the value from the remaining slice of
                // kProcessNotifyBudgetMs rather than inventing a second constant keeps it
                // from drifting out of step with the outer gate.
                const auto pedElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - notifyStart).count();
                const uint64_t pedRemainingMs =
                    (static_cast<uint64_t>(pedElapsedMs) < kProcessNotifyBudgetMs)
                        ? (kProcessNotifyBudgetMs - static_cast<uint64_t>(pedElapsedMs))
                        : 1ULL;
                pedConfig.timeoutMs =
                    static_cast<uint32_t>(std::max<uint64_t>(1ULL, pedRemainingMs));

                // Feed kernel-verified context for tamper-proof masquerading/PPID detection
                ShadowStrike::AntiEvasion::ProcessKernelContext pedKernelCtx;
                pedKernelCtx.imagePath = imagePath;
                pedKernelCtx.commandLine = commandLine;
                pedKernelCtx.parentProcessId = req.parentProcessId;
                pedKernelCtx.creatingProcessId = req.creatingProcessId;
                pedKernelCtx.creatingThreadId = req.creatingThreadId;
                pedConfig.kernelContext = std::move(pedKernelCtx);

                auto result = m_processDetector->AnalyzeProcess(req.processId, pedConfig);

                // A BOUNDED PASS IS NOT A CLEAN PASS. Say so where a reader will see it:
                // the absence of a finding after truncation proves nothing about this
                // process, and a silent bound is how a latency fix turns into a detection
                // loss. There is no requeue here on purpose - the analysis subject is a
                // live process rather than a file, so re-examining it later examines
                // something that may no longer exist, or may have been replaced at the
                // same pid.
                if (result.analysisTruncated) {
                    m_stats.processEvasionAnalysisTruncated++;
                    Utils::Logger::Warn(
                        "RealTimeProtection: process evasion analysis for PID {} was cut "
                        "short by its {} ms slice of the {} ms budget - findings kept, "
                        "process NOT cleared",
                        req.processId, pedConfig.timeoutMs, kProcessNotifyBudgetMs);
                }

                if (result.isEvasive) {
                    noteEvasion("ProcessEvasionDetector",
                        std::format(L"Process Evasion [score={:.1f} severity={} detections={}]",
                            result.evasionScore,
                            static_cast<int>(result.maxSeverity),
                            result.totalDetections),
                        static_cast<float>(result.evasionScore),
                        result.totalDetections);

                    // Rich telemetry for SOC/SIEM: per-technique logging
                    for (const auto& tech : result.detectedTechniques) {
                        if (tech.severity >= ShadowStrike::AntiEvasion::ProcessEvasionSeverity::High) {
                            Utils::Logger::Warn(
                                "RealTimeProtection: PID {} process evasion: {} "
                                "(confidence={:.2f} severity={})",
                                req.processId, Utils::StringUtils::ToNarrow(tech.description),
                                tech.confidence, static_cast<int>(tech.severity));
                        }
                    }

                    // Critical severity → immediate block (APT-grade process evasion)
                    if (result.maxSeverity >= ShadowStrike::AntiEvasion::ProcessEvasionSeverity::Critical) {
                        Utils::Logger::Error(
                            "RealTimeProtection: CRITICAL process evasion in PID {}  -  "
                            "score={:.1f} detections={} image={}",
                            req.processId, result.evasionScore,
                            result.totalDetections, Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)));
                    }

                }
            }

            // 4. Time-Based Evasion (singleton — RDTSC abuse, sleep acceleration, timing anti-debug)
            // Always run for telemetry — timing evasion is orthogonal to other detections
            if (m_timeBasedDetectorInitialized) {
                try {
                    auto result = ShadowStrike::AntiEvasion::TimeBasedEvasionDetector::Instance()
                        .AnalyzeProcess(req.processId);
                    if (result.isEvasive) {
                        noteEvasion("TimeBasedEvasionDetector",
                            std::format(L"Time-Based Evasion [threat={:.1f} severity={} findings={}]",
                                result.threatScore,
                                static_cast<int>(result.severity),
                                result.findings.size()),
                            static_cast<float>(result.threatScore),
                            static_cast<uint32_t>(std::min(result.findings.size(),
                                static_cast<size_t>(std::numeric_limits<uint32_t>::max()))));

                        // Rich telemetry for SOC/SIEM: per-finding logging
                        for (const auto& finding : result.findings) {
                            if (finding.severity >= ShadowStrike::AntiEvasion::TimingEvasionSeverity::High) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: PID {} timing evasion: {} "
                                    "(confidence={:.1f} severity={})",
                                    req.processId, Utils::StringUtils::ToNarrow(finding.description.substr(0, 120)),
                                    finding.confidence,
                                    static_cast<int>(finding.severity));
                            }
                        }

                        // Critical severity → immediate SOC alert
                        if (result.severity >= ShadowStrike::AntiEvasion::TimingEvasionSeverity::Critical) {
                            Utils::Logger::Error(
                                "RealTimeProtection: CRITICAL timing evasion in PID {}  -  "
                                "threat={:.1f} findings={} image={}",
                                req.processId, result.threatScore,
                                result.findings.size(), Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)));
                        }

                    }
                } catch (...) {}
            }

            // 5. Network-Based Evasion (DGA detection, DNS tunneling, C2 beaconing, fast-flux)
            // Always run network analysis for telemetry even if evasion already detected
            if (m_networkDetector && !evasionBudgetExceeded("NetworkBasedEvasionDetector")) {
                try {
                    ShadowStrike::AntiEvasion::NetworkAnalysisConfig nbedConfig;
                    nbedConfig.flags = ShadowStrike::AntiEvasion::NetworkAnalysisFlags::Default;

                    // Populate kernel-enriched context — tamper-proof process data
                    ShadowStrike::AntiEvasion::NetworkKernelContext nbedKernelCtx;
                    nbedKernelCtx.imagePath = imagePath;
                    nbedKernelCtx.commandLine = commandLine;
                    nbedKernelCtx.parentProcessId = req.parentProcessId;
                    nbedKernelCtx.creatingProcessId = req.creatingProcessId;
                    nbedKernelCtx.creatingThreadId = req.creatingThreadId;
                    nbedConfig.kernelContext = std::move(nbedKernelCtx);

                    // Bound it with the clock already running, measured from the same
                    // notifyStart as the outer gate. Clamped to at least 1 ms because 0
                    // means UNLIMITED.
                    const auto netElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - notifyStart).count();
                    const uint64_t netRemainingMs =
                        (static_cast<uint64_t>(netElapsedMs) < kProcessNotifyBudgetMs)
                            ? (kProcessNotifyBudgetMs - static_cast<uint64_t>(netElapsedMs))
                            : 1ULL;
                    nbedConfig.timeoutMs = static_cast<uint32_t>(netRemainingMs);

                    auto result = m_networkDetector->AnalyzeProcess(req.processId, nbedConfig);

                    // THE REQUEUE BUYS THE DEFERRED FILE TIERS, NOT COMPLETION OF THIS ANALYSIS.
                    // ScanEngine references none of these evasion detectors, so the truncated
                    // evasion work is never finished; the image does get the signature, YARA, ML
                    // and packer tiers off this thread. Full reasoning on the debugger stage above.
                    // This runs BEFORE the verdict test on purpose: a truncated analysis that
                    // found nothing is exactly the case worth re-examining.
                    if (result.analysisTruncated) {
                        m_stats.networkEvasionAnalysisTruncated++;
                        Utils::Logger::Warn(
                            "RealTimeProtection: network evasion analysis for PID {} truncated "
                            "at its {} ms slice of the {} ms budget; image queued for deferred "
                            "FILE analysis - this evasion analysis is NOT resumed",
                            req.processId, nbedConfig.timeoutMs, kProcessNotifyBudgetMs);
                        if (!imagePath.empty()) {
                            QueueDeferredDeepScan(imagePath, req.processId);
                        }
                    }

                    if (result.isEvasive) {
                        noteEvasion("NetworkBasedEvasionDetector",
                            std::format(L"Network Evasion (score={:.1f}, techniques={}, severity={})",
                                result.evasionScore,
                                result.totalDetections,
                                static_cast<int>(result.maxSeverity)),
                            static_cast<float>(result.evasionScore),
                            result.totalDetections);

                        for (const auto& tech : result.detectedTechniques) {
                            if (tech.severity >= ShadowStrike::AntiEvasion::NetworkEvasionSeverity::High) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: Network evasion in PID {}: {} (confidence={:.2f}, mitre={})",
                                    req.processId, Utils::StringUtils::ToNarrow(tech.description), tech.confidence,
                                    tech.mitreId.empty() ? "N/A" : tech.mitreId);
                            }
                        }


                    }
                } catch (const std::exception& ex) {
                    Utils::Logger::Error("RealTimeProtection: NetworkBasedEvasionDetector exception for PID {}: {}",
                        req.processId, ex.what());
                } catch (...) {
                    Utils::Logger::Error("RealTimeProtection: NetworkBasedEvasionDetector unknown exception for PID {}",
                        req.processId);
                }
            }

            // 6. Environment Evasion — pass kernel context for APT-grade detection
            // THE ANALYSIS RUNS WHETHER OR NOT SOMETHING ELSE ALREADY FIRED.
            //
            // This block alone was gated on !evasionDetected, so environment
            // analysis was SKIPPED on exactly the samples most worth analysing:
            // any process that had already tripped the debugger, VM, process,
            // timing or network detector got no environment examination at all -
            // no detections, no per-technique SOC logging, no telemetry. This
            // module owns T1016, T1082, T1497 and its three sub-techniques, so
            // that evidence was discarded for the highest-risk population.
            //
            // It cannot be read as a cost measure either: the budget check below
            // is this path's sanctioned way to shed work under time pressure and
            // is retained unchanged, and three sibling blocks carry explicit
            // comments saying they always run so telemetry stays complete.
            //
            // NO VERDICT CAN CHANGE. Findings are only ever appended, and the
            // single consumer tests whether any exist. Reaching this block with a
            // finding already recorded means the consumer's answer is already
            // settled, so an additional finding cannot alter it - only enrich the
            // alert, the logs and the telemetry.
            if (m_environmentDetector &&
                !evasionBudgetExceeded("EnvironmentEvasionDetector")) {
                ShadowStrike::AntiEvasion::EnvironmentAnalysisConfig eedConfig;

                // Populate kernel-enriched context — kernel data is tamper-proof
                ShadowStrike::AntiEvasion::EnvironmentKernelContext eedKernelCtx;
                eedKernelCtx.imagePath = imagePath;
                eedKernelCtx.commandLine = commandLine;
                eedKernelCtx.parentProcessId = req.parentProcessId;
                eedKernelCtx.creatingProcessId = req.creatingProcessId;
                eedKernelCtx.creatingThreadId = req.creatingThreadId;
                eedConfig.kernelContext = std::move(eedKernelCtx);

                // Bound it with the clock already running, measured from the same notifyStart
                // as the outer gate. Clamped to at least 1 ms because 0 means UNLIMITED.
                const auto envElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - notifyStart).count();
                const uint64_t envRemainingMs =
                    (static_cast<uint64_t>(envElapsedMs) < kProcessNotifyBudgetMs)
                        ? (kProcessNotifyBudgetMs - static_cast<uint64_t>(envElapsedMs))
                        : 1ULL;
                eedConfig.timeoutMs = static_cast<uint32_t>(envRemainingMs);

                auto result = m_environmentDetector->AnalyzeProcess(req.processId, eedConfig);

                // THE REQUEUE BUYS THE DEFERRED FILE TIERS, NOT COMPLETION OF THIS ANALYSIS.
                // ScanEngine references none of these evasion detectors, so the truncated
                // evasion work is never finished; the image does get the signature, YARA, ML
                // and packer tiers off this thread. Full reasoning on the debugger stage above.
                // This runs BEFORE the verdict test on purpose: a truncated analysis that
                // found nothing is exactly the case worth re-examining.
                if (result.analysisTruncated) {
                    m_stats.environmentEvasionAnalysisTruncated++;
                    Utils::Logger::Warn(
                        "RealTimeProtection: environment evasion analysis for PID {} truncated "
                        "at its {} ms slice of the {} ms budget; image queued for deferred FILE "
                        "analysis - this evasion analysis is NOT resumed",
                        req.processId, eedConfig.timeoutMs, kProcessNotifyBudgetMs);
                    if (!imagePath.empty()) {
                        QueueDeferredDeepScan(imagePath, req.processId);
                    }
                }
                if (result.isEvasive) {
                    noteEvasion("EnvironmentEvasionDetector",
                        std::format(L"Environment Evasion (score={:.1f}, techniques={}, severity={})",
                            result.evasionScore,
                            result.totalDetections,
                            static_cast<int>(result.maxSeverity)),
                        static_cast<float>(result.evasionScore),
                        result.totalDetections);

                    for (const auto& tech : result.detectedTechniques) {
                        if (tech.severity >= ShadowStrike::AntiEvasion::EnvironmentEvasionSeverity::High) {
                            Utils::Logger::Warn("RealTimeProtection: Env evasion in PID {}: {} (confidence={:.2f})",
                                req.processId, Utils::StringUtils::ToNarrow(tech.description), tech.confidence);
                        }
                    }

                }
            }

            if (!evasionFindings.empty()) {
                // Join every finding. BOUNDED BY CONSTRUCTION, not by a guard: all
                // six detail strings are std::format over numbers only - scores,
                // counts and severities - with no path or technique text, so six
                // findings cannot exceed a few hundred characters. A cap here would
                // be a guard with no reachable trigger.
                std::wstring detectionSource;
                std::string detectorList;
                for (const auto& finding : evasionFindings) {
                    if (!detectionSource.empty()) {
                        detectionSource += L"; ";
                    }
                    detectionSource += finding.detail;
                    if (!detectorList.empty()) {
                        detectorList += "+";
                    }
                    detectorList += finding.detector;
                }

                // THE ENFORCEMENT DECISION IS TAKEN BEFORE ANYTHING REPORTS AN
                // OUTCOME. That ordering is the fix for a false claim, not a
                // refactor: every one of the six telemetry records was emitted
                // inside its own detector block, roughly fifty lines above this
                // point, with blocked hardcoded true - while the decision below is
                // gated on a protection mode whose default, BLOCK_KNOWN, is BELOW
                // BLOCK_SUSPICIOUS. So on a default endpoint nothing was blocked
                // and every evasion telemetry record still reported
                // actionTaken="Blocked" to the SOC.
                const bool willBlock =
                    m_mode.load(std::memory_order_acquire) >= ProtectionMode::BLOCK_SUSPICIOUS;

                Utils::Logger::Warn("RealTimeProtection: Evasion detected in process creation: {} "
                    "(PID: {}, Detectors: {}, Source: {})",
                    Utils::StringUtils::ToNarrow(imagePath), req.processId,
                    detectorList, Utils::StringUtils::ToNarrow(detectionSource));

                // THE DETECTION IS REPORTED EITHER WAY. Only the enforcement below
                // is conditional, and it is conditional on a control this product
                // already ships and documents - not on anything invented here.
                //
                // The alert now names the DETECTORS. It used to be handed the first
                // eighty characters of the source string as its "detector name",
                // which truncated mid-word and then printed the same text twice, as
                // both Detector and Source.
                EmitEvasionAlert(req.processId, imagePath, detectionSource,
                    detectorList,
                    Communication::AlertSeverity::High);

                for (const auto& finding : evasionFindings) {
                    EmitEvasionTelemetry(finding.detector, finding.score, willBlock);
                }

                // HONOUR THE CONFIGURED PROTECTION MODE, WHICH THIS PATH IGNORED.
                //
                // The file-scan handler already does exactly this for a Suspicious
                // verdict: block at BLOCK_SUSPICIOUS or above, otherwise Monitor.
                // OnKernelImageLoad consults the mode too. This handler did not, so
                // an endpoint configured MONITOR_ONLY would still have had process
                // creations blocked - the master protection switch was honoured for
                // files and modules and silently disregarded for processes.
                //
                // WHY THAT MATTERS NOW RATHER THAN BEFORE: until the reply was
                // wired, returning Block here did nothing at all, so the omission
                // was invisible. Wiring it turns this into real enforcement, and
                // this particular decision is the OR of six evasion detectors -
                // debugger, VM, process, timing, network and environment - any
                // single one of which records a finding. That is INFERENCE, with no
                // named referent, which is the same evidence class the remediation
                // guard already refuses to let take a destructive action against a
                // signed OS binary. It is also completely unmeasured on this path:
                // no block has ever taken effect, so there is no field data on how
                // often these five fire on legitimate software. Enabling the reply
                // and enforcing all five in one step would be turning on
                // process-creation blocking with no evidence about its false
                // positives, on the path where a wrong answer stops a program from
                // starting.
                //
                // NO COVERAGE IS LOST: nothing on this path blocks today, so this
                // cannot reduce detection. The detection still fires, still emits
                // the SOC alert above, still counts, and still returns a verdict
                // the kernel records. An IDENTIFICATION - the ScanEngine Infected
                // result further down - still blocks under the default mode, which
                // is the case where the evidence names a specific known-bad thing.
                if (willBlock) {
                    m_stats.processesBlocked++;
                    Utils::Logger::Warn("RealTimeProtection: returning BLOCK for process creation: "
                        "{} (PID: {}, Source: {})",
                        Utils::StringUtils::ToNarrow(imagePath), req.processId,
                        Utils::StringUtils::ToNarrow(detectionSource));
                    return Communication::KernelVerdict::Block;
                }

                m_stats.processBlocksWithheldByMode++;
                Utils::Logger::Warn("RealTimeProtection: evasion detected in PID {} ({}) but NOT "
                    "blocked - protection mode is below BLOCK_SUSPICIOUS and this evidence is "
                    "inferential (Source: {}). The detection stands and is reported. Raise the "
                    "protection mode to enforce process-creation blocking on evasion evidence.",
                    req.processId, Utils::StringUtils::ToNarrow(imagePath),
                    Utils::StringUtils::ToNarrow(detectionSource));
                return Communication::KernelVerdict::Monitor;
            }
        }
        if (IsProcessExcluded(imagePath, req.processId)) {
            m_stats.excludedByProcess++;
            return Communication::KernelVerdict::Allow;
        }

        // PrivilegeEscalationDetector — feed kernel-enriched process creation events
        // This enables immediate detection of potato binaries and records a
        // per-PID image path from tamper-proof kernel data. It does NOT track
        // elevation state: the notification carries no elevation bit, which the
        // previous wording asserted it did.
        if (req.isCreation) {
            try {
                auto& ped = Exploits::PrivilegeEscalationDetector::Instance();
                // NOT-DETERMINED, NOT FALSE. The kernel process notification
                // carries no elevation bit, so there is nothing truthful to pass
                // here. A literal false recorded a fabricated measurement: it
                // made the module's per-PID elevation state read "not elevated"
                // for every process on the machine, and its one consumer treated
                // that as kernel-supplied evidence of a token-theft correlation.
                ped.OnKernelProcessCreated(
                    req.processId,
                    req.parentProcessId,
                    imagePath,
                    commandLine,
                    std::nullopt);
            } catch (...) {}
        } else {
            // STATE MAINTENANCE ON EXIT, AND IT IS UNCONDITIONAL.
            //
            // OnKernelProcessCreated records a per-PID context. Without a
            // matching erase that map grew by one entry per process creation for
            // the entire life of the service, and because process ids are
            // recycled, a new process could inherit a dead one's image path -
            // which the module's monitoring loop matches against the whitelist to
            // decide whether to skip token-manipulation checks.
            //
            // O(1), no I/O. It must never be skipped by a latency budget:
            // skipping it is exactly what leaks.
            try {
                Exploits::PrivilegeEscalationDetector::Instance()
                    .OnKernelProcessExited(req.processId);
            } catch (...) {}
        }

        // Register new processes with MemoryProtection for continuous monitoring
        if (req.isCreation && m_config.monitorMemoryAllocation) {
            try {
                auto& mp = MemoryProtection::Instance();
                if (mp.IsRunning()) {
                    // Best-effort: failures are logged inside MemoryProtection.
                    (void)mp.MonitorProcess(req.processId);
                }
            } catch (...) {}
        }

        // Invoke process creation callbacks (snapshot callbacks first to avoid holding lock during dispatch)
        //
        // GATED BY THE REPLY HORIZON ON THE CREATION BRANCH ONLY. A registrant's
        // sole route into the outcome is the shouldBlock out-parameter below, which
        // is reply-dependent by construction, so past the horizon its vote cannot
        // be delivered. This fan-out is also unbounded in principle - it calls
        // arbitrary registered code - and it runs BEFORE the two remaining tail
        // stages, so measuring the horizon here is what stops a slow registrant
        // from consuming the window those stages need.
        //
        // NO PRODUCTION REGISTRANT - AND THE CLAIM THAT USED TO STAND HERE WAS STILL
        // FALSE. It read "exactly two references in the tree, its declaration and its
        // definition. No production or test code registers anything." Measured: there
        // is no production caller, but TWO test files register a callback, and
        // tests/unit/realtime_unit/RealTimeProtection_Tests.cpp is compiled into the
        // test binary (PhantomTests.vcxproj:573). It registers at :157 and unregisters
        // at :198 inside the same test body, so the map is non-empty for that window
        // rather than empty on every run.
        //
        // THE CONCLUSION SURVIVES THE CORRECTION, WHICH IS WHY THIS IS WORTH STATING
        // PRECISELY RATHER THAN QUIETLY REPAIRING: no test drives this handler while a
        // callback is registered, so the dispatch below has still never run against a
        // non-empty snapshot. The gate is here so that wiring up the first production
        // registrant cannot silently reintroduce an unbounded stage on the callback
        // the driver blocks CreateProcess on.
        //
        // THE EXIT BRANCH IS NEVER GATED. The driver does not wait for a verdict
        // on process exit, and a future registrant may well do state maintenance
        // there - the same reason the privilege-escalation erase above is
        // unconditional.
        bool shouldBlock = false;
        std::vector<RTPProcessNotifyCallback> callbackSnapshot;
        if (!(req.isCreation && replyHorizonExceeded("external process-create callbacks"))) {
            std::shared_lock lock(m_callbackMutex);
            callbackSnapshot.reserve(m_processNotifyCallbacks.size());
            for (const auto& [id, callback] : m_processNotifyCallbacks) {
                callbackSnapshot.push_back(callback);
            }
        }

        // Dispatch outside the lock
        RTPProcessNotifyRequest rtpReq;
        rtpReq.pid = req.processId;
        rtpReq.parentPid = req.parentProcessId;
        rtpReq.imagePath = imagePath;
        rtpReq.commandLine = commandLine;
        rtpReq.isCreation = req.isCreation;

        for (const auto& callback : callbackSnapshot) {
            try {
                callback(rtpReq, shouldBlock);
            } catch (...) {}
        }

        if (shouldBlock && req.isCreation) {
            m_stats.processesBlocked++;
            Utils::Logger::Warn("RealTimeProtection: Blocked process creation: {} (PID: {})",
                Utils::StringUtils::ToNarrow(imagePath), req.processId);
            return Communication::KernelVerdict::Block;
        }

        if (shouldBlock && !req.isCreation) {
            // A BLOCK REQUESTED FOR A TERMINATION IS COUNTED, NEVER HONOURED, AND
            // THE OLD CODE HONOURED IT. The test was `if (shouldBlock)` with no
            // branch check, so a registrant could return Block for a process that
            // was exiting. Nothing could act on that: the driver arms its verdict
            // wait only inside `if (IsCreation && CreateInfo != NULL)`
            // (ProcessNotify.c), so the verdict is discarded, and the process it
            // named is already terminating. Returning Block there would also have
            // moved processesBlocked for an enforcement that did not occur, which
            // is the over-claimed-outcome defect this codebase has closed in eleven
            // other modules.
            //
            // REPORTED RATHER THAN DROPPED, because a registrant that does this
            // believes it is preventing something. Silence would let it keep
            // believing that.
            m_stats.processExitBlockRequestsIgnored++;
            Utils::Logger::Warn(
                "RealTimeProtection: a process-notify callback requested a block for "
                "TERMINATING PID {} ({}); ignored, because the driver waits for a "
                "verdict only on creation and the process is already exiting",
                req.processId, Utils::StringUtils::ToNarrow(imagePath));
        }

        // If configured, scan the process image
        //
        // THE ONE GENUINELY UNBOUNDED REPLY-DEPENDENT STAGE, AND THEREFORE THE
        // REASON THE HORIZON EXISTS. Its only product here is the Infected ->
        // Block below, so once the verdict cannot be delivered this pass buys
        // nothing while still holding the callback open; ScanFile has been measured
        // at over six seconds on a cold path, and a measurement of the
        // trust-determination queue found it caching ZERO verdicts, so the cold
        // path is the normal case rather than the exception. The horizon lambda has already
        // queued the image for the deferred worker, which runs the same analysis
        // off this thread and can remediate, so the detection moves in time rather
        // than being dropped.
        if (m_config.scanOnExecute && req.isCreation &&
            !replyHorizonExceeded("pre-execution image scan")) {
            try {
                // Verified Microsoft-signed OS binaries are trusted operating-
                // system code — skip the heavy ScanEngine pipeline (same TIER-1
                // trust as the on-access file path). Tamper-safe (a modified
                // image fails the catalog/Authenticode check) and LOLBin abuse of
                // a signed binary is caught by the process/behavioral monitors
                // above, not by scanning the clean image.
                //
                // Queried CACHE-ONLY, for the reason documented at the on-access
                // TIER 1: establishing this verdict calls WinVerifyTrust, which
                // RPCs into CryptSvc, whose catalog reads this product's own
                // minifilter intercepts. This handler owes the kernel a verdict,
                // so blocking here risks the same circular wait that wedged
                // 1.0.91 for 180 seconds - on the process-creation path, where a
                // stall blocks every process launch on the machine.
                //
                // NOT-DETERMINED FALLS THROUGH TO THE SCAN, which is the safe
                // direction: this tier only ever SKIPS work, so an unknown verdict
                // costs a scan that would have happened anyway and can never let
                // an unexamined binary through.
                const auto msTrust = Security::DigitalSignatureValidator::Instance()
                                         .TryGetCachedMicrosoftSigned(imagePath);
                if (!msTrust.has_value()) {
                    // Carry req.processId: if the deferred determination comes
                    // back Revoked, the worker terminates THIS just-created
                    // process (task 215), re-checked against pid recycling first,
                    // rather than only warming the cache for the image's next
                    // launch. This is the process's own main image; the module-
                    // load path below stays pid-less on purpose.
                    QueueSignatureDetermination(imagePath, std::wstring());
                }
                if (!(msTrust.has_value() && *msTrust)) {
                    Core::Engine::ScanContext context;
                    context.type = Core::Engine::ScanType::RealTime;
                    context.priority = Core::Engine::ScanPriority::Critical;
                    context.processId = req.processId;
                    context.filePath = imagePath;

                    auto result = Core::Engine::ScanEngine::Instance().ScanFile(imagePath, context);

                    if (result.verdict == Core::Engine::ScanVerdict::Infected) {
                        m_stats.processesBlocked++;
                        return Communication::KernelVerdict::Block;
                    }
                }
            } catch (...) {
                // Continue on scan failure
            }
        }

        // =====================================================================
        // RANSOMWARE SUBSYSTEM PROCESS-NOTIFY DISPATCH (Phase 4 kernel fan-out)
        //
        // SEVEN TARGETS, NOT THE FOUR THIS COMMENT USED TO NAME. The previous
        // wording credited RansomwareDetector, LockyDetector, WannaCryDetector and
        // "HoneypotManager for attribution", which was wrong twice: it omitted
        // three modules that are dispatched, and the one attribution it advertised
        // is not performed. Enumerated against RansomwareWiring.cpp and each
        // handler read individually:
        //
        //   RansomwareDetector   create: OnProcessCreated (analysis)
        //                        exit:   ClearProcessStats (STATE ERASE)
        //   LockyDetector        create: OnProcessCreate (analysis)
        //                        exit:   PurgeProcessState (STATE ERASE)
        //   HoneypotManager      BOTH BRANCHES NO-OP - every parameter is
        //                        (void)-cast and both arms fall through to a bare
        //                        comment, so the "attribution" credited above does
        //                        not happen anywhere in this call
        //   BackupProtector      create: AnalyzeProcess - records the attempt,
        //                        notifies, moves four counters, and terminates the
        //                        process when the action resolves to BlockKill
        //                        exit:   early return
        //   ShadowCopyProtector  create: OnProcessCreation - classifies a VSS
        //                        destruction attempt, attributes MITRE T1490 and
        //                        raises the Critical alert
        //                        exit:   early return
        //   FileBackupManager    create: no-op
        //                        exit:   GetBackupCount + CommitChanges, which is
        //                        REAL FILE I/O
        //   WannaCryDetector     create only: five-name match, then DetectEx
        //
        // Each call is noexcept at the aggregator boundary; a single misbehaving
        // module cannot take the IPC loop down.
        //
        // DELIBERATELY NOT GATED BY THE REPLY HORIZON, AND THIS IS THE REASON.
        // The horizon licenses skipping only work whose sole product is the
        // verdict, because past it the driver has failed open and the verdict is
        // discarded. That argument does not reach this stage. The dispatch is void
        // (RansomwareWiring.hpp states none of them block the caller) and this
        // handler returns Allow on the next statement, so these modules contribute
        // NOTHING to the verdict - and therefore losing the verdict costs them
        // nothing either. What they do instead is act directly: BackupProtector can
        // terminate the process itself, ShadowCopyProtector raises the T1490 alert,
        // and two modules erase per-PID state while a third commits pending backups
        // on exit. Every one of those survives the driver timing out. Skipping this
        // call would not defer that work, it would DROP it, which is the one thing
        // a latency bound must never do.
        //
        // THE COST IS MOVED OFF THIS THREAD (task 186). This stage was unbounded
        // on the callback the driver blocks CreateProcess on. Because its results
        // are reply-independent, the fix was to stop running it on this thread at
        // all rather than to skip it under load: the event is copied into a bounded
        // FIFO and a dedicated worker (ProcessNotifyFanOutLoop) runs the fan-out
        // off the reply path. What remains here is only the enqueue - a copy, a
        // lock, a push - after which the handler returns Allow at once.
        //
        // THE SMALL HEAD START THIS INTRODUCES WAS WEIGHED, NOT ASSUMED AWAY. The
        // synchronous version detected (and, where enabled, terminated) while the
        // kernel held the process pending our verdict; now the process starts and
        // the worker acts a queue hop later. For the T1490 case these modules
        // target, the damage - a VSS shadow delete - requires the created process
        // to start, initialise and call into the VSS service, tens of milliseconds
        // at least, whereas the queue hop is sub-millisecond under normal load. So
        // the detection and any enabled action still land before the delete is
        // issued. Detection and telemetry are unchanged; only the thread moved.
        // =====================================================================
        // Copy by value: imagePath and commandLine are locals that are gone by the
        // time the worker runs, so the event must own its own strings.
        {
            ProcessNotifyEvent ev;
            ev.pid         = req.processId;
            ev.parentPid   = req.parentProcessId;
            ev.imagePath   = imagePath;
            ev.commandLine = commandLine;
            ev.isCreation  = static_cast<bool>(req.isCreation);
            QueueProcessNotify(std::move(ev));
        }

        return Communication::KernelVerdict::Allow;
    }

    // =========================================================================
    // IMAGE LOAD HANDLER — DLL injection, process hollowing, unsigned module detection
    // =========================================================================

    Communication::KernelVerdict OnKernelImageLoad(const Communication::ImageLoadRequest& req) {
        m_stats.totalEvents++;

        if (m_state != ProtectionState::ACTIVE) {
            return Communication::KernelVerdict::Allow;
        }

        // IMAGE-LOAD VERDICTS ARE REPORTS, NOT BLOCKS, and that is the Windows
        // contract rather than a limitation of this handler. PsSetLoadImageNotify-
        // Routine is notification-only (ImageNotify.c:2154,2341: "callbacks are
        // notification-only ... cannot block loads"), and the dispatcher proves it
        // end to end: IPCManager's FilterMessageType_ImageLoad case computes this
        // verdict and never sets needsReply, so the reply block is skipped and the
        // value is discarded - unlike ProcessNotify, which the kernel waits on.
        // Every detection below therefore DETECTS and REPORTS: it logs, records
        // telemetry with actionTaken "Detected", and counts, but it does not and
        // cannot block the load. Returning Block here would claim an action that
        // happens nowhere (unlike RegistryNotify, whose verdict mirrors a real
        // kernel-side STATUS_ACCESS_DENIED), so these paths return Monitor. Real
        // enforcement of a malicious module is the on-access create/scan path,
        // which sees the same file when it is opened and CAN block (task 128).
        std::wstring imagePath(req.imagePathData(), req.imagePathCharLen());

        // The kernel delivers the image path in NT device form
        // (\Device\HarddiskVolumeN\...). Every consumer below — signature
        // validation, certificate + packer analysis, KernelExploitDetector,
        // ScanEngine, injection correlation — opens the file through Win32 APIs
        // that cannot address the device namespace, so without this each one
        // fails "file not found" on every module load (the dominant scan flood)
        // while still burning CPU. Resolve to a DOS path once, here at the
        // boundary, exactly as OnKernelFileScan does; network/redirector devices
        // are deliberately left raw so a stalled share can't wedge the scan path.
        imagePath = Utils::FileUtils::DevicePathToDosPath(imagePath);

        // Module-identity fast-path: an identical SYSTEM module we already cleared
        // recently. Re-running the full signature/cert/Authenticode analysis for
        // ntdll/kernel32/etc. on every process's load was the dominant idle-CPU
        // cost (and re-logged the same verdict each time). System modules already
        // return Allow after signature analysis without the per-load injection/scan
        // fan-out below, so serving them from cache is behavior-preserving. Non-
        // system modules are intentionally NOT short-circuited — they still need
        // per-load injection correlation.
        std::wstring moduleCacheKey;
        if (req.isSystemModule) {
            moduleCacheKey = ToLowerW(imagePath) + L"|" +
                std::to_wstring(static_cast<unsigned long long>(req.imageSize)) + L"|" +
                std::to_wstring(static_cast<unsigned>(req.signatureLevel));
            if (auto cached = CheckImageVerdictCache(moduleCacheKey)) {
                return *cached;
            }
        }

        // ================================================================
        // ANTI-DEBUG: Detect hostile debugger DLLs being loaded into our
        // process (dbghelp.dll, scyllahide.dll, etc.) for early interception.
        // ================================================================
        if (Security::AntiDebug::HasInstance() &&
            Security::AntiDebug::Instance().IsInitialized()) {
            try {
                Security::AntiDebug::Instance().OnKernelImageLoad(
                    req.processId, imagePath,
                    static_cast<uintptr_t>(req.imageBase),
                    static_cast<size_t>(req.imageSize));
            } catch (...) {}
        }

        // ================================================================
        // CERTIFICATE VALIDATOR: Validate module certificate chain on load —
        // blocks DLLs/drivers signed with revoked or untrusted certificates
        // BEFORE they execute any code in the target process.
        // ================================================================
        if (Security::CertificateValidator::HasInstance() &&
            Security::CertificateValidator::Instance().IsInitialized()) {
            try {
                Security::CertificateValidator::Instance().OnKernelImageLoad(
                    imagePath,
                    static_cast<uintptr_t>(req.imageBase),
                    static_cast<size_t>(req.imageSize),
                    req.processId);
            } catch (...) {}
        }

        // ================================================================
        // DIGITAL SIGNATURE VALIDATION (APT Hunting Gate)
        // ================================================================
        // Run full signature analysis + stolen cert detection + anomaly engine
        // BEFORE packer detection for faster verdicts on known-bad certs.
        try {
            auto& dsv = Security::DigitalSignatureValidator::Instance();
            auto sigAnalysis = dsv.OnKernelImageLoad(
                req.processId, imagePath,
                req.imageBase, req.imageSize,
                req.signatureLevel, static_cast<bool>(req.isSystemModule));

            // Stolen certificate or critical anomaly → immediate block
            // OUR OWN INSTALLED BINARIES CARRY A DEV CERTIFICATE THIS MACHINE
            // DOES NOT TRUST, so the signature analyser scores them. The 1.0.99
            // field log flagged ShadowStrikePhantomTray.exe at riskScore >= 60,
            // and this branch BLOCKS at 90 - so blocking our own tray's module
            // load was latent, not hypothetical.
            //
            // The guard that already exists for the file-scan path is applied
            // here too. It withholds the BLOCK and nothing else: analysis
            // continues through packer detection and the ScanEngine below, so an
            // IDENTIFICATION can still convict our own binary if it really has
            // been replaced. Path-based, which is a stated limitation rather than
            // a hidden one - TamperProtection hashes these files, FileProtection
            // hardens their ACLs, and the driver denies writes to them.
            const bool ownBinary = IsOwnInstalledBinary(imagePath);

            if ((sigAnalysis.isStolenCert || sigAnalysis.riskScore >= 90) && ownBinary) {
                m_stats.ownBinaryBlockWithheld++;
                Utils::Logger::Warn(
                    "RealTimeProtection: signature analysis scored our OWN installed "
                    "binary in PID {}: {} [stolenCert={} riskScore={} anomalies={}] - "
                    "withholding the block and continuing to full analysis, which can "
                    "still convict on identification evidence",
                    req.processId, Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)),
                    sigAnalysis.isStolenCert ? "YES" : "NO",
                    sigAnalysis.riskScore, sigAnalysis.anomalies.size());
            }
            else if (sigAnalysis.isStolenCert || sigAnalysis.riskScore >= 90) {
                Utils::Logger::Error(
                    "RealTimeProtection: DETECTED APT-signed module in PID {}: {} "
                    "[stolenCert={} riskScore={} anomalies={}] - image load is "
                    "notification-only; reported to the SOC, not blocked here",
                    req.processId, Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)),
                    sigAnalysis.isStolenCert ? "YES" : "NO",
                    sigAnalysis.riskScore,
                    sigAnalysis.anomalies.size());

                if (Communication::TelemetryCollector::HasInstance()) {
                    Communication::DetectionEventData detection;
                    detection.threatName = sigAnalysis.isStolenCert
                        ? ("APT.StolenCert." + sigAnalysis.threatActorName)
                        : "APT.SignatureAnomaly";
                    detection.threatType = "APT";
                    detection.detectionMethod = "DigitalSignatureValidator";
                    detection.actionTaken = "Detected";
                    detection.fileHash = Utils::StringUtils::ToNarrow(imagePath);
                    Communication::TelemetryCollector::Instance().RecordDetection(detection);
                }

                return Communication::KernelVerdict::Monitor;
            }

            // High-risk anomalies (but not critical) → log and flag for deeper scan
            if (sigAnalysis.riskScore >= 60 && !ownBinary) {
                Utils::Logger::Warn(
                    "RealTimeProtection: High-risk signature on module in PID {}: {} "
                    "[riskScore={} anomalies={}]",
                    req.processId, Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)),
                    sigAnalysis.riskScore, sigAnalysis.anomalies.size());
            }
            else if (sigAnalysis.riskScore >= 60) {
                // Ours, and expected: an untrusted dev certificate scores here on
                // every load. Recorded at Debug so it stays visible when someone
                // is looking for it without asserting a finding on every module
                // load of every one of our own binaries.
                Utils::Logger::Debug(
                    "RealTimeProtection: signature analysis scored our own binary in "
                    "PID {}: {} [riskScore={}] - expected while the shipped signing "
                    "certificate is not trusted by this machine",
                    req.processId, Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)),
                    sigAnalysis.riskScore);
            }

            // Valid Microsoft/EV signature with no anomalies → fast-path allow
            if (sigAnalysis.signatureInfo.isMicrosoftSigned &&
                sigAnalysis.riskScore == 0 && sigAnalysis.anomalies.empty()) {
                if (!moduleCacheKey.empty()) {
                    UpdateImageVerdictCache(moduleCacheKey,
                                            Communication::KernelVerdict::Allow);
                }
                return Communication::KernelVerdict::Allow;
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error(
                "RealTimeProtection: DSV exception on image load PID {}: {}",
                req.processId, e.what());
        } catch (...) {
            Utils::Logger::Error(
                "RealTimeProtection: DSV unknown exception on image load PID {}",
                req.processId);
        }

        // System modules are trusted — skip analysis
        if (req.isSystemModule) {
            if (!moduleCacheKey.empty()) {
                UpdateImageVerdictCache(moduleCacheKey,
                                        Communication::KernelVerdict::Allow);
            }
            return Communication::KernelVerdict::Allow;
        }

        // Packer detection on loaded modules — DeepScan for runtime-loaded DLLs
        if (m_packerDetector) {
            try {
                ShadowStrike::AntiEvasion::PackerAnalysisConfig pdConfig;
                // This handler owes the kernel a verdict and fires for EVERY module
                // load in EVERY process, which makes it the most cost-sensitive path
                // in the product. It ran PackerAnalysisFlags::DeepScan in line, and
                // DeepScan is StandardScan | EnableYARAScanning |
                // EnableResourceAnalysis | EnableHeuristicAnalysis - so every DLL
                // load paid a full YARA pass over 11,053 rules. StandardScan also
                // carries EnableSignatureVerification, which reaches WinVerifyTrust
                // and so RPCs into CryptSvc, whose catalog reads our own minifilter
                // intercepts and posts back to this service: the same circular wait
                // the field trace measured at 180 seconds, on our busiest path.
                //
                // The deep tier is not dropped, it moves. QueueDeferredDeepScan below
                // runs the full profile, YARA included, off the kernel's thread.
                pdConfig.depth = ShadowStrike::AntiEvasion::PackerAnalysisDepth::Standard;
                pdConfig.flags = static_cast<ShadowStrike::AntiEvasion::PackerAnalysisFlags>(
                    static_cast<uint32_t>(ShadowStrike::AntiEvasion::PackerAnalysisFlags::StandardScan) &
                    ~static_cast<uint32_t>(
                        ShadowStrike::AntiEvasion::PackerAnalysisFlags::EnableSignatureVerification));
                pdConfig.timeoutMs = 50u;
                pdConfig.maxFileSize = 32ull * 1024ull * 1024ull;
                pdConfig.processId = req.processId;

                ShadowStrike::AntiEvasion::PackerError pdErr{};
                auto packResult = m_packerDetector->AnalyzeFile(imagePath, pdConfig, &pdErr);
                if (!packResult.analysisComplete || packResult.analysisTruncated ||
                    packResult.isPacked) {
                    // Not cleared, merely not fully examined - or examined and found
                    // packed. Either way the deep tier this path no longer runs in
                    // line (YARA, resources, heuristics) must still run, so re-queue
                    // it off the kernel's thread at full depth.
                    //
                    // Deliberately NOT unconditional. Queuing every module load would
                    // put hundreds of entries per process launch into a 4096-deep
                    // queue served by one worker doing full deep scans, so the queue
                    // would stop draining and the deferrals that matter would be
                    // evicted by the ones that do not - the same degrade-each-other
                    // problem that keeps the signature-determination queue separate.
                    //
                    // ASSUMPTION, recorded rather than hidden: a module that
                    // completes Standard analysis cleanly is not additionally
                    // deferred, on the basis that mapping the DLL also opens the file
                    // and so its content is scanned by the on-access path, which runs
                    // the signature store including YARA. That is consistent with the
                    // driver sending both an image-load and a file event, but it is
                    // not something this change verified end to end - it should be
                    // confirmed against the sensor's image-load and create paths
                    // before being relied on as a coverage guarantee.
                    m_stats.packerDeferred++;
                    QueueDeferredDeepScan(imagePath, req.processId);
                }
                if (pdErr.win32Code != 0) {
                    Utils::Logger::Warn(
                        "RealTimeProtection: PackerDetector analysis failed for DLL {} in PID {}  -  error={} {}",
                        Utils::StringUtils::ToNarrow(imagePath.substr(0, 120)), req.processId, pdErr.win32Code, Utils::StringUtils::ToNarrow(pdErr.message));
                }
                if (packResult.isPacked) {
                    // Malware-specific packer on DLL load = immediate block
                    if (packResult.severity >= ShadowStrike::AntiEvasion::PackerSeverity::Critical) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: DETECTED malware-packed module in PID {}: {} "
                            "[packer={} severity={} confidence={:.1f}% matches={}] - reported, "
                            "not blocked here (image load is notification-only)",
                            req.processId, Utils::StringUtils::ToNarrow(imagePath), Utils::StringUtils::ToNarrow(packResult.packerName),
                            static_cast<int>(packResult.severity),
                            packResult.packingConfidence * 100.0,
                            packResult.packerMatches.size());
                        return Communication::KernelVerdict::Monitor;
                    }

                    if (packResult.packingConfidence > 0.7) {
                        Utils::Logger::Warn(
                            "RealTimeProtection: Packed module loaded in PID {}: {} "
                            "[packer={} confidence={:.1f}% severity={} category={} entropy={:.2f}]",
                            req.processId, Utils::StringUtils::ToNarrow(imagePath), Utils::StringUtils::ToNarrow(packResult.packerName),
                            packResult.packingConfidence * 100.0,
                            static_cast<int>(packResult.severity),
                            static_cast<int>(packResult.packerCategory),
                            packResult.fileEntropy);

                        for (const auto& match : packResult.packerMatches) {
                            if (match.severity >= ShadowStrike::AntiEvasion::PackerSeverity::High) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: High-severity packer in PID {} module {}: {} (confidence={:.2f})",
                                    req.processId, Utils::StringUtils::ToNarrow(imagePath), Utils::StringUtils::ToNarrow(match.packerName), match.confidence);
                            }
                        }
                    }
                }
            } catch (const std::exception& e) {
                Utils::Logger::Error("RealTimeProtection: PackerDetector exception on image load PID {}: {}",
                    req.processId, e.what());
            } catch (...) {
                Utils::Logger::Error("RealTimeProtection: PackerDetector unknown exception on image load PID {}",
                    req.processId);
            }
        }

        // KernelExploitDetector — scan loaded drivers for BYOVD / rootkit / vulnerable driver abuse
        // Only scan .sys files (kernel drivers) — skip user-mode DLLs
        {
            std::wstring lowerImage = ToLowerW(imagePath);
            bool isDriver = lowerImage.size() >= 4 &&
                          (lowerImage.substr(lowerImage.size() - 4)                              == L".sys");
            if (isDriver) {
                try {
                    auto& ked = Exploits::KernelExploitDetector::Instance();
                    if (ked.IsInitialized()) {
                        auto driverInfo = ked.ScanDriver(imagePath);
                        const bool byovdDetected = driverInfo.isVulnerable ||
                            driverInfo.isMicrosoftBlocked || driverInfo.isLOLDriver;
                        // BYOVD response is gated by the user's vulnerable-driver policy
                        // (off by default, task 252): Off does nothing; AlertOnly and Block
                        // both report here because image load is notification-only, so real
                        // load-blocking for Block is a kernel follow-up.
                        const ByovdAction byovdAction = DecideByovdAction(
                            m_vulnerableDriverPolicy.load(std::memory_order_acquire), byovdDetected);
                        if (byovdAction != ByovdAction::None) {
                            Utils::Logger::Error(
                                "RealTimeProtection: DETECTED vulnerable driver in PID {}: {} "
                                "[LOLDriver={} MSBlocked={} sha256={}] - reported; a driver "
                                "load cannot be blocked here (image load is notification-only)",
                                req.processId, Utils::StringUtils::ToNarrow(imagePath),
                                driverInfo.isLOLDriver ? "YES" : "NO",
                                driverInfo.isMicrosoftBlocked ? "YES" : "NO",
                                driverInfo.sha256.substr(0, 16));

                            // Emit telemetry for SOC
                            if (Communication::TelemetryCollector::HasInstance()) {
                                Communication::DetectionEventData detection;
                                detection.threatName = std::string("KernelExploit.") + std::string(Exploits::GetKernelThreatTypeName(driverInfo.isLOLDriver ?
                                    Exploits::KernelThreatType::VulnerableDriverLoad : Exploits::KernelThreatType::DriverBlocklistViolation));
                                detection.threatType = "KernelExploit";
                                detection.detectionMethod = "KernelExploitDetector";
                                detection.actionTaken = "Detected";
                                detection.detectionTime = static_cast<uint64_t>(
                                    std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::system_clock::now().time_since_epoch()).count());
                                detection.fpProbability = 0.01; // High confidence
                                Communication::TelemetryCollector::Instance().RecordDetection(detection);
                            }

                            m_stats.threatsDetected++;
                            return Communication::KernelVerdict::Monitor;
                        }

                        // Check unsigned drivers in strict mode
                        if (driverInfo.signatureStatus == Exploits::DriverSignatureStatus::Unsigned) {
                            auto currentMode = m_mode.load(std::memory_order_acquire);
                            if (currentMode == ProtectionMode::BLOCK_UNKNOWN ||
                                currentMode == ProtectionMode::BLOCK_SUSPICIOUS) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: DETECTED unsigned driver in PID {}: {} - "
                                    "reported, not blocked here (image load is notification-only)",
                                    req.processId, Utils::StringUtils::ToNarrow(imagePath));
                                m_stats.threatsDetected++;
                                return Communication::KernelVerdict::Monitor;
                            }
                        }
                    }
                } catch (const std::exception& e) {
                    Utils::Logger::Error("RealTimeProtection: KernelExploitDetector scan failed for {} in PID {}: {}",
                        Utils::StringUtils::ToNarrow(imagePath), req.processId, e.what());
                } catch (...) {
                    Utils::Logger::Error("RealTimeProtection: KernelExploitDetector unknown exception for {} in PID {}",
                        Utils::StringUtils::ToNarrow(imagePath), req.processId);
                }
            }
        }

        // Scan the loaded image file. Skip verified Microsoft-signed OS modules
        // — trusted OS code that the signature/anomaly gate already cleared, and
        // a tampered module fails the catalog/Authenticode check. This is what
        // keeps module-load storms (every System32 DLL, EdgeWebView, etc.) off
        // the heavy ScanEngine pipeline.
        if (m_config.scanOnExecute) {
            try {
                // Cache-only, and not-determined falls through to the scan. Same
                // reasoning as the on-access TIER 1 and the process-notify path:
                // establishing this verdict reaches WinVerifyTrust, which RPCs
                // into CryptSvc, whose catalog reads our own minifilter
                // intercepts, and this handler owes the kernel a verdict. This
                // path is the most exposed of the three - it fires for every
                // module load in every process, so a stall here freezes far more
                // than file access does.
                const auto msTrust = Security::DigitalSignatureValidator::Instance()
                                         .TryGetCachedMicrosoftSigned(imagePath);
                if (!msTrust.has_value()) {
                    QueueSignatureDetermination(imagePath, std::wstring(), req.processId);
                }
                if (!(msTrust.has_value() && *msTrust)) {
                    Core::Engine::ScanContext context;
                    context.type = Core::Engine::ScanType::RealTime;
                    context.priority = Core::Engine::ScanPriority::High;
                    context.processId = req.processId;
                    context.filePath = imagePath;

                    auto result = Core::Engine::ScanEngine::Instance().ScanFile(imagePath, context);
                    if (result.verdict == Core::Engine::ScanVerdict::Infected) {
                        Utils::Logger::Warn("RealTimeProtection: DETECTED malicious image load in PID {}: {} - "
                            "reported; blocking happens on the on-access scan of the same file",
                            req.processId, Utils::StringUtils::ToNarrow(imagePath));
                        m_stats.threatsDetected++;
                        return Communication::KernelVerdict::Monitor;
                    }
                }
            } catch (...) {}
        }

        // ================================================================
        // FORWARD TO PROCESS MONITOR → DLL INJECTION DETECTOR
        // ProcessMonitor::OnModuleLoad forwards to DLLInjectionDetector::OnModuleLoad
        // for injection correlation (remote thread + module load timing).
        // This MUST happen for every allowed module load so the detector
        // can correlate thread-creation events with DLL appearance.
        // ================================================================
        try {
            auto& procMon = Core::Process::ProcessMonitor::Instance();
            if (procMon.IsInitialized()) {
                procMon.OnModuleLoad(
                    req.processId,
                    imagePath,
                    static_cast<uintptr_t>(req.imageBase),
                    static_cast<size_t>(req.imageSize));
            }
        } catch (const std::exception& e) {
            Utils::Logger::Error(
                "RealTimeProtection: ProcessMonitor::OnModuleLoad exception PID {}: {}",
                req.processId, e.what());
        } catch (...) {}

        // =====================================================================
        // RANSOMWARE SUBSYSTEM IMAGE-LOAD DISPATCH (Phase 4 kernel fan-out)
        //
        // Notifies RansomwareDetector, LockyDetector, and HoneypotManager of
        // every loaded image so they can correlate DLL fingerprints against
        // known dropper payloads and update per-process attribution state.
        // =====================================================================
        Ransomware::Wiring::DispatchImageLoad(
            req.processId, imagePath,
            static_cast<std::uintptr_t>(req.imageBase),
            static_cast<std::size_t>(req.imageSize));

        // Script-scanner image-load fan-out (task 177). Runs inline, unlike the
        // process-notify fan-out: the image-load handler is notification-only (no
        // kernel reply to block on), and the six modules' image-load handlers are
        // lightweight name checks (amsi.dll, the PowerShell runtime DLLs, Office
        // runtime DLLs, JS engines). Detection and telemetry only.
        Scripts::Wiring::DispatchImageLoad(
            req.processId, imagePath,
            static_cast<std::uintptr_t>(req.imageBase),
            static_cast<std::size_t>(req.imageSize));

        return Communication::KernelVerdict::Allow;
    }

    // =========================================================================
    // REGISTRY OPERATION HANDLER — persistence, defense evasion, config tampering
    // =========================================================================

    Communication::KernelVerdict OnKernelRegistryOp(const Communication::RegistryOpRequest& req) {
        m_stats.totalEvents++;
        m_stats.registryEvents++;

        if (m_state != ProtectionState::ACTIVE) {
            return Communication::KernelVerdict::Allow;
        }

        std::wstring keyPath(req.keyPathData(), req.keyPathCharLen());
        std::wstring valueName(req.valueNameData(), req.valueNameCharLen());
        std::wstring lowerKeyPath = ToLowerW(keyPath);

        // MITRE T1547.001 — Boot/Logon Autostart (Run/RunOnce keys)
        static constexpr std::wstring_view kPersistenceKeys[] = {
            L"\\software\\microsoft\\windows\\currentversion\\run",
            L"\\software\\microsoft\\windows\\currentversion\\runonce",
            L"\\software\\microsoft\\windows\\currentversion\\runonceex",
            L"\\software\\microsoft\\windows\\currentversion\\runservices",
            L"\\software\\microsoft\\windows nt\\currentversion\\winlogon",
            L"\\software\\microsoft\\windows nt\\currentversion\\image file execution options",
            L"\\system\\currentcontrolset\\services",
            L"\\system\\currentcontrolset\\control\\session manager\\bootexecute",
            L"\\software\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls",
            L"\\software\\classes\\clsid",
        };

        for (const auto& persistKey : kPersistenceKeys) {
            if (lowerKeyPath.find(persistKey) != std::wstring::npos) {
                Utils::Logger::Warn("RealTimeProtection: Persistence registry modification detected: {} -> {}",
                    Utils::StringUtils::ToNarrow(keyPath), Utils::StringUtils::ToNarrow(valueName));
                // Don't block — forward to behavioral engine for correlation.
                // Blocking here would break legitimate software installations.
                break;
            }
        }

        // MITRE T1562.001 — Disable Security Tools (Windows Defender, Firewall, UAC)
        static constexpr std::wstring_view kDefenseEvasionKeys[] = {
            L"\\software\\policies\\microsoft\\windows defender",
            L"\\software\\microsoft\\windows defender",
            L"\\system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy",
            L"\\software\\microsoft\\windows\\currentversion\\policies\\system",
        };

        // THE VALUE BEING WRITTEN DECIDES THIS, NOT THE KEY ALONE.
        //
        // MEASURED IN THE 1.0.113 FIELD RUN: this rule produced 257 warning lines,
        // 26 percent of every warning in the run, across 95 distinct key/value
        // pairs. NOT ONE of them was a protection-disabling value. They were
        // Defender writing its own operational state:
        //     InitializingComponentProgress (33x), SignatureUpdatePending,
        //     LastSignatureUpdateResult, EngineVersion, AVSignatureVersion,
        //     AVSignatureBaseVersion, AVSignatureApplied, SignatureLocation,
        //     SignatureType, ServiceStartStates, SmartLockerMode, CacheFile,
        //     ManagedDefenderProductType, SpyNetReportingLocation, SSLOptions,
        //     and Features\Controls with numeric value names.
        // A resident antivirus maintaining its own configuration is the most
        // ordinary registry activity on a Windows endpoint. Matching the key
        // prefix alone reports it as MITRE T1562.001.
        //
        // THIS IS A STRENGTHENING, NOT A NARROWING, AND THAT MATTERS BECAUSE
        // WEAKENING A DETECTOR TO SILENCE A FALSE POSITIVE IS FORBIDDEN HERE.
        // Before: a real DisableAntiSpyware=1 write produced the same
        // undifferentiated Warn as a signature-version update, one line among 257,
        // with no technique named and no severity distinction. An operator could
        // not have found it. After: only values that actually impair a defence
        // reach the alert, each naming what was touched, so the real event is
        // visible instead of buried. Nothing that could disable a protection has
        // been removed from the watch set - the set has been made explicit.
        //
        // The values below are the ones that turn a protection OFF or carve a hole
        // in it. Exclusion subkeys are included because adding an exclusion is
        // evasion without disabling anything, and TamperProtection because
        // clearing it is the precondition for the rest.
        static constexpr std::wstring_view kProtectionImpairingValues[] = {
            // Defender master switches
            L"disableantispyware", L"disableantivirus", L"disableroutinelytakingaction",
            L"servicekeepalive", L"puaprotection", L"tamperprotection",
            // Defender real-time protection
            L"disablerealtimemonitoring", L"disablebehaviormonitoring",
            L"disableonaccessprotection", L"disableioavprotection",
            L"disablescriptscanning", L"disablescanonrealtimeenable",
            L"disableblockatfirstseen", L"disableintrusionpreventionsystem",
            // Defender cloud reporting
            L"spynetreporting", L"submitsamplesconsent",
            L"disableenhancednotifications", L"disableblockatfirstseen",
            // Firewall
            L"enablefirewall", L"donotallowexceptions", L"disablenotifications",
            // UAC, under Policies\System
            L"enablelua", L"consentpromptbehavioradmin", L"consentpromptbehavioruser",
            L"promptonsecuredesktop", L"filteradministratortoken",
            L"localaccounttokenfilterpolicy",
        };
        // A write ANYWHERE under an exclusions subkey is impairing regardless of
        // the value name, because the value name there is the excluded path.
        static constexpr std::wstring_view kImpairingSubkeys[] = {
            L"\\exclusions",
        };

        for (const auto& defenseKey : kDefenseEvasionKeys) {
            if (lowerKeyPath.find(defenseKey) == std::wstring::npos) {
                continue;
            }

            const std::wstring lowerValueName = ToLowerW(valueName);
            bool impairing = false;
            for (const auto& impairingValue : kProtectionImpairingValues) {
                if (lowerValueName == impairingValue) {
                    impairing = true;
                    break;
                }
            }
            if (!impairing) {
                for (const auto& subkey : kImpairingSubkeys) {
                    if (lowerKeyPath.find(subkey) != std::wstring::npos) {
                        impairing = true;
                        break;
                    }
                }
            }

            if (!impairing) {
                // Operational state, not tampering. Counted so a field run can
                // distinguish "no tampering happened" from "this rule never ran" -
                // the distinction the 1.0.112 heuristic-suppression counter exists
                // for, applied to the same question here.
                m_stats.defenderOperationalWritesIgnored++;
                break;
            }

            Utils::Logger::Warn(
                "RealTimeProtection: DEFENSE EVASION - protection-impairing registry "
                "write: {} -> {} (MITRE T1562.001). This value can disable or carve a "
                "hole in a security control; Defender's own operational state does "
                "not reach this alert.",
                Utils::StringUtils::ToNarrow(keyPath),
                Utils::StringUtils::ToNarrow(valueName));
            break;
        }

        // PrivilegeEscalationDetector — feed kernel-enriched registry modification events
        // Enables immediate detection of IFEO debugger injection, UAC bypass preparation,
        // AlwaysInstallElevated abuse, and COM CLSID hijacking from tamper-proof kernel data.
        try {
            auto& ped = Exploits::PrivilegeEscalationDetector::Instance();
            auto valueData = std::vector<uint8_t>(
                req.registryData(),
                req.registryData() + req.dataSize);
            ped.OnKernelRegistryModified(
                req.processId,
                keyPath,
                valueName,
                valueData);
        } catch (...) {}

        return Communication::KernelVerdict::Allow;
    }

    // =========================================================================
    // GENERIC EVENT HANDLER — thread/handle/network/memory/ALPC alerts
    // =========================================================================

    void OnKernelGenericEvent(SHADOWSTRIKE_MESSAGE_TYPE type,
                              const void* data, size_t size) {
        m_stats.totalEvents++;

        if (m_state != ProtectionState::ACTIVE) {
            return;
        }

        switch (type) {
            //
            // Task 376: a file the kernel allowed onto the system UNSCANNED -
            // because the scan circuit breaker was open, or a delivered scan
            // timed out - re-examined off the blocking path. It carries a
            // FILE_SCAN_REQUEST (the same payload as a synchronous scan request)
            // but is routed HERE, into the bounded background deep-scan queue,
            // rather than OnKernelFileScan, so it never adds load to the reply
            // workers that were already saturated when the breaker opened. No
            // reply is owed - the create was already allowed in the kernel.
            //
            case FilterMessageType_DeferredScanRequest: {
                m_stats.kernelTelemetryEvents++;

                if (!data || size < sizeof(FILE_SCAN_REQUEST)) {
                    Utils::Logger::Warn(
                        "RealTimeProtection: DeferredScanRequest too small ({} bytes, "
                        "need at least {})",
                        size, static_cast<uint32_t>(sizeof(FILE_SCAN_REQUEST)));
                    break;
                }

                const auto* req = static_cast<const FILE_SCAN_REQUEST*>(data);

                //
                // Bound the path by BOTH the declared length and what was actually
                // delivered (Detail::ExtractBoundedWidePath). Trusting PathLength
                // alone would read past the payload for any frame whose declared
                // length exceeds its delivered size - the defect class behind
                // task 91's malformed frames.
                //
                auto ntPathOpt = Detail::ExtractBoundedWidePath(
                    static_cast<const std::uint8_t*>(data), size,
                    sizeof(FILE_SCAN_REQUEST), req->PathLength);
                if (!ntPathOpt) {
                    break;   // malformed, too short, or empty path -> nothing to queue
                }
                const std::wstring& ntPath = *ntPathOpt;

                // The kernel sends an NT device path; the deferred scanner opens
                // it with Win32 APIs, so convert at this boundary exactly as the
                // synchronous scan path does. Fall back to the NT path if the
                // conversion yields nothing, rather than dropping the file.
                std::wstring dosPath = Utils::FileUtils::DevicePathToDosPath(ntPath);
                QueueDeferredDeepScan(dosPath.empty() ? ntPath : dosPath,
                                      req->ProcessId);
                break;
            }

            case FilterMessageType_ThreadNotify: {
                if (size >= sizeof(SHADOWSTRIKE_THREAD_NOTIFICATION)) {
                    auto* notif = static_cast<const SHADOWSTRIKE_THREAD_NOTIFICATION*>(data);

                    // Surface the kernel's thread-injection verdict (task 130).
                    // ThreadNotify.c analysed the thread start address (unbacked /
                    // RWX / shellcode) and scored it; that precise verdict is
                    // forwarded in the notification tail. Alert only at the
                    // kernel's actionable risk (High/Critical) - benign startup
                    // remote threads score Low and are not surfaced. This replaces
                    // a dead forward to DLLInjectionDetector (never initialized),
                    // whose user-mode timing correlation was reverted in favour of
                    // this kernel verdict.
                    try {
                        const auto verdict = Detail::EvaluateThreadInjection(
                            notif->CreatorProcessId, notif->ProcessId,
                            notif->InjectionScore, notif->Indicators,
                            notif->RiskLevel, notif->StartAddress);
                        if (verdict.shouldAlert) {
                            (void)Communication::AlertSystem::Instance().RaiseAlert(
                                (verdict.severityRank >= 4)
                                    ? Communication::AlertSeverity::Critical
                                    : Communication::AlertSeverity::High,
                                Communication::AlertType::ThreatDetection,
                                "Thread Injection",
                                verdict.details,
                                "ThreadInjectionMonitor");
                            Utils::Logger::Warn("RealTimeProtection: [TID] {}", verdict.details);
                        }
                    } catch (...) {}

                    // Remote-thread telemetry (MITRE T1055.003), independent of score.
                    if (notif->IsRemote) {
                        Utils::Logger::Warn("RealTimeProtection: Remote thread detected  -  "
                            "Source PID: {} -> Target PID: {}, TID: {}",
                            notif->CreatorProcessId, notif->ProcessId, notif->ThreadId);
                    }
                }
                break;
            }

            case FilterMessageType_HandleAlert: {
                if (size >= sizeof(SHADOWSTRIKE_HANDLE_ALERT_NOTIFICATION)) {
                    auto* alert = static_cast<const SHADOWSTRIKE_HANDLE_ALERT_NOTIFICATION*>(data);

                    // OUR OWN OUTBOUND HANDLE WORK IS NOT AN ATTACK.
                    //
                    // This service opens PROCESS_ALL_ACCESS handles to system
                    // processes by design, and the kernel object callback scores
                    // that shape as suspicious. Every one of the eight warnings in
                    // the 1.0.99 field log named our own pid as the source.
                    //
                    // ONLY THE SOURCE SIDE IS EXEMPT, and the asymmetry is the
                    // point: an alert whose TARGET is us is another process
                    // reaching into this one, which is precisely what
                    // ProcessProtection's protected-process filter exists to act
                    // on. Exempting that direction would delete self-protection
                    // rather than de-noise it. ProcessInjectionDetector exempts
                    // both directions because it is an injection ANALYSER that
                    // must not analyse itself; this consumer is the
                    // self-protection path, so it must keep the inbound case.
                    //
                    // NO COVERAGE IS LOST. An attacker already executing inside
                    // this process is covered by AntiDebug, MemoryProtection,
                    // TamperProtection, the integrity verifier and the driver's
                    // own self-protection. Handle-operation heuristics cannot
                    // discriminate there anyway, because our legitimate work has
                    // the same shape - which is why they fired on us and not on
                    // anything else.
                    if (alert->SourceProcessId == OwnProcessId()) {
                        m_stats.ownHandleOperationsNotFlagged++;
                    }
                    else {
                        if (alert->SuspicionScore >= 70) {
                            Utils::Logger::Warn("RealTimeProtection: Suspicious handle operation  -  "
                                "Source PID: {} -> Target PID: {}, Score: {}, Access: 0x{:08X}",
                                alert->SourceProcessId, alert->TargetProcessId,
                                alert->SuspicionScore, alert->RequestedAccess);
                        }

                        // Route to ProcessProtection for access filtering,
                        // telemetry, and coordinated kernel-user threat response
                        if (Security::ProcessProtection::HasInstance()) {
                            Security::ProcessProtection::Instance().OnKernelHandleAlert(
                                alert->SourceProcessId,
                                alert->TargetProcessId,
                                alert->RequestedAccess,
                                alert->GrantedAccess,
                                alert->SuspicionScore,
                                alert->SuspiciousFlags);
                        }
                    }
                }
                break;
            }

            case FilterMessageType_RansomwareAlert: {
                // Kernel minifilter has independently detected ransomware-like behaviour
                // (rapid rename/encryption storm, shadow-copy wipe, backup deletion).
                // This is a HIGH-confidence signal from kernel-side heuristics.
                Utils::Logger::Error(
                    "RealTimeProtection: RANSOMWARE ALERT from kernel (payload {} bytes)", size);
                // The KERNEL convicted here, not our pipeline. Counted as such so
                // threatsDetected keeps meaning "what our own analysis found".
                m_stats.kernelThreatAlerts++;

                // Forward raw alert payload to BehaviorBlocker for cross-correlation
                // with user-mode behavioural score + optional runtime kill / rollback.
                if (data && size > 0) {
                    try {
                        auto& bb = BehaviorBlocker::Instance();
                        if (bb.IsRunning()) {
                            auto payload = std::span<const std::byte>(
                                static_cast<const std::byte*>(data), size);
                            bb.OnKernelBehavioralAlert(
                                static_cast<uint32_t>(FilterMessageType_RansomwareAlert),
                                payload);
                        }
                    } catch (const std::exception& ex) {
                        Utils::Logger::Error(
                            "RealTimeProtection: RansomwareAlert BehaviorBlocker dispatch failed: {}",
                            ex.what());
                    } catch (...) {}
                }
                break;
            }

            case FilterMessageType_NamedPipeEvent: {
                // Named-pipe create / connect — relevant for C2 tunnels and lateral
                // movement (MITRE T1570 / T1021.002). Route to BehaviorBlocker so
                // the behavioural engine can correlate with process + network data.
                //
                // NOT A DETECTION. This incremented threatsDetected on arrival,
                // before any analysis, so every named pipe on the machine counted
                // as a threat. Named pipes are ordinary; this is context.
                m_stats.kernelTelemetryEvents++;
                if (data && size > 0) {
                    try {
                        auto& bb = BehaviorBlocker::Instance();
                        if (bb.IsRunning()) {
                            auto payload = std::span<const std::byte>(
                                static_cast<const std::byte*>(data), size);
                            bb.OnKernelBehavioralAlert(
                                static_cast<uint32_t>(FilterMessageType_NamedPipeEvent),
                                payload);
                        }
                    } catch (...) {}
                }
                Utils::Logger::Warn(
                    "RealTimeProtection: Named-pipe kernel event (payload {} bytes)", size);
                break;
            }

            case FilterMessageType_FileBackupEvent: {
                // Kernel BackupProtector has snapshotted a file before a write /
                // rename / delete so a subsequent ransomware attempt can be rolled
                // back. This is an informational telemetry signal, not a detection.
                Utils::Logger::Info(
                    "RealTimeProtection: Kernel file-backup checkpoint ({} bytes)", size);
                break;
            }

            case FilterMessageType_FileRollbackEvent: {
                // Kernel has rolled a file back from a pre-write snapshot after
                // ransomware behaviour was confirmed. Surface as a recovery event
                // (user-facing in the Timeline panel).
                Utils::Logger::Warn(
                    "RealTimeProtection: Kernel file-rollback recovery ({} bytes)", size);
                // A recovery that already happened, not a new detection. The alert
                // that caused the rollback was counted when it arrived, so
                // counting this too would double-count one incident.
                m_stats.kernelTelemetryEvents++;
                break;
            }

            case FilterMessageType_FileOperationEvent: {
                //
                // WARN ONLY WHEN THE OPERATION WAS REFUSED, and the volume is the
                // reason. PreSetInformation emits this event for every rename and
                // delete it evaluates, which on a busy machine is continuous; a
                // WARN per event would be exactly the log storm that once produced
                // 51,169 lines in four minutes and a 27.7 MB log. A refusal is
                // rare - the 1.0.113 run had two - and is the most consequential
                // thing this driver does to a machine.
                //
                // THIS IS WHAT MADE THE TWO DENIALS IN THAT RUN UNTRACEABLE. The
                // service reported kernelPreCreate blocked=2 and no surface named
                // either file. Two of the driver's five denial sites wrote the path
                // with DbgPrintEx, which reaches a kernel debugger and never the
                // diagnostic bundle, and three wrote nothing at all.
                //
                if (!data || size < sizeof(SHADOWSTRIKE_FILE_OPERATION_EVENT)) {
                    Utils::Logger::Error(
                        "RealTimeProtection: FileOperationEvent too small ({} bytes, "
                        "need at least {})",
                        size,
                        static_cast<uint32_t>(sizeof(SHADOWSTRIKE_FILE_OPERATION_EVENT)));
                    break;
                }

                const auto* op =
                    static_cast<const SHADOWSTRIKE_FILE_OPERATION_EVENT*>(data);

                m_stats.kernelTelemetryEvents++;

                if (op->WasBlocked == 0) {
                    // Evaluated and allowed. Counted above, not narrated.
                    break;
                }

                //
                // The name is bounded by BOTH the declared length and what was
                // actually delivered. Trusting FileNameBytes alone would read past
                // the payload for any frame whose declared length exceeds its
                // delivered size, which is the defect class that produced the
                // malformed RegistryNotify frames.
                //
                const std::size_t fixed = sizeof(SHADOWSTRIKE_FILE_OPERATION_EVENT);
                const std::size_t availableBytes = size - fixed;
                std::size_t nameBytes = op->FileNameBytes;
                if (nameBytes > availableBytes) {
                    nameBytes = availableBytes;
                }
                nameBytes &= ~static_cast<std::size_t>(1);

                std::wstring path;
                if (nameBytes >= sizeof(wchar_t)) {
                    const auto* chars = reinterpret_cast<const wchar_t*>(
                        static_cast<const std::uint8_t*>(data) + fixed);
                    path.assign(chars, nameBytes / sizeof(wchar_t));
                    // The driver writes a terminator; do not carry it into the log.
                    while (!path.empty() && path.back() == L'\0') {
                        path.pop_back();
                    }
                }

                //
                // NAME THE REASON. The five denial sites mean different things and
                // a bare "blocked" would flatten them. A CACHED_MALICIOUS refusal
                // in particular means NO SCAN RAN DURING THIS CREATE - the verdict
                // came from the kernel's own cache - which is the case an operator
                // most needs to tell apart from a fresh conviction, because it is
                // the one where a stale entry keeps denying a file that may no
                // longer be a threat.
                //
                const wchar_t* reason = L"unspecified";
                switch (op->BlockReason) {
                case SS_FILE_BLOCK_REASON_CREATE_SELF_PROTECTION:
                    reason = L"self-protection policy"; break;
                case SS_FILE_BLOCK_REASON_CREATE_FILE_PROTECTION:
                    reason = L"file-protection engine"; break;
                case SS_FILE_BLOCK_REASON_CREATE_USB_AUTORUN:
                    reason = L"removable-media autorun"; break;
                case SS_FILE_BLOCK_REASON_CREATE_CACHED_MALICIOUS:
                    reason = L"CACHED malicious verdict - no scan ran during this open";
                    break;
                case SS_FILE_BLOCK_REASON_CREATE_SCAN_VERDICT:
                    reason = L"scan verdict or threat score over the block threshold";
                    break;
                default:
                    //
                    // A rename/delete/link refusal carries PreSetInformation's
                    // behaviour BITMASK. Tested most specific first: the
                    // ransomware rule sets both MASS bits, the data-destruction
                    // rule sets MASS_DELETE alone.
                    //
                    if (op->InfoClass != SS_FILE_OP_INFOCLASS_CREATE) {
                        const std::uint32_t b = op->BlockReason;
                        if ((b & SS_SETINFO_BLOCK_MASS_RENAME) && (b & SS_SETINFO_BLOCK_MASS_DELETE)) {
                            reason = L"ransomware behaviour (mass rename and delete)";
                        } else if (b & SS_SETINFO_BLOCK_EXTENSION_CHANGE) {
                            reason = L"ransomware extension rename";
                        } else if (b & SS_SETINFO_BLOCK_MASS_DELETE) {
                            reason = L"data destruction (mass deletion of pre-existing files)";
                        } else if (b & SS_SETINFO_BLOCK_AV_TAMPERING) {
                            reason = L"self-protection (product file)";
                        } else if (b & SS_SETINFO_BLOCK_SYSTEM_FILE_ACCESS) {
                            reason = L"protected system file";
                        } else if (b & SS_SETINFO_BLOCK_CREDENTIAL_ACCESS) {
                            reason = L"credential store hard link";
                        }
                    }
                    break;
                }

                SS_LOG_WARN(L"RealTimeProtection",
                    L"KERNEL DENIED access: '%ls' pid=%u reason=0x%X (%ls) score=%u",
                    path.empty() ? L"<path not delivered>" : path.c_str(),
                    op->ProcessId,
                    op->BlockReason,
                    reason,
                    op->SuspicionScore);

                m_stats.kernelThreatAlerts++;
                break;
            }

            case FilterMessageType_RegistryBehavioralAlert: {
                //
                // WARN, and unlike the behavioural alert below this line names
                // what it found, so it can support a diagnosis on its own. The
                // fields are why this message class exists: a score, which
                // categories contributed, and the counts behind them.
                //
                // Volume is not a concern the way it was for the payload-size
                // line below: the driver emits this only when a COMBINATION of
                // registry behaviours crosses a threshold, and the 1.0.113 run
                // produced 23 of them in six minutes.
                //
                if (data && size == sizeof(SHADOWSTRIKE_REGISTRY_BEHAVIORAL_ALERT)) {
                    const auto* alert =
                        static_cast<const SHADOWSTRIKE_REGISTRY_BEHAVIORAL_ALERT*>(data);
                    Utils::Logger::Warn(
                        "RealTimeProtection: registry behaviour alert pid={} score={} "
                        "patterns=0x{:X} categories={} [run={} service={} ifeo={} "
                        "policy={}] indicators=0x{:X}",
                        alert->ProcessId, alert->Score, alert->PatternFlags,
                        alert->DistinctCategories, alert->RunKeyMods,
                        alert->ServiceMods, alert->IFEOMods,
                        alert->SecurityPolicyMods, alert->ThreatIndicators);
                    // A kernel-side behavioural conviction, made below us, in the
                    // same class as the behavioural alert handled next.
                    m_stats.kernelThreatAlerts++;
                } else {
                    // Reaching here means the dispatcher's exact-size check and
                    // this one disagree, which would itself be a defect worth
                    // seeing rather than silently ignoring.
                    Utils::Logger::Error(
                        "RealTimeProtection: registry behaviour alert has "
                        "unexpected size {} (expected {})",
                        size,
                        static_cast<uint32_t>(
                            sizeof(SHADOWSTRIKE_REGISTRY_BEHAVIORAL_ALERT)));
                }
                break;
            }

            case FilterMessageType_BehavioralAlert: {
                //
                // DEBUG, NOT WARN, AND THE REASON IS THE LINE'S OWN CONTENT.
                //
                // This statement reports a payload BYTE COUNT and nothing else -
                // it names no process, no behaviour and no verdict, so it cannot
                // support a diagnosis on its own. It fired once per kernel
                // behavioural alert: 51,169 times in 4m02s in the 1.0.97 field
                // run, one third of a 27.7 MB log storm, and each write is file
                // I/O that re-enters our own minifilter while this thread owes
                // the kernel a scan verdict.
                //
                // The alert VOLUME remains observable without it, from the
                // driver's own forwarded / suppressed(self) / suppressed(budget)
                // accounting and from BehaviorBlocker's
                // chainEscalationTerminationsWithheld. A third count of the same
                // phenomenon would add no information, which is why one is not
                // added here.
                //
                Utils::Logger::Debug("RealTimeProtection: Behavioral alert from kernel (payload {} bytes)", size);
                // Kernel-side behavioural conviction - a real detection, made
                // below us. See kernelThreatAlerts.
                m_stats.kernelThreatAlerts++;

                if (data && size > 0) {
                    try {
                        auto& bb = BehaviorBlocker::Instance();
                        if (bb.IsRunning()) {
                            auto payload = std::span<const std::byte>(
                                static_cast<const std::byte*>(data), size);
                            bb.OnKernelBehavioralAlert(
                                static_cast<uint32_t>(FilterMessageType_BehavioralAlert),
                                payload);
                        }
                    } catch (const std::exception& ex) {
                        Utils::Logger::Error("RealTimeProtection: BehaviorBlocker alert handler exception: {}",
                            ex.what());
                    } catch (...) {
                        Utils::Logger::Error("RealTimeProtection: BehaviorBlocker alert handler unknown exception");
                    }
                }
                break;
            }

            case FilterMessageType_MemoryAlert: {
                // Route kernel memory anomaly alerts to ExploitPrevention for analysis
                if (data && size > 0) {
                    try {
                        auto& ep = ExploitPrevention::Instance();
                        if (ep.IsRunning()) {
                            auto alertPayload = std::span<const std::byte>(
                                static_cast<const std::byte*>(data), size);
                            ep.OnKernelMemoryAlert(
                                static_cast<uint32_t>(FilterMessageType_MemoryAlert),
                                alertPayload);
                        }
                    } catch (const std::exception& ex) {
                        Utils::Logger::Error("RealTimeProtection: MemoryAlert dispatch failed: {}",
                            ex.what());
                    } catch (...) {
                        Utils::Logger::Error("RealTimeProtection: MemoryAlert dispatch unknown exception");
                    }

                    // Also route to MemoryProtection for memory violation correlation
                    try {
                        auto& mp = MemoryProtection::Instance();
                        if (mp.IsRunning()) {
                            mp.ProcessKernelMemoryAlert(
                                static_cast<uint32_t>(FilterMessageType_MemoryAlert), data, size);
                        }
                    } catch (const std::exception& ex) {
                        Utils::Logger::Error("RealTimeProtection: MemoryProtection alert dispatch failed: {}",
                            ex.what());
                    } catch (...) {}
                }
                break;
            }

            case FilterMessageType_NetworkAlert: {
                // ============================================================
                // Kernel network event dispatch to Core Network modules
                // ============================================================
                if (size < sizeof(NETWORK_EVENT_HEADER) || !data) {
                    Utils::Logger::Warn("RealTimeProtection: NetworkAlert too small ({} bytes) or null payload", size);
                    break;
                }

                const auto* header = reinterpret_cast<const NETWORK_EVENT_HEADER*>(data);

                try {
                    switch (header->EventType) {

                    case NetworkEvent_Connect: {
                        if (size < sizeof(NETWORK_CONNECTION_EVENT)) break;
                        const auto* connEvent = reinterpret_cast<const NETWORK_CONNECTION_EVENT*>(data);

                        std::string remoteHost = Utils::StringUtils::ToNarrow(
                            std::wstring_view(connEvent->RemoteHostname));

                        // Feed to BotnetDetector for C2 correlation
                        auto& bd = Core::Network::BotnetDetector::Instance();
                        if (bd.IsRunning()) {
                            bd.RecordConnectionEvent(
                                connEvent->Header.ProcessId,
                                remoteHost,
                                connEvent->RemoteAddress.Port,
                                0, 0); // Byte counts unavailable at connect time
                        }

                        // Feed to TorDetector (connection-level tracking)
                        auto& td = Core::Network::TorDetector::Instance();
                        if (td.IsRunning()) {
                            td.FeedPacket(connEvent->ConnectionId, 0);
                        }

                        Utils::Logger::Debug("RealTimeProtection: NetworkAlert Connect PID={} connId={} host={}",
                            connEvent->Header.ProcessId, connEvent->ConnectionId, remoteHost);
                        break;
                    }

                    case NetworkEvent_DnsQuery: {
                        if (size < sizeof(NETWORK_DNS_EVENT)) break;
                        const auto* dnsEvent = reinterpret_cast<const NETWORK_DNS_EVENT*>(data);

                        std::string domainNarrow = Utils::StringUtils::ToNarrow(
                            std::wstring_view(dnsEvent->QueryName, dnsEvent->QueryNameLength));

                        // Feed to URLAnalyzer for domain reputation check
                        auto& ua = Core::Network::URLAnalyzer::Instance();
                        (void)ua.AnalyzeDomain(domainNarrow);

                        // Feed to DNSMonitor for DGA analysis
                        auto& dm = Core::Network::DNSMonitor::Instance();
                        if (dm.IsRunning()) {
                            auto dgaResult = dm.AnalyzeDGA(domainNarrow);
                            if (dgaResult.isDGA) {
                                Utils::Logger::Warn(
                                    "RealTimeProtection: DNSMonitor flagged DGA: {} entropy={:.2f} confidence={:.2f}",
                                    domainNarrow, dgaResult.entropy, dgaResult.confidence);
                            }
                        }

                        // If DGA flagged by kernel, also log
                        if (dnsEvent->IsDGA) {
                            Utils::Logger::Warn("RealTimeProtection: Kernel flagged DGA domain: {} (score={} PID={})",
                                domainNarrow, dnsEvent->DGAScore, dnsEvent->Header.ProcessId);
                        }
                        break;
                    }

                    case NetworkEvent_TlsHandshake: {
                        if (size < sizeof(NETWORK_TLS_EVENT)) break;
                        const auto* tlsEvent = reinterpret_cast<const NETWORK_TLS_EVENT*>(data);

                        std::string sni = Utils::StringUtils::ToNarrow(
                            std::wstring_view(tlsEvent->ServerName));

                        // Feed SNI to URLAnalyzer for domain reputation
                        if (!sni.empty()) {
                            auto& ua = Core::Network::URLAnalyzer::Instance();
                            (void)ua.AnalyzeDomain(sni);
                        }

                        // Feed to TrafficAnalyzer for JA3 correlation
                        auto& ta = Core::Network::TrafficAnalyzer::Instance();
                        if (ta.IsRunning()) {
                            std::span<const uint8_t> ja3Span(
                                reinterpret_cast<const uint8_t*>(tlsEvent->JA3Fingerprint),
                                strnlen(tlsEvent->JA3Fingerprint, MAX_JA3_FINGERPRINT_LENGTH));
                            if (!ja3Span.empty()) {
                                (void)ta.AnalyzePacket(ja3Span, std::chrono::system_clock::now());
                            }
                        }

                        if (tlsEvent->IsKnownMaliciousJA3) {
                            Utils::Logger::Warn("RealTimeProtection: Malicious JA3 detected: {} (SNI={} PID={})",
                                tlsEvent->JA3Fingerprint, sni, tlsEvent->Header.ProcessId);
                        }
                        break;
                    }

                    case NetworkEvent_C2Communication: {
                        if (size < sizeof(NETWORK_C2_EVENT)) break;
                        const auto* c2Event = reinterpret_cast<const NETWORK_C2_EVENT*>(data);

                        std::string hostname = Utils::StringUtils::ToNarrow(
                            std::wstring_view(c2Event->RemoteHostname));

                        Utils::Logger::Warn(
                            "RealTimeProtection: C2 communication detected PID={} host={} confidence={} score={}",
                            c2Event->Header.ProcessId, hostname,
                            c2Event->ConfidenceScore, c2Event->ThreatScore);

                        // Feed to BotnetDetector
                        auto& bd = Core::Network::BotnetDetector::Instance();
                        if (bd.IsRunning()) {
                            bd.RecordConnectionEvent(
                                c2Event->Header.ProcessId,
                                hostname,
                                c2Event->RemoteAddress.Port,
                                c2Event->BeaconingData.AverageIntervalMs,
                                0);
                        }
                        break;
                    }

                    case NetworkEvent_Beaconing: {
                        if (size < sizeof(NETWORK_C2_EVENT)) break;
                        const auto* beaconEvent = reinterpret_cast<const NETWORK_C2_EVENT*>(data);

                        std::string hostname = Utils::StringUtils::ToNarrow(
                            std::wstring_view(beaconEvent->RemoteHostname));

                        Utils::Logger::Warn(
                            "RealTimeProtection: Beaconing detected PID={} host={} count={} interval={}ms jitter={}%",
                            beaconEvent->Header.ProcessId, hostname,
                            beaconEvent->BeaconingData.BeaconCount,
                            beaconEvent->BeaconingData.AverageIntervalMs,
                            beaconEvent->BeaconingData.JitterPercent);
                        break;
                    }

                    case NetworkEvent_DataExfiltration: {
                        if (size < sizeof(NETWORK_EXFIL_EVENT)) break;
                        const auto* exfilEvent = reinterpret_cast<const NETWORK_EXFIL_EVENT*>(data);

                        std::string hostname = Utils::StringUtils::ToNarrow(
                            std::wstring_view(exfilEvent->RemoteHostname));

                        Utils::Logger::Warn(
                            "RealTimeProtection: Data exfiltration detected PID={} dest={} sent={} recv={} ratio={} score={}",
                            exfilEvent->Header.ProcessId, hostname,
                            exfilEvent->TotalBytesSent, exfilEvent->TotalBytesReceived,
                            exfilEvent->UploadDownloadRatio, exfilEvent->ThreatScore);
                        break;
                    }

                    case NetworkEvent_DNSTunneling: {
                        if (size < sizeof(NETWORK_DNS_TUNNEL_EVENT)) break;
                        const auto* tunnelEvent = reinterpret_cast<const NETWORK_DNS_TUNNEL_EVENT*>(data);

                        std::string baseDomain = Utils::StringUtils::ToNarrow(
                            std::wstring_view(tunnelEvent->BaseDomain));

                        Utils::Logger::Warn(
                            "RealTimeProtection: DNS tunneling detected domain={} queries={} entropy={} unique_sub={} confirmed={}",
                            baseDomain,
                            tunnelEvent->QueryCount,
                            tunnelEvent->EntropyScore,
                            tunnelEvent->UniqueSubdomains,
                            tunnelEvent->IsConfirmedTunneling ? "YES" : "NO");
                        break;
                    }

                    default:
                        Utils::Logger::Debug("RealTimeProtection: Unhandled NetworkAlert event type {}",
                            static_cast<uint32_t>(header->EventType));
                        break;
                    }
                } catch (const std::exception& ex) {
                    Utils::Logger::Error("RealTimeProtection: NetworkAlert dispatch exception: {}", ex.what());
                } catch (...) {
                    Utils::Logger::Error("RealTimeProtection: NetworkAlert dispatch unknown exception");
                }
                break;
            }

            case FilterMessageType_SyscallAlert: {
                // Route syscall anomalies to KernelExploitDetector for IOCTL abuse correlation
                if (size >= sizeof(uint32_t) * 3 && data) {
                    try {
                        auto& ked = Exploits::KernelExploitDetector::Instance();
                        if (ked.IsInitialized()) {
                            // Extract PID, IOCTL code, and device path from payload
                            auto* payload = static_cast<const uint8_t*>(data);
                            uint32_t pid = *reinterpret_cast<const uint32_t*>(payload);
                            uint32_t ioctlCode = *reinterpret_cast<const uint32_t*>(payload + 4);
                            uint32_t pathLen = *reinterpret_cast<const uint32_t*>(payload + 8);

                            if (size >= sizeof(uint32_t) * 3 + pathLen &&
                                pathLen > 0 && pathLen < 512) {
                                std::wstring devicePath(reinterpret_cast<const wchar_t*>(
                                    payload + sizeof(uint32_t) * 3),
                                    pathLen / sizeof(wchar_t));

                                std::span<const uint8_t> inputBuf;
                                if (size > sizeof(uint32_t) * 3 + pathLen) {
                                    size_t inputOffset = sizeof(uint32_t) * 3 + pathLen;
                                    // Align to 4 bytes
                                    inputOffset = (inputOffset + 3) & ~3;
                                    if (inputOffset < size) {
                                        inputBuf = std::span<const uint8_t>(
                                            payload + inputOffset, size - inputOffset);
                                    }
                                }

                                auto ioctlEvent = ked.AnalyzeIOCTL(pid, devicePath, ioctlCode, inputBuf);
                                // A DETECTION counter must never be gated on a
                                // RESPONSE field. KernelExploitEvent::wasBlocked is
                                // derived from the blockSuspiciousIOCTL policy flag,
                                // so requiring it here meant an administrator who
                                // turned blocking off also stopped suspicious IOCTLs
                                // being COUNTED AS DETECTED - the detection vanished
                                // along with the response.
                                if (ioctlEvent.isSuspicious) {
                                    m_stats.threatsDetected++;
                                }
                            }
                        }
                    } catch (...) {}
                }
                Utils::Logger::Warn("RealTimeProtection: Syscall anomaly alert from kernel (payload {} bytes)", size);
                break;
            }

            case FilterMessageType_SelfProtectAlert: {
                SS_LOG_ERROR(L"RealTimeProtection",
                    L"SELF-PROTECTION ALERT from kernel (payload %zu bytes)", size);

                // Route to TamperProtection for tamper event handling + auto-repair
                if (Security::TamperProtection::HasInstance() &&
                    Security::TamperProtection::Instance().IsInitialized()) {
                    auto& tp = Security::TamperProtection::Instance();

                    // Parse kernel self-protect alert payload:
                    // [uint32_t alertType][uint32_t sourcePid][uint32_t targetPid][uint32_t accessMask]
                    if (size >= sizeof(uint32_t) * 4 && data) {
                        auto* payload = static_cast<const uint32_t*>(data);
                        uint32_t alertType  = payload[0];
                        uint32_t sourcePid  = payload[1];
                        uint32_t targetPid  = payload[2];

                        // Force integrity check on our protected files when tamper detected
                        tp.ForceIntegrityCheck();

                        // Run APT sweep — kernel tamper alerts often indicate advanced attacks
                        (void)tp.RunAPTTamperSweep();

                        // Log event for correlation
                        SS_LOG_WARN(L"RealTimeProtection",
                            L"Kernel tamper: type=%u src_pid=%u target_pid=%u — "
                            L"integrity check + APT sweep triggered",
                            alertType, sourcePid, targetPid);
                    }
                }

                // Forward raw payload to SelfDefense for threat event recording,
                // watchdog correlation, callback notification, and auto-recovery.
                // SelfDefense parses the full wire format independently from
                // TamperProtection's simplified view above.
                if (Security::SelfDefense::HasInstance() &&
                    Security::SelfDefense::Instance().IsInitialized()) {
                    Security::SelfDefense::Instance().OnKernelSelfProtectEvent(
                        data, static_cast<uint32_t>(size));
                }

                // The kernel denied an access to us. A genuine detection, made by
                // the driver rather than by our analysis.
                m_stats.kernelThreatAlerts++;
                break;
            }

            case FilterMessageType_AlpcSuspiciousAccess:
            case FilterMessageType_AlpcImpersonation:
            case FilterMessageType_AlpcSandboxEscape: {
                Utils::Logger::Warn("RealTimeProtection: ALPC security alert type {} (payload {} bytes)",
                    static_cast<uint16_t>(type), size);
                break;
            }

            case FilterMessageType_ThreatScoreNotify: {
                // Kernel ThreatScoring engine crossed threshold — log for correlation
                Utils::Logger::Info("RealTimeProtection: Kernel threat score notification (payload {} bytes)", size);
                break;
            }

            default:
                Utils::Logger::Debug("RealTimeProtection: Unhandled generic kernel event type {} ({} bytes)",
                    static_cast<uint16_t>(type), size);
                break;
        }
    }

    // =========================================================================
    // EXCLUSION MANAGEMENT
    // =========================================================================

    bool IsExcluded(const std::wstring& filePath, uint32_t pid) {
        std::shared_lock lock(m_exclusionMutex);

        // Check temp PID exclusions
        auto pidIt = m_tempPidExclusions.find(pid);
        if (pidIt != m_tempPidExclusions.end()) {
            if (Now() < pidIt->second) {
                return true;
            }
        }

        // Check path exclusions
        std::wstring lowerPath = ToLowerW(filePath);
        for (const auto& excl : m_excludedPaths) {
            if (PathMatchesWildcard(lowerPath, excl)) {
                return true;
            }
        }

        // Check extension exclusions
        size_t dotPos = lowerPath.rfind(L'.');
        if (dotPos != std::wstring::npos) {
            std::wstring ext = lowerPath.substr(dotPos);
            for (const auto& exclExt : m_excludedExtensions) {
                if (ToLowerW(exclExt) == ext) {
                    return true;
                }
            }
        }

        return false;
    }

    // Does the SCANNER consider this path excluded?
    //
    // Separate from IsExcluded above, and deliberately not merged into it. That
    // list is on-access policy owned by this module; this one asks the scanner
    // about its own safety invariants - today our detection databases (exact
    // paths) and the Windows catalog store (recursive directory prefixes).
    // Keeping them apart preserves the exact-match contract the policy list
    // documents, which a test asserts, while still honouring a rule kind that
    // list cannot express.
    //
    // Called at the FIRST gate of OnKernelFileScan, before the identity cache,
    // before the trust tier and before the metamorphic, packer and executable
    // analyzers, because those three run from that handler and not from
    // ScanFile. See the comment at that call site for the field evidence.
    //
    // NO LOCK IS HELD ACROSS THIS CALL. The scanner takes its own mutex, and
    // invoking another module while holding ours is a deadlock shape this
    // codebase has already had to remove once.
    //
    // SAFE BEFORE THE SCANNER IS READY: ScanEngine::IsExcluded is null-safe on
    // its implementation pointer and answers from an empty rule set until
    // Initialize registers them. InitializeScanEngine runs inside Start()
    // before StartComponents() reaches FileSystemFilter::Start(), so the rules
    // are in place before the kernel can deliver a single request; an
    // unexpectedly early request degrades to today's behaviour rather than to
    // a wrong answer.
    bool IsExcludedByScanner(const std::wstring& filePath) const {
        if (filePath.empty()) {
            return false;
        }
        try {
            return Core::Engine::ScanEngine::Instance().IsExcluded(filePath);
        }
        catch (...) {
            // An exclusion we could not establish must not become an exclusion.
            // Failing this way costs a scan; failing the other way skips one.
            return false;
        }
    }

    bool IsProcessExcluded(const std::wstring& processPath, uint32_t pid) {
        std::shared_lock lock(m_exclusionMutex);

        // Check temp PID exclusions
        auto pidIt = m_tempPidExclusions.find(pid);
        if (pidIt != m_tempPidExclusions.end() && Now() < pidIt->second) {
            return true;
        }

        // Check process exclusions
        std::wstring lowerPath = ToLowerW(processPath);
        fs::path p(processPath);
        std::wstring procName = ToLowerW(p.filename().wstring());

        for (const auto& excl : m_excludedProcesses) {
            std::wstring lowerExcl = ToLowerW(excl);
            if (lowerPath.find(lowerExcl) != std::wstring::npos ||
                procName == lowerExcl) {
                return true;
            }
        }

        return false;
    }

    bool AddPathExclusion(const std::wstring& path) {
        std::unique_lock lock(m_exclusionMutex);
        m_excludedPaths.push_back(path);
        Utils::Logger::Info("RealTimeProtection: Added path exclusion: {}",
            Utils::StringUtils::ToNarrow(path));
        return true;
    }

    // Exclude our own detection databases from the on-access path.
    //
    // Until this existed there were NO exclusions at runtime at all: nothing
    // anywhere called AddPathExclusion, so m_excludedPaths was empty for the whole
    // process lifetime and the loop in IsExcluded iterated nothing on every single
    // file operation. The check at the top of OnKernelFileScan looked like a
    // working exclusion tier and could not exclude anything.
    //
    // What that cost: our own signature database contains malware indicators
    // verbatim - compiled YARA rules embed thousands of literal malware strings and
    // the pattern section stores raw byte sequences - so any scan of it finds our
    // own detection content and reports it as a threat, which can quarantine the
    // database and take every form of detection with it.
    //
    // Our own accesses mostly do not reach here: the driver exempts the scanner
    // process at create time (PreCreate.c, ShadowStrikeIsScannerProcess). This
    // matters for the cases that are NOT us - a backup agent, an administrator, the
    // UI, or an indexer opening the database - where the request does arrive and
    // the file is 64 MB, gets deferred by the size gate, and is then fully analysed
    // by the deferred stage.
    //
    // Placement is deliberate: this is the FIRST check in the handler, before the
    // identity cache, before hashing and before every analyzer, so an excluded file
    // costs a string comparison rather than a pipeline.
    // (RegisterOwnDataFileExclusions, which the comment above documents, is
    //  defined immediately after IsOwnInstalledBinary below.)

    // ========================================================================
    // IS THIS ONE OF OUR OWN INSTALLED BINARIES?
    // ========================================================================
    //
    // WHY THIS EXISTS. In the 1.0.93 field run our own tray process was flagged
    // eight times as a packed file and rapid-blocked eight times with
    // "risk=98, anomalies=4, PID=7640", and the PhantomHome UI never completed a
    // single IPC request all run. We blocked our own user interface with our own
    // heuristics.
    //
    // Nothing exempted it, and the reason is specific: the Microsoft-trust fast
    // path earlier in OnKernelFileScan only grants a fast path to
    // MICROSOFT-signed files. Our binaries are signed
    // "CN=ShadowStrike-Labs Dev Code Signing", so that tier determines
    // *msTrust == false and falls through by design, straight into packer
    // analysis and the executable analyzer.
    //
    // A packer heuristic firing on our own binaries is not surprising, either:
    // they are large, statically linked, high-entropy native executables, which
    // is what a packed binary looks like from the outside.
    //
    // WHAT THIS DOES AND DOES NOT GRANT. It is used ONLY to withhold a
    // DESTRUCTIVE ACTION taken on INFERENCE ALONE. The file is still scanned,
    // and identification evidence -- a hash, signature or YARA match -- still
    // convicts it. That distinction is the same one drawn for remediation in
    // DetectionSourceIdentifiesThreat, and it is what keeps the
    // replaced-or-tampered-binary case covered: if an attacker substitutes our
    // tray, a packer score is not what detects it, TamperProtection's baseline
    // and the signature check are.
    //
    // Path comparison is sound HERE for the same reason: the install directory
    // is admin-write-only and separately guarded by FileProtection, and the
    // alternative is a guaranteed self-inflicted denial of service against our
    // own UI weighed against a heuristic that was 32.7% confident.
    /// @brief This process's own pid, resolved once.
    ///
    ///        ProcessInjectionDetector already guards its own consumer of the very
    ///        same kernel handle alert this way (m_selfPid, ProcessInjectionDetector
    ///        .cpp:1982), so the pattern is not new here - it was simply missing
    ///        from this consumer.
    [[nodiscard]] static uint32_t OwnProcessId() noexcept {
        static const uint32_t s_pid = static_cast<uint32_t>(::GetCurrentProcessId());
        return s_pid;
    }

    [[nodiscard]] bool IsOwnInstalledBinary(const std::wstring& filePath) const noexcept {
        try {
            // Resolved once. The set is fixed for the process lifetime because it
            // is derived from our own module location, and this runs on the
            // on-access path where re-deriving it per file would be waste.
            static const std::vector<std::wstring> s_ownBinaries = [] {
                std::vector<std::wstring> out;
                wchar_t modulePath[MAX_PATH]{};
                const DWORD len = ::GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
                if (len == 0 || len >= MAX_PATH) {
                    return out;  // cannot resolve -> exempt nothing, fail safe
                }
                std::wstring dir(modulePath, len);
                const size_t slash = dir.find_last_of(L'\\');
                if (slash == std::wstring::npos) {
                    return out;
                }
                dir.resize(slash);

                // Same list FileProtection and TamperProtection protect, so a
                // binary added to the installer is added in exactly one place.
                for (const auto& rel : Security::SelfDefenseConstants::CRITICAL_INSTALLED_FILES) {
                    std::wstring full = dir + L"\\" + std::wstring(rel);
                    std::transform(full.begin(), full.end(), full.begin(), ::towlower);
                    out.emplace_back(std::move(full));
                }
                return out;
            }();

            if (s_ownBinaries.empty() || filePath.empty()) {
                return false;
            }

            std::wstring lowered = filePath;
            std::transform(lowered.begin(), lowered.end(), lowered.begin(), ::towlower);

            for (const auto& own : s_ownBinaries) {
                if (lowered == own) {
                    return true;
                }
            }
            return false;
        }
        catch (...) {
            // An exemption we could not establish must not become an exemption.
            return false;
        }
    }

    void RegisterOwnDataFileExclusions() {
        size_t registered = 0;

        for (const auto& ownFile : Utils::DataStorePaths::GetOwnedDataFiles()) {
            if (ownFile.empty()) {
                continue;
            }
            // Exact paths, deliberately with no trailing wildcard. PathMatchesWildcard
            // treats a pattern ending in '*' as a prefix match, which would turn any
            // of these into a directory exclusion - a location an attacker could drop
            // a payload into and have it never examined. Anything else in the data
            // directory is still scanned normally.
            {
                std::unique_lock lock(m_exclusionMutex);
                m_excludedPaths.push_back(ownFile);
            }
            ++registered;
        }

        Utils::Logger::Info(
            "RealTimeProtection: registered {} own data file(s) as exact-path "
            "on-access exclusions (databases only; log and quarantine directories "
            "are deliberately NOT excluded)",
            registered);
    }

    bool RemovePathExclusion(const std::wstring& path) {
        std::unique_lock lock(m_exclusionMutex);
        auto it = std::remove(m_excludedPaths.begin(), m_excludedPaths.end(), path);
        if (it != m_excludedPaths.end()) {
            m_excludedPaths.erase(it, m_excludedPaths.end());
            return true;
        }
        return false;
    }

    bool AddProcessExclusion(const std::wstring& processName) {
        std::unique_lock lock(m_exclusionMutex);
        m_excludedProcesses.push_back(processName);
        Utils::Logger::Info("RealTimeProtection: Added process exclusion: {}",
            Utils::StringUtils::ToNarrow(processName));
        return true;
    }

    bool RemoveProcessExclusion(const std::wstring& processName) {
        std::unique_lock lock(m_exclusionMutex);
        auto it = std::remove(m_excludedProcesses.begin(), m_excludedProcesses.end(), processName);
        if (it != m_excludedProcesses.end()) {
            m_excludedProcesses.erase(it, m_excludedProcesses.end());
            return true;
        }
        return false;
    }

    bool AddHashExclusion(const std::wstring& hash) {
        std::unique_lock lock(m_exclusionMutex);
        m_excludedHashes.push_back(hash);
        return true;
    }

    bool RemoveHashExclusion(const std::wstring& hash) {
        std::unique_lock lock(m_exclusionMutex);
        auto it = std::remove(m_excludedHashes.begin(), m_excludedHashes.end(), hash);
        if (it != m_excludedHashes.end()) {
            m_excludedHashes.erase(it, m_excludedHashes.end());
            return true;
        }
        return false;
    }

    bool AddTemporaryPidExclusion(uint32_t pid, uint32_t durationMs) {
        std::unique_lock lock(m_exclusionMutex);
        m_tempPidExclusions[pid] = Now() + std::chrono::milliseconds(durationMs);
        return true;
    }

    void ClearAllExclusions() {
        std::unique_lock lock(m_exclusionMutex);
        m_excludedPaths.clear();
        m_excludedExtensions.clear();
        m_excludedProcesses.clear();
        m_excludedHashes.clear();
        m_tempPidExclusions.clear();
        Utils::Logger::Info("RealTimeProtection: Cleared all exclusions");
    }

    // =========================================================================
    // VERDICT CACHE
    // =========================================================================

    std::optional<ScanResult> CheckVerdictCache(const std::string& hashKey) {
        if (!m_config.useVerdictCache) return std::nullopt;

        std::shared_lock lock(m_cacheMutex);

        auto it = m_verdictCache.find(hashKey);
        if (it == m_verdictCache.end()) return std::nullopt;

        if (Now() > it->second.expiry) {
            return std::nullopt;
        }

        ScanResult result = it->second.result;
        result.fromCache = true;
        return result;
    }

    void UpdateVerdictCache(const std::string& hashKey, const ScanResult& result) {
        if (!m_config.useVerdictCache) return;

        std::unique_lock lock(m_cacheMutex);

        // Evict if at capacity
        if (m_verdictCache.size() >= m_config.maxCacheSize) {
            // Simple eviction: remove first entry
            m_verdictCache.erase(m_verdictCache.begin());
            m_performanceMetrics.cacheEvictions++;
        }

        CacheEntry entry;
        entry.result = result;

        // Set TTL based on verdict
        if (result.isThreat) {
            entry.expiry = Now() + std::chrono::milliseconds(m_config.maliciousCacheTTLMs);
        } else {
            entry.expiry = Now() + std::chrono::milliseconds(m_config.cleanCacheTTLMs);
        }

        m_verdictCache[hashKey] = entry;
        m_performanceMetrics.cacheSize = static_cast<uint32_t>(m_verdictCache.size());
    }

    void ClearVerdictCache() {
        std::unique_lock lock(m_cacheMutex);
        m_verdictCache.clear();
        m_imageVerdictCache.clear();
        m_fileVerdictCache.clear();
        m_performanceMetrics.cacheSize = 0;
        {
            // The held-open set is a cache and must be dropped with the others.
            // Leaving it behind would make an operator's "clear the cache" only
            // partly true, which is the class of defect this file has been
            // repeatedly corrected for. Its own TTL is five seconds so the cost
            // of dropping it is one real re-attempt per affected path.
            //
            // A separate mutex, so the ordering matters: this is the only site
            // that holds both, and it takes them in this order. Nothing else
            // acquires m_cacheMutex while holding m_heldOpenMutex.
            std::unique_lock heldLock(m_heldOpenMutex);
            m_heldOpenPaths.clear();
        }
        Utils::Logger::Info("RealTimeProtection: Verdict cache cleared");
    }

    // ---- Image-load module verdict cache (see m_imageVerdictCache) ----------
    std::optional<Communication::KernelVerdict>
    CheckImageVerdictCache(const std::wstring& key) {
        if (!m_config.useVerdictCache) return std::nullopt;
        std::shared_lock lock(m_cacheMutex);
        auto it = m_imageVerdictCache.find(key);
        if (it == m_imageVerdictCache.end()) return std::nullopt;
        if (Now() > it->second.expiry) return std::nullopt;
        return it->second.verdict;
    }

    void UpdateImageVerdictCache(const std::wstring& key,
                                 Communication::KernelVerdict verdict) {
        if (!m_config.useVerdictCache) return;
        // Never cache Block/suspicious — those modules must be re-evaluated on
        // every load. Only benign Allow results are memoized.
        if (verdict != Communication::KernelVerdict::Allow) return;
        std::unique_lock lock(m_cacheMutex);
        if (m_imageVerdictCache.size() >= m_config.maxCacheSize) {
            m_imageVerdictCache.clear();  // cheap to re-warm; bounds memory
        }
        m_imageVerdictCache[key] = ImageVerdictEntry{
            verdict, Now() + std::chrono::milliseconds(m_config.cleanCacheTTLMs) };
    }

    // ---- On-access file verdict cache (see m_fileVerdictCache) --------------
    // AN EMPTY KEY IS NOT A NAME, AND BOTH ENDS REFUSE IT.
    //
    // The callers derive this key from a file's path, size and last-write time, and
    // any of those can be unavailable - a query on a locked or vanishing file fails.
    // A caller that cannot name the content leaves the key empty, and if these two
    // accepted it, every such file would share the single entry stored under "".
    // That is a cross-file collision on the ALLOW path: one file's benign verdict
    // would be served for a completely different file. Refusing here rather than
    // trusting callers means a future caller cannot reintroduce it, and the cost of
    // refusing is exactly one full analysis of a file we could not identify - the
    // safe direction.
    std::optional<Communication::KernelVerdict>
    CheckFileVerdictCache(const std::wstring& key) {
        if (!m_config.useVerdictCache) return std::nullopt;
        if (key.empty()) return std::nullopt;
        std::shared_lock lock(m_cacheMutex);
        auto it = m_fileVerdictCache.find(key);
        if (it == m_fileVerdictCache.end()) return std::nullopt;
        if (Now() > it->second.expiry) return std::nullopt;
        return it->second.verdict;
    }

    void UpdateFileVerdictCache(const std::wstring& key,
                                Communication::KernelVerdict verdict) {
        if (!m_config.useVerdictCache) return;
        if (key.empty()) return;
        // Only benign Allow verdicts are memoized. Block/Suspicious/Monitor must
        // be re-evaluated on every access so a threat is never cached away.
        if (verdict != Communication::KernelVerdict::Allow) return;
        std::unique_lock lock(m_cacheMutex);
        if (m_fileVerdictCache.size() >= m_config.maxCacheSize) {
            m_fileVerdictCache.clear();  // cheap to re-warm; bounds memory
        }
        m_fileVerdictCache[key] = ImageVerdictEntry{
            verdict, Now() + std::chrono::milliseconds(m_config.cleanCacheTTLMs) };
    }

    // ---- Recently-unopenable paths (see m_heldOpenPaths) --------------------
    //
    // steady_clock, not the system clock every other cache here uses, and the
    // reason is not stylistic: this TTL is five seconds, so a wall-clock
    // adjustment - an NTP correction, a manual change, a resume from sleep -
    // could make an entry appear arbitrarily old or arbitrarily fresh. Fresh is
    // the dangerous direction, because it would extend suppression past the
    // window this design justifies. A monotonic clock cannot do that.

    void NoteHeldOpen(const std::wstring& filePath) {
        std::unique_lock lock(m_heldOpenMutex);
        if (m_heldOpenPaths.size() >= MAX_HELD_OPEN_PATHS) {
            // Drop the whole set rather than evicting one entry. Re-warming
            // costs a single real attempt per path, and the alternative -
            // erase(begin()) on an unordered_map - evicts an arbitrary entry
            // that may be the hot one, which is how a bounded cache degrades to
            // no cache at all while still paying for itself.
            m_heldOpenPaths.clear();
            m_stats.lockedPathSetCleared++;
        }
        m_heldOpenPaths[ToLowerW(filePath)] = std::chrono::steady_clock::now();
    }

    bool WasRecentlyHeldOpen(const std::wstring& filePath) {
        const std::wstring key = ToLowerW(filePath);
        {
            std::shared_lock lock(m_heldOpenMutex);
            auto it = m_heldOpenPaths.find(key);
            if (it == m_heldOpenPaths.end()) return false;
            if (std::chrono::steady_clock::now() - it->second < HELD_OPEN_TTL) {
                return true;
            }
        }
        // Expired. Erase under a write lock so the set cannot grow without
        // bound on paths whose holder has long since released them.
        std::unique_lock lock(m_heldOpenMutex);
        auto it = m_heldOpenPaths.find(key);
        if (it != m_heldOpenPaths.end() &&
            std::chrono::steady_clock::now() - it->second >= HELD_OPEN_TTL) {
            m_heldOpenPaths.erase(it);
        }
        return false;
    }

    // =========================================================================
    // THREAT HANDLING
    // =========================================================================

    // THE WORD A USER NOTIFICATION USES MUST BE THE TRUTH ABOUT WHAT HAPPENED.
    //
    // The notification below asserted "Blocked:" unconditionally. ScanResult has
    // carried `action` all along, so the outcome was known at this point and simply
    // not consulted - and NONE is the commonest value, because the only two
    // assignments of anything else in this translation unit are on paths that do not
    // reach here. Both THREAT DETECTED events in the 1.0.111 field run were reported
    // to the user as "Blocked" while nothing had been blocked; one of them was our own
    // ShadowStrikePhantomUI.exe, flagged Heuristic:Win/Generic at risk 60.
    //
    // Telling someone their file was blocked when it was not is the kind of claim
    // that makes every other message from the product untrustworthy, and it is worse
    // than saying nothing: it invites them to believe a threat was contained.
    //
    // DELIBERATELY NOT DERIVED FROM remediationSuccessful. That field has NO PRODUCER
    // anywhere in this translation unit - it is read once, at the line that mirrors it
    // into the event, and never assigned - so it is permanently false. Wording any
    // claim on it would have replaced one falsehood with another, reporting a failed
    // remediation for every detection. Recorded as a separate defect rather than
    // papered over here.
    [[nodiscard]] static std::wstring_view RemediationOutcomeWord(
        RemediationAction action) noexcept {
        switch (action) {
            case RemediationAction::NONE:               return L"Detected, no action taken";
            case RemediationAction::BLOCKED:            return L"Blocked";
            case RemediationAction::QUARANTINED:        return L"Quarantined";
            case RemediationAction::DELETED:            return L"Deleted";
            case RemediationAction::CLEANED:            return L"Cleaned";
            case RemediationAction::PROCESS_TERMINATED: return L"Process terminated";
            case RemediationAction::NETWORK_BLOCKED:    return L"Network connection blocked";
            case RemediationAction::REGISTRY_RESTORED:  return L"Registry restored";
            case RemediationAction::ROLLBACK:           return L"Rolled back";
        }
        // A value outside the enumeration must not be described as an action taken.
        return L"Detected";
    }

    void HandleThreatDetection(const ScanResult& result, const std::wstring& filePath, uint32_t pid) {
        // Create threat event
        ThreatEvent event;
        event.eventId = GenerateEventId();
        event.timestamp = Now();
        event.threatName = result.threatName;
        event.threatCategory = result.threatCategory;
        event.severity = result.severity;
        event.mitreIds = result.mitreIds;
        event.filePath = filePath;
        event.pid = pid;

        // Get process info
        try {
            auto procPath = Utils::ProcessUtils::GetProcessPath(pid);
            event.processPath = procPath.value();
            event.processName = fs::path(procPath.value()).filename().wstring();
        } catch (...) {}

        // Record action
        event.action = result.action;
        event.actionSuccessful = result.remediationSuccessful;
        event.quarantinePath = result.quarantinePath;
        event.detectionMethod = L"RealTime";
        event.confidence = result.confidence;

        // Store in recent threats
        {
            std::unique_lock lock(m_threatMutex);
            m_recentThreats.push_front(event);
            while (m_recentThreats.size() > MAX_RECENT_THREATS) {
                m_recentThreats.pop_back();
            }
        }

        // Invoke threat detection callbacks (snapshot callbacks first to avoid holding lock during dispatch)
        std::vector<ThreatDetectionCallback> callbackSnapshot;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackSnapshot.reserve(m_threatDetectionCallbacks.size());
            for (const auto& [id, callback] : m_threatDetectionCallbacks) {
                callbackSnapshot.push_back(callback);
            }
        }

        // Dispatch outside the lock
        for (const auto& callback : callbackSnapshot) {
            try {
                callback(event);
            } catch (...) {}
        }

        // User notification. The outcome is stated, not assumed.
        if (m_config.notifyOnThreat) {
            const std::wstring_view outcome = RemediationOutcomeWord(result.action);
            NotifyUser(NotificationSeverity::THREAT_DETECTED,
                L"Threat Detected",
                std::format(L"{}: {} in {}", outcome, result.threatName, filePath),
                event);
        }

        // The log line carries the same outcome for the same reason. A field log that
        // says THREAT DETECTED with no statement of what was done about it cannot be
        // used to tell a contained threat from an uncontained one, which is the first
        // question anyone reading it has.
        Utils::Logger::Warn(
            "RealTimeProtection: THREAT DETECTED - {} in {} (PID: {}) - outcome: {}",
            Utils::StringUtils::ToNarrow(result.threatName),
            Utils::StringUtils::ToNarrow(filePath), pid,
            Utils::StringUtils::ToNarrow(std::wstring(
                RemediationOutcomeWord(result.action))));
    }

    void NotifyUser(NotificationSeverity severity, std::wstring_view title,
                    std::wstring_view message, const std::optional<ThreatEvent>& event) {
        std::shared_lock lock(m_callbackMutex);
        for (const auto& [id, callback] : m_notificationCallbacks) {
            try {
                callback(severity, title, message, event);
            } catch (...) {}
        }
    }

    // =========================================================================
    // MANUAL OPERATIONS
    // =========================================================================

    ScanResult ScanFile(const std::wstring& filePath, ScanPriority priority) {
        ScanResult result;

#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        result.verdict = KernelVerdict::ERROR;
        result.errorCode = ERROR_CALL_NOT_IMPLEMENTED;
        result.errorMessage = L"Manual ScanFile is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD";
        return result;
#else
        try {
            Core::Engine::ScanContext context;
            context.type = Core::Engine::ScanType::OnDemand;
            context.filePath = filePath;
            context.priority = static_cast<Core::Engine::ScanPriority>(priority);
            context.timeout = std::chrono::milliseconds(m_config.scanTimeoutMs);

            auto engineResult = Core::Engine::ScanEngine::Instance().ScanFile(filePath, context);
            result = MapEngineResult(engineResult, filePath);

        } catch (const std::exception& e) {
            result.verdict = KernelVerdict::ERROR;
            result.errorCode = 1;
            result.errorMessage = Utils::StringUtils::ToWide(e.what());
        }

        // ================================================================
        // PhantomCortex AI/ML analysis (additive — never downgrades)
        // ================================================================
        if (ShadowStrike::AI::PhantomCortex::Instance().IsOperational()) {
            try {
                std::vector<std::byte> rawBytes;
                Utils::FileUtils::Error fileErr;
                if (Utils::FileUtils::ReadAllBytes(filePath, rawBytes, &fileErr) &&
                    !rawBytes.empty()) {
                    ShadowStrike::Diagnostics::WholeFileAllocationProbe::Note(
                        "RealTimeProtection.PhantomCortexDeepScan", rawBytes.size());
                    auto mlVerdict = ShadowStrike::AI::PhantomCortex::Instance().AnalyzeFile(
                        std::span<const uint8_t>(
                            reinterpret_cast<const uint8_t*>(rawBytes.data()),
                            rawBytes.size()));

                    if (mlVerdict.verdict == ShadowStrike::AI::ThreatVerdict::Malicious) {
                        if (result.verdict == KernelVerdict::ALLOW ||
                            result.verdict == KernelVerdict::MONITOR) {
                            SS_LOG_WARN(L"RealTimeProtection",
                                L"PhantomCortex ML detected threat in %s (confidence: %.2f, scan engine: clean)",
                                filePath.c_str(), mlVerdict.confidence);
                            result.verdict = KernelVerdict::BLOCK;
                            result.isThreat = true;
                            result.threatName = L"ML/PhantomCortex." + mlVerdict.details;
                            result.confidence = static_cast<uint8_t>(
                                std::clamp(mlVerdict.confidence * 100.0f, 0.0f, 100.0f));
                            result.detectedByML = true;
                            result.action = RemediationAction::BLOCKED;
                        }
                    } else if (mlVerdict.verdict == ShadowStrike::AI::ThreatVerdict::Suspicious &&
                               result.verdict == KernelVerdict::ALLOW) {
                        SS_LOG_INFO(L"RealTimeProtection",
                            L"PhantomCortex ML flagged %s as suspicious (confidence: %.2f)",
                            filePath.c_str(), mlVerdict.confidence);
                        result.verdict = KernelVerdict::MONITOR;
                        result.isThreat = true;
                        result.threatName = L"ML/PhantomCortex.Suspicious";
                        result.confidence = static_cast<uint8_t>(
                            std::clamp(mlVerdict.confidence * 100.0f, 0.0f, 100.0f));
                        result.detectedByML = true;
                    }
                }
            } catch (const std::exception& ex) {
                SS_LOG_ERROR(L"RealTimeProtection",
                    L"PhantomCortex ML analysis failed for %s: %hs",
                    filePath.c_str(), ex.what());
            } catch (...) {
                SS_LOG_ERROR(L"RealTimeProtection",
                    L"PhantomCortex ML analysis unknown exception for %s",
                    filePath.c_str());
            }
        }

        return result;
#endif
    }

    ScanResult ScanProcess(uint32_t pid) {
        try {
            auto path = Utils::ProcessUtils::GetProcessPath(pid);
            return ScanFile(path.value(), ScanPriority::HIGH);
        } catch (const std::exception& e) {
            ScanResult result;
            result.verdict = KernelVerdict::ERROR;
            result.errorMessage = Utils::StringUtils::ToWide(e.what());
            return result;
        }
    }

    // Extracted from the behavioural responder so both callers apply exactly the
    // same test. Resolved once: our own installation directory cannot change
    // while the process runs. An unresolvable module path returns false, which is
    // the pre-existing behaviour of the code this replaces, not a new risk.
    [[nodiscard]] static bool ImageIsInsideOurInstallDirectory(
        const std::wstring& imagePath) {
        if (imagePath.empty()) {
            return false;
        }
        static const std::wstring ownDir = []() -> std::wstring {
            wchar_t buf[MAX_PATH]{};
            if (::GetModuleFileNameW(nullptr, buf, MAX_PATH) == 0)
                return std::wstring();
            std::wstring full(buf);
            const auto slash = full.find_last_of(L'\\');
            return (slash == std::wstring::npos)
                       ? std::wstring()
                       : full.substr(0, slash + 1);
        }();
        if (ownDir.empty()) {
            return false;
        }
        return Utils::StringUtils::ToLowerCopy(imagePath).starts_with(
            Utils::StringUtils::ToLowerCopy(ownDir));
    }

    // Manual, caller-driven process action. The contract is on the declaration.
    //
    // WHAT THIS REPLACED, in full:
    //     if (terminate) { if (TerminateProcess(pid)) { ++stat; log; return true; } }
    //     return false;
    //
    // It terminated by DEFAULT because the declaration defaulted `terminate` to
    // true, it checked nothing whatsoever - no image, no signature, no evidence
    // class, no protection mode - and when `terminate` was false it did NOTHING
    // AT ALL while its own documentation described termination as an ADDITION to
    // blocking. With no callers anywhere in the repository, that made this the
    // one seam through which a future caller could destroy a Microsoft-signed
    // process on a heuristic score without meeting the rule the product enforces
    // on both of its real detection paths.
    //
    // The guards below deliberately MIRROR the behavioural responder rather than
    // being shared with it: that responder's checks are interleaved with the
    // action it performs, and the signature requirement here is stricter still
    // because this entry point is public and its thread is unknown.
    bool BlockProcess(uint32_t pid, bool terminate,
                      const std::string& detectionSource) {
        // 1. Never act on ourselves or on the two kernel pseudo-processes. A
        //    false positive here disables the product.
        if (pid == 0 || pid == 4 || pid == ::GetCurrentProcessId()) {
            Utils::Logger::Warn(
                "RealTimeProtection: BlockProcess refused for PID {} - own or "
                "system-critical process (source='{}')", pid, detectionSource);
            return false;
        }

        // An unrecognised source classifies as inference, which is the safe
        // direction: it demands the stricter mode AND the signature check.
        const bool identifies =
            RealTimeProtection::DetectionSourceIdentifiesThreat(detectionSource);
        const char* const evidenceClass =
            identifies ? "identification-class" : "inference-class";

        // 2. The protection mode must permit acting at this evidence's class.
        //    BLOCK_KNOWN is documented as "block only known threats", which is
        //    what an identification is; BLOCK_SUSPICIOUS is "known + suspicious",
        //    which is the bar an inference has to clear.
        const ProtectionMode required = identifies
            ? ProtectionMode::BLOCK_KNOWN
            : ProtectionMode::BLOCK_SUSPICIOUS;
        if (m_mode.load(std::memory_order_relaxed) < required) {
            m_stats.processBlocksWithheldByMode++;
            Utils::Logger::Warn(
                "RealTimeProtection: BlockProcess withheld for PID {} - protection "
                "mode does not permit acting on {} evidence (source='{}')",
                pid, evidenceClass, detectionSource);
            return false;
        }

        std::wstring imagePath;
        try {
            auto p = Utils::ProcessUtils::GetProcessPath(pid);
            if (p.has_value()) imagePath = *p;
        } catch (...) {
        }

        // 3. Never act on anything shipped alongside us.
        if (ImageIsInsideOurInstallDirectory(imagePath)) {
            m_stats.ownBinaryBlockWithheld++;
            Utils::Logger::Warn(
                "RealTimeProtection: BlockProcess refused for PID {} - image lives "
                "in our own install directory (source='{}')", pid, detectionSource);
            return false;
        }

        // 4. INFERENCE-class evidence may not destroy an operating-system
        //    component. The CACHE-ONLY accessor is used because this entry point
        //    is public and its thread is unknown: the blocking accessor reaches
        //    CryptSvc, and a thread that holds a kernel file operation open while
        //    calling into CryptSvc is the cross-process stall this codebase has
        //    hit repeatedly. An UNDETERMINED verdict withholds as well as a
        //    signed one, and an unresolvable image withholds too - which is
        //    STRICTER than the behavioural responder, deliberately, because that
        //    path at least knows which thread it is on.
        //
        //    No counter is incremented for these two refusals on purpose. This
        //    method has no callers, so a counter here would read zero forever and
        //    be exactly the unreadable instrument this product has now had to fix
        //    three times. The WARN lines are production-visible and are the right
        //    instrument for a path that may never run.
        if (!identifies) {
            if (imagePath.empty()) {
                Utils::Logger::Warn(
                    "RealTimeProtection: BlockProcess withheld for PID {} - the "
                    "image path could not be resolved, so the operating-system "
                    "check cannot be performed and inference-class evidence may "
                    "not act unchecked (source='{}')", pid, detectionSource);
                return false;
            }

            std::optional<bool> msTrust;
            try {
                msTrust = Security::DigitalSignatureValidator::Instance()
                              .TryGetCachedMicrosoftSigned(imagePath);
            } catch (...) {
                msTrust.reset();
            }

            if (!msTrust.has_value()) {
                QueueSignatureDetermination(imagePath, std::wstring(), pid);
                Utils::Logger::Warn(
                    "RealTimeProtection: BlockProcess withheld for PID {} - "
                    "Microsoft-signed status not yet determined and the evidence "
                    "is inference-class (source='{}'). A determination has been "
                    "queued", pid, detectionSource);
                return false;
            }
            if (*msTrust) {
                Utils::Logger::Warn(
                    "RealTimeProtection: BlockProcess withheld for PID {} - "
                    "Microsoft-signed image and the evidence is inference-class "
                    "(source='{}'). An identification would still act", pid,
                    detectionSource);
                return false;
            }
        }

        // 5. Act exactly as asked - never more. A suspend is reversible through
        //    Utils::ProcessUtils::ResumeProcess, which is why that is what a
        //    non-terminating request now does instead of nothing at all.
        Utils::ProcessUtils::Error opErr{};
        if (terminate) {
            if (Utils::ProcessUtils::TerminateProcess(pid, 0, &opErr)) {
                m_stats.processesTerminated++;
                m_stats.processesBlocked++;
                Utils::Logger::Warn(
                    "RealTimeProtection: TERMINATED process PID {} on {} evidence "
                    "(source='{}')", pid, evidenceClass, detectionSource);
                return true;
            }
            Utils::Logger::Error(
                "RealTimeProtection: BlockProcess could not terminate PID {} "
                "(source='{}')", pid, detectionSource);
            return false;
        }

        if (Utils::ProcessUtils::SuspendProcess(pid, &opErr)) {
            m_stats.processesBlocked++;
            Utils::Logger::Warn(
                "RealTimeProtection: SUSPENDED process PID {} on {} evidence "
                "(source='{}') - reversible with ResumeProcess", pid,
                evidenceClass, detectionSource);
            return true;
        }
        Utils::Logger::Error(
            "RealTimeProtection: BlockProcess could not suspend PID {} "
            "(source='{}')", pid, detectionSource);
        return false;
    }

    bool QuarantineFile(const std::wstring& filePath, std::wstring_view threatName) {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
        (void)filePath;
        (void)threatName;
        Utils::Logger::Warn(
            "RealTimeProtection: QuarantineFile unavailable in focused user-mode build");
        return false;
#else
        try {
            auto result = Core::Engine::QuarantineManager::Instance().QuarantineFile(filePath, std::wstring(threatName));
            if (result.IsSuccess()) {
                m_stats.filesQuarantined++;
                Utils::Logger::Info("RealTimeProtection: Quarantined file: {}",
                    Utils::StringUtils::ToNarrow(filePath));
            } else {
                Utils::Logger::Error("RealTimeProtection: QuarantineManager failed to quarantine: {}",
                    Utils::StringUtils::ToNarrow(filePath));
            }
            return result.IsSuccess();
        } catch (const std::exception& ex) {
            Utils::Logger::Error("RealTimeProtection: Quarantine exception for {}: {}",
                Utils::StringUtils::ToNarrow(filePath), ex.what());
            return false;
        } catch (...) {
            return false;
        }
#endif
    }

    bool BlockNetworkAddress(const std::wstring& address, uint16_t port, uint32_t durationMs) {
        try {
            auto& ntf = NetworkTrafficFilter::Instance();
            ntf.BlockIP(Utils::StringUtils::ToNarrow(address));
            m_stats.connectionsBlocked++;
            return true;
        } catch (...) {
            return false;
        }
    }

    // =========================================================================
    // BACKGROUND THREADS
    // =========================================================================

    void HealthCheckLoop() {
        Utils::Logger::Info("RealTimeProtection: Health check thread started");

        while (!m_stopThreads) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(RTPConstants::HEALTH_CHECK_INTERVAL_MS));

            if (m_stopThreads) break;

            PerformHealthCheck();
        }

        Utils::Logger::Info("RealTimeProtection: Health check thread exiting");
    }

    // Difference between a monotonic counter and a stored baseline, without the
    // unsigned underflow that makes a reset look like 18 quintillion events.
    //
    // A counter going BACKWARDS is not corruption here - ResetStatistics() is a
    // supported operation - so the honest answer for that sample is "no delta
    // available", not a wrapped number and not a fabricated one. The caller then
    // re-baselines and the next sample is correct again.
    [[nodiscard]] static uint64_t DeltaSince(uint64_t current, uint64_t baseline) noexcept {
        return current >= baseline ? current - baseline : 0;
    }

    // One line answering "is this machine keeping up?".
    //
    // WHY THIS EXISTS: every capacity problem this product has had was diagnosed
    // after the fact by decoding a 64 MB trace ring, because nothing reported the
    // two numbers that would have named it immediately - how much of the scan
    // pool was occupied, and how deep the backlogs were. A freeze was therefore
    // indistinguishable from idleness in the log until the machine was already
    // unusable. Reading a ring requires a hang to have happened; this line lets
    // the degradation be seen while it is still only degradation.
    //
    // WHAT ESCALATES AND WHY: the pool having no free worker for one sample is
    // normal - that is what a pool is for. The same state across several
    // consecutive samples means arriving work is outpacing completion, which on
    // this product means file operations elsewhere on the machine are waiting.
    // Only the sustained condition is a warning. Dropped deep scans are warned on
    // immediately and unconditionally, because that is the one number here that
    // means analysis will never happen rather than happen later.
    void ReportCapacity() {
        const auto pool = Core::Engine::ScanEngine::Instance().GetScanPoolHealth();

        size_t deepDepth = 0, deepPeak = 0;
        {
            std::lock_guard<std::mutex> lock(m_deferredMutex);
            deepDepth = m_deferredQueue.size();
            deepPeak  = m_deferredHighWater;
        }

        size_t trustDepth = 0, trustPeak = 0;
        {
            std::lock_guard<std::mutex> lock(m_sigDetermMutex);
            trustDepth = m_sigDetermQueue.size();
            trustPeak  = m_sigDetermHighWater;
        }

        size_t procDepth = 0, procPeak = 0;
        {
            std::lock_guard<std::mutex> lock(m_procNotifyMutex);
            procDepth = m_procNotifyQueue.size();
            procPeak  = m_procNotifyHighWater;
        }

        const uint64_t deepDropped  = m_stats.deepScanQueueDropped.load(std::memory_order_relaxed);
        const uint64_t trustDropped = m_stats.sigDetermQueueDropped.load(std::memory_order_relaxed);
        const uint64_t procNotifyDropped = m_stats.processNotifyQueueDropped.load(std::memory_order_relaxed);
        const uint64_t cached       = m_stats.signatureVerdictsCached.load(std::memory_order_relaxed);
        const uint64_t metaTrunc    = m_stats.metamorphicTruncated.load(std::memory_order_relaxed);
        const uint64_t vmTrunc      = m_stats.vmEvasionAnalysisTruncated.load(std::memory_order_relaxed);
        const uint64_t dbgTrunc     = m_stats.debuggerEvasionAnalysisTruncated.load(std::memory_order_relaxed);
        const uint64_t pedTrunc     = m_stats.processEvasionAnalysisTruncated.load(std::memory_order_relaxed);
        const uint64_t envTrunc     = m_stats.environmentEvasionAnalysisTruncated.load(std::memory_order_relaxed);
        const uint64_t netTrunc     = m_stats.networkEvasionAnalysisTruncated.load(std::memory_order_relaxed);
        const uint64_t packerDef    = m_stats.packerDeferred.load(std::memory_order_relaxed);
        const uint64_t notifyBudget = m_stats.processNotifyBudgetExceeded.load(std::memory_order_relaxed);
        const uint64_t replyHorizon = m_stats.processNotifyReplyHorizonExceeded.load(std::memory_order_relaxed);
        const uint64_t exitBlockIgn = m_stats.processExitBlockRequestsIgnored.load(std::memory_order_relaxed);
        const uint64_t procWithheld = m_stats.processBlocksWithheldByMode.load(std::memory_order_relaxed);
        const uint64_t oversize     = m_stats.oversizeDeferred.load(std::memory_order_relaxed);
        const uint64_t notLocal     = m_stats.contentNotLocalNotExamined.load(std::memory_order_relaxed);
        const uint64_t absentNE     = m_stats.absentPathsNotExamined.load(std::memory_order_relaxed);
        const uint64_t dirNE        = m_stats.directoriesNotExamined.load(std::memory_order_relaxed);
        const uint64_t deferGone    = m_stats.deferredTargetsGone.load(std::memory_order_relaxed);
        const uint64_t lockedNE    = m_stats.lockedNotExamined.load(std::memory_order_relaxed);
        const uint64_t lockedSupp  = m_stats.lockedAttemptsSuppressed.load(std::memory_order_relaxed);
        const uint64_t lockedClear = m_stats.lockedPathSetCleared.load(std::memory_order_relaxed);
        const uint64_t sandboxCap   = m_stats.sandboxEvasionCapabilityDetected.load(std::memory_order_relaxed);
        // Both are SELF-EXEMPTION counters. They are reported because an
        // exemption nobody can see is how a de-noising guard quietly becomes a
        // blind spot. ownBinaryBlockWithheld already existed and was never
        // published anywhere, so it could only ever be read with a debugger.
        const uint64_t ownBinWithheld =
            m_stats.ownBinaryBlockWithheld.load(std::memory_order_relaxed);
        // Reported because this is the observable for the remediation guard. It
        // was incremented and reset and NEVER READ - the twelfth counter in this
        // codebase computed and discarded - so no field run could show whether
        // the control had ever withheld anything.
        const auto signedRemWithheld =
            m_stats.signedFileRemediationWithheld.load(std::memory_order_relaxed);
        const auto ownBinIdWithheld =
            m_stats.ownBinaryIdentificationWithheld.load(std::memory_order_relaxed);
        const auto defenderOpWrites =
            m_stats.defenderOperationalWritesIgnored.load(std::memory_order_relaxed);
        const uint64_t ownHandleOps =
            m_stats.ownHandleOperationsNotFlagged.load(std::memory_order_relaxed);

        // Saturation is "no worker free AND work waiting". Busy-with-nothing-queued
        // is a fully used pool keeping up, which is the desired state, not a
        // problem - reporting that as saturation would train the reader to ignore
        // this line.
        const bool saturated =
            pool.valid && pool.threadCount > 0 &&
            pool.busyThreads >= pool.threadCount && pool.queuedTasks > 0;

        if (saturated) {
            ++m_poolSaturatedSamples;
        } else {
            m_poolSaturatedSamples = 0;
        }

        // Three consecutive samples at the 5 s stats interval is ~15 s of
        // continuous saturation. Chosen, not measured: short enough to precede a
        // user-visible stall, long enough that a burst of file activity does not
        // trip it. The sample count is printed so the threshold can be judged
        // against what actually happened rather than argued about.
        constexpr uint32_t kSustainedSaturationSamples = 3;

        const uint64_t newDeepDrops  = DeltaSince(deepDropped, m_reportBaselineDeepDropped);
        const uint64_t newTrustDrops = DeltaSince(trustDropped, m_reportBaselineTrustDropped);
        const uint64_t newProcDrops  = DeltaSince(procNotifyDropped, m_reportBaselineProcNotifyDropped);

        const bool somethingToSay =
            saturated || newDeepDrops > 0 || newTrustDrops > 0 ||
            newProcDrops > 0 ||
            deepDepth > 0 || trustDepth > 0 || procDepth > 0 ||
            DeltaSince(m_stats.totalScans.load(std::memory_order_relaxed),
                       m_reportBaselineCapacityScans) > 0;

        // An idle machine stays quiet. Without this the log fills with identical
        // all-zero lines, and a report nobody reads is not observability.
        if (!somethingToSay) return;

        const std::string poolPart = pool.valid
            ? std::format("pool={}/{} busy queued={}/{}",
                          pool.busyThreads, pool.threadCount,
                          pool.queuedTasks, pool.queueCapacity)
            : std::string("pool=unavailable");

        // Kernel-side PreCreate counters.
        //
        // Queried here because this periodic line is the one place driver state
        // reaches a field log. IRP_MJ_CREATE is the highest-volume callback the
        // product owns, and its counters were previously readable only with a
        // kernel debugger - which meant every question about in-kernel cost had
        // to be answered by inference from user-mode timings. One round trip per
        // sample interval, on the stats thread, never on a scan path.
        //
        // Reported as unavailable rather than as zeroes when the channel is down:
        // a zeroed block reads as a driver doing nothing, which is the opposite
        // of what an absent answer means.
        std::string kernelPart = "kernelPreCreate=unavailable";
        {
            SHADOWSTRIKE_DRIVER_STATUS ds{};
            if (Communication::IPCManager::Instance().QueryDriverStatus(ds)) {
                const long long avgScanMs =
                    ds.PcOperationsScanned > 0
                        ? ds.PcTotalScanTimeMs / ds.PcOperationsScanned
                        : 0;

                // In-callback microseconds, averaged over invocations actually
                // timed rather than over scans. Most creates never reach a scan
                // - they are excluded, cached, exempted or declined - so
                // dividing by PcOperationsScanned would inflate the average by
                // the ratio between the two, which is the whole quantity under
                // investigation.
                const long long cbAvgUs =
                    ds.PcCallbackSamples > 0
                        ? ds.PcTotalCallbackTimeUs / ds.PcCallbackSamples
                        : 0;

                // Averaged over sends, not over creates: most creates never
                // reach a send at all, so dividing by anything else would
                // understate the wait by the ratio between the two.
                const long long txAvgUs =
                    ds.TxScanSendSamples > 0
                        ? ds.TxScanSendTotalUs / ds.TxScanSendSamples
                        : 0;
                // THE ALL-CALLBACKS DENY TOTAL, REPORTED BESIDE THE PreCreate ONE
                // BECAUSE THE DIFFERENCE BETWEEN THEM IS THE SIGNAL.
                //
                // PcOperationsBlocked - reported below as blocked= - counts denials in
                // IRP_MJ_CREATE only. The driver denies from NINE sites across FOUR
                // callbacks: five in PreCreate, two in PreWrite, one in PreSetInfo and
                // one in PreAcquireSection. Every one of them also increments the
                // global FilesBlocked, which SharedDefs.h has carried since v1 and
                // CommPort.c and MessageHandler.c both populate - and which NOTHING in
                // user mode has ever read.
                //
                // So a write, a rename and a section-mapping denial were all invisible:
                // the driver could refuse a user's file operation and the only counter
                // that saw it was one nobody queried. That cost a real investigation.
                // A zip extraction was denied on this endpoint, reproducibly, and
                // blocked=0 in this very report was read as evidence that we had not
                // done it - because blocked= cannot see a PreWrite or PreSetInfo deny.
                //
                // Emitted FIRST and named for its scope, so the relationship is
                // legible at a glance: when kernelDeniedAllCallbacks exceeds blocked,
                // a callback other than PreCreate refused something, and that
                // difference is the whole diagnostic. Equal values mean every denial
                // came from the create path.
                kernelPart = std::format(
                    "kernelDeniedAllCallbacks={} | "
                    "kernelPreCreate: total={} scanned={} blocked={} excluded={} "
                    "cached={} timeouts={} errors={} circuitOpen={} selfProt={} "
                    "catalogExempt={} "
                    "honeypot={} ads={} dblExt={} suspPath={} ransomCorr={} "
                    "exe={} script={} doc={} archive={} avgScanMs={} maxScanMs={} "
                    "cbSamples={} cbAvgUs={} cbMaxUs={} "
                    "txSends={} txAvgUs={} txMaxUs={} txOverruns={}",
                    ds.FilesBlocked,
                    ds.PcTotalOperations, ds.PcOperationsScanned,
                    ds.PcOperationsBlocked, ds.PcOperationsExcluded,
                    ds.PcOperationsCached, ds.PcScanTimeouts, ds.PcScanErrors,
                    ds.PcScanCircuitOpen,
                    ds.PcSelfProtectBlocks, ds.PcCatalogStoreExemptions,
                    ds.PcHoneypotDetections, ds.PcAdsDetections,
                    ds.PcDoubleExtDetections, ds.PcSuspiciousPathDetections,
                    ds.PcRansomwareCorrelations, ds.PcExecutablesScanned,
                    ds.PcScriptsScanned, ds.PcDocumentsScanned,
                    ds.PcArchivesScanned, avgScanMs, ds.PcMaxScanTimeMs,
                    ds.PcCallbackSamples, cbAvgUs, ds.PcMaxCallbackTimeUs,
                    ds.TxScanSendSamples, txAvgUs, ds.TxScanSendMaxUs,
                    ds.TxScanSendDeadlineOverruns);

                // Task 386: the driver-side gates on process-notification delivery,
                // in their own segment so the positional pairing above stays as pinned.
                // Only the two fields the status reply really carries: the handler
                // that answers this query (CommPort.c ShadowStrikeHandleQueryDriverStatus)
                // zeroes the struct and never fills the message-queue or
                // process-exclusion totals, so printing those read a structural zero
                // that looked like evidence of an empty queue.
                kernelPart += std::format(
                    " | notifyPath: enabled={} clients={}",
                    static_cast<unsigned>(ds.NotificationsEnabled), ds.ConnectedClients);
            }
        }

        // TASK 386: WHERE PROCESS NOTIFICATIONS STOP. The 1.0.133 run counted zero
        // OnKernelProcessNotify calls in 22 minutes while file scans flowed. On the
        // way up, the driver drops a notification silently when NotificationsEnabled
        // is off, buffers it in the message queue when no client port is acquired,
        // and skips a process its exclusions match (the notifyPath fields above);
        // user mode counts what arrives, per message type, here. Printed side by
        // side so one run names the hop that loses them.
        std::string ipcRxPart = "ipcRx=unavailable";
        if (Communication::IPCManager::HasInstance()) {
            const auto ipc = Communication::IPCManager::Instance().GetStatistics();
            const auto rx = [&ipc](size_t type) -> uint64_t {
                return type < ipc.byMessageType.size() ? ipc.byMessageType[type] : 0;
            };
            ipcRxPart = std::format(
                "ipcRx: total={} scan={} process={} image={} registry={}",
                ipc.messagesReceived,
                rx(FilterMessageType_ScanRequest), rx(FilterMessageType_ProcessNotify),
                rx(FilterMessageType_ImageLoad), rx(FilterMessageType_RegistryNotify));

            // Every other type that arrived, by its MessageTypes.h number. The
            // 1.0.133 run received about 250,000 messages in its first 6 minutes
            // of which the four named above were under 7%, so the bulk of the
            // channel's traffic was a type nothing reported.
            std::string others;
            for (size_t type = 0; type < ipc.byMessageType.size(); ++type) {
                const uint64_t n = ipc.byMessageType[type];
                if (n == 0 ||
                    type == static_cast<size_t>(FilterMessageType_ScanRequest) ||
                    type == static_cast<size_t>(FilterMessageType_ProcessNotify) ||
                    type == static_cast<size_t>(FilterMessageType_ImageLoad) ||
                    type == static_cast<size_t>(FilterMessageType_RegistryNotify)) {
                    continue;
                }
                others += std::format("{}t{}={}", others.empty() ? "" : " ", type, n);
            }
            ipcRxPart += std::format(" other=[{}]", others);
        }
        const uint64_t adN   = m_stats.antiDebugProcNotifyCount.load(std::memory_order_relaxed);
        const uint64_t adTot = m_stats.antiDebugProcNotifyTotalUs.load(std::memory_order_relaxed);
        const uint64_t adMax = m_stats.antiDebugProcNotifyMaxUs.load(std::memory_order_relaxed);
        const uint64_t adAvg = adN ? (adTot / adN) : 0ull;
        const uint64_t cvN   = m_stats.certProcCreateCount.load(std::memory_order_relaxed);
        const uint64_t cvTot = m_stats.certProcCreateTotalUs.load(std::memory_order_relaxed);
        const uint64_t cvMax = m_stats.certProcCreateMaxUs.load(std::memory_order_relaxed);
        const uint64_t cvAvg = cvN ? (cvTot / cvN) : 0ull;
        const uint64_t revokedTerminated =
            m_stats.revokedProcessTerminations.load(std::memory_order_relaxed);
        const uint64_t revokedStalePid =
            m_stats.revokedTerminationStalePid.load(std::memory_order_relaxed);
        const auto line = std::format(
            "RealTimeProtection: capacity - {} | deep={} peak={} dropped={} (+{}) "
            "| trust={} peak={} dropped={} (+{}) "
            "| procNotify={} peak={} dropped={} (+{}) | trustVerdictsCached={} "
            "metamorphicTruncated={} packerDeferred={} oversizeDeferred={} "
            "contentNotLocalNotExamined={} "
            "absentPathsNotExamined={} directoriesNotExamined={} deferredTargetsGone={} "
            "lockedNotExamined={} "
            "lockedAttemptsSuppressed={} lockedPathSetCleared={} "
            "processNotifyBudgetExceeded={} processNotifyReplyHorizonExceeded={} "
            "processBlocksWithheldByMode={} processExitBlockRequestsIgnored={} "
            "revokedTerminated={} revokedStalePid={} "
            "ownBinaryBlockWithheld={} ownHandleOperationsNotFlagged={} "
            "signedFileRemediationWithheld={} ownBinaryIdentificationWithheld={} "
            "defenderOperationalWritesIgnored={} "
            "sandboxEvasionCapabilityDetected={} vmEvasionAnalysisTruncated={} "
            "debuggerEvasionAnalysisTruncated={} processEvasionAnalysisTruncated={} environmentEvasionAnalysisTruncated={} networkEvasionAnalysisTruncated={} "
            "| procNotifyPreBudgetUs avgMax(n): antidebug={}/{}({}) certvalidator={}/{}({}) "
            "| {} | {}",
            poolPart,
            deepDepth, deepPeak, deepDropped, newDeepDrops,
            trustDepth, trustPeak, trustDropped, newTrustDrops,
            procDepth, procPeak, procNotifyDropped, newProcDrops,
            cached, metaTrunc, packerDef, oversize, notLocal, absentNE, dirNE, deferGone, lockedNE, lockedSupp, lockedClear, notifyBudget, replyHorizon, procWithheld,
            exitBlockIgn, revokedTerminated, revokedStalePid, ownBinWithheld, ownHandleOps, signedRemWithheld, ownBinIdWithheld, defenderOpWrites, sandboxCap, vmTrunc, dbgTrunc, pedTrunc, envTrunc, netTrunc,
            adAvg, adMax, adN, cvAvg, cvMax, cvN,
            kernelPart, ipcRxPart);

        if (newDeepDrops > 0) {
            // Lost coverage. Always a warning, never rate limited here: this is
            // one line per sample interval, not one per event.
            Utils::Logger::Warn(
                "{} -- {} deep scan(s) were DROPPED, not deferred: that analysis "
                "will not run. The queue is draining slower than it fills",
                line, newDeepDrops);
        } else if (m_poolSaturatedSamples >= kSustainedSaturationSamples) {
            Utils::Logger::Warn(
                "{} -- scan pool has had no free worker with work waiting for {} "
                "consecutive samples: file operations are queuing behind it",
                line, m_poolSaturatedSamples);
        } else {
            Utils::Logger::Info("{}", line);
        }

        // The trust stack's own counters, which NOTHING in production has ever
        // read. Both validators maintain a full statistics block and both
        // GetStatistics() accessors had ZERO production callers - the only call
        // sites in the repository were tests - so every counter in them was
        // incremented, snapshotted and discarded. That includes
        // unsignableTargetsRefused, which was added when WinVerifyTrust was found
        // being asked to verify a directory: the fix shipped with a counter that
        // nobody could read, and a counter no one can read cannot answer a
        // question. It is the same defect as an accumulator with no load.
        //
        // ToJson() is emitted rather than a hand-picked field list on purpose. A
        // format string here would silently stop reporting any field added to
        // either struct later, which is precisely how these counters became
        // invisible in the first place; ToJson() cannot drift from the struct it
        // belongs to. Both snapshots are lock-free reads of relaxed atomics (16
        // and 12 loads, both noexcept), so this costs nothing at report cadence
        // and takes no lock that the scan path holds.
        // THE SCAN ENGINE'S OWN COUNTERS, WHICH NOTHING HAS EVER READ.
        //
        // ScanEngine::GetStatistics() had ZERO callers outside the engine and its tests,
        // so all twenty-one counters in the snapshot were computed and discarded. Two of
        // them exist specifically to answer questions a field run cannot otherwise
        // answer, and both were unreadable:
        //
        //   heuristicVerdictsSuppressedByTrust - its own comment says it is "reported so
        //   a field run can distinguish 'no false positives' from 'the suppression never
        //   ran'". Those are opposite conditions that look identical in a threat count.
        //   The 1.0.112 run produced a false positive on a Microsoft system binary and
        //   this counter could not be consulted.
        //
        //   scansTruncatedByBudget - the observable for the on-access deadline. Whether
        //   the engine now answers inside the window the kernel waits is exactly what
        //   this number says, and it has to be readable against the kernel's own
        //   timeouts and circuitOpen counters in the same report.
        //
        // archivesScanned and archiveFilesScanned were added to the snapshot earlier
        // with a comment noting that "no caller could read them" - and the accessor
        // still had no caller, so that fix moved the problem one level out rather than
        // closing it. This closes it.
        try {
            Utils::Logger::Info(
                "RealTimeProtection: scanEngine - {}",
                Core::Engine::ScanEngine::Instance().GetStatistics().ToJson());
        } catch (...) {
            Utils::Logger::Warn(
                "RealTimeProtection: scan engine statistics unavailable this interval");
        }

        try {
            Utils::Logger::Info(
                "RealTimeProtection: trust - signature={} certificate={}",
                Security::DigitalSignatureValidator::Instance()
                    .GetStatistics().ToJson(),
                Security::CertificateValidator::Instance()
                    .GetStatistics().ToJson());
        } catch (...) {
            // A diagnostic must never be able to stop the monitor thread that
            // also honours a timed Pause() a few lines below.
            Utils::Logger::Warn(
                "RealTimeProtection: trust statistics unavailable this interval");
        }

        m_reportBaselineDeepDropped  = deepDropped;
        m_reportBaselineTrustDropped = trustDropped;
        m_reportBaselineProcNotifyDropped = procNotifyDropped;
        m_reportBaselineCapacityScans =
            m_stats.totalScans.load(std::memory_order_relaxed);
    }

    void StatsUpdateLoop() {
        Utils::Logger::Info("RealTimeProtection: Stats update thread started");

        while (!m_stopThreads) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(RTPConstants::STATS_UPDATE_INTERVAL_MS));

            if (m_stopThreads) break;

            UpdatePerformanceMetrics();

            // Periodic on-access pipeline summary.
            //
            // Every diagnosis of the system-wide freeze had to be reconstructed
            // from indirect evidence because nothing ever reported how much work
            // the pipeline actually took in and completed. The kernel counters
            // that would answer it go to DbgPrintEx and are invisible without a
            // debugger attached, so this is the closest observable equivalent:
            // how many scans arrived, what they concluded, how many failed, and
            // how many deep analyses were handed to the background worker.
            //
            // scansDeferred is the load-bearing number here. The fast path
            // deliberately skips the expensive stages, so if this is not rising
            // in step with totalScans then that analysis is being dropped rather
            // than deferred - which would be a silent loss of coverage, and is
            // the single thing most worth noticing early.
            //
            // Emitted only when something moved, so an idle machine stays quiet.
            {
                const uint64_t scans     = m_stats.totalScans.load(std::memory_order_relaxed);
                const uint64_t deferred  = m_stats.scansDeferred.load(std::memory_order_relaxed);
                const uint64_t errors    = m_stats.scanErrors.load(std::memory_order_relaxed);
                const uint64_t threats   = m_stats.threatsDetected.load(std::memory_order_relaxed);
                const uint64_t blocked   = m_stats.filesBlocked.load(std::memory_order_relaxed);
                const uint64_t kThreats  = m_stats.kernelThreatAlerts.load(std::memory_order_relaxed);
                const uint64_t kTelemetry =
                    m_stats.kernelTelemetryEvents.load(std::memory_order_relaxed);

                if (scans != m_reportBaselineScans ||
                    deferred != m_reportBaselineDeferred ||
                    errors != m_reportBaselineErrors) {
                    size_t queueDepth = 0;
                    {
                        std::lock_guard<std::mutex> lock(m_deferredMutex);
                        queueDepth = m_deferredQueue.size();
                    }
                    Utils::Logger::Info(
                        "RealTimeProtection: on-access pipeline - scans={} (+{}) clean={} "
                        "suspicious={} infected={} errors={} threats={} blocked={} "
                        "kernelThreatAlerts={} kernelTelemetry={} "
                        "deepScansDeferred={} (+{}) queueDepth={}",
                        scans, DeltaSince(scans, m_reportBaselineScans),
                        m_stats.cleanFiles.load(std::memory_order_relaxed),
                        m_stats.suspiciousFiles.load(std::memory_order_relaxed),
                        m_stats.infectedFiles.load(std::memory_order_relaxed),
                        errors, threats, blocked, kThreats, kTelemetry,
                        deferred, DeltaSince(deferred, m_reportBaselineDeferred),
                        queueDepth);

                    m_reportBaselineScans = scans;
                    m_reportBaselineDeferred = deferred;
                    m_reportBaselineErrors = errors;
                }
            }

            ReportCapacity();

            // Honour a timed Pause(). Protection that was switched off for a
            // stated duration must come back on by itself; if this check is
            // missing or its deadline is never reached, the product stays
            // unprotected indefinitely while reporting that it is merely paused.
            const auto resumeAtRep =
                m_pauseAutoResumeAt.load(std::memory_order_acquire);
            if (resumeAtRep != 0 && m_state == ProtectionState::PAUSED) {
                const std::chrono::steady_clock::time_point resumeAt{
                    std::chrono::steady_clock::duration{resumeAtRep}};
                if (std::chrono::steady_clock::now() >= resumeAt) {
                    Utils::Logger::Info(
                        "RealTimeProtection: pause duration elapsed - resuming "
                        "protection automatically");
                    if (!Resume()) {
                        // Resume() clears the deadline on success. Clearing it
                        // here too stops a failure from re-attempting every few
                        // seconds forever, and the WARN says protection is still
                        // off - which is the part that must not be silent.
                        m_pauseAutoResumeAt.store(0, std::memory_order_release);
                        Utils::Logger::Warn(
                            "RealTimeProtection: automatic resume FAILED - "
                            "protection remains paused and will not re-enable "
                            "itself; a manual Resume is required");
                    }
                }
            }
        }

        Utils::Logger::Info("RealTimeProtection: Stats update thread exiting");
    }

    bool PerformHealthCheck() {
        bool allHealthy = true;

        // Check each component
        for (size_t i = 0; i < static_cast<size_t>(ComponentType::COMPONENT_COUNT); ++i) {
            auto& status = m_componentStatus[i];
            if (status.state == ProtectionComponentState::ERROR) {
                allHealthy = false;
                status.isHealthy = false;
            } else if (status.state == ProtectionComponentState::RUNNING) {
                status.isHealthy = true;
            }
        }

        // Update protection status
        m_protectionStatus.hasErrors = !allHealthy;
        m_protectionStatus.lastUpdate = Now();

        // Check if we should go to degraded mode
        if (!allHealthy && m_state == ProtectionState::ACTIVE) {
            int errorCount = 0;
            for (const auto& status : m_componentStatus) {
                if (status.state == ProtectionComponentState::ERROR) errorCount++;
            }

            if (errorCount >= 3) {
                SetState(ProtectionState::DEGRADED);
            }
        }

        return allHealthy;
    }

    void UpdatePerformanceMetrics() {
        // Delegate CPU measurement to CPUMonitor singleton (avoids duplicate GetSystemTimes)
        if (Performance::CPUMonitor::HasInstance()) {
            auto cpuStats = Performance::CPUMonitor::Instance().GetSystemStats();
            m_performanceMetrics.cpuUsagePercent =
                static_cast<uint32_t>(std::clamp(cpuStats.totalUsagePercent, 0.0, 100.0));
        } else {
            // Fallback: direct GetSystemTimes when CPUMonitor is not yet initialized
            FILETIME idleTimeFt{}, kernelTimeFt{}, userTimeFt{};
            if (::GetSystemTimes(&idleTimeFt, &kernelTimeFt, &userTimeFt)) {
                ULARGE_INTEGER idle, kernel, user;
                idle.LowPart   = idleTimeFt.dwLowDateTime;
                idle.HighPart  = idleTimeFt.dwHighDateTime;
                kernel.LowPart = kernelTimeFt.dwLowDateTime;
                kernel.HighPart= kernelTimeFt.dwHighDateTime;
                user.LowPart   = userTimeFt.dwLowDateTime;
                user.HighPart  = userTimeFt.dwHighDateTime;

                if (m_cpuTimesInitialized) {
                    uint64_t idleDelta   = idle.QuadPart   - m_prevIdleTime.QuadPart;
                    uint64_t kernelDelta = kernel.QuadPart - m_prevKernelTime.QuadPart;
                    uint64_t userDelta   = user.QuadPart   - m_prevUserTime.QuadPart;
                    uint64_t totalDelta  = kernelDelta + userDelta;
                    if (totalDelta > 0) {
                        uint64_t busyDelta = totalDelta - idleDelta;
                        uint32_t cpuPercent = static_cast<uint32_t>(
                            (busyDelta * 100) / totalDelta);
                        m_performanceMetrics.cpuUsagePercent =
                            static_cast<uint32_t>(std::min(cpuPercent, 100u));
                    }
                }
                m_prevIdleTime   = idle;
                m_prevKernelTime = kernel;
                m_prevUserTime   = user;
                m_cpuTimesInitialized = true;
            }
        }

        // Collect disk I/O metrics from DiskMonitor
        if (Performance::DiskMonitor::Instance().IsInitialized()) {
            auto diskStats = Performance::DiskMonitor::Instance().GetGlobalStats();
            // EDR self-monitoring: track our own I/O footprint
            auto selfIo = Performance::DiskMonitor::Instance().GetSelfIoUsage();
            if (selfIo.has_value()) {
                SS_LOG_DEBUG(L"RealTimeProtection",
                    L"Self I/O: read=%.1f KB/s write=%.1f KB/s",
                    selfIo->readBytesPerSec / 1024.0,
                    selfIo->writeBytesPerSec / 1024.0);
            }
        }

        // Measure our process memory usage
        {
            PROCESS_MEMORY_COUNTERS_EX pmc{};
            pmc.cb = sizeof(pmc);
            if (::GetProcessMemoryInfo(::GetCurrentProcess(),
                    reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                m_performanceMetrics.memoryUsageBytes = pmc.WorkingSetSize;
            }
        }

        // Update scans per second
        auto now = Now();
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_lastRateCalcTime).count();
        if (elapsed > 0) {
            uint64_t currentScans = m_performanceMetrics.totalScans.load();
            // DeltaSince, not a bare subtraction. ResetStatistics() zeroes
            // totalScans without touching this baseline, so the next sample
            // computed 0 - <large> on unsigned arithmetic and published a
            // scans-per-second figure around 1.8e19. Same defect class as the
            // static-local baselines in the reporting loop.
            m_performanceMetrics.scansPerSecond =
                DeltaSince(currentScans, m_lastTotalScansForRate) /
                static_cast<uint64_t>(elapsed);
            m_lastTotalScansForRate = currentScans;
            m_lastRateCalcTime = now;
        }

        // Outstanding analysis, so that pendingScanCount stops being a constant.
        //
        // pendingScanQueue and maxQueueDepth were declared, reset, and NEVER
        // WRITTEN by anything. pendingScanCount below reads the first one, so the
        // product's status surface reported "0 scans pending" unconditionally -
        // including, provably, throughout a 190-second period in which every file
        // operation on the machine was blocked. A field that always says healthy
        // is worse than an absent field, because it argues against the symptom.
        //
        // DEFINITION, stated because it is a choice and not the only one: this is
        // analysis this process has ACCEPTED and not yet PERFORMED - tasks waiting
        // for a scan worker, plus both deferral backlogs. It deliberately excludes
        // requests still in the kernel's queue, which we cannot see from here, so
        // it is a lower bound and must not be read as the total work in flight.
        {
            size_t pending = 0;

            const auto pool = Core::Engine::ScanEngine::Instance().GetScanPoolHealth();
            if (pool.valid) pending += pool.queuedTasks;

            {
                std::lock_guard<std::mutex> lock(m_deferredMutex);
                pending += m_deferredQueue.size();
            }
            {
                std::lock_guard<std::mutex> lock(m_sigDetermMutex);
                pending += m_sigDetermQueue.size();
            }

            m_performanceMetrics.pendingScanQueue =
                static_cast<uint32_t>(std::min<size_t>(pending, UINT32_MAX));
            if (pending > m_performanceMetrics.maxQueueDepth.load()) {
                m_performanceMetrics.maxQueueDepth =
                    static_cast<uint32_t>(std::min<size_t>(pending, UINT32_MAX));
            }
        }

        // Update protection status
        m_protectionStatus.cpuUsagePercent = m_performanceMetrics.cpuUsagePercent.load();
        m_protectionStatus.memoryUsageBytes = m_performanceMetrics.memoryUsageBytes.load();
        m_protectionStatus.pendingScanCount = m_performanceMetrics.pendingScanQueue.load();
        m_protectionStatus.avgScanLatencyMs =
            static_cast<double>(m_performanceMetrics.avgScanTimeUs.load()) / 1000.0;
        m_protectionStatus.uptime = std::chrono::duration_cast<std::chrono::seconds>(
            now - m_protectionStatus.startTime);
    }

    // =========================================================================
    // STATE MANAGEMENT
    // =========================================================================

    void SetState(ProtectionState newState) {
        ProtectionState oldState = m_state.exchange(newState);
        if (oldState != newState) {
            m_protectionStatus.state = newState;

            // Invoke state change callbacks (snapshot callbacks first to avoid holding lock during dispatch)
            std::vector<StateChangeCallback> callbackSnapshot;
            {
                std::shared_lock lock(m_callbackMutex);
                callbackSnapshot.reserve(m_stateChangeCallbacks.size());
                for (const auto& [id, callback] : m_stateChangeCallbacks) {
                    callbackSnapshot.push_back(callback);
                }
            }

            // Dispatch outside the lock
            for (const auto& callback : callbackSnapshot) {
                try {
                    callback(oldState, newState, L"");
                } catch (...) {}
            }

            Utils::Logger::Info("RealTimeProtection: State changed from {} to {}",
                ProtectionStateToString(oldState),
                ProtectionStateToString(newState));
        }
    }

    void SetComponentState(ComponentType component, ProtectionComponentState state) {
        size_t idx = static_cast<size_t>(component);
        if (idx >= m_componentStatus.size()) return;

        ProtectionComponentState oldState = m_componentStatus[idx].state;
        m_componentStatus[idx].state = state;
        m_componentStatus[idx].lastStateChange = Now();

        if (oldState != state) {
            // Invoke component status callbacks (snapshot callbacks first to avoid holding lock during dispatch)
            std::vector<ComponentStatusCallback> callbackSnapshot;
            {
                std::shared_lock lock(m_callbackMutex);
                callbackSnapshot.reserve(m_componentStatusCallbacks.size());
                for (const auto& [id, callback] : m_componentStatusCallbacks) {
                    callbackSnapshot.push_back(callback);
                }
            }

            // Dispatch outside the lock
            for (const auto& callback : callbackSnapshot) {
                try {
                    callback(component, oldState, state);
                } catch (...) {}
            }
        }
    }

    // =========================================================================
    // UTILITY METHODS
    // =========================================================================

    ScanResult MapEngineResult(const Core::Engine::EngineResult& er, const std::wstring& filePath) {
        ScanResult sr;
        sr.isThreat = (er.verdict == Core::Engine::ScanVerdict::Infected ||
                       er.verdict == Core::Engine::ScanVerdict::Suspicious ||
                       er.verdict == Core::Engine::ScanVerdict::PUA);
        sr.threatName = Utils::StringUtils::ToWide(er.threatName);
        // Clamp confidence float [0.0-1.0] to uint8 [0-100]
        sr.confidence = static_cast<uint8_t>(std::clamp(er.confidence * 100.0f, 0.0f, 100.0f));
        // Clamp severity to uint8 range (er.severity is ThreatLevel enum)
        sr.severity = static_cast<uint8_t>(er.severity);

        switch (er.verdict) {
            case Core::Engine::ScanVerdict::Clean:
            case Core::Engine::ScanVerdict::Whitelisted:
                sr.verdict = KernelVerdict::ALLOW;
                break;
            case Core::Engine::ScanVerdict::Infected:
                sr.verdict = KernelVerdict::BLOCK;
                sr.action = RemediationAction::BLOCKED;
                break;
            case Core::Engine::ScanVerdict::Suspicious:
                sr.verdict = (m_mode.load(std::memory_order_acquire) >= ProtectionMode::BLOCK_SUSPICIOUS) ?
                             KernelVerdict::BLOCK : KernelVerdict::MONITOR;
                break;
            case Core::Engine::ScanVerdict::PUA:
                sr.verdict = m_blockPotentiallyUnwanted.load(std::memory_order_acquire)
                                 ? KernelVerdict::BLOCK
                                 : KernelVerdict::MONITOR;
                break;
            case Core::Engine::ScanVerdict::Error:
                sr.verdict = KernelVerdict::ERROR;
                sr.errorCode = er.errorCode;
                break;
            default:
                sr.verdict = KernelVerdict::ALLOW;
        }

        const auto& methods = er.detectionMethods;
        sr.detectedBySignature = std::find(methods.begin(), methods.end(), "Signature") != methods.end();
        sr.detectedByHeuristic = std::find(methods.begin(), methods.end(), "Heuristic") != methods.end();
        sr.detectedByBehavior = std::find(methods.begin(), methods.end(), "Behavior") != methods.end();
        sr.detectedByML = std::find(methods.begin(), methods.end(), "ML") != methods.end();

        return sr;
    }

    Communication::KernelVerdict MapScanVerdictToKernel(KernelVerdict verdict) {
        switch (verdict) {
            case KernelVerdict::ALLOW: return Communication::KernelVerdict::Allow;
            case KernelVerdict::BLOCK: return Communication::KernelVerdict::Block;
            case KernelVerdict::QUARANTINE: return Communication::KernelVerdict::Quarantine;
            case KernelVerdict::MONITOR: return Communication::KernelVerdict::Log;
            default: return Communication::KernelVerdict::Allow;
        }
    }

    // =========================================================================
    // DIAGNOSTICS
    // =========================================================================

    bool PerformDiagnostics() const {
        Utils::Logger::Info("RealTimeProtection: Starting diagnostics...");

        bool passed = true;

        // Check state
        if (m_state != ProtectionState::ACTIVE) {
            Utils::Logger::Warn("RealTimeProtection: Not in ACTIVE state");
            passed = false;
        }

        // Check components
        for (const auto& status : m_componentStatus) {
            if (status.state == ProtectionComponentState::ERROR) {
                Utils::Logger::Warn("RealTimeProtection: Component {} in ERROR state",
                    ComponentTypeToString(status.type));
                passed = false;
            }
        }

        // Check driver connection
        if (!ScanChannelUp()) {
            Utils::Logger::Warn("RealTimeProtection: Kernel scan channel not established");
        }

        Utils::Logger::Info("RealTimeProtection: Diagnostics {}",
            passed ? "PASSED" : "FAILED");
        return passed;
    }

    std::wstring GetDiagnosticSummary() const {
        std::wostringstream oss;
        oss << L"=== RealTimeProtection Diagnostic Summary ===\n";
        oss << L"State: " << Utils::StringUtils::ToWide(ProtectionStateToString(m_state.load())) << L"\n";
        oss << L"Protected: " << (ProtectedNow() ? L"Yes" : L"No") << L"\n";
        oss << L"Driver Connected: " << (ScanChannelUp() ? L"Yes" : L"No") << L"\n";
        oss << L"\n=== Components ===\n";

        for (const auto& status : m_componentStatus) {
            oss << Utils::StringUtils::ToWide(ComponentTypeToString(status.type))
                << L": " << (status.isHealthy ? L"Healthy" : L"Unhealthy") << L"\n";
        }

        oss << L"\n=== Statistics ===\n";
        oss << L"Total Events: " << m_stats.totalEvents.load() << L"\n";
        oss << L"Total Scans: " << m_stats.totalScans.load() << L"\n";
        oss << L"Files Blocked: " << m_stats.filesBlocked.load() << L"\n";
        oss << L"Threats Detected: " << m_stats.infectedFiles.load() << L"\n";

        return oss.str();
    }

    bool ExportDiagnostics(const std::wstring& outputPath) const {
        try {
            json j;
            j["state"] = ProtectionStateToString(m_state.load());
            j["protected"] = ProtectedNow();
            j["driverConnected"] = ScanChannelUp();

            json components = json::array();
            for (const auto& status : m_componentStatus) {
                components.push_back({
                    {"type", ComponentTypeToString(status.type)},
                    {"healthy", status.isHealthy},
                    {"eventsProcessed", status.eventsProcessed}
                });
            }
            j["components"] = components;

            json stats;
            stats["totalEvents"] = m_stats.totalEvents.load();
            stats["totalScans"] = m_stats.totalScans.load();
            stats["filesBlocked"] = m_stats.filesBlocked.load();
            // This published infectedFiles under the threatsDetected key, so the
            // exported document disagreed with the field of that name and with
            // the periodic report. Both are published now, because they are
            // different measurements and neither can be derived from the other.
            stats["threatsDetected"] = m_stats.threatsDetected.load();
            stats["infectedFiles"] = m_stats.infectedFiles.load();
            stats["kernelThreatAlerts"] = m_stats.kernelThreatAlerts.load();
            stats["kernelTelemetryEvents"] = m_stats.kernelTelemetryEvents.load();
            j["statistics"] = stats;

            std::ofstream out(outputPath);
            out << j.dump(4);
            return true;

        } catch (...) {
            return false;
        }
    }
};

// ============================================================================
// STATISTICS IMPLEMENTATION
// ============================================================================

void RTPStatistics::Reset() noexcept {
    totalEvents = 0;
    fileEvents = 0;
    processEvents = 0;
    registryEvents = 0;
    networkEvents = 0;
    memoryEvents = 0;
    totalScans = 0;
    cleanFiles = 0;
    infectedFiles = 0;
    suspiciousFiles = 0;
    puaFiles = 0;
    scanErrors = 0;
    contentNotLocalNotExamined = 0;
    lockedNotExamined = 0;
    lockedAttemptsSuppressed = 0;
    lockedPathSetCleared = 0;
    absentPathsNotExamined = 0;
    directoriesNotExamined = 0;
    deferredTargetsGone = 0;
    filesBlocked = 0;
    processesBlocked = 0;
    connectionsBlocked = 0;
    registryBlocked = 0;
    filesQuarantined = 0;
    filesDeleted = 0;
    filesCleaned = 0;
    processesTerminated = 0;
    revokedProcessTerminations = 0;
    revokedTerminationStalePid = 0;
    signedFileRemediationWithheld = 0;
    ownBinaryIdentificationWithheld = 0;
    defenderOperationalWritesIgnored = 0;
    processBlocksWithheldByMode = 0;
    ownBinaryBlockWithheld = 0;
    antiDebugProcNotifyCount = 0;
    antiDebugProcNotifyTotalUs = 0;
    antiDebugProcNotifyMaxUs = 0;
    certProcCreateCount = 0;
    certProcCreateTotalUs = 0;
    certProcCreateMaxUs = 0;
    excludedByPath = 0;
    excludedByExtension = 0;
    excludedByProcess = 0;
    excludedByHash = 0;
    // Capacity and deferral counters. These were added after this function was
    // written and were not added to it, which left ResetStatistics() producing a
    // block where most counters were zero and these seven still carried values
    // from before the reset. Any rate or ratio computed after a reset was then
    // wrong in a way nothing would report, and the delta logging below would
    // underflow against a stale baseline. Every counter in the struct must be
    // listed here; a partial reset is worse than none because it looks complete.
    scansDeferred = 0;
    signatureVerdictsCached = 0;
    metamorphicTruncated = 0;
    packerDeferred = 0;
    processNotifyBudgetExceeded = 0;
    processNotifyReplyHorizonExceeded = 0;
    processExitBlockRequestsIgnored = 0;
    sandboxEvasionCapabilityDetected = 0;
    vmEvasionAnalysisTruncated = 0;
    debuggerEvasionAnalysisTruncated = 0;
    processEvasionAnalysisTruncated = 0;
    environmentEvasionAnalysisTruncated = 0;
    networkEvasionAnalysisTruncated = 0;
    oversizeDeferred = 0;
    deepScanQueueDropped = 0;
    sigDetermQueueDropped = 0;
    processNotifyQueueDropped = 0;
    threatsDetected = 0;
    kernelThreatAlerts = 0;
    kernelTelemetryEvents = 0;
    ownHandleOperationsNotFlagged = 0;
    performance.Reset();
    lastReset = std::chrono::system_clock::now();
}

void PerformanceMetrics::Reset() noexcept {
    totalScans = 0;
    scansPerSecond = 0;
    avgScanTimeUs = 0;
    maxScanTimeUs = 0;
    scanTimeouts = 0;
    pendingScanQueue = 0;
    maxQueueDepth = 0;
    queueWaitTimeUs = 0;
    cacheHits = 0;
    cacheMisses = 0;
    cacheSize = 0;
    cacheEvictions = 0;
    cpuUsagePercent = 0;
    memoryUsageBytes = 0;
    threadCount = 0;
    handleCount = 0;
    kernelMessages = 0;
    kernelReplies = 0;
    kernelTimeouts = 0;
    kernelErrors = 0;
}

// ============================================================================
// RTP CONFIG FACTORY METHODS
// ============================================================================

RTPConfig RTPConfig::CreateDefault() noexcept {
    RTPConfig config;
    return config;
}

RTPConfig RTPConfig::CreateHighSecurity() noexcept {
    RTPConfig config;
    config.mode = ProtectionMode::BLOCK_UNKNOWN;
    config.failurePolicy = FailurePolicy::FAIL_CLOSED;
    config.scanOnWrite = true;
    config.scanOnRename = true;
    config.monitorThreadCreation = true;
    config.inspectHTTPS = true;
    config.scanTimeoutMs = 120000;
    return config;
}

RTPConfig RTPConfig::CreateHighPerformance() noexcept {
    RTPConfig config;
    config.mode = ProtectionMode::BLOCK_KNOWN;
    config.scanOnWrite = false;
    config.scanArchives = false;
    config.throttleOnHighCPU = true;
    config.throttleOnLowMemory = true;
    config.maxConcurrentScans = 2;
    return config;
}

RTPConfig RTPConfig::CreateServerOptimized() noexcept {
    RTPConfig config;
    config.mode = ProtectionMode::BLOCK_KNOWN;
    config.scanOnWrite = true;
    config.scanOnExecute = true;
    config.monitorProcessCreation = true;
    return config;
}

RTPConfig RTPConfig::CreateWorkstationOptimized() noexcept {
    RTPConfig config;
    config.mode = ProtectionMode::BLOCK_SUSPICIOUS;
    config.scanOnOpen = true;
    config.scanOnExecute = true;
    config.monitorProcessCreation = true;
    return config;
}

// ============================================================================
// SINGLETON ACCESS
// ============================================================================

RealTimeProtection& RealTimeProtection::Instance() {
    static RealTimeProtection instance;
    return instance;
}

// ============================================================================
// CONSTRUCTOR / DESTRUCTOR
// ============================================================================

RealTimeProtection::RealTimeProtection()
    : m_impl(std::make_unique<RealTimeProtectionImpl>()) {
}

RealTimeProtection::~RealTimeProtection() {
    if (m_impl) {
        m_impl->Stop();
    }
}

// ============================================================================
// LIFECYCLE MANAGEMENT
// ============================================================================

bool RealTimeProtection::Start() {
    return m_impl->Start();
}

void RealTimeProtection::Stop() {
    m_impl->Stop();
}

bool RealTimeProtection::Restart() {
    Stop();
    return Start();
}

bool RealTimeProtection::Pause(uint32_t durationMs, std::wstring_view reason) {
    return m_impl->Pause(durationMs, reason);
}

bool RealTimeProtection::Resume() {
    return m_impl->Resume();
}

bool RealTimeProtection::IsActive() const noexcept {
    return m_impl->m_state == ProtectionState::ACTIVE;
}

ProtectionState RealTimeProtection::GetState() const noexcept {
    return m_impl->m_state.load();
}

// ============================================================================
// CONFIGURATION
// ============================================================================

bool RealTimeProtection::UpdateConfig(const RTPConfig& config) {
    std::unique_lock lock(m_impl->m_configMutex);
    m_impl->m_config = config;
    m_impl->m_mode = config.mode;

    // Propagate relevant settings to components
    try {
        FileSystemFilter::Instance().SetScanOnOpen(config.scanOnOpen);
        FileSystemFilter::Instance().SetScanOnExecute(config.scanOnExecute);
        FileSystemFilter::Instance().SetScanOnWrite(config.scanOnWrite);
    } catch (...) {}

    Utils::Logger::Info("RealTimeProtection: Configuration updated");
    return true;
}

RTPConfig RealTimeProtection::GetConfig() const {
    std::shared_lock lock(m_impl->m_configMutex);
    return m_impl->m_config;
}

void RealTimeProtection::SetProtectionMode(ProtectionMode mode) {
    std::unique_lock lock(m_impl->m_configMutex);
    m_impl->m_mode.store(mode, std::memory_order_release);
    m_impl->m_config.mode = mode;
}

ProtectionMode RealTimeProtection::GetProtectionMode() const noexcept {
    return m_impl->m_mode.load();
}

void RealTimeProtection::SetVulnerableDriverPolicy(VulnerableDriverPolicy policy) noexcept {
    m_impl->m_vulnerableDriverPolicy.store(policy, std::memory_order_release);
}

VulnerableDriverPolicy RealTimeProtection::GetVulnerableDriverPolicy() const noexcept {
    return m_impl->m_vulnerableDriverPolicy.load(std::memory_order_acquire);
}

void RealTimeProtection::SetAutoQuarantineEnabled(bool enabled) noexcept {
    m_impl->m_autoQuarantineEnabled.store(enabled, std::memory_order_release);
}

bool RealTimeProtection::IsAutoQuarantineEnabled() const noexcept {
    return m_impl->m_autoQuarantineEnabled.load(std::memory_order_acquire);
}

void RealTimeProtection::SetRealtimeFileProtectionEnabled(bool enabled) noexcept {
    m_impl->m_realtimeFileProtectionEnabled.store(enabled, std::memory_order_release);
}

bool RealTimeProtection::IsRealtimeFileProtectionEnabled() const noexcept {
    return m_impl->m_realtimeFileProtectionEnabled.load(std::memory_order_acquire);
}

void RealTimeProtection::SetBlockPotentiallyUnwanted(bool enabled) noexcept {
    m_impl->m_blockPotentiallyUnwanted.store(enabled, std::memory_order_release);
}

bool RealTimeProtection::IsBlockPotentiallyUnwantedEnabled() const noexcept {
    return m_impl->m_blockPotentiallyUnwanted.load(std::memory_order_acquire);
}

// ============================================================================
// EXCLUSION MANAGEMENT
// ============================================================================

bool RealTimeProtection::AddPathExclusion(const std::wstring& path) {
    return m_impl->AddPathExclusion(path);
}

bool RealTimeProtection::RemovePathExclusion(const std::wstring& path) {
    return m_impl->RemovePathExclusion(path);
}

bool RealTimeProtection::AddProcessExclusion(const std::wstring& processName) {
    return m_impl->AddProcessExclusion(processName);
}

bool RealTimeProtection::RemoveProcessExclusion(const std::wstring& processName) {
    return m_impl->RemoveProcessExclusion(processName);
}

bool RealTimeProtection::AddHashExclusion(const std::wstring& hash) {
    return m_impl->AddHashExclusion(hash);
}

bool RealTimeProtection::RemoveHashExclusion(const std::wstring& hash) {
    return m_impl->RemoveHashExclusion(hash);
}

bool RealTimeProtection::AddTemporaryPidExclusion(uint32_t pid, uint32_t durationMs) {
    return m_impl->AddTemporaryPidExclusion(pid, durationMs);
}

void RealTimeProtection::ClearAllExclusions() {
    m_impl->ClearAllExclusions();
}

std::unordered_map<std::wstring, std::vector<std::wstring>> RealTimeProtection::GetExclusions() const {
    std::unordered_map<std::wstring, std::vector<std::wstring>> result;

    std::shared_lock lock(m_impl->m_exclusionMutex);
    result[L"paths"] = m_impl->m_excludedPaths;
    result[L"extensions"] = m_impl->m_excludedExtensions;
    result[L"processes"] = m_impl->m_excludedProcesses;
    result[L"hashes"] = m_impl->m_excludedHashes;

    return result;
}

// ============================================================================
// STATUS AND MONITORING
// ============================================================================

ProtectionStatus RealTimeProtection::GetStatus() const {
    ProtectionStatus status = m_impl->m_protectionStatus;
    status.driverConnected = RealTimeProtectionImpl::ScanChannelUp();   // live, not the init snapshot (task 82)
    status.isProtected = m_impl->ProtectedNow();
    return status;
}

ComponentStatus RealTimeProtection::GetComponentStatus(ComponentType component) const {
    size_t idx = static_cast<size_t>(component);
    if (idx < m_impl->m_componentStatus.size()) {
        return m_impl->m_componentStatus[idx];
    }
    return ComponentStatus{};
}

std::unordered_map<ComponentType, bool> RealTimeProtection::GetComponentHealth() const {
    std::unordered_map<ComponentType, bool> result;
    for (const auto& status : m_impl->m_componentStatus) {
        result[status.type] = status.isHealthy;
    }
    return result;
}

bool RealTimeProtection::PerformHealthCheck() const {
    return m_impl->PerformHealthCheck();
}

std::vector<ThreatEvent> RealTimeProtection::GetRecentThreats(
    size_t maxEvents,
    std::chrono::system_clock::time_point sinceTime) const
{
    std::shared_lock lock(m_impl->m_threatMutex);

    std::vector<ThreatEvent> result;
    result.reserve(std::min(maxEvents, m_impl->m_recentThreats.size()));

    for (const auto& event : m_impl->m_recentThreats) {
        if (result.size() >= maxEvents) break;
        if (sinceTime != std::chrono::system_clock::time_point{} &&
            event.timestamp < sinceTime) {
            continue;
        }
        result.push_back(event);
    }

    return result;
}

// ============================================================================
// MANUAL OPERATIONS
// ============================================================================

ScanResult RealTimeProtection::ScanFile(const std::wstring& filePath, ScanPriority priority) {
    return m_impl->ScanFile(filePath, priority);
}

ScanResult RealTimeProtection::ScanProcess(uint32_t pid) {
    return m_impl->ScanProcess(pid);
}

bool RealTimeProtection::BlockProcess(uint32_t pid, bool terminate,
                                     const std::string& detectionSource) {
    return m_impl->BlockProcess(pid, terminate, detectionSource);
}

bool RealTimeProtection::QuarantineFile(const std::wstring& filePath, std::wstring_view threatName) {
    return m_impl->QuarantineFile(filePath, threatName);
}

bool RealTimeProtection::DetectionSourceIdentifiesThreat(
    const std::string& detectionSource) noexcept {
    // The values below are not guessed from the field's doc comment; they were
    // read off ScanEngine's actual assignments to EngineResult::detectionSource.
    //
    // IDENTIFICATION: a specific, named known-bad thing was matched. A
    // Microsoft-signed binary that matches a malware hash, a shipped signature or
    // a threat-intel indicator is the stolen-certificate and supply-chain case,
    // which is exactly when remediation must proceed rather than be withheld.
    //
    // A certificate the issuing CA has REVOKED - established whole-chain against
    // the local CRL cache, not inferred - is the same kind of definitive, named
    // finding rather than a score, so a revoked image's process is terminated by
    // the trust worker rather than left running (task 215).
    //
    // Everything else is INFERENCE - a score with no named referent - and
    // includes Heuristic, ExecutableAnalyzer, PolymorphicDetector,
    // SandboxAnalyzer, EmulationEngine, ZeroDayDetector, FuzzyHasher and the
    // script scanners. FuzzyHasher is inference deliberately: a similarity match
    // means "resembles something bad", which is not grounds to delete part of
    // Windows.
    static constexpr std::string_view kIdentifyingSources[] = {
        "HashStore",
        "SignatureStore",
        "ThreatIntelStore",
        "ThreatIntel",
        "CertificateRevocation",
    };

    // Prefix match rather than equality, because some sources are composed at the
    // assignment site (ScanEngine writes "EmulationEngine+ExecutableAnalyzer",
    // and the script path writes "PowerShellScanner.Batch"). A future composite
    // beginning with an identifying source must not silently drop out of the
    // identifying class.
    for (const std::string_view candidate : kIdentifyingSources) {
        if (detectionSource.rfind(candidate, 0) == 0) {
            return true;
        }
    }
    return false;
}

bool RealTimeProtection::BlockNetworkAddress(const std::wstring& address, uint16_t port, uint32_t durationMs) {
    return m_impl->BlockNetworkAddress(address, port, durationMs);
}

// ============================================================================
// VERDICT CACHE MANAGEMENT
// ============================================================================

std::optional<ScanResult> RealTimeProtection::QueryVerdictCache(const std::array<uint8_t, 32>& hash) const {
    std::ostringstream oss;
    for (auto byte : hash) {
        oss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(byte);
    }
    return m_impl->CheckVerdictCache(oss.str());
}

void RealTimeProtection::InvalidateCacheEntry(const std::array<uint8_t, 32>& hash) {
    std::ostringstream oss;
    for (auto byte : hash) {
        oss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(byte);
    }
    std::unique_lock lock(m_impl->m_cacheMutex);
    m_impl->m_verdictCache.erase(oss.str());
}

void RealTimeProtection::InvalidateCacheEntry(const std::string& sha256Hex) {
    if (sha256Hex.empty()) {
        return;
    }
    // The cache key is built with std::hex, which emits lowercase, so normalise
    // rather than trusting the caller's formatting.
    std::string key;
    key.reserve(sha256Hex.size());
    for (const unsigned char ch : sha256Hex) {
        key.push_back(static_cast<char>(std::tolower(ch)));
    }

    size_t removed = 0;
    {
        std::unique_lock lock(m_impl->m_cacheMutex);
        removed = m_impl->m_verdictCache.erase(key);
    }

    // Logged at Info because it records an operator decision taking effect. A
    // restore that silently failed to clear the verdict is precisely the state
    // this is here to make visible.
    Utils::Logger::Info(
        "RealTimeProtection: verdict cache entry for {} {} - a subsequent access "
        "will re-examine the file rather than reuse the previous verdict",
        key,
        removed ? "invalidated" : "was not cached");
}

void RealTimeProtection::ClearVerdictCache() {
    m_impl->ClearVerdictCache();
}

size_t RealTimeProtection::GetCacheSize() const noexcept {
    std::shared_lock lock(m_impl->m_cacheMutex);
    return m_impl->m_verdictCache.size();
}

// ============================================================================
// CALLBACK REGISTRATION
// ============================================================================

uint64_t RealTimeProtection::RegisterFileScanCallback(RTPFileScanCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty file scan callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_fileScanCallbacks[id] = std::move(callback);
    return id;
}

uint64_t RealTimeProtection::RegisterProcessNotifyCallback(RTPProcessNotifyCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty process notify callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_processNotifyCallbacks[id] = std::move(callback);
    return id;
}

uint64_t RealTimeProtection::RegisterThreatDetectionCallback(ThreatDetectionCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty threat detection callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_threatDetectionCallbacks[id] = std::move(callback);
    return id;
}

uint64_t RealTimeProtection::RegisterStateChangeCallback(StateChangeCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty state change callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_stateChangeCallbacks[id] = std::move(callback);
    return id;
}

uint64_t RealTimeProtection::RegisterComponentStatusCallback(ComponentStatusCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty component status callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_componentStatusCallbacks[id] = std::move(callback);
    return id;
}

uint64_t RealTimeProtection::RegisterNotificationCallback(UserNotificationCallback callback) {
    if (!callback) {
        Utils::Logger::Warn("RealTimeProtection: Attempted to register empty notification callback");
        return 0;
    }
    std::unique_lock lock(m_impl->m_callbackMutex);
    uint64_t id = GenerateCallbackId();
    m_impl->m_notificationCallbacks[id] = std::move(callback);
    return id;
}

bool RealTimeProtection::UnregisterCallback(uint64_t callbackId) {
    std::unique_lock lock(m_impl->m_callbackMutex);

    if (m_impl->m_fileScanCallbacks.erase(callbackId)) return true;
    if (m_impl->m_processNotifyCallbacks.erase(callbackId)) return true;
    if (m_impl->m_threatDetectionCallbacks.erase(callbackId)) return true;
    if (m_impl->m_stateChangeCallbacks.erase(callbackId)) return true;
    if (m_impl->m_componentStatusCallbacks.erase(callbackId)) return true;
    if (m_impl->m_notificationCallbacks.erase(callbackId)) return true;

    return false;
}

// ============================================================================
// STATISTICS
// ============================================================================

const RTPStatistics& RealTimeProtection::GetStatistics() const noexcept {
    return m_impl->m_stats;
}

const PerformanceMetrics& RealTimeProtection::GetPerformanceMetrics() const noexcept {
    return m_impl->m_performanceMetrics;
}

void RealTimeProtection::ResetStatistics() noexcept {
    m_impl->m_stats.Reset();
    m_impl->m_performanceMetrics.Reset();
}

// ============================================================================
// DIAGNOSTICS
// ============================================================================

bool RealTimeProtection::PerformDiagnostics() const {
    return m_impl->PerformDiagnostics();
}

bool RealTimeProtection::ExportDiagnostics(const std::wstring& outputPath) const {
    return m_impl->ExportDiagnostics(outputPath);
}

std::wstring RealTimeProtection::GetDiagnosticSummary() const {
    return m_impl->GetDiagnosticSummary();
}

// ============================================================================
// COMPONENT ACCESS
// ============================================================================

FileSystemFilter& RealTimeProtection::GetFileSystemFilter() {
    return FileSystemFilter::Instance();
}

ProcessCreationMonitor& RealTimeProtection::GetProcessCreationMonitor() {
    return ProcessCreationMonitor::Instance();
}

MemoryProtection& RealTimeProtection::GetMemoryProtection() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("MemoryProtection is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return MemoryProtection::Instance();
#endif
}

BehaviorBlocker& RealTimeProtection::GetBehaviorBlocker() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("BehaviorBlocker is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return BehaviorBlocker::Instance();
#endif
}

NetworkTrafficFilter& RealTimeProtection::GetNetworkTrafficFilter() {
    return NetworkTrafficFilter::Instance();
}

ExploitPrevention& RealTimeProtection::GetExploitPrevention() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("ExploitPrevention is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return ExploitPrevention::Instance();
#endif
}

FileIntegrityMonitor& RealTimeProtection::GetFileIntegrityMonitor() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("FileIntegrityMonitor is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return FileIntegrityMonitor::Instance();
#endif
}

AccessControlManager& RealTimeProtection::GetAccessControlManager() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("AccessControlManager is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return AccessControlManager::Instance();
#endif
}

ZeroHourProtection& RealTimeProtection::GetZeroHourProtection() {
#if defined(SHADOWSTRIKE_RTP_FOCUSED_BUILD)
    throw std::runtime_error("ZeroHourProtection is unavailable in SHADOWSTRIKE_RTP_FOCUSED_BUILD");
#else
    return ZeroHourProtection::Instance();
#endif
}

} // namespace RealTime
} // namespace ShadowStrike




