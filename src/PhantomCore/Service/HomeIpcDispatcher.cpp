/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file HomeIpcDispatcher.cpp
 * @brief Implementation of the HomeIpcDispatcher — the service-side IPC
 *        handler that wires every PhantomHome UI command verb to its backend.
 *
 * Handler inventory (v2 CommandType values):
 *   199  AuthHandshake          — validate IpcAuthToken; mark client auth'd
 *   10   GetStatus              — global mode, paused state, module count
 *   250  GetDashboard           — headline + recommendation + threat counts
 *   30   UpdateConfig           — globalMode shortcut + Home/* key writes
 *   31   GetConfig              — read Home/* config prefix
 *   200  ListModules            — orchestrator + catalog cross-reference
 *   201  SetModuleEnabled       — enable/disable a named module
 *   202  SetModuleMode          — change ProtectionMode for a named module
 *   210  PauseProtection        — pause all modules for N minutes
 *   211  ResumeProtection       — resume paused modules
 *   20   StartScan              — start fast/full/custom scan async
 *   21   StopScan               — cancel an in-progress scan
 *   222  GetScanProgress        — poll scan progress by scan id
 *   230  ListQuarantine         — paginated quarantine item list
 *   50   QuarantineAction       — restore / delete / deleteAll
 *   240  GetReports             — paginated historical event reports
 *   270  ListPGTIFeeds          — enumerate PGTI feed status
 *   271  SetPGTIFeedEnabled     — enable/disable a PGTI feed
 *   272  RefreshPGTIFeeds       — force-refresh PGTI feeds
 *   290  GetRecommendations     — list active recommendations
 *   291  DismissRecommendation  — dismiss a recommendation by id
 *   280  GetZeroTrustState      — query ZeroTrustGuard config
 *   281  SetZeroTrustConfig     — update ZeroTrustGuard config
 *   282  AnswerZeroTrustPrompt  — resolve a pending ZeroTrust prompt
 *   283  RevokeZeroTrustDecision — withdraw a standing always-allow / always-block
 *   260  SubscribeEvents        — acknowledged; push is auto
 *
 * Security contract:
 *   - Every handler except AuthHandshake requires IsClientAuthenticated().
 *   - All JSON payloads are depth-validated before field extraction.
 *   - List handlers cap result sets at 200 items.
 *   - Sensitive handlers (UpdateConfig/SetSetting/SetZeroTrustConfig) log
 *     only verb + key list, never values.
 *
 * @author ShadowStrike Security Team
 * @version 1.0.0
 * @date 2026
 */

#include "pch.h"
#include "HomeIpcDispatcher.hpp"
// For InvalidateCacheEntry on a quarantine restore - see the restore
// branch of QuarantineAction below.
#include "../RealTime/RealTimeProtection.hpp"
#include "../Update/ProgramUpdater.hpp"
#include "../Diagnostics/DiagTrace.hpp"
#include "ServiceCommunicator.hpp"
#include "ScanScheduleDecision.hpp"
#include "IpcAuthToken.hpp"
#include "EventPush.hpp"

#include <algorithm>
#include <limits>

// PhantomHome subsystems
#include "../../Products/Community/PhantomHome/HomeProductOrchestrator.hpp"
#include "../../Products/Community/PhantomHome/UI/Shared/ModuleCatalog.hpp"
#include "../../Products/Community/PhantomHome/ThreatIntel/PgtiFeedManager.hpp"
#include "../../Products/Community/PhantomHome/Recommendations/RecommendationsEngine.hpp"
#include "../../Products/Community/PhantomHome/HeadlineState/HeadlineStateService.hpp"
#include "../../Products/Community/PhantomHome/Reports/HomeReportsStore.hpp"
#include "../../Products/Community/PhantomHome/ZeroTrustGuard/ZeroTrustGuard.hpp"
#include "../../Products/Community/PhantomHome/ZeroTrustGuard/ZeroTrustPromptQueue.hpp"

// PhantomCore subsystems
#include "../Core/Engine/ScanEngine.hpp"
#include "../Core/Engine/QuarantineManager.hpp"
#include "../Utils/HashUtils.hpp"
#include "ScanDetections.hpp"
#include "../Config/ConfigManager.hpp"
#include "../Utils/Logger.hpp"

// Standard library
#include <atomic>
#include <charconv>
#include <chrono>
#include <ctime>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <variant>
#include <vector>

// Third-party
#include <nlohmann/json.hpp>

// Windows SDK
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

namespace ShadowStrike::Service {

using namespace ShadowStrike::Products::Home;
using namespace ShadowStrike::Products::Home::ThreatIntel;
using namespace ShadowStrike::Products::Home::Recommendations;
using namespace ShadowStrike::Products::Home::HeadlineState;
using namespace ShadowStrike::Products::Home::ZeroTrust;
using namespace ShadowStrike::PhantomHome::Reports;
using namespace ShadowStrike::Products::Home::UI;
using namespace ShadowStrike::Core::Engine;
using ShadowStrike::Config::ConfigManager;

// ============================================================================
// Constants
// ============================================================================

static constexpr const wchar_t* kLogCat        = L"HomeIpc";
static constexpr std::uint32_t  kProtocolVer   = 1u;
static constexpr std::size_t    kMaxListItems  = 200u;

// Scan targets NAMED in a progress reply. The COUNT reported alongside is
// always exact; this caps only the list, because the reply is polled about
// twice a second and a several-hundred-file selection would otherwise put the
// whole path set on the wire on every poll. A caller needs enough to name
// what is being scanned, not to reconstruct the selection.
static constexpr std::size_t    kMaxReportedScanTargets = 8u;
static constexpr std::size_t    kMaxResponseBytes = 512u * 1024u;  // 512 KiB
static constexpr std::uint32_t  kMaxJsonDepth  = 8u;
static constexpr std::uint32_t  kMaxJsonNodes  = 4096u;

void LogBroadcastResult(const wchar_t* context, std::size_t delivered) noexcept {
    if (delivered == 0u) {
        SS_LOG_DEBUG(kLogCat, L"%ls broadcast had no authenticated subscribers", context ? context : L"event");
    }
}

// ============================================================================
// JSON helpers (service-side, independent of Messages.hpp)
// ============================================================================

namespace {

/// Depth + node counter to guard against deeply-nested / excessively-wide JSON.
struct JsonValidator {
    std::uint32_t nodes{ 0 };
    std::uint32_t maxDepth;

    [[nodiscard]] bool Visit(const nlohmann::json& j, std::uint32_t depth = 0) noexcept {
        if (depth > maxDepth) return false;
        if (++nodes > kMaxJsonNodes) return false;
        if (j.is_binary()) return false;
        if (j.is_object() || j.is_array()) {
            for (const auto& child : j) {
                if (!Visit(child, depth + 1)) return false;
            }
        }
        return true;
    }
};

[[nodiscard]] bool ValidateJson(const nlohmann::json& j) noexcept {
    JsonValidator v{ 0, kMaxJsonDepth };
    return v.Visit(j);
}

[[nodiscard]] nlohmann::json MakeErrorResponse(std::string_view code,
                                               std::string_view message) {
    return nlohmann::json{
        {"ok",    false},
        {"error", {
            {"code",    std::string(code)},
            {"message", std::string(message)}
        }}
    };
}

[[nodiscard]] nlohmann::json MakeOk() {
    return nlohmann::json{{"ok", true}};
}

/// Parse raw JSON string and validate depth/node constraints.
/// Returns a discarded json on parse failure; an empty (but not discarded)
/// object ({}) when the depth/node limit is exceeded.
[[nodiscard]] nlohmann::json SafeParse(std::string_view raw) noexcept {
    auto j = nlohmann::json::parse(raw, nullptr, /*allow_exceptions=*/false);
    if (j.is_discarded()) return j;
    if (!ValidateJson(j)) return nlohmann::json::object(); // depth exceeded
    return j;
}

template<typename T>
[[nodiscard]] std::optional<T> Field(const nlohmann::json& obj,
                                     std::string_view key) noexcept {
    try {
        const auto it = obj.find(key);
        if (it == obj.end()) return std::nullopt;
        return it->template get<T>();
    } catch (...) { return std::nullopt; }
}

/// Convert a ConfigValue variant to a nlohmann::json node.
[[nodiscard]] nlohmann::json ConfigValueToJson(const Config::ConfigValue& cv) {
    return std::visit([](const auto& v) -> nlohmann::json {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>)           return nullptr;
        else if constexpr (std::is_same_v<T, bool>)                return v;
        else if constexpr (std::is_same_v<T, int32_t>)             return v;
        else if constexpr (std::is_same_v<T, int64_t>)             return v;
        else if constexpr (std::is_same_v<T, uint32_t>)            return v;
        else if constexpr (std::is_same_v<T, uint64_t>)            return v;
        else if constexpr (std::is_same_v<T, double>)              return v;
        else if constexpr (std::is_same_v<T, std::string>)         return v;
        else if constexpr (std::is_same_v<T, std::wstring>)        return "<wstring>";
        else if constexpr (std::is_same_v<T, std::vector<std::string>>) {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& s : v) arr.push_back(s);
            return arr;
        }
        else if constexpr (std::is_same_v<T, std::vector<int64_t>>) {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& x : v) arr.push_back(x);
            return arr;
        }
        else if constexpr (std::is_same_v<T, std::map<std::string,std::string>>) {
            nlohmann::json obj = nlohmann::json::object();
            for (const auto& [k,val] : v) obj[k] = val;
            return obj;
        }
        return nullptr;
    }, cv);
}

/// Convert a std::wstring to std::string (narrow UTF-8 best-effort).
[[nodiscard]] std::string WideToNarrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, w.data(),
        static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<std::size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
        out.data(), need, nullptr, nullptr);
    return out;
}

/// Standing zero-trust decisions for 280's response, so the UI can list and revoke them (283).
[[nodiscard]] nlohmann::json ZeroTrustDecisionsJson() {
    using Queue = ::ShadowStrike::Products::Home::ZeroTrust::ZeroTrustPromptQueue;
    nlohmann::json out = nlohmann::json::array();
    for (const auto& d : Queue::Instance().StandingDecisions()) {
        const char* kind = d.kind == Queue::DecisionKind::DenyPath       ? "denyPath"
                         : d.kind == Queue::DecisionKind::AllowPublisher ? "allowPublisher"
                                                                         : "allowPath";
        out.push_back({{"kind", kind}, {"subject", WideToNarrow(d.subject)}});
    }
    return out;
}

/// Convert a UTF-8 std::string to std::wstring. A naive char-by-char copy
/// truncates UTF-8 multi-byte sequences and silently corrupts non-ASCII file
/// paths supplied by the UI; the engine then either fails to find files or,
/// worse, scans an unintended target. MultiByteToWideChar with CP_UTF8 is the
/// only correct conversion.
[[nodiscard]] std::wstring NarrowToWide(std::string_view s) {
    if (s.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<std::size_t>(need), L'\0');
    const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        s.data(), static_cast<int>(s.size()), out.data(), need);
    if (written <= 0) return {};
    return out;
}

} // anonymous namespace

// ============================================================================
// PIMPL
// ============================================================================

struct HomeIpcDispatcher::Impl {
    // ---- Pause state --------------------------------------------------------
    //
    // The original implementation spawned a detached std::thread that held a
    // bare `this` pointer and dereferenced Impl members (pauseEndTime, the
    // mutex, the atomic flag) *after* signalling the resume side-effects.
    // On service shutdown the detached thread continued to touch Impl members
    // after this object was destroyed — undefined behaviour even though the
    // singleton lives for the process lifetime, because std::terminate races
    // and pending DllMain teardown can disturb member storage.
    //
    // A std::jthread joined by Impl's destructor eliminates the dangling-this
    // window; a stop_token gates the resume side-effects so a shutdown does
    // not flip protection state on its way out.
    mutable std::mutex                                      pauseMutex;
    std::condition_variable                                 pauseCv;
    std::optional<std::chrono::steady_clock::time_point>    pauseEndTime;
    std::atomic<bool>                                       pauseTimerActive{false};
    std::jthread                                            pauseTimerThread;

    // ---- Scan scheduler -----------------------------------------------------
    // A single background thread (same jthread + stop_token discipline as the
    // pause timer) that fires the startup quick scan once and the weekly full
    // scan at the configured day/hour. Started from Install() after ScanEngine
    // is up; joined by this destructor. Launches go through LaunchScan with
    // onlyIfIdle=true, so a scheduled scan never stacks on a running one.
    mutable std::mutex                                      scanSchedMutex;
    std::condition_variable                                 scanSchedCv;
    std::optional<int>                                      lastScheduledScanYday;
    std::jthread                                            scanSchedulerThread;

    ~Impl() {
        // Request stop then notify so each timer wakes and observes the token
        // before std::jthread's own destructor joins. Without the notify, the
        // wait predicate is never re-evaluated and the join blocks indefinitely.
        if (pauseTimerThread.joinable()) {
            pauseTimerThread.request_stop();
        }
        pauseCv.notify_all();
        if (scanSchedulerThread.joinable()) {
            scanSchedulerThread.request_stop();
        }
        scanSchedCv.notify_all();
    }

    void ScheduleResume(std::chrono::seconds delay) {
        {
            std::lock_guard<std::mutex> lk(pauseMutex);
            pauseEndTime = std::chrono::steady_clock::now() + delay;
        }
        pauseCv.notify_all();

        if (pauseTimerActive.exchange(true)) {
            // An active timer thread is already waiting; it observes the new
            // deadline via the predicate when the CV wakes it up above.
            return;
        }

        if (pauseTimerThread.joinable()) {
            // Previous timer thread has finished (pauseTimerActive was false).
            // Drain it cleanly before re-arming.
            pauseTimerThread.request_stop();
            pauseTimerThread.join();
        }

        pauseTimerThread = std::jthread([this](std::stop_token stoken) {
            // Always release the active flag, regardless of how we exit.
            struct ActiveGuard {
                std::atomic<bool>& flag;
                ~ActiveGuard() { flag.store(false, std::memory_order_release); }
            } guard{pauseTimerActive};

            bool ranToCompletion = false;
            {
                std::unique_lock<std::mutex> lk(pauseMutex);
                while (!stoken.stop_requested() && pauseEndTime.has_value()) {
                    const auto target = *pauseEndTime;
                    pauseCv.wait_until(lk, target, [&] {
                        return stoken.stop_requested()
                            || !pauseEndTime.has_value()
                            || *pauseEndTime != target;
                    });
                    if (stoken.stop_requested()) return;
                    if (!pauseEndTime.has_value()) return;
                    if (std::chrono::steady_clock::now() >= *pauseEndTime) {
                        pauseEndTime.reset();
                        ranToCompletion = true;
                        break;
                    }
                    // Deadline was moved; loop and wait on the new target.
                }
            }

            if (!ranToCompletion || stoken.stop_requested()) return;

            HomeProductOrchestrator::Instance().ResumeAllModules();

            const auto ev = Events::BuildProtectionStateChanged(
                "active", "auto-resume after timed pause");
            if (!ev.empty()) {
                const auto delivered = ServiceCommunicator::Instance().BroadcastEvent(
                    CommandType::ProtectionStateChanged, ev);
                LogBroadcastResult(L"auto-resume protection-state", delivered);
            }
        });
    }

    [[nodiscard]] std::int64_t PauseRemainingSec() const {
        std::lock_guard<std::mutex> lk(pauseMutex);
        if (!pauseEndTime) return 0;
        const auto now = std::chrono::steady_clock::now();
        if (now >= *pauseEndTime) return 0;
        return static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                *pauseEndTime - now).count());
    }

    // ---- Active scan tracking -----------------------------------------------
    struct ScanRecord {
        std::string           scanId;
        std::atomic<float>    percent{0.0f};
        std::atomic<uint64_t> itemsScanned{0};
        std::atomic<uint64_t> threatsFound{0};
        std::atomic<bool>     cancelRequested{false};

        //
        // WHAT THE SCAN IS, not merely how far along it is.
        //
        // Without these the only progress surface can describe any scan in one
        // way, and it picked "Quick Scan" - so a right-click scan of a single
        // file was reported to the user as a Quick Scan of their whole machine.
        // The scope was known at StartScan and thrown away one statement later.
        //
        // Guarded by stateMutex rather than made atomic because they are
        // strings, and the reply already takes that lock to read stateStr.
        //
        std::string              scope{"fast"};
        std::vector<std::string> targets;
        std::size_t              targetCount{0};

        //
        // THE ENGINE'S OWN PROGRESS FIELDS. Every one of these is produced by
        // ScanBatch's emitter - the only emitter QuickScan, FullScan and
        // CustomScan reach - and every one was discarded here.
        //
        // totalBytes IS ABSENT DELIBERATELY. The engine cannot know it without
        // stat-ing every file before the scan begins, so it is genuinely
        // unset rather than merely unreported, and carrying a constant zero
        // to a progress bar would be the defect this change removes.
        //
        std::atomic<uint64_t> totalFiles{0};
        std::atomic<uint64_t> bytesScanned{0};
        std::atomic<uint64_t> elapsedMs{0};
        std::atomic<uint64_t> estimatedRemainingMs{0};
        std::atomic<uint64_t> filesPerSecond{0};
        std::atomic<uint64_t> bytesPerSecond{0};

        mutable std::mutex    stateMutex;
        std::string           stateStr{"running"};
        std::wstring          currentPath;
        std::future<DirectoryScanResult> future;

        //
        // WHAT THE SCAN FOUND, kept so the user can act on it.
        //
        // The watcher used to read the DirectoryScanResult for its statistics
        // and destroy it, so a scan could report "3 threats found" and nothing
        // in the product could say which three. Guarded by stateMutex, and
        // written BEFORE stateStr becomes "completed" under the same lock, so a
        // poll that sees the terminal state always sees the list with it.
        //
        std::vector<ScanDetections::Detection> detections;
        std::size_t           detectionsOmitted{0};

        // Start order, for retention. Assigned by AddScan.
        std::uint64_t         sequence{0};

        // Set when the watcher has taken the result and will touch nothing
        // more. Only a finished record may be discarded, and only a finished
        // one may be acted on.
        std::atomic<bool>     finished{false};
    };

    mutable std::shared_mutex                             scanMutex;
    std::map<std::string, std::shared_ptr<ScanRecord>>   activeScans;
    std::atomic<std::uint64_t>                           scanIdCounter{0};

    [[nodiscard]] std::string NewScanId() {
        return "scan-" + std::to_string(++scanIdCounter);
    }

    std::atomic<std::uint64_t>                           scanSequence{0};

    // BOUNDED. Records were never removed, so the registry grew by one per scan
    // for the life of the service. That was small while a record held
    // counters; with a detection list attached it is not. The oldest FINISHED
    // records go first; a running scan is never discarded, because its own
    // progress poll would then answer "not found" mid-scan.
    void AddScan(std::shared_ptr<ScanRecord> rec) {
        std::unique_lock<std::shared_mutex> lk(scanMutex);
        rec->sequence = ++scanSequence;
        activeScans[rec->scanId] = std::move(rec);

        std::vector<ScanDetections::RetentionEntry> entries;
        entries.reserve(activeScans.size());
        for (const auto& kv : activeScans) {
            entries.push_back({kv.second->sequence,
                               kv.second->finished.load(std::memory_order_acquire)});
        }
        const auto evict = ScanDetections::SelectEvictions(std::move(entries));
        if (evict.empty()) {
            return;
        }
        for (auto it = activeScans.begin(); it != activeScans.end();) {
            if (std::find(evict.begin(), evict.end(), it->second->sequence) != evict.end()) {
                it = activeScans.erase(it);
            } else {
                ++it;
            }
        }
    }

    [[nodiscard]] std::shared_ptr<ScanRecord> FindScan(const std::string& id) const {
        std::shared_lock<std::shared_mutex> lk(scanMutex);
        const auto it = activeScans.find(id);
        return it != activeScans.end() ? it->second : nullptr;
    }

    // Compact active-scan summary for the status poll: whether any scan is still
    // running, and a representative percent (items / totalFiles). The tray surfaces
    // this as live progress in its tooltip when Home/UX/ShowScanProgress is on.
    // Reports the LEAST-complete running scan so the indicator stays up while any
    // scan is still working. totalFiles can be 0 before the engine has enumerated,
    // which reads as 0% rather than a fabricated number.
    struct ActiveScanInfo { bool active = false; int percent = 0; };
    [[nodiscard]] ActiveScanInfo ActiveScanSnapshot() const {
        ActiveScanInfo info;
        std::shared_lock<std::shared_mutex> lk(scanMutex);
        for (const auto& kv : activeScans) {
            const auto& rec = kv.second;
            if (rec->finished.load(std::memory_order_acquire)) continue;
            bool running;
            {
                std::lock_guard<std::mutex> slk(rec->stateMutex);
                running = (rec->stateStr == "running");
            }
            if (!running) continue;
            const std::uint64_t total = rec->totalFiles.load(std::memory_order_acquire);
            const std::uint64_t done  = rec->itemsScanned.load(std::memory_order_acquire);
            int pct = 0;
            if (total > 0) {
                pct = static_cast<int>((done * 100) / total);
                if (pct < 0) pct = 0; else if (pct > 100) pct = 100;
            }
            if (!info.active || pct < info.percent) {
                info.active  = true;
                info.percent = pct;
            }
        }
        return info;
    }

    // Launches a scan through the SAME tracked path the IPC StartScan uses: a
    // ScanRecord published in activeScans, progress broadcast over ServiceCommunicator,
    // and a detached watcher that collects the outcome and records it to
    // HomeReportsStore. Shared by the IPC handler and the scan scheduler / removable-
    // media hook, so a scheduled or on-insert scan is tracked and visible exactly like
    // a manual one. scope is "fast" | "full" | "custom" (custom uses paths). When
    // onlyIfIdle is true (the automatic callers), it returns "" without launching if a
    // scan is already running, so background scans never stack. Returns the scanId, or
    // "" if not launched. Defined out-of-line below, after the helpers it uses.
    std::string LaunchScan(ServiceCommunicator& svc, const std::string& scope,
                           std::vector<std::wstring> paths, bool onlyIfIdle);

    // Starts the scan-scheduler thread (idempotent). Called from Install() once
    // ScanEngine is up. The thread settles past boot, fires the startup quick scan
    // if enabled, then wakes once a minute to fire the weekly scheduled scan.
    void StartScanScheduler() {
        if (scanSchedulerThread.joinable()) return;  // already running
        scanSchedulerThread = std::jthread([this](std::stop_token stoken) {
            // Boot settle so a startup scan does not pile onto a busy boot; wakes
            // early on shutdown via scanSchedCv.
            {
                std::unique_lock<std::mutex> lk(scanSchedMutex);
                scanSchedCv.wait_for(lk, std::chrono::seconds(90),
                                     [&] { return stoken.stop_requested(); });
            }
            if (stoken.stop_requested()) return;

            if (ConfigManager::Instance().GetValue<bool>(
                    "Home/Scan/QuickScanOnStartup", false)) {
                (void)LaunchScan(ServiceCommunicator::Instance(), "fast", {}, true);
            }

            while (!stoken.stop_requested()) {
                {
                    std::unique_lock<std::mutex> lk(scanSchedMutex);
                    scanSchedCv.wait_for(lk, std::chrono::minutes(1),
                                         [&] { return stoken.stop_requested(); });
                }
                if (stoken.stop_requested()) return;
                MaybeRunScheduledScan();
            }
        });
    }

    // Fires the weekly full scan when the configured day/hour is reached, at most
    // once per day. FULL per the owner's scheduled-scan choice; onlyIfIdle so it
    // never stacks on a running scan. The day/hour/slot decision is the pure,
    // unit-tested IsScheduledScanDue; the yday guard is advanced only on a launch
    // that actually started, so a scan busy at the slot minute is retried next tick.
    void MaybeRunScheduledScan() {
        const bool enabled =
            ConfigManager::Instance().GetValue<bool>("Home/Scan/ScheduledScan", true);
        const auto day =
            ConfigManager::Instance().GetValue<std::uint32_t>("Home/Scan/ScheduledDay", 7u);
        const auto hour =
            ConfigManager::Instance().GetValue<std::uint32_t>("Home/Scan/ScheduledHour", 2u);

        const std::time_t now = std::time(nullptr);
        std::tm lt{};
        if (localtime_s(&lt, &now) != 0) return;

        std::optional<int> lastYday;
        {
            std::lock_guard<std::mutex> lk(scanSchedMutex);
            lastYday = lastScheduledScanYday;
        }
        if (!IsScheduledScanDue(enabled, day, hour,
                                lt.tm_wday, lt.tm_hour, lt.tm_yday, lastYday)) {
            return;
        }
        const std::string id =
            LaunchScan(ServiceCommunicator::Instance(), "full", {}, true);
        if (!id.empty()) {
            std::lock_guard<std::mutex> lk(scanSchedMutex);
            lastScheduledScanYday = lt.tm_yday;
        }
    }

    // ---- Config key allow-list ----------------------------------------------
    //
    // ConfigManager::SetValue accepts arbitrary string keys. Even with the
    // "Home/" prefix gate, untrusted callers could submit pathological keys
    // (excessive length, embedded control bytes, traversal sequences) that
    // bloat the config store or surface oddly in audit trails. Bound the
    // suffix length and reject control characters and ".." segments.
    [[nodiscard]] static bool IsAllowedConfigKey(std::string_view key) noexcept {
        static constexpr std::size_t kMaxConfigKeyLen = 256u;
        if (key.size() <= 5u || key.size() > kMaxConfigKeyLen) return false;
        if (key.substr(0, 5) != "Home/") return false;

        for (std::size_t i = 5; i < key.size(); ++i) {
            const unsigned char c = static_cast<unsigned char>(key[i]);
            if (c < 0x20 || c == 0x7F) return false;     // control bytes
            if (c == '\\' || c == '\"') return false;     // never legitimate
        }
        // Reject any ".." segment to block path-traversal-shaped keys.
        if (key.find("..") != std::string_view::npos) return false;
        // Reject consecutive or trailing separators.
        if (key.find("//") != std::string_view::npos) return false;
        if (key.back() == '/') return false;
        return true;
    }

    [[nodiscard]] static bool IsAllowedConfigPrefix(std::string_view prefix) noexcept {
        if (prefix == "Home/") return true;
        return IsAllowedConfigKey(prefix);
    }
};

// ============================================================================
// Singleton
// ============================================================================

HomeIpcDispatcher& HomeIpcDispatcher::Instance() {
    static HomeIpcDispatcher instance;
    return instance;
}

HomeIpcDispatcher::HomeIpcDispatcher()
    : m_impl(std::make_unique<Impl>()) {}

HomeIpcDispatcher::~HomeIpcDispatcher() = default;

// ============================================================================
// LaunchScan - the single tracked scan-launch path
// ============================================================================

std::string HomeIpcDispatcher::Impl::LaunchScan(
    ServiceCommunicator& svc, const std::string& scope,
    std::vector<std::wstring> paths, bool onlyIfIdle) {

    Impl* impl = this;

    // Background callers (the scheduler, the removable-media hook) pass
    // onlyIfIdle=true so they never stack a scan on top of a running one. The IPC
    // handler passes false to preserve its behaviour (a user may scan whenever).
    if (onlyIfIdle && impl->ActiveScanSnapshot().active) {
        return std::string();
    }

    auto rec = std::make_shared<ScanRecord>();
    rec->scanId = impl->NewScanId();
    const std::string scanId = rec->scanId;
    rec->scope = scope;

    // Custom targets recorded before the work starts (capped for the poll wire).
    if (scope == "custom" && !paths.empty()) {
        std::lock_guard<std::mutex> lk(rec->stateMutex);
        rec->targetCount = paths.size();
        rec->targets.clear();
        for (const auto& w : paths) {
            if (rec->targets.size() >= kMaxReportedScanTargets) break;
            rec->targets.push_back(WideToNarrow(w));
        }
    }

    // Publish the record before spawning work, so an early progress event or a
    // fast-completing scan cannot observe an empty map and drop completion.
    impl->AddScan(rec);

    ScanProgressCallback progressCb =
        [impl, scanId, &svc](const ScanProgress& p) mutable {
            auto r = impl->FindScan(scanId);
            if (!r) return;
            r->percent.store(p.percentComplete, std::memory_order_relaxed);
            r->itemsScanned.store(p.filesScanned, std::memory_order_relaxed);
            r->totalFiles.store(p.totalFiles, std::memory_order_relaxed);
            r->bytesScanned.store(p.bytesScanned, std::memory_order_relaxed);
            r->filesPerSecond.store(p.filesPerSecond, std::memory_order_relaxed);
            r->bytesPerSecond.store(p.bytesPerSecond, std::memory_order_relaxed);
            r->elapsedMs.store(
                static_cast<uint64_t>(p.elapsed.count() > 0 ? p.elapsed.count() : 0),
                std::memory_order_relaxed);
            r->estimatedRemainingMs.store(
                static_cast<uint64_t>(p.estimatedRemaining.count() > 0
                                      ? p.estimatedRemaining.count() : 0),
                std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lk(r->stateMutex);
                r->currentPath = p.currentFile;
            }
            const auto ev = Events::BuildScanProgressEvent(
                scanId,
                static_cast<int>(p.percentComplete),
                p.filesScanned,
                r->threatsFound.load(std::memory_order_relaxed));
            if (!ev.empty()) {
                const auto delivered = svc.BroadcastEvent(CommandType::ScanProgressEvent, ev);
                LogBroadcastResult(L"scan progress", delivered);
            }
        };

    if (scope == "full") {
        rec->future = std::async(std::launch::async,
            [progressCb = std::move(progressCb)]() mutable {
                return ScanEngine::Instance().FullScan(std::move(progressCb));
            });
    } else if (scope == "custom") {
        rec->future = std::async(std::launch::async,
            [p2 = std::move(paths), progressCb = std::move(progressCb)]() mutable {
                return ScanEngine::Instance().CustomScan(p2, std::move(progressCb));
            });
    } else {
        rec->future = std::async(std::launch::async,
            [progressCb = std::move(progressCb)]() mutable {
                return ScanEngine::Instance().QuickScan(std::move(progressCb));
            });
    }

    // Detached watcher: collect the outcome once the scan finishes and record it.
    // Captures the Impl (process-singleton), so it is safe to outlive this call.
    std::thread([impl, localId = scanId]() mutable {
        auto r = impl->FindScan(localId);
        if (!r) return;
        if (!r->future.valid()) {
            r->finished.store(true, std::memory_order_release);
            return;
        }
        std::uint64_t infected = 0;
        bool failed = false;
        ScanDetections::Collected collected;
        try {
            const DirectoryScanResult out = r->future.get();
            infected = out.statistics.filesInfected;
            collected = ScanDetections::Collect(out.results);
        } catch (const std::exception& ex) {
            failed = true;
            SS_LOG_ERROR(kLogCat, L"Scan [%hs] failed: %hs", localId.c_str(), ex.what());
        } catch (...) {
            failed = true;
            SS_LOG_ERROR(kLogCat, L"Scan [%hs] failed with a non-standard exception",
                         localId.c_str());
        }
        r->threatsFound.store(infected, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(r->stateMutex);
            r->detections        = std::move(collected.items);
            r->detectionsOmitted = collected.omitted;
            r->stateStr = failed ? "failed" : "completed";
        }
        r->percent.store(100.0f, std::memory_order_relaxed);
        const auto scanned = r->itemsScanned.load(std::memory_order_relaxed);
        const auto elapsed =
            static_cast<std::int64_t>(r->elapsedMs.load(std::memory_order_relaxed));
        if (!failed) {
            HomeReportsStore::Instance().RecordScanCompleted(localId, scanned, infected, elapsed);
        } else {
            ReportEntry entry{};
            entry.kind          = ReportKind::ScanCompleted;
            entry.severity      = ReportSeverity::Medium;
            entry.module        = "ScanEngine";
            entry.title         = "Scan did not finish";
            entry.description   =
                "The scan stopped before completing, so its results cover "
                "only the files reached up to that point.";
            entry.action        = "None";
            entry.scan_id       = localId;
            entry.files_scanned = scanned;
            entry.threats_found = infected;
            entry.duration_ms   = elapsed;
            HomeReportsStore::Instance().Record(std::move(entry));
        }
        r->finished.store(true, std::memory_order_release);
    }).detach();

    return scanId;
}

// ============================================================================
// Install
// ============================================================================

void HomeIpcDispatcher::Install(ServiceCommunicator& svc) {
    SS_LOG_INFO(kLogCat, L"Installing HomeIpcDispatcher handlers");

    Impl* impl = m_impl.get();

    // ── Uniform auth guard ─────────────────────────────────────────────────────
    // Returns true (= handled, error reply sent) when the client is NOT auth'd.
    auto CheckAuth = [&svc](std::uint64_t clientId,
                             std::uint64_t requestId,
                             CommandType   cmd) -> bool {
        if (!svc.IsClientAuthenticated(clientId)) {
            SS_LOG_WARN(kLogCat,
                L"Unauthenticated client %llu attempted verb %u — rejected",
                clientId, static_cast<uint32_t>(cmd));
            const auto r = MakeErrorResponse("unauthenticated",
                "AuthHandshake required before this verb");
            svc.SendResponseEnvelope(clientId, cmd, requestId, r.dump());
            return true;
        }
        return false;
    };

    // ── JSON parse guard ───────────────────────────────────────────────────────
    // On failure sends an error reply and returns an empty (non-discarded) object.
    auto ParseOrReject = [&svc](std::uint64_t   clientId,
                                 std::uint64_t   requestId,
                                 CommandType     cmd,
                                 std::string_view raw) -> nlohmann::json {
        if (raw.size() > 1u << 20u) {  // 1 MiB hard cap
            svc.SendResponseEnvelope(clientId, cmd, requestId,
                MakeErrorResponse("payload_too_large",
                    "JSON payload exceeds 1 MiB").dump());
            return nlohmann::json{};
        }
        auto j = SafeParse(raw);
        if (j.is_discarded()) {
            svc.SendResponseEnvelope(clientId, cmd, requestId,
                MakeErrorResponse("validation_failed",
                    "JSON parse failed or structure limit exceeded").dump());
            return nlohmann::json{};
        }
        return j;
    };

    // ==========================================================================
    // 199 — AuthHandshake
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::AuthHandshake,
        [&svc](std::uint64_t clientId, std::uint32_t sessionId,
               std::uint64_t requestId, std::string_view raw)
    {
        SS_LOG_INFO(kLogCat, L"AuthHandshake clientId=%llu session=%u req=%llu",
            clientId, sessionId, requestId);

        const auto sendErr = [&](std::string_view code, std::string_view msg) {
            svc.SendResponseEnvelope(clientId, CommandType::AuthHandshake, requestId,
                MakeErrorResponse(code, msg).dump());
        };

        if (raw.size() > 1u << 20u) { sendErr("payload_too_large", ""); return; }

        auto j = SafeParse(raw);
        if (j.is_discarded()) { sendErr("validation_failed", "bad JSON"); return; }

        const auto protoVer = Field<std::uint32_t>(j, "protocolVersion");
        if (!protoVer || *protoVer != kProtocolVer) {
            nlohmann::json e = MakeErrorResponse("version_mismatch",
                "Unsupported protocol version");
            e["expected"] = kProtocolVer;
            svc.SendResponseEnvelope(clientId, CommandType::AuthHandshake, requestId,
                e.dump());
            return;
        }

        const auto token = Field<std::string>(j, "token");
        if (!token || token->empty()) { sendErr("auth_failed", "Missing token"); return; }

        if (!IpcAuthToken::Verify(sessionId, *token)) {
            // ------------------------------------------------------------------
            // This used to "self-heal" by calling EnsureForSession() right here,
            // on the IPC handler thread. EnsureForSession does WTSQueryUserToken,
            // resolves the user's profile path and then WRITES THE TOKEN FILE -
            // all blocking, and all while holding the token cache lock.
            //
            // That write goes through our own minifilter. The kernel then asks
            // user mode for a verdict on it, and the thread that must produce
            // that verdict is this one, currently blocked inside the write. Every
            // other process's file operations queue behind it, so the whole
            // machine stalls until the scan deadline expires. The owner observed
            // exactly this: the system freezes the instant the UI displays
            // "Authenticating the service session", frees for three to five
            // seconds when the handshake times out and the UI reports
            // "Service connection interrupted, retrying", then freezes again on
            // the next attempt.
            //
            // Commit 760a4557 created the window this runs in: provisioning was
            // moved to a detached thread so Start() could complete, which means
            // the service reports RUNNING before the token file exists. The UI
            // connects into that gap, Verify misses, and the miss used to be
            // repaired on the worst possible thread.
            //
            // An IPC handler must never perform file I/O. Report not-ready and
            // let the client retry - it already does, on a timer - while the
            // provisioning thread does the write where blocking is harmless.
            // ------------------------------------------------------------------
            SS_DIAG("SvcAuth", "AuthHandshake token miss clientId=%llu session=%u"
                               " -> replying auth_not_ready (no I/O on this thread)",
                    clientId, sessionId);

            IpcAuthToken::RequestProvisionAsync(sessionId);

            SS_LOG_WARN(kLogCat,
                L"AuthHandshake not ready clientId=%llu session=%u "
                L"(token not yet provisioned; provisioning requested, client should retry)",
                clientId, sessionId);

            nlohmann::json e = MakeErrorResponse("auth_not_ready",
                "Session token is still being provisioned; retry shortly");
            e["retryable"] = true;
            svc.SendResponseEnvelope(clientId, CommandType::AuthHandshake, requestId,
                e.dump());
            return;
        }

        svc.MarkClientAuthenticated(clientId);
        SS_LOG_INFO(kLogCat, L"AuthHandshake SUCCESS clientId=%llu session=%u",
            clientId, sessionId);
        SS_DIAG("SvcAuth", "AuthHandshake SUCCESS clientId=%llu session=%u",
                clientId, sessionId);
        svc.SendResponseEnvelope(clientId, CommandType::AuthHandshake, requestId,
            nlohmann::json{{"ok", true}}.dump());
    });

    // ==========================================================================
    // 10 — GetStatus
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetStatus,
        [&svc, impl, CheckAuth](std::uint64_t clientId, std::uint32_t,
                                 std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetStatus)) return;
        SS_LOG_INFO(kLogCat, L"GetStatus clientId=%llu req=%llu", clientId, requestId);

        const auto& orch     = HomeProductOrchestrator::Instance();
        const bool  paused   = orch.IsPaused();
        const auto  modules  = orch.GetStatus();
        const bool  running  = orch.IsRunning();
        const bool  initialized = orch.IsInitialized();
        const int   gMode    = ConfigManager::Instance().GetValue<int>(
            "Home/GlobalMode", static_cast<int>(ProtectionMode::Balanced));
        const auto failedCount = std::count_if(modules.begin(), modules.end(),
            [](const auto& m) { return m.state == ModuleState::Failed; });
        const std::string health = !running && !initialized
            ? "critical"
            : (failedCount == 0 ? "healthy" : "atRisk");
        const auto rawPausedRemainingSec = impl->PauseRemainingSec();
        const std::uint32_t pausedRemainingSec =
            rawPausedRemainingSec <= 0
                ? 0u
                : (rawPausedRemainingSec > static_cast<decltype(rawPausedRemainingSec)>(
                       std::numeric_limits<std::uint32_t>::max())
                       ? std::numeric_limits<std::uint32_t>::max()
                       : static_cast<std::uint32_t>(rawPausedRemainingSec));

        // UX preference consumed by the tray process (Home/UX/ShowTrayIcon). The
        // tray polls GetStatus every few seconds and has no other channel to read
        // config, so it is surfaced here. Default true; purely cosmetic - hiding
        // the icon never affects protection.
        const bool showTrayIcon = ConfigManager::Instance().GetValue<bool>(
            "Home/UX/ShowTrayIcon", true);

        // Threat popup (Home/UX/ShowThreatPopup), also consumed by the tray over this
        // same poll - the tray has no other channel. Surface the flag plus the newest
        // ThreatDetected report: its monotonic id lets the tray tell a genuinely new
        // threat from a repeat across polls, and a short title gives the balloon its
        // text. HomeReportsStore is the same source GetDashboard reads, fed live by the
        // AlertSystem->reports bridge. Only the id and a bounded title cross the wire;
        // the file path / details stay OUT of the tray balloon (the user clicks through
        // to the UI, which already shows them), so no untrusted path reaches the popup.
        const bool showThreatPopup = ConfigManager::Instance().GetValue<bool>(
            "Home/UX/ShowThreatPopup", true);
        // Home/UX/NotificationSound gates whether local-alert balloons make a sound
        // (the tray adds NIIF_NOSOUND when off). Same poll channel; default true.
        const bool notificationSound = ConfigManager::Instance().GetValue<bool>(
            "Home/UX/NotificationSound", true);
        // Home/UX/ShowScanProgress: the tray shows live scan progress in its tooltip
        // while a scan runs. Surface the flag plus a compact active-scan summary.
        const bool showScanProgress = ConfigManager::Instance().GetValue<bool>(
            "Home/UX/ShowScanProgress", true);
        const auto scanInfo = impl->ActiveScanSnapshot();
        // Home/Update/NotifyBeforeRestart: when an applied update needs a reboot, the
        // tray notifies the user (the product never force-reboots). ProgramUpdater owns
        // the reboot-required state; read it guarded by HasInstance.
        const bool notifyBeforeRestart = ConfigManager::Instance().GetValue<bool>(
            "Home/Update/NotifyBeforeRestart", true);
        const bool rebootPending =
            ::ShadowStrike::Update::ProgramUpdater::HasInstance() &&
            ::ShadowStrike::Update::ProgramUpdater::Instance().IsRebootRequired();
        std::uint64_t lastThreatId = 0;
        std::string   lastThreatTitle;
        {
            ReportQuery tq;
            tq.kind        = ReportKind::ThreatDetected;
            tq.max_entries = 1;  // newest only; Query walks newest -> oldest
            const auto latest = HomeReportsStore::Instance().Query(tq);
            if (!latest.empty()) {
                lastThreatId    = latest.front().id;
                lastThreatTitle = latest.front().title;
                if (lastThreatTitle.size() > 160) lastThreatTitle.resize(160);
            }
        }

        nlohmann::json resp{
            {"ok",                true},
            {"health",            health},
            {"globalMode",        gMode},
            {"paused",            paused},
            {"pausedRemainingSec", pausedRemainingSec},
            {"pausedSecondsRemaining", pausedRemainingSec},
            {"pausedMinutesRemaining", static_cast<std::uint32_t>((pausedRemainingSec + 59u) / 60u)},
            {"failedModulesCount", static_cast<std::uint32_t>(failedCount)},
            {"modulesCount",      static_cast<std::uint32_t>(modules.size())},
            {"showTrayIcon",      showTrayIcon},
            {"showThreatPopup",   showThreatPopup},
            {"notificationSound", notificationSound},
            {"showScanProgress",  showScanProgress},
            {"scanActive",        scanInfo.active},
            {"scanPercent",       scanInfo.percent},
            {"notifyBeforeRestart", notifyBeforeRestart},
            {"rebootPending",     rebootPending},
            {"lastThreatId",      lastThreatId},
            {"lastThreatTitle",   lastThreatTitle}
        };
        // Dump with the replace handler: lastThreatTitle is stored content bounded here
        // by byte length, which can clip a multi-byte UTF-8 sequence; replace keeps the
        // poll response always serialisable instead of throwing on a crafted title.
        svc.SendResponseEnvelope(clientId, CommandType::GetStatus, requestId,
            resp.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
    });

    // ==========================================================================
    // 250 — GetDashboard
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetDashboard,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetDashboard)) return;
        SS_LOG_INFO(kLogCat, L"GetDashboard clientId=%llu req=%llu", clientId, requestId);

        const auto headline = HeadlineStateService::Instance().Snapshot();
        const auto recs     = RecommendationsEngine::Instance().Snapshot();

        ReportQuery q;
        q.kind        = ReportKind::ThreatDetected;
        q.max_entries = 100;
        const auto threats = HomeReportsStore::Instance().Query(q);

        nlohmann::json resp{
            {"ok",                   true},
            {"headlineState",        StateToString(headline.state)},
            {"primaryKey",           headline.primaryKey},
            {"secondaryKey",         headline.secondaryKey},
            {"criticalCount",        headline.criticalCount},
            {"atRiskCount",          headline.atRiskCount},
            {"recommendationsCount", static_cast<std::uint32_t>(recs.size())},
            {"recentThreatsCount",   static_cast<std::uint32_t>(threats.size())}
        };
        svc.SendResponseEnvelope(clientId, CommandType::GetDashboard, requestId, resp.dump());
    });

    // ==========================================================================
    // 260 — SubscribeEvents (acknowledged; push is automatic after auth)
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::SubscribeEvents,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::SubscribeEvents)) return;
        SS_LOG_INFO(kLogCat, L"SubscribeEvents clientId=%llu req=%llu", clientId, requestId);
        svc.SendResponseEnvelope(clientId, CommandType::SubscribeEvents, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // 30 — UpdateConfig
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::UpdateConfig,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::UpdateConfig)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::UpdateConfig, raw);
        if (j.is_discarded()) return;

        // Compatibility shortcut: {globalMode: int}
        if (j.contains("globalMode")) {
            const auto mode = Field<int>(j, "globalMode");
            if (!mode || *mode < 0 || *mode > 3) {
                svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                    MakeErrorResponse("invalid_value",
                        "globalMode must be 0-3").dump());
                return;
            }
            SS_LOG_INFO(kLogCat, L"UpdateConfig globalMode clientId=%llu", clientId);
            if (!ConfigManager::Instance().SetValue("Home/GlobalMode", *mode)) {
                svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                    MakeErrorResponse("config_write_failed", "globalMode could not be persisted").dump());
                return;
            }
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeOk().dump());
            return;
        }

        const auto key = Field<std::string>(j, "key");
        if (!key) {
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeErrorResponse("missing_field", "key is required").dump());
            return;
        }
        if (!Impl::IsAllowedConfigKey(*key)) {
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeErrorResponse("forbidden_key",
                    "Only Home/* keys are writable via IPC").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"UpdateConfig key=[%hs] clientId=%llu", key->c_str(), clientId);

        if (!j.contains("value")) {
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeErrorResponse("missing_field", "value is required").dump());
            return;
        }
        const auto& valNode = j["value"];
        bool persisted = false;
        if (valNode.is_string()) {
            persisted = ConfigManager::Instance().SetValue(*key, valNode.get<std::string>());
        } else if (valNode.is_number_integer()) {
            persisted = ConfigManager::Instance().SetValue(*key, valNode.get<int32_t>());
        } else if (valNode.is_boolean()) {
            persisted = ConfigManager::Instance().SetValue(*key, valNode.get<bool>());
        } else {
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeErrorResponse("unsupported_type",
                    "value must be string, integer, or boolean").dump());
            return;
        }

        if (!persisted) {
            svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
                MakeErrorResponse("config_write_failed", "configuration value could not be persisted").dump());
            return;
        }

        svc.SendResponseEnvelope(clientId, CommandType::UpdateConfig, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // 31 — GetConfig
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetConfig,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetConfig)) return;

        nlohmann::json prefix_j;
        std::string prefix = "Home/";
        if (!raw.empty()) {
            prefix_j = ParseOrReject(clientId, requestId, CommandType::GetConfig, raw);
            if (prefix_j.is_discarded()) return;
            prefix = Field<std::string>(prefix_j, "prefix").value_or("Home/");
        }

        if (!Impl::IsAllowedConfigPrefix(prefix)) {
            svc.SendResponseEnvelope(clientId, CommandType::GetConfig, requestId,
                MakeErrorResponse("forbidden_prefix",
                    "Only Home/* prefixes are readable").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"GetConfig prefix=[%hs] clientId=%llu", prefix.c_str(), clientId);

        const auto allKeys = ConfigManager::Instance().GetAllKeys();
        nlohmann::json values = nlohmann::json::object();
        for (const auto& k : allKeys) {
            if (k.size() < prefix.size() || k.substr(0, prefix.size()) != prefix)
                continue;
            const auto cv = ConfigManager::Instance().GetRawValue(k);
            values[k] = ConfigValueToJson(cv);
        }

        nlohmann::json resp{{"ok", true}, {"values", std::move(values)}};
        svc.SendResponseEnvelope(clientId, CommandType::GetConfig, requestId, resp.dump());
    });

    // ==========================================================================
    // 200 — ListModules
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::ListModules,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::ListModules)) return;
        SS_LOG_INFO(kLogCat, L"ListModules clientId=%llu req=%llu", clientId, requestId);

        const auto& orch    = HomeProductOrchestrator::Instance();
        const auto& catalog = ModuleCatalog::Instance();
        const auto  statuses = orch.GetStatus();

        nlohmann::json items = nlohmann::json::array();
        for (const auto& ms : statuses) {
            nlohmann::json entry{
                {"id",          ms.name},
                {"displayName", ms.displayName.empty() ? ms.name : ms.displayName},
                {"group",       ms.group},
                {"phase",       static_cast<int>(ms.phase)},
                {"state",       static_cast<int>(ms.state)},
                {"currentMode", static_cast<int>(ms.currentMode)},
                {"lastError",   ms.lastError}
            };

            switch (ms.state) {
            case ModuleState::Initialized:
            case ModuleState::Running:
                entry["statusHealth"] = 0;
                entry["statusLabel"] = "healthy";
                break;
            case ModuleState::Failed:
                entry["statusHealth"] = 2;
                entry["statusLabel"] = "critical";
                break;
            case ModuleState::Disabled:
            case ModuleState::Stopped:
                entry["statusHealth"] = -1;
                entry["statusLabel"] = "off";
                break;
            case ModuleState::Registered:
            case ModuleState::Unregistered:
            default:
                entry["statusHealth"] = 1;
                entry["statusLabel"] = "warning";
                break;
            }
            if (!ms.lastError.empty()) {
                entry["statusDetail"] = ms.lastError;
            }

            if (const CatalogEntry* cat = catalog.FindById(ms.name)) {
                entry["displayNameKey"]     = cat->displayNameKey;
                entry["descriptionKey"]     = cat->descriptionKey;
                entry["iconId"]             = cat->iconId;
                entry["category"]           = static_cast<int>(cat->category);
                entry["supportedModesMask"] = cat->supportedModesMask;
                entry["binary"]             = cat->binary;
                entry["detailPage"]         = cat->detailPage;
                entry["premium"]            = cat->premium;
            }

            items.push_back(std::move(entry));
            if (items.size() >= kMaxListItems) break;
        }

        nlohmann::json resp{{"ok", true}, {"modules", std::move(items)}};
        svc.SendResponseEnvelope(clientId, CommandType::ListModules, requestId, resp.dump());
    });

    // ==========================================================================
    // 201 — SetModuleEnabled
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::SetModuleEnabled,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::SetModuleEnabled)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::SetModuleEnabled, raw);
        if (j.is_discarded()) return;

        const auto id      = Field<std::string>(j, "id");
        const auto enabled = Field<bool>(j, "enabled");
        if (!id || !enabled.has_value()) {
            svc.SendResponseEnvelope(clientId, CommandType::SetModuleEnabled, requestId,
                MakeErrorResponse("missing_field", "id and enabled are required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"SetModuleEnabled id=[%hs] enabled=%d clientId=%llu",
            id->c_str(), *enabled ? 1 : 0, clientId);

        const ProtectionMode targetMode =
            *enabled ? ProtectionMode::Balanced : ProtectionMode::Off;
        const bool ok = HomeProductOrchestrator::Instance().SetModuleMode(*id, targetMode);

        nlohmann::json resp{{"ok", ok}};
        if (!ok) {
            resp["error"] = {{"code","module_not_found"},
                             {"message","Unknown module id"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::SetModuleEnabled, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 202 — SetModuleMode
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::SetModuleMode,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::SetModuleMode)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::SetModuleMode, raw);
        if (j.is_discarded()) return;

        const auto id   = Field<std::string>(j, "id");
        const auto mode = Field<int>(j, "mode");
        if (!id || !mode) {
            svc.SendResponseEnvelope(clientId, CommandType::SetModuleMode, requestId,
                MakeErrorResponse("missing_field", "id and mode are required").dump());
            return;
        }
        if (*mode < 0 || *mode > 3) {
            svc.SendResponseEnvelope(clientId, CommandType::SetModuleMode, requestId,
                MakeErrorResponse("invalid_value", "mode must be 0-3").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"SetModuleMode id=[%hs] mode=%d clientId=%llu",
            id->c_str(), *mode, clientId);

        const ProtectionMode pm = static_cast<ProtectionMode>(*mode);
        const bool ok = HomeProductOrchestrator::Instance().SetModuleMode(*id, pm);

        nlohmann::json resp{{"ok", ok}};
        if (ok) {
            resp["currentMode"] = *mode;
        } else {
            resp["error"] = {{"code","module_not_found"},
                             {"message","Unknown module id or mode not supported"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::SetModuleMode, requestId, resp.dump());
    });

    // ==========================================================================
    // 210 — PauseProtection
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::PauseProtection,
        [&svc, impl, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                                std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::PauseProtection)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::PauseProtection, raw);
        if (j.is_discarded()) return;

        const int minutes = Field<int>(j, "minutes").value_or(15);
        if (minutes < 1 || minutes > 1440) {
            svc.SendResponseEnvelope(clientId, CommandType::PauseProtection, requestId,
                MakeErrorResponse("invalid_value", "minutes must be 1-1440").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"PauseProtection minutes=%d clientId=%llu", minutes, clientId);

        HomeProductOrchestrator::Instance().PauseAllModules();
        impl->ScheduleResume(std::chrono::seconds(static_cast<int64_t>(minutes) * 60));

        const auto ev = Events::BuildProtectionStateChanged("paused", "user-requested pause");
        if (!ev.empty()) {
            const auto delivered = svc.BroadcastEvent(CommandType::ProtectionStateChanged, ev);
            LogBroadcastResult(L"pause protection-state", delivered);
        }

        nlohmann::json resp{{"ok", true}, {"pausedRemainingSec", minutes * 60}};
        svc.SendResponseEnvelope(clientId, CommandType::PauseProtection, requestId, resp.dump());
    });

    // ==========================================================================
    // 211 — ResumeProtection
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::ResumeProtection,
        [&svc, impl, CheckAuth](std::uint64_t clientId, std::uint32_t,
                                 std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::ResumeProtection)) return;
        SS_LOG_INFO(kLogCat, L"ResumeProtection clientId=%llu", clientId);

        HomeProductOrchestrator::Instance().ResumeAllModules();
        {
            std::lock_guard<std::mutex> lk(impl->pauseMutex);
            impl->pauseEndTime.reset();
        }

        const auto ev = Events::BuildProtectionStateChanged("active", "user-requested resume");
        if (!ev.empty()) {
            const auto delivered = svc.BroadcastEvent(CommandType::ProtectionStateChanged, ev);
            LogBroadcastResult(L"resume protection-state", delivered);
        }

        svc.SendResponseEnvelope(clientId, CommandType::ResumeProtection, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // StartScan  (CommandType::StartScan = 20, also routed via 220)
    // ==========================================================================
    auto StartScanHandler = [&svc, impl, CheckAuth, ParseOrReject](
        std::uint64_t clientId, std::uint32_t, std::uint64_t requestId,
        std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::StartScan)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::StartScan, raw);
        if (j.is_discarded()) return;

        const auto scope = Field<std::string>(j, "scope").value_or("fast");
        SS_LOG_INFO(kLogCat, L"StartScan scope=[%hs] clientId=%llu", scope.c_str(), clientId);

        std::vector<std::wstring> paths;
        if (scope == "custom") {
            if (j.contains("paths") && j["paths"].is_array()) {
                for (const auto& p : j["paths"]) {
                    if (!p.is_string()) continue;
                    const auto s = p.get<std::string>();
                    auto wide = NarrowToWide(s);
                    if (wide.empty()) {
                        // Reject the whole request rather than silently scanning a
                        // partial path set on a UTF-8 conversion failure.
                        svc.SendResponseEnvelope(clientId, CommandType::StartScan, requestId,
                            MakeErrorResponse("invalid_value",
                                "paths must contain valid UTF-8 strings").dump());
                        return;
                    }
                    paths.push_back(std::move(wide));
                }
            }
            if (paths.empty()) {
                svc.SendResponseEnvelope(clientId, CommandType::StartScan, requestId,
                    MakeErrorResponse("missing_field",
                        "paths required for custom scope").dump());
                return;
            }
        }

        // A user-initiated scan may start whenever the user asks, so onlyIfIdle is
        // false; the tracked launch, progress broadcast and result recording all live
        // in Impl::LaunchScan, shared with the scan scheduler and the USB hook.
        const std::string scanId = impl->LaunchScan(svc, scope, std::move(paths), false);

        nlohmann::json resp{{"ok", true}, {"scanId", scanId}};
        svc.SendResponseEnvelope(clientId, CommandType::StartScan, requestId, resp.dump());
    };
    svc.RegisterV2Handler(CommandType::StartScan, StartScanHandler);
    // v2 spec numeric routing alias for StartScan
    svc.RegisterV2Handler(static_cast<CommandType>(220), StartScanHandler);

    // ==========================================================================
    // StopScan  (CommandType::StopScan = 21, also routed via 221)
    // ==========================================================================
    auto StopScanHandler = [&svc, impl, CheckAuth, ParseOrReject](
        std::uint64_t clientId, std::uint32_t, std::uint64_t requestId,
        std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::StopScan)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::StopScan, raw);
        if (j.is_discarded()) return;

        const auto scanId = Field<std::string>(j, "scanId");
        if (!scanId) {
            svc.SendResponseEnvelope(clientId, CommandType::StopScan, requestId,
                MakeErrorResponse("missing_field", "scanId is required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"StopScan id=[%hs] clientId=%llu", scanId->c_str(), clientId);

        auto r = impl->FindScan(*scanId);
        if (!r) {
            svc.SendResponseEnvelope(clientId, CommandType::StopScan, requestId,
                MakeErrorResponse("not_found", "Scan not found").dump());
            return;
        }
        r->cancelRequested.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(r->stateMutex);
            r->stateStr = "cancelled";
        }
        svc.SendResponseEnvelope(clientId, CommandType::StopScan, requestId,
            MakeOk().dump());
    };
    svc.RegisterV2Handler(CommandType::StopScan, StopScanHandler);
    svc.RegisterV2Handler(static_cast<CommandType>(221), StopScanHandler);

    // ==========================================================================
    // 222 — GetScanProgress
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetScanProgress,
        [&svc, impl, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                                std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetScanProgress)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::GetScanProgress, raw);
        if (j.is_discarded()) return;

        const auto scanId = Field<std::string>(j, "scanId");
        if (!scanId) {
            svc.SendResponseEnvelope(clientId, CommandType::GetScanProgress, requestId,
                MakeErrorResponse("missing_field", "scanId is required").dump());
            return;
        }

        auto r = impl->FindScan(*scanId);
        if (!r) {
            svc.SendResponseEnvelope(clientId, CommandType::GetScanProgress, requestId,
                MakeErrorResponse("not_found", "Scan not found").dump());
            return;
        }

        std::string state, currentPath, scanScope;
        std::vector<std::string> scanTargets;
        std::size_t scanTargetCount = 0;
        nlohmann::json detections = nlohmann::json::array();
        std::size_t detectionsOmitted = 0;
        {
            std::lock_guard<std::mutex> lk(r->stateMutex);
            state = r->stateStr;
            currentPath = WideToNarrow(r->currentPath);
            scanScope = r->scope;
            scanTargets = r->targets;
            scanTargetCount = r->targetCount;
            for (const auto& d : r->detections) {
                detections.push_back({
                    {"path",            WideToNarrow(d.path)},
                    {"threatName",      d.threatName},
                    {"detectionSource", d.detectionSource},
                    {"quarantined",     d.quarantined},
                    {"actionable",      d.Actionable()}
                });
            }
            detectionsOmitted = r->detectionsOmitted;
        }

        // EVERY FIELD HERE HAS A PRODUCER, which is why totalBytes is not
        // among them: the engine leaves it unset because it cannot know the
        // total without a full pre-pass, and reporting a constant zero to a
        // progress bar is the defect this reply already carries a comment
        // about from the threatsFound case.
        nlohmann::json resp{
            {"ok",           true},
            {"state",        state},
            {"scope",        scanScope},
            {"targets",      scanTargets},
            {"targetCount",  scanTargetCount},
            {"percent",      static_cast<int>(r->percent.load(std::memory_order_relaxed))},
            {"itemsScanned", r->itemsScanned.load(std::memory_order_relaxed)},
            {"totalFiles",   r->totalFiles.load(std::memory_order_relaxed)},
            {"bytesScanned", r->bytesScanned.load(std::memory_order_relaxed)},
            {"elapsedMs",    r->elapsedMs.load(std::memory_order_relaxed)},
            {"estimatedRemainingMs",
                             r->estimatedRemainingMs.load(std::memory_order_relaxed)},
            {"filesPerSecond",
                             r->filesPerSecond.load(std::memory_order_relaxed)},
            {"bytesPerSecond",
                             r->bytesPerSecond.load(std::memory_order_relaxed)},
            {"threatsFound", r->threatsFound.load(std::memory_order_relaxed)},
            {"currentPath",  currentPath},
            // EMPTY UNTIL THE SCAN FINISHES, and the omitted count says when the
            // list was capped, so a client never presents a partial list as the
            // whole one. threatsFound remains the authoritative count.
            {"detections",        std::move(detections)},
            {"detectionsOmitted", detectionsOmitted}
        };
        svc.SendResponseEnvelope(clientId, CommandType::GetScanProgress, requestId, resp.dump());
    });

    // ==========================================================================
    // 230 — ListQuarantine
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::ListQuarantine,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::ListQuarantine)) return;

        nlohmann::json j;
        if (!raw.empty()) {
            j = ParseOrReject(clientId, requestId, CommandType::ListQuarantine, raw);
            if (j.is_discarded()) return;
        }

        const std::size_t offset = static_cast<std::size_t>(
            Field<int>(j, "offset").value_or(0));
        const std::size_t limit  = std::min(
            static_cast<std::size_t>(std::max(0, Field<int>(j, "limit").value_or(50))),
            kMaxListItems);

        SS_LOG_INFO(kLogCat, L"ListQuarantine offset=%zu limit=%zu clientId=%llu",
            offset, limit, clientId);

        const auto all = QuarantineManager::Instance().GetActiveEntries();

        const std::size_t total   = all.size();
        const std::size_t start   = std::min(offset, total);
        const std::size_t end     = std::min(start + limit, total);
        const bool        hasMore = end < total;

        nlohmann::json items = nlohmann::json::array();
        for (std::size_t i = start; i < end; ++i) {
            const auto& e = all[i];
            const auto qTimeMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                e.quarantineTime.time_since_epoch()).count();
            items.push_back({
                {"id",              std::to_string(e.entryId)},
                {"originalPath",    WideToNarrow(e.originalPath)},
                {"fileName",        WideToNarrow(e.fileName)},
                {"threatName",      WideToNarrow(e.threatName)},
                {"threatScore",     e.threatScore},
                {"priority",        static_cast<int>(e.priority)},
                {"quarantinedAtMs", qTimeMs}
            });
        }

        nlohmann::json resp{
            {"ok",    true},
            {"items", std::move(items)},
            {"total", total}
        };
        if (hasMore) resp["nextOffset"] = end;
        svc.SendResponseEnvelope(clientId, CommandType::ListQuarantine, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 232 - QuarantineDetection
    // ==========================================================================
    //
    // A SCAN FOUND A THREAT AND THE USER COULD NOT ACT ON IT. This is the action.
    //
    // IT IS NOT A "QUARANTINE ANY PATH" COMMAND, and three checks keep it from
    // becoming one:
    //
    //   1. The path must be one the cited scan REPORTED. Anything else is refused
    //      before QuarantineManager is reached, so an authenticated client cannot
    //      use this to remove an arbitrary file.
    //   2. The file is RE-HASHED and must still be the content that was convicted.
    //      A file replaced or cleaned since the scan is refused with
    //      content_changed rather than removed on the strength of a verdict about
    //      something else.
    //   3. QuarantineRequest::force is NEVER set. It bypasses the system-file
    //      protection, and nothing a client sends can reach it.
    //
    // Only Infected results are listed, matching threatsFound, so a heuristic hit
    // is never presented to the user as quarantinable malware.
    //
    svc.RegisterV2Handler(CommandType::QuarantineDetection,
        [&svc, impl, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                                std::uint64_t requestId, std::string_view raw)
    {
        constexpr CommandType kVerb = CommandType::QuarantineDetection;
        if (CheckAuth(clientId, requestId, kVerb)) return;

        auto j = ParseOrReject(clientId, requestId, kVerb, raw);
        if (j.is_discarded()) return;

        const auto Refuse = [&svc, clientId, requestId](std::string_view code,
                                                        std::string_view message) {
            svc.SendResponseEnvelope(clientId, CommandType::QuarantineDetection, requestId,
                MakeErrorResponse(code, message).dump());
        };

        const auto scanId = Field<std::string>(j, "scanId");
        const auto pathU8 = Field<std::string>(j, "path");
        if (!scanId || !pathU8 || pathU8->empty()) {
            Refuse("missing_field", "scanId and path are required");
            return;
        }

        auto r = impl->FindScan(*scanId);
        if (!r) {
            Refuse("not_found", "Scan not found");
            return;
        }

        const std::wstring requested = NarrowToWide(*pathU8);

        // CLAIM the entry under the record's lock, and copy what is needed out of
        // it, so the slow work below - hashing and quarantining - runs without the
        // lock held and a second request for the same file is refused rather than
        // run twice.
        std::wstring path;
        std::string  expectedSha256, threatName, detectionSource;
        const char*  refusal = nullptr;
        const char*  refusalMessage = nullptr;
        {
            std::lock_guard<std::mutex> lk(r->stateMutex);
            ScanDetections::Detection* d = nullptr;
            if (!r->finished.load(std::memory_order_acquire) || r->stateStr != "completed") {
                refusal = "scan_not_completed";
                refusalMessage = "Only a completed scan's detections can be quarantined";
            } else if ((d = ScanDetections::Find(r->detections, requested)) == nullptr) {
                refusal = "not_in_scan";
                refusalMessage = "This file is not a detection of the cited scan";
            } else if (d->quarantined) {
                refusal = "already_quarantined";
                refusalMessage = "This detection has already been quarantined";
            } else if (d->inProgress) {
                refusal = "in_progress";
                refusalMessage = "This detection is already being quarantined";
            } else if (!d->Actionable()) {
                refusal = "not_actionable";
                refusalMessage = "This detection carries no fingerprint that can be re-verified";
            } else {
                d->inProgress   = true;
                path            = d->path;
                expectedSha256  = d->sha256;
                threatName      = d->threatName;
                detectionSource = d->detectionSource;
            }
        }
        if (refusal != nullptr) {
            Refuse(refusal, refusalMessage);
            return;
        }

        // Every exit from here releases the claim, recording whether it worked.
        const auto Release = [r, &requested](bool quarantined) {
            std::lock_guard<std::mutex> lk(r->stateMutex);
            if (auto* d = ScanDetections::Find(r->detections, requested)) {
                d->inProgress = false;
                d->quarantined = d->quarantined || quarantined;
            }
        };

        // RE-VERIFY THE CONTENT. The verdict is about the bytes that were scanned,
        // not about whatever is at this path now.
        std::vector<std::uint8_t> digest;
        Utils::HashUtils::Error hashErr{};
        if (!Utils::HashUtils::ComputeFile(Utils::HashUtils::Algorithm::SHA256,
                                           path, digest, &hashErr)) {
            Release(false);
            std::error_code ec;
            if (!std::filesystem::exists(path, ec)) {
                Refuse("file_not_found", "The file is no longer at this location");
            } else {
                Refuse("unreadable", "The file could not be read to confirm it is unchanged");
            }
            return;
        }
        const std::string actualSha256 = Utils::HashUtils::ToHexLower(digest);
        if (actualSha256.size() != expectedSha256.size() ||
            !std::equal(actualSha256.begin(), actualSha256.end(), expectedSha256.begin(),
                        [](char a, char b) {
                            return (a | 0x20) == (b | 0x20);
                        })) {
            Release(false);
            SS_LOG_WARN(kLogCat,
                L"QuarantineDetection refused: '%ls' changed since scan %hs",
                path.c_str(), scanId->c_str());
            Refuse("content_changed",
                   "The file has changed since it was scanned. Scan it again first.");
            return;
        }

        QuarantineRequest req;
        req.filePath        = path;
        req.threatName      = NarrowToWide(threatName);
        req.detectionSource = NarrowToWide(detectionSource);
        // req.force stays false. It bypasses the system-file protection.

        QuarantineResult qr{};
        try {
            qr = QuarantineManager::Instance().QuarantineFile(req);
        } catch (const std::exception& ex) {
            Release(false);
            SS_LOG_ERROR(kLogCat, L"QuarantineDetection: QuarantineFile threw: %hs", ex.what());
            Refuse("quarantine_failed", "Quarantine failed unexpectedly");
            return;
        }

        if (!qr.IsSuccess()) {
            Release(false);
            SS_LOG_WARN(kLogCat, L"QuarantineDetection: '%ls' not quarantined (%hs): %ls",
                path.c_str(), ScanDetections::QuarantineOutcomeCode(qr.status),
                qr.message.c_str());
            Refuse(ScanDetections::QuarantineOutcomeCode(qr.status), WideToNarrow(qr.message));
            return;
        }

        Release(true);
        SS_LOG_INFO(kLogCat, L"QuarantineDetection: '%ls' quarantined as entry %llu (scan %hs)",
            path.c_str(), qr.entryId, scanId->c_str());
        nlohmann::json resp{
            {"ok",             true},
            {"entryId",        std::to_string(qr.entryId)},
            {"rebootRequired", qr.rebootRequired}
        };
        svc.SendResponseEnvelope(clientId, kVerb, requestId, resp.dump());
    });

    // ==========================================================================
    // QuarantineAction  (CommandType::QuarantineAction = 50, also 231)
    // ==========================================================================
    auto QuarantineActionHandler = [&svc, CheckAuth, ParseOrReject](
        std::uint64_t clientId, std::uint32_t, std::uint64_t requestId,
        std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::QuarantineAction)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::QuarantineAction, raw);
        if (j.is_discarded()) return;

        const auto action = Field<std::string>(j, "action");
        if (!action) {
            svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
                MakeErrorResponse("missing_field", "action is required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"QuarantineAction action=[%hs] clientId=%llu",
            action->c_str(), clientId);

        auto& qm = QuarantineManager::Instance();
        bool  ok = false;
        std::optional<bool> restoreAllowed;
        // Why a restore did not happen, in the protocol's terms: a wire code a
        // client can branch on and the message QuarantineManager wrote for people.
        std::optional<std::pair<std::string, std::string>> restoreFailure;

        const auto ParseEntryId = [&j]() -> std::optional<std::uint64_t> {
            if (const auto numericId = Field<std::uint64_t>(j, "id")) {
                return numericId;
            }
            if (const auto stringId = Field<std::string>(j, "id")) {
                if (stringId->empty()) {
                    return std::nullopt;
                }
                std::uint64_t parsedId = 0;
                const char* const first = stringId->data();
                const char* const last = first + stringId->size();
                const auto [ptr, ec] = std::from_chars(first, last, parsedId);
                if (ec == std::errc{} && ptr == last) {
                    return parsedId;
                }
            }
            return std::nullopt;
        };

        if (*action == "restore") {
            const auto id = ParseEntryId();
            if (!id) {
                svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
                    MakeErrorResponse("missing_field", "id required for restore").dump());
                return;
            }
            // Read the entry BEFORE restoring: its hash is what the allow below
            // needs, and a successful restore may remove the record that carries it.
            const auto entryBeforeRestore = qm.GetEntry(*id);
            if (!entryBeforeRestore) {
                svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
                    MakeErrorResponse("not_found", "No quarantine entry has that id").dump());
                return;
            }
            const std::string& sha256 = entryBeforeRestore->hashes.sha256;

            RestoreRequest req;
            req.entryId = *id;

            // A RESTORE THAT CANNOT HAPPEN ALLOWS NOTHING. The allow below must be in
            // place before the file is written, so a restore RestoreFile would refuse
            // - the original still in use and deleted at the next restart, a file
            // already at the path, a folder gone or linked elsewhere - is refused
            // here first. Allowing and then withdrawing would leave the bytes allowed
            // in between, with the original possibly still on disk.
            const RestoreResult precheck = qm.CheckRestorable(req);
            if (!precheck.IsSuccess()) {
                SS_LOG_INFO(kLogCat,
                    L"QuarantineAction restore: entry %llu cannot be restored now: %ls",
                    static_cast<unsigned long long>(*id), precheck.message.c_str());
                restoreFailure.emplace(ScanDetections::QuarantineOutcomeCode(precheck.status),
                                       WideToNarrow(precheck.message));
            } else {
                // THE ALLOW COMES FIRST. Without it the restored file was detected on
                // its next access, blocked, and quarantined again by the deferred
                // scan, so a false positive could not be recovered from this page.
                // In effect before the write, it also covers the deferred scan of an
                // access made while the file is being put back. It covers exactly the
                // restored bytes; a file with different content is still scanned.
                auto& engine = ScanEngine::Instance();
                const ContentAllowance allowance = sha256.empty()
                    ? ContentAllowance::Refused
                    : engine.AllowRestoredContent(sha256,
                          L"Restored from quarantine by the user (" +
                              entryBeforeRestore->threatName + L")");
                if (allowance == ContentAllowance::Refused) {
                    SS_LOG_WARN(kLogCat,
                        L"QuarantineAction restore: entry %llu could not be allowed; once "
                        L"restored it may be detected and quarantined again",
                        static_cast<unsigned long long>(*id));
                }

                const RestoreResult restored = qm.RestoreFile(req);
                ok = restored.IsSuccess();
                if (!ok) {
                    restoreFailure.emplace(ScanDetections::QuarantineOutcomeCode(restored.status),
                                           WideToNarrow(restored.message));
                }

                const bool addedNow = allowance == ContentAllowance::Added ||
                                      allowance == ContentAllowance::AddedNotSaved;
                if (!ok && addedNow) {
                    // Nothing was restored, so nothing stays allowed on its account.
                    if (!engine.DisallowRestoredContent(sha256)) {
                        SS_LOG_WARN(kLogCat,
                            L"QuarantineAction restore: entry %llu was not restored, and the "
                            L"allow added for it could not be withdrawn",
                            static_cast<unsigned long long>(*id));
                    }
                }

                if (ok && !sha256.empty()) {
                    // Real-time protection caches verdicts by hash and serves the next
                    // access from that cache without a scan, so the restore takes
                    // effect only once the threat verdict is gone. Only after the file
                    // is back: when the restore fails the detection stands, and the
                    // cached verdict may come from a detector a file scan cannot
                    // reproduce. QuarantineManager cannot clear it without inverting
                    // the layering - it lives under Core::Engine and RealTimeProtection
                    // is above it - so the service layer does.
                    try {
                        RealTime::RealTimeProtection::Instance().InvalidateCacheEntry(sha256);
                    } catch (const std::exception& ex) {
                        // The restore itself succeeded and must still be reported as
                        // such; the allow above keeps the deferred scan from undoing it.
                        SS_LOG_WARN(kLogCat,
                            L"QuarantineAction restore: could not invalidate the cached "
                            L"verdict for entry %llu: %hs",
                            static_cast<unsigned long long>(*id), ex.what());
                    }
                }
                restoreAllowed = ok && (allowance == ContentAllowance::Added ||
                                        allowance == ContentAllowance::AlreadyAllowed);
            }
        } else if (*action == "delete") {
            const auto id = ParseEntryId();
            if (!id) {
                svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
                    MakeErrorResponse("missing_field", "id required for delete").dump());
                return;
            }
            ok = qm.DeleteFile(*id);
        } else if (*action == "deleteAll") {
            ok = qm.DeleteAllEntries() > 0;
        } else {
            svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
                MakeErrorResponse("invalid_action",
                    "action must be restore, delete, or deleteAll").dump());
            return;
        }

        nlohmann::json resp{{"ok", ok}};
        if (restoreAllowed.has_value()) {
            // Tells the UI whether the restored file stays restored.
            resp["allowed"] = *restoreAllowed;
        }
        if (restoreFailure) {
            // The page shows this message. "Quarantine operation failed" was all a
            // user saw before, whether the file was in use until a restart, the
            // folder was gone, or a file already stood in its place.
            resp["error"] = {{"code", restoreFailure->first},
                             {"message", restoreFailure->second}};
        } else if (!ok) {
            resp["error"] = {{"code","operation_failed"},
                             {"message","Quarantine operation failed"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::QuarantineAction, requestId,
            resp.dump());
    };
    svc.RegisterV2Handler(CommandType::QuarantineAction, QuarantineActionHandler);
    svc.RegisterV2Handler(static_cast<CommandType>(231), QuarantineActionHandler);

    // ==========================================================================
    // 240 — GetReports
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetReports,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetReports)) return;

        nlohmann::json j;
        if (!raw.empty()) {
            j = ParseOrReject(clientId, requestId, CommandType::GetReports, raw);
            if (j.is_discarded()) return;
        }

        const std::size_t offset = static_cast<std::size_t>(
            Field<int>(j, "offset").value_or(0));
        const std::size_t limit  = std::min(
            static_cast<std::size_t>(std::max(0, Field<int>(j, "limit").value_or(50))),
            kMaxListItems);

        std::optional<ReportKind>     kindFilter;
        std::optional<ReportSeverity> severityFilter;
        std::optional<std::int64_t>   sinceMs;
        std::optional<std::int64_t>   untilMs;

        // THE CONSUMER SIDE OF A FILTER THAT HAD ONLY A PRODUCER.
        //
        // ReportsModel::buildFilter has always serialised a time range, and
        // this handler read neither key, so the range was silently discarded
        // on every request. It went unnoticed because the QML passed a null
        // datetime at both call sites, so the keys never reached the wire and
        // the missing consumer could not be observed from either end.
        //
        // ReportQuery::min_severity was worse: the store's Query has always
        // honoured it and nothing anywhere ever set it.
        //
        // THE RANGE IS EPOCH MILLISECONDS, NOT ISO 8601. ReportEntry stores
        // timestamp_unix_ms, so a numeric bound compares directly with no
        // conversion and no new date parser on a path that takes untrusted
        // input from the UI pipe. It also removes a real ambiguity: a local
        // QDateTime rendered with Qt::ISODate carries NO zone offset, so this
        // side could not have known which zone it was reading.
        if (j.contains("filter") && j["filter"].is_object()) {
            const auto& filter = j["filter"];

            if (const auto cat = Field<int>(filter, "category"))
                kindFilter = static_cast<ReportKind>(*cat);

            // A REJECTED FILTER MEANS "NO FILTER", AND THAT DIRECTION IS
            // DELIBERATE. This is a read-only view, so the failure that matters
            // is HIDING a report rather than showing an extra one. Clamping an
            // out-of-range severity up to Critical would conceal everything
            // below it and look exactly like a quiet machine. Refusing the
            // field shows more than asked, which is the direction a security
            // history can afford to err in.
            if (const auto sev = Field<int>(filter, "minSeverity")) {
                if (*sev >= static_cast<int>(ReportSeverity::Info) &&
                    *sev <= static_cast<int>(ReportSeverity::Critical)) {
                    severityFilter = static_cast<ReportSeverity>(*sev);
                } else {
                    SS_LOG_WARN(kLogCat, L"GetReports: minSeverity %d out of "
                        L"range, applying no severity filter", *sev);
                }
            }

            const auto rawFrom = Field<std::int64_t>(filter, "fromMs");
            const auto rawTo   = Field<std::int64_t>(filter, "toMs");

            // An INVERTED range matches nothing, and an empty page is
            // indistinguishable from a machine that recorded nothing. Refuse
            // the PAIR rather than honouring half of a request that cannot be
            // what the caller meant.
            if (rawFrom && rawTo && *rawFrom > *rawTo) {
                SS_LOG_WARN(kLogCat, L"GetReports: inverted time range, "
                    L"applying no time filter");
            } else {
                if (rawFrom && *rawFrom >= 0) sinceMs = *rawFrom;
                if (rawTo   && *rawTo   >= 0) untilMs = *rawTo;
            }
        }

        SS_LOG_INFO(kLogCat, L"GetReports offset=%zu limit=%zu clientId=%llu",
            offset, limit, clientId);

        ReportQuery q;
        q.max_entries = HomeReportsStore::kMaxEntries;
        if (kindFilter)     q.kind          = kindFilter;
        if (severityFilter) q.min_severity  = severityFilter;
        if (sinceMs)        q.since_unix_ms = sinceMs;
        if (untilMs)        q.until_unix_ms = untilMs;

        const auto all    = HomeReportsStore::Instance().Query(q);
        const std::size_t total   = all.size();
        const std::size_t start   = std::min(offset, total);
        const std::size_t end     = std::min(start + limit, total);
        const bool        hasMore = end < total;

        nlohmann::json items = nlohmann::json::array();
        for (std::size_t i = start; i < end; ++i) {
            const auto& e = all[i];
            items.push_back({
                {"id",              std::to_string(e.id)},
                {"timestampMs",     e.timestamp_unix_ms},
                {"kind",            static_cast<std::uint32_t>(e.kind)},
                {"severity",        static_cast<std::uint32_t>(e.severity)},
                {"module",          e.module},
                {"title",           e.title},
                {"description",     e.description},
                {"target",          e.target},
                {"action",          e.action},
                {"scanId",          e.scan_id},
                {"filesScanned",    e.files_scanned},
                {"threatsFound",    e.threats_found},
                {"durationMs",      e.duration_ms}
            });
        }

        nlohmann::json resp{
            {"ok",    true},
            {"items", std::move(items)},
            {"total", total}
        };
        if (hasMore) resp["nextOffset"] = end;
        svc.SendResponseEnvelope(clientId, CommandType::GetReports, requestId, resp.dump());
    });

    // ==========================================================================
    // 270 — ListPGTIFeeds
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::ListPGTIFeeds,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::ListPGTIFeeds)) return;
        SS_LOG_INFO(kLogCat, L"ListPGTIFeeds clientId=%llu", clientId);

        const auto snapshot = PgtiFeedManager::Instance().Snapshot();

        nlohmann::json items = nlohmann::json::array();
        for (const auto& s : snapshot) {
            const char* healthStr = "disabled";
            switch (s.health) {
                case PgtiFeedStatus::Health::Healthy:  healthStr = "healthy";  break;
                case PgtiFeedStatus::Health::Degraded: healthStr = "degraded"; break;
                case PgtiFeedStatus::Health::Failed:   healthStr = "failed";   break;
                case PgtiFeedStatus::Health::Disabled: healthStr = "disabled"; break;
            }
            const auto lastSuccessTs = std::chrono::duration_cast<std::chrono::seconds>(
                s.lastSuccess.time_since_epoch()).count();
            items.push_back({
                {"id",            s.id},
                {"health",        healthStr},
                {"enabled",       s.health != PgtiFeedStatus::Health::Disabled},
                {"lastSuccessTs", lastSuccessTs},
                {"entriesLoaded", s.entriesLoaded},
                {"latencyMs",     s.latencyMs},
                {"lastErrorCode", s.lastErrorCode}
            });
            if (items.size() >= kMaxListItems) break;
        }

        nlohmann::json resp{{"ok", true}, {"feeds", std::move(items)}};
        svc.SendResponseEnvelope(clientId, CommandType::ListPGTIFeeds, requestId, resp.dump());
    });

    // ==========================================================================
    // 271 — SetPGTIFeedEnabled
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::SetPGTIFeedEnabled,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::SetPGTIFeedEnabled)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::SetPGTIFeedEnabled, raw);
        if (j.is_discarded()) return;

        const auto id      = Field<std::string>(j, "id");
        const auto enabled = Field<bool>(j, "enabled");
        if (!id || !enabled.has_value()) {
            svc.SendResponseEnvelope(clientId, CommandType::SetPGTIFeedEnabled, requestId,
                MakeErrorResponse("missing_field", "id and enabled are required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"SetPGTIFeedEnabled id=[%hs] enabled=%d clientId=%llu",
            id->c_str(), *enabled ? 1 : 0, clientId);

        PgtiFeedManager::Instance().SetFeedEnabled(*id, *enabled);
        svc.SendResponseEnvelope(clientId, CommandType::SetPGTIFeedEnabled, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // 272 — RefreshPGTIFeeds
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::RefreshPGTIFeeds,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::RefreshPGTIFeeds)) return;

        std::string feedId;
        if (!raw.empty()) {
            auto j = SafeParse(raw);
            if (!j.is_discarded())
                feedId = Field<std::string>(j, "id").value_or("");
        }

        SS_LOG_INFO(kLogCat, L"RefreshPGTIFeeds id=[%hs] clientId=%llu",
            feedId.c_str(), clientId);

        const bool ok = PgtiFeedManager::Instance().RefreshNow(feedId);
        nlohmann::json resp{{"ok", ok}};
        if (!ok) {
            resp["error"] = {{"code","not_found"},{"message","Feed id not found"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::RefreshPGTIFeeds, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 290 — GetRecommendations
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetRecommendations,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetRecommendations)) return;
        SS_LOG_INFO(kLogCat, L"GetRecommendations clientId=%llu", clientId);

        const auto snapshot = RecommendationsEngine::Instance().Snapshot();

        nlohmann::json items = nlohmann::json::array();
        for (const auto& r : snapshot) {
            nlohmann::json actionsArr = nlohmann::json::array();
            for (const auto& a : r.actions) {
                actionsArr.push_back({
                    {"kind",     static_cast<int>(a.kind)},
                    {"argsJson", a.argsJson},
                    {"labelKey", a.labelKey}
                });
            }
            const auto createdMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                r.createdAt.time_since_epoch()).count();
            items.push_back({
                {"id",          r.id},
                {"severity",    static_cast<int>(r.severity)},
                {"titleKey",    r.titleKey},
                {"detailKey",   r.detailKey},
                {"dismissible", r.dismissible},
                {"createdAtMs", createdMs},
                {"actions",     std::move(actionsArr)}
            });
            if (items.size() >= kMaxListItems) break;
        }

        nlohmann::json resp{{"ok", true}, {"recommendations", std::move(items)}};
        svc.SendResponseEnvelope(clientId, CommandType::GetRecommendations, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 291 — DismissRecommendation
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::DismissRecommendation,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::DismissRecommendation)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::DismissRecommendation, raw);
        if (j.is_discarded()) return;

        const auto id = Field<std::string>(j, "id");
        if (!id) {
            svc.SendResponseEnvelope(clientId, CommandType::DismissRecommendation, requestId,
                MakeErrorResponse("missing_field", "id is required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"DismissRecommendation id=[%hs] clientId=%llu",
            id->c_str(), clientId);

        RecommendationsEngine::Instance().Dismiss(*id);
        svc.SendResponseEnvelope(clientId, CommandType::DismissRecommendation, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // 280 — GetZeroTrustState
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::GetZeroTrustState,
        [&svc, CheckAuth](std::uint64_t clientId, std::uint32_t,
                           std::uint64_t requestId, std::string_view)
    {
        if (CheckAuth(clientId, requestId, CommandType::GetZeroTrustState)) return;
        SS_LOG_INFO(kLogCat, L"GetZeroTrustState clientId=%llu", clientId);

        const ZeroTrustConfig cfg = ZeroTrustGuard::Instance().GetConfig();
        nlohmann::json prompts = nlohmann::json::array();
        for (const auto& prompt : ZeroTrustPromptQueue::Instance().Snapshot()) {
            const std::string path = WideToNarrow(prompt.imagePath);
            std::string fileName = path;
            const std::size_t slash = fileName.find_last_of("\\/");
            if (slash != std::string::npos && slash + 1u < fileName.size()) {
                fileName = fileName.substr(slash + 1u);
            }
            prompts.push_back({
                {"promptId",   std::to_string(prompt.id)},
                {"filePath",   path},
                {"fileName",   fileName},
                {"publisher",  WideToNarrow(prompt.publisherSubject)},
                {"trustScore", prompt.score}
            });
        }
        nlohmann::json resp{
            {"ok",                     true},
            {"threshold",              cfg.threshold},
            {"uncertainBand",          cfg.uncertainBand},
            {"requirePublisherSigned", cfg.requirePublisherSigned},
            {"requireWhitelist",       cfg.requireWhitelist},
            {"minReputation",          cfg.minReputation},
            {"minStaticBenign",        cfg.minStaticBenign},
            {"uncertainBehavior",      static_cast<int>(cfg.uncertainBehavior)},
            {"zeroTrustMode",          cfg.zeroTrustMode},
            {"prompts",                std::move(prompts)},
            {"decisions",              ZeroTrustDecisionsJson()}
        };
        svc.SendResponseEnvelope(clientId, CommandType::GetZeroTrustState, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 281 — SetZeroTrustConfig
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::SetZeroTrustConfig,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::SetZeroTrustConfig)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::SetZeroTrustConfig, raw);
        if (j.is_discarded()) return;

        // Log verb only; never log config values.
        SS_LOG_INFO(kLogCat, L"SetZeroTrustConfig clientId=%llu", clientId);

        ZeroTrustConfig cfg = ZeroTrustGuard::Instance().GetConfig();

        if (const auto v = Field<double>(j, "threshold"))
            cfg.threshold = *v;
        if (const auto v = Field<double>(j, "uncertainBand"))
            cfg.uncertainBand = *v;
        if (const auto v = Field<bool>(j, "requirePublisherSigned"))
            cfg.requirePublisherSigned = *v;
        if (const auto v = Field<bool>(j, "requireWhitelist"))
            cfg.requireWhitelist = *v;
        if (const auto v = Field<double>(j, "minReputation"))
            cfg.minReputation = *v;
        if (const auto v = Field<double>(j, "minStaticBenign"))
            cfg.minStaticBenign = *v;
        if (const auto v = Field<int>(j, "uncertainBehavior"))
            cfg.uncertainBehavior = static_cast<ZeroTrustUncertainBehavior>(*v);
        if (const auto v = Field<bool>(j, "zeroTrustMode"))
            cfg.zeroTrustMode = *v;

        if (cfg.threshold < 0.0 || cfg.threshold > 1.0) {
            svc.SendResponseEnvelope(clientId, CommandType::SetZeroTrustConfig, requestId,
                MakeErrorResponse("invalid_value",
                    "threshold must be in [0.0, 1.0]").dump());
            return;
        }
        if (cfg.uncertainBand < 0.0 || cfg.uncertainBand > 0.5) {
            svc.SendResponseEnvelope(clientId, CommandType::SetZeroTrustConfig, requestId,
                MakeErrorResponse("invalid_value",
                    "uncertainBand must be in [0.0, 0.5]").dump());
            return;
        }

        ZeroTrustGuard::Instance().SetConfig(cfg);
        svc.SendResponseEnvelope(clientId, CommandType::SetZeroTrustConfig, requestId,
            MakeOk().dump());
    });

    // ==========================================================================
    // 282 — AnswerZeroTrustPrompt
    // ==========================================================================
    svc.RegisterV2Handler(CommandType::AnswerZeroTrustPrompt,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::AnswerZeroTrustPrompt)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::AnswerZeroTrustPrompt, raw);
        if (j.is_discarded()) return;

        const auto ParsePromptId = [&j]() -> std::optional<std::uint64_t> {
            if (const auto numericId = Field<std::uint64_t>(j, "id")) {
                return numericId;
            }
            if (const auto stringId = Field<std::string>(j, "id")) {
                if (stringId->empty()) {
                    return std::nullopt;
                }
                std::uint64_t parsedId = 0;
                const char* const first = stringId->data();
                const char* const last = first + stringId->size();
                const auto [ptr, ec] = std::from_chars(first, last, parsedId);
                if (ec == std::errc{} && ptr == last) {
                    return parsedId;
                }
            }
            return std::nullopt;
        };

        const auto id     = ParsePromptId();
        const auto choice = Field<std::string>(j, "choice");
        if (!id || !choice) {
            svc.SendResponseEnvelope(clientId, CommandType::AnswerZeroTrustPrompt, requestId,
                MakeErrorResponse("missing_field", "id and choice are required").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"AnswerZeroTrustPrompt id=%llu choice=[%hs] clientId=%llu",
            *id, choice->c_str(), clientId);

        using UC = ZeroTrustPromptQueue::UserChoice;
        std::optional<UC> uc;
        if      (*choice == "allow")       uc = UC::Allow;
        else if (*choice == "block")       uc = UC::Block;
        else if (*choice == "alwaysAllow") uc = UC::AlwaysAllow;
        else if (*choice == "alwaysBlock") uc = UC::AlwaysBlock;

        if (!uc.has_value()) {
            svc.SendResponseEnvelope(clientId, CommandType::AnswerZeroTrustPrompt, requestId,
                MakeErrorResponse("invalid_choice",
                    "choice must be allow, block, alwaysAllow, or alwaysBlock").dump());
            return;
        }

        const bool ok = ZeroTrustPromptQueue::Instance().Resolve(*id, *uc);
        nlohmann::json resp{{"ok", ok}};
        if (!ok) {
            resp["error"] = {{"code","not_found"},
                             {"message","Prompt id not found or expired"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::AnswerZeroTrustPrompt, requestId,
            resp.dump());
    });

    // ==========================================================================
    // 283 - RevokeZeroTrustDecision (task 269)
    // ==========================================================================
    // A standing AlwaysAllow could only be undone by editing configuration by hand. The UI
    // lists decisions from 280's "decisions" and withdraws one here. Same authentication as
    // 281: revoking an always-block weakens policy exactly as much as a config change can.
    svc.RegisterV2Handler(CommandType::RevokeZeroTrustDecision,
        [&svc, CheckAuth, ParseOrReject](std::uint64_t clientId, std::uint32_t,
                                          std::uint64_t requestId, std::string_view raw)
    {
        if (CheckAuth(clientId, requestId, CommandType::RevokeZeroTrustDecision)) return;

        auto j = ParseOrReject(clientId, requestId, CommandType::RevokeZeroTrustDecision, raw);
        if (j.is_discarded()) return;

        const auto kind    = Field<std::string>(j, "kind");
        const auto subject = Field<std::string>(j, "subject");
        using DK = ZeroTrustPromptQueue::DecisionKind;
        std::optional<DK> dk;
        if (kind) {
            if      (*kind == "allowPath")      dk = DK::AllowPath;
            else if (*kind == "allowPublisher") dk = DK::AllowPublisher;
            else if (*kind == "denyPath")       dk = DK::DenyPath;
        }
        const std::wstring wideSubject = subject ? NarrowToWide(*subject) : std::wstring{};
        if (!dk || wideSubject.empty() || wideSubject.size() > 32768) {
            svc.SendResponseEnvelope(clientId, CommandType::RevokeZeroTrustDecision, requestId,
                MakeErrorResponse("invalid_value",
                    "kind must be allowPath, allowPublisher or denyPath, and subject valid UTF-8").dump());
            return;
        }

        SS_LOG_INFO(kLogCat, L"RevokeZeroTrustDecision kind=[%hs] clientId=%llu", kind->c_str(), clientId);
        const bool ok = ZeroTrustPromptQueue::Instance().Revoke(*dk, wideSubject);
        nlohmann::json resp{{"ok", ok}};
        if (!ok) {
            resp["error"] = {{"code", "not_found"}, {"message", "No such standing decision"}};
        }
        svc.SendResponseEnvelope(clientId, CommandType::RevokeZeroTrustDecision, requestId, resp.dump());
    });

    // Start the background scan scheduler now that ScanEngine is up (Install runs
    // after ServiceCommunicator::Start, which is after RTP/ScanEngine init). It owns
    // the startup quick scan and the weekly scheduled full scan.
    impl->StartScanScheduler();

    SS_LOG_INFO(kLogCat, L"HomeIpcDispatcher: all handlers installed");
}

// ============================================================================
// Uninstall
// ============================================================================

void HomeIpcDispatcher::Uninstall(ServiceCommunicator& svc) {
    SS_LOG_INFO(kLogCat, L"Uninstalling HomeIpcDispatcher handlers");

    const auto noop = [](std::uint64_t, std::uint32_t,
                         std::uint64_t, std::string_view) {};

    const CommandType verbs[] = {
        CommandType::AuthHandshake,
        CommandType::GetStatus,
        CommandType::GetDashboard,
        CommandType::SubscribeEvents,
        CommandType::UpdateConfig,
        CommandType::GetConfig,
        CommandType::ListModules,
        CommandType::SetModuleEnabled,
        CommandType::SetModuleMode,
        CommandType::PauseProtection,
        CommandType::ResumeProtection,
        CommandType::StartScan,
        CommandType::StopScan,
        CommandType::GetScanProgress,
        CommandType::ListQuarantine,
        CommandType::QuarantineAction,
        CommandType::QuarantineDetection,
        CommandType::GetReports,
        CommandType::ListPGTIFeeds,
        CommandType::SetPGTIFeedEnabled,
        CommandType::RefreshPGTIFeeds,
        CommandType::GetRecommendations,
        CommandType::DismissRecommendation,
        CommandType::GetZeroTrustState,
        CommandType::SetZeroTrustConfig,
        CommandType::AnswerZeroTrustPrompt,
        CommandType::RevokeZeroTrustDecision,
        static_cast<CommandType>(220),
        static_cast<CommandType>(221),
        static_cast<CommandType>(231),
    };

    for (const auto v : verbs)
        svc.RegisterV2Handler(v, noop);

    SS_LOG_INFO(kLogCat, L"HomeIpcDispatcher: all handlers uninstalled");
}

} // namespace ShadowStrike::Service
