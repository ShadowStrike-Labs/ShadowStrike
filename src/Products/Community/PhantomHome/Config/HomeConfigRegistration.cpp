// ===========================================================================
// ShadowStrike – PhantomHome Configuration Registration (Implementation)
// Copyright (c) ShadowStrike-Labs. All rights reserved.
// ===========================================================================
#include "pch.h"
#include "HomeConfigRegistration.hpp"
#include "PhantomCore/Config/ConfigManager.hpp"
#include "PhantomCore/Config/ProfileManager.hpp"
#include "PhantomCore/RealTime/RealTimeProtection.hpp"
#include "PhantomCore/Core/Engine/ScanEngine.hpp"
#include "PhantomCore/RansomwareProtection/RansomwareWiring.hpp"
#include "PhantomCore/Communication/TelemetryCollector.hpp"
#include "PhantomCore/Update/UpdateManager.hpp"
#include "Products/Community/PhantomHome/USB_Protection/USBDeviceMonitor.hpp"

#include <atomic>
#include <type_traits>
#include <vector>

namespace ShadowStrike::Products::PhantomHome::Config {

using CM   = ShadowStrike::Config::ConfigManager;
using ProfM = ShadowStrike::Config::ProfileManager;
using Meta = ShadowStrike::Config::ConfigKeyMetadata;
using VT   = ShadowStrike::Config::ValueType;

// ============================================================================
// HELPER
// ============================================================================

namespace {

// DESIGN: Map the C++ default-value type to the ConfigManager ValueType enum at
// compile time so RegisterKeyMetadata can perform type-checked validation. The
// variant alone does not communicate the *intended* value type for the slot.
template <typename T>
[[nodiscard]] constexpr VT DeduceValueType() noexcept {
    if constexpr (std::is_same_v<T, bool>)                            return VT::Boolean;
    else if constexpr (std::is_same_v<T, int32_t>)                    return VT::Integer;
    else if constexpr (std::is_same_v<T, int64_t>)                    return VT::Integer;
    else if constexpr (std::is_same_v<T, uint32_t>)                   return VT::UInteger;
    else if constexpr (std::is_same_v<T, uint64_t>)                   return VT::UInteger;
    else if constexpr (std::is_same_v<T, double>)                     return VT::Float;
    else if constexpr (std::is_same_v<T, std::string>)                return VT::String;
    else if constexpr (std::is_same_v<T, std::wstring>)               return VT::WString;
    else if constexpr (std::is_same_v<T, std::vector<std::string>>)   return VT::StringList;
    else if constexpr (std::is_same_v<T, std::vector<int64_t>>)       return VT::IntList;
    else                                                              return VT::Unknown;
}

template <typename T>
[[nodiscard]] bool RegKey(const std::string& key, const std::string& category,
                          const std::string& displayName, const T& defaultValue,
                          bool sensitive = false) {
    auto& cm = CM::Instance();

    // Idempotent: a second registration (e.g. recovery restart, test harness)
    // is a NOP rather than a hard failure. The first registration wins.
    if (cm.GetKeyMetadata(key).has_value()) {
        return true;
    }

    Meta meta{};
    meta.key          = key;
    meta.category     = category;
    meta.displayName  = displayName;
    meta.valueType    = DeduceValueType<T>();
    meta.defaultValue = ShadowStrike::Config::ConfigValue(defaultValue);
    meta.isSensitive  = sensitive;
    if (!cm.RegisterKeyMetadata(meta)) {
        Utils::Logger::Error("[Home Config] Failed to register key '{}'", key);
        return false;
    }
    return true;
}

template <typename T>
[[nodiscard]] bool RegKeyRange(const std::string& key, const std::string& category,
                               const std::string& displayName, const T& defaultValue,
                               const T& minVal, const T& maxVal) {
    static_assert(std::is_arithmetic_v<T>,
                  "RegKeyRange<T>: numeric range only meaningful for arithmetic T");

    if (!(minVal <= maxVal)) {
        Utils::Logger::Error("[Home Config] Invalid range for key '{}': min > max", key);
        return false;
    }

    auto& cm = CM::Instance();
    if (cm.GetKeyMetadata(key).has_value()) {
        return true;
    }

    Meta meta{};
    meta.key          = key;
    meta.category     = category;
    meta.displayName  = displayName;
    meta.valueType    = DeduceValueType<T>();
    meta.defaultValue = ShadowStrike::Config::ConfigValue(defaultValue);
    meta.minValue     = static_cast<double>(minVal);
    meta.maxValue     = static_cast<double>(maxVal);
    if (!cm.RegisterKeyMetadata(meta)) {
        Utils::Logger::Error("[Home Config] Failed to register key '{}' (range [{}, {}])",
                             key, minVal, maxVal);
        return false;
    }
    return true;
}

} // anonymous namespace

// ============================================================================
// RegisterProductDefaults
// ============================================================================

[[nodiscard]] bool RegisterProductDefaults() {
    bool ok = true;

    // ---- Protection Level ----
    ok &= RegKeyRange<uint32_t>(std::string(Keys::ProtectionLevel),
        "Protection", "Protection Level",
        static_cast<uint32_t>(ProtectionLevel::Recommended), 0, 2);
    ok &= RegKey<bool>(std::string(Keys::RealTimeProtection),
        "Protection", "Real-time file protection", true);
    ok &= RegKey<bool>(std::string(Keys::CloudLookup),
        "Protection", "Cloud-based file reputation", true);
    ok &= RegKey<bool>(std::string(Keys::AutoQuarantine),
        "Protection", "Automatically quarantine threats", true);
    ok &= RegKey<bool>(std::string(Keys::PUPDetection),
        "Protection", "Detect potentially unwanted programs", true);
    ok &= RegKey<bool>(std::string(Keys::RansomwareShield),
        "Protection", "Ransomware behavior shield", true);
    // Vulnerable-driver (BYOVD) response. OFF by default: many known-vulnerable
    // drivers are legitimate signed software (RTCore64 in MSI Afterburner,
    // DBUtil in Dell tooling), so the product acts only when the user opts in.
    // 0=Off, 1=AlertOnly, 2=Block; parsed by MapConfigValueToVulnerableDriverPolicy.
    ok &= RegKeyRange<uint32_t>(std::string(Keys::VulnerableDriverPolicy),
        "Protection", "Vulnerable driver (BYOVD) response", 0u, 0u, 2u);

    // ---- Scan Settings ----
    ok &= RegKey<bool>(std::string(Keys::QuickScanOnStartup),
        "Scan", "Quick scan when Windows starts", false);
    ok &= RegKey<bool>(std::string(Keys::ScheduledScanEnabled),
        "Scan", "Enable scheduled scans", true);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::ScheduledScanDay),
        "Scan", "Scheduled scan day",
        static_cast<uint32_t>(ScanScheduleDay::Sunday), 0, 7);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::ScheduledScanHour),
        "Scan", "Scheduled scan hour (0-23)", 2, 0, 23);
    ok &= RegKey<bool>(std::string(Keys::ScanRemovableMedia),
        "Scan", "Scan removable media on insert", true);
    ok &= RegKey<bool>(std::string(Keys::ScanArchives),
        "Scan", "Scan inside archive files", true);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::ScanMaxFileSizeMB),
        "Scan", "Maximum file size to scan (MB)", 128, 1, 2048);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::ScanExcludedPaths),
        "Scan", "Excluded scan paths", std::vector<std::string>{}, true);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::ScanExcludedExtensions),
        "Scan", "Excluded file extensions", std::vector<std::string>{}, true);

    // ---- Banking & Financial Protection ----
    ok &= RegKey<bool>(std::string(Keys::BankingProtection),
        "Banking", "Banking protection suite", true);
    ok &= RegKey<bool>(std::string(Keys::SecureBrowser),
        "Banking", "Secure browser for banking", true);
    ok &= RegKey<bool>(std::string(Keys::ScreenshotBlocker),
        "Banking", "Block screenshots during banking", true);
    ok &= RegKey<bool>(std::string(Keys::KeyloggerProtection),
        "Banking", "Keylogger protection", true);
    ok &= RegKey<bool>(std::string(Keys::CertificatePinning),
        "Banking", "Certificate pinning for banking sites", true);
    ok &= RegKey<bool>(std::string(Keys::BankingTrojanDetection),
        "Banking", "Banking trojan detection", true);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::TrustedBankingSites),
        "Banking", "Trusted banking site URLs", std::vector<std::string>{}, true);

    // ---- Web Protection ----
    ok &= RegKey<bool>(std::string(Keys::WebProtection),
        "Web", "Web protection", true);
    ok &= RegKey<bool>(std::string(Keys::PhishingDetection),
        "Web", "Phishing website detection", true);
    ok &= RegKey<bool>(std::string(Keys::MaliciousURLBlocking),
        "Web", "Block malicious URLs", true);
    ok &= RegKey<bool>(std::string(Keys::SafeSearch),
        "Web", "Safe search enforcement", false);
    ok &= RegKey<bool>(std::string(Keys::DownloadScanning),
        "Web", "Scan downloaded files", true);
    ok &= RegKey<bool>(std::string(Keys::BrowserExtProtection),
        "Web", "Browser extension monitoring", true);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::WebFilterCategories),
        "Web", "Content filter categories", std::vector<std::string>{});

    // ---- Email Protection ----
    ok &= RegKey<bool>(std::string(Keys::EmailProtection),
        "Email", "Email protection", true);
    ok &= RegKey<bool>(std::string(Keys::EmailAttachmentScan),
        "Email", "Scan email attachments", true);
    ok &= RegKey<bool>(std::string(Keys::EmailPhishingDetection),
        "Email", "Email phishing detection", true);
    ok &= RegKey<bool>(std::string(Keys::EmailLinkRewriting),
        "Email", "Rewrite suspicious email links", false);
    ok &= RegKey<bool>(std::string(Keys::EmailSpamFilter),
        "Email", "Email spam filter", true);

    // ---- USB & Device Protection ----
    ok &= RegKey<bool>(std::string(Keys::USBProtection),
        "USB", "USB device protection", true);
    ok &= RegKey<bool>(std::string(Keys::USBAutoScan),
        "USB", "Auto-scan USB on connect", true);
    ok &= RegKey<bool>(std::string(Keys::USBBlockUnknown),
        "USB", "Block unrecognized USB devices", false);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::USBAllowList),
        "USB", "Allowed USB device identifiers", std::vector<std::string>{}, true);
    ok &= RegKey<bool>(std::string(Keys::USBAutoRunBlock),
        "USB", "Block USB autorun", true);

    // ---- Privacy ----
    ok &= RegKey<bool>(std::string(Keys::PrivacyProtection),
        "Privacy", "Privacy protection suite", true);
    ok &= RegKey<bool>(std::string(Keys::WebcamProtection),
        "Privacy", "Webcam access protection", true);
    ok &= RegKey<bool>(std::string(Keys::MicrophoneProtection),
        "Privacy", "Microphone access protection", true);
    ok &= RegKey<bool>(std::string(Keys::TrackerBlocking),
        "Privacy", "Online tracker blocking", true);
    ok &= RegKey<bool>(std::string(Keys::DataLeakPrevention),
        "Privacy", "Personal data leak prevention", false);
    ok &= RegKey<bool>(std::string(Keys::CookieManager),
        "Privacy", "Cookie manager", false);
    ok &= RegKey<bool>(std::string(Keys::DigitalFingerprint),
        "Privacy", "Digital fingerprint protection", false);

    // ---- IoT Protection ----
    ok &= RegKey<bool>(std::string(Keys::IoTProtection),
        "IoT", "IoT device protection", false);
    ok &= RegKey<bool>(std::string(Keys::IoTNetworkScan),
        "IoT", "Scan network for IoT devices", false);
    ok &= RegKey<bool>(std::string(Keys::IoTVulnerabilityCheck),
        "IoT", "Check IoT devices for vulnerabilities", false);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::IoTScanIntervalMin),
        "IoT", "IoT network scan interval (minutes)", 60, 5, 1440);
    ok &= RegKey<bool>(std::string(Keys::IoTAlertOnNewDevice),
        "IoT", "Alert when new device joins network", true);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::IoTTrustedDevices),
        "IoT", "Trusted IoT device identifiers", std::vector<std::string>{}, true);

    // ---- Crypto Miner Protection ----
    ok &= RegKey<bool>(std::string(Keys::CryptoMinerProtection),
        "CryptoMiner", "Cryptocurrency miner detection", true);
    ok &= RegKey<bool>(std::string(Keys::CryptoMinerGPUMonitoring),
        "CryptoMiner", "GPU usage monitoring for miners", true);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::CryptoMinerCPUThreshold),
        "CryptoMiner", "CPU threshold for miner detection (%)", 80, 30, 100);
    ok &= RegKey<bool>(std::string(Keys::CryptoMinerBrowserProtection),
        "CryptoMiner", "Block browser-based miners", true);

    // ---- Gaming Mode ----
    ok &= RegKey<bool>(std::string(Keys::GamingModeEnabled),
        "Gaming", "Gaming mode", true);
    ok &= RegKey<bool>(std::string(Keys::GamingAutoDetect),
        "Gaming", "Auto-detect fullscreen games", true);
    ok &= RegKey<bool>(std::string(Keys::GamingSuppressNotifications),
        "Gaming", "Suppress notifications during gaming", true);
    ok &= RegKey<bool>(std::string(Keys::GamingReduceCPU),
        "Gaming", "Reduce scan CPU usage during gaming", true);
    ok &= RegKey<bool>(std::string(Keys::GamingPostponeScans),
        "Gaming", "Postpone scheduled scans during gaming", true);
    ok &= RegKey<bool>(std::string(Keys::GamingPostponeUpdates),
        "Gaming", "Postpone updates during gaming", true);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::GamingKnownGames),
        "Gaming", "Known game executable paths", std::vector<std::string>{});

    // ---- Backup ----
    ok &= RegKey<bool>(std::string(Keys::BackupEnabled),
        "Backup", "Backup protection", false);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::BackupSchedule),
        "Backup", "Backup schedule",
        static_cast<uint32_t>(BackupSchedule::Daily), 0, 3);
    ok &= RegKey<std::vector<std::string>>(std::string(Keys::BackupProtectedFolders),
        "Backup", "Folders protected by backup", std::vector<std::string>{});
    ok &= RegKeyRange<uint32_t>(std::string(Keys::BackupMaxStorageGB),
        "Backup", "Maximum backup storage (GB)", 50, 1, 1000);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::BackupRetentionDays),
        "Backup", "Backup retention (days)", 30, 1, 365);
    ok &= RegKey<bool>(std::string(Keys::BackupIncrementalEnabled),
        "Backup", "Incremental backup", true);

    // ---- Notifications & UX ----
    ok &= RegKey<bool>(std::string(Keys::ShowThreatPopup),
        "UX", "Show threat detection popup", true);
    ok &= RegKey<bool>(std::string(Keys::ShowScanProgress),
        "UX", "Show scan progress in tray", true);
    ok &= RegKey<bool>(std::string(Keys::ShowTrayIcon),
        "UX", "Show system tray icon", true);
    ok &= RegKey<bool>(std::string(Keys::NotificationSound),
        "UX", "Play notification sounds", true);
    ok &= RegKey<bool>(std::string(Keys::QuietHoursEnabled),
        "UX", "Quiet hours (no notifications)", false);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::QuietHoursStart),
        "UX", "Quiet hours start (0-23)", 22, 0, 23);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::QuietHoursEnd),
        "UX", "Quiet hours end (0-23)", 7, 0, 23);

    // ---- Update ----
    ok &= RegKey<bool>(std::string(Keys::AutoUpdate),
        "Update", "Automatic updates", true);
    ok &= RegKey<bool>(std::string(Keys::NotifyBeforeRestart),
        "Update", "Notify before restart for updates", true);
    ok &= RegKeyRange<uint32_t>(std::string(Keys::UpdateCheckIntervalHours),
        "Update", "Update check interval (hours)", 4, 1, 48);

    // ---- Telemetry (privacy-conscious defaults) ----
    ok &= RegKey<bool>(std::string(Keys::TelemetryOptIn),
        "Telemetry", "Opt-in to telemetry", false);
    ok &= RegKey<bool>(std::string(Keys::AnonymousUsageStats),
        "Telemetry", "Share anonymous usage statistics", false);
    ok &= RegKey<bool>(std::string(Keys::CrashReporting),
        "Telemetry", "Automatic crash reporting", true);

    if (!ok) {
        Utils::Logger::Error("[Home Config] One or more key registrations failed");
    }
    return ok;
}

// ============================================================================
// RegisterProfilePresets
// ============================================================================

[[nodiscard]] bool RegisterProfilePresets() {
    using SystemProfile = ShadowStrike::Config::SystemProfile;
    using ProfileDef = ShadowStrike::Config::ProfileDefinition;

    auto& pm = ProfM::Instance();
    bool ok = true;

    // DESIGN: Each preset registration is idempotent. A second invocation
    // (recovery restart, test harness) must not return failure for an already
    // present profile; UpdateCustomProfile() is used to refresh state.
    const auto registerOrUpdate = [&](const ProfileDef& def, const std::string& key) -> bool {
        if (pm.GetCustomProfile(key).has_value()) {
            if (!pm.UpdateCustomProfile(key, def)) {
                Utils::Logger::Warn("[Home Config] UpdateCustomProfile('{}') failed", key);
                return false;
            }
            return true;
        }
        return pm.CreateCustomProfile(def);
    };

    // Standard Profile — balanced for everyday use
    {
        ProfileDef standard{};
        standard.profileType = SystemProfile::Standard;
        standard.customName = "Balanced";
        standard.description = "Balanced protection for everyday computing";

        standard.resources.maxCpuPercent = 25;
        standard.resources.maxMemoryMb = 384;
        standard.resources.ioPriority = 1;
        standard.resources.maxConcurrentScans = 2;
        standard.resources.scanThreadPriority = 0;

        standard.scan.realtimeProtection = true;
        standard.scan.behaviorMonitoring = true;
        standard.scan.scanArchives = true;
        standard.scan.scanNetworkFiles = false;
        standard.scan.heuristicLevel = 2;
        standard.scan.cloudLookupEnabled = true;

        ok &= registerOrUpdate(standard, standard.customName);
    }

    // Gaming Profile — minimal disruption during games
    {
        ProfileDef gaming{};
        gaming.profileType = SystemProfile::Gaming;
        gaming.customName = "Gaming";
        gaming.description = "Minimal CPU/IO usage during gaming sessions";

        gaming.resources.maxCpuPercent = 5;
        gaming.resources.maxMemoryMb = 128;
        gaming.resources.ioPriority = 0; // Lowest
        gaming.resources.maxConcurrentScans = 1;
        gaming.resources.scanThreadPriority = -2; // Idle priority

        gaming.scan.realtimeProtection = true;
        gaming.scan.behaviorMonitoring = true;
        gaming.scan.scanArchives = false;
        gaming.scan.scanNetworkFiles = false;
        gaming.scan.heuristicLevel = 1;
        gaming.scan.cloudLookupEnabled = true;

        gaming.notifications.enabled = false;
        gaming.notifications.soundEnabled = false;
        gaming.notifications.showScanProgress = false;

        ok &= registerOrUpdate(gaming, gaming.customName);
    }

    // Silent Profile — no user disruption at all
    {
        ProfileDef silent{};
        silent.profileType = SystemProfile::Silent;
        silent.customName = "Silent";
        silent.description = "No notifications, minimal resource usage";

        silent.resources.maxCpuPercent = 10;
        silent.resources.maxMemoryMb = 192;
        silent.resources.ioPriority = 0;
        silent.resources.maxConcurrentScans = 1;
        silent.resources.scanThreadPriority = -1;

        silent.scan.realtimeProtection = true;
        silent.scan.behaviorMonitoring = true;
        silent.scan.scanArchives = false;
        silent.scan.scanNetworkFiles = false;
        silent.scan.heuristicLevel = 1;
        silent.scan.cloudLookupEnabled = true;

        silent.notifications.enabled = false;
        silent.notifications.soundEnabled = false;
        silent.notifications.showScanProgress = false;

        ok &= registerOrUpdate(silent, silent.customName);
    }

    // Low Resource Profile — for older/weaker machines
    {
        ProfileDef lowRes{};
        lowRes.profileType = SystemProfile::LowResource;
        lowRes.customName = "Low Resource";
        lowRes.description = "Minimal footprint for older hardware";

        lowRes.resources.maxCpuPercent = 5;
        lowRes.resources.maxMemoryMb = 96;
        lowRes.resources.ioPriority = 0;
        lowRes.resources.maxConcurrentScans = 1;
        lowRes.resources.scanThreadPriority = -2;

        lowRes.scan.realtimeProtection = true;
        lowRes.scan.behaviorMonitoring = false; // Too resource-heavy
        lowRes.scan.scanArchives = false;
        lowRes.scan.scanNetworkFiles = false;
        lowRes.scan.heuristicLevel = 0; // Signatures only
        lowRes.scan.cloudLookupEnabled = true;

        ok &= registerOrUpdate(lowRes, lowRes.customName);
    }

    if (!ok) {
        Utils::Logger::Error("[Home Config] One or more profile preset registrations failed");
    }
    return ok;
}

// ============================================================================
// ValidateConfiguration
// ============================================================================

[[nodiscard]] bool ValidateConfiguration() {
    auto& cm = CM::Instance();
    bool valid = true;

    // Protection level sanity
    auto level = cm.GetValue<uint32_t>(std::string(Keys::ProtectionLevel),
        static_cast<uint32_t>(ProtectionLevel::Recommended));
    if (level > static_cast<uint32_t>(ProtectionLevel::Maximum)) {
        Utils::Logger::Error("[Home Config] Invalid protection level: {}", level);
        valid = false;
    }

    // Maximum protection must have real-time and ransomware shield enabled
    if (level == static_cast<uint32_t>(ProtectionLevel::Maximum)) {
        bool rtpOn = cm.GetValue<bool>(std::string(Keys::RealTimeProtection), true);
        bool ransomOn = cm.GetValue<bool>(std::string(Keys::RansomwareShield), true);
        if (!rtpOn) {
            Utils::Logger::Error("[Home Config] Protection level is Maximum but "
                                 "real-time protection is disabled — forcing enabled");
            valid = false;
        }
        if (!ransomOn) {
            Utils::Logger::Warn("[Home Config] Protection level is Maximum but "
                                "ransomware shield is disabled — reduced protection");
        }
    }

    // If banking protection enabled, ensure required sub-features are on
    bool bankingEnabled = cm.GetValue<bool>(std::string(Keys::BankingProtection), true);
    if (bankingEnabled) {
        bool keylogger = cm.GetValue<bool>(std::string(Keys::KeyloggerProtection), true);
        bool certPin = cm.GetValue<bool>(std::string(Keys::CertificatePinning), true);
        if (!keylogger || !certPin) {
            Utils::Logger::Warn("[Home Config] Banking protection enabled but keylogger "
                                "protection or certificate pinning disabled — reduced security");
        }
    }

    // Quiet hours range sanity
    bool quietEnabled = cm.GetValue<bool>(std::string(Keys::QuietHoursEnabled), false);
    if (quietEnabled) {
        auto start = cm.GetValue<uint32_t>(std::string(Keys::QuietHoursStart), 22);
        auto end = cm.GetValue<uint32_t>(std::string(Keys::QuietHoursEnd), 7);
        if (start == end) {
            Utils::Logger::Warn("[Home Config] Quiet hours start == end — quiet hours effectively disabled");
        }
    }

    // IoT scan interval sanity
    bool iotEnabled = cm.GetValue<bool>(std::string(Keys::IoTProtection), false);
    if (iotEnabled) {
        auto interval = cm.GetValue<uint32_t>(std::string(Keys::IoTScanIntervalMin), 60);
        if (interval < 10) {
            Utils::Logger::Warn("[Home Config] IoT scan interval {}min is very aggressive — "
                                "may cause network congestion", interval);
        }
    }

    // Update interval sanity — stale signatures are a security risk
    auto updateInterval = cm.GetValue<uint32_t>(
        std::string(Keys::UpdateCheckIntervalHours), 4);
    if (updateInterval > 24) {
        Utils::Logger::Warn("[Home Config] Update check interval {}h is dangerously long — "
                            "signature updates may be stale", updateInterval);
    }

    // ScanMaxFileSizeMB sanity — too small leaves large malware unscanned
    auto maxFileSizeMB = cm.GetValue<uint32_t>(
        std::string(Keys::ScanMaxFileSizeMB), 128);
    if (maxFileSizeMB < 16) {
        Utils::Logger::Warn("[Home Config] Maximum scan file size {}MB is very low — "
                            "large malware payloads may be missed", maxFileSizeMB);
    }

    // CryptoMiner CPU threshold — too low causes false positives
    auto cpuThreshold = cm.GetValue<uint32_t>(
        std::string(Keys::CryptoMinerCPUThreshold), 80);
    if (cpuThreshold < 40) {
        Utils::Logger::Warn("[Home Config] CryptoMiner CPU threshold {}% may cause "
                            "false positives during normal workloads", cpuThreshold);
    }

    auto errors = cm.ValidateAll();
    for (const auto& err : errors) {
        Utils::Logger::Warn("[Home Config] Validation error for '{}': {}", err.key, err.message);
    }

    if (valid && errors.empty()) {
        Utils::Logger::Info("[Home Config] Configuration validation passed");
    } else {
        Utils::Logger::Error("[Home Config] Configuration validation found {} issue(s)",
                             errors.size() + (valid ? 0u : 1u));
        valid = false;
    }

    return valid;
}

// ============================================================================
// ApplyProtectionPolicies  (persisted config -> live engine bridge)
// ============================================================================

namespace {

// Id of the "Home/Protection/VulnerableDriverPolicy" change subscription so
// ReleaseProtectionPolicySubscriptions() can remove it at shutdown. Written
// once at startup, read once at shutdown; atomic for visibility across the two
// phases, which may run on different threads. Zero means "no subscription".
std::atomic<uint64_t> g_vulnerableDriverPolicyCallbackId{0};

// Reads the persisted BYOVD policy and pushes it to the engine. An out-of-range
// value fails safe to Off inside MapConfigValueToVulnerableDriverPolicy, so a
// corrupt store can never silently escalate to Block.
void PushVulnerableDriverPolicyToEngine() {
    const auto raw = CM::Instance().GetValue<uint32_t>(
        std::string(Keys::VulnerableDriverPolicy), 0u);
    const auto policy =
        ::ShadowStrike::RealTime::MapConfigValueToVulnerableDriverPolicy(raw);
    ::ShadowStrike::RealTime::RealTimeProtection::Instance()
        .SetVulnerableDriverPolicy(policy);
    Utils::Logger::Info("[Home Config] Vulnerable-driver (BYOVD) policy applied: {}",
                        static_cast<uint32_t>(policy));
}

// Id of the "Home/Protection/RansomwareShield" change subscription.
std::atomic<uint64_t> g_ransomwareShieldCallbackId{0};

// Reads the persisted ransomware-shield master toggle and pushes it to the
// ransomware subsystem. The flag is an order-immune atomic read on the kernel
// event path, so applying it at the Foundation phase - before the subsystem is
// even initialized - is safe. Defaults to true: a missing or corrupt key leaves
// the shield ON, never silently off.
void PushRansomwareShieldToEngine() {
    const bool enabled = CM::Instance().GetValue<bool>(
        std::string(Keys::RansomwareShield), true);
    ::ShadowStrike::Ransomware::Wiring::SetRansomwareShieldEnabled(enabled);
    Utils::Logger::Info("[Home Config] Ransomware behavior shield {}",
                        enabled ? "enabled" : "disabled");
}

// Id of the "Home/Protection/AutoQuarantine" change subscription.
std::atomic<uint64_t> g_autoQuarantineCallbackId{0};

// Reads the persisted "automatically quarantine threats" toggle and pushes it to
// the engine. Order-immune atomic on RealTimeProtection, so the Foundation phase
// is the right place (same as the BYOVD policy). Defaults to true: a missing or
// corrupt key leaves auto-quarantine ON, the protective default. Scope note: this
// governs the scan engine's automatic quarantine of detected files (the primary
// "automatically quarantine threats" path). Detection, kernel on-access blocking
// and manual quarantine are never gated by it.
void PushAutoQuarantineToEngine() {
    const bool enabled = CM::Instance().GetValue<bool>(
        std::string(Keys::AutoQuarantine), true);
    ::ShadowStrike::RealTime::RealTimeProtection::Instance()
        .SetAutoQuarantineEnabled(enabled);
    Utils::Logger::Info("[Home Config] Automatic quarantine {}",
                        enabled ? "enabled" : "disabled");
}

// Id of the "Home/Protection/RealTime" change subscription.
std::atomic<uint64_t> g_realtimeFileProtectionCallbackId{0};

// Reads the persisted "real-time file protection" toggle and pushes it to the
// engine. Order-immune atomic on RealTimeProtection, so the Foundation phase is
// correct (same as the other protection atoms). Defaults to true: a missing or
// corrupt key leaves real-time protection ON, the protective default. When off,
// on-access file scans are answered Allow without scanning; process/image/registry
// monitoring and manual/on-demand scans are unaffected.
void PushRealtimeFileProtectionToEngine() {
    const bool enabled = CM::Instance().GetValue<bool>(
        std::string(Keys::RealTimeProtection), true);
    ::ShadowStrike::RealTime::RealTimeProtection::Instance()
        .SetRealtimeFileProtectionEnabled(enabled);
    Utils::Logger::Info("[Home Config] Real-time file protection {}",
                        enabled ? "enabled" : "disabled");
}

// Id of the "Home/Protection/PUPDetection" change subscription.
std::atomic<uint64_t> g_pupDetectionCallbackId{0};

// Reads the persisted "Detect potentially unwanted programs" toggle (ON = block)
// and pushes it to the engine. Order-immune atomic on RealTimeProtection, so the
// Foundation phase is correct. Defaults to true: a missing or corrupt key leaves
// PUA blocking ON, the protective default. When off, a PUA is still detected,
// logged and notified; only the block action is withheld.
void PushPUPDetectionToEngine() {
    const bool blockPua = CM::Instance().GetValue<bool>(
        std::string(Keys::PUPDetection), true);
    ::ShadowStrike::RealTime::RealTimeProtection::Instance()
        .SetBlockPotentiallyUnwanted(blockPua);
    Utils::Logger::Info("[Home Config] Potentially-unwanted program blocking {}",
                        blockPua ? "enabled" : "disabled (detect and notify only)");
}

// Id of the "Home/Telemetry/OptIn" change subscription.
std::atomic<uint64_t> g_telemetryOptInCallbackId{0};

// Reads the persisted telemetry opt-in toggle and applies it to the telemetry
// collector's consent level. Opt-out (the default) maps to ConsentLevel::None,
// which TelemetryCollector checks before recording any event (RecordEventFull
// returns early on None), so nothing is collected until the user opts in.
// Opt-in maps to Basic - a privacy-conscious level, not Full. Order-immune (an
// atomic consent store), so the Foundation phase is fine; the collector is
// already initialized by the time this runs.
void PushTelemetryConsentToEngine() {
    using TC = ::ShadowStrike::Communication::TelemetryCollector;
    if (!TC::HasInstance()) return;
    const bool optedIn =
        CM::Instance().GetValue<bool>(std::string(Keys::TelemetryOptIn), false);
    TC::Instance().SetConsentLevel(
        optedIn ? ::ShadowStrike::Communication::ConsentLevel::Basic
                : ::ShadowStrike::Communication::ConsentLevel::None);
    Utils::Logger::Info("[Home Config] Telemetry consent {}",
                        optedIn ? "opted in (basic)" : "opted out (none)");
}

// Id of the "Home/Update/AutoUpdate" change subscription.
std::atomic<uint64_t> g_autoUpdateCallbackId{0};

// Reads the persisted auto-update toggle and applies it to UpdateManager. ON
// (default) lets the update scheduler auto-apply verified updates; OFF leaves the
// scheduler CHECKING (so availability is still surfaced) but not auto-applying -
// the user installs manually. Read-modify-write of the whole UpdateConfiguration
// (no competing Home writer). Guarded by HasInstance/IsInitialized. The scheduler
// callback reads autoUpdate live, so this is order-immune; manual update operations
// are never gated.
void PushAutoUpdateToEngine() {
    using UM = ::ShadowStrike::Update::UpdateManager;
    if (!UM::HasInstance()) return;
    auto& um = UM::Instance();
    if (!um.IsInitialized()) return;
    const bool autoUpd =
        CM::Instance().GetValue<bool>(std::string(Keys::AutoUpdate), true);
    auto cfg = um.GetConfiguration();
    if (cfg.autoUpdate == autoUpd) return;  // already in the desired state
    cfg.autoUpdate = autoUpd;
    (void)um.UpdateConfiguration(cfg);
    Utils::Logger::Info("[Home Config] Automatic updates {}",
                        autoUpd ? "enabled (auto-apply)" : "check-only (manual apply)");
}

// Id of the "Home/Telemetry/CrashReporting" change subscription.
std::atomic<uint64_t> g_crashReportingCallbackId{0};

// Reads the persisted crash-reporting toggle and applies it to the telemetry
// collector. OFF makes TelemetryCollector::RecordCrash drop the crash event (checked
// at the top of RecordCrash) instead of enqueuing it. INDEPENDENT of telemetry
// consent: a user can keep crash reporting while opting out of general telemetry, or
// the reverse. Default true (the product's declared default). Order-immune atomic
// store, so the Foundation phase is fine; the collector is already initialized.
void PushCrashReportingToEngine() {
    using TC = ::ShadowStrike::Communication::TelemetryCollector;
    if (!TC::HasInstance()) return;
    const bool enabled =
        CM::Instance().GetValue<bool>(std::string(Keys::CrashReporting), true);
    TC::Instance().SetCrashReportingEnabled(enabled);
    Utils::Logger::Info("[Home Config] Crash reporting {}",
                        enabled ? "enabled" : "disabled");
}

} // anonymous namespace

[[nodiscard]] bool ApplyProtectionPolicies() {
    try {
        // Apply the persisted value immediately so the engine reflects the
        // user's choice from the moment protection starts.
        PushVulnerableDriverPolicyToEngine();

        // Re-apply on every later change. The service process owns the single
        // ConfigManager the IPC UpdateConfig handler writes to, so this callback
        // fires in-process whenever the UI changes the setting. Register once.
        if (g_vulnerableDriverPolicyCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::VulnerableDriverPolicy),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushVulnerableDriverPolicyToEngine();
                });
            g_vulnerableDriverPolicyCallbackId.store(id, std::memory_order_relaxed);
        }

        // Ransomware behavior shield master toggle (Home/Protection/RansomwareShield).
        // Same pattern: apply the persisted value now, then re-apply on change.
        PushRansomwareShieldToEngine();
        if (g_ransomwareShieldCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::RansomwareShield),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushRansomwareShieldToEngine();
                });
            g_ransomwareShieldCallbackId.store(id, std::memory_order_relaxed);
        }

        // Automatic-quarantine master toggle (Home/Protection/AutoQuarantine).
        // Order-immune atomic on RealTimeProtection, same pattern again.
        PushAutoQuarantineToEngine();
        if (g_autoQuarantineCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::AutoQuarantine),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushAutoQuarantineToEngine();
                });
            g_autoQuarantineCallbackId.store(id, std::memory_order_relaxed);
        }

        // Real-time file protection master toggle (Home/Protection/RealTime).
        // Order-immune atomic on RealTimeProtection, same pattern again.
        PushRealtimeFileProtectionToEngine();
        if (g_realtimeFileProtectionCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::RealTimeProtection),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushRealtimeFileProtectionToEngine();
                });
            g_realtimeFileProtectionCallbackId.store(id, std::memory_order_relaxed);
        }

        // Potentially-unwanted program blocking (Home/Protection/PUPDetection, ON=block).
        // Order-immune atomic on RealTimeProtection, same pattern again.
        PushPUPDetectionToEngine();
        if (g_pupDetectionCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::PUPDetection),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushPUPDetectionToEngine();
                });
            g_pupDetectionCallbackId.store(id, std::memory_order_relaxed);
        }

        // Telemetry opt-in (Home/Telemetry/OptIn). Not a protection policy, but an
        // order-immune service-config atom that belongs on this same Foundation-phase
        // bridge: it maps the user's opt-in choice to the telemetry consent level.
        PushTelemetryConsentToEngine();
        if (g_telemetryOptInCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::TelemetryOptIn),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushTelemetryConsentToEngine();
                });
            g_telemetryOptInCallbackId.store(id, std::memory_order_relaxed);
        }

        // Automatic updates (Home/Update/AutoUpdate). Order-immune (the scheduler
        // callback reads autoUpdate live); UpdateManager is already initialized by
        // the time this Foundation-phase bridge runs.
        PushAutoUpdateToEngine();
        if (g_autoUpdateCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::AutoUpdate),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushAutoUpdateToEngine();
                });
            g_autoUpdateCallbackId.store(id, std::memory_order_relaxed);
        }

        // Crash reporting (Home/Telemetry/CrashReporting). Order-immune atomic on the
        // telemetry collector; same Foundation-phase bridge as telemetry opt-in.
        PushCrashReportingToEngine();
        if (g_crashReportingCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::CrashReporting),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushCrashReportingToEngine();
                });
            g_crashReportingCallbackId.store(id, std::memory_order_relaxed);
        }
        return true;
    } catch (const std::exception& e) {
        Utils::Logger::Error("[Home Config] ApplyProtectionPolicies failed: {}", e.what());
        return false;
    }
}

void ReleaseProtectionPolicySubscriptions() noexcept {
    try {
        const uint64_t id =
            g_vulnerableDriverPolicyCallbackId.exchange(0, std::memory_order_relaxed);
        if (id != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(id);
        }
        const uint64_t rid =
            g_ransomwareShieldCallbackId.exchange(0, std::memory_order_relaxed);
        if (rid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(rid);
        }
        const uint64_t qid =
            g_autoQuarantineCallbackId.exchange(0, std::memory_order_relaxed);
        if (qid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(qid);
        }
        const uint64_t rtid =
            g_realtimeFileProtectionCallbackId.exchange(0, std::memory_order_relaxed);
        if (rtid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(rtid);
        }
        const uint64_t pupid =
            g_pupDetectionCallbackId.exchange(0, std::memory_order_relaxed);
        if (pupid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(pupid);
        }
        const uint64_t tid =
            g_telemetryOptInCallbackId.exchange(0, std::memory_order_relaxed);
        if (tid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(tid);
        }
        const uint64_t auid =
            g_autoUpdateCallbackId.exchange(0, std::memory_order_relaxed);
        if (auid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(auid);
        }
        const uint64_t crid =
            g_crashReportingCallbackId.exchange(0, std::memory_order_relaxed);
        if (crid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(crid);
        }
    } catch (...) {
        // Shutdown path: never propagate.
    }
}

// ============================================================================
// ApplyEngineConfigPolicies  (persisted config -> live ScanEngine bridge)
// ============================================================================

namespace {

// Id of the "Home/Protection/CloudLookup" change subscription. Written once
// after the engine is up, read once at shutdown; atomic for cross-phase
// visibility. Zero means "no subscription".
std::atomic<uint64_t> g_cloudLookupCallbackId{0};

// Reads the persisted cloud-lookup toggle and pushes it into the live
// ScanEngine. The reputation gate (ScanEngine ScanFile stage 3) reads
// EngineConfig.enableCloudLookup on every scan, and the whole EngineConfig is
// replaced by UpdateConfig, so this is a read-modify-write of the single field.
// There is no competing writer: ScanEngine::UpdateConfig has no other caller.
// Disabling only skips the cloud/threat-intel reputation query; local
// signatures, heuristics and YARA still run, so detection is not weakened - only
// the network reputation stage is user-gated.
void PushCloudLookupToEngine() {
    using EngineT = ::ShadowStrike::Core::Engine::ScanEngine;
    if (!EngineT::HasInstance()) {
        return;  // Engine singleton not constructed (engine-only path down).
    }
    auto& engine = EngineT::Instance();
    if (!engine.IsInitialized()) {
        // ScanEngine not initialized yet. ApplyEngineConfigPolicies() runs from
        // the post-core-start hook precisely so this does not happen at startup;
        // this guard also protects the live key-change callback during teardown.
        return;
    }
    const bool enabled =
        CM::Instance().GetValue<bool>(std::string(Keys::CloudLookup), true);
    auto cfg = engine.GetConfig();
    if (cfg.enableCloudLookup == enabled) {
        return;  // Already in the desired state; avoid a redundant config swap.
    }
    cfg.enableCloudLookup = enabled;
    engine.UpdateConfig(cfg);
    Utils::Logger::Info("[Home Config] Cloud-lookup reputation {} (ScanEngine)",
                        enabled ? "enabled" : "disabled");
}

// Id of the "Home/Scan/Archives" change subscription.
std::atomic<uint64_t> g_scanArchivesCallbackId{0};

// Reads the persisted archive-scanning toggle and pushes it into the live ScanEngine.
// Archive scanning is gated by (context.scanArchives && archiveOptions.action != Skip);
// user-initiated directory scans set context.scanArchives=true, so the engine policy
// archiveOptions.action is the lever. ON maps to Extract (the engine's own thorough
// default from CreateDefault), OFF to Skip - so a disabled toggle never extracts
// archives, and an enabled one is never weaker than the default. On-access never
// extracts archives by design, so this only affects on-demand / scheduled scans.
// Read-modify-write of the single field; no competing writer (ScanEngine::UpdateConfig).
void PushScanArchivesToEngine() {
    using EngineT = ::ShadowStrike::Core::Engine::ScanEngine;
    if (!EngineT::HasInstance()) return;
    auto& engine = EngineT::Instance();
    if (!engine.IsInitialized()) return;
    const bool scanArchives =
        CM::Instance().GetValue<bool>(std::string(Keys::ScanArchives), true);
    const auto desired = scanArchives
        ? ::ShadowStrike::Core::Engine::ArchiveAction::Extract
        : ::ShadowStrike::Core::Engine::ArchiveAction::Skip;
    auto cfg = engine.GetConfig();
    if (cfg.archiveOptions.action == desired) {
        return;  // Already in the desired state; avoid a redundant config swap.
    }
    cfg.archiveOptions.action = desired;
    engine.UpdateConfig(cfg);
    Utils::Logger::Info("[Home Config] Archive scanning {} (ScanEngine)",
                        scanArchives ? "enabled (extract)" : "disabled (skip)");
}

// Id of the "Home/Scan/RemovableMedia" change subscription.
std::atomic<uint64_t> g_removableMediaCallbackId{0};

// Reads the persisted removable-media toggle and pushes it into USBDeviceMonitor.
// The monitor already scans a freshly mounted removable volume through USBScanner when
// policy.autoScanOnMount is set (its mount path); this toggle GATES that existing path
// rather than adding a second scan trigger, which would double-scan an insert.
// Read-modify-write of GetConfiguration; guarded by HasInstance+IsInitialized - USBWiring
// starts the monitor during Home product start, before this post-core-start phase.
// Default true.
void PushRemovableMediaScanToEngine() {
    using Mon = ::ShadowStrike::USB::USBDeviceMonitor;
    if (!Mon::HasInstance()) return;
    auto& mon = Mon::Instance();
    if (!mon.IsInitialized()) return;
    const bool enabled =
        CM::Instance().GetValue<bool>(std::string(Keys::ScanRemovableMedia), true);
    auto cfg = mon.GetConfiguration();
    if (cfg.policy.autoScanOnMount == enabled) {
        return;  // already in the desired state; avoid a redundant config swap.
    }
    cfg.policy.autoScanOnMount = enabled;
    (void)mon.UpdateConfiguration(cfg);
    Utils::Logger::Info("[Home Config] Removable-media scan-on-insert {}",
                        enabled ? "enabled" : "disabled");
}

} // anonymous namespace

[[nodiscard]] bool ApplyEngineConfigPolicies() {
    try {
        // Apply the persisted value now that the engine is initialized.
        PushCloudLookupToEngine();

        // Re-apply on every later change. The service process owns the single
        // ConfigManager the IPC UpdateConfig handler writes to, so this callback
        // fires in-process whenever the UI changes the setting. Register once.
        if (g_cloudLookupCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::CloudLookup),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushCloudLookupToEngine();
                });
            g_cloudLookupCallbackId.store(id, std::memory_order_relaxed);
        }

        // Archive scanning (Home/Scan/Archives) -> EngineConfig.archiveOptions.action.
        // Same engine-config phase; applies to on-demand and scheduled scans.
        PushScanArchivesToEngine();
        if (g_scanArchivesCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::ScanArchives),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushScanArchivesToEngine();
                });
            g_scanArchivesCallbackId.store(id, std::memory_order_relaxed);
        }

        // Removable-media scan-on-insert (Home/Scan/RemovableMedia) -> USBDeviceMonitor
        // autoScanOnMount. Same engine-config phase; the monitor is up by now.
        PushRemovableMediaScanToEngine();
        if (g_removableMediaCallbackId.load(std::memory_order_relaxed) == 0) {
            const uint64_t id = CM::Instance().RegisterKeyChangeCallback(
                std::string(Keys::ScanRemovableMedia),
                [](const ShadowStrike::Config::ConfigChangeEvent&) {
                    PushRemovableMediaScanToEngine();
                });
            g_removableMediaCallbackId.store(id, std::memory_order_relaxed);
        }
        return true;
    } catch (const std::exception& e) {
        Utils::Logger::Error("[Home Config] ApplyEngineConfigPolicies failed: {}", e.what());
        return false;
    }
}

void ReleaseEngineConfigSubscriptions() noexcept {
    try {
        const uint64_t id =
            g_cloudLookupCallbackId.exchange(0, std::memory_order_relaxed);
        if (id != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(id);
        }
        const uint64_t said =
            g_scanArchivesCallbackId.exchange(0, std::memory_order_relaxed);
        if (said != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(said);
        }
        const uint64_t rmid =
            g_removableMediaCallbackId.exchange(0, std::memory_order_relaxed);
        if (rmid != 0 && CM::HasInstance()) {
            CM::Instance().UnregisterCallback(rmid);
        }
    } catch (...) {
        // Shutdown path: never propagate.
    }
}

// ============================================================================
// Snapshot rollback helper
//
// RestoreSnapshot is [[nodiscard]] because a failed rollback is more dangerous
// than the error that triggered it: it leaves the configuration partially
// modified with no return to its pre-operation state. The reset / migration /
// import paths below all roll back on error, so route every restore through
// here - the result is checked and a failed rollback is reported at ERROR
// rather than silently discarded (which also leaves these sites inconsistent
// and warning-free, C4834).
// ============================================================================
void RestoreSnapshotOrReport(uint64_t snapshotId, const char* afterWhat) {
    if (snapshotId == 0 || !CM::HasInstance()) {
        return;  // No backup was taken (or no manager): nothing to restore.
    }
    if (!CM::Instance().RestoreSnapshot(snapshotId)) {
        Utils::Logger::Error("[Home Config] Snapshot restore FAILED after {} - configuration "
                             "may be in an inconsistent state (snapshot {})",
                             afterWhat, snapshotId);
    }
}

// ============================================================================
// ResetToDefaults
// ============================================================================

[[nodiscard]] bool ResetToDefaults() {
    auto& cm = CM::Instance();

    Utils::Logger::Info("[Home Config] Resetting Home configuration keys to factory defaults");

    auto snapshotId = cm.CreateSnapshot("Pre-reset backup");
    if (snapshotId == 0) {
        Utils::Logger::Warn("[Home Config] Could not create pre-reset snapshot — "
                            "proceeding without backup");
    }

    // Only reset keys under the "Home/" prefix — never touch EDR/XDR/Core
    // keys that may share the same User layer on co-installed products.
    constexpr std::string_view kHomePrefix = "Home/";
    const auto allKeys = cm.GetAllKeys();
    bool anyFailure = false;

    for (const auto& key : allKeys) {
        const std::string_view kv{key};
        if (kv.starts_with(kHomePrefix)) {
            if (!cm.ResetKeyToDefault(key)) {
                Utils::Logger::Warn("[Home Config] Failed to reset key '{}'", key);
                anyFailure = true;
            }
        }
    }

    if (anyFailure) {
        Utils::Logger::Error("[Home Config] Some keys failed to reset — "
                             "attempting snapshot restore");
        RestoreSnapshotOrReport(snapshotId, "a reset-key failure");
        return false;
    }

    auto errors = cm.ValidateAll();
    if (!errors.empty()) {
        Utils::Logger::Error("[Home Config] Post-reset validation found {} error(s) — "
                             "attempting snapshot restore", errors.size());
        RestoreSnapshotOrReport(snapshotId, "a post-reset validation error");
        return false;
    }

    Utils::Logger::Info("[Home Config] Configuration reset to defaults completed");
    return true;
}

// ============================================================================
// MigrateConfiguration
// ============================================================================

[[nodiscard]] bool MigrateConfiguration(uint32_t fromVersion) {
    constexpr uint32_t kCurrentVersion = 0x03000000; // 3.0.0

    if (fromVersion >= kCurrentVersion) {
        Utils::Logger::Info("[Home Config] No migration needed (source version 0x{:08X})",
                            fromVersion);
        return true;
    }

    auto& cm = CM::Instance();

    auto snapshotId = cm.CreateSnapshot("Pre-migration backup");
    if (snapshotId == 0) {
        Utils::Logger::Error("[Home Config] Failed to create pre-migration snapshot — "
                             "aborting migration for safety");
        return false;
    }

    Utils::Logger::Info("[Home Config] Migrating configuration from 0x{:08X} to 0x{:08X}",
                        fromVersion, kCurrentVersion);

    // v2.x → v3.0: IoT and CryptoMiner modules were added; register their defaults
    if (fromVersion < 0x03000000) {
        Utils::Logger::Info("[Home Config] Applying v2.x → v3.0 migration rules");

        // New keys get factory defaults automatically through RegisterProductDefaults.
        // Existing keys that changed semantics need explicit migration here.
        // Currently no semantic changes — this block is a placeholder for future
        // version-specific transformations and documents the migration path.
    }

    auto errors = cm.ValidateAll();
    if (!errors.empty()) {
        Utils::Logger::Error("[Home Config] Post-migration validation failed ({} errors) — "
                             "rolling back", errors.size());
        RestoreSnapshotOrReport(snapshotId, "a post-migration validation error");
        return false;
    }

    Utils::Logger::Info("[Home Config] Configuration migration completed successfully");
    return true;
}

// ============================================================================
// ExportUserConfiguration
// ============================================================================

[[nodiscard]] bool ExportUserConfiguration(const std::filesystem::path& outputPath) {
    if (outputPath.empty()) {
        Utils::Logger::Error("[Home Config] Export path is empty");
        return false;
    }

    auto parentDir = outputPath.parent_path();
    if (!parentDir.empty() && !std::filesystem::exists(parentDir)) {
        Utils::Logger::Error("[Home Config] Export directory does not exist: {}",
                             parentDir.string());
        return false;
    }

    ShadowStrike::Config::ConfigIOOptions options{};
    options.includeDefaults = false;
    options.includeSensitive = true;      // Include sensitive keys (e.g. TrustedBankingSites)
    options.encryptSensitive = true;      // … but encrypt them in the export file
    options.layers = { ShadowStrike::Config::ConfigLayer::User };

    bool result = CM::Instance().ExportToFile(outputPath, options);
    if (!result) {
        Utils::Logger::Error("[Home Config] Failed to export configuration to '{}'",
                             outputPath.string());
    } else {
        Utils::Logger::Info("[Home Config] Configuration exported to '{}'",
                            outputPath.string());
    }
    return result;
}

// ============================================================================
// ImportUserConfiguration
// ============================================================================

[[nodiscard]] bool ImportUserConfiguration(const std::filesystem::path& inputPath) {
    if (inputPath.empty() || !std::filesystem::exists(inputPath)) {
        Utils::Logger::Error("[Home Config] Import file does not exist: '{}'",
                             inputPath.string());
        return false;
    }

    auto& cm = CM::Instance();

    auto snapshotId = cm.CreateSnapshot("Pre-import backup");
    if (snapshotId == 0) {
        Utils::Logger::Error("[Home Config] Failed to create pre-import snapshot — "
                             "aborting import for safety");
        return false;
    }

    bool imported = cm.ImportFromFile(inputPath, ShadowStrike::Config::ConfigLayer::User);
    if (!imported) {
        Utils::Logger::Error("[Home Config] Failed to parse import file '{}' — rolling back",
                             inputPath.string());
        RestoreSnapshotOrReport(snapshotId, "an import parse failure");
        return false;
    }

    auto errors = cm.ValidateAll();
    if (!errors.empty()) {
        Utils::Logger::Error("[Home Config] Imported configuration has {} validation error(s) — "
                             "rolling back", errors.size());
        RestoreSnapshotOrReport(snapshotId, "an import validation error");
        return false;
    }

    Utils::Logger::Info("[Home Config] Configuration imported from '{}'",
                        inputPath.string());
    return true;
}

} // namespace ShadowStrike::Products::PhantomHome::Config
