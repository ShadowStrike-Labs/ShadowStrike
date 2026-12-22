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
 * ShadowStrike Core Registry - REGISTRY MONITOR IMPLEMENTATION
 * ============================================================================
 *
 * @file RegistryMonitor.cpp
 * @brief Enterprise-grade real-time Windows Registry monitoring and protection.
 *
 * This module provides comprehensive real-time registry interception, analysis,
 * and policy enforcement through kernel-level callbacks and user-mode analysis.
 *
 * Architecture:
 * - PIMPL pattern for ABI stability
 * - Meyers' Singleton for thread-safe instance management
 * - Kernel communication via filter port (FilterConnectCommunicationPort)
 * - Multi-threaded event processing with work queues
 * - Policy engine with rule-based verdicts
 * - Protected key enforcement for self-defense
 * - Deception mode with honeypots and silent drops
 *
 * Detection Capabilities:
 * - Persistence mechanisms (Run keys, services, Winlogon, IFEO, etc.)
 * - Fileless malware (binary blobs, encoded scripts, PowerShell commands)
 * - COM hijacking and DLL search order hijacking
 * - Security bypass attempts (UAC, Defender, AMSI, ETW)
 * - Self-defense tampering detection
 * - Network configuration changes (proxy, DNS, hosts)
 *
 * MITRE ATT&CK Coverage:
 * - T1547.001: Boot or Logon Autostart Execution: Registry Run Keys
 * - T1547.004: Winlogon Helper DLL
 * - T1546.015: Component Object Model Hijacking
 * - T1546.012: Image File Execution Options Injection
 * - T1112: Modify Registry
 * - T1562.001: Disable or Modify Tools
 *
 * @author ShadowStrike Security Team
 * @version 3.0.0
 * @date 2026
 * @copyright 2026 ShadowStrike Security Suite
 */

#include "pch.h"
#include "RegistryMonitor.hpp"

// ============================================================================
// INFRASTRUCTURE INCLUDES
// ============================================================================
#include "../../Utils/Logger.hpp"
#include "../../Utils/ProcessUtils.hpp"
#include "../../Utils/StringUtils.hpp"
#include "../../Utils/CryptoUtils.hpp"
#include "../../Utils/FileUtils.hpp"
#include "../../Whitelist/WhiteListStore.hpp"
#include "../../ThreatIntel/ThreatIntelLookup.hpp"
#include "../../HashStore/HashStore.hpp"
#include "../FileSystem/ExecutableAnalyzer.hpp"

// ============================================================================
// SYSTEM INCLUDES
// ============================================================================
#include <Windows.h>
#include <winternl.h>

// IPCManager.hpp no longer needs to precede the other Communication headers, and
// the note that used to demand it here is retired. Communication.hpp guarded its
// callback aliases with SS_IPC_CALLBACK_TYPES_DEFINED, which IPCManager.hpp
// defined, so two of those aliases were declared on both sides with different
// types and Communication.hpp first was a C2371. Task 117 renamed the decoded
// side to ParsedFileScanCallback and its siblings, emptying the name intersection
// and removing the guard, so include order here now carries no meaning. This
// module includes only IPCManager.hpp in any case.
#include "../../Communication/IPCManager.hpp"

// NOTE ON THE THREE HEADERS THAT USED TO BE HERE. This module previously
// included FilterConnection.hpp, MessageDispatcher.hpp and Communication.hpp to
// run its own kernel receive loop over its own filter-port connection. All
// three are gone because that loop is gone: registry notifications now arrive
// through IPCManager's named registry fan-out, which owns the one port the
// driver actually creates. See SubscribeToKernelRegistryFeed below for why the
// private connection could never have worked.

// ============================================================================
// STANDARD LIBRARY INCLUDES
// ============================================================================
#include <algorithm>
#include <mutex>
#include <thread>
#include <future>
#include <queue>
#include <cmath>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <cwctype>

#pragma comment(lib, "fltLib.lib")
#pragma comment(lib, "ntdll.lib")

namespace ShadowStrike {
namespace Core {
namespace Registry {

using namespace Utils;
using namespace std::chrono;

// ============================================================================
// INTERNAL CONSTANTS
// ============================================================================
namespace {

    // Critical persistence keys
    const std::vector<std::wstring> PERSISTENCE_KEYS = {
        // Run keys
        L"\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        L"\\Registry\\User\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"\\Registry\\User\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",

        // Services
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services",

        // Winlogon
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",

        // IFEO
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",

        // AppInit
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        L"\\Registry\\Machine\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows",

        // Boot Execute
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",

        // Shell extensions
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks",
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",

        // Scheduled tasks
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule",
    };

    // Security-critical keys
    const std::vector<std::wstring> SECURITY_KEYS = {
        // UAC
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",

        // Defender
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows Defender",
        L"\\Registry\\Machine\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",

        // Firewall
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy",

        // AMSI
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\AMSI",

        // ETW
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger",
    };

    // Network keys
    const std::vector<std::wstring> NETWORK_KEYS = {
        // Proxy
        L"\\Registry\\User\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",

        // DNS
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters",

        // Hosts file (registry doesn't directly control it, but related settings)
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
    };

    // COM/CLSID keys
    const std::vector<std::wstring> COM_KEYS = {
        L"\\Registry\\User\\*\\Software\\Classes\\CLSID",
        L"\\Registry\\Machine\\SOFTWARE\\Classes\\CLSID",
        L"\\Registry\\Machine\\SOFTWARE\\Wow6432Node\\Classes\\CLSID",
    };

    // Entropy threshold for encoded data
    constexpr double ENCODED_DATA_ENTROPY = 7.0;

    // Simple URL prefix check (avoids std::regex ReDoS risk on callback hot-path)
    [[nodiscard]] bool ContainsUrlPrefix(const std::string& s) noexcept {
        auto lower = s;
        for (auto& c : lower) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        return lower.find("http://") != std::string::npos ||
               lower.find("https://") != std::string::npos ||
               lower.find("ftp://") != std::string::npos;
    }

    // Null-byte detection for registry key cloaking attacks
    [[nodiscard]] bool ContainsNullBytes(std::wstring_view path) noexcept {
        for (auto ch : path) {
            if (ch == L'\0') return true;
        }
        return false;
    }

    // Case-insensitive substring check without allocation
    [[nodiscard]] bool IContainsRaw(std::wstring_view haystack, std::wstring_view needle) noexcept {
        if (needle.empty()) return true;
        if (haystack.size() < needle.size()) return false;
        for (size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < needle.size(); ++j) {
                if (::towlower(haystack[i + j]) != ::towlower(needle[j])) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // Log-injection hardening: registry paths, value names and process paths
    // originate from attacker-controlled processes and may contain CR/LF or
    // other control characters that could be used to forge log lines or
    // poison downstream SIEM ingestion. Sanitize every wide field we feed
    // into Logger format strings. Output is also length-capped to defend
    // against log-flooding via gigantic keys.
    // ------------------------------------------------------------------------
    constexpr size_t kMaxLogFieldChars = 1024;

    [[nodiscard]] std::string SanitizeForLog(std::wstring_view wide) {
        std::string narrow = StringUtils::ToNarrow(wide);
        if (narrow.size() > kMaxLogFieldChars) {
            narrow.resize(kMaxLogFieldChars);
            narrow.append("...<truncated>");
        }
        for (char& c : narrow) {
            const auto uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || uc == 0x7F) {
                c = '?';
            }
        }
        return narrow;
    }

    [[nodiscard]] std::string SanitizeForLog(std::string_view narrowIn) {
        std::string narrow(narrowIn);
        if (narrow.size() > kMaxLogFieldChars) {
            narrow.resize(kMaxLogFieldChars);
            narrow.append("...<truncated>");
        }
        for (char& c : narrow) {
            const auto uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || uc == 0x7F) {
                c = '?';
            }
        }
        return narrow;
    }

    // Wide variant of the script-signature heuristic. The original narrow
    // implementation produced false negatives on REG_SZ / REG_EXPAND_SZ
    // values stored as UTF-16, because every other byte of the marker
    // ("p\0o\0w\0e\0...") would not appear in the narrow scan.
    [[nodiscard]] bool ContainsScriptSignatureWide(std::wstring_view wide) noexcept {
        if (wide.size() < 5) return false;
        static constexpr std::wstring_view kMarkers[] = {
            L"powershell", L"Invoke-", L"IEX",
            L"@echo", L"cmd.exe",
            L"WScript", L"CreateObject",
            L"ActiveXObject",
        };
        for (auto m : kMarkers) {
            if (IContainsRaw(wide, m)) return true;
        }
        return false;
    }

    // Lightweight FNV-1a 64-bit hash used by the alert-dedup ring. Combining
    // PID, op, key path and value name lets us suppress alert/event-callback
    // floods that target the same key (typical post-exploitation behaviour
    // when a script repeatedly writes the same Run value), without affecting
    // the kernel verdict reply which must still be emitted every time.
    [[nodiscard]] uint64_t HashEventForDedup(uint32_t pid, uint8_t op,
                                             std::wstring_view keyPath,
                                             std::wstring_view valueName) noexcept {
        uint64_t h = 0xcbf29ce484222325ULL;
        const auto mix = [&h](uint8_t b) noexcept {
            h ^= b;
            h *= 0x100000001b3ULL;
        };
        const uint8_t pidBytes[5] = {
            static_cast<uint8_t>(pid),
            static_cast<uint8_t>(pid >> 8),
            static_cast<uint8_t>(pid >> 16),
            static_cast<uint8_t>(pid >> 24),
            op,
        };
        for (auto b : pidBytes) mix(b);
        for (wchar_t c : keyPath) {
            const wchar_t lc = ::towlower(c);
            mix(static_cast<uint8_t>(lc));
            mix(static_cast<uint8_t>(static_cast<uint16_t>(lc) >> 8));
        }
        mix(0xFF);
        for (wchar_t c : valueName) {
            const wchar_t lc = ::towlower(c);
            mix(static_cast<uint8_t>(lc));
            mix(static_cast<uint8_t>(static_cast<uint16_t>(lc) >> 8));
        }
        return h;
    }

    // Extract a process basename ("filename.exe") from a full image path.
    // Previously processName was set to the full wide path converted to
    // narrow form, which polluted UI displays and broke whitelist lookups
    // by exact name. Empty input → empty output.
    [[nodiscard]] std::string ProcessBaseName(std::wstring_view fullPath) {
        if (fullPath.empty()) return {};
        size_t pos = fullPath.find_last_of(L"\\/");
        std::wstring_view tail = (pos == std::wstring_view::npos)
            ? fullPath
            : fullPath.substr(pos + 1);
        return StringUtils::ToNarrow(tail);
    }

    // Hard caps applied to attacker-influenceable lists. These do not change
    // the public constants; they merely enforce them in the Add* paths so a
    // misconfigured policy push (or a hostile IPC client able to call into
    // these APIs through a higher-level wrapper) cannot exhaust memory.
    constexpr size_t kMaxHoneypotKeys = 1024;

    // How many distinct events to remember for dedup, and the suppression
    // window. Both are intentionally conservative — the kernel still gets a
    // verdict per request; only user-facing alerts/callbacks are deduped.
    constexpr size_t kDedupRingSize = 256;
    constexpr std::chrono::milliseconds kDedupWindow{ 2000 };

    // Strip large value blobs from a stored event before keeping it in the
    // recent-events ring. Without this cap, 1000 × 1 MB events ≈ 1 GB of
    // resident memory in the user-mode service.
    constexpr size_t kRecentEventDataPreview = 256;

    // The same reasoning applies to the STRING fields, which this helper
    // previously left untouched. keyPath is bounded only by
    // RegistryMonitorConstants::MAX_KEY_PATH_LENGTH (16384 wchars) and valueName
    // by MAX_VALUE_NAME_LENGTH (16383), both attacker-controlled, and an event
    // is retained even when it is REJECTED for being overlong - which is correct
    // for forensics but means the ring can be filled with 1000 maximal paths,
    // roughly 32 MB of resident memory in the service, by a process that simply
    // asks for absurd key names in a loop.
    //
    // A preview is sufficient for the ring's purpose: it exists so a blocked or
    // dropped operation is visible to the UI and to an investigator, and the
    // leading portion of a path identifies the hive and target. The full value
    // still reaches the log and the event callbacks, which receive the
    // untruncated event.
    constexpr size_t kRecentEventStringPreview = 512;

    void TruncateEventForRetention(RegistryEvent& ev) noexcept {
        try {
            if (ev.data.size() > kRecentEventDataPreview) {
                ev.data.resize(kRecentEventDataPreview);
            }
            if (ev.previousData.size() > kRecentEventDataPreview) {
                ev.previousData.resize(kRecentEventDataPreview);
            }
            if (ev.keyPath.size() > kRecentEventStringPreview) {
                ev.keyPath.resize(kRecentEventStringPreview);
            }
            if (ev.valueName.size() > kRecentEventStringPreview) {
                ev.valueName.resize(kRecentEventStringPreview);
            }
            if (ev.processName.size() > kRecentEventStringPreview) {
                ev.processName.resize(kRecentEventStringPreview);
            }
        } catch (...) {
            ev.data.clear();
            ev.previousData.clear();
        }
    }

// task 374: a write to a Windows Defender key is a DISABLE only when it leaves a protection
// off or carves a hole in it, or when a key/value is DELETED (definition removal, policy
// reset). MsMpEng writes its own operational state - signature versions, update
// timestamps - to these keys constantly, so classifying every Defender-key write as
// DEFENDER_DISABLE reported Defender's own definition update as a Critical registry threat
// (the 1.0.125 field run). Classify by the value, not the key or the writer: a
// signed-writer exemption is unsafe, because reg.exe and PowerShell are Microsoft-signed
// and are exactly how Defender is switched off.
//
// A protecting value is judged by the data written, not by its name (owner decision
// 2026-12-19): DisableRealtimeMonitoring=0 restores real-time protection and
// TamperProtection=5 turns tamper protection on, yet each raised the same Critical alert
// as the write that switches it off.
//
// The data is judged by the state it leaves, not as a change from the old value, because
// the old value is not known here. SHADOWSTRIKE_REGISTRY_NOTIFICATION carries only the data
// being written; the driver sends it from its pre-operation callback without waiting, so a
// read from here races the write; and it forwards SetValue only, never a deletion, so a
// baseline cached from these events would go stale in the one direction that hides a
// second disable. An unknown old value is therefore taken to be protective: a write that
// leaves the protection on cannot have turned it off and never alerts, and a write that
// leaves it off alerts, even when it repeats an earlier disable.
[[nodiscard]] bool DefenderWriteIsProtectionImpairing(const RegistryEvent& event) {
    if (event.operation == RegistryOp::DeleteKey ||
        event.operation == RegistryOp::DeleteValue) {
        // Removes protection state or definitions. Not judged by value: what a deleted
        // value falls back to depends on policy precedence and defaults the event does
        // not carry, so a deletion cannot be shown to keep a protection on.
        return true;
    }
    const std::wstring lowerKey = StringUtils::ToLowerCopy(event.keyPath);
    if (lowerKey.find(L"\\exclusions") != std::wstring::npos) {
        return true;  // adding an exclusion is evasion regardless of the value name
    }

    // The REG_DWORD data that keeps each protection on; every other number leaves it off.
    // A Disable* switch turns its protection off at any non-zero value. ServiceKeepAlive 0
    // lets the service be stopped; PUAProtection 0 is off and 2 only audits.
    // TamperProtection 4 and 0 are off. SpynetReporting 0 leaves cloud protection (MAPS)
    // off. SubmitSamplesConsent 0 (always prompt) and 2 (never send) stop block at first
    // sight.
    static constexpr uint32_t kNotDisabled[] = {0};
    static constexpr uint32_t kEnabled[] = {1};
    static constexpr uint32_t kTamperOn[] = {5};
    static constexpr uint32_t kMapsMember[] = {1, 2};
    static constexpr uint32_t kSamplesSent[] = {1, 3};
    struct ProtectingValue {
        std::wstring_view name;  // lower case
        std::span<const uint32_t> on;
    };
    static constexpr ProtectingValue kProtectingValues[] = {
        {L"disableantispyware", kNotDisabled},
        {L"disableantivirus", kNotDisabled},
        {L"disableroutinelytakingaction", kNotDisabled},
        {L"servicekeepalive", kEnabled},
        {L"puaprotection", kEnabled},
        {L"tamperprotection", kTamperOn},
        {L"disablerealtimemonitoring", kNotDisabled},
        {L"disablebehaviormonitoring", kNotDisabled},
        {L"disableonaccessprotection", kNotDisabled},
        {L"disableioavprotection", kNotDisabled},
        {L"disablescriptscanning", kNotDisabled},
        {L"disablescanonrealtimeenable", kNotDisabled},
        {L"disableblockatfirstseen", kNotDisabled},
        {L"disableintrusionpreventionsystem", kNotDisabled},
        {L"spynetreporting", kMapsMember},
        {L"submitsamplesconsent", kSamplesSent},
        {L"disableenhancednotifications", kNotDisabled},
    };
    const std::wstring lowerValue = StringUtils::ToLowerCopy(event.valueName);
    const auto value = std::find_if(
        std::begin(kProtectingValues), std::end(kProtectingValues),
        [&lowerValue](const ProtectingValue& v) { return lowerValue == v.name; });
    if (value == std::end(kProtectingValues)) {
        return false;  // operational state, not a protection switch
    }

    // Only a 4-byte REG_DWORD reads as the setting. Any other type or size, or data the
    // driver could not capture (ScanBridge sends it empty), cannot be shown to keep the
    // protection on, so it counts as turning it off.
    if (event.valueType != RegistryValueType::DWORD || event.data.size() != sizeof(uint32_t)) {
        return true;
    }
    const uint32_t written = static_cast<uint32_t>(event.data[0]) |
                             static_cast<uint32_t>(event.data[1]) << 8 |
                             static_cast<uint32_t>(event.data[2]) << 16 |
                             static_cast<uint32_t>(event.data[3]) << 24;
    return std::find(value->on.begin(), value->on.end(), written) == value->on.end();
}

// task 374 (remainder): a routine Defender-key write - not protection-impairing - is
// recorded at Info rather than left silent ONLY when it genuinely came from Defender's
// own image: an executable under Defender's ACL-protected platform tree whose Microsoft
// signature verifies. This is NOT a writer exemption - a protection-impairing value is
// classified DEFENDER_DISABLE above, before this is ever consulted, so a Microsoft-signed
// reg.exe or PowerShell cannot earn silence on a disable. It only decides Info versus the
// existing silent NONE for a benign update.
//
// The signature check is the offline, cache-only path ExecutableAnalyzer already uses
// (WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL, measured ~338us, no CryptSvc/network -
// tasks 48, 185), so it is safe on the latency-critical registry-notification thread. It
// is reached only on the rare Defender-key branch, and memoised per image path so a
// signature-update burst from one MsMpEng.exe verifies once rather than once per value.
[[nodiscard]] bool WriterIsVerifiedDefenderPlatformImage(const std::wstring& processPath) {
    if (processPath.empty()) {
        return false;
    }
    const std::wstring lower = StringUtils::ToLowerCopy(processPath);
    const bool underDefenderTree =
        lower.find(L"\\windows defender\\platform\\") != std::wstring::npos ||
        lower.find(L"\\program files\\windows defender\\") != std::wstring::npos ||
        lower.find(L"\\program files (x86)\\windows defender\\") != std::wstring::npos;
    if (!underDefenderTree) {
        return false;
    }

    // Verify once per image path. The burst of values Defender writes during an update
    // all come from the same MsMpEng.exe, so without this memo each value would repeat
    // the (offline, ~338us) verification on the critical thread.
    static std::mutex memoMutex;
    static std::wstring memoPath;
    static bool memoSigned = false;
    {
        std::lock_guard<std::mutex> guard(memoMutex);
        if (processPath == memoPath) {
            return memoSigned;
        }
    }
    const bool microsoftSigned =
        FileSystem::ExecutableAnalyzer::Instance().VerifySignature(processPath).isMicrosoftSigned;
    {
        std::lock_guard<std::mutex> guard(memoMutex);
        memoPath = processPath;
        memoSigned = microsoftSigned;
    }
    return microsoftSigned;
}

} // anonymous namespace

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

[[nodiscard]] static double CalculateEntropyInternal(std::span<const uint8_t> data) noexcept {
    if (data.empty()) return 0.0;

    std::array<uint64_t, 256> frequency{};
    for (uint8_t byte : data) {
        frequency[byte]++;
    }

    double entropy = 0.0;
    double dataSize = static_cast<double>(data.size());

    for (uint64_t count : frequency) {
        if (count > 0) {
            double probability = static_cast<double>(count) / dataSize;
            entropy -= probability * std::log2(probability);
        }
    }

    return entropy;
}

[[nodiscard]] static bool ContainsExecutableSignature(std::span<const uint8_t> data) noexcept {
    if (data.size() < 2) return false;

    // Check for MZ header
    if (data[0] == 'M' && data[1] == 'Z') return true;

    // Check for PE header
    if (data.size() >= 4) {
        if (data[0] == 'P' && data[1] == 'E' && data[2] == 0 && data[3] == 0) {
            return true;
        }
    }

    return false;
}

[[nodiscard]] static bool ContainsScriptSignature(std::span<const uint8_t> data) noexcept {
    if (data.size() < 10) return false;

    std::string str(reinterpret_cast<const char*>(data.data()),
                    std::min(data.size(), size_t(100)));

    // PowerShell
    if (str.find("powershell") != std::string::npos) return true;
    if (str.find("Invoke-") != std::string::npos) return true;
    if (str.find("IEX") != std::string::npos) return true;

    // CMD/BAT
    if (str.find("@echo") != std::string::npos) return true;
    if (str.find("cmd.exe") != std::string::npos) return true;

    // VBS
    if (str.find("WScript") != std::string::npos) return true;
    if (str.find("CreateObject") != std::string::npos) return true;

    // JS
    if (str.find("ActiveXObject") != std::string::npos) return true;

    return false;
}

[[nodiscard]] static bool IsPathLike(const std::wstring& str) noexcept {
    if (str.length() < 3) return false;

    // C:\...
    if (str[1] == L':' && str[2] == L'\\') return true;

    // \\...
    if (str[0] == L'\\' && str[1] == L'\\') return true;

    return false;
}

[[nodiscard]] static bool MatchesRegistryKeyPattern(const std::wstring& lowerPath,
                                                    const std::wstring& pattern) {
    const std::wstring lowerPattern = StringUtils::ToLowerCopy(pattern);
    const size_t wildcardPos = lowerPattern.find(L'*');
    if (wildcardPos == std::wstring::npos) {
        return lowerPath.find(lowerPattern) != std::wstring::npos;
    }

    const std::wstring prefix = lowerPattern.substr(0, wildcardPos);
    const std::wstring suffix = lowerPattern.substr(wildcardPos + 1);
    const size_t prefixPos = lowerPath.find(prefix);
    if (prefixPos == std::wstring::npos) {
        return false;
    }

    return suffix.empty() ||
           lowerPath.find(suffix, prefixPos + prefix.size()) != std::wstring::npos;
}

// ============================================================================
// REGISTRY EVENT METHODS
// ============================================================================

bool RegistryEvent::IsPersistenceKey() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    for (const auto& key : PERSISTENCE_KEYS) {
        if (MatchesRegistryKeyPattern(lowerPath, key)) {
            return true;
        }
    }

    return false;
}

bool RegistryEvent::IsServiceKey() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);
    return lowerPath.find(L"\\services\\") != std::wstring::npos ||
           lowerPath.find(L"currentcontrolset\\services") != std::wstring::npos;
}

bool RegistryEvent::IsSecurityKey() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    for (const auto& key : SECURITY_KEYS) {
        if (MatchesRegistryKeyPattern(lowerPath, key)) {
            return true;
        }
    }

    return false;
}

bool RegistryEvent::IsCOMKey() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    for (const auto& key : COM_KEYS) {
        if (MatchesRegistryKeyPattern(lowerPath, key)) {
            return true;
        }
    }

    return false;
}

bool RegistryEvent::IsNetworkKey() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    for (const auto& key : NETWORK_KEYS) {
        if (MatchesRegistryKeyPattern(lowerPath, key)) {
            return true;
        }
    }

    return false;
}

KeyCategory RegistryEvent::GetCategory() const {
    if (IsPersistenceKey()) return KeyCategory::Persistence;
    if (IsSecurityKey()) return KeyCategory::Security;
    if (IsNetworkKey()) return KeyCategory::Network;
    if (IsCOMKey()) return KeyCategory::COM;
    if (IsServiceKey()) return KeyCategory::System;

    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    if (lowerPath.find(L"\\explorer\\") != std::wstring::npos) {
        return KeyCategory::Shell;
    }

    if (lowerPath.find(L"\\drivers\\") != std::wstring::npos) {
        return KeyCategory::Driver;
    }

    return KeyCategory::Unknown;
}

std::wstring RegistryEvent::GetHive() const {
    const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

    if (lowerPath.starts_with(L"\\registry\\machine") ||
        lowerPath.starts_with(L"hklm\\") ||
        lowerPath.starts_with(L"hkey_local_machine\\")) {
        return L"HKLM";
    }

    if (lowerPath.starts_with(L"\\registry\\user") ||
        lowerPath.starts_with(L"hkcu\\") ||
        lowerPath.starts_with(L"hkey_current_user\\")) {
        return L"HKCU";
    }

    if (lowerPath.starts_with(L"hku\\") ||
        lowerPath.starts_with(L"hkey_users\\")) {
        return L"HKU";
    }

    if (lowerPath.starts_with(L"hkcr\\") ||
        lowerPath.starts_with(L"hkey_classes_root\\")) {
        return L"HKCR";
    }

    return L"UNKNOWN";
}

// ============================================================================
// CONFIGURATION FACTORY METHODS
// ============================================================================

RegistryMonitorConfig RegistryMonitorConfig::CreateDefault() noexcept {
    RegistryMonitorConfig config;
    config.enabled = true;
    config.useKernelCallback = true;
    config.useUserModeHooks = false;

    config.monitorCreateKey = true;
    config.monitorSetValue = true;
    config.monitorDeleteKey = true;
    config.monitorDeleteValue = true;
    config.monitorRename = true;
    config.monitorLoadHive = true;
    config.monitorSecurity = false;
    config.monitorTransactions = false;

    config.analyzeValues = true;
    config.detectFileless = true;
    config.detectPersistence = true;
    config.detectSecurityChanges = true;

    config.selfDefenseEnabled = true;
    config.protectShadowStrikeKeys = true;

    config.deception.enabled = false;

    config.logAllOperations = false;
    config.logBlockedOnly = true;
    config.logPersistenceKeys = true;

    return config;
}

RegistryMonitorConfig RegistryMonitorConfig::CreateHighSecurity() noexcept {
    RegistryMonitorConfig config;
    config.enabled = true;
    config.useKernelCallback = true;
    config.useUserModeHooks = false;

    config.monitorCreateKey = true;
    config.monitorSetValue = true;
    config.monitorDeleteKey = true;
    config.monitorDeleteValue = true;
    config.monitorRename = true;
    config.monitorLoadHive = true;
    config.monitorSecurity = true;
    config.monitorTransactions = true;

    config.analyzeValues = true;
    config.detectFileless = true;
    config.detectPersistence = true;
    config.detectSecurityChanges = true;
    config.largeValueThreshold = 32 * 1024;  // More aggressive

    config.selfDefenseEnabled = true;
    config.protectShadowStrikeKeys = true;

    config.deception.enabled = true;
    config.deception.silentDropEnabled = true;
    config.deception.honeypotEnabled = true;
    config.deception.fakeSuccessEnabled = true;

    config.logAllOperations = true;
    config.logBlockedOnly = false;
    config.logPersistenceKeys = true;

    return config;
}

RegistryMonitorConfig RegistryMonitorConfig::CreatePerformance() noexcept {
    RegistryMonitorConfig config;
    config.enabled = true;
    config.useKernelCallback = true;
    config.useUserModeHooks = false;

    config.monitorCreateKey = true;
    config.monitorSetValue = true;
    config.monitorDeleteKey = true;
    config.monitorDeleteValue = false;  // Reduce load
    config.monitorRename = false;
    config.monitorLoadHive = false;
    config.monitorSecurity = false;
    config.monitorTransactions = false;

    config.analyzeValues = false;  // Skip expensive analysis
    config.detectFileless = false;
    config.detectPersistence = true;  // Keep critical detection
    config.detectSecurityChanges = true;

    config.selfDefenseEnabled = true;
    config.protectShadowStrikeKeys = true;

    config.deception.enabled = false;

    config.eventQueueSize = 20000;  // Larger queue
    config.workerThreads = 4;       // More workers

    config.logAllOperations = false;
    config.logBlockedOnly = true;
    config.logPersistenceKeys = false;

    return config;
}

RegistryMonitorConfig RegistryMonitorConfig::CreateForensic() noexcept {
    RegistryMonitorConfig config;
    config.enabled = true;
    config.useKernelCallback = true;
    config.useUserModeHooks = true;  // Capture everything

    config.monitorCreateKey = true;
    config.monitorSetValue = true;
    config.monitorDeleteKey = true;
    config.monitorDeleteValue = true;
    config.monitorRename = true;
    config.monitorLoadHive = true;
    config.monitorSecurity = true;
    config.monitorTransactions = true;

    config.analyzeValues = true;
    config.detectFileless = true;
    config.detectPersistence = true;
    config.detectSecurityChanges = true;

    config.selfDefenseEnabled = false;  // Don't block, just observe

    config.deception.enabled = false;

    config.logAllOperations = true;    // Log everything
    config.logBlockedOnly = false;
    config.logPersistenceKeys = true;

    return config;
}

void RegistryMonitorStatistics::Reset() noexcept {
    totalEvents = 0;
    createKeyEvents = 0;
    setValueEvents = 0;
    deleteKeyEvents = 0;
    deleteValueEvents = 0;
    renameEvents = 0;

    allowedOperations = 0;
    blockedOperations = 0;
    silentDropped = 0;

    persistenceAttempts = 0;
    filelessPayloads = 0;
    securityChanges = 0;
    selfDefenseBlocks = 0;

    alertsGenerated = 0;
    criticalAlerts = 0;

    avgCallbackTimeUs = 0;
    maxCallbackTimeUs = 0;
    droppedEvents = 0;
}

// ============================================================================
// IMPLEMENTATION CLASS (PIMPL)
// ============================================================================

class RegistryMonitorImpl final {
public:
    RegistryMonitorImpl() = default;
    ~RegistryMonitorImpl() = default;

    // Delete copy/move
    RegistryMonitorImpl(const RegistryMonitorImpl&) = delete;
    RegistryMonitorImpl& operator=(const RegistryMonitorImpl&) = delete;
    RegistryMonitorImpl(RegistryMonitorImpl&&) = delete;
    RegistryMonitorImpl& operator=(RegistryMonitorImpl&&) = delete;

    // ========================================================================
    // LIFECYCLE
    // ========================================================================

    [[nodiscard]] bool Initialize(const RegistryMonitorConfig& config) {
        std::unique_lock lock(m_mutex);

        try {
            // Reject re-initialization while running to avoid leaking worker
            // threads and producing inconsistent kernel-connection state.
            // Callers must Stop() before reconfiguring.
            if (m_running) {
                SS_LOG_ERROR(L"Registry", L"Initialize rejected: monitor is running");
                return false;
            }

            // Validate configuration. workerThreads == 0 would dead-lock the
            // event pipeline (no consumers), so coerce it to a safe default
            // and clamp to a hard ceiling to bound thread/handle usage.
            RegistryMonitorConfig sanitised = config;
            if (sanitised.workerThreads == 0) {
                sanitised.workerThreads = 1;
            } else if (sanitised.workerThreads > 32) {
                sanitised.workerThreads = 32;
            }
            if (sanitised.largeValueThreshold == 0 ||
                sanitised.largeValueThreshold > RegistryMonitorConstants::MAX_VALUE_DATA_SIZE) {
                sanitised.largeValueThreshold =
                    RegistryMonitorConstants::LARGE_VALUE_THRESHOLD;
            }

            m_config = sanitised;
            m_initialized = true;

            if (sanitised.protectShadowStrikeKeys) {
                SetupSelfDefenseKeys();
            }

            SS_LOG_INFO(L"Registry", L"RegistryMonitor initialized (kernel=%d, selfDefense=%d)",
                sanitised.useKernelCallback ? 1 : 0,
                sanitised.selfDefenseEnabled ? 1 : 0);

            return true;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"RegistryMonitor initialization failed: %hs",
                SanitizeForLog(e.what()).c_str());
            return false;
        }
    }

    [[nodiscard]] bool Start() {
        std::unique_lock lock(m_mutex);

        try {
            if (!m_initialized) {
                SS_LOG_ERROR(L"Registry", L"Cannot start: not initialized");
                return false;
            }

            if (m_running) {
                SS_LOG_WARN(L"Registry", L"Already running");
                return true;
            }

            // m_running MUST REFLECT CAPABILITY, NOT INTENT. It used to be set
            // unconditionally below the connect attempt, so a failed connect
            // still reported the monitor as running. That matters because THREE
            // LIVE CONSUMERS gate on this state before registering their
            // callbacks - RegistryAnalyzer::DetectDKOMImpl on IsKernelConnected()
            // and StartupAnalyzer's autostart wiring plus BootTimeAnalyzer's BCD
            // wiring on IsRunning(). Reporting true with no feed would make all
            // three believe they were monitoring while receiving nothing, which
            // is strictly worse than refusing to start. Same defect class as
            // ScanEngine printing desiredThreadCount while the pool held zero
            // workers (task 102): a status that reports intent cannot detect the
            // one case worth reporting.
            if (!m_config.useKernelCallback) {
                SS_LOG_ERROR(L"Registry",
                    L"useKernelCallback is disabled and this module has NO user-mode "
                    L"registry monitoring - there is no RegNotifyChangeKeyValue path "
                    L"here - so no event could ever be delivered. Refusing to start "
                    L"rather than reporting a monitor that monitors nothing.");
                return false;
            }

            m_kernelConnected = SubscribeToKernelRegistryFeed();
            if (!m_kernelConnected) {
                SS_LOG_ERROR(L"Registry",
                    L"Registry fan-out subscription failed; refusing to report a "
                    L"running monitor that cannot deliver events");
                return false;
            }

            m_running = true;

            SS_LOG_INFO(L"Registry",
                L"RegistryMonitor started on the kernel registry fan-out");

            return true;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"Start failed: %hs", e.what());
            return false;
        }
    }

    void Stop() {
        std::unique_lock lock(m_mutex);

        try {
            if (!m_running) return;

            // Close the handler gate BEFORE leaving the fan-out. A notification
            // already dispatched must see the gate shut and return without
            // entering a module that is mid-teardown; unregistering first would
            // leave a window where the gate is still open.
            m_feedSubscribed.store(false, std::memory_order_release);

            // Unregister BY NAME. Holding m_mutex across this is safe: the
            // fan-out unregister only swaps a copy-on-write vector and never
            // waits for an in-flight handler, so it cannot deadlock against a
            // handler that is itself blocked on this mutex.
            UnsubscribeFromKernelRegistryFeed();
            m_kernelConnected = false;

            m_running = false;

            SS_LOG_INFO(L"Registry", L"RegistryMonitor stopped");

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"Stop failed: %hs",
                SanitizeForLog(e.what()).c_str());
        }
    }

    void Shutdown() noexcept {
        std::unique_lock lock(m_mutex);

        try {
            if (m_running) {
                m_feedSubscribed.store(false, std::memory_order_release);
                UnsubscribeFromKernelRegistryFeed();
                m_kernelConnected = false;
                m_running = false;
            }

            m_rules.clear();
            m_protectedKeys.clear();
            m_protectedKeysLower.clear();
            m_alertCallbacks.clear();
            m_eventCallbacks.clear();
            m_valueCallbacks.clear();
            m_recentEvents.clear();
            m_dedupRing.clear();
            m_dedupOrder.clear();
            m_dedupNextSlot = 0;

            m_initialized = false;
            m_running = false;

            SS_LOG_INFO(L"Registry", L"RegistryMonitor shutdown complete");

        } catch (...) {
            // Suppress all exceptions during shutdown
        }
    }

    [[nodiscard]] bool IsRunning() const noexcept {
        std::shared_lock lock(m_mutex);
        return m_running;
    }

    /**
     * @brief Can kernel registry events actually reach this module right now?
     *
     * TWO CONDITIONS, BOTH REQUIRED, AND THE SECOND ONE IS THE POINT.
     * m_kernelConnected records that our fan-out subscription succeeded - but a
     * subscription is only half the answer, because IPCManager can be holding
     * zero connection to the driver. Returning true on the subscription alone
     * would repeat the exact defect this rewiring exists to remove: a status
     * that reports intent instead of capability.
     *
     * This matters concretely. RegistryAnalyzer::DetectDKOMImpl gates its entire
     * rootkit check on this accessor, and the UI/report paths print it as
     * "Kernel connected". Both must see the real channel state.
     */
    [[nodiscard]] bool IsKernelConnected() const noexcept {
        bool subscribed = false;
        {
            std::shared_lock lock(m_mutex);
            subscribed = m_kernelConnected;
        }
        if (!subscribed) {
            return false;
        }
        try {
            // Authoritative source: the module that owns the filter port. We do
            // not keep a second copy of this fact - a cached duplicate of
            // someone else's state is how status reports start lying.
            return Communication::IPCManager::Instance().IsConnected();
        } catch (...) {
            return false;
        }
    }

    // ========================================================================
    // POLICY MANAGEMENT
    // ========================================================================

    void SetPolicyCallback(RegistryPolicyCallback callback) {
        std::unique_lock lock(m_mutex);
        m_policyCallback = std::move(callback);
    }

    [[nodiscard]] uint64_t AddRule(const RegistryRule& rule) {
        std::unique_lock lock(m_mutex);

        try {
            if (m_rules.size() >= RegistryMonitorConstants::MAX_RULES) {
                SS_LOG_ERROR(L"Registry", L"AddRule rejected: MAX_RULES (%zu) reached",
                    RegistryMonitorConstants::MAX_RULES);
                return 0;
            }

            // Bound attacker-influenceable string fields to avoid log/memory
            // amplification through pattern-driven matching loops.
            RegistryRule newRule = rule;
            if (newRule.name.size() > 256) newRule.name.resize(256);
            if (newRule.description.size() > 1024) newRule.description.resize(1024);
            if (newRule.keyPathPattern.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH) {
                SS_LOG_ERROR(L"Registry", L"AddRule rejected: keyPathPattern too long (%zu)",
                    newRule.keyPathPattern.size());
                return 0;
            }
            if (newRule.processPathPattern.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH) {
                SS_LOG_ERROR(L"Registry", L"AddRule rejected: processPathPattern too long");
                return 0;
            }
            if (newRule.processIds.size() > 4096) {
                SS_LOG_ERROR(L"Registry", L"AddRule rejected: too many processIds (%zu)",
                    newRule.processIds.size());
                return 0;
            }

            newRule.ruleId = ++m_nextRuleId;
            newRule.createdAt = std::chrono::system_clock::now();

            const uint64_t id = newRule.ruleId;
            const std::string safeName = SanitizeForLog(newRule.name);
            m_rules[id] = std::move(newRule);

            SS_LOG_INFO(L"Registry", L"Added registry rule: %hs (id=%llu)",
                safeName.c_str(), static_cast<unsigned long long>(id));

            return id;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"AddRule failed: %hs",
                SanitizeForLog(e.what()).c_str());
            return 0;
        }
    }

    bool RemoveRule(uint64_t ruleId) {
        std::unique_lock lock(m_mutex);

        try {
            bool removed = m_rules.erase(ruleId) > 0;
            if (removed) {
                SS_LOG_INFO(L"Registry", L"Removed registry rule: %llu",
                    static_cast<unsigned long long>(ruleId));
            }
            return removed;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"RemoveRule failed: %hs", e.what());
            return false;
        }
    }

    [[nodiscard]] std::vector<RegistryRule> GetRules() const {
        std::shared_lock lock(m_mutex);

        std::vector<RegistryRule> rules;
        rules.reserve(m_rules.size());

        for (const auto& [id, rule] : m_rules) {
            rules.push_back(rule);
        }

        return rules;
    }

    bool SetRuleEnabled(uint64_t ruleId, bool enabled) {
        std::unique_lock lock(m_mutex);

        try {
            auto it = m_rules.find(ruleId);
            if (it != m_rules.end()) {
                it->second.enabled = enabled;
                SS_LOG_INFO(L"Registry", L"Rule %llu %ls",
                    static_cast<unsigned long long>(ruleId), enabled ? L"enabled" : L"disabled");
                return true;
            }
            return false;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"SetRuleEnabled failed: %hs", e.what());
            return false;
        }
    }

    // ========================================================================
    // KEY PROTECTION
    // ========================================================================

    void AddProtectedKey(const std::wstring& keyPath) {
        std::unique_lock lock(m_mutex);

        try {
            if (keyPath.empty() ||
                keyPath.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH) {
                SS_LOG_WARN(L"Registry", L"AddProtectedKey rejected: invalid path length %zu",
                    keyPath.size());
                return;
            }
            if (ContainsNullBytes(keyPath)) {
                SS_LOG_WARN(L"Registry", L"AddProtectedKey rejected: embedded null byte");
                return;
            }
            if (m_protectedKeys.size() >= RegistryMonitorConstants::MAX_PROTECTED_KEYS) {
                SS_LOG_ERROR(L"Registry", L"AddProtectedKey rejected: MAX_PROTECTED_KEYS reached");
                return;
            }

            ProtectedKey pk;
            pk.keyPath = keyPath;
            pk.includeSubkeys = true;
            pk.protectValues = true;
            pk.protectDelete = true;
            pk.protectRename = true;
            pk.protectSecurity = true;

            m_protectedKeys.push_back(std::move(pk));
            m_protectedKeysLower.push_back(StringUtils::ToLowerCopy(
                m_protectedKeys.back().keyPath));

            SS_LOG_INFO(L"Registry", L"Added protected key: %hs",
                SanitizeForLog(keyPath).c_str());

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"AddProtectedKey failed: %hs",
                SanitizeForLog(e.what()).c_str());
        }
    }

    void AddProtectedKey(const ProtectedKey& config) {
        std::unique_lock lock(m_mutex);

        try {
            if (config.keyPath.empty() ||
                config.keyPath.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH ||
                ContainsNullBytes(config.keyPath)) {
                SS_LOG_WARN(L"Registry", L"AddProtectedKey(config) rejected: invalid path");
                return;
            }
            if (m_protectedKeys.size() >= RegistryMonitorConstants::MAX_PROTECTED_KEYS) {
                SS_LOG_ERROR(L"Registry", L"AddProtectedKey rejected: MAX_PROTECTED_KEYS reached");
                return;
            }

            m_protectedKeys.push_back(config);
            m_protectedKeysLower.push_back(StringUtils::ToLowerCopy(config.keyPath));

            SS_LOG_INFO(L"Registry", L"Added protected key: %hs",
                SanitizeForLog(config.keyPath).c_str());

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"AddProtectedKey failed: %hs",
                SanitizeForLog(e.what()).c_str());
        }
    }

    void RemoveProtectedKey(const std::wstring& keyPath) {
        std::unique_lock lock(m_mutex);

        try {
            const std::wstring lowerTarget = StringUtils::ToLowerCopy(keyPath);

            // Walk both vectors in lock-step so the parallel lowercase cache
            // remains consistent with m_protectedKeys.
            size_t i = 0;
            while (i < m_protectedKeys.size()) {
                const std::wstring& thisLower =
                    (i < m_protectedKeysLower.size())
                        ? m_protectedKeysLower[i]
                        : (m_protectedKeysLower.emplace_back(
                              StringUtils::ToLowerCopy(m_protectedKeys[i].keyPath)),
                           m_protectedKeysLower[i]);

                if (thisLower == lowerTarget) {
                    m_protectedKeys.erase(m_protectedKeys.begin() + i);
                    if (i < m_protectedKeysLower.size()) {
                        m_protectedKeysLower.erase(m_protectedKeysLower.begin() + i);
                    }
                    SS_LOG_INFO(L"Registry", L"Removed protected key: %hs",
                        SanitizeForLog(keyPath).c_str());
                    // Do not break: remove all duplicates if any.
                } else {
                    ++i;
                }
            }

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"RemoveProtectedKey failed: %hs",
                SanitizeForLog(e.what()).c_str());
        }
    }

    [[nodiscard]] bool IsProtectedKey(const std::wstring& keyPath) const {
        std::shared_lock lock(m_mutex);

        const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

        // m_protectedKeysLower is a parallel cache populated under unique_lock
        // by the Add/Remove paths. Avoiding per-call ToLowerCopy on the entire
        // protected-key set is the difference between O(N) and O(N·M) work on
        // a hot path that fires on every registry operation matched by a
        // sysadmin-deployed policy.
        const size_t count = std::min(m_protectedKeys.size(),
                                      m_protectedKeysLower.size());
        for (size_t i = 0; i < count; ++i) {
            const auto& pk = m_protectedKeys[i];
            const std::wstring& lowerProtected = m_protectedKeysLower[i];

            if (lowerPath == lowerProtected) {
                return true;
            }

            if (pk.includeSubkeys &&
                !lowerProtected.empty() &&
                lowerPath.size() > lowerProtected.size() &&
                lowerPath.starts_with(lowerProtected) &&
                (lowerProtected.back() == L'\\' ||
                 lowerPath[lowerProtected.size()] == L'\\')) {
                return true;
            }
        }

        return false;
    }

    [[nodiscard]] std::vector<ProtectedKey> GetProtectedKeys() const {
        std::shared_lock lock(m_mutex);
        return m_protectedKeys;
    }

    // ========================================================================
    // KEY ANALYSIS
    // ========================================================================

    [[nodiscard]] static bool IsCriticalKey(const std::wstring& keyPath) {
        const std::wstring lowerPath = StringUtils::ToLowerCopy(keyPath);

        // System critical keys
        if (lowerPath.find(L"\\currentcontrolset\\control\\session manager") != std::wstring::npos) {
            return true;
        }

        if (lowerPath.find(L"\\currentcontrolset\\services\\") != std::wstring::npos) {
            return true;
        }

        return false;
    }

    [[nodiscard]] static KeyCategory GetKeyCategory(const std::wstring& keyPath) {
        RegistryEvent event;
        event.keyPath = keyPath;
        return event.GetCategory();
    }

    [[nodiscard]] ValueAnalysis AnalyzeValue(
        std::span<const uint8_t> data,
        RegistryValueType type) const {

        ValueAnalysis analysis;
        analysis.dataSize = data.size();
        analysis.type = type;
        const auto addExtractedPath = [&analysis](const std::wstring& candidate) {
            analysis.containsPath = true;
            if (std::find(analysis.extractedPaths.begin(),
                          analysis.extractedPaths.end(),
                          candidate) == analysis.extractedPaths.end()) {
                analysis.extractedPaths.push_back(candidate);
            }
        };

        try {
            // Hostile-input bound: refuse to analyze more than the documented
            // wire ceiling. Anything above this would mean the deserialiser
            // (or a future call site) violated its contract; treat as suspect
            // but do not pull the whole blob through entropy/path scans.
            const size_t analysedSize = std::min<size_t>(
                data.size(), RegistryMonitorConstants::MAX_VALUE_DATA_SIZE);
            std::span<const uint8_t> view = data.subspan(0, analysedSize);

            // Snapshot the configured threshold under shared lock; the field
            // can be mutated by Initialize() and racing reads of a non-atomic
            // size_t are undefined behaviour.
            size_t largeThreshold = 0;
            {
                std::shared_lock lock(m_mutex);
                largeThreshold = m_config.largeValueThreshold;
            }
            if (largeThreshold == 0) {
                largeThreshold = RegistryMonitorConstants::LARGE_VALUE_THRESHOLD;
            }

            if (data.size() > largeThreshold) {
                analysis.isLargeValue = true;
                analysis.riskFactors.push_back("Large value size");
            }

            if (view.size() >= RegistryMonitorConstants::MIN_BLOB_SIZE_FOR_ANALYSIS) {
                analysis.entropy = CalculateEntropyInternal(view);
                analysis.isHighEntropy = (analysis.entropy >= RegistryMonitorConstants::ENTROPY_THRESHOLD);

                if (analysis.isHighEntropy) {
                    analysis.riskFactors.push_back("High entropy (possibly encrypted/encoded)");
                }
            }

            if (type == RegistryValueType::BINARY && view.size() > 1024) {
                analysis.isBinaryBlob = true;
                analysis.riskFactors.push_back("Large binary blob");
            }

            if (ContainsExecutableSignature(view)) {
                analysis.containsExecutable = true;
                analysis.riskFactors.push_back("Contains executable signature");
            }

            // Narrow scan for ASCII script markers (e.g. legacy REG_BINARY
            // shellcode dumps, batch fragments stored as raw bytes).
            if (ContainsScriptSignature(view)) {
                analysis.containsScript = true;
                analysis.riskFactors.push_back("Contains script content");
            }

            // String analysis for REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ
            if (type == RegistryValueType::SZ ||
                type == RegistryValueType::EXPAND_SZ ||
                type == RegistryValueType::MULTI_SZ) {

                const size_t charCount = view.size() / sizeof(wchar_t);
                if (charCount > 0) {
                    const wchar_t* base = reinterpret_cast<const wchar_t*>(view.data());

                    // Defensive copy: callers may hand us non-null-terminated
                    // data. Building std::wstring from (ptr, count) guarantees
                    // an internal null terminator without reading past the end.
                    std::wstring value(base, charCount);
                    while (!value.empty() && value.back() == L'\0') {
                        value.pop_back();
                    }

                    // Cloaking: the value carries a NUL that is not its terminator, so
                    // RegEdit and anything else using C string semantics shows a short
                    // harmless path while the kernel stored the whole hidden string.
                    //
                    // Two distinct shapes, and only the second used to be caught:
                    //   "C:\Temp\svc.exe\0--shadow"   embedded NUL mid-value, NO trailing
                    //                                 NUL, so charCount == trimmed size
                    //   "C:\Temp\svc.exe\0\0\0..."    trailing padding after the
                    //                                 terminator, so charCount is larger
                    //
                    // The old test was charCount > value.size() + 1 alone, an arithmetic
                    // proxy that can only see the padding case - it reported nothing for
                    // the exact example in its own comment. Asking whether a NUL is still
                    // present after stripping the terminator answers the question
                    // directly instead of inferring it from a length.
                    if (value.find(L'\0') != std::wstring::npos ||
                        charCount > value.size() + 1) {
                        analysis.riskFactors.push_back("Embedded null bytes (cloaking attempt)");
                    }

                    // Wide-character script signature scan. Catches malware
                    // that stores its PowerShell payload as a real REG_SZ
                    // (UTF-16) value, which the narrow scan above misses
                    // because of the interleaved zero bytes.
                    if (!analysis.containsScript && ContainsScriptSignatureWide(value)) {
                        analysis.containsScript = true;
                        analysis.riskFactors.push_back("Contains script content");
                    }

                    if (type == RegistryValueType::EXPAND_SZ && !value.empty()) {
                        // Two-step expansion: query required size, then
                        // expand with an exact-fit buffer. Prevents %ENV%
                        // cloaking that defeats fixed-buffer truncation.
                        const DWORD required = ExpandEnvironmentStringsW(
                            value.c_str(), nullptr, 0);
                        if (required > 0 &&
                            required <= RegistryMonitorConstants::MAX_KEY_PATH_LENGTH) {
                            std::wstring expanded(required, L'\0');
                            const DWORD wrote = ExpandEnvironmentStringsW(
                                value.c_str(), expanded.data(), required);
                            if (wrote > 0 && wrote <= required) {
                                expanded.resize(wrote > 0 ? wrote - 1 : 0);
                                if (expanded != value) {
                                    analysis.riskFactors.push_back(
                                        "Contains expandable environment variables");
                                }
                                if (IsPathLike(expanded)) {
                                    addExtractedPath(expanded);
                                }
                            }
                        }
                    }

                    if (type == RegistryValueType::MULTI_SZ) {
                        // Split on embedded nulls. Cap iterations defensively
                        // to prevent quadratic explosion on a pathologically
                        // crafted blob full of empty strings.
                        size_t entries = 0;
                        size_t i = 0;
                        while (i < charCount && entries < 1024) {
                            size_t j = i;
                            while (j < charCount && base[j] != L'\0') ++j;
                            if (j > i) {
                                std::wstring entry(base + i, j - i);
                                if (IsPathLike(entry)) addExtractedPath(entry);
                                std::string narrow = StringUtils::ToNarrow(entry);
                                if (ContainsUrlPrefix(narrow)) {
                                    analysis.containsUrl = true;
                                    if (analysis.extractedUrls.size() < 64) {
                                        analysis.extractedUrls.push_back(std::move(narrow));
                                    }
                                }
                                if (!analysis.containsScript &&
                                    ContainsScriptSignatureWide(entry)) {
                                    analysis.containsScript = true;
                                    analysis.riskFactors.push_back("Contains script content");
                                }
                                ++entries;
                            }
                            i = j + 1;
                        }
                    } else {
                        if (IsPathLike(value)) {
                            addExtractedPath(value);
                        }
                        std::string narrowValue = StringUtils::ToNarrow(value);
                        if (ContainsUrlPrefix(narrowValue)) {
                            analysis.containsUrl = true;
                            analysis.extractedUrls.push_back(std::move(narrowValue));
                        }
                    }
                }
            }

            if (analysis.riskFactors.size() >= 3) {
                analysis.risk = RiskLevel::High;
            } else if (analysis.riskFactors.size() >= 2) {
                analysis.risk = RiskLevel::Medium;
            } else if (analysis.riskFactors.size() >= 1) {
                analysis.risk = RiskLevel::Low;
            } else {
                analysis.risk = RiskLevel::Safe;
            }

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"AnalyzeValue - Exception: %hs",
                SanitizeForLog(e.what()).c_str());
        }

        return analysis;
    }

    // ========================================================================
    // EVENT PROCESSING
    // ========================================================================

    [[nodiscard]] RegistryVerdict ProcessEvent(const RegistryEvent& event) {
        const auto startTime = std::chrono::steady_clock::now();
        RegistryVerdict resultVerdict = RegistryVerdict::Allow;

        // RAII helper: regardless of which return path we take, the event is
        // recorded into the bounded recent-events ring (forensics) and the
        // event callbacks fire. This eliminates the silent-loss bug where
        // Block/Alert/SilentDrop events vanished from the UI ring.
        struct FinalizeGuard {
            RegistryMonitorImpl* self;
            const RegistryEvent& src;
            RegistryVerdict& verdict;
            bool armed{ true };
            ~FinalizeGuard() {
                if (!armed || !self) return;
                try {
                    RegistryEvent retained = src;
                    TruncateEventForRetention(retained);
                    {
                        std::unique_lock lock(self->m_mutex);
                        self->m_recentEvents.push_back(std::move(retained));
                        while (self->m_recentEvents.size() > MAX_RECENT_EVENTS) {
                            self->m_recentEvents.pop_front();
                        }
                    }
                    self->NotifyEventCallbacks(src, verdict);
                } catch (...) {
                    // Forensic recording must never propagate exceptions.
                }
            }
        } finalize{ this, event, resultVerdict };

        try {
            m_stats.totalEvents++;

            if (ContainsNullBytes(event.keyPath)) {
                m_stats.blockedOperations++;
                SS_LOG_FATAL(L"Registry",
                    L"Null-byte key cloaking detected (PID=%u): %hs",
                    event.processId,
                    SanitizeForLog(event.keyPath).c_str());
                GenerateAlert(event, RegistryThreatType::SELF_DEFENSE_TAMPER,
                    RiskLevel::Critical, "Null-byte registry key cloaking attack");
                // Post-operation notifications cannot be blocked (kernel has
                // already applied the change); collapse Block to Allow there
                // but keep the alert + audit trail.
                resultVerdict = event.isPreOperation ? RegistryVerdict::Block
                                                     : RegistryVerdict::Allow;
                UpdatePerformanceStats(startTime);
                return resultVerdict;
            }

            if (event.keyPath.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH) {
                m_stats.blockedOperations++;
                SS_LOG_WARN(L"Registry", L"Key path exceeds max length (%zu > %zu)",
                    event.keyPath.size(), RegistryMonitorConstants::MAX_KEY_PATH_LENGTH);
                resultVerdict = event.isPreOperation ? RegistryVerdict::Block
                                                     : RegistryVerdict::Allow;
                UpdatePerformanceStats(startTime);
                return resultVerdict;
            }

            switch (event.operation) {
                case RegistryOp::CreateKey:   m_stats.createKeyEvents++; break;
                case RegistryOp::SetValue:    m_stats.setValueEvents++; break;
                case RegistryOp::DeleteKey:   m_stats.deleteKeyEvents++; break;
                case RegistryOp::DeleteValue: m_stats.deleteValueEvents++; break;
                case RegistryOp::RenameKey:   m_stats.renameEvents++; break;
                default: break;
            }

            RegistryMonitorConfig configSnap;
            std::vector<std::pair<uint64_t, RegistryRule>> rulesSnap;
            RegistryPolicyCallback policySnap;
            {
                std::shared_lock lock(m_mutex);
                configSnap = m_config;
                rulesSnap.reserve(m_rules.size());
                for (const auto& [id, rule] : m_rules) {
                    if (rule.enabled) {
                        rulesSnap.emplace_back(id, rule);
                    }
                }
                policySnap = m_policyCallback;
            }

            if (configSnap.selfDefenseEnabled && IsProtectedKey(event.keyPath)) {
                m_stats.selfDefenseBlocks++;
                m_stats.blockedOperations++;

                SS_LOG_FATAL(L"Registry",
                    L"Blocked access to protected key: %hs (process: %hs, PID: %u)",
                    SanitizeForLog(event.keyPath).c_str(),
                    SanitizeForLog(event.processName).c_str(),
                    event.processId);

                GenerateAlert(event, RegistryThreatType::SELF_DEFENSE_TAMPER,
                             RiskLevel::Critical, "Attempted to modify protected registry key");

                resultVerdict = event.isPreOperation ? RegistryVerdict::Block
                                                     : RegistryVerdict::Allow;
                UpdatePerformanceStats(startTime);
                return resultVerdict;
            }

            RegistryVerdict verdict = ApplyRulesSnapshot(rulesSnap, event);
            if (verdict != RegistryVerdict::Allow) {
                m_stats.blockedOperations++;
                if (verdict == RegistryVerdict::SilentDrop) {
                    m_stats.silentDropped++;
                }
                // Post-op events cannot retroactively block, but rule hits
                // still count for stats and are retained in the ring.
                resultVerdict = event.isPreOperation ? verdict : RegistryVerdict::Allow;
                UpdatePerformanceStats(startTime);
                return resultVerdict;
            }

            if (policySnap) {
                verdict = policySnap(event);
                if (verdict != RegistryVerdict::Allow) {
                    m_stats.blockedOperations++;
                    resultVerdict = event.isPreOperation ? verdict : RegistryVerdict::Allow;
                    UpdatePerformanceStats(startTime);
                    return resultVerdict;
                }
            }

            RegistryThreatType threat = DetectThreat(event, configSnap);
            if (threat != RegistryThreatType::NONE) {
                RiskLevel risk = AssessRisk(threat);

                if (risk >= RiskLevel::High) {
                    m_stats.blockedOperations++;
                    GenerateAlert(event, threat, risk, "Registry threat detected");
                    resultVerdict = event.isPreOperation ? RegistryVerdict::Block
                                                         : RegistryVerdict::Allow;
                    UpdatePerformanceStats(startTime);
                    return resultVerdict;
                } else {
                    m_stats.allowedOperations++;
                    GenerateAlert(event, threat, risk, "Suspicious registry activity");
                    resultVerdict = RegistryVerdict::Alert;
                    UpdatePerformanceStats(startTime);
                    return resultVerdict;
                }
            }

            m_stats.allowedOperations++;
            resultVerdict = RegistryVerdict::Allow;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"ProcessEvent exception: %hs",
                SanitizeForLog(e.what()).c_str());
            resultVerdict = RegistryVerdict::Allow;  // Fail-open: never freeze the kernel
        }

        UpdatePerformanceStats(startTime);
        return resultVerdict;
    }

    [[nodiscard]] std::vector<RegistryEvent> GetRecentEvents(size_t maxCount) const {
        std::shared_lock lock(m_mutex);

        std::vector<RegistryEvent> events;
        size_t count = std::min(maxCount, m_recentEvents.size());
        events.reserve(count);

        auto it = m_recentEvents.rbegin();
        for (size_t i = 0; i < count && it != m_recentEvents.rend(); ++i, ++it) {
            events.push_back(*it);
        }

        return events;
    }

    // ========================================================================
    // DECEPTION
    // ========================================================================

    void ConfigureDeception(const DeceptionConfig& config) {
        std::unique_lock lock(m_mutex);
        m_config.deception = config;
        if (m_config.deception.honeypotKeys.size() > kMaxHoneypotKeys) {
            m_config.deception.honeypotKeys.resize(kMaxHoneypotKeys);
            SS_LOG_WARN(L"Registry", L"Honeypot key list truncated to %zu entries",
                kMaxHoneypotKeys);
        }
        SS_LOG_INFO(L"Registry", L"Deception mode configured (enabled=%d)", config.enabled ? 1 : 0);
    }

    void AddHoneypotKey(const std::wstring& keyPath) {
        std::unique_lock lock(m_mutex);
        if (keyPath.empty() ||
            keyPath.size() > RegistryMonitorConstants::MAX_KEY_PATH_LENGTH ||
            ContainsNullBytes(keyPath)) {
            SS_LOG_WARN(L"Registry", L"AddHoneypotKey rejected: invalid path");
            return;
        }
        if (m_config.deception.honeypotKeys.size() >= kMaxHoneypotKeys) {
            SS_LOG_ERROR(L"Registry", L"AddHoneypotKey rejected: limit %zu reached",
                kMaxHoneypotKeys);
            return;
        }
        m_config.deception.honeypotKeys.push_back(keyPath);
        SS_LOG_INFO(L"Registry", L"Added honeypot key: %hs",
            SanitizeForLog(keyPath).c_str());
    }

    // ========================================================================
    // CALLBACKS
    // ========================================================================

    [[nodiscard]] uint64_t RegisterAlertCallback(RegistryAlertCallback callback) {
        std::unique_lock lock(m_mutex);
        uint64_t id = ++m_nextCallbackId;
        m_alertCallbacks[id] = std::move(callback);
        return id;
    }

    [[nodiscard]] uint64_t RegisterEventCallback(RegistryEventCallback callback) {
        std::unique_lock lock(m_mutex);
        uint64_t id = ++m_nextCallbackId;
        m_eventCallbacks[id] = std::move(callback);
        return id;
    }

    [[nodiscard]] uint64_t RegisterValueCallback(ValueAnalysisCallback callback) {
        std::unique_lock lock(m_mutex);
        uint64_t id = ++m_nextCallbackId;
        m_valueCallbacks[id] = std::move(callback);
        return id;
    }

    bool UnregisterCallback(uint64_t callbackId) {
        std::unique_lock lock(m_mutex);

        bool removed = false;
        removed |= (m_alertCallbacks.erase(callbackId) > 0);
        removed |= (m_eventCallbacks.erase(callbackId) > 0);
        removed |= (m_valueCallbacks.erase(callbackId) > 0);

        return removed;
    }

    // ========================================================================
    // STATISTICS
    // ========================================================================

    [[nodiscard]] const RegistryMonitorStatistics& GetStatistics() const noexcept {
        return m_stats;
    }

    void ResetStatistics() noexcept {
        m_stats.Reset();
    }

    // ========================================================================
    // DIAGNOSTICS
    // ========================================================================

    [[nodiscard]] bool PerformDiagnostics() const {
        std::shared_lock lock(m_mutex);

        try {
            SS_LOG_INFO(L"Registry", L"=== RegistryMonitor Diagnostics ===");
            SS_LOG_INFO(L"Registry", L"Initialized: %d", m_initialized ? 1 : 0);
            SS_LOG_INFO(L"Registry", L"Running: %d", m_running ? 1 : 0);
            // TWO SEPARATE FACTS, REPORTED SEPARATELY ON PURPOSE. Collapsing
            // them into one "Kernel connected" line left this diagnostic unable
            // to distinguish "never subscribed" from "subscribed but the driver
            // channel is down" - two failures with completely different causes
            // and different fixes.
            //
            // IsKernelConnected() is deliberately NOT called here: it acquires
            // m_mutex, which this function already holds as a shared_lock, and
            // std::shared_mutex is not recursive.
            SS_LOG_INFO(L"Registry", L"Registry feed subscribed: %d", m_kernelConnected ? 1 : 0);
            SS_LOG_INFO(L"Registry", L"IPC kernel channel connected: %d",
                Communication::IPCManager::Instance().IsConnected() ? 1 : 0);
            SS_LOG_INFO(L"Registry", L"Rules: %zu", m_rules.size());
            SS_LOG_INFO(L"Registry", L"Protected keys: %zu", m_protectedKeys.size());
            SS_LOG_INFO(L"Registry", L"Total events: %llu",
                static_cast<unsigned long long>(m_stats.totalEvents.load()));
            SS_LOG_INFO(L"Registry", L"Blocked operations: %llu",
                static_cast<unsigned long long>(m_stats.blockedOperations.load()));
            SS_LOG_INFO(L"Registry", L"Persistence attempts: %llu",
                static_cast<unsigned long long>(m_stats.persistenceAttempts.load()));
            SS_LOG_INFO(L"Registry", L"Self-defense blocks: %llu",
                static_cast<unsigned long long>(m_stats.selfDefenseBlocks.load()));
            SS_LOG_INFO(L"Registry", L"Avg callback latency: %llu us",
                static_cast<unsigned long long>(m_stats.avgCallbackTimeUs.load()));

            return true;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"PerformDiagnostics exception: %hs", e.what());
            return false;
        }
    }

    bool ExportDiagnostics(const std::wstring& outputPath) const {
        std::shared_lock lock(m_mutex);

        try {
            // Validate path length
            if (outputPath.empty() || outputPath.size() > MAX_PATH) {
                SS_LOG_ERROR(L"Registry", L"ExportDiagnostics: invalid path");
                return false;
            }

            std::ofstream out(outputPath, std::ios::trunc);
            if (!out.is_open()) {
                SS_LOG_ERROR(L"Registry", L"ExportDiagnostics: failed to open %ls", outputPath.c_str());
                return false;
            }

            out << "=== ShadowStrike RegistryMonitor Diagnostics ===\n";
            out << "Initialized: " << m_initialized << "\n";
            out << "Running: " << m_running << "\n";
            // Same two-fact split as the log diagnostic above, and for the same
            // reason: one combined flag cannot tell an operator which half is
            // broken. IsKernelConnected() is not called here because this
            // function already holds m_mutex.
            out << "Registry feed subscribed: " << m_kernelConnected << "\n";
            out << "IPC kernel channel connected: "
                << Communication::IPCManager::Instance().IsConnected() << "\n";
            out << "Rules: " << m_rules.size() << "\n";
            out << "Protected keys: " << m_protectedKeys.size() << "\n";
            out << "Total events: " << m_stats.totalEvents.load() << "\n";
            out << "Blocked operations: " << m_stats.blockedOperations.load() << "\n";
            out << "Allowed operations: " << m_stats.allowedOperations.load() << "\n";
            out << "Silent drops: " << m_stats.silentDropped.load() << "\n";
            out << "Persistence attempts: " << m_stats.persistenceAttempts.load() << "\n";
            out << "Fileless payloads: " << m_stats.filelessPayloads.load() << "\n";
            out << "Security changes: " << m_stats.securityChanges.load() << "\n";
            out << "Self-defense blocks: " << m_stats.selfDefenseBlocks.load() << "\n";
            out << "Alerts generated: " << m_stats.alertsGenerated.load() << "\n";
            out << "Critical alerts: " << m_stats.criticalAlerts.load() << "\n";
            out << "Avg callback us: " << m_stats.avgCallbackTimeUs.load() << "\n";
            out << "Max callback us: " << m_stats.maxCallbackTimeUs.load() << "\n";
            out << "Dropped events: " << m_stats.droppedEvents.load() << "\n";

            out.flush();
            if (out.fail()) {
                SS_LOG_ERROR(L"Registry", L"ExportDiagnostics: write error to %ls", outputPath.c_str());
                return false;
            }

            SS_LOG_INFO(L"Registry", L"Exported diagnostics to: %ls", outputPath.c_str());
            return true;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"ExportDiagnostics exception: %hs", e.what());
            return false;
        }
    }

private:
    // ========================================================================
    // INTERNAL METHODS
    // ========================================================================

    void SetupSelfDefenseKeys() {
        // Helper: push both the ProtectedKey and its precomputed lowercase
        // path so the IsProtectedKey hot path stays cache-aligned with no
        // per-call ToLowerCopy on the protected-key set.
        const auto addSelfDefenseKey = [this](std::wstring path,
                                              bool includeSecurity = false) {
            ProtectedKey pk;
            pk.keyPath = path;
            pk.includeSubkeys = true;
            pk.protectValues = true;
            pk.protectDelete = true;
            pk.protectRename = true;
            pk.protectSecurity = includeSecurity;
            pk.isSelfDefense = true;
            m_protectedKeysLower.push_back(StringUtils::ToLowerCopy(path));
            m_protectedKeys.push_back(std::move(pk));
        };

        // Protect ShadowStrike registry keys in BOTH kernel path format and
        // user-mode format. The kernel sends \Registry\Machine\... paths;
        // user-mode policy code may use HKLM\... — both must match.
        addSelfDefenseKey(L"\\Registry\\Machine\\SOFTWARE\\ShadowStrike", true);
        addSelfDefenseKey(L"HKLM\\SOFTWARE\\ShadowStrike", true);

        // Service keys.
        addSelfDefenseKey(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\ShadowStrike");
        addSelfDefenseKey(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\ShadowStrike");

        // Sensor driver parameters.
        addSelfDefenseKey(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\PhantomSensor");

        // Wow6432Node variant — prevents 32-bit-redirection bypass.
        addSelfDefenseKey(L"\\Registry\\Machine\\SOFTWARE\\Wow6432Node\\ShadowStrike");

        SS_LOG_INFO(L"Registry", L"Self-defense keys configured (%zu entries)",
            m_protectedKeys.size());
    }

    // ========================================================================
    // KERNEL REGISTRY FEED
    // ========================================================================
    //
    // WHY THIS IS A SUBSCRIPTION AND NOT A CONNECTION. This function replaces
    // ConnectToKernelDriver(), which opened a private FilterConnection on
    // RegistryMonitorConstants::COMMUNICATION_PORT (L"\\ShadowStrikeRegPort").
    // THREE INDEPENDENT DEFECTS made that unable to work, and any one of them
    // alone was sufficient:
    //
    //  (1) THE PORT DOES NOT EXIST. Grepped the whole repository:
    //      "ShadowStrikeRegPort" appeared exactly once, in its own declaration.
    //      The driver creates only \ShadowStrikePort (CommPort.c:961/:974,
    //      SharedDefs.h:88, Shared/PortName.h:21) and \ShadowStrikeKtmPort
    //      (KtmMonitor.c:81). So FilterConnectCommunicationPort could only ever
    //      return ERROR_FILE_NOT_FOUND.
    //
    //  (2) NOTHING STARTED THE MODULE. Initialize/Start had zero callers in the
    //      entire repository, tests included.
    //
    //  (3) THE PARSER READ A STRUCT THE DRIVER DOES NOT SEND, so even a working
    //      port would have produced garbage. The receive loop parsed
    //      Communication::RegistryNotificationData, which opens with a uint64
    //      messageId and carries `flags`, `requiresReply` and `valueType`
    //      fields. The kernel sends SHADOWSTRIKE_REGISTRY_NOTIFICATION
    //      (MessageProtocol.h:384), which is 21 packed bytes opening directly
    //      with ProcessId and has NO messageId, NO flags and NO requiresReply.
    //      So processId was read from offset 8 (on the wire: Operation plus part
    //      of KeyPathLength), keyPathLength was read as a CHAR count from offset
    //      28 when the wire declares BYTES at offset 9, and isPreOperation /
    //      isTransacted / the entire reply gate were derived from fields that do
    //      not exist on the wire at all.
    //
    // RegistryOpRequest is the layout with a static_assert pinning it to the
    // kernel's 21 bytes (IPCManager.hpp:438), which is why this path uses it.
    [[nodiscard]] bool SubscribeToKernelRegistryFeed() {
        try {
            auto& ipc = Communication::IPCManager::Instance();

            // NAMED SUBSCRIBER, not a slot assignment. The registry feed is a
            // fan-out (commit c65d6fc2): RealTimeProtection carries the
            // persistence-key and defense-evasion-key detection,
            // RegistryProtection carries self-defence, and this module carries
            // the event history plus the DKOM / autostart / BCD consumers. All
            // three coexist and their verdicts combine most-severe-wins.
            ipc.RegisterRegistryHandler("RegistryMonitor",
                [this](const Communication::RegistryOpRequest& req) -> SHADOWSTRIKE_SCAN_VERDICT {
                    return OnKernelRegistryNotification(req);
                });

            const size_t subscribers = ipc.RegistrySubscriberCount();
            SS_LOG_INFO(L"Registry",
                L"Subscribed to the kernel registry fan-out (%zu registry subscriber(s) total)",
                subscribers);

            // The subscription IS the capability. Report it as such rather than
            // reporting the intent to have one - see Start(), where m_running
            // used to be set unconditionally.
            if (subscribers == 0) {
                return false;
            }

            // Open the handler gate only once the subscription is confirmed, so
            // the gate can never be open while there is no feed behind it.
            m_feedSubscribed.store(true, std::memory_order_release);
            return true;

        } catch (const std::exception& e) {
            SS_LOG_ERROR(L"Registry", L"Registry fan-out subscription failed: %hs",
                SanitizeForLog(e.what()).c_str());
            return false;
        }
    }

    void UnsubscribeFromKernelRegistryFeed() noexcept {
        try {
            // BY NAME. Passing nullptr would clear the whole feed and take
            // RealTimeProtection and RegistryProtection down with us - exactly
            // the teardown defect fixed in c65d6fc2, where self-defence
            // shutting down disabled kernel registry dispatch for every module.
            Communication::IPCManager::Instance().UnregisterRegistryHandler("RegistryMonitor");
        } catch (...) {
            // Teardown must not throw.
        }
    }

    /**
     * @brief Convert one kernel registry notification into a RegistryEvent and
     *        run it through the analysis pipeline.
     *
     * Field mapping is stated explicitly because the previous parser got every
     * offset wrong (see SubscribeToKernelRegistryFeed). Lengths on the wire are
     * BYTE counts; RegistryOpRequest's accessors convert to characters.
     */
    [[nodiscard]] SHADOWSTRIKE_SCAN_VERDICT OnKernelRegistryNotification(
        const Communication::RegistryOpRequest& req) {
        try {
            // Gate first, and lock-free. See m_feedSubscribed for why this is a
            // separate atomic rather than a read of m_running, and for the
            // honest statement of what it does and does not close.
            if (!m_feedSubscribed.load(std::memory_order_acquire)) {
                return Verdict_Clean;
            }

            const uint32_t rawOp = req.operation;
            if (rawOp > static_cast<uint32_t>(RegistryOp::RollbackTransaction)) {
                m_stats.droppedEvents++;
                SS_LOG_WARN(L"Registry", L"Rejected unknown registry operation=%u pid=%u",
                    rawOp, req.processId);
                return Verdict_Clean;
            }

            RegistryEvent event;

            // eventId is OURS, not the kernel's. The wire format carries no
            // message id, so the previous code's event.eventId = header->messageId
            // was reading a field that does not exist. A locally monotonic id is
            // honest and still unique within a run.
            event.eventId   = ++m_nextLocalEventId;
            event.timestamp = std::chrono::system_clock::now();
            event.processId = req.processId;
            event.threadId  = req.threadId;
            event.operation = static_cast<RegistryOp>(rawOp);
            event.valueType = static_cast<RegistryValueType>(req.dataType);

            // isPreOperation and isTransacted are DELIBERATELY LEFT AT THEIR
            // DEFAULTS. SHADOWSTRIKE_REGISTRY_NOTIFICATION has no flags field,
            // so there is no wire source for either. The old parser synthesised
            // both from offset 20 of a struct the driver never sends. Inventing
            // them here would be the same defect with better spelling; if these
            // become needed they must be added to the wire contract on both
            // sides, with the offsets asserted the way the other payloads are.

            const size_t keyPathChars = std::min<size_t>(
                req.keyPathCharLen(), RegistryMonitorConstants::MAX_KEY_PATH_LENGTH);
            if (keyPathChars > 0) {
                event.keyPath.assign(req.keyPathData(), keyPathChars);
            }

            const size_t valueNameChars = std::min<size_t>(
                req.valueNameCharLen(), RegistryMonitorConstants::MAX_VALUE_NAME_LENGTH);
            if (valueNameChars > 0) {
                event.valueName.assign(req.valueNameData(), valueNameChars);
            }

            const size_t dataBytes = std::min<size_t>(
                req.dataSize, RegistryMonitorConstants::MAX_VALUE_DATA_SIZE);
            if (dataBytes > 0) {
                const uint8_t* payload = req.registryData();
                event.data.assign(payload, payload + dataBytes);
            }

            // Every length above is clamped to its documented maximum BEFORE
            // being used to read, so this handler's reads are bounded by its own
            // arithmetic and do not depend on the dispatcher having validated
            // the frame first. Truncation is preferable to trusting a declared
            // length: an over-long field is still analysable from its prefix.

            // Process context enrichment, MINIMAL BY DESIGN.
            //
            // This runs on IPCManager's worker thread - the one it names
            // SS-KernelScanReply - which answers the kernel's scan requests
            // while the minifilter holds the originating file operation open.
            // Anything done here is paid by every registry operation on the
            // machine and delays file opens that are already waiting.
            //
            // Only the image path is resolved, because only the image path has a
            // per-event consumer: RegistryRule::processPathPattern matches on it
            // in ApplyRulesSnapshot, and StartupAnalyzer's subscriber forwards it
            // for every persistence-key write. The name is DERIVED from that same
            // result instead of being re-queried - GetProcessName IS
            // GetProcessPath plus a basename, so calling both opened the process
            // and resolved the full image path twice to obtain one string.
            //
            // Session id, elevation and user SID are deliberately NOT gathered
            // here. Nothing read them, and the call that produced elevation
            // (GetProcessSecurityInfo at Full scope) resolves an account name via
            // LookupAccountSidW - an RPC into LSASS that becomes a domain
            // controller round trip for a domain SID, on the one thread that must
            // never block on the network. They are resolved when an alert is
            // actually raised, at LocalOnly scope. See GenerateAlert.
            try {
                auto procPath = ProcessUtils::GetProcessPath(event.processId);
                if (procPath.has_value()) {
                    event.processPath = procPath.value();
                    event.processName = ProcessBaseName(procPath.value());
                }
            } catch (...) {
                // Process may have exited; proceed with PID only.
            }

            const RegistryVerdict verdict = ProcessEvent(event);

            // NO REPLY IS SENT, and that is not a gap. Registry notifications
            // reach user mode through ShadowStrikeSendNotification
            // (CommPort.h:365), which takes no reply buffer and is documented
            // "no reply expected ... uses zero-timeout to avoid blocking", and
            // IPCManager's RegistryNotify case never sets needsReply. The
            // kernel enforces protected-key policy itself, unconditionally and
            // before notifying anyone (RegistryCallback.c:2007/:2074, denying at
            // :2435 with STATUS_ACCESS_DENIED). The verdict below is this
            // module's VOTE, combined most-severe-wins with the other
            // subscribers by IPCManager::CombineKernelVerdicts.
            switch (verdict) {
                case RegistryVerdict::Block:      return Verdict_Malicious;
                case RegistryVerdict::Alert:      return Verdict_Suspicious;
                case RegistryVerdict::SilentDrop: return Verdict_Clean;
                default:                          return Verdict_Clean;
            }

        } catch (const std::exception& e) {
            m_stats.droppedEvents++;
            SS_LOG_WARN(L"Registry", L"Registry notification handler threw: %hs",
                SanitizeForLog(e.what()).c_str());
            return Verdict_Error;
        } catch (...) {
            m_stats.droppedEvents++;
            return Verdict_Error;
        }
    }

    // The kernel receive loop that lived here is deleted, not disabled.
    // Its only job was polling a private FilterConnection on a port the
    // driver never creates, parsing a struct the driver never sends, and
    // replying to a notification that owes no reply. Registry events now
    // arrive on IPCManager's dispatch thread through the named fan-out
    // subscription in SubscribeToKernelRegistryFeed - the same path
    // RealTimeProtection and RegistryProtection already use.
    //
    // CONSEQUENCE RECORDED RATHER THAN LEFT SILENT: RegistryMonitorConfig::
    // workerThreads now has no reader. It is documented as inapplicable at
    // its declaration, because a field silently wired to nothing is the
    // defect class this codebase has already produced fourteen times.

    // Lock-free variant operating on a pre-snapshotted rule set (used by ProcessEvent)
    [[nodiscard]] RegistryVerdict ApplyRulesSnapshot(
        std::vector<std::pair<uint64_t, RegistryRule>>& rules,
        const RegistryEvent& event) {

        std::sort(rules.begin(), rules.end(),
            [](const auto& a, const auto& b) {
                return a.second.priority > b.second.priority;
            });

        for (auto& [id, rule] : rules) {
            if (RuleMatches(rule, event)) {
                rule.matchCount++;
                return rule.verdict;
            }
        }

        return RegistryVerdict::Allow;
    }

    [[nodiscard]] bool RuleMatches(const RegistryRule& rule, const RegistryEvent& event) const {
        // Check rule expiration
        if (!rule.isPermanent && rule.expiresAt != std::chrono::system_clock::time_point{}) {
            if (std::chrono::system_clock::now() > rule.expiresAt) {
                return false;
            }
        }

        if (rule.operation.has_value() && rule.operation.value() != event.operation) {
            return false;
        }

        if (rule.valueType.has_value() && rule.valueType.value() != event.valueType) {
            return false;
        }

        // Key path matching (case-insensitive)
        if (!rule.keyPathPattern.empty()) {
            if (!StringUtils::IContains(event.keyPath, rule.keyPathPattern)) {
                // Try wildcard: prefix*
                size_t starPos = rule.keyPathPattern.find(L'*');
                if (starPos != std::wstring::npos) {
                    const std::wstring prefix = StringUtils::ToLowerCopy(
                        rule.keyPathPattern.substr(0, starPos));
                    const std::wstring lowerPath = StringUtils::ToLowerCopy(event.keyPath);
                    if (!lowerPath.starts_with(prefix)) {
                        return false;
                    }
                } else {
                    if (!StringUtils::IEquals(event.keyPath, rule.keyPathPattern)) {
                        return false;
                    }
                }
            }
        }

        // Process path match (case-insensitive contains)
        if (!rule.processPathPattern.empty()) {
            if (!StringUtils::IContains(event.processPath, rule.processPathPattern)) {
                return false;
            }
        }

        // Process ID match
        if (!rule.processIds.empty()) {
            if (std::find(rule.processIds.begin(), rule.processIds.end(),
                          event.processId) == rule.processIds.end()) {
                return false;
            }
        }

        // User SID match
        if (!rule.userSidPattern.empty()) {
            if (!StringUtils::IContains(event.userSid, rule.userSidPattern)) {
                return false;
            }
        }

        return true;
    }

    [[nodiscard]] RegistryThreatType DetectThreat(
        const RegistryEvent& event,
        const RegistryMonitorConfig& cfg) {
        // Persistence detection
        if (cfg.detectPersistence && event.IsPersistenceKey()) {
            m_stats.persistenceAttempts++;

            if (event.keyPath.find(L"\\Run") != std::wstring::npos) {
                return RegistryThreatType::PERSISTENCE_RUN_KEY;
            }
            if (event.IsServiceKey()) {
                return RegistryThreatType::PERSISTENCE_SERVICE;
            }
            if (event.keyPath.find(L"Winlogon") != std::wstring::npos) {
                return RegistryThreatType::PERSISTENCE_WINLOGON;
            }
            if (event.keyPath.find(L"Image File Execution Options") != std::wstring::npos) {
                return RegistryThreatType::PERSISTENCE_IFEO;
            }
        }

        // COM hijacking
        if (event.IsCOMKey()) {
            return RegistryThreatType::COM_HIJACK;
        }

        // Security changes
        if (cfg.detectSecurityChanges && event.IsSecurityKey()) {
            m_stats.securityChanges++;

            if (event.keyPath.find(L"Windows Defender") != std::wstring::npos) {
                // task 374: classify by the value written, not the key. A routine Defender
                // write - MsMpEng updating its own signature/version state - is not a
                // disable and must not alarm; only a write that leaves a protecting value
                // off, an exclusion, or a deletion is DEFENDER_DISABLE (see
                // DefenderWriteIsProtectionImpairing).
                if (DefenderWriteIsProtectionImpairing(event)) {
                    return RegistryThreatType::DEFENDER_DISABLE;
                }
                // A routine Defender write from Defender's own verified image is
                // recorded at Info, not left silent, so the audit trail shows the
                // update happened and that it genuinely came from Defender. A
                // protection-impairing value was already returned above, so this
                // records only benign updates and never suppresses a disable.
                if (WriterIsVerifiedDefenderPlatformImage(event.processPath)) {
                    SS_LOG_INFO(L"Registry",
                                L"Routine Windows Defender update from verified Defender "
                                L"image (PID=%u, value=%ls)",
                                event.processId, event.valueName.c_str());
                }
                return RegistryThreatType::NONE;
            }
            if (event.keyPath.find(L"AMSI") != std::wstring::npos) {
                return RegistryThreatType::AMSI_BYPASS;
            }
            if (event.keyPath.find(L"ETW") != std::wstring::npos ||
                event.keyPath.find(L"Autologger") != std::wstring::npos) {
                return RegistryThreatType::ETW_BYPASS;
            }
        }

        // Fileless detection
        if (cfg.detectFileless && cfg.analyzeValues &&
            event.operation == RegistryOp::SetValue && !event.data.empty()) {

            auto analysis = AnalyzeValue(event.data, event.valueType);
            InvokeValueCallbacks(event, analysis);

            if (analysis.isBinaryBlob && analysis.isLargeValue) {
                m_stats.filelessPayloads++;
                return RegistryThreatType::FILELESS_PAYLOAD;
            }

            if (analysis.containsScript) {
                m_stats.filelessPayloads++;
                return RegistryThreatType::ENCODED_SCRIPT;
            }

            if (analysis.isHighEntropy && analysis.isLargeValue) {
                m_stats.filelessPayloads++;
                return RegistryThreatType::ENCODED_SCRIPT;
            }
        }

        // Network changes
        if (event.IsNetworkKey()) {
            if (event.keyPath.find(L"Internet Settings") != std::wstring::npos) {
                return RegistryThreatType::PROXY_MODIFICATION;
            }
            if (event.keyPath.find(L"Tcpip\\Parameters") != std::wstring::npos) {
                return RegistryThreatType::DNS_MODIFICATION;
            }
        }

        return RegistryThreatType::NONE;
    }

    // Backwards-compatible overload: snapshot the config under shared_lock for
    // any caller that still passes only the event. New call sites should pass
    // the snapshotted config explicitly to avoid the extra lock.
    [[nodiscard]] RegistryThreatType DetectThreat(const RegistryEvent& event) {
        RegistryMonitorConfig snap;
        {
            std::shared_lock lock(m_mutex);
            snap = m_config;
        }
        return DetectThreat(event, snap);
    }

    [[nodiscard]] RiskLevel AssessRisk(RegistryThreatType threat) const {
        switch (threat) {
            case RegistryThreatType::SELF_DEFENSE_TAMPER:
            case RegistryThreatType::DEFENDER_DISABLE:
            case RegistryThreatType::AMSI_BYPASS:
            case RegistryThreatType::ETW_BYPASS:
                return RiskLevel::Critical;

            case RegistryThreatType::PERSISTENCE_SERVICE:
            case RegistryThreatType::PERSISTENCE_WINLOGON:
            case RegistryThreatType::PERSISTENCE_IFEO:
            case RegistryThreatType::FILELESS_PAYLOAD:
                return RiskLevel::High;

            case RegistryThreatType::PERSISTENCE_RUN_KEY:
            case RegistryThreatType::COM_HIJACK:
            case RegistryThreatType::ENCODED_SCRIPT:
                return RiskLevel::Medium;

            default:
                return RiskLevel::Low;
        }
    }

    void GenerateAlert(const RegistryEvent& event, RegistryThreatType threat,
                      RiskLevel risk, const std::string& description) {

        // Dedup gate: collapse identical alert events that fire repeatedly
        // inside the dedup window (e.g. a tight write loop on a Run key).
        // Statistics are still incremented per attempt, but we suppress the
        // callback storm + log spam. Self-defense / critical events bypass
        // dedup so analysts never miss a single tamper attempt.
        const uint64_t evtHash = HashEventForDedup(
            event.processId,
            static_cast<uint8_t>(event.operation),
            event.keyPath,
            event.valueName) ^ static_cast<uint64_t>(threat);
        bool suppressed = false;
        if (risk < RiskLevel::Critical) {
            std::unique_lock lock(m_mutex);
            const auto now = std::chrono::steady_clock::now();
            auto it = m_dedupRing.find(evtHash);
            if (it != m_dedupRing.end()) {
                if (now - it->second < kDedupWindow) {
                    suppressed = true;
                } else {
                    it->second = now;
                }
            } else {
                if (m_dedupOrder.size() < kDedupRingSize) {
                    m_dedupOrder.push_back(evtHash);
                } else {
                    // FIFO eviction
                    const uint64_t evicted = m_dedupOrder[m_dedupNextSlot];
                    m_dedupRing.erase(evicted);
                    m_dedupOrder[m_dedupNextSlot] = evtHash;
                    m_dedupNextSlot = (m_dedupNextSlot + 1) % kDedupRingSize;
                }
                m_dedupRing.emplace(evtHash, now);
            }
        }

        if (suppressed) {
            m_stats.alertsGenerated++;
            return;
        }

        RegistryAlert alert;
        alert.alertId = ++m_nextAlertId;
        alert.eventId = event.eventId;
        alert.timestamp = std::chrono::system_clock::now();

        alert.threatType = threat;
        alert.risk = risk;
        alert.description = description;

        alert.operation = event.operation;
        alert.keyPath = event.keyPath;
        alert.valueName = event.valueName;

        alert.processId = event.processId;
        alert.processPath = event.processPath;
        alert.userName = event.userName;

        // Token context, resolved HERE rather than per event.
        //
        // An alert is the rare path - by definition the events worth looking at -
        // so a few syscalls are affordable here where they are not on every
        // registry operation on the machine.
        //
        // LocalOnly is REQUIRED, not merely preferable. The Full scope resolves an
        // account name through LookupAccountSidW, an RPC into LSASS that becomes a
        // domain controller round trip for a domain SID, and this code still runs
        // on the thread answering the kernel's scan requests. alert.userName is
        // therefore left exactly as the event supplied it (empty for the kernel
        // feed, which carries no token context); userSid is the stable identity,
        // and turning a SID into a display name belongs off this thread.
        {
            ProcessUtils::ProcessSecurityInfo secInfo;
            if (ProcessUtils::GetProcessSecurityInfo(
                    event.processId, secInfo, nullptr,
                    ProcessUtils::SecurityInfoScope::LocalOnly)) {
                alert.userSid = secInfo.userSid;
                alert.isElevated = secInfo.isElevated;
                alert.tokenContextResolved = true;
            } else if (!event.userSid.empty()) {
                // A non-kernel producer may already have supplied it; keep that
                // rather than discarding it because the process has since exited.
                alert.userSid = event.userSid;
            }

            // ProcessIdToSessionId needs no handle at all, which is why this is a
            // separate call and not a by-product of a heavier query.
            if (auto sess = ProcessUtils::GetProcessSessionId(event.processId)) {
                alert.sessionId = *sess;
            } else {
                alert.sessionId = event.sessionId;
            }
        }

        switch (threat) {
            case RegistryThreatType::PERSISTENCE_RUN_KEY:
                alert.mitreTechnique = "T1547";
                alert.mitreSubTechnique = "T1547.001";
                break;
            case RegistryThreatType::PERSISTENCE_WINLOGON:
                alert.mitreTechnique = "T1547";
                alert.mitreSubTechnique = "T1547.004";
                break;
            case RegistryThreatType::COM_HIJACK:
                alert.mitreTechnique = "T1546";
                alert.mitreSubTechnique = "T1546.015";
                break;
            case RegistryThreatType::PERSISTENCE_IFEO:
                alert.mitreTechnique = "T1546";
                alert.mitreSubTechnique = "T1546.012";
                break;
            default:
                alert.mitreTechnique = "T1112";
                break;
        }

        m_stats.alertsGenerated++;
        if (risk == RiskLevel::Critical) {
            m_stats.criticalAlerts++;
        }

        InvokeAlertCallbacks(alert);

        SS_LOG_WARN(L"Registry", L"Registry alert: %hs (PID=%u, key=%hs)",
            SanitizeForLog(description).c_str(),
            event.processId,
            SanitizeForLog(event.keyPath).c_str());
    }

    void InvokeAlertCallbacks(const RegistryAlert& alert) {
        // Snapshot callbacks under lock, invoke outside lock to prevent deadlock
        std::vector<RegistryAlertCallback> callbacks;
        {
            std::shared_lock lock(m_mutex);
            callbacks.reserve(m_alertCallbacks.size());
            for (const auto& [id, cb] : m_alertCallbacks) {
                if (cb) callbacks.push_back(cb);
            }
        }

        for (const auto& callback : callbacks) {
            try {
                callback(alert);
            } catch (const std::exception& e) {
                SS_LOG_ERROR(L"Registry", L"Alert callback threw: %hs",
                    SanitizeForLog(e.what()).c_str());
            }
        }
    }

    void InvokeValueCallbacks(const RegistryEvent& event,
                              const ValueAnalysis& analysis) {
        std::vector<ValueAnalysisCallback> callbacks;
        {
            std::shared_lock lock(m_mutex);
            callbacks.reserve(m_valueCallbacks.size());
            for (const auto& [id, cb] : m_valueCallbacks) {
                if (cb) callbacks.push_back(cb);
            }
        }
        for (const auto& callback : callbacks) {
            try {
                callback(event, analysis);
            } catch (const std::exception& e) {
                SS_LOG_ERROR(L"Registry", L"Value callback threw: %hs",
                    SanitizeForLog(e.what()).c_str());
            }
        }
    }

    void NotifyEventCallbacks(const RegistryEvent& event, RegistryVerdict verdict) {
        std::vector<RegistryEventCallback> callbacks;
        {
            std::shared_lock lock(m_mutex);
            callbacks.reserve(m_eventCallbacks.size());
            for (const auto& [id, cb] : m_eventCallbacks) {
                if (cb) callbacks.push_back(cb);
            }
        }

        for (const auto& callback : callbacks) {
            try {
                callback(event, verdict);
            } catch (const std::exception& e) {
                SS_LOG_ERROR(L"Registry", L"Event callback threw: %hs",
                    SanitizeForLog(e.what()).c_str());
            }
        }
    }

    void UpdatePerformanceStats(std::chrono::steady_clock::time_point startTime) noexcept {
        try {
            const auto endTime = std::chrono::steady_clock::now();
            const uint64_t latencyUs = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(endTime - startTime).count());

            // Update running average (approximate, avoid division by zero)
            const uint64_t events = m_stats.totalEvents.load(std::memory_order_relaxed);
            if (events > 0) {
                const uint64_t currentAvg = m_stats.avgCallbackTimeUs.load(std::memory_order_relaxed);
                // Exponential moving average: new_avg ≈ old_avg * 0.99 + sample * 0.01
                // Approximation using integer math to avoid float on hot path
                const uint64_t newAvg = currentAvg - (currentAvg / 128) + (latencyUs / 128);
                m_stats.avgCallbackTimeUs.store(newAvg, std::memory_order_relaxed);
            } else {
                m_stats.avgCallbackTimeUs.store(latencyUs, std::memory_order_relaxed);
            }

            // Update max (CAS loop for correctness)
            uint64_t currentMax = m_stats.maxCallbackTimeUs.load(std::memory_order_relaxed);
            while (latencyUs > currentMax) {
                if (m_stats.maxCallbackTimeUs.compare_exchange_weak(
                        currentMax, latencyUs,
                        std::memory_order_relaxed, std::memory_order_relaxed)) {
                    break;
                }
            }

        } catch (...) {
            // Performance stats are advisory; never let them crash the monitor
        }
    }

    // ========================================================================
    // MEMBER VARIABLES
    // ========================================================================

    mutable std::shared_mutex m_mutex;
    bool m_initialized{ false };
    bool m_running{ false };
    bool m_kernelConnected{ false };

    // Lock-free gate read by OnKernelRegistryNotification. m_running and
    // m_kernelConnected are guarded by m_mutex, and the handler runs on
    // IPCManager's dispatch thread, so it needs a state it can read without
    // contending on the mutex its own analysis will later take. Cleared BEFORE
    // the fan-out unregister in Stop()/Shutdown() so a notification already in
    // flight returns immediately instead of entering a module being torn down.
    //
    // HONEST LIMIT: this NARROWS the shutdown window, it does not close it. The
    // fan-out is copy-on-write, so a dispatch that already copied the subscriber
    // vector still holds this lambda and will still call through `this`. That is
    // acceptable here only because RegistryMonitor is a process-lifetime
    // singleton, so the object outlives every dispatch; it would NOT be
    // acceptable for a shorter-lived subscriber. Same posture, stated the same
    // way, as RegistryProtection's m_kernelHandlerRegistered gate.
    std::atomic<bool> m_feedSubscribed{ false };

    // Event ids are OURS. SHADOWSTRIKE_REGISTRY_NOTIFICATION carries no message
    // id, so there is nothing on the wire to correlate against - the previous
    // parser read one from a struct the driver does not send.
    std::atomic<uint64_t> m_nextLocalEventId{ 0 };

    RegistryMonitorConfig m_config;
    RegistryMonitorStatistics m_stats;

    // NO PRIVATE KERNEL CONNECTION AND NO WORKER THREADS. Both are deliberately
    // absent: this module subscribes to IPCManager's registry fan-out, which
    // owns the single filter port the driver actually creates, and events are
    // delivered on that dispatcher's thread. The unique_ptr<FilterConnection>
    // and vector<std::thread> that used to live here served a receive loop over
    // a port name that appears nowhere else in the repository.

    // Policy
    RegistryPolicyCallback m_policyCallback;
    std::unordered_map<uint64_t, RegistryRule> m_rules;
    uint64_t m_nextRuleId{ 0 };

    // Protection
    std::vector<ProtectedKey> m_protectedKeys;
    // Parallel cache of pre-lowercased keyPaths for IsProtectedKey hot path.
    // Kept strictly in sync with m_protectedKeys (1:1 index correspondence)
    // under the unique_lock taken in AddProtectedKey / RemoveProtectedKey /
    // Shutdown. Reading is allowed under shared_lock.
    std::vector<std::wstring> m_protectedKeysLower;

    // Recent events
    std::deque<RegistryEvent> m_recentEvents;
    static constexpr size_t MAX_RECENT_EVENTS = 1000;

    // Callbacks
    std::unordered_map<uint64_t, RegistryAlertCallback> m_alertCallbacks;
    std::unordered_map<uint64_t, RegistryEventCallback> m_eventCallbacks;
    std::unordered_map<uint64_t, ValueAnalysisCallback> m_valueCallbacks;
    uint64_t m_nextCallbackId{ 0 };

    // Alert tracking
    std::atomic<uint64_t> m_nextAlertId{ 1 };

    // Alert dedup ring. Maps event-hash -> last-seen timestamp; a FIFO ring
    // (m_dedupOrder + m_dedupNextSlot) bounds the total membership to
    // kDedupRingSize entries, preventing memory growth under flood. Protected
    // by m_mutex.
    std::unordered_map<uint64_t, std::chrono::steady_clock::time_point> m_dedupRing;
    std::vector<uint64_t> m_dedupOrder;
    size_t m_dedupNextSlot{ 0 };
};

// ============================================================================
// SINGLETON IMPLEMENTATION
// ============================================================================

RegistryMonitor& RegistryMonitor::Instance() {
    static RegistryMonitor instance;
    return instance;
}

// ============================================================================
// CONSTRUCTOR / DESTRUCTOR
// ============================================================================

RegistryMonitor::RegistryMonitor()
    : m_impl(std::make_unique<RegistryMonitorImpl>()) {
    SS_LOG_INFO(L"Registry", L"RegistryMonitor instance created");
}

RegistryMonitor::~RegistryMonitor() {
    if (m_impl) {
        m_impl->Shutdown();
    }
    SS_LOG_INFO(L"Registry", L"RegistryMonitor instance destroyed");
}

// ============================================================================
// PUBLIC INTERFACE IMPLEMENTATION
// ============================================================================

bool RegistryMonitor::Initialize(const RegistryMonitorConfig& config) {
    return m_impl->Initialize(config);
}

bool RegistryMonitor::Start() {
    return m_impl->Start();
}

void RegistryMonitor::Stop() {
    m_impl->Stop();
}

void RegistryMonitor::Shutdown() noexcept {
    m_impl->Shutdown();
}

bool RegistryMonitor::IsRunning() const noexcept {
    return m_impl->IsRunning();
}

bool RegistryMonitor::IsKernelConnected() const noexcept {
    return m_impl->IsKernelConnected();
}

// ========================================================================
// POLICY MANAGEMENT
// ========================================================================

void RegistryMonitor::SetPolicyCallback(RegistryPolicyCallback callback) {
    m_impl->SetPolicyCallback(std::move(callback));
}

uint64_t RegistryMonitor::AddRule(const RegistryRule& rule) {
    return m_impl->AddRule(rule);
}

bool RegistryMonitor::RemoveRule(uint64_t ruleId) {
    return m_impl->RemoveRule(ruleId);
}

std::vector<RegistryRule> RegistryMonitor::GetRules() const {
    return m_impl->GetRules();
}

bool RegistryMonitor::SetRuleEnabled(uint64_t ruleId, bool enabled) {
    return m_impl->SetRuleEnabled(ruleId, enabled);
}

// ========================================================================
// KEY PROTECTION
// ========================================================================

void RegistryMonitor::AddProtectedKey(const std::wstring& keyPath) {
    m_impl->AddProtectedKey(keyPath);
}

void RegistryMonitor::AddProtectedKey(const ProtectedKey& config) {
    m_impl->AddProtectedKey(config);
}

void RegistryMonitor::RemoveProtectedKey(const std::wstring& keyPath) {
    m_impl->RemoveProtectedKey(keyPath);
}

bool RegistryMonitor::IsProtectedKey(const std::wstring& keyPath) const {
    return m_impl->IsProtectedKey(keyPath);
}

std::vector<ProtectedKey> RegistryMonitor::GetProtectedKeys() const {
    return m_impl->GetProtectedKeys();
}

// ========================================================================
// KEY ANALYSIS
// ========================================================================

bool RegistryMonitor::IsCriticalKey(const std::wstring& keyPath) {
    return RegistryMonitorImpl::IsCriticalKey(keyPath);
}

KeyCategory RegistryMonitor::GetKeyCategory(const std::wstring& keyPath) {
    return RegistryMonitorImpl::GetKeyCategory(keyPath);
}

ValueAnalysis RegistryMonitor::AnalyzeValue(
    std::span<const uint8_t> data,
    RegistryValueType type) const {
    return m_impl->AnalyzeValue(data, type);
}

// ========================================================================
// EVENT HANDLING
// ========================================================================

RegistryVerdict RegistryMonitor::ProcessEvent(const RegistryEvent& event) {
    return m_impl->ProcessEvent(event);
}

std::vector<RegistryEvent> RegistryMonitor::GetRecentEvents(size_t maxCount) const {
    return m_impl->GetRecentEvents(maxCount);
}

// ========================================================================
// DECEPTION
// ========================================================================

void RegistryMonitor::ConfigureDeception(const DeceptionConfig& config) {
    m_impl->ConfigureDeception(config);
}

void RegistryMonitor::AddHoneypotKey(const std::wstring& keyPath) {
    m_impl->AddHoneypotKey(keyPath);
}

// ========================================================================
// CALLBACKS
// ========================================================================

uint64_t RegistryMonitor::RegisterAlertCallback(RegistryAlertCallback callback) {
    return m_impl->RegisterAlertCallback(std::move(callback));
}

uint64_t RegistryMonitor::RegisterEventCallback(RegistryEventCallback callback) {
    return m_impl->RegisterEventCallback(std::move(callback));
}

uint64_t RegistryMonitor::RegisterValueCallback(ValueAnalysisCallback callback) {
    return m_impl->RegisterValueCallback(std::move(callback));
}

bool RegistryMonitor::UnregisterCallback(uint64_t callbackId) {
    return m_impl->UnregisterCallback(callbackId);
}

// ========================================================================
// STATISTICS
// ========================================================================

const RegistryMonitorStatistics& RegistryMonitor::GetStatistics() const noexcept {
    return m_impl->GetStatistics();
}

void RegistryMonitor::ResetStatistics() noexcept {
    m_impl->ResetStatistics();
}

// ========================================================================
// DIAGNOSTICS
// ========================================================================

bool RegistryMonitor::PerformDiagnostics() const {
    return m_impl->PerformDiagnostics();
}

bool RegistryMonitor::ExportDiagnostics(const std::wstring& outputPath) const {
    return m_impl->ExportDiagnostics(outputPath);
}

}  // namespace Registry
}  // namespace Core
}  // namespace ShadowStrike
