/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * Unit coverage for Core\Registry\RegistryMonitor deterministic contracts.
 *
 * Focus:
 *   - registry event classification and hive/category helpers
 *   - monitor preset factories and statistics reset behavior
 *   - in-process rule/protected-key/callback management
 *   - value analysis paths that do not require live kernel callbacks
 */

#include "pch.h"

#include <gtest/gtest.h>

#include "../../../src/PhantomCore/Core/Registry/RegistryMonitor.hpp"
#include "CoreRegistry_TestUtils.hpp"

namespace ShadowStrike::Core::Registry::Test {

class RegistryMonitorTest : public ::testing::Test {
protected:
    RegistryMonitor& monitor = RegistryMonitor::Instance();

    void SetUp() override {
        monitor.Shutdown();
        monitor.ResetStatistics();
        ClearRules();
        ClearProtectedKeys();
    }

    void TearDown() override {
        ClearRules();
        ClearProtectedKeys();
        monitor.Shutdown();
    }

private:
    void ClearRules() {
        for (const auto& rule : monitor.GetRules()) {
            (void)monitor.RemoveRule(rule.ruleId);
        }
    }

    void ClearProtectedKeys() {
        for (const auto& key : monitor.GetProtectedKeys()) {
            monitor.RemoveProtectedKey(key.keyPath);
        }
    }
};

TEST_F(RegistryMonitorTest, RegistryEventClassificationAndStaticKeyHelpersRemainStable) {
    RegistryEvent persistenceEvent;
    persistenceEvent.keyPath =
        L"\\Registry\\User\\S-1-5-21-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    EXPECT_TRUE(persistenceEvent.IsPersistenceKey());
    EXPECT_EQ(persistenceEvent.GetCategory(), KeyCategory::Persistence);
    EXPECT_EQ(persistenceEvent.GetHive(), L"HKCU");

    RegistryEvent serviceEvent;
    serviceEvent.keyPath = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\ShadowStrike";
    EXPECT_TRUE(serviceEvent.IsServiceKey());
    EXPECT_EQ(serviceEvent.GetCategory(), KeyCategory::Persistence);
    EXPECT_EQ(serviceEvent.GetHive(), L"HKLM");

    RegistryEvent securityEvent;
    securityEvent.keyPath = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows Defender";
    EXPECT_TRUE(securityEvent.IsSecurityKey());
    EXPECT_EQ(securityEvent.GetCategory(), KeyCategory::Security);

    RegistryEvent comEvent;
    comEvent.keyPath =
        L"\\Registry\\Machine\\SOFTWARE\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000000}\\InprocServer32";
    EXPECT_TRUE(comEvent.IsCOMKey());
    EXPECT_EQ(comEvent.GetCategory(), KeyCategory::COM);
    EXPECT_EQ(comEvent.GetHive(), L"HKLM");

    RegistryEvent networkEvent;
    networkEvent.keyPath =
        L"\\Registry\\User\\S-1-5-21-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    EXPECT_TRUE(networkEvent.IsNetworkKey());
    EXPECT_EQ(networkEvent.GetCategory(), KeyCategory::Network);

    RegistryEvent shellEvent;
    shellEvent.keyPath = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
    EXPECT_EQ(shellEvent.GetCategory(), KeyCategory::Shell);

    RegistryEvent driverEvent;
    driverEvent.keyPath = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Drivers\\Null";
    EXPECT_EQ(driverEvent.GetCategory(), KeyCategory::Driver);

    RegistryEvent mixedCaseHiveEvent;
    mixedCaseHiveEvent.keyPath = L"hKeY_cUrReNt_UsEr\\Software\\ShadowStrike";
    EXPECT_EQ(mixedCaseHiveEvent.GetHive(), L"HKCU");

    RegistryEvent unknownEvent;
    unknownEvent.keyPath = L"\\Registry\\A\\B";
    EXPECT_EQ(unknownEvent.GetCategory(), KeyCategory::Unknown);
    EXPECT_EQ(unknownEvent.GetHive(), L"UNKNOWN");

    EXPECT_TRUE(RegistryMonitor::IsCriticalKey(
        L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute"));
    EXPECT_TRUE(RegistryMonitor::IsCriticalKey(
        L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"));
    EXPECT_FALSE(RegistryMonitor::IsCriticalKey(
        L"HKCU\\Software\\ShadowStrike\\Tests"));

    EXPECT_EQ(
        RegistryMonitor::GetKeyCategory(L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows Defender"),
        KeyCategory::Security);
}

TEST_F(RegistryMonitorTest, ConfigFactoriesAndStatisticsPreserveExpectedSecurityModes) {
    const auto defaults = RegistryMonitorConfig::CreateDefault();
    const auto highSecurity = RegistryMonitorConfig::CreateHighSecurity();
    const auto performance = RegistryMonitorConfig::CreatePerformance();
    const auto forensic = RegistryMonitorConfig::CreateForensic();

    EXPECT_TRUE(defaults.enabled);
    EXPECT_TRUE(defaults.useKernelCallback);
    EXPECT_FALSE(defaults.useUserModeHooks);
    EXPECT_FALSE(defaults.monitorSecurity);
    EXPECT_FALSE(defaults.monitorTransactions);
    EXPECT_TRUE(defaults.detectFileless);
    EXPECT_TRUE(defaults.detectPersistence);
    EXPECT_TRUE(defaults.detectSecurityChanges);
    EXPECT_TRUE(defaults.selfDefenseEnabled);
    EXPECT_FALSE(defaults.deception.enabled);
    EXPECT_TRUE(defaults.logBlockedOnly);

    EXPECT_TRUE(highSecurity.monitorSecurity);
    EXPECT_TRUE(highSecurity.monitorTransactions);
    EXPECT_EQ(highSecurity.largeValueThreshold, 32u * 1024u);
    EXPECT_TRUE(highSecurity.deception.enabled);
    EXPECT_TRUE(highSecurity.deception.honeypotEnabled);
    EXPECT_TRUE(highSecurity.deception.fakeSuccessEnabled);
    EXPECT_TRUE(highSecurity.logAllOperations);
    EXPECT_FALSE(highSecurity.logBlockedOnly);

    EXPECT_FALSE(performance.monitorDeleteValue);
    EXPECT_FALSE(performance.monitorRename);
    EXPECT_FALSE(performance.monitorLoadHive);
    EXPECT_FALSE(performance.analyzeValues);
    EXPECT_FALSE(performance.detectFileless);
    EXPECT_EQ(performance.eventQueueSize, 20000u);
    EXPECT_EQ(performance.workerThreads, 4u);
    EXPECT_FALSE(performance.logPersistenceKeys);

    EXPECT_TRUE(forensic.useUserModeHooks);
    EXPECT_TRUE(forensic.monitorSecurity);
    EXPECT_TRUE(forensic.monitorTransactions);
    EXPECT_FALSE(forensic.selfDefenseEnabled);
    EXPECT_TRUE(forensic.logAllOperations);

    RegistryMonitorStatistics stats;
    stats.totalEvents.store(10, std::memory_order_relaxed);
    stats.createKeyEvents.store(1, std::memory_order_relaxed);
    stats.blockedOperations.store(2, std::memory_order_relaxed);
    stats.persistenceAttempts.store(3, std::memory_order_relaxed);
    stats.alertsGenerated.store(4, std::memory_order_relaxed);
    stats.avgCallbackTimeUs.store(5, std::memory_order_relaxed);
    stats.maxCallbackTimeUs.store(6, std::memory_order_relaxed);
    stats.droppedEvents.store(7, std::memory_order_relaxed);

    stats.Reset();

    EXPECT_EQ(stats.totalEvents.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.createKeyEvents.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.blockedOperations.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.persistenceAttempts.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.alertsGenerated.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.avgCallbackTimeUs.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.maxCallbackTimeUs.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(stats.droppedEvents.load(std::memory_order_relaxed), 0u);
}

TEST_F(RegistryMonitorTest, AnalyzeValueDetectsDeterministicRiskSignalsWithoutLiveMonitoring) {
    const std::vector<uint8_t> expandPath =
        WideStringToRegistryBytes(L"%SystemRoot%\\System32\\cmd.exe");
    const ValueAnalysis expandAnalysis =
        monitor.AnalyzeValue(expandPath, RegistryValueType::EXPAND_SZ);

    EXPECT_TRUE(expandAnalysis.containsPath);
    EXPECT_TRUE(ContainsString(expandAnalysis.riskFactors, "Contains expandable environment variables"));
    EXPECT_FALSE(expandAnalysis.extractedPaths.empty());

    const std::vector<uint8_t> urlValue =
        WideStringToRegistryBytes(L"https://shadowstrike.dev/payload");
    const ValueAnalysis urlAnalysis =
        monitor.AnalyzeValue(urlValue, RegistryValueType::SZ);

    EXPECT_TRUE(urlAnalysis.containsUrl);
    ASSERT_EQ(urlAnalysis.extractedUrls.size(), 1u);
    EXPECT_EQ(urlAnalysis.extractedUrls.front(), "https://shadowstrike.dev/payload");

    std::vector<uint8_t> binaryBlob = HighEntropyBytes(2048);
    binaryBlob[0] = 'M';
    binaryBlob[1] = 'Z';
    const ValueAnalysis binaryAnalysis =
        monitor.AnalyzeValue(binaryBlob, RegistryValueType::BINARY);

    EXPECT_TRUE(binaryAnalysis.isBinaryBlob);
    EXPECT_TRUE(binaryAnalysis.containsExecutable);
    EXPECT_TRUE(binaryAnalysis.isHighEntropy);
    EXPECT_GE(static_cast<int>(binaryAnalysis.risk), static_cast<int>(RiskLevel::Medium));
    EXPECT_TRUE(ContainsString(binaryAnalysis.riskFactors, "Large binary blob"));
    EXPECT_TRUE(ContainsString(binaryAnalysis.riskFactors, "Contains executable signature"));
}

TEST_F(RegistryMonitorTest, RuleProtectionAndCallbackContractsRemainInProcess) {
    RegistryRule rule;
    rule.name = "Block ShadowStrike Self Defense";
    rule.keyPathPattern = L"HKLM\\Software\\ShadowStrike";
    rule.action = RuleAction::Block;
    rule.verdict = RegistryVerdict::Block;

    const uint64_t ruleId = monitor.AddRule(rule);
    EXPECT_NE(ruleId, 0u);

    const auto rules = monitor.GetRules();
    ASSERT_EQ(rules.size(), 1u);
    EXPECT_EQ(rules.front().ruleId, ruleId);
    EXPECT_TRUE(rules.front().enabled);

    EXPECT_TRUE(monitor.SetRuleEnabled(ruleId, false));
    EXPECT_FALSE(monitor.SetRuleEnabled(0xFFFFFFFFull, false));
    EXPECT_FALSE(monitor.RemoveRule(0xFFFFFFFFull));

    const std::wstring protectedKey = L"HKLM\\Software\\ShadowStrike\\SelfDefense";
    monitor.AddProtectedKey(protectedKey);
    EXPECT_TRUE(monitor.IsProtectedKey(protectedKey));
    EXPECT_TRUE(monitor.IsProtectedKey(protectedKey + L"\\SubKey"));
    EXPECT_FALSE(monitor.IsProtectedKey(L"HKLM\\Software\\ShadowStrike\\SelfDefense2"));
    EXPECT_FALSE(monitor.GetProtectedKeys().empty());
    monitor.RemoveProtectedKey(L"hklm\\software\\shadowstrike\\selfdefense");
    EXPECT_FALSE(monitor.IsProtectedKey(protectedKey));

    const uint64_t alertCallbackId = monitor.RegisterAlertCallback([](const RegistryAlert&) {});
    const uint64_t eventCallbackId =
        monitor.RegisterEventCallback([](const RegistryEvent&, RegistryVerdict) {});
    const uint64_t valueCallbackId =
        monitor.RegisterValueCallback([](const RegistryEvent&, const ValueAnalysis&) {});

    EXPECT_NE(alertCallbackId, 0u);
    EXPECT_NE(eventCallbackId, 0u);
    EXPECT_NE(valueCallbackId, 0u);

    EXPECT_TRUE(monitor.UnregisterCallback(alertCallbackId));
    EXPECT_TRUE(monitor.UnregisterCallback(eventCallbackId));
    EXPECT_TRUE(monitor.UnregisterCallback(valueCallbackId));
    EXPECT_FALSE(monitor.UnregisterCallback(valueCallbackId));
    EXPECT_TRUE(monitor.GetRecentEvents().empty());
}

TEST_F(RegistryMonitorTest, AnalyzeValueAndProcessEventBoundariesStayDeterministic) {
    const ValueAnalysis boundaryBinaryAnalysis =
        monitor.AnalyzeValue(HighEntropyBytes(1024), RegistryValueType::BINARY);
    EXPECT_FALSE(boundaryBinaryAnalysis.isBinaryBlob);

    const ValueAnalysis largeBinaryAnalysis =
        monitor.AnalyzeValue(HighEntropyBytes(1025), RegistryValueType::BINARY);
    EXPECT_TRUE(largeBinaryAnalysis.isBinaryBlob);
    EXPECT_TRUE(ContainsString(largeBinaryAnalysis.riskFactors, "Large binary blob"));

    std::wstring cloakedValue = L"C:\\Temp\\svc.exe";
    cloakedValue.push_back(L'\0');
    cloakedValue += L"--shadow";
    const ValueAnalysis cloakedAnalysis =
        monitor.AnalyzeValue(WideStringToRegistryBytes(cloakedValue), RegistryValueType::SZ);
    EXPECT_TRUE(cloakedAnalysis.containsPath);
    EXPECT_FALSE(cloakedAnalysis.extractedPaths.empty());
    EXPECT_TRUE(ContainsString(cloakedAnalysis.riskFactors, "Embedded null bytes (cloaking attempt)"));

    const ValueAnalysis plainExpandAnalysis =
        monitor.AnalyzeValue(
            WideStringToRegistryBytes(L"C:\\ProgramData\\ShadowStrike\\sensor.exe"),
            RegistryValueType::EXPAND_SZ);
    EXPECT_TRUE(plainExpandAnalysis.containsPath);
    ASSERT_EQ(plainExpandAnalysis.extractedPaths.size(), 1u);
    EXPECT_EQ(plainExpandAnalysis.extractedPaths.front(), L"C:\\ProgramData\\ShadowStrike\\sensor.exe");
    EXPECT_FALSE(ContainsString(
        plainExpandAnalysis.riskFactors,
        "Contains expandable environment variables"));

    RegistryEvent nullByteEvent;
    nullByteEvent.processId = 4;
    nullByteEvent.keyPath = L"HKLM\\Software\\ShadowStrike";
    nullByteEvent.keyPath.push_back(L'\0');
    nullByteEvent.keyPath += L"\\Hidden";
    EXPECT_EQ(monitor.ProcessEvent(nullByteEvent), RegistryVerdict::Block);

    // A BLOCKED EVENT IS RETAINED. This previously asserted the ring was empty,
    // i.e. that a blocked event is not recorded, and it had never passed.
    //
    // The product deliberately does the opposite, and says so at the
    // FinalizeGuard in RegistryMonitorImpl::ProcessEvent: "regardless of which
    // return path we take, the event is recorded into the bounded recent-events
    // ring (forensics) and the event callbacks fire. This eliminates the silent
    // loss bug where Block/Alert/SilentDrop events vanished from the UI ring."
    //
    // Retaining it is the correct behaviour and the old expectation was the
    // defect written down as a contract: a blocked registry tamper attempt is
    // precisely the event an investigator most needs, and dropping it from the
    // ring means the UI shows nothing happened while the product blocked an
    // attack. Asserting the pre-fix behaviour here would have made a future
    // reader "fix" the product back.
    {
        const auto afterBlock = monitor.GetRecentEvents();
        ASSERT_EQ(afterBlock.size(), 1u)
            << "a blocked event must stay in the forensic ring";
        EXPECT_EQ(afterBlock.front().keyPath, nullByteEvent.keyPath);
    }

    RegistryEvent firstAllowed;
    firstAllowed.processId = 10;
    firstAllowed.keyPath = L"HKCU\\Software\\ShadowStrike\\One";
    firstAllowed.operation = RegistryOp::QueryValue;
    EXPECT_EQ(monitor.ProcessEvent(firstAllowed), RegistryVerdict::Allow);

    RegistryEvent secondAllowed;
    secondAllowed.processId = 11;
    secondAllowed.keyPath = L"HKCU\\Software\\ShadowStrike\\Two";
    secondAllowed.operation = RegistryOp::QueryValue;
    EXPECT_EQ(monitor.ProcessEvent(secondAllowed), RegistryVerdict::Allow);

    auto recentEvents = monitor.GetRecentEvents(1);
    ASSERT_EQ(recentEvents.size(), 1u);
    EXPECT_EQ(recentEvents.front().keyPath, secondAllowed.keyPath);

    monitor.AddProtectedKey(L"HKLM\\Software\\ShadowStrike");
    EXPECT_TRUE(monitor.IsProtectedKey(L"HKLM\\Software\\ShadowStrike\\Config"));
    EXPECT_FALSE(monitor.IsProtectedKey(L"HKLM\\Software\\ShadowStrike2"));

    RegistryEvent protectedEvent;
    protectedEvent.processId = 12;
    protectedEvent.processName = "tamper.exe";
    protectedEvent.keyPath = L"HKLM\\Software\\ShadowStrike\\Config";
    protectedEvent.operation = RegistryOp::SetValue;
    EXPECT_EQ(monitor.ProcessEvent(protectedEvent), RegistryVerdict::Block);

    recentEvents = monitor.GetRecentEvents(10);

    // All four processed events are retained, newest first: the protected-key
    // Block, the two Allows, then the null-byte Block. This asserted 2 before,
    // counting only the allowed events, which is the same pre-fix assumption
    // corrected above.
    //
    // The ordering is asserted at BOTH ends rather than just the front, because
    // GetRecentEvents walks the deque in reverse and an off-by-one there would
    // still satisfy a front-only check.
    ASSERT_EQ(recentEvents.size(), 4u);
    EXPECT_EQ(recentEvents.front().keyPath, protectedEvent.keyPath)
        << "newest event must come first";
    EXPECT_EQ(recentEvents.back().keyPath, nullByteEvent.keyPath)
        << "oldest retained event must come last";
    EXPECT_EQ(recentEvents[1].keyPath, secondAllowed.keyPath);
    EXPECT_EQ(recentEvents[2].keyPath, firstAllowed.keyPath);
}

TEST_F(RegistryMonitorTest, RulePriorityAndProtectedKeyBoundariesRemainDeterministic) {
    ProtectedKey exactOnly;
    exactOnly.keyPath = L"HKLM\\Software\\ShadowStrike\\ExactOnly";
    exactOnly.includeSubkeys = false;
    monitor.AddProtectedKey(exactOnly);

    EXPECT_TRUE(monitor.IsProtectedKey(exactOnly.keyPath));
    EXPECT_FALSE(monitor.IsProtectedKey(exactOnly.keyPath + L"\\Child"));

    RegistryRule silentDropRule;
    silentDropRule.name = "Silent drop fallback";
    silentDropRule.keyPathPattern = L"HKLM\\Software\\ShadowStrike\\Policies\\*";
    silentDropRule.action = RuleAction::Block;
    silentDropRule.verdict = RegistryVerdict::SilentDrop;
    silentDropRule.priority = 10;

    RegistryRule highPriorityBlockRule;
    highPriorityBlockRule.name = "High priority block";
    highPriorityBlockRule.keyPathPattern = L"HKLM\\Software\\ShadowStrike\\Policies\\*";
    highPriorityBlockRule.action = RuleAction::Block;
    highPriorityBlockRule.verdict = RegistryVerdict::Block;
    highPriorityBlockRule.priority = 100;

    RegistryRule expiredRule;
    expiredRule.name = "Expired rule";
    expiredRule.keyPathPattern = L"HKLM\\Software\\ShadowStrike\\Expired\\*";
    expiredRule.action = RuleAction::Block;
    expiredRule.verdict = RegistryVerdict::Block;
    expiredRule.priority = 500;
    expiredRule.isPermanent = false;
    expiredRule.expiresAt = std::chrono::system_clock::now() - std::chrono::seconds(1);

    RegistryRule expiredFallbackRule;
    expiredFallbackRule.name = "Expired fallback";
    expiredFallbackRule.keyPathPattern = L"HKLM\\Software\\ShadowStrike\\Expired\\*";
    expiredFallbackRule.action = RuleAction::Block;
    expiredFallbackRule.verdict = RegistryVerdict::SilentDrop;
    expiredFallbackRule.priority = 50;

    const uint64_t silentDropRuleId = monitor.AddRule(silentDropRule);
    const uint64_t highPriorityBlockRuleId = monitor.AddRule(highPriorityBlockRule);
    EXPECT_NE(silentDropRuleId, 0u);
    EXPECT_NE(highPriorityBlockRuleId, 0u);
    EXPECT_NE(silentDropRuleId, highPriorityBlockRuleId);
    EXPECT_NE(monitor.AddRule(expiredRule), 0u);
    EXPECT_NE(monitor.AddRule(expiredFallbackRule), 0u);

    RegistryEvent policyEvent;
    policyEvent.processId = 42;
    policyEvent.keyPath = L"HKLM\\Software\\ShadowStrike\\Policies\\DeviceControl";
    policyEvent.operation = RegistryOp::SetValue;
    EXPECT_EQ(monitor.ProcessEvent(policyEvent), RegistryVerdict::Block);

    EXPECT_TRUE(monitor.SetRuleEnabled(highPriorityBlockRuleId, false));
    EXPECT_EQ(monitor.ProcessEvent(policyEvent), RegistryVerdict::SilentDrop);

    RegistryEvent expiredEvent;
    expiredEvent.processId = 43;
    expiredEvent.keyPath = L"HKLM\\Software\\ShadowStrike\\Expired\\Test";
    expiredEvent.operation = RegistryOp::SetValue;
    EXPECT_EQ(monitor.ProcessEvent(expiredEvent), RegistryVerdict::SilentDrop);

    RegistryEvent overlongEvent;
    overlongEvent.processId = 44;
    overlongEvent.operation = RegistryOp::SetValue;
    overlongEvent.keyPath =
        L"HKLM\\Software\\ShadowStrike\\" +
        std::wstring(RegistryMonitorConstants::MAX_KEY_PATH_LENGTH, L'A');
    const auto recentCountBefore = monitor.GetRecentEvents(32).size();
    EXPECT_EQ(monitor.ProcessEvent(overlongEvent), RegistryVerdict::Block);

    // A REJECTED EVENT IS ALSO RETAINED, for the same forensic reason as the
    // blocked events above. This asserted the count was UNCHANGED, i.e. that an
    // overlong key path is silently dropped from the ring, and had never passed.
    // An attacker probing with absurd key names is exactly what should be
    // visible.
    const auto afterOverlong = monitor.GetRecentEvents(32);
    ASSERT_EQ(afterOverlong.size(), recentCountBefore + 1u)
        << "a rejected overlong event must still be recorded for forensics";

    // And retention must BOUND it. keyPath is attacker-controlled up to
    // MAX_KEY_PATH_LENGTH (16384 wchars), and the ring holds 1000 events, so an
    // uncapped path lets a process fill roughly 32 MB of service memory by
    // asking for long key names in a loop. TruncateEventForRetention caps the
    // string fields; this asserts the retained copy is shorter than what was
    // submitted, which is what makes the retention above safe to keep.
    EXPECT_LT(afterOverlong.front().keyPath.size(), overlongEvent.keyPath.size())
        << "an overlong key path must be truncated before it is retained";
    EXPECT_FALSE(afterOverlong.front().keyPath.empty())
        << "truncation must keep enough of the path to identify the target";
}

// ============================================================================
// LIFECYCLE HONESTY
// ============================================================================
//
// These tests exist because m_running used to be assigned true UNCONDITIONALLY,
// after the connect attempt and regardless of its outcome. Start() therefore
// reported success even when the module had no way to receive a single event.
//
// That is not cosmetic. THREE detectors gate on these two accessors before
// wiring themselves up - RegistryAnalyzer::DetectDKOMImpl on IsKernelConnected(),
// StartupAnalyzer's persistence-key (T1547) wiring and BootTimeAnalyzer's BCD
// wiring on IsRunning(). A false "running" makes all three believe they are
// watching a live feed while receiving nothing, which is strictly worse than
// refusing to start, because a refusal is visible and silence is not.

TEST_F(RegistryMonitorTest, StartRefusesWhenThereIsNoWayToReceiveEvents) {
    auto cfg = RegistryMonitorConfig::CreateDefault();
    cfg.useKernelCallback = false;  // the ONLY event source this module has

    ASSERT_TRUE(monitor.Initialize(cfg));

    // This module contains no user-mode registry monitoring whatsoever - no
    // RegNotifyChangeKeyValue, no RegOpenKeyEx, no polling thread anywhere in
    // its ~2,600 lines - so with the kernel feed disabled it cannot deliver any
    // event at all. The old code logged "running in user-mode only" here, which
    // described a mode that has never existed.
    EXPECT_FALSE(monitor.Start())
        << "Start() must refuse when no event source is available";
    EXPECT_FALSE(monitor.IsRunning())
        << "IsRunning() must never report a monitor that cannot deliver events";
    EXPECT_FALSE(monitor.IsKernelConnected())
        << "IsKernelConnected() must not claim a feed that was never subscribed";
}

TEST_F(RegistryMonitorTest, AnInitializedButUnstartedMonitorReportsNeitherRunningNorConnected) {
    ASSERT_TRUE(monitor.Initialize(RegistryMonitorConfig::CreateDefault()));

    EXPECT_FALSE(monitor.IsRunning())
        << "Initialize() alone must not imply a running monitor";
    EXPECT_FALSE(monitor.IsKernelConnected())
        << "Initialize() alone must not imply a subscribed kernel feed";
}

TEST_F(RegistryMonitorTest, EventCallbacksRegisterOnAStoppedMonitorSoWiringIsOrderIndependent) {
    // The three consumers above used to bail out with "deferring wiring" when
    // the monitor was not yet running, and nothing ever retried, so their
    // callbacks were never registered on any run in the product's history.
    //
    // Removing those gates is only correct if registration genuinely does not
    // require a started monitor. This test pins that property, so a future
    // change that makes RegisterEventCallback depend on m_running fails here
    // rather than silently restoring three permanently-deferred detectors.
    ASSERT_TRUE(monitor.Initialize(RegistryMonitorConfig::CreateDefault()));
    ASSERT_FALSE(monitor.IsRunning());

    bool invoked = false;
    const uint64_t id = monitor.RegisterEventCallback(
        [&invoked](const RegistryEvent&, RegistryVerdict) { invoked = true; });

    EXPECT_NE(id, 0u)
        << "RegisterEventCallback must succeed on a stopped monitor";
    EXPECT_FALSE(invoked)
        << "registration alone must not invoke the callback";
    EXPECT_TRUE(monitor.UnregisterCallback(id))
        << "a callback registered while stopped must also be removable";
}

// ============================================================================
// DEFENDER VALUE CLASSIFICATION (task 374)
// ============================================================================
//
// A write to a Windows Defender key raises DEFENDER_DISABLE (Critical) only
// when it leaves a protecting value off, adds an exclusion, or deletes
// Defender state. It used to alert on any write of a protecting value, so
// restoring real-time protection raised the same alert as disabling it.
//
// The kernel feed carries the data being written and never the value it
// replaces, so a write is judged by the state it leaves, with an unknown old
// value taken to be protective: a write that keeps the protection on stays
// quiet, and a write that leaves it off alerts even when it repeats an earlier
// disable.

namespace {

constexpr std::wstring_view kDefenderKey =
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows Defender";
constexpr std::wstring_view kDefenderPolicyKey =
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender";

// One REG_DWORD write to a value under a subkey of either Defender root.
struct DefenderDwordWrite {
    std::wstring_view subkey;
    std::wstring_view valueName;
    uint32_t data;
};

[[nodiscard]] std::vector<uint8_t> DwordBytes(uint32_t value) {
    return {static_cast<uint8_t>(value), static_cast<uint8_t>(value >> 8),
            static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 24)};
}

[[nodiscard]] RegistryEvent DefenderEvent(std::wstring_view root, std::wstring_view subkey,
                                          std::wstring_view valueName, RegistryValueType type,
                                          std::vector<uint8_t> data) {
    RegistryEvent event;
    event.processId = ::GetCurrentProcessId();  // the alert path opens the writer's token
    event.operation = RegistryOp::SetValue;
    event.keyPath = std::wstring(root) + std::wstring(subkey);
    event.valueName = std::wstring(valueName);
    event.valueType = type;
    event.data = std::move(data);
    return event;
}

[[nodiscard]] RegistryEvent DefenderEvent(std::wstring_view root, const DefenderDwordWrite& write) {
    return DefenderEvent(root, write.subkey, write.valueName, RegistryValueType::DWORD,
                         DwordBytes(write.data));
}

[[nodiscard]] ::testing::Message Describe(const RegistryEvent& event) {
    ::testing::Message message;
    message << event.keyPath << L" : " << event.valueName
            << " op=" << static_cast<int>(event.operation)
            << " type=" << static_cast<uint32_t>(event.valueType)
            << " bytes=" << event.data.size();
    if (event.data.size() == 4) {
        message << " dword=" << (static_cast<uint32_t>(event.data[0]) |
                                 static_cast<uint32_t>(event.data[1]) << 8 |
                                 static_cast<uint32_t>(event.data[2]) << 16 |
                                 static_cast<uint32_t>(event.data[3]) << 24);
    }
    return message;
}

}  // namespace

class RegistryMonitorDefenderValueTest : public RegistryMonitorTest {
protected:
    struct RaisedAlert {
        RegistryThreatType threat;
        RiskLevel risk;
    };

    void SetUp() override {
        RegistryMonitorTest::SetUp();
        ASSERT_TRUE(monitor.Initialize(RegistryMonitorConfig::CreateDefault()));
        ASSERT_NE(monitor.RegisterAlertCallback([this](const RegistryAlert& alert) {
            raised.push_back({alert.threatType, alert.risk});
        }), 0u);
    }

    // A Defender disable: one Critical DEFENDER_DISABLE alert and a Block vote.
    void ExpectDisable(const RegistryEvent& event) {
        SCOPED_TRACE(Describe(event));
        raised.clear();
        EXPECT_EQ(monitor.ProcessEvent(event), RegistryVerdict::Block);
        ASSERT_EQ(raised.size(), 1u);
        EXPECT_EQ(raised.front().threat, RegistryThreatType::DEFENDER_DISABLE);
        EXPECT_EQ(raised.front().risk, RiskLevel::Critical);
    }

    // Not a threat: no alert and an Allow vote.
    void ExpectQuiet(const RegistryEvent& event) {
        SCOPED_TRACE(Describe(event));
        raised.clear();
        EXPECT_EQ(monitor.ProcessEvent(event), RegistryVerdict::Allow);
        EXPECT_TRUE(raised.empty());
    }

    std::vector<RaisedAlert> raised;
};

TEST_F(RegistryMonitorDefenderValueTest, EveryProtectingValueTurnedOffStillRaisesDefenderDisable) {
    // All 17 protecting values, each with the numbers that leave its
    // protection off, under both roots: every write here alerted before.
    static constexpr DefenderDwordWrite kTurnedOff[] = {
        {L"", L"DisableAntiSpyware", 1},
        {L"", L"DISABLEANTISPYWARE", 1},
        {L"", L"DisableAntiVirus", 1},
        {L"", L"DisableRoutinelyTakingAction", 1},
        {L"", L"ServiceKeepAlive", 0},
        {L"", L"PUAProtection", 0},
        {L"", L"PUAProtection", 2},  // audit mode: detects, no longer blocks
        {L"\\Features", L"TamperProtection", 4},
        {L"\\Features", L"TamperProtection", 0},
        {L"\\Real-Time Protection", L"DisableRealtimeMonitoring", 1},
        {L"\\Real-Time Protection", L"DisableRealtimeMonitoring", 0xFFFFFFFFu},
        {L"\\Real-Time Protection", L"DisableBehaviorMonitoring", 1},
        {L"\\Real-Time Protection", L"DisableOnAccessProtection", 1},
        {L"\\Real-Time Protection", L"DisableIOAVProtection", 1},
        {L"\\Real-Time Protection", L"DisableScriptScanning", 1},
        {L"\\Real-Time Protection", L"DisableScanOnRealtimeEnable", 1},
        {L"\\Real-Time Protection", L"DisableIntrusionPreventionSystem", 1},
        {L"\\Spynet", L"DisableBlockAtFirstSeen", 1},
        {L"\\Spynet", L"SpynetReporting", 0},
        {L"\\Spynet", L"SubmitSamplesConsent", 0},  // always prompt: no block at first sight
        {L"\\Spynet", L"SubmitSamplesConsent", 2},  // never send
        {L"\\Reporting", L"DisableEnhancedNotifications", 1},
    };
    for (const std::wstring_view root : {kDefenderPolicyKey, kDefenderKey}) {
        for (const auto& write : kTurnedOff) {
            ExpectDisable(DefenderEvent(root, write));
        }
    }
}

TEST_F(RegistryMonitorDefenderValueTest, AWriteThatKeepsAProtectionOnNoLongerAlerts) {
    // Restoring a protection, or rewriting one that is on, cannot turn it off.
    // The first four are the writes SystemSettingsMonitor::RestoreDefenderDefaults
    // makes under the policy root to put Defender back on.
    static constexpr DefenderDwordWrite kKeptOn[] = {
        {L"", L"DisableAntiSpyware", 0},
        {L"\\Real-Time Protection", L"DisableRealtimeMonitoring", 0},
        {L"\\Real-Time Protection", L"DisableBehaviorMonitoring", 0},
        {L"\\Real-Time Protection", L"DisableIOAVProtection", 0},
        {L"", L"DisableAntiVirus", 0},
        {L"", L"DisableRoutinelyTakingAction", 0},
        {L"", L"ServiceKeepAlive", 1},
        {L"", L"PUAProtection", 1},
        {L"\\Features", L"TamperProtection", 5},
        {L"\\Real-Time Protection", L"DisableOnAccessProtection", 0},
        {L"\\Real-Time Protection", L"DisableScriptScanning", 0},
        {L"\\Real-Time Protection", L"DisableScanOnRealtimeEnable", 0},
        {L"\\Real-Time Protection", L"DisableIntrusionPreventionSystem", 0},
        {L"\\Spynet", L"DisableBlockAtFirstSeen", 0},
        {L"\\Spynet", L"SpynetReporting", 1},
        {L"\\Spynet", L"SpynetReporting", 2},
        {L"\\Spynet", L"SubmitSamplesConsent", 1},
        {L"\\Spynet", L"SubmitSamplesConsent", 3},
        {L"\\Reporting", L"DisableEnhancedNotifications", 0},
    };
    for (const std::wstring_view root : {kDefenderPolicyKey, kDefenderKey}) {
        for (const auto& write : kKeptOn) {
            ExpectQuiet(DefenderEvent(root, write));
        }
    }
}

TEST_F(RegistryMonitorDefenderValueTest, AWriteIsJudgedByTheStateItLeavesNotByWhatCameBefore) {
    // The value a write replaces is never known on the kernel path, so it is
    // taken to be protective: repeating a disable alerts every time, and
    // restoring the protection, or rewriting it while it is on, never does.
    const RegistryEvent off = DefenderEvent(
        kDefenderPolicyKey, {L"\\Real-Time Protection", L"DisableRealtimeMonitoring", 1});
    const RegistryEvent on = DefenderEvent(
        kDefenderPolicyKey, {L"\\Real-Time Protection", L"DisableRealtimeMonitoring", 0});
    ExpectDisable(off);
    ExpectDisable(off);
    ExpectQuiet(on);
    ExpectQuiet(on);
    ExpectDisable(off);
}

TEST_F(RegistryMonitorDefenderValueTest, AWriteIsJudgedByItsDataWhateverOperationCodeItCarries) {
    // The driver's RegOpSetValue is 5 (SHADOWSTRIKE_REG_OPERATION in
    // RegistryCallback.h) and OnKernelRegistryNotification casts it unchanged,
    // so every Defender write on the live path arrives as RegistryOp value 5
    // (CloseKey in this enum), not as RegistryOp::SetValue. Only a deletion is
    // judged by its operation.
    for (const RegistryOp op : {RegistryOp::SetValue, static_cast<RegistryOp>(5)}) {
        RegistryEvent off = DefenderEvent(kDefenderPolicyKey, {L"", L"DisableAntiSpyware", 1});
        off.operation = op;
        ExpectDisable(off);

        RegistryEvent on = DefenderEvent(kDefenderPolicyKey, {L"", L"DisableAntiSpyware", 0});
        on.operation = op;
        ExpectQuiet(on);
    }
}

TEST_F(RegistryMonitorDefenderValueTest, DataThatIsNotAFourByteDwordCountsAsTurningTheProtectionOff) {
    // Zero in any other shape, or data the driver could not capture (ScanBridge
    // sends it empty when the copy faults), cannot be shown to keep real-time
    // protection on.
    struct Shape {
        RegistryValueType type;
        std::vector<uint8_t> data;
    };
    const Shape shapes[] = {
        {RegistryValueType::SZ, WideStringToRegistryBytes(L"0")},
        {RegistryValueType::BINARY, std::vector<uint8_t>(4, 0)},
        {RegistryValueType::QWORD, std::vector<uint8_t>(8, 0)},
        {RegistryValueType::DWORD, std::vector<uint8_t>(8, 0)},
        {RegistryValueType::DWORD, std::vector<uint8_t>(2, 0)},
        {RegistryValueType::DWORD, {}},
    };
    for (const auto& shape : shapes) {
        ExpectDisable(DefenderEvent(kDefenderPolicyKey, L"\\Real-Time Protection",
                                    L"DisableRealtimeMonitoring", shape.type, shape.data));
    }
}

TEST_F(RegistryMonitorDefenderValueTest, AnExclusionWriteStillAlertsWhateverItsData) {
    // The value name in an exclusion list is the excluded item, so every
    // write there opens a hole; whether the entry already existed is its old
    // value, which the kernel feed does not carry.
    for (const std::wstring_view root : {kDefenderPolicyKey, kDefenderKey}) {
        for (const std::wstring_view subkey :
             {L"\\Exclusions\\Paths", L"\\Exclusions\\Extensions", L"\\Exclusions\\Processes"}) {
            ExpectDisable(DefenderEvent(root, subkey, L"C:\\ss-probe", RegistryValueType::DWORD,
                                        DwordBytes(0)));
            ExpectDisable(DefenderEvent(root, subkey, L"C:\\ss-probe", RegistryValueType::SZ,
                                        WideStringToRegistryBytes(L"0")));
        }
    }
}

TEST_F(RegistryMonitorDefenderValueTest, ADeletionUnderADefenderKeyStillAlerts) {
    // What a deleted value falls back to depends on policy precedence and
    // defaults the event does not carry, and removing definitions is itself an
    // evasion, so a deletion stays a disable whatever it removes.
    RegistryEvent policy =
        DefenderEvent(kDefenderPolicyKey, L"", L"DisableAntiSpyware", RegistryValueType::NONE, {});
    policy.operation = RegistryOp::DeleteValue;
    ExpectDisable(policy);

    RegistryEvent definition = DefenderEvent(kDefenderKey, L"\\Signature Updates",
                                             L"AVSignatureVersion", RegistryValueType::NONE, {});
    definition.operation = RegistryOp::DeleteValue;
    ExpectDisable(definition);

    RegistryEvent updates =
        DefenderEvent(kDefenderKey, L"\\Signature Updates", L"", RegistryValueType::NONE, {});
    updates.operation = RegistryOp::DeleteKey;
    ExpectDisable(updates);
}

TEST_F(RegistryMonitorDefenderValueTest, DefendersOwnOperationalStateStaysQuiet) {
    // The 1.0.125 field alert was MsMpEng writing Signature Updates. These are
    // not protecting values, so their data is never a disable.
    ExpectQuiet(DefenderEvent(kDefenderKey, L"\\Signature Updates", L"AVSignatureVersion",
                              RegistryValueType::SZ, WideStringToRegistryBytes(L"1.421.1234.0")));
    ExpectQuiet(
        DefenderEvent(kDefenderKey, {L"\\Signature Updates", L"SignatureUpdatePending", 1}));
}

}  // namespace ShadowStrike::Core::Registry::Test
