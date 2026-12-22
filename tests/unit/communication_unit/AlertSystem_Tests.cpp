#include "../../../src/pch.h"

#include <gtest/gtest.h>

#include "../../../src/PhantomCore/Communication/AlertSystem.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>

namespace Alerting = ShadowStrike::Communication;

namespace {

using SystemClock = std::chrono::system_clock;
using namespace std::chrono_literals;

SystemClock::time_point FixedTime() {
    return SystemClock::from_time_t(1'700'000'000);
}

} // namespace

/*
 * ============================================================================
 * ShadowStrike AlertSystem - ENTERPRISE-GRADE UNIT TESTS
 * ============================================================================
 *
 * Coverage focus:
 * - Channel/config validation
 * - Escalation and suppression DTO serialization
 * - Expiry logic and statistics snapshots
 * - Shutdown while the worker is busy, and a start after Shutdown (task 442)
 *
 * ============================================================================
 */

TEST(AlertSystemTest, DeliveryConfigurationsValidateRequiredFieldsAndReasonableLimits) {
    Alerting::SMTPConfiguration smtp{};
    smtp.server = "smtp.shadowstrike.test";
    smtp.port = 587;
    smtp.fromAddress = "alerts@shadowstrike.test";
    EXPECT_TRUE(smtp.IsValid());

    smtp.server.clear();
    EXPECT_FALSE(smtp.IsValid());

    smtp.server = "smtp.shadowstrike.test";
    smtp.port = 0;
    EXPECT_FALSE(smtp.IsValid());

    Alerting::WebhookConfiguration webhook{};
    webhook.webhookId = "teams-prod";
    webhook.url = "https://hooks.shadowstrike.test/alerts";
    EXPECT_TRUE(webhook.IsValid());

    webhook.url.assign(2047, 'a');
    EXPECT_TRUE(webhook.IsValid());

    webhook.url.assign(2048, 'a');
    EXPECT_FALSE(webhook.IsValid());
}

TEST(AlertSystemTest, SuppressionRuleExpiryCoversPermanentDerivedAndExplicitEndTimes) {
    Alerting::SuppressionRule permanent{};
    permanent.duration = std::chrono::minutes{0};
    permanent.startTime = FixedTime() - 24h;
    EXPECT_FALSE(permanent.IsExpired());

    Alerting::SuppressionRule derived{};
    derived.duration = 10min;
    derived.startTime = SystemClock::now() - 30min;
    EXPECT_TRUE(derived.IsExpired());

    Alerting::SuppressionRule explicitEnd{};
    explicitEnd.duration = 10min;
    explicitEnd.startTime = SystemClock::now();
    explicitEnd.endTime = SystemClock::now() + 5min;
    EXPECT_FALSE(explicitEnd.IsExpired());

    explicitEnd.endTime = SystemClock::now() - 1min;
    EXPECT_TRUE(explicitEnd.IsExpired());
}

TEST(AlertSystemTest, AlertConfigurationRejectsUnsafeRateLimitAndRetrySettings) {
    Alerting::AlertConfiguration config{};
    EXPECT_TRUE(config.IsValid());

    config.rateLimitPerMinute = 0;
    EXPECT_FALSE(config.IsValid());

    config = {};
    config.maxRetryAttempts = 10;
    EXPECT_TRUE(config.IsValid());

    config = {};
    config.maxRetryAttempts = 11;
    EXPECT_FALSE(config.IsValid());
}

TEST(AlertSystemTest, AlertModelsSerializeEscalationDeliveryAndCorrelationData) {
    Alerting::AlertRecipient recipient{};
    recipient.recipientId = "secops-1";
    recipient.name = "SecOps Primary";
    recipient.email = "secops@shadowstrike.test";
    recipient.level = Alerting::EscalationLevel::Level2;
    recipient.enabled = true;
    const std::string recipientJson = recipient.ToJson();
    EXPECT_NE(recipientJson.find("\"recipientId\":\"secops-1\""), std::string::npos);
    EXPECT_NE(recipientJson.find("\"enabled\":true"), std::string::npos);

    Alerting::Alert alert{};
    alert.alertId = "alert-1";
    alert.severity = Alerting::AlertSeverity::Critical;
    alert.type = Alerting::AlertType::ThreatDetection;
    alert.subject = "Threat blocked";
    alert.details = "Malware execution prevented";
    alert.source = "BehaviorBlocker";
    alert.hostname = "endpoint-01";
    alert.status = Alerting::AlertStatus::Sent;
    alert.escalationLevel = Alerting::EscalationLevel::Level3;
    alert.createdTime = FixedTime();
    alert.retryCount = 1;
    alert.correlationId = "corr-42";
    alert.metadata = "{\"ioc\":\"hash\"}";
    alert.errorMessage = "smtp timeout";
    const std::string alertJson = alert.ToJson();
    EXPECT_NE(alertJson.find("\"alertId\":\"alert-1\""), std::string::npos);
    EXPECT_NE(alertJson.find("\"correlationId\":\"corr-42\""), std::string::npos);
    EXPECT_NE(alertJson.find("\"errorMessage\":\"smtp timeout\""), std::string::npos);

    Alerting::EscalationRule escalation{};
    escalation.ruleId = "esc-1";
    escalation.name = "Critical auto escalation";
    escalation.minSeverity = Alerting::AlertSeverity::High;
    escalation.timeoutMinutes = 5;
    escalation.enabled = true;
    const std::string escalationJson = escalation.ToJson();
    EXPECT_NE(escalationJson.find("\"timeoutMinutes\":5"), std::string::npos);

    Alerting::SuppressionRule suppression{};
    suppression.ruleId = "sup-1";
    suppression.name = "Maintenance";
    suppression.duration = 60min;
    suppression.reason = "Patch window";
    suppression.active = true;
    const std::string suppressionJson = suppression.ToJson();
    EXPECT_NE(suppressionJson.find("\"reason\":\"Patch window\""), std::string::npos);

    Alerting::DeliveryResult delivery{};
    delivery.alertId = "alert-1";
    delivery.channel = Alerting::DeliveryChannel::Webhook;
    delivery.success = true;
    delivery.responseCode = 200;
    delivery.responseMessage = "Accepted";
    delivery.durationMs = 87;
    const std::string deliveryJson = delivery.ToJson();
    EXPECT_NE(deliveryJson.find("\"responseCode\":200"), std::string::npos);
    EXPECT_NE(deliveryJson.find("\"responseMessage\":\"Accepted\""), std::string::npos);
}

TEST(AlertSystemTest, AlertStatisticsResetProducesDeterministicSnapshotAndJson) {
    Alerting::AlertStatistics stats{};
    stats.totalAlerts.store(10, std::memory_order_relaxed);
    stats.alertsSent.store(8, std::memory_order_relaxed);
    stats.alertsFailed.store(1, std::memory_order_relaxed);
    stats.alertsSuppressed.store(2, std::memory_order_relaxed);
    stats.alertsAcknowledged.store(3, std::memory_order_relaxed);
    stats.alertsEscalated.store(4, std::memory_order_relaxed);
    stats.emailsSent.store(5, std::memory_order_relaxed);
    stats.webhooksSent.store(6, std::memory_order_relaxed);
    stats.smsSent.store(7, std::memory_order_relaxed);
    stats.rateLimitHits.store(9, std::memory_order_relaxed);
    stats.bySeverity[1].store(11, std::memory_order_relaxed);
    stats.byChannel[2].store(12, std::memory_order_relaxed);

    Alerting::AlertStatisticsSnapshot snapshot = stats.TakeSnapshot();
    EXPECT_EQ(snapshot.totalAlerts, 10u);
    EXPECT_EQ(snapshot.rateLimitHits, 9u);
    EXPECT_EQ(snapshot.bySeverity[1], 11u);
    EXPECT_EQ(snapshot.byChannel[2], 12u);
    EXPECT_NE(snapshot.ToJson().find("\"webhooksSent\":6"), std::string::npos);

    stats.Reset();
    snapshot = stats.TakeSnapshot();
    EXPECT_EQ(snapshot.totalAlerts, 0u);
    EXPECT_EQ(snapshot.alertsSent, 0u);
    EXPECT_EQ(snapshot.byChannel[2], 0u);
}

namespace {

// Shutdown is measured on the process-wide instance, which sibling suites may already
// have initialized and expect to stay usable. The fixture stops whatever it finds, runs
// each test on a configuration whose only channel is local, and afterwards starts the
// instance again with the configuration it found.
class AlertSystemShutdownTest : public ::testing::Test {
protected:
    void SetUp() override {
        auto& alerts = Alerting::AlertSystem::Instance();
        if (alerts.IsInitialized()) {
            m_previous = alerts.GetConfiguration();
            alerts.Shutdown();
        }
    }

    void TearDown() override {
        auto& alerts = Alerting::AlertSystem::Instance();
        alerts.Shutdown();
        alerts.RegisterDeliveryCallback({});
        if (m_previous) {
            EXPECT_TRUE(alerts.Initialize(*m_previous));
        }
    }

    // Desktop delivery writes a log line and always succeeds; nothing leaves the host.
    static Alerting::AlertConfiguration LocalConfiguration() {
        Alerting::AlertConfiguration config{};
        config.defaultChannels = Alerting::DeliveryChannel::Desktop;
        config.enableDeduplication = false;
        config.retryFailed = false;
        return config;
    }

    std::optional<Alerting::AlertConfiguration> m_previous;
};

// Shared with the delivery callback by value, so a late call cannot reach a test's locals.
struct DeliveryProbe {
    std::promise<void> entered;
    std::atomic<bool> enteredOnce{false};
    std::atomic<bool> finished{false};
};

} // namespace

// Task 442: the 1.0.125 service stop stalled in AlertSystem::Shutdown. The escalation
// thread slept 30 s at a time with sleep_for, which nothing can interrupt, and Shutdown
// joined it. With the worker busy in a delivery, Shutdown must wait for that delivery
// and for nothing else.
TEST_F(AlertSystemShutdownTest, ShutdownWhileTheWorkerIsBusyReturnsWhenTheDeliveryEnds) {
    auto& alerts = Alerting::AlertSystem::Instance();
    ASSERT_TRUE(alerts.Initialize(LocalConfiguration()));

    auto probe = std::make_shared<DeliveryProbe>();
    std::future<void> entered = probe->entered.get_future();
    alerts.RegisterDeliveryCallback([probe](const Alerting::DeliveryResult&) {
        if (!probe->enteredOnce.exchange(true)) {
            probe->entered.set_value();
        }
        std::this_thread::sleep_for(300ms);  // the worker is busy
        probe->finished.store(true);
    });

    ASSERT_FALSE(alerts.RaiseAlert(Alerting::AlertSeverity::High,
                                   Alerting::AlertType::ThreatDetection,
                                   "shutdown test", "delivery in progress").empty());
    ASSERT_EQ(entered.wait_for(5s), std::future_status::ready)
        << "the worker never started the delivery";

    const auto start = std::chrono::steady_clock::now();
    alerts.Shutdown();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);

    // Shutdown joined the worker, so the delivery in progress has completed...
    EXPECT_TRUE(probe->finished.load());
    // ...and nothing else held it. The escalation interval is 30 s; 2 s allows for a
    // slow host and still fails on any wait that Shutdown cannot end.
    EXPECT_LT(elapsed.count(), 2000);
    EXPECT_FALSE(alerts.IsInitialized());
    EXPECT_EQ(alerts.GetStatus(), Alerting::ModuleStatus::Stopped);
}

// A module that was shut down starts again: Initialize succeeds and the new worker delivers.
TEST_F(AlertSystemShutdownTest, InitializeAfterShutdownStartsTheModuleAgain) {
    auto& alerts = Alerting::AlertSystem::Instance();
    ASSERT_TRUE(alerts.Initialize(LocalConfiguration()));
    alerts.Shutdown();
    ASSERT_EQ(alerts.GetStatus(), Alerting::ModuleStatus::Stopped);

    ASSERT_TRUE(alerts.Initialize(LocalConfiguration()));
    EXPECT_TRUE(alerts.IsInitialized());

    auto probe = std::make_shared<DeliveryProbe>();
    std::future<void> delivered = probe->entered.get_future();
    alerts.RegisterDeliveryCallback([probe](const Alerting::DeliveryResult&) {
        if (!probe->enteredOnce.exchange(true)) {
            probe->entered.set_value();
        }
    });

    ASSERT_FALSE(alerts.RaiseAlert(Alerting::AlertSeverity::Medium,
                                   Alerting::AlertType::Operational,
                                   "restart test", "delivered by the new worker").empty());
    EXPECT_EQ(delivered.wait_for(5s), std::future_status::ready)
        << "the restarted module delivered nothing";
}
