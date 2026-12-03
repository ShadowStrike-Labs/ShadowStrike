"""Host-safe contract: the "Crash reporting" toggle gates crash submission, independent
of the telemetry consent level, with the product's declared default of on.

Home/Telemetry/CrashReporting was persisted and shown in Settings but inert. Unlike
general telemetry (RecordEventFull early-returns on ConsentLevel::None), RecordCrash
enqueues directly and so bypassed the consent gate; the toggle now gives the user direct
control over crash submission. The wiring mirrors TelemetryOptIn: a Foundation-phase Home
bridge maps the key to TelemetryCollector::SetCrashReportingEnabled, and RecordCrash drops
the event when disabled.

Binds the slice:
  (a) RecordCrash early-returns (no event built, no enqueue) when crash reporting is off;
  (b) SetCrashReportingEnabled flips an atomic that defaults true (fail-safe: a missing
      value keeps the product's declared default);
  (c) the Home bridge reads Home/Telemetry/CrashReporting (default true) and applies it,
      registered on the Foundation bridge and released on shutdown.

Independence: the flag is separate from consent - a user may keep crash reporting while
opting out of general telemetry, or the reverse. It never affects detection.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TELEMETRY_CPP = ROOT / "src" / "PhantomCore" / "Communication" / "TelemetryCollector.cpp"
HOME_REG_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config" / "HomeConfigRegistration.cpp"


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class CrashReportingCollectorContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(TELEMETRY_CPP.read_text(encoding="utf-8"))

    def test_flag_defaults_true(self) -> None:
        self.assertRegex(
            self.cpp, r"std::atomic<bool>\s+m_crashReportingEnabled\s*\{\s*true\s*\}",
            "m_crashReportingEnabled must default true (fail-safe: product default)")

    def test_recordcrash_drops_event_when_disabled(self) -> None:
        start = self.cpp.index("void TelemetryCollectorImpl::RecordCrash(")
        body = self.cpp[start: start + 700]
        i_gate = body.find("m_crashReportingEnabled.load")
        i_return = body.find("return", i_gate) if i_gate >= 0 else -1
        i_enqueue = body.find("EnqueueEvent")
        self.assertGreaterEqual(i_gate, 0, "RecordCrash must consult the flag")
        self.assertGreaterEqual(i_return, 0)
        self.assertGreaterEqual(i_enqueue, 0)
        self.assertLess(i_gate, i_enqueue,
                        "the flag check must precede building/enqueuing the crash event")
        self.assertLess(i_return, i_enqueue,
                        "a disabled collector must return before EnqueueEvent")

    def test_setter_writes_the_flag(self) -> None:
        start = self.cpp.index("void TelemetryCollectorImpl::SetCrashReportingEnabled(")
        body = self.cpp[start: start + 400]
        self.assertIn("m_crashReportingEnabled", body,
                      "SetCrashReportingEnabled must write the flag")


class CrashReportingBridgeContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(HOME_REG_CPP.read_text(encoding="utf-8"))

    def test_bridge_reads_key_default_true_and_applies(self) -> None:
        start = self.cpp.index("void PushCrashReportingToEngine(")
        body = self.cpp[start: start + 700]
        self.assertRegex(
            body, r'GetValue<bool>\(\s*std::string\(\s*Keys::CrashReporting\s*\),\s*true\s*\)',
            "the bridge must read Home/Telemetry/CrashReporting with a true default")
        self.assertIn("SetCrashReportingEnabled", body,
                      "the bridge must apply the value to the collector")

    def test_bridge_applied_and_subscribed_in_apply(self) -> None:
        apply = self.cpp.index("ApplyProtectionPolicies")
        body = self.cpp[apply: apply + 6000]
        self.assertIn("PushCrashReportingToEngine()", body,
                      "ApplyProtectionPolicies must apply the crash-reporting value")
        self.assertIn("g_crashReportingCallbackId", body,
                      "ApplyProtectionPolicies must register a change subscription")

    def test_subscription_released(self) -> None:
        rel = self.cpp.index("ReleaseProtectionPolicySubscriptions")
        body = self.cpp[rel: rel + 3000]
        self.assertRegex(
            body, r"g_crashReportingCallbackId\.exchange\(\s*0",
            "ReleaseProtectionPolicySubscriptions must release the subscription")


if __name__ == "__main__":
    unittest.main(verbosity=2)
