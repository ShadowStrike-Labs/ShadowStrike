"""Host-safe contract: the telemetry opt-in toggle maps to the collector's consent
level, and its fail-safe default is OFF (no telemetry without consent).

Home/Telemetry/OptIn is persisted and surfaced in the Settings UI but had no engine
consumer. TelemetryCollector gates every RecordEventFull on the consent level
(returns early on ConsentLevel::None), so the toggle maps cleanly: opt-out -> None
(nothing collected), opt-in -> Basic (a privacy-conscious level, not Full).

Unlike the protection toggles, the fail-safe default here is OFF: a missing or
unreadable key must leave telemetry OFF (ConsentLevel::None), never silently
collect. This binds:
  (a) the persisted read defaults to false (opt-out),
  (b) opt-out maps to ConsentLevel::None and opt-in to a non-None level,
  (c) the push is guarded by HasInstance() (never constructs the collector),
  (d) the Home bridge applies / re-applies / releases the key.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class TelemetryOptInBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def _push_body(self) -> str:
        start = self.src.index("void PushTelemetryConsentToEngine()")
        end = self.src.index("\n}", start)
        return self.src[start:end]

    def test_default_is_opt_out(self) -> None:
        body = self._push_body()
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::TelemetryOptIn\),\s*false\s*\)",
            "telemetry must default to opt-out (false): a missing key must never "
            "silently enable collection")

    def test_maps_optout_to_none_and_optin_to_nonnone(self) -> None:
        body = self._push_body()
        self.assertIn("ConsentLevel::None", body,
                      "opt-out must map to ConsentLevel::None (no telemetry)")
        self.assertRegex(
            body, r"ConsentLevel::(Basic|Required|Full)",
            "opt-in must map to a non-None consent level")
        self.assertIn("SetConsentLevel", body,
                      "the push must call SetConsentLevel")

    def test_guarded_by_hasinstance(self) -> None:
        body = self._push_body()
        i_guard = body.find("HasInstance()")
        i_set = body.find("SetConsentLevel")
        self.assertGreaterEqual(i_guard, 0, "missing HasInstance() guard")
        self.assertLess(i_guard, i_set,
                        "HasInstance() must gate the SetConsentLevel call so the "
                        "bridge never constructs the collector singleton")

    def test_applied_subscribed_released(self) -> None:
        ap = self.src.index("bool ApplyProtectionPolicies()")
        rel = self.src.index("void ReleaseProtectionPolicySubscriptions()", ap)
        apply_body = self.src[ap:rel]
        self.assertIn("PushTelemetryConsentToEngine()", apply_body)
        self.assertIn("Keys::TelemetryOptIn", apply_body,
                      "a key-change subscription must re-apply on live UI changes")
        rel_body = self.src[rel: rel + 2000]
        self.assertIn("g_telemetryOptInCallbackId.exchange(0", rel_body,
                      "the telemetry subscription must be released at shutdown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
