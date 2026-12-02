"""Host-safe contract: the "Automatically quarantine threats" toggle gates only
the engine's automatic quarantine move, never detection and never manual action.

Background (task 397): Home/Protection/AutoQuarantine was persisted but inert.
Investigation this round established the real shape:
  - The scan engine's only AUTOMATIC path to a quarantine move is the deferred
    remediation gate RealTimeProtection::MayRemediateDetectedFile -> QuarantineFile.
    The on-access path reports result.action but does not move the file; the
    public QuarantineFile is a deliberate MANUAL action.
  - CryptoMiner's automatic response is terminate (terminateOnDetection), not
    quarantine; its QuarantineMiner is a manual/facade call. USB module quarantine
    is governed by the USB module's own detection-action config.
So the toggle is scoped to the engine's automatic quarantine, gated at a single
atomic (m_autoQuarantineEnabled) checked at the top of MayRemediateDetectedFile.

This binds the wiring so a future edit cannot:
  (a) default the flag OFF (a missing/corrupt key must leave auto-quarantine ON),
  (b) move the gate out of MayRemediateDetectedFile or scatter it into the
      quarantine MOVE / the manual QuarantineFile (which would gate manual
      quarantine or weaken the detection/counting that happens before this call),
  (c) make the gate do anything other than withhold remediation (return false),
  (d) stop the Home bridge from applying / re-applying / releasing the key, or
      source the value without a fail-safe-ON default.

Detection is never gated by this setting: MayRemediateDetectedFile governs only
the destructive action and runs after the detection has been counted and logged;
the kernel verdict still blocks the file on-access. The behavioural half - a
detection with the toggle off is reported but not moved to quarantine, and still
blocked - is validated on the VM.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RTP_CPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.cpp"
RTP_HPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.hpp"
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)

LOAD = "m_autoQuarantineEnabled.load("


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class AutoQuarantineEngineContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = _strip_c_comments(RTP_CPP.read_text(encoding="utf-8"))
        cls.hpp = _strip_c_comments(RTP_HPP.read_text(encoding="utf-8"))

    def _may_remediate_body(self) -> str:
        start = self.cpp.index("bool MayRemediateDetectedFile(")
        end = self.cpp.index("void HandleDeferredThreat(", start)
        return self.cpp[start:end]

    def test_flag_defaults_enabled(self) -> None:
        self.assertIn(
            "m_autoQuarantineEnabled{ true }", self.cpp,
            "auto-quarantine must default to ON so a missing/corrupt key never "
            "silently stops the engine quarantining threats")

    def test_setter_and_getter_declared(self) -> None:
        self.assertIn("void SetAutoQuarantineEnabled(bool enabled) noexcept", self.hpp)
        self.assertIn("bool IsAutoQuarantineEnabled() const noexcept", self.hpp)
        self.assertIn("RealTimeProtection::SetAutoQuarantineEnabled", self.cpp)
        self.assertIn("RealTimeProtection::IsAutoQuarantineEnabled", self.cpp)

    def test_gate_is_at_top_of_may_remediate_and_withholds(self) -> None:
        body = self._may_remediate_body()
        i_gate = body.find(LOAD)
        i_ident = body.find("DetectionIdentifiesRatherThanInfers")
        self.assertGreaterEqual(i_gate, 0, "MayRemediateDetectedFile is not gated")
        self.assertGreaterEqual(i_ident, 0, "the identification branch vanished")
        self.assertLess(
            i_gate, i_ident,
            "the auto-quarantine gate must be first so a disabled setting applies "
            "to every detection class, identified or inferred")
        # The gate must withhold (return false), not do something else. The
        # withholding return sits between the gate and the identification branch.
        i_false = body.find("return false", i_gate)
        self.assertGreaterEqual(
            i_false, 0,
            "a disabled auto-quarantine must WITHHOLD remediation (return false), "
            "leaving detection and on-access blocking intact")
        self.assertLess(
            i_false, i_ident,
            "the withholding return must belong to the auto-quarantine gate, before "
            "the identification logic")

    def test_gate_is_not_scattered_into_move_or_manual(self) -> None:
        # The flag must be read in exactly two places - the MayRemediate gate and
        # the IsAutoQuarantineEnabled getter - and written in exactly one (the
        # setter). Any other read would mean the gate leaked into the quarantine
        # move or the manual QuarantineFile path, gating manual action or the
        # detection accounting that precedes remediation.
        self.assertEqual(
            self.cpp.count(LOAD), 2,
            "expected exactly 2 reads of the flag (gate + getter); found %d - the "
            "gate must not be duplicated into the move or manual path"
            % self.cpp.count(LOAD))
        self.assertEqual(
            self.cpp.count("m_autoQuarantineEnabled.store("), 1,
            "expected exactly one writer (the setter)")

    def test_manual_quarantine_is_not_gated(self) -> None:
        # The public facade QuarantineFile must not consult the auto flag.
        start = self.cpp.index("bool RealTimeProtection::QuarantineFile(")
        body = self.cpp[start: start + 300]
        self.assertNotIn(
            "m_autoQuarantineEnabled", body,
            "manual quarantine (public QuarantineFile) must stay ungated")


class AutoQuarantineHomeBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def test_push_reads_key_fail_safe_on(self) -> None:
        start = self.src.index("void PushAutoQuarantineToEngine()")
        end = self.src.index("\n}", start)
        body = self.src[start:end]
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::AutoQuarantine\),\s*true\s*\)",
            "the persisted value must default to true (fail-safe ON)")
        self.assertIn("SetAutoQuarantineEnabled(enabled)", body,
                      "the push must forward the value to the engine")

    def test_applied_and_subscribed(self) -> None:
        start = self.src.index("bool ApplyProtectionPolicies()")
        end = self.src.index("void ReleaseProtectionPolicySubscriptions()", start)
        body = self.src[start:end]
        self.assertIn("PushAutoQuarantineToEngine()", body)
        self.assertIn("Keys::AutoQuarantine", body,
                      "a key-change subscription must re-apply on live UI changes")

    def test_subscription_released(self) -> None:
        start = self.src.index("void ReleaseProtectionPolicySubscriptions()")
        body = self.src[start: start + 1100]
        self.assertIn("g_autoQuarantineCallbackId.exchange(0", body,
                      "the auto-quarantine subscription must be released at shutdown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
