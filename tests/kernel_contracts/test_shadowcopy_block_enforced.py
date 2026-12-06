#!/usr/bin/env python3
"""Contract: ShadowCopyProtector ENFORCES its VSS-destruction Block decision.

Task 170. ShadowCopyProtector::OnProcessCreation (the wired process-notify path)
classified a VSS destruction (T1490), returned a Block verdict, and then did
nothing: wasBlocked was hardcoded false and the telemetry reported a fixed
"classified_no_kernel_block_delivered", because the kernel-verdict transport does
not exist. It now terminates the attacking process in user mode, gated by the
confidence the method already established - a known VSS-destruction executable
(not whitelisted) running a SPECIFIC destruction command (AnalyzeCommandInternal
matched, never "list shadows") that the decision callback approved - and reports
the REAL outcome. This is the same command-specificity confidence BackupProtector
already ships a terminate on for the same event; a signature gate cannot work
because vssadmin is Microsoft-signed and the attacker drives the signed tool.

These pin that the enforcement is wired, gated, and honestly reported, so a revert
to the classify-only behaviour cannot creep back in unnoticed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/PhantomCore/RansomwareProtection/ShadowCopyProtector.cpp"


def _strip_c_comments(s: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", s, flags=re.DOTALL)


class ShadowCopyBlockEnforced(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = _strip_c_comments(SRC.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_enforcement_is_wired_and_gated(self):
        # The wired path terminates, with a reason string unique to it (the dead
        # ShouldBlock uses the bare reason), and only when killAttacker is set.
        self.assertRegex(
            self.src,
            r'TerminateAttacker\(\s*pid\s*,\s*L"VSS destruction attempt \(process creation\)"',
            "OnProcessCreation must terminate the attacker when it decides Block")
        self.assertRegex(
            self.src,
            r"terminationRequested\s*=\s*m_impl->m_config\.killAttacker",
            "the terminate must be gated by the killAttacker config, not unconditional")

    def test_outcome_is_reported_honestly(self):
        # With enforcement wired, the outcome fields must reflect the real result,
        # not the old fixed 'no block' claims.
        self.assertNotIn(
            "classified_no_kernel_block_delivered", self.src,
            "telemetry must report the real terminate outcome, not a fixed 'no block'")
        self.assertNotIn(
            "returned a Block verdict but delivered no", self.src,
            "the event detail must not assert a non-enforcement that no longer holds")
        self.assertRegex(
            self.src,
            r'data\["action"\]\s*=\s*terminated\s*\?\s*"process_terminated_usermode"',
            "telemetry must distinguish a real user-mode terminate from detect-only")


if __name__ == "__main__":
    unittest.main(verbosity=2)
