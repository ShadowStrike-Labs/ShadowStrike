"""Host-safe contract: RansomwareDetector's response-escalation callbacks are documented
honestly - as optional and unwired - because no production caller registers them.

The four response-escalation setters (SetEmergencyBackupCallback, SetEmergencySnapshotCallback,
SetLockdownCallback, SetRecoveryCallback) carried "(wired by startup to X)" doc comments that
asserted a production wiring which does not exist. The detector's primary response is
callback-independent: ExecuteResponsePipeline terminates the offending process tree via
ProcessKiller::TerminateTree, and a null callback skips the corresponding escalation.
Completing the cross-module wiring is deferred to the ransomware response-ownership work
(task 169). This is the same honesty defect class as task 128 (code claimed an action it did
not perform).

Binds:
  (a) no production .cpp (src/ or PhantomEmulator/, comments stripped) registers any of the four
      callbacks - there is no `.SetX(` / `->SetX(` call site (the `m_impl->` pImpl forwarder and
      the `::SetX` definition do not count);
  (b) RansomwareDetector.hpp no longer claims any response callback is "wired by startup";
  (c) the responder-side headers (VolumeSnapshotService, FileBackupManager) keep the honest
      "not yet wired" / "task 169" annotation rather than asserting a live integration.

TRIPWIRE: when the wiring is added under task 169, (a) and (b)/(c) will fail by design. That is
intentional - update this contract and the honesty notes together when the wiring lands.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RD_HPP = ROOT / "src" / "PhantomCore" / "RansomwareProtection" / "RansomwareDetector.hpp"
VSS_HPP = ROOT / "src" / "PhantomCore" / "RansomwareProtection" / "VolumeSnapshotService.hpp"
FBM_HPP = ROOT / "src" / "PhantomCore" / "RansomwareProtection" / "FileBackupManager.hpp"

RESPONSE_SETTERS = (
    "SetEmergencyBackupCallback",
    "SetEmergencySnapshotCallback",
    "SetLockdownCallback",
    "SetRecoveryCallback",
)

SCAN_ROOTS = ("src", "PhantomEmulator")


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


def _production_cpp_files():
    for root in SCAN_ROOTS:
        base = ROOT / root
        if not base.exists():
            continue
        for path in base.rglob("*.cpp"):
            parts = {p.lower() for p in path.parts}
            if parts & {"tests", "test", "fuzzer"}:
                continue
            name = path.name.lower()
            if "stub" in name or "harness" in name or name.endswith("_tests.cpp"):
                continue
            yield path


class RansomwareResponseCallbacksUnwired(unittest.TestCase):
    def test_no_production_registrant(self) -> None:
        # A real registrant is a member/pointer call `.SetX(` or `->SetX(`.
        # The `m_impl->SetX(` pImpl forwarder is not a registrant; `::SetX` is a
        # definition, not a call, and is not matched by the connector alternation.
        offenders = {s: [] for s in RESPONSE_SETTERS}
        for path in _production_cpp_files():
            text = _strip_c_comments(path.read_text(encoding="utf-8", errors="ignore"))
            for setter in RESPONSE_SETTERS:
                pat = re.compile(r"(m_impl->|->|\.)" + setter + r"\s*\(")
                for m in pat.finditer(text):
                    if m.group(1) == "m_impl->":
                        continue
                    offenders[setter].append(path.relative_to(ROOT).as_posix())
        found = {s: v for s, v in offenders.items() if v}
        self.assertEqual(
            found, {},
            "A production caller now registers a RansomwareDetector response callback. "
            "If this is the task-169 wiring, update this contract AND the header honesty "
            "notes together: " + repr(found))

    def test_header_does_not_claim_wired_by_startup(self) -> None:
        raw = RD_HPP.read_text(encoding="utf-8")
        self.assertNotIn(
            "wired by startup", raw,
            "RansomwareDetector.hpp must not claim a response callback is 'wired by "
            "startup' while no production caller registers it (honesty defect, cf. task 128)")

    def test_responder_headers_keep_honest_annotation(self) -> None:
        for hdr in (VSS_HPP, FBM_HPP):
            raw = hdr.read_text(encoding="utf-8")
            self.assertIn(
                "not yet wired", raw,
                f"{hdr.name} must annotate the RansomwareDetector trigger as not yet wired")
            self.assertIn(
                "task 169", raw,
                f"{hdr.name} must point the deferred wiring at task 169")


if __name__ == "__main__":
    unittest.main(verbosity=2)
