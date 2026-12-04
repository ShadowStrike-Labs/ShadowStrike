#!/usr/bin/env python3
"""Contract: the kernel keeps the Windows servicing/update roots in the
mass-delete exemption, by name (task 384 Symptom B).

Task 384 Symptom B: the driver's data-destruction/mass-delete heuristic denied
TiWorker.exe (Windows Modules Installer / CBS) its high-volume servicing deletes
under \\Windows\\servicing\\ and \\Windows\\CbsTemp\\, which BROKE WINDOWS UPDATE
(kernelDeniedAllCallbacks=32641, reason 0x2). The fix added those roots to
kServicingRoots in PsipIsWindowsServicingDeletion, behind the Windows Code
Integrity signer gate, so a Windows-signed servicing caller is allowed (counted,
still a suspect) while an unsigned mass-deleter is still blocked.

That fix was originally guarded by test_windows_update_servicing_roots_are_present,
which asserted every root by name. When task 396 added the two AppX package-store
roots, the guard was consolidated into test_appx_registration_servicing_exemption,
which pins the two AppX roots and the signer gate but only checks len(roots) >= 6
for the rest. So the Symptom-B roots (\\Windows\\servicing\\, \\Windows\\CbsTemp\\)
lost their by-name coverage: an edit could drop one and re-break Windows Update
while the count stayed >= 6, and no test would catch it. This restores that guard.

Precision (no per-user path) and the signer gate are asserted by the AppX test;
this test owns root presence for the servicing/update set.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PSI = ROOT / "PhantomSensor/PhantomSensor/Callbacks/FileSystem/PreSetInfo.c"

# The servicing/update roots the mass-delete exemption must carry, written with
# single backslashes (the C source doubles them; roots are normalised below).
# The last two are the task-384 Symptom-B roots whose loss re-breaks servicing.
REQUIRED_SERVICING_ROOTS = (
    "\\Program Files\\WindowsApps\\",
    "\\ProgramData\\USOPrivate\\",
    "\\Windows\\SoftwareDistribution\\",
    "\\Windows\\WinSxS\\",
    "\\Windows\\servicing\\",
    "\\Windows\\CbsTemp\\",
)
WINDOWS_UPDATE_ROOTS = ("\\Windows\\servicing\\", "\\Windows\\CbsTemp\\")


def _strip_c_comments(s: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", s, flags=re.DOTALL)


class WindowsServicingRootsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        src = _strip_c_comments(PSI.read_text(encoding="utf-8", errors="surrogateescape"))
        m = re.search(r"kServicingRoots\s*\[\s*\]\s*=\s*\{(.*?)\}", src, re.DOTALL)
        assert m, "kServicingRoots array not found in PreSetInfo.c"
        # Each source entry escapes backslashes (L"\\Windows\\servicing\\"); collapse
        # the doubled backslashes so the parsed roots read like real paths.
        cls.roots = [r.replace("\\\\", "\\") for r in re.findall(r'L"([^"]+)"', m.group(1))]

    def test_array_parsed_not_vacuous(self):
        self.assertGreaterEqual(
            len(self.roots), 6,
            f"parsed too few servicing roots (guards against a vacuous pass): {self.roots}")

    def test_each_required_servicing_root_present(self):
        for want in REQUIRED_SERVICING_ROOTS:
            self.assertIn(
                want, self.roots,
                f"servicing root {want!r} is missing from kServicingRoots. Dropping it "
                f"re-exposes task 384 (a Windows-signed servicing caller's high-volume "
                f"deletes under this root are blocked as data destruction). "
                f"Roots found: {self.roots}")

    def test_windows_update_roots_called_out(self):
        for want in WINDOWS_UPDATE_ROOTS:
            self.assertIn(
                want, self.roots,
                f"the Windows Update servicing root {want!r} must stay exempt (task 384 "
                f"Symptom B: its loss denied TiWorker/CBS and broke Windows Update).")


if __name__ == "__main__":
    unittest.main(verbosity=2)
