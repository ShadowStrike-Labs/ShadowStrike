#!/usr/bin/env python3
"""Contract: the kernel exempts Windows AppX per-user registration from the
mass-delete (data-destruction) block (task 396).

At interactive logon Windows (StateRepository / AppReadiness, running as a
Windows-signed SYSTEM service) rebuilds the machine-wide per-user AppX package
stores - which ARE the modern shell (Start, ShellExperienceHost, the WinUI
framework) - by replacing many files at once. That crosses the driver's
data-destruction threshold (PsipDetectDataDestruction). Unless the package
stores are listed as servicing roots, those deletes are blocked as
PSI_BEHAVIOR_MASS_DELETE and the shell's own packages never register, so the
desktop comes up blank.

VM-measured on 1.0.144 (2026-11-27): right after SESSION_LOGON, 36x
'KERNEL DENIED ... reason=0x2 (data destruction ...)' against
\\ProgramData\\Microsoft\\Windows\\AppReadiness\\<SID> and \\AppRepository\\...,
corroborated by Microsoft-Windows-AppModel-State 23/24 'repair of state
locations'. This is the same class as task 384 (TiWorker/CBS servicing), whose
exemption did not cover the AppX package-management roots.

The exemption must stay PRECISE: only the two machine-wide package stores, and
only behind the existing Windows Code Integrity signer gate. The per-user
profile (AppData\\Local\\Packages) must NOT be exempt, so a wiper of real user
data is still detected.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PSI = ROOT / "PhantomSensor/PhantomSensor/Callbacks/FileSystem/PreSetInfo.c"


def _strip_c_comments(s: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", s, flags=re.DOTALL)


class AppxRegistrationServicingExemptionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = _strip_c_comments(PSI.read_text(encoding="utf-8", errors="surrogateescape"))
        m = re.search(r"kServicingRoots\s*\[\s*\]\s*=\s*\{(.*?)\}", cls.src, re.DOTALL)
        assert m, "kServicingRoots array not found in PreSetInfo.c"
        cls.roots = re.findall(r'L"([^"]+)"', m.group(1))
        # The signer gate lives at the tail of PsipIsWindowsServicingDeletion;
        # 'kServicingRoots' appears only inside that function body.
        i = cls.src.index("kServicingRoots")
        cls.fn_window = cls.src[i:i + 3000]

    def test_array_is_not_vacuous(self):
        self.assertGreaterEqual(
            len(self.roots), 6,
            f"parsed too few servicing roots (guards against a vacuous pass): {self.roots}")

    def test_appx_registration_roots_present(self):
        have_repo = any("ProgramData" in r and "AppRepository" in r for r in self.roots)
        have_ready = any("ProgramData" in r and "AppReadiness" in r for r in self.roots)
        self.assertTrue(
            have_repo,
            "the machine-wide AppRepository store is missing from kServicingRoots: "
            "per-user AppX registration at logon is blocked as data destruction and "
            "the desktop comes up blank (task 396). Roots found: " + str(self.roots))
        self.assertTrue(
            have_ready,
            "the machine-wide AppReadiness store is missing from kServicingRoots "
            "(task 396). Roots found: " + str(self.roots))

    def test_per_user_package_store_is_not_exempt(self):
        # Exempting a user's own package data would blind the mass-delete detector
        # to a wiper of real user data. Only machine-wide stores belong here.
        for r in self.roots:
            self.assertNotIn(
                "AppData", r,
                f"a per-user AppData path ({r}) must not be in the servicing "
                "exemption - that would stop detecting user-data destruction")
            self.assertNotIn(
                "\\Users\\", r,
                f"a per-user profile path ({r}) must not be in the servicing exemption")

    def test_windows_signer_gate_intact(self):
        for allowed in ("ShadowSignerWindows", "ShadowSignerWinTcb", "ShadowSignerWinSystem"):
            self.assertIn(
                allowed, self.fn_window,
                f"the servicing exemption must keep the Windows-signer gate ({allowed}); "
                "a path match alone must never exempt - an attacker can create a folder "
                "but cannot make its process Windows-signed")
        self.assertIn(
            "ShadowStrikeValidateProcessSignature", self.fn_window,
            "the exemption must verify the caller's signature, not trust the path alone")
        self.assertNotIn(
            "ShadowSignerAuthenticode", self.fn_window,
            "the exemption must NOT accept a third-party Authenticode signer; it is "
            "Windows Code Integrity only")


if __name__ == "__main__":
    unittest.main(verbosity=2)
