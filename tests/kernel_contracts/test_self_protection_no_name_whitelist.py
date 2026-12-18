#!/usr/bin/env python3
"""Guard: self-protection keeps no user-mode process whitelist that nothing reads (task 399).

FileProtection kept a set of process names (and PIDs) "that can modify protected files",
with Add/Remove/IsWhitelisted/GetWhitelistedProcesses. Since the FilterOperation gate
was removed (task 163) no decision read it, nothing filled it - the configuration field
was never set and the PID set never written - and a user-mode list could not have
influenced the decisions anyway: the kernel blocks file access synchronously in
PreCreate.

The trust that does decide is identity-based and lives on the active path: the service
registers itself with the driver (TamperProtection::ProtectSelf, called by
AntivirusService) and PreCreate allows a protected requestor
(ShadowStrikeIsProcessProtected). These checks pin both.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FP_CPP = ROOT / "src/PhantomCore/SelfProtection/FileProtection.cpp"
FP_HPP = ROOT / "src/PhantomCore/SelfProtection/FileProtection.hpp"
RP_CPP = ROOT / "src/PhantomCore/SelfProtection/RegistryProtection.cpp"
RP_HPP = ROOT / "src/PhantomCore/SelfProtection/RegistryProtection.hpp"
PROCESS_PROTECTION = ROOT / "src/PhantomCore/SelfProtection/ProcessProtection.cpp"
REGISTRY_CALLBACK = ROOT / "PhantomSensor/PhantomSensor/Callbacks/Registry/RegistryCallback.c"
SERVICE = ROOT / "src/PhantomCore/Service/AntivirusService.cpp"
PRECREATE = ROOT / "PhantomSensor/PhantomSensor/Callbacks/FileSystem/PreCreate.c"


def strip_comments(source: str) -> str:
    """Remove // and /* */ comments, leaving string and char literals intact."""
    out = []
    i = 0
    n = len(source)
    quote = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
        elif ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end == -1 else end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        else:
            if ch in ('"', "'"):
                quote = ch
            out.append(ch)
            i += 1
    return "".join(out)


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class FileProtectionKeepsNoNameWhitelist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = read(FP_CPP) + read(FP_HPP)

    def test_no_whitelist_api_or_state_remains(self):
        for name in ("AddToWhitelist", "RemoveFromWhitelist", "IsWhitelisted",
                     "GetWhitelistedProcesses", "m_whitelistedProcesses", "m_whitelistedPids",
                     "whitelistedProcesses"):
            self.assertNotIn(name, self.source,
                             "FileProtection has a process whitelist again; give it a decision "
                             "that reads it, in the kernel, or leave it out")

    def test_the_identity_based_trust_stays_on_the_active_path(self):
        service = read(SERVICE)
        self.assertIn("TamperProtection::Instance().ProtectSelf()", service,
                      "the service no longer registers itself with the driver as protected")
        precreate = read(PRECREATE)
        self.assertRegex(precreate,
                         r"if\s*\(\s*ShadowStrikeIsProcessProtected\s*\(\s*RequestorPid\s*,\s*NULL\s*\)\s*\)",
                         "PreCreate no longer recognises the product's protected processes")


class RegistryProtectionKeepsNoNameWhitelist(unittest.TestCase):
    """RegistryProtection's whitelist (with the install-directory identity check of task
    346) was read only by the FilterOperation gate removed in task 163, and by the public
    IsWhitelisted that only its tests called. The kernel decides protected-key writes
    itself (ShadowStrikeShouldBlockRegistryAccess). The identity rule stays where a
    product name is still trusted: ProcessProtectionImpl::IsShadowStrikeComponent."""

    def test_no_whitelist_api_or_state_remains(self):
        source = read(RP_CPP) + read(RP_HPP)
        for name in ("AddToWhitelist", "RemoveFromWhitelist", "IsWhitelisted", "IsProcessWhitelisted",
                     "GetWhitelistedProcesses", "m_whitelistedProcesses", "whitelistedProcesses"):
            self.assertNotIn(name, source,
                             "RegistryProtection has a process whitelist again, and no decision "
                             "reads it")

    def test_the_kernel_decides_protected_key_writes(self):
        self.assertIn("ShadowStrikeShouldBlockRegistryAccess(", read(REGISTRY_CALLBACK),
                      "the registry callback no longer blocks writes to protected keys itself")

    def test_the_identity_rule_stays_where_a_product_name_is_trusted(self):
        process = read(PROCESS_PROTECTION)
        start = process.find("bool ProcessProtectionImpl::IsShadowStrikeComponent(")
        self.assertGreater(start, 0, "ProcessProtectionImpl::IsShadowStrikeComponent is gone")
        body = process[start:process.find("\n}\n", start)]
        self.assertIn("ProductExecutables::IsInsideInstallDirectory(imagePath)", body,
                      "a product name no longer has to run from the install directory")


if __name__ == "__main__":
    unittest.main()
