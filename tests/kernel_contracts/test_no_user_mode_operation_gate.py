#!/usr/bin/env python3
"""Guard: the user-mode file and registry operation gates stay removed (task 163).

FileProtection::IsOperationAllowed / FilterOperation and their RegistryProtection
twins had no caller, and SS_IS_FILE_OP_ALLOWED / SS_IS_REG_OP_ALLOWED no use.
IsOperationAllowed passed GetCurrentProcessId(), so even if called it was a self
check - "may this service touch the file" - never an interception of another
process. The gates were removed together with what only they used: the request
and decision types, the decision callbacks, the per-path blockedOperations masks,
the never-written blockedCount fields and FireBlockedOperationEvent.

Enforcement against other processes is the kernel's, and this guard pins that
too, because it is what made the removal safe: the create, write, set-info and
section paths deny non-exempt access to protected files, the registry callback
denies changes to protected keys, the install tree and the product's SOFTWARE key
are protected by default, and both user-mode modules still report kernel blocks.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SP = ROOT / "src/PhantomCore/SelfProtection"
FP_HPP = SP / "FileProtection.hpp"
FP_CPP = SP / "FileProtection.cpp"
RP_HPP = SP / "RegistryProtection.hpp"
RP_CPP = SP / "RegistryProtection.cpp"
DRV = ROOT / "PhantomSensor/PhantomSensor"

REMOVED_COMMON = (
    "IsOperationAllowed", "FilterOperation", "SetDecisionCallback",
    "ClearDecisionCallback", "m_decisionCallback", "blockedOperations",
)
REMOVED_FILE = REMOVED_COMMON + (
    "SS_IS_FILE_OP_ALLOWED", "FileOperationRequest", "FileOperationDecisionResult",
    "FileOperationDecisionCallback", "DesiredAccessToFileOperation",
    "IsOperationBlocked", "blockedCount",
)
REMOVED_REGISTRY = REMOVED_COMMON + (
    "SS_IS_REG_OP_ALLOWED", "RegistryOperationRequest",
    "RegistryOperationDecisionResult", "RegistryOperationDecisionCallback",
    "FireBlockedOperationEvent",
)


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


def code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


def body_of(source: str, name: str) -> str:
    """The brace-balanced body of the function DEFINED as `name(`.

    Definitions in the driver put the function name at the start of its own line,
    which is what separates the definition from calls and declarations of it.
    """
    match = re.search(r"^" + re.escape(name) + r"\(", source, re.M)
    if match is None:
        raise AssertionError(f"no definition of {name} found")
    open_brace = source.index("{", match.start())
    depth = 0
    for i in range(open_brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace:i + 1]
    raise AssertionError(f"unbalanced body for {name!r}")


class UserModeGateStaysRemoved(unittest.TestCase):
    def test_file_protection_has_no_operation_gate(self):
        for path in (FP_HPP, FP_CPP):
            text = code(path)
            for token in REMOVED_FILE:
                self.assertNotIn(
                    token, text,
                    f"{token} is back in {path.name}. The user-mode gate had no caller "
                    f"and only ever checked this service's own access; file "
                    f"self-protection is enforced in the kernel")

    def test_registry_protection_has_no_operation_gate(self):
        for path in (RP_HPP, RP_CPP):
            text = code(path)
            for token in REMOVED_REGISTRY:
                self.assertNotIn(
                    token, text,
                    f"{token} is back in {path.name}. The user-mode gate had no caller; "
                    f"registry self-protection is enforced in the kernel")


class KernelEnforcementTheRemovalReliesOn(unittest.TestCase):
    def test_file_paths_deny_access_to_protected_files(self):
        for name in ("PreCreate.c", "PreWrite.c", "PreSetInfo.c", "PreAcquireSection.c"):
            self.assertIn(
                "ShadowStrikeShouldBlockFileAccess(",
                code(DRV / "Callbacks/FileSystem" / name),
                f"{name} no longer consults the file self-protection gate")
        pre_create = code(DRV / "Callbacks/FileSystem/PreCreate.c")
        self.assertRegex(
            pre_create,
            r"FpResult\s*==\s*FpAccess_Block\s*\)\s*\{\s*Data->IoStatus\.Status\s*=\s*STATUS_ACCESS_DENIED;",
            "the create path no longer turns an FpCheckAccess block into ACCESS_DENIED")

    def test_the_install_tree_is_a_protected_location(self):
        self_protect = code(DRV / "SelfProtection/SelfProtect.c")
        is_protected = body_of(self_protect, "ShadowStrikeIsPathProtected")
        self.assertIn(
            "ShadowStrikeIsPathUnderProductInstallTree(Path)", is_protected,
            "the product's install tree is no longer treated as a protected path")

    def test_the_registry_callback_denies_changes_to_protected_keys(self):
        callback = code(DRV / "Callbacks/Registry/RegistryCallback.c")
        self.assertIn(
            "ShadowStrikeShouldBlockRegistryAccess(&keyPath, notifyClass, processId)",
            callback, "the registry callback no longer consults registry self-protection")
        self.assertIn("return STATUS_ACCESS_DENIED;", callback,
                      "the registry callback no longer denies a blocked change")
        self_protect = code(DRV / "SelfProtection/SelfProtect.c")
        decision = body_of(self_protect, "ShadowStrikeShouldBlockRegistryAccess")
        for op in ("RegNtPreDeleteKey", "RegNtPreSetValueKey", "RegNtPreDeleteValueKey"):
            self.assertIn(op, decision,
                          f"registry self-protection no longer blocks {op}")
        self.assertRegex(
            self_protect,
            r"ShadowStrikeAddProtectedRegistryKey\(\s*SHADOWSTRIKE_REG_OUR_SOFTWARE",
            "the product's SOFTWARE key is no longer protected by default")

    def test_user_mode_still_reports_kernel_blocks(self):
        fp = code(FP_CPP)
        self.assertIn("OnKernelBlockEventInternal(", fp)
        self.assertEqual(
            fp.count("wasBlocked = true"), 1,
            "FileProtection's one block claim is the kernel block report; a second "
            "one means a user-mode decision is claiming blocks again")
        rp = code(RP_CPP)
        self.assertIn("OnKernelRegistryEventInternal(", rp)
        self.assertIn("event.wasBlocked = denied;", rp,
                      "RegistryProtection must report what the kernel actually denied")


if __name__ == "__main__":
    unittest.main(verbosity=2)
