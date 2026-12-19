#!/usr/bin/env python3
"""Guard: the quarantine vault stays SYSTEM and Administrators only in the product.

QuarantineManager replaces the vault folder's DACL with a protected one that lists SYSTEM
and the Administrators. A non-elevated process that is neither, such as the quarantine
round-trip unit test, would lock itself out of the vault it has just created, so
QuarantineManagerConfig::grantVaultAccessToCurrentAccount adds one entry for the calling
account. It is off by default and the service runs as LocalSystem; these checks keep the
extra entry behind that switch and keep every caller under src/ from turning it on.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
HPP = SRC / "PhantomCore/Core/Engine/QuarantineManager.hpp"
CPP = SRC / "PhantomCore/Core/Engine/QuarantineManager.cpp"
ROUND_TRIP_TEST = ROOT / "tests/unit/core_engine_unit/QuarantineRoundTrip_Tests.cpp"

FIELD = "grantVaultAccessToCurrentAccount"
BASE_SDDL = 'L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"'
EXTRA_ACE = 'L"(A;OICI;FA;;;"'
ASSIGNMENT = re.compile(r"\b" + FIELD + r"\s*=(?!=)")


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


def block_after(code: str, head: str) -> str:
    """The brace-delimited block that follows the first occurrence of head."""
    start = code.find(head)
    if start < 0:
        return ""
    brace = code.find("{", start + len(head))
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    return ""


def code_of(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="replace"))


class VaultAclOptInTests(unittest.TestCase):
    def test_the_switch_is_off_by_default(self):
        self.assertRegex(code_of(HPP), r"\bbool\s+" + FIELD + r"\s*=\s*false\s*;",
                         "QuarantineManagerConfig must declare the switch off by default")

    def test_the_vault_starts_from_system_and_administrators(self):
        code = code_of(CPP)
        start = code.find("std::wstring vaultSddl = " + BASE_SDDL + ";")
        self.assertGreaterEqual(start, 0, "the vault ACL no longer starts from SYSTEM and Administrators")
        end = code.find("LocalFree(pSD)", start)
        self.assertGreater(end, start)
        self.assertRegex(code[start:end], r"\bPROTECTED_DACL_SECURITY_INFORMATION\b",
                         "the vault DACL must stay protected from inherited entries")

    def test_the_extra_entry_exists_only_behind_the_switch(self):
        code = code_of(CPP)
        self.assertEqual(1, code.count(EXTRA_ACE), "one place may add an account to the vault ACL")
        guarded = block_after(code, "if (m_config." + FIELD + ")")
        self.assertIn(EXTRA_ACE, guarded, "the extra vault entry is added without the opt-in")

    def test_nothing_under_src_turns_the_switch_on(self):
        setters = []
        declarations = 0
        for path in sorted(SRC.rglob("*")):
            if path.suffix.lower() not in (".cpp", ".hpp", ".h", ".c", ".cc", ".cxx", ".inl"):
                continue
            for match in ASSIGNMENT.finditer(code_of(path)):
                tail = code_of(path)[match.end():match.end() + 16].strip()
                if path == HPP and tail.startswith("false"):
                    declarations += 1
                    continue
                setters.append(str(path.relative_to(ROOT)))
        self.assertEqual(1, declarations, "the scan did not see the declaration; it checks nothing")
        self.assertEqual([], setters, "product code grants its own account access to the vault")

    def test_the_round_trip_test_is_the_caller_that_needs_it(self):
        self.assertRegex(code_of(ROUND_TRIP_TEST), r"config\." + FIELD + r"\s*=\s*true\s*;",
                         "the switch exists for the non-elevated round-trip test")


if __name__ == "__main__":
    unittest.main()
