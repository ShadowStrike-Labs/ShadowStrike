#!/usr/bin/env python3
"""Guard: every field of RestoreRequest is one the restore honours (task 409).

RestoreRequest carried restoreMetadata and restoreReason, which nothing read: a caller that
set a reason recorded nothing, and one that turned metadata off changed nothing. The only
code that built a request with more than the entry - ExtractForAnalysis - had no caller and
marked the entry Restored for an analyst's copy. The unread fields and that function are
gone; this check keeps a field from being declared again without the restore reading it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.hpp"
CPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.cpp"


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


def function_body(code: str, signature: str) -> str:
    start = code.find(signature)
    if start < 0:
        return ""
    brace = code.find("{", start)
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    return ""


def request_fields(header: str) -> list:
    struct = re.search(r"struct RestoreRequest\s*\{(.*?)\};", header, re.S)
    if not struct:
        return []
    return re.findall(r"^\s*[\w:<>]+\s+(\w+)\s*(?:=[^;]*)?;", struct.group(1), re.M)


class RestoreRequestFieldsAreHonoured(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fields = request_fields(strip_comments(HPP.read_text(encoding="utf-8", errors="replace")))
        code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.restore = (
            function_body(code, "RestoreResult QuarantineManager::RestoreFile(const RestoreRequest& request)") +
            function_body(code, "RestoreResult QuarantineManager::CheckRestorable(const RestoreRequest& request) const"))

    def test_the_fields_are_found(self):
        self.assertIn("entryId", self.fields, "the parser no longer finds RestoreRequest's fields")
        self.assertIn("customPath", self.fields)
        self.assertTrue(self.restore, "RestoreFile or CheckRestorable not found")

    def test_every_field_is_read_by_the_restore(self):
        unread = [f for f in self.fields if not re.search(r"\brequest\." + f + r"\b", self.restore)]
        self.assertEqual([], unread, "RestoreRequest declares fields the restore never reads")


if __name__ == "__main__":
    unittest.main()
