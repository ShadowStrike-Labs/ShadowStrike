#!/usr/bin/env python3
"""Guard: QuarantineFile stops at the same file, not at the same content (task 408).

QuarantineFile returned AlreadyQuarantined whenever an active entry had the file's SHA-256,
so a second copy of a detected file at another path, or the same content dropped again
where its original had been removed, stayed on disk. Only an original that is still at its
path and queued for deletion at the restart is already handled now; the QuarantineRoundTrip
and QuarantineRestartOperations gtests pin the behaviour, these checks pin both call sites,
including the re-hash after the read, which no gtest can reach.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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


class AlreadyQuarantinedMeansTheSameFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.body = function_body(
            code, "QuarantineResult QuarantineManager::QuarantineFile(const QuarantineRequest& request)")
        cls.awaits = function_body(code, "bool AwaitsRestart(const std::wstring& path, const std::string& sha256) const")

    def test_the_content_alone_no_longer_stops_a_quarantine(self):
        self.assertTrue(self.body, "QuarantineFile(const QuarantineRequest&) not found")
        self.assertNotIn("IsQuarantined(", self.body,
                         "QuarantineFile stops at an active entry's content again")

    def test_both_checks_ask_about_this_path(self):
        calls = re.findall(r"m_impl->AwaitsRestart\(\s*request\.filePath\s*,\s*(\w+)\.sha256\s*\)", self.body)
        self.assertEqual(["hashes", "read"], calls,
                         "the check before the read and the one after the re-hash must both name the path")
        self.assertEqual(2, self.body.count("QuarantineStatus::AlreadyQuarantined"))

    def test_the_check_needs_an_active_entry_and_the_restart_queue(self):
        self.assertIn("QuarantineDB::QuarantineStatus::Active", self.awaits)
        self.assertIn("IsOriginalAwaitingRestart(path, ReadPendingRestartOperations()", self.awaits)


if __name__ == "__main__":
    unittest.main()
