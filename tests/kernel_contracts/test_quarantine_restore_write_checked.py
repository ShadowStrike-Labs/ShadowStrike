#!/usr/bin/env python3
"""Guard: a restore reports success only for a file that was written in full (task 402).

RestoreFile wrote the restored file with an unchecked std::ofstream write. A write
that failed - a full disk - was reported as a successful restore, the entry was
marked Restored, and a truncated file stood where the user's had been.

The behaviour of the writer is pinned by QuarantineRestoreWriteTest; these checks pin
how it writes and that RestoreFile acts on its result.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.cpp"
HPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.hpp"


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


class RestoreWriteIsChecked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.header = strip_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.restore = function_body(
            cls.code, "RestoreResult QuarantineManager::RestoreFile(const RestoreRequest& request)")
        cls.writer = function_body(
            cls.code, "DWORD WriteRestoredFile(const std::wstring& path,")

    def test_functions_found(self):
        self.assertTrue(self.restore, "RestoreFile(const RestoreRequest&) not found")
        self.assertTrue(self.writer, "WriteRestoredFile not found")

    def test_restore_writes_through_the_checked_writer(self):
        self.assertNotIn("ofstream", self.restore,
                         "RestoreFile writes with a stream again; its failures go unseen")
        call = re.search(r"const\s+DWORD\s+writeError\s*=\s*WriteRestoredFile\s*\(\s*restorePath\s*,",
                         self.restore)
        self.assertIsNotNone(call, "RestoreFile no longer writes through WriteRestoredFile")
        failure = re.search(r"if\s*\(\s*writeError\s*!=\s*ERROR_SUCCESS\s*\)", self.restore)
        self.assertIsNotNone(failure, "the result of the write is not checked")
        branch = self.restore[failure.end():failure.end() + 2500]
        self.assertIn("return result;", branch)
        self.assertLess(failure.start(), self.restore.find("QuarantineState::Restored"),
                        "the entry is marked Restored before the write is known to have succeeded")

    def test_the_writer_never_replaces_and_never_shares(self):
        create = re.search(r"CreateFileW\s*\(\s*target\.c_str\(\)\s*,([^;]*);", self.writer)
        self.assertIsNotNone(create, "the writer no longer creates the file it writes")
        args = create.group(1)
        self.assertIn("CREATE_NEW", args, "the restore can replace an existing file")
        self.assertIn("DELETE", args, "a failed write can no longer be removed through its handle")
        self.assertRegex(args, r"GENERIC_WRITE\s*\|\s*DELETE\s*,\s*0\s*,",
                         "another process can read the restored file before it is complete")

    def test_a_failed_write_is_flushed_out_or_removed(self):
        self.assertIn("FlushFileBuffers(", self.writer,
                      "success is reported before the content reaches the disk")
        self.assertIn("FileDispositionInfo", self.writer,
                      "a failed write leaves a partial file behind")
        self.assertRegex(self.writer, r"written\s*==\s*0",
                         "a write that makes no progress is not treated as a failure")

    def test_no_ignored_overwrite_option_remains(self):
        self.assertNotIn("overrideExisting", self.header,
                         "RestoreRequest offers an overwrite the writer never performs")


if __name__ == "__main__":
    unittest.main()
