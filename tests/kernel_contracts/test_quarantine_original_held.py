#!/usr/bin/env python3
"""Guard: QuarantineFile reads and removes the original through one held handle (task 407).

The service quarantines as LocalSystem, and every step named the original by path: the
read (std::ifstream), the hash and the removal (SecureEraseFile, then fs::remove). Any user
can replace a folder of their own with a junction between two of those steps, so the erase
and the delete reached a file of the same name wherever the junction pointed, System32
included - the RACK911 class of antivirus privilege escalation. The original is now opened
once, after its folder is opened and held so neither it nor a folder above it can be
renamed, without following a link at its name and only where the path says it is; the read
and the removal go through that handle.

The behaviour is pinned by the QuarantineOriginalTest gtests (junctions at the folder, above
it and at the name; reparse points that stand for another name; the held folder; the read;
the wipe through a second name; read-only files); these checks pin the wiring inside
QuarantineFile, which those tests do not run.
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


class TheOriginalIsTheFileThePathNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.quarantine = function_body(
            cls.code, "QuarantineResult QuarantineManager::QuarantineFile(const QuarantineRequest& request)")
        cls.open = function_body(
            cls.code, "DWORD OpenQuarantineOriginal(const std::wstring& path, QuarantineOriginal& original)")
        cls.remove = function_body(cls.code, "OriginalRemoval RemoveQuarantinedOriginal(\n    QuarantineOriginal& original,")
        cls.delete = function_body(cls.code, "DWORD DeleteQuarantineOriginal(HANDLE file)")
        cls.overwrite = function_body(cls.code, "DWORD OverwriteQuarantineOriginal(HANDLE file)")
        cls.final = function_body(cls.code, "bool FinalPathIs(HANDLE handle, const std::wstring& expected)")

    def test_functions_found(self):
        for name in ("quarantine", "open", "remove", "delete", "overwrite", "final"):
            self.assertTrue(getattr(self, name), name + " not found")

    def test_quarantine_reads_and_removes_through_the_held_original(self):
        body = self.quarantine
        opened = body.find("OpenQuarantineOriginal(request.filePath, original)")
        read = body.find("ReadQuarantineOriginal(original,")
        vault = body.find("outFile.write(")
        removed = body.find("RemoveQuarantinedOriginal(\n            original, request.filePath,")
        if removed < 0:
            removed = body.find("RemoveQuarantinedOriginal(original, request.filePath,")
        self.assertGreater(opened, 0, "the original is no longer opened once")
        self.assertGreater(read, opened)
        self.assertGreater(vault, read)
        self.assertGreater(removed, vault, "the original is not removed through its handle")
        self.assertNotRegex(body, r"std::ifstream\s+\w+\s*\(\s*request\.filePath",
                            "the original is read by path again")
        self.assertNotRegex(body, r"(SecureEraseFile|fs::remove|DeleteFileW)\s*\(\s*request\.filePath",
                            "the original is erased or deleted by path again")

    def test_the_vault_entry_hashes_the_bytes_read(self):
        read = self.quarantine.find("ReadQuarantineOriginal(original,")
        rehash = self.quarantine.find("CalculateHashesOf(fileContent)")
        self.assertGreater(rehash, read, "the entry records hashes of bytes other than those vaulted")

    def test_the_open_pins_the_folder_and_refuses_links(self):
        body = self.open
        folder = body.find("OpenRestoreFolder(name->parent_path().wstring(), folder)")
        create = body.find("::CreateFileW(target.c_str(), access")
        self.assertGreater(folder, 0, "the folder is not held while the original is")
        self.assertGreater(create, folder, "the file is opened before its folder is pinned")
        self.assertIn("FILE_FLAG_OPEN_REPARSE_POINT", body, "a link at the name is followed")
        self.assertIn("IsReparseTagNameSurrogate(tag.ReparseTag)", body,
                      "a reparse point that stands for another name is not refused")
        self.assertIn("OpenFileById(folder.get()", body,
                      "a data reparse point is opened again by path instead of by id")
        self.assertIn("FinalPathIs(file.get(), name->wstring())", body,
                      "the file is not required to be where the path says")
        self.assertIn("original.folder.reset(folder.release())", body,
                      "the folder handle is not kept with the original")

    def test_removal_goes_through_the_handle(self):
        self.assertIn("DeleteQuarantineOriginal(original.file.get())", self.remove)
        self.assertIn("OverwriteQuarantineOriginal(original.file.get())", self.remove)
        self.assertNotRegex(self.remove, r"(fs::remove|DeleteFileW|SecureEraseFile)\s*\(",
                            "the removal names the file by path")
        self.assertIn("FILE_DISPOSITION_FLAG_POSIX_SEMANTICS", self.delete)
        self.assertIn("FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE", self.delete)
        self.assertIn("ReopenForWrite(file)", self.overwrite,
                      "the wipe opens the file by path for write access")
        reopen = function_body(self.code, "OwnedHandle ReopenForWrite(HANDLE file) noexcept")
        self.assertIn("::ReOpenFile(file, GENERIC_WRITE", reopen)

    def test_a_short_name_is_not_taken_for_a_link(self):
        self.assertRegex(self.final, r"GetLongPathNameW\(expected\.c_str\(\),\s*nullptr,\s*0\)\s*;\s*needed\s*>\s*0",
                         "a path in 8.3 form fails the check although it names the same file")
        self.assertIn("std::wstring_view want(longExpected);", self.final,
                      "the long form is computed but not compared")


if __name__ == "__main__":
    unittest.main()
