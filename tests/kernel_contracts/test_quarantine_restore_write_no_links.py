#!/usr/bin/env python3
"""Guard: a restore written as LocalSystem goes where its path says (task 402).

The service restores a quarantined file as LocalSystem, and the write followed any
junction on the path. Creating a junction needs no privilege, so a user could
replace a folder of their own with one pointing at System32 and have the restore -
content they chose - written there.

The refusal itself is pinned by QuarantineRestoreWriteTest (junctions made with
mklink /J); these checks pin the parts no unit test can reach: the folder is held
without delete sharing for the whole write, and the file is created without
following a link at its name.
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


class RestoreWriteFollowsNoLink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.writer = function_body(cls.code, "DWORD WriteRestoredFile(const std::wstring& path,")
        cls.final_path = function_body(cls.code, "bool FinalPathIs(HANDLE handle, const std::wstring& expected)")
        cls.folder = function_body(cls.code, "DWORD OpenRestoreFolder(const std::wstring& folderName, OwnedHandle& folder)")

    def test_functions_found(self):
        self.assertTrue(self.writer, "WriteRestoredFile not found")
        self.assertTrue(self.final_path, "FinalPathIs not found")
        self.assertTrue(self.folder, "OpenRestoreFolder not found")

    def test_the_folder_is_held_and_verified_before_the_file_is_created(self):
        folder = re.search(r"folder\s*=\s*Own\s*\(\s*::CreateFileW\s*\(([^;]*);", self.folder)
        self.assertIsNotNone(folder, "OpenRestoreFolder no longer opens the folder")
        args = folder.group(1)
        self.assertIn("FILE_FLAG_BACKUP_SEMANTICS", args)
        self.assertNotIn("FILE_FLAG_OPEN_REPARSE_POINT", args,
                         "opening the folder without following links hides where the path leads")
        self.assertIn("FILE_LIST_DIRECTORY", args,
                      "attribute-only access takes no part in sharing, so the folder is not pinned")
        self.assertIn("FILE_SHARE_READ | FILE_SHARE_WRITE,", args)
        self.assertNotIn("FILE_SHARE_DELETE", args,
                         "the folder, or one above it, can be replaced by a junction mid-write")
        check = self.folder.find("FinalPathIs(folder.get(), folderName)")
        self.assertGreater(check, folder.end(), "the folder's final name is not checked")
        self.assertIn("ERROR_REPARSE_POINT_ENCOUNTERED", self.folder[check:check + 200])

        held = re.search(r"OwnedHandle\s+folder;\s*const\s+DWORD\s+folderError\s*=\s*OpenRestoreFolder\(",
                         self.writer)
        self.assertIsNotNone(held, "the writer no longer holds the folder it checked")
        file_open = re.search(r"OwnedHandle\s+file\s*=", self.writer)
        self.assertIsNotNone(file_open)
        self.assertLess(held.start(), file_open.start(),
                        "the file is created before its folder is checked")
        self.assertIn("return folderError;", self.writer[held.end():file_open.start()])

    def test_the_file_is_created_without_following_a_link_and_verified(self):
        create = re.search(r"CreateFileW\s*\(\s*target\.c_str\(\)\s*,([^;]*);", self.writer)
        self.assertIsNotNone(create)
        self.assertIn("FILE_FLAG_OPEN_REPARSE_POINT", create.group(1),
                      "a dangling link at the name is followed and its target created")
        self.assertIn("FinalPathIs(file.get(), name->wstring())", self.writer,
                      "the created file is not checked to be where the path says")

    def test_final_names_resolve_links(self):
        self.assertIn("GetFinalPathNameByHandleW(", self.final_path)
        self.assertIn("FILE_NAME_NORMALIZED", self.final_path)
        self.assertIn("CompareStringOrdinal(", self.final_path)


if __name__ == "__main__":
    unittest.main()
