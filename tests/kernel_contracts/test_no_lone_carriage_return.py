#!/usr/bin/env python3
"""Guard: no source file holds a lone carriage return (task 414).

A comment in VMEvasionDetector.cpp read "ends with <CR>eturn result.completed": a
PowerShell `r escape had turned "`return result.completed`" into a carriage return with
no line feed. git takes a file with a lone CR for binary when it converts line endings,
so `* text=auto` never applied to it, and storing the repaired file the usual way would
have rewritten every line; it was stored byte-for-byte (tools/Invoke-Commit.ps1
-Verbatim). A file with a NUL byte - UTF-16 text, a binary - is skipped, as git skips it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TREES = ("src", "tests", "tools", "packaging", "PhantomSensor", "docs")
# Build output folders that can sit inside the source trees.
SKIP_DIRS = {"__pycache__", ".vs", "x64", "obj"}
TEXT = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".asm",
    ".py", ".ps1", ".psm1", ".psd1", ".qml", ".js", ".md", ".txt", ".wxs", ".wxi", ".wxl",
    ".vcxproj", ".filters", ".props", ".targets", ".inf", ".rc", ".idl", ".json", ".yml",
    ".yaml", ".cmake", ".bat", ".cmd", ".xml", ".def", ".mc", ".man",
}
LONE_CR = re.compile(rb"\r(?!\n)")


def scan():
    """(files scanned, files skipped for a NUL byte, 'path:line' of each lone CR)."""
    scanned, skipped, found = 0, 0, []
    for tree in TREES:
        base = ROOT / tree
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if path.suffix.lower() not in TEXT or not path.is_file():
                continue
            if SKIP_DIRS.intersection(path.relative_to(ROOT).parts):
                continue
            data = path.read_bytes()
            if b"\x00" in data:
                skipped += 1
                continue
            scanned += 1
            match = LONE_CR.search(data)
            if match:
                line = data.count(b"\n", 0, match.start()) + 1
                found.append(f"{path.relative_to(ROOT)}:{line}")
    return scanned, skipped, found


class NoLoneCarriageReturn(unittest.TestCase):
    def test_no_source_holds_a_lone_carriage_return(self):
        scanned, _, found = scan()
        self.assertGreater(scanned, 1500, f"expected to scan >1500 sources, scanned {scanned}")
        self.assertEqual(
            [], found,
            "a carriage return without a line feed: git takes the file for binary when it "
            "converts line endings, so the next edit rewrites every line")


if __name__ == "__main__":
    print(scan()[:2])
    unittest.main()
