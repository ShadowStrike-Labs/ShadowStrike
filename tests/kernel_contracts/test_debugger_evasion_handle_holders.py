#!/usr/bin/env python3
"""Guard: DebuggerEvasionDetector's handle-holder stage (task 418).

AnalyzeHandles reported one High "Debugger Evasion" detection for every handle that any
process held to the target with VM read or write access. Every new process has such
holders - its creator, its session's csrss.exe, a console child's conhost.exe - so clean
Windows components scored 14.4 to 50.4 at creation. The stage now reports holder processes
with write-class access that are none of those, read from SystemExtendedHandleInformation,
under ScanObjectHandles.

The DebuggerEvasionDetector_HandleHolders gtests pin the rule itself. These checks pin the
call site's flag, the table class, and the debug-port checks that the change relies on for
debugger attachment.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/AntiEvasion/DebuggerEvasionDetector.cpp"
HPP = ROOT / "src/PhantomCore/AntiEvasion/DebuggerEvasionDetector.hpp"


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


class HandleHolderStageContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = strip_comments(CPP.read_text(encoding="utf-8"))
        cls.code = code
        cls.header = strip_comments(HPP.read_text(encoding="utf-8"))
        cls.internal = function_body(code, "void DebuggerEvasionDetector::AnalyzeProcessInternal(")
        cls.handles = function_body(code, "void DebuggerEvasionDetector::AnalyzeHandles(")
        cls.api = function_body(code, "void DebuggerEvasionDetector::AnalyzeAPIUsage(")

    def test_the_stage_runs_under_its_own_flag(self):
        self.assertTrue(self.internal, "AnalyzeProcessInternal not found")
        self.assertRegex(
            self.internal,
            r"if\s*\(\s*HasFlag\(\s*config\.flags\s*,\s*AnalysisFlags::ScanObjectHandles\s*\)\s*\)\s*\{\s*"
            r"AnalyzeHandles\(",
            "AnalyzeHandles is no longer gated by ScanObjectHandles")
        self.assertRegex(
            self.internal,
            r"if\s*\(\s*HasFlag\(\s*config\.flags\s*,\s*AnalysisFlags::ScanAPITechniques\s*\)\s*\)\s*\{\s*"
            r"AnalyzeAPIUsage\([^;]*\);\s*\}",
            "the ScanAPITechniques block runs more than AnalyzeAPIUsage again")
        self.assertEqual(1, self.code.count("AnalyzeHandles(hProcess"), "AnalyzeHandles has another call site")
        quick = re.search(r"QuickScan\s*=([^,]*),", self.header)
        self.assertIsNotNone(quick, "the QuickScan preset is gone")
        self.assertIn("ScanObjectHandles", quick.group(1),
                      "a preset lost the handle stage, which every preset has run since it existed")

    def test_the_whole_table_is_read_at_full_width(self):
        self.assertTrue(self.handles, "AnalyzeHandles not found")
        self.assertRegex(self.code, r"constexpr\s+DWORD\s+kSystemExtendedHandleInformation\s*=\s*0x40\s*;")
        self.assertIn("kSystemExtendedHandleInformation", self.handles)
        self.assertNotIn("SystemHandleInformation,", self.code, "the USHORT class 0x10 snapshot is back")
        self.assertNotIn("SYSTEM_HANDLE_TABLE_ENTRY_INFO {", self.code)
        self.assertNotIn("maxHandles", self.code + self.header, "an entry cap on the handle table is back")
        self.assertIn("MAX_HANDLE_SNAPSHOT_BYTES", self.handles, "the snapshot buffer is unbounded")

    def test_debugger_attachment_is_still_read_directly(self):
        """The holder rule no longer stands in for a debugger check; these do."""
        self.assertTrue(self.api, "AnalyzeAPIUsage not found")
        for needle in ("CheckRemoteDebuggerPresent(", "ProcessDebugPort", "ProcessDebugFlags",
                       "ProcessDebugObjectHandle"):
            self.assertIn(needle, self.api, f"AnalyzeAPIUsage no longer reads {needle}")
        quick = re.search(r"QuickScan\s*=([^,]*),", self.header)
        self.assertIsNotNone(quick)
        self.assertIn("ScanAPITechniques", quick.group(1))


if __name__ == "__main__":
    unittest.main()
