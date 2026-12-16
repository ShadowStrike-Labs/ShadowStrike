#!/usr/bin/env python3
"""Guard: on-access requests for names with no content are not examined (task 400).

The minifilter asks in pre-create, so requests arrive for DLL search-order probes of
names that do not exist and for directory opens that carry FILE_ADD_FILE. Each ran
the in-line analyzers to a failed open, was requeued, and failed again in the
deferred deep scan (100 "File not found" WARNs and 3 directory hash ERRORs in the
first 90 seconds of an interactive logon, VM run 1.0.144-20261215-121723).

What is pinned, because each part is what keeps the change from losing detection:
  - the check runs AFTER the ransomware and script dispatch, so those detectors
    still see every path, including names that do not exist yet;
  - an absent name is skipped only for read, execute and delete - a create, write
    or rename to an absent name is a new file whose content the deferred deep scan
    examines once written;
  - streams (including a stream on a directory) and unresolved paths are content;
  - the deferred loop skips only the file scan for a vanished target and still
    runs the process analysis.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RTP_CPP = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.cpp"
RTP_HPP = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.hpp"
STATE_HPP = ROOT / "src/PhantomCore/RealTime/OnAccessPathState.hpp"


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


def body_of(source: str, signature: str) -> str:
    assert source.count(signature) == 1, f"{signature!r} is not unique"
    i = source.index("{", source.index(signature))
    depth = 0
    quote = None
    for j in range(i, len(source)):
        ch = source[j]
        if quote is not None:
            if ch == quote and source[j - 1] != "\\":
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[i:j + 1]
    raise AssertionError(f"unbalanced body for {signature!r}")


class OnAccessNothingToExamine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rtp = strip_comments(RTP_CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = strip_comments(RTP_HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.state = strip_comments(STATE_HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.scan = body_of(cls.rtp,
                           "Communication::KernelVerdict OnKernelFileScan(const FILE_SCAN_REQUEST& req)")
        cls.deferred = body_of(cls.rtp, "void DeferredDeepScanLoop()")

    def test_the_check_follows_the_ransomware_dispatch_and_precedes_analysis(self):
        query = self.scan.index("OnAccess::Query(filePath)")
        self.assertGreater(query, self.scan.index("Ransomware::Wiring::DispatchFileDelete("),
                           "the path check must run after the ransomware dispatch")
        self.assertGreater(query, self.scan.index("Scripts::Wiring::DispatchFileScan("),
                           "the path check must run after the script dispatch")
        self.assertLess(query, self.scan.index("m_packerDetector->AnalyzeFile("),
                        "the path check must run before the content analyzers")
        self.assertEqual(self.scan.count("OnAccess::Query("), 1)

    def test_absent_names_are_skipped_only_for_accesses_that_cannot_create_content(self):
        start = self.scan.index("OnAccess::Query(filePath)")
        block = self.scan[start:self.scan.index("absentPathsNotExamined++", start)]
        allowed = set(re.findall(r"ShadowStrikeAccess(\w+)", block))
        self.assertEqual(
            allowed, {"Read", "Execute", "Delete"},
            "the absent-name skip must list exactly read, execute and delete; a create, "
            "write or rename to an absent name is a new file and must reach the deferred scan")
        self.assertRegex(block, r"PathState::Absent\s*&&\s*accessCannotCreateContent")

    def test_streams_and_unresolved_paths_stay_content(self):
        classify = body_of(self.state, "inline PathState Classify(")
        self.assertLess(classify.index("NamesAStream(path)"), classify.index("INVALID_FILE_ATTRIBUTES"),
                        "a stream must be classified as content before attributes are read")
        self.assertRegex(classify, r"notFound\s*&&\s*IsDriveLetterPath\(path\)",
                         "NOT_FOUND must mean absent only for a drive-letter path")

    def test_the_deferred_loop_skips_only_the_file_scan(self):
        query = self.deferred.index("OnAccess::Query(item.first)")
        scan = self.deferred.index("ScanEngine::Instance().ScanFile(")
        self.assertLess(query, scan, "the deferred loop must check the target before scanning it")
        self.assertRegex(self.deferred,
                         r"if\s*\(\s*targetState\s*!=\s*OnAccess::PathState::Content\s*\)",
                         "only a non-content target may skip the scan")
        sandbox = self.deferred.index("AnalyzeDeferredProcessForSandboxEvasion(")
        self.assertGreater(sandbox, scan,
                           "the process analysis must still run after the file scan stage")

    def test_every_skip_is_counted_and_reported(self):
        for counter in ("absentPathsNotExamined", "directoriesNotExamined", "deferredTargetsGone"):
            self.assertIn(f"std::atomic<uint64_t> {counter}{{ 0 }};", self.hpp)
            self.assertIn(f"{counter} = 0;", self.rtp, f"{counter} is not reset")
            self.assertIn(f"{counter}={{}}", self.rtp, f"{counter} is not in the capacity report")
            self.assertIn(f"m_stats.{counter}++", self.rtp, f"{counter} is never incremented")


if __name__ == "__main__":
    unittest.main(verbosity=2)
