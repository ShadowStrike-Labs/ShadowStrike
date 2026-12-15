#!/usr/bin/env python3
"""Guard: RealTimeProtection's thread pool goes only to modules that submit to it
(task 112).

RealTimeProtection handed its shared ThreadPool to eight modules. Six never
submitted to it. FileSystemFilter, ProcessCreationMonitor, NetworkTrafficFilter,
FileIntegrityMonitor and SandboxEvasionDetector stored it and ignored it
(SandboxEvasionDetector refused to initialize without one), and
TimeBasedEvasionDetector's only use was AnalyzeProcessAsync, which had no caller.
Taking a pool states that a module's work is pooled and bounded. Those six run
their own reader or monitor threads, or work on the caller's thread, so the
parameter described a concurrency model that did not exist. It was removed.

The two real consumers keep it: ExploitPrevention (its verification task) and
BehaviorAnalyzer (periodic cleanup, and MemoryProtection's async events).

This fails if the pool is handed to a module again, or if a recipient stops
submitting to it and keeps the parameter.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/PhantomCore"
RTP_CPP = SRC / "RealTime/RealTimeProtection.cpp"

# Module -> (header, source, a token of the module's own threading model).
# The token keeps the guard from passing over an emptied or moved file.
SELF_THREADED = {
    "FileSystemFilter": (
        "RealTime/FileSystemFilter.hpp",
        "RealTime/FileSystemFilter.cpp",
        "m_messageThreads",
    ),
    "ProcessCreationMonitor": (
        "RealTime/ProcessCreationMonitor.hpp",
        "RealTime/ProcessCreationMonitor.cpp",
        "inFlightHandlers",
    ),
    "NetworkTrafficFilter": (
        "RealTime/NetworkTrafficFilter.hpp",
        "RealTime/NetworkTrafficFilter.cpp",
        "m_wfpThread",
    ),
    "FileIntegrityMonitor": (
        "RealTime/FileIntegrityMonitor.hpp",
        "RealTime/FileIntegrityMonitor.cpp",
        "dirMonitorThread",
    ),
    "SandboxEvasionDetector": (
        "AntiEvasion/SandboxEvasionDetector.hpp",
        "AntiEvasion/SandboxEvasionDetector.cpp",
        "SandboxEvasionDetector::AnalyzeProcess(",
    ),
    "TimeBasedEvasionDetector": (
        "AntiEvasion/TimeBasedEvasionDetector.hpp",
        "AntiEvasion/TimeBasedEvasionDetector.cpp",
        "m_monitoringThread",
    ),
}

# Receiver variable in RealTimeProtection.cpp -> the source that must submit.
RECIPIENTS = {
    "ep": "RealTime/ExploitPrevention.cpp",
    "ba": "Core/Engine/BehaviorAnalyzer.cpp",
}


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


def read_code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class RtpThreadPoolRecipients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rtp = read_code(RTP_CPP)

    def test_only_the_submitting_modules_receive_the_pool(self):
        receivers = re.findall(r"\b(\w+)\s*\.\s*Initialize\(\s*m_threadPool\b", self.rtp)
        self.assertEqual(
            sorted(receivers), sorted(RECIPIENTS),
            "RealTimeProtection must hand m_threadPool only to modules that submit "
            "to it; a module with its own threads that takes the pool misstates "
            "how its concurrency is governed")
        # Any other way of passing the pool on (a setter, std::move, a second
        # argument) is caught here: the pool may appear as a call argument
        # exactly once per recipient.
        as_argument = re.findall(r"[(,]\s*m_threadPool\s*[,)]", self.rtp)
        self.assertEqual(
            len(as_argument), len(RECIPIENTS),
            "m_threadPool is passed somewhere other than the two recipients' "
            "Initialize calls")

    def test_every_recipient_submits_to_the_pool(self):
        for var, rel in RECIPIENTS.items():
            code = read_code(SRC / rel)
            self.assertRegex(
                code, r"(?:m_threadPool|\btp)\s*->\s*Submit\s*\(",
                f"{rel} receives the RTP thread pool but no longer submits to it; "
                f"remove the parameter rather than keep a pool it does not use")

    def test_self_threaded_modules_take_no_pool(self):
        for name, (hpp, cpp, _) in SELF_THREADED.items():
            for rel in (hpp, cpp):
                self.assertNotIn(
                    "ThreadPool", read_code(SRC / rel),
                    f"{name} ({rel}) references ThreadPool again; it runs its own "
                    f"threads or the caller's, and never submitted to the pool")
        for rel in SELF_THREADED["TimeBasedEvasionDetector"][:2]:
            self.assertNotIn(
                "AnalyzeProcessAsync", read_code(SRC / rel),
                "AnalyzeProcessAsync had no caller and was the detector's only "
                "pool use; it was removed with the parameter")

    def test_the_modules_and_their_own_threading_are_still_there(self):
        # Non-vacuity: the files are populated, each module still initializes,
        # and its own threading model is present.
        for name, (hpp, cpp, own) in SELF_THREADED.items():
            header = read_code(SRC / hpp)
            source = read_code(SRC / cpp)
            self.assertRegex(
                header, r"\bbool\s+Initialize\s*\(\s*\)\s*;",
                f"{name} lost its parameterless Initialize()")
            self.assertIn(f"{name}::Initialize(", source,
                          f"{name}::Initialize is no longer defined in {cpp}")
            self.assertIn(own, source,
                          f"{own!r} is gone from {cpp}; the guard may be reading "
                          f"the wrong file")


if __name__ == "__main__":
    unittest.main(verbosity=2)
