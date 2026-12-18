#!/usr/bin/env python3
"""Guard: FileProtection carries no second, inert ransomware tracker (task 399).

FileProtection counted "modifications" per process and called ten in five seconds
ransomware. Its only feeder was the user-mode operation gate removed in 6c7058a8,
its monitor thread also required EnableRansomwareProtection(), which nothing
called, so the thread woke every second for the service's life and did nothing,
and no code read its detections or registered its callback.

Completing it would not have added coverage. It watched the product's own files,
which the kernel already refuses to let other processes modify (each refusal is
recorded by OnKernelBlockEventInternal), and a raw modification count is a weaker
signal than the detectors that run today. Those are asserted present below, so
this removal cannot be paired with a later loss of real ransomware detection:
  - RansomwareWiring starts RansomwareDetector with the subsystem,
  - BehaviorAnalyzer scores ransomware behaviour by default,
  - the driver's PostWrite path raises FilterMessageType_RansomwareAlert and the
    service routes it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FP_CPP = ROOT / "src/PhantomCore/SelfProtection/FileProtection.cpp"
FP_HPP = ROOT / "src/PhantomCore/SelfProtection/FileProtection.hpp"
WIRING = ROOT / "src/PhantomCore/RansomwareProtection/RansomwareWiring.cpp"
BEHAVIOR_HPP = ROOT / "src/PhantomCore/Core/Engine/BehaviorAnalyzer.hpp"
POSTWRITE = ROOT / "PhantomSensor/PhantomSensor/Callbacks/FileSystem/PostWrite.c"
IPC = ROOT / "src/PhantomCore/Communication/IPCManager.cpp"
SERVICE = ROOT / "src/PhantomCore/Service/AntivirusService.cpp"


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


def code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


def function_body(text: str, signature: str) -> str:
    start = text.find(signature)
    if start < 0:
        return ""
    brace = text.find("{", start)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
    return ""


REMOVED = (
    "RansomwareMonitorThread", "TrackFileModification", "DetectRansomwareBehavior",
    "m_modificationTracking", "enableRansomwareProtection", "RansomwareDetection",
    "RansomwareCallback", "EnableRansomwareProtection", "GetRansomwareDetections",
    "RANSOMWARE_MODIFICATION_THRESHOLD", "m_ransomwareThread",
)


class FileProtectionHasNoRansomwareTracker(unittest.TestCase):
    def test_the_tracker_stays_removed(self):
        for path in (FP_CPP, FP_HPP, SERVICE):
            text = code(path)
            back = [name for name in REMOVED if re.search(r"\b" + name + r"\b", text)]
            self.assertEqual(back, [], f"{path.name} brings back the inert tracker: {back}")

    def test_the_self_protection_it_watched_is_still_recorded(self):
        body = function_body(code(FP_CPP), "void FileProtectionImpl::OnKernelBlockEventInternal(")
        self.assertTrue(body, "OnKernelBlockEventInternal not found")
        self.assertIn("FileProtectionEventType::OperationBlocked", body,
                      "kernel refusals on the product's files are no longer recorded as blocked")
        self.assertRegex(body, r"RecordEvent\s*\(\s*event\s*\)")

    def test_real_ransomware_detection_stays_on_the_active_path(self):
        self.assertRegex(code(WIRING), r"=\s*RansomwareDetector_Init\s*\(\s*\)\s*;",
                         "RansomwareWiring no longer starts RansomwareDetector")
        self.assertRegex(code(BEHAVIOR_HPP), r"bool\s+detectRansomware\s*=\s*true\s*;",
                         "BehaviorAnalyzer no longer scores ransomware behaviour by default")
        self.assertIn("FilterMessageType_RansomwareAlert", code(POSTWRITE),
                      "the driver's PostWrite path no longer raises ransomware alerts")
        self.assertRegex(code(IPC), r"case\s+FilterMessageType_RansomwareAlert\s*:",
                         "the service no longer routes the driver's ransomware alerts")


if __name__ == "__main__":
    unittest.main()
