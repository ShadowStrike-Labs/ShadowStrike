#!/usr/bin/env python3
"""Contract: USB file scanning delegates to ScanEngine under the TOCTOU lock (task 237).

USBScanner ran three detection phases (hash, YARA, byte-pattern) while ScanEngine
exposes fifteen stages (whitelist, signature, heuristic, ML, emulation, packer, ...).
Removable media - the likeliest arrival point for unknown content - therefore got the
thinnest detection in the product. ScanFile now adds a fourth phase that calls
ScanEngine::QuickScanFile WHILE the FILE_SHARE_READ handle is still open, so the
engine's path-based re-open is protected by the same TOCTOU lock the earlier phases
rely on.

Pinned here, because each is easy to get wrong:
  - the delegation is guarded by HasInstance() (a USB insert can precede engine init),
  - it happens BEFORE the handle is closed (under the lock), and
  - the three original phases are NOT removed (coverage is added, never deleted).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/Products/Community/PhantomHome/USB_Protection/USBScanner.cpp"
HPP = ROOT / "src/Products/Community/PhantomHome/USB_Protection/USBScanner.hpp"


def _strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", s)


def _function_body(code: str, signature_fragment: str) -> str:
    start = code.find(signature_fragment)
    assert start != -1, f"{signature_fragment!r} not found"
    brace = code.find("{", start)
    depth, i = 0, brace
    while i < len(code):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
        i += 1
    raise AssertionError("unbalanced braces")


class UsbScanReachesEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp_raw = CPP.read_text(encoding="utf-8", errors="surrogateescape")
        cls.cpp = _strip_c_comments(cls.cpp_raw)
        cls.hpp = _strip_c_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.scanfile = _function_body(cls.cpp, "FileScanResultInfo ScanFile(const fs::path")

    def test_includes_scanengine(self):
        self.assertIn('#include "PhantomCore/Core/Engine/ScanEngine.hpp"', self.cpp,
                      "USBScanner does not include ScanEngine")

    def test_scanfile_delegates_to_the_engine(self):
        self.assertIn("ScanEngine::Instance().QuickScanFile", self.scanfile,
                      "ScanFile does not delegate to ScanEngine::QuickScanFile")
        self.assertIn("ScanEngine::HasInstance()", self.scanfile,
                      "the engine delegation is not guarded by HasInstance() - a USB "
                      "insert can precede engine init")
        # HasInstance must be checked BEFORE Instance() is called.
        self.assertLess(
            self.scanfile.index("ScanEngine::HasInstance()"),
            self.scanfile.index("ScanEngine::Instance()"),
            "Instance() is reached without the HasInstance() guard")

    def test_delegation_runs_under_the_toctou_lock(self):
        # The engine call must happen while the FILE_SHARE_READ handle is still
        # open - i.e. before fileHandle.Close() - or the path-based re-open loses
        # the TOCTOU property the lock exists to provide.
        self.assertIn("fileHandle.Close()", self.scanfile)
        self.assertLess(
            self.scanfile.index("QuickScanFile"),
            self.scanfile.index("fileHandle.Close()"),
            "the engine delegation happens AFTER the handle is closed, losing the "
            "TOCTOU lock")

    def test_engine_verdict_is_mapped_to_a_threat(self):
        # Convicts on the engine's own confirmed/suspicious verdicts and records it.
        # (The engine ScanVerdict's confirmed-malware member is Infected, not
        # Malicious - the comm-layer enum of the same name has Malicious; using the
        # wrong one is a real hazard this pins.)
        self.assertIn("EngineVerdict::Infected", self.scanfile,
                      "the engine's confirmed-malware verdict (Infected) is not consumed")
        self.assertIn("engineMatches.fetch_add", self.scanfile,
                      "an engine conviction is not counted")
        self.assertIn("FileScanResult::Infected", self.scanfile)

    def test_original_three_phases_are_not_deleted(self):
        # Detection integrity: the delegation ADDS a layer; it must not replace the
        # hash / YARA / pattern phases, whose hash phase uses the digest taken from
        # the locked handle and which no path-based call can reproduce.
        for marker in ("m_hashStore", "m_signatureStore", "m_patternStore"):
            self.assertIn(marker, self.scanfile,
                          f"an original USB detection phase ({marker}) was removed")

    def test_engine_counter_is_fully_wired(self):
        # The new per-phase counter must reset, snapshot and serialise like the others.
        self.assertRegex(self.hpp, r"std::atomic<uint64_t>\s+engineMatches\{0\}",
                         "engineMatches atomic missing from USBScanStatistics")
        self.assertRegex(self.hpp, r"uint64_t\s+engineMatches\s*=\s*0;",
                         "engineMatches missing from the snapshot struct")
        self.assertIn("engineMatches.store(0", self.cpp,
                      "engineMatches is not cleared by Reset() - it would persist "
                      "across a statistics reset")
        self.assertIn('json["engineMatches"]', self.cpp,
                      "engineMatches is not serialised in ToJson")


if __name__ == "__main__":
    unittest.main(verbosity=2)
