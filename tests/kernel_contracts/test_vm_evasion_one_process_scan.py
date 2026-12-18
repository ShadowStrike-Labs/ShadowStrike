#!/usr/bin/env python3
"""Guard: one process scan for anti-VM code, and it keeps every region (task 404).

VMEvasionDetector::AnalyzeProcessExtended walked a process's executable regions and decoded
each into the same result, and AnalyzeCodeBuffer begins by resetting its result, so only the
last region's findings survived. Nothing called it. AnalyzeProcessAntiVMBehavior, the scan
RealTimeProtection runs, walks the same regions with the same decoder, gives each region its
own result and merges them: technique flags OR-ed, the score the maximum. The broken copy is
removed with the result type and the config fields only it read, so ExtendedAnalysisConfig
declares nothing that nothing reads.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/AntiEvasion/VMEvasionDetector.cpp"
HPP = ROOT / "src/PhantomCore/AntiEvasion/VMEvasionDetector.hpp"
RTP = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.cpp"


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


def body_span(code: str, signature: str):
    start = code.find(signature)
    if start < 0:
        return None
    brace = code.find("{", start)
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return brace, i + 1
    return None


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class OneProcessScanKeepsEveryRegion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = read(CPP)
        cls.hpp = read(HPP)
        cls.scan = body_span(cls.cpp, "bool VMEvasionDetector::AnalyzeProcessAntiVMBehavior(")

    def test_the_scan_is_found(self):
        self.assertIsNotNone(self.scan, "AnalyzeProcessAntiVMBehavior not found")

    def test_the_broken_copy_is_gone(self):
        for name in ("AnalyzeProcessExtended", "ExtendedProcessAnalysis"):
            self.assertFalse(name in self.cpp, name + " is back in VMEvasionDetector.cpp")
            self.assertFalse(name in self.hpp, name + " is back in VMEvasionDetector.hpp")

    def test_only_the_scan_walks_a_process_address_space(self):
        start, end = self.scan
        walks = [m.start() for m in re.finditer(r"\bVirtualQueryEx\s*\(", self.cpp)]
        self.assertTrue(walks, "AnalyzeProcessAntiVMBehavior no longer walks the process")
        outside = [pos for pos in walks if not start <= pos < end]
        self.assertEqual([], outside,
                         "a second function walks a process for anti-VM code; the one "
                         "RealTimeProtection runs is AnalyzeProcessAntiVMBehavior")
        self.assertIn("AnalyzeProcessAntiVMBehavior(", read(RTP))

    def test_each_region_is_decoded_into_its_own_result_and_merged(self):
        start, end = self.scan
        body = self.cpp[start:end]
        declared = body.find("CodeAnalysisResult regionResult;")
        decoded = body.find("AnalyzeCodeBuffer(bufferSpan, regionBase, targetIs64Bit,")
        self.assertGreater(declared, 0, "the per-region result is gone")
        self.assertGreater(decoded, declared, "a region is decoded into a result shared across regions")
        self.assertRegex(body[decoded:decoded + 200], r"targetIs64Bit,\s*regionResult,\s*codeConfig\)")
        self.assertIn("agg.evasionScore = std::max(agg.evasionScore, regionResult.evasionScore);", body)
        for flag in ("hasVmwareBackdoor", "hasHypervisorCpuidLeaf", "hasVmExitTiming", "hasDescriptorTableProbe"):
            self.assertRegex(body, rf"agg\.{flag}\s*=\s*agg\.{flag}\s*\|\|\s*regionResult\.{flag}",
                             flag + " found in one region is lost when the next is decoded")
        self.assertIn("IsAntiVMEvasion(agg)", body)

    def _scopes_holding_the_config(self):
        """Code that holds an ExtendedAnalysisConfig: every function taking one as `config`,
        and CodeEvidenceScan, which keeps it as `m_config`. A read elsewhere is of another
        struct's field of the same name (ProcessAnalysisConfig also has a timeoutMs)."""
        scopes = []
        for m in re.finditer(r"\b\w+\s+VMEvasionDetector::\w+\s*\(([^{;]*)\)\s*(?:const\s*)?\{", self.cpp):
            if "const ExtendedAnalysisConfig& config" in m.group(1):
                span = body_span(self.cpp, m.group(0))
                scopes.append(self.cpp[span[0]:span[1]])
        scan = re.search(r"class\s+CodeEvidenceScan\s*\{", self.cpp)
        self.assertIsNotNone(scan, "CodeEvidenceScan not found")
        span = body_span(self.cpp, scan.group(0))
        scopes.append(self.cpp[span[0]:span[1]])
        return scopes

    def test_every_extended_analysis_option_is_read(self):
        struct = re.search(r"struct\s+ExtendedAnalysisConfig\s*\{(.*?)\};", self.hpp, re.S)
        self.assertIsNotNone(struct, "ExtendedAnalysisConfig not found")
        fields = re.findall(r"\b(\w+)\s*(?:=[^;]*)?;", struct.group(1))
        self.assertGreaterEqual(len(fields), 8, f"parsed too few fields: {fields}")
        scopes = self._scopes_holding_the_config()
        self.assertGreaterEqual(len(scopes), 4, "expected AnalyzeCodeBuffer, AnalyzePEFile, "
                                                "AnalyzePEFilesBatch and CodeEvidenceScan")
        unread = [f for f in fields
                  if not any(re.search(rf"\b(?:m_)?config\.{f}\b(?!\s*=(?!=))", s) for s in scopes)]
        self.assertEqual([], unread, "options nothing reads promise behaviour that does not exist")


if __name__ == "__main__":
    unittest.main()
