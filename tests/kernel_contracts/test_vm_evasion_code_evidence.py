#!/usr/bin/env python3
"""Guard: the VM-evasion code scan convicts on techniques, not mnemonics (task 395).

VMEvasionDetector::AnalyzeCodeBuffer used to convict on any decoded privileged mnemonic,
two CPUIDs within 50 instructions, or two RDTSCs within 200, and summed per-mnemonic
weights into the score. Replayed over 1,882 benign executables those predicates convicted
877, among them svchost.exe, dllhost.exe, SearchProtocolHost.exe (MSVC CRT feature
detection) and the product's own tray (a switch-table entry decoded as `in eax, 6Fh`).

The verdict is now the four technique flags, the plain TSC pair only scores, and the
score is a noisy-OR over technique classes. These checks keep the mnemonic-presence
design from coming back; the behaviour itself is pinned by the
VMEvasionDetector_CodeDecode gtests.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/AntiEvasion/VMEvasionDetector.cpp"
HPP = ROOT / "src/PhantomCore/AntiEvasion/VMEvasionDetector.hpp"
SRC = ROOT / "src"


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


class VmEvasionConvictsOnTechniques(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = strip_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_the_verdict_is_exactly_the_four_technique_flags(self):
        body = function_body(self.cpp, "bool VMEvasionDetector::IsAntiVMEvasion(")
        self.assertTrue(body, "IsAntiVMEvasion definition not found")
        flags = set(re.findall(r"code\.(\w+)", body))
        self.assertEqual(
            flags,
            {"hasVmwareBackdoor", "hasHypervisorCpuidLeaf", "hasVmExitTiming",
             "hasDescriptorTableProbe"},
            "IsAntiVMEvasion must convict on the four technique flags and nothing else; "
            "counts include CPU feature detection and decoded data, and the plain TSC pair "
            "is what OpenSSL's entropy loop does",
        )

    def test_no_mnemonic_list_drives_detection(self):
        hits = [p.relative_to(ROOT).as_posix()
                for p in SRC.rglob("*.[ch]pp")
                if "ANTI_VM_MNEMONICS" in strip_comments(
                    p.read_text(encoding="utf-8", errors="surrogateescape"))]
        self.assertEqual(hits, [], "a mnemonic-presence list is back in " + ", ".join(hits))

    def test_the_score_is_not_a_sum_of_mnemonic_weights(self):
        body = function_body(self.cpp, "bool VMEvasionDetector::AnalyzeCodeBuffer(")
        self.assertTrue(body, "AnalyzeCodeBuffer definition not found")
        self.assertNotRegex(
            self.cpp, r"score\s*\+=\s*GetInstructionEvasionScore",
            "per-mnemonic weights are summed into the score again; repetition must not "
            "inflate it - the CRT's three CPUIDs alone reached 100 that way")
        self.assertIn("CodeEvidenceScan", body,
                      "AnalyzeCodeBuffer no longer runs the technique scan")

    def test_the_removed_predicates_stay_removed(self):
        for name in ("hasCpuidLoop", "hasRdtscSandwich", "hasPrivilegedInstructions"):
            self.assertNotRegex(self.hpp + self.cpp, r"\b" + name + r"\b",
                                f"{name} convicted benign images and must not return")

    def test_protocol_constants_and_data_markers_are_present(self):
        for constant in ("0x564D5868u", "0x5658u", "0x5659u", "0x40000000u", "0x4FFFFFFFu"):
            self.assertIn(constant, self.cpp, f"{constant} missing from the technique scan")
        marker = function_body(self.cpp, "bool IsDataMarker(")
        self.assertTrue(marker, "IsDataMarker not found")
        self.assertRegex(marker, r"0xE4\s*&&\s*ins\.opcode\s*<=\s*0xE7",
                         "8-bit-port IN/OUT is no longer treated as decoded data")
        self.assertRegex(marker, r"opcode\s*==\s*0x00\s*&&\s*ins\.has_modrm\s*&&\s*"
                                 r"ins\.modrm\s*==\s*0x00",
                         "the zero word is no longer treated as decoded data")


if __name__ == "__main__":
    unittest.main()
