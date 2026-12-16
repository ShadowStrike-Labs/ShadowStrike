#!/usr/bin/env python3
"""Guard: ROPProtection does not push its gadget table to the driver (task 363).

PushRopBlacklistToKernel sent [count][17-byte GadgetPattern x N] as
FilterMessageType_PushPatternDatabase. That handler expects a
SHADOWSTRIKE_PUSH_BATCH_HEADER followed by SHADOWSTRIKE_PUSH_HASH_ENTRY records,
and loads them as hash IOCs into the IOC matcher, so the frame failed validation;
and a correctly framed push would still have been wrong, because a hash matcher
cannot use ret/pop byte sequences. The method had no caller and was removed.

ROP detection is unaffected and asserted present: the gadget table drives the
user-mode ContainsGadgetPattern check, and kernel memory alerts still reach
ProcessKernelMemoryAlert.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Exploits/ROPProtection.cpp"
HPP = ROOT / "src/PhantomCore/Exploits/ROPProtection.hpp"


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


class RopProtectionSendsNoPatternPush(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = strip_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_the_pattern_push_stays_removed(self):
        for token in ("PushRopBlacklistToKernel", "FilterMessageType_PushPatternDatabase",
                      "SendToKernel("):
            self.assertNotIn(token, self.cpp, f"{token} is back in ROPProtection.cpp")
            self.assertNotIn(token, self.hpp, f"{token} is back in ROPProtection.hpp")

    def test_user_mode_rop_detection_remains(self):
        self.assertIn("constexpr GadgetPattern ROP_GADGET_PATTERNS[]", self.cpp)
        self.assertIn("bool ROPProtectionImpl::ContainsGadgetPattern(", self.cpp)
        self.assertIn("for (const auto& pattern : ROP_GADGET_PATTERNS)", self.cpp,
                      "the gadget table no longer drives ContainsGadgetPattern")
        self.assertIn("ProcessKernelMemoryAlert(", self.hpp,
                      "kernel memory alerts no longer reach ROPProtection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
