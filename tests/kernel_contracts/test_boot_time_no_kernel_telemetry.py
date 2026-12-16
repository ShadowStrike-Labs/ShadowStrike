#!/usr/bin/env python3
"""Guard: BootTimeAnalyzer reports no kernel boot telemetry (task 363).

QueryKernelBootTelemetry sent a correctly framed FilterMessageType_QueryDriverStatus
query and then read the reply as a private 24-byte struct {driverVersion,
driverState, elamActive, bootDriverCount, kernelBootTimeMs}. The driver answers
[SHADOWSTRIKE_MESSAGE_HEADER][SHADOWSTRIKE_DRIVER_STATUS], which has no ELAM,
boot-driver or boot-time field, so a successful call would have read header bytes
as "ELAM active" and "kernel boot time". The method had no caller; it was removed
with the cached data it populated and the consumer branches that could never be
taken.

This fails if BootTimeAnalyzer queries the driver again or regains a kernel boot
data cache. The behaviour that remains is asserted: ELAM state comes from its
registration, and GetShadowStrikeBootImpact reports the last analysis or zero.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Core/System/BootTimeAnalyzer.cpp"
HPP = ROOT / "src/PhantomCore/Core/System/BootTimeAnalyzer.hpp"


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
    for j in range(i, len(source)):
        if source[j] == "{":
            depth += 1
        elif source[j] == "}":
            depth -= 1
            if depth == 0:
                return source[i:j + 1]
    raise AssertionError(f"unbalanced body for {signature!r}")


class BootTimeAnalyzerHasNoKernelTelemetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = strip_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_no_driver_query_or_kernel_boot_cache(self):
        for token in ("QueryKernelBootTelemetry", "FilterMessageType_QueryDriverStatus",
                      "SendToKernel(", "m_kernelBootData", "KernelBootData",
                      "kernelQueriesPerformed", "IPCManager"):
            self.assertNotIn(token, self.cpp, f"{token} is back in BootTimeAnalyzer.cpp")
            self.assertNotIn(token, self.hpp, f"{token} is back in BootTimeAnalyzer.hpp")

    def test_the_remaining_sources_are_real(self):
        elam = body_of(self.cpp, "void CheckELAMLoaded(BootSecurityStatus& status) const")
        self.assertIn("ELAM_REG_PATH", elam, "ELAM state no longer comes from its registration")
        impact = body_of(self.cpp,
                         "std::chrono::milliseconds BootTimeAnalyzer::GetShadowStrikeBootImpact() const")
        self.assertIn("m_lastAnalysis->shadowStrikeImpact", impact)
        self.assertIn("return std::chrono::milliseconds(0);", impact)


if __name__ == "__main__":
    unittest.main(verbosity=2)
