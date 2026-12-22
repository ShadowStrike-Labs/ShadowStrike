#!/usr/bin/env python3
"""Guard: the [DED-CB] log line carries the detection's technical details (task 423).

RealTimeProtection's DebuggerEvasionDetector callback logged description, confidence and
severity, but not technicalDetails, so the evidence behind a detection (the address, the
flag value, the handle holder) never reached the log. The line now carries the details
through Detail::BoundedLogField, which bounds them and escapes what could end or forge a
log line; its behaviour is pinned by the BoundedLogFieldTests gtests. These checks pin the
call site and the bound, which no unit test reaches.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.cpp"
HPP = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.hpp"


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


def call_at(code: str, anchor: str) -> str:
    """The text of the parenthesised call that contains `anchor`, from its opening paren."""
    at = code.find(anchor)
    if at < 0:
        return ""
    start = code.rfind("(", 0, at)
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return code[start:i + 1]
    return ""


class DedCallbackDetailsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8"))
        cls.header = strip_comments(HPP.read_text(encoding="utf-8"))
        cls.line = call_at(cls.code, '"[DED-CB] ')

    def test_the_line_logs_the_details_through_the_bounded_field(self):
        self.assertTrue(self.line, "the [DED-CB] log call is gone")
        self.assertEqual(1, self.code.count('"[DED-CB] '), "a second [DED-CB] line exists")
        fmt = re.search(r'"(\[DED-CB\][^"]*)"', self.line).group(1)
        self.assertTrue(fmt.endswith(" details={}"), "the line no longer ends with the details: " + fmt)
        self.assertEqual(fmt.count("{"), 5, "placeholders changed: " + fmt)
        self.assertRegex(
            self.line,
            r"Utils::StringUtils::ToNarrow\(\s*Detail::BoundedLogField\(\s*detection\.technicalDetails\s*,"
            r"\s*Detail::kDetectionDetailsLogLimit\s*\)\s*\)\s*\)$",
            "the details are not passed through Detail::BoundedLogField with the log limit")
        self.assertEqual(1, self.line.count("technicalDetails"),
                         "the details reach the line by another route as well")

    def test_the_bound_is_a_small_constant(self):
        limit = re.search(r"inline\s+constexpr\s+std::size_t\s+kDetectionDetailsLogLimit\s*=\s*(\d+)\s*;",
                          self.header)
        self.assertIsNotNone(limit, "kDetectionDetailsLogLimit is gone or no longer a constant")
        self.assertTrue(64 <= int(limit.group(1)) <= 1024,
                        "the details bound is outside 64..1024 characters: " + limit.group(1))


if __name__ == "__main__":
    unittest.main()
