#!/usr/bin/env python3
"""Guard: the service never accepts an SCM pause or continue (task 441).

A paused service paused real-time protection with no time limit, so any administrator's
`sc pause` switched protection off until someone sent a continue.
AntivirusService::ControlsAccepted no longer offers SERVICE_ACCEPT_PAUSE_CONTINUE, so the
SCM refuses both controls with ERROR_INVALID_SERVICE_CONTROL (1052) without contacting
the service. The AntivirusServiceTest gtests pin the function's value and the handler's
return codes; these checks pin the wiring no gtest can reach: the status reported to the
SCM takes its controls from that function alone, nothing else in the service offers
pause, and the handler routes neither control anywhere.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Service/AntivirusService.cpp"
HPP = ROOT / "src/PhantomCore/Service/AntivirusService.hpp"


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


def read_code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class ServiceNeverAcceptsPause(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = read_code(CPP)
        cls.hpp = read_code(HPP)
        cls.status = function_body(
            cls.cpp, "void AntivirusService::SetServiceStatus(DWORD currentState, DWORD win32ExitCode, DWORD waitHint)")
        cls.handler = function_body(
            cls.cpp, "DWORD WINAPI AntivirusService::ServiceCtrlHandler(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context)")

    def test_nothing_in_the_service_offers_pause(self):
        for name, code in (("AntivirusService.cpp", self.cpp), ("AntivirusService.hpp", self.hpp)):
            self.assertNotIn("SERVICE_ACCEPT_PAUSE_CONTINUE", code,
                             f"{name} offers the SCM pause and continue again")

    def test_the_reported_controls_come_from_controls_accepted_alone(self):
        self.assertTrue(self.status, "AntivirusService::SetServiceStatus not found")
        # Plain and compound assignments alike; a comparison (==) is not one.
        assignments = re.findall(r"dwControlsAccepted\s*([|&^+\-]?=)(?!=)\s*([^;]*);", self.cpp)
        self.assertEqual([("=", "ControlsAccepted(currentState)")],
                         [(op, value.strip()) for op, value in assignments],
                         "the status reported to the SCM must take its controls from "
                         "ControlsAccepted and from nowhere else")
        self.assertIn("m_serviceStatus.dwControlsAccepted = ControlsAccepted(currentState);", self.status)

    def test_the_handler_routes_neither_pause_nor_continue(self):
        self.assertTrue(self.handler, "AntivirusService::ServiceCtrlHandler not found")
        for control in ("SERVICE_CONTROL_PAUSE", "SERVICE_CONTROL_CONTINUE"):
            self.assertNotIn(control, self.handler, f"ServiceCtrlHandler handles {control} again")
        self.assertRegex(self.handler, r"default:\s*return ERROR_CALL_NOT_IMPLEMENTED;")


if __name__ == "__main__":
    unittest.main()
