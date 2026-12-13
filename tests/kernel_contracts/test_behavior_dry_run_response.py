#!/usr/bin/env python3
"""Contract: the behavioural auto-response runs in dry-run, measuring without
acting, until its false-positive rate is known (task 142).

Automatic suspend/terminate of processes on behavioural scoring is built and
guarded but must not be switched on blind: its false-positive rate on legitimate
software is unmeasured, and a sibling file heuristic once convicted 14 Microsoft
binaries in 29 seconds. So dryRunAutoResponse ships on and the real action flags
ship off: a verdict that a fully-enabled auto-response WOULD suspend or terminate
is logged and counted (intendedResponsesInDryRun) without ever touching the
process, so the engine's false positives can be found and fixed in the heuristics
before termination is ever enabled.

These pin that the dry-run path records without acting (it calls LogIntendedResponse,
never PerformAction), that LogIntendedResponse is zero-touch, and that the shipped
config defaults are measure-on / act-off.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Core/Engine/BehaviorAnalyzer.cpp"
HPP = ROOT / "src/PhantomCore/Core/Engine/BehaviorAnalyzer.hpp"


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


class BehaviorDryRunResponse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = _strip_c_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = HPP.read_text(encoding="utf-8", errors="surrogateescape")
        cls.log_body = _function_body(cls.cpp, "BehaviorAnalyzer::LogIntendedResponse")

    def test_extraction_is_not_vacuous(self):
        self.assertIn("intendedResponsesInDryRun", self.log_body)
        self.assertGreater(len(self.log_body), 80)

    def test_dry_run_branch_records_and_does_not_act(self):
        # The gate: when the real flags are off and dry-run is on, a would-be
        # suspend/terminate is routed to LogIntendedResponse, never PerformAction.
        self.assertRegex(
            self.cpp,
            r"else\s+if\s*\(\s*config\.dryRunAutoResponse\s*&&\s*"
            r"verdict->action\s*>=\s*RecommendedAction::Suspend\s*\)\s*\{\s*"
            r"LogIntendedResponse\(\*verdict\)",
            "the dry-run gate no longer routes a would-be action to "
            "LogIntendedResponse without acting")

    def test_log_intended_response_is_zero_touch(self):
        # It counts and logs; it must not enter the action path in any form.
        self.assertIn("intendedResponsesInDryRun.fetch_add", self.log_body,
                      "LogIntendedResponse no longer counts the intended action")
        for forbidden in ("PerformAction(", "m_terminationCallback", "responder",
                          "Terminate(", "Suspend("):
            self.assertNotIn(
                forbidden, self.log_body,
                f"LogIntendedResponse calls {forbidden!r} - the measurement path "
                f"must never touch the process")

    def test_config_default_is_measure_on_action_off(self):
        self.assertRegex(self.hpp, r"bool\s+dryRunAutoResponse\s*=\s*true\s*;",
                         "the dry-run measurement is no longer on by default")
        self.assertRegex(self.hpp, r"bool\s+autoTerminateOnCritical\s*=\s*false\s*;",
                         "auto-terminate is no longer off by default")
        self.assertRegex(self.hpp, r"bool\s+autoSuspendOnBlock\s*=\s*false\s*;",
                         "auto-suspend is no longer off by default")


if __name__ == "__main__":
    unittest.main(verbosity=2)
