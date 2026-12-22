#!/usr/bin/env python3
"""Guard: AlertSystem::Shutdown wakes both of its threads and joins them (task 442).

The 1.0.125 service stop stalled in AlertSystem::Shutdown: the escalation thread slept
30 s at a time with std::this_thread::sleep_for, which no notification can end, and
Shutdown joined it. The AlertSystemShutdownTest gtests pin the behaviour; these checks
pin what no gtest can reach deterministically: the escalation thread waits on a condition
variable whose predicate is the stop flag, Shutdown sends each notification while holding
the waiter's mutex, so a thread about to wait cannot miss it, and both threads are joined
rather than abandoned.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Communication/AlertSystem.cpp"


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


class AlertSystemShutdownWakesItsThreads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.escalation = function_body(code, "void AlertSystemImpl::EscalationLoop()")
        cls.shutdown = function_body(code, "void AlertSystemImpl::Shutdown()")

    def test_the_escalation_thread_waits_on_its_condition_variable(self):
        self.assertTrue(self.escalation, "AlertSystemImpl::EscalationLoop not found")
        self.assertNotIn("sleep_for", self.escalation,
                         "the escalation thread sleeps again; Shutdown cannot wake a sleep")
        self.assertRegex(
            self.escalation,
            r"std::unique_lock\s+lock\(m_escalationMutex\);\s*"
            r"m_escalationCV\.wait_for\(\s*lock\s*,[^;]*!m_running\.load\(",
            "the escalation wait must use m_escalationCV with the stop flag as its predicate")

    def test_shutdown_notifies_each_waiter_under_its_mutex(self):
        self.assertTrue(self.shutdown, "AlertSystemImpl::Shutdown not found")
        for mutex, cv in (("m_queueMutex", "m_queueCV"), ("m_escalationMutex", "m_escalationCV")):
            self.assertRegex(
                self.shutdown,
                r"\{\s*std::lock_guard\s+lock\(" + mutex + r"\);\s*" + cv + r"\.notify_all\(\);\s*\}",
                f"Shutdown must notify {cv} while holding {mutex}")
        store = self.shutdown.find("m_running.store(false")
        first_notify = self.shutdown.find("notify_all")
        self.assertTrue(0 <= store < first_notify, "the stop flag must be cleared before the notifications")

    def test_shutdown_joins_both_threads(self):
        for thread in ("m_workerThread", "m_escalationThread"):
            self.assertIn(thread + ".join();", self.shutdown, f"Shutdown no longer joins {thread}")
        self.assertNotIn(".detach()", self.shutdown, "Shutdown abandons a thread instead of joining it")


if __name__ == "__main__":
    unittest.main()
