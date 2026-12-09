#!/usr/bin/env python3
"""Contract: a backup that cannot fit leaves the vault Full, not a write error
(task 304).

VaultStatus declares eight states but only four were ever assigned; Full (6) was
printable but never produced, so an out-of-space backup surfaced as a raw write
error partway through PerformBackup instead of a vault state the UI can explain.

CreateBackup now does a pre-flight capacity check before launching the worker:
EstimateBackupSize against fs::space, reduced by the vault's logical cap via the
pure VaultAvailableBytes helper (unit-tested in BackupVaultState_Tests.cpp). On a
shortfall it sets VaultStatus::Full and fails; when the volume has room again it
clears a prior Full back to Ready. The gate is widened to let Full back in so it
can recover.

These pin that the transition is wired into CreateBackup (the arithmetic is
proven by the gtest), and that the Full assignment is a PRE-FLIGHT decision -
before the worker thread is dispatched - not a post-hoc relabel. Deliberately NOT
pinned: the Error/Unlocked/Initializing states, which the task holds for a
separate fault-model pass.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "src/Products/Community/PhantomHome/Backup"
CPP = BASE / "BackupManager.cpp"
HPP = BASE / "BackupManager.hpp"

# The Impl method, not the BackupManager:: wrapper that forwards to it.
IMPL_SIG = "std::string CreateBackup(const std::vector<BackupSource>& sources,"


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


class VaultFullState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hpp = HPP.read_text(encoding="utf-8", errors="surrogateescape")
        cpp = _strip_c_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.cpp = cpp
        cls.body = _function_body(cpp, IMPL_SIG)

    def test_extraction_is_not_vacuous(self):
        # Prove the right function was isolated: it is substantial and ends by
        # dispatching the backup worker. If this breaks, every check below is
        # looking at the wrong text.
        self.assertGreater(len(self.body), 1500)
        self.assertIn("PerformBackup", self.body)
        self.assertIn("m_workerThreads.emplace_back", self.body)

    def test_capacity_helper_is_declared(self):
        self.assertRegex(
            self.hpp,
            r"uint64_t\s+VaultAvailableBytes\s*\(\s*uint64_t",
            "the pure capacity helper VaultAvailableBytes is no longer declared")

    def test_preflight_consults_estimate_against_free_space(self):
        self.assertIn("EstimateBackupSize(sources)", self.body,
                      "the backup size estimate is no longer computed")
        self.assertRegex(self.body, r"fs::space\(\s*vaultPath",
                         "free space on the vault volume is no longer queried")
        self.assertIn("VaultAvailableBytes(", self.body,
                      "the capacity helper is no longer consulted")

    def test_shortfall_sets_full_and_fails(self):
        self.assertIn("m_vaultInfo.status = VaultStatus::Full;", self.body,
                      "a backup that does not fit no longer sets the vault Full")
        # The Full branch reports the dedicated error code and bails. The message
        # is built from several concatenated literals, so match the pieces.
        self.assertIn('"Vault is full', self.body,
                      "the Full shortfall no longer reports a 'Vault is full' reason")
        self.assertRegex(self.body, r",\s*111\)",
                         "the Full shortfall no longer uses the dedicated error code 111")
        full_at = self.body.find("m_vaultInfo.status = VaultStatus::Full;")
        code_at = self.body.find(", 111)")
        self.assertLess(full_at, code_at,
                        "the Full state is set after the error is reported, not before it")

    def test_full_is_decided_before_the_worker_is_dispatched(self):
        full_at = self.body.find("m_vaultInfo.status = VaultStatus::Full;")
        worker_at = self.body.find("m_workerThreads.emplace_back")
        self.assertNotEqual(full_at, -1)
        self.assertNotEqual(worker_at, -1)
        self.assertLess(full_at, worker_at,
                        "Full is set after the worker launches, so it is a "
                        "post-hoc relabel, not the pre-flight check the task asks for")

    def test_full_recovers_to_ready_when_space_returns(self):
        # The gate must let a Full vault back in, and the check must clear it.
        self.assertRegex(
            self.body,
            r"entryStatus\s*!=\s*VaultStatus::Ready\s*&&\s*entryStatus\s*!=\s*VaultStatus::Full",
            "CreateBackup no longer lets a Full vault through to be re-evaluated")
        self.assertRegex(
            self.body,
            r"entryStatus\s*==\s*VaultStatus::Full",
            "the recovery branch keyed on a prior Full is gone")
        self.assertIn("m_vaultInfo.status = VaultStatus::Ready;", self.body,
                      "a vault with room again is never cleared back to Ready")

    def test_error_and_unlocked_states_left_for_the_fault_model_pass(self):
        # Scope guard: this change is Full only. If a later edit starts producing
        # Error here without the fault model, that is a different task (304 defers
        # it) and this flags the drift.
        self.assertNotIn("m_vaultInfo.status = VaultStatus::Error;", self.body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
