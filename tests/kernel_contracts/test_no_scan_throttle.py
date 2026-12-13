#!/usr/bin/env python3
"""Guard: the GameMode scan throttle stays deleted (task 287).

PerformanceOptimizer carried a fully-built scan rate-limiter (ShouldThrottleScan,
a scanRateLimit per profile, a sliding-window member set) that nothing ever
called. Its profiles would have dropped the Silent/"game mode" to one scan per
second - effectively no real-time protection - the moment it was wired. Per the
owner's call, performance comes from efficiency (caching, trust fast-paths),
never from skipping scans, so the mechanism was removed rather than wired.

This fails if a scan throttle creeps back. The CPU/disk/IO advisory throttle
(cpuUsageLimit, diskThroughputMBps, the CPU job object) is a separate, real
mechanism and is deliberately left intact - asserted present so this guard is not
vacuously green over an emptied file.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "src/Products/Community/PhantomHome/GameMode"
HPP = BASE / "PerformanceOptimizer.hpp"
CPP = BASE / "PerformanceOptimizer.cpp"
TESTS = ROOT / "tests/unit/home_unit/GameModeIdentity_Tests.cpp"

# Tokens that only the deleted scan throttle used.
FORBIDDEN = ("ShouldThrottleScan", "scanRateLimit", "DEFAULT_SCAN_RATE_LIMIT",
             "m_scanRateLimit", "m_scanRateMutex", "m_scansThisSecond",
             "m_scanWindowStart")


class NoScanThrottle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hpp = HPP.read_text(encoding="utf-8", errors="surrogateescape")
        cls.cpp = CPP.read_text(encoding="utf-8", errors="surrogateescape")
        cls.tests = TESTS.read_text(encoding="utf-8", errors="surrogateescape")

    def test_scan_throttle_symbols_are_gone(self):
        for token in FORBIDDEN:
            for name, text in (("hpp", self.hpp), ("cpp", self.cpp),
                               ("tests", self.tests)):
                self.assertNotIn(
                    token, text,
                    f"the deleted scan throttle symbol {token!r} is back in "
                    f"PerformanceOptimizer {name}; a scan rate-limiter suppresses "
                    f"real-time protection and was removed by task 287")

    def test_the_other_throttle_mechanism_is_left_intact(self):
        # Non-vacuity: the CPU/disk advisory throttle must still be here, so this
        # guard is reading the right, populated files and did not just pass over a
        # wholesale deletion.
        for token in ("ThrottleSettings", "cpuUsageLimit", "diskThroughputMBps"):
            self.assertIn(token, self.hpp,
                          f"{token} vanished from PerformanceOptimizer.hpp; the "
                          f"guard may be reading an emptied file")
        self.assertIn("GetThrottleSettings", self.cpp)


if __name__ == "__main__":
    unittest.main(verbosity=2)
