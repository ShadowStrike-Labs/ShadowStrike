#!/usr/bin/env python3
"""Contract: KernelExploitDetector ships no fabricated vulnerable-driver hash (task 252).

KernelExploitDetector.cpp carried a hardcoded BUILTIN_LOL_DRIVERS table of 15
SHA-256 "known vulnerable driver" hashes that were loaded at init into m_lolDrivers
and m_microsoftBlocklist, and used as the fallback in UpdateMicrosoftBlocklist().

Measured 2026-11-27 against the authoritative LOLDrivers dataset (2,221 samples):
0 of the 15 appeared in it, and one (the DBUtil_2_3 entry) ended in a literal
"F0F0F0F0F0" run. The table therefore matched no real driver on any endpoint while
Initialize() logged "loaded 15 known vulnerable driver hashes" - a detector that
fires on nothing yet reports coverage it lacks, which the detection-integrity rule
treats as broken. It was removed; real hashes load via the loldrivers.io feed
(UpdateLOLDriversDatabase) and the operator/shipped custom blacklist.

This pins that no fabricated-looking SHA-256 literal is reintroduced into the
module's code. A real SHA-256 does not contain a 10+ character run of a single
repeated 2-char unit or a 12+ character run of a repeated 4-char unit; a
placeholder (F0F0F0..., f3b3f3b3...) does.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KED = ROOT / "src/PhantomCore/Exploits/KernelExploitDetector.cpp"

# A 2-char hex unit repeated 5+ times (>=10 chars), or a 4-char unit repeated 3+
# times (>=12 chars). Either is a fabrication signature; neither occurs in a real
# SHA-256 with meaningful probability.
_FABRICATED_RUN = re.compile(r"([0-9a-f]{2})\1{4,}|([0-9a-f]{4})\2{2,}", re.IGNORECASE)
_HEX64 = re.compile(r'"([0-9A-Fa-f]{64})"')


def _strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


class VulnerableDriverHashIntegrityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = KED.read_text(encoding="utf-8", errors="surrogateescape")
        cls.code = _strip_c_comments(cls.raw)

    def test_no_fabricated_sha256_literal_in_code(self):
        offenders = []
        for m in _HEX64.finditer(self.code):
            h = m.group(1)
            if _FABRICATED_RUN.search(h):
                offenders.append(h)
        self.assertEqual(
            offenders,
            [],
            "KernelExploitDetector.cpp contains a fabricated-looking SHA-256 literal "
            "(a repeated-unit run no real hash has). Vulnerable-driver hashes must be "
            "real - load them from the loldrivers.io feed or the custom blacklist, "
            "never hand-typed placeholders. Offending literal(s): " + ", ".join(offenders),
        )

    def test_the_specific_removed_fabrications_are_gone(self):
        # The two clearest placeholders from the removed BUILTIN_LOL_DRIVERS table.
        for fake in ("F0F0F0F0F0", "7467DA0C5E9EEF1E4FBD21433C1B087FFD96AD8C6E1CD3E0F3C9C1F0F0F0F0F0"):
            self.assertNotIn(
                fake.lower(),
                self.code.lower(),
                f"a removed fabricated hash fragment ({fake}) is back in the source",
            )

    def test_the_removal_is_documented(self):
        # The fix must explain why the offline table is gone, so the next reader does
        # not "restore" the fabricated coverage.
        self.assertIn("removed as fabricated", self.raw.lower())


DRIVER_ANALYZER = ROOT / "src/PhantomCore/Core/System/DriverAnalyzer.cpp"
_DB_ENTRY = re.compile(r'\{\s*"([0-9A-Fa-f]{64})"\s*,\s*\{\s*"([0-9A-Fa-f]{64})"', re.DOTALL)


class VulnerableDriverDatabaseConsistencyContractTests(unittest.TestCase):
    """DriverAnalyzer's vulnerable-driver database must ship only real SHA-256 hashes.

    The database is built (task 252) from four curated seeds in DriverAnalyzer.cpp plus
    the generated LOLDrivers table (VulnerableDriverData.generated.inc). The old nested
    literal form - a map key plus a repeated inner sha256Hash that could disagree, as
    the removed gdrv placeholder did - is gone: each entry derives both its key and its
    sha256Hash field from a single value (seed(sha, ...) / g.sha256), so key and inner
    cannot diverge by construction. Pin that the fragile form stays gone and that no
    fabricated-looking hash is present in the seeds or the generated table."""

    @classmethod
    def setUpClass(cls):
        cls.code = _strip_c_comments(
            DRIVER_ANALYZER.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.inc = (ROOT / "src/PhantomCore/Core/System/VulnerableDriverData.generated.inc"
                   ).read_text(encoding="utf-8", errors="surrogateescape")

    def test_no_nested_divergent_hash_form_remains(self):
        # The {"key", {"inner", ...}} form let a placeholder inner hash disagree with
        # its key. Each entry must now carry one hash used as both key and sha256Hash.
        nested = _DB_ENTRY.findall(self.code)
        self.assertEqual(
            nested, [],
            "the nested key+inner-hash form is back in DriverAnalyzer; it allowed a "
            "placeholder inner hash to disagree with its key (the removed gdrv "
            "fabrication). Offender(s): " + str(nested))

    def test_no_fabricated_run_in_database_hashes(self):
        offenders = [
            h for h in (re.findall(r'"([0-9A-Fa-f]{64})"', self.code)
                        + re.findall(r'"([0-9A-Fa-f]{64})"', self.inc))
            if _FABRICATED_RUN.search(h)
        ]
        self.assertEqual(
            offenders, [],
            "fabricated-pattern hash in the vulnerable-driver database (curated seed or "
            "generated table): " + str(offenders))


if __name__ == "__main__":
    unittest.main()
