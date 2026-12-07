#!/usr/bin/env python3
"""Contract: BYOVD matching also keys on the Authenticode hash (authentihash).

Task 252 depth. The first cut matched a loaded driver only by file SHA-256, so a
known-vulnerable driver re-signed or with data appended after its certificate -
same signed content, different file hash - evaded the blocklist. DriverAnalyzer now
also matches by authentihash: the SHA-256 of the PE's signed content, which
LOLDrivers records as Authentihash.SHA256 and the generator emits as a fourth
column.

These pin, by construction, that:
  - the generated table carries authentihashes (the bulk of the rows),
  - DriverAnalyzer builds a second index keyed by authentihash,
  - the match path consults that index in addition to the file-hash index, and
  - the loaded driver's authentihash is computed with the SHA-256 context only
    (a SHA-1 fallback would produce a digest that cannot match the SHA-256 table,
    so matching must never silently fall back).

They are detection-integrity guards: the authentihash arm may only ADD matches, so
removing it (the regression this file exists to catch) weakens coverage.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INC = ROOT / "src/PhantomCore/Core/System/VulnerableDriverData.generated.inc"
CPP = ROOT / "src/PhantomCore/Core/System/DriverAnalyzer.cpp"

# A generated row: {"<file sha256>", L"name", L"category", "<authentihash or empty>"}
_ROW = re.compile(
    r'\{\s*"([0-9a-f]{64})"\s*,\s*L"[^"]*"\s*,\s*L"[^"]*"\s*,\s*"([0-9a-f]{0,64})"\s*\}')


def _strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", s)


def _function_body(code: str, signature_fragment: str) -> str:
    """Return the brace-balanced body of the function whose declaration contains
    `signature_fragment`, so an assertion scopes to that function only."""
    start = code.find(signature_fragment)
    assert start != -1, f"function {signature_fragment!r} not found"
    brace = code.find("{", start)
    assert brace != -1
    depth, i = 0, brace
    while i < len(code):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
        i += 1
    raise AssertionError(f"unbalanced braces after {signature_fragment!r}")


class ByovdAuthentihashMatching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inc = INC.read_text(encoding="utf-8", errors="surrogateescape")
        cls.cpp = _strip_c_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_generated_struct_has_an_authentihash_column(self):
        # The fourth field must exist, or the generator reverted to file-hash only.
        self.assertRegex(
            self.inc,
            r"struct\s+GeneratedVulnDriver\s*\{[^}]*const\s+char\*\s+authentihash\s*;",
            "the generated GeneratedVulnDriver struct has no authentihash field")

    def test_generated_table_carries_authentihashes_for_the_bulk(self):
        rows = _ROW.findall(self.inc)
        self.assertGreaterEqual(
            len(rows), 2000, f"only {len(rows)} 4-field rows parsed; the generator "
            "must emit {sha, name, category, authentihash}")
        with_ah = [ah for _sha, ah in rows if len(ah) == 64]
        self.assertGreaterEqual(
            len(with_ah), 2000,
            f"only {len(with_ah)} of {len(rows)} rows carry a 64-hex authentihash; "
            "the Authentihash.SHA256 column is not being ingested")
        # Authentihash is a different digest over a different byte range, so for the
        # bulk of rows it must DIFFER from the file hash. A table where the column
        # was mis-populated with the file hash (ah == sha everywhere) fails here;
        # a handful of real coincidences in the feed are tolerated.
        distinct = sum(1 for sha, ah in rows if len(ah) == 64 and ah != sha)
        self.assertGreaterEqual(
            distinct, 2000,
            f"only {distinct} rows carry an authentihash distinct from the file hash; "
            "the column looks mis-populated with the file hash")

    def test_analyzer_builds_a_second_index_keyed_by_authentihash(self):
        self.assertIn(
            "VulnerableDriverAuthentihashDatabase", self.cpp,
            "DriverAnalyzer builds no authentihash-keyed index")
        body = _function_body(self.cpp, "VulnerableDriverAuthentihashDatabase()")
        # It must key the map by the authentihash, not the file hash.
        self.assertRegex(
            body, r"m\.emplace\s*\(\s*g\.authentihash\s*,",
            "the authentihash index is not keyed by g.authentihash")
        # Rows without an authentihash must be skipped, not inserted under an empty key.
        self.assertRegex(
            body, r"g\.authentihash\s*==\s*nullptr\s*\|\|\s*g\.authentihash\[0\]\s*==\s*'\\0'",
            "the authentihash index does not skip empty-authentihash rows")

    def test_match_path_consults_the_authentihash_index(self):
        # FindVulnerableDriver must try the authentihash index after the file-hash
        # one. Removing this arm is the coverage regression this test guards.
        body = _function_body(self.cpp, "VulnerableDriverEntry* FindVulnerableDriver(")
        self.assertIn(
            "VulnerableDriverDatabase()", body,
            "FindVulnerableDriver dropped the file-hash index")
        self.assertIn(
            "VulnerableDriverAuthentihashDatabase()", body,
            "FindVulnerableDriver does not consult the authentihash index")
        # Both indexes are looked up (one .find each); losing the authentihash arm
        # drops this to a single lookup, which is the coverage regression guarded here.
        self.assertGreaterEqual(
            body.count(".find("), 2,
            "FindVulnerableDriver does not look up both the file-hash and the "
            "authentihash index")
        # The authentihash arm is guarded on a non-empty hash so it only adds matches.
        self.assertRegex(
            body, r"if\s*\(\s*!\s*authentihash\.empty\(\)\s*\)",
            "the authentihash arm is not guarded on a non-empty hash")

    def test_authentihash_is_computed_with_the_sha256_context_only(self):
        body = _function_body(self.cpp, "ComputeAuthentihashHex(")
        self.assertIn(
            "BCRYPT_SHA256_ALGORITHM", body,
            "the authentihash is not computed with the SHA-256 context")
        self.assertIn(
            "CryptCATAdminCalcHashFromFileHandle2", body,
            "the authentihash is not computed via the v2 (SHA-256-capable) API")
        # A SHA-1 fallback would compute a digest that cannot match the SHA-256
        # table, so the legacy v1 context must not appear here.
        self.assertNotIn(
            "CryptCATAdminAcquireContext(", body,
            "ComputeAuthentihashHex falls back to the legacy SHA-1 context, which "
            "produces a value that cannot match the SHA-256 authentihash table")

    def test_authentihash_is_computed_once_and_stored_on_the_info(self):
        # It is computed where the file hashes are (GetDriverInfoInternal) and stored,
        # so the match sites are O(1) lookups and no site re-reads the file.
        self.assertRegex(
            self.cpp, r"info\.authentihash\s*=\s*ComputeAuthentihashHex\s*\(\s*driverPath\s*\)",
            "the authentihash is not computed and stored in GetDriverInfoInternal")
        self.assertRegex(
            self.cpp, r"FindVulnerableDriver\s*\(\s*\w+\.sha256Hash\s*,\s*\w+\.authentihash\s*\)",
            "a match site does not pass the stored authentihash")


if __name__ == "__main__":
    unittest.main(verbosity=2)
