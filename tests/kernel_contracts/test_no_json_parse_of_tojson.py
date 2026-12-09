#!/usr/bin/env python3
"""Guard: no serializer round-trips a sub-object through json::parse(x.ToJson())
(task 383, follows task 155).

Building an enclosing document by serializing a sub-object with ToJson() and
re-parsing that string is both wasteful and fragile. nlohmann::json::parse
defaults to allow_exceptions=true, so a malformed sub-object THROWS out of a
serializer a caller assumes cannot fail; the (..., nullptr, false) form instead
yields a discarded value that silently vanishes from the document. Both are now
routed through Utils::JSON::ParseObjectOrError, which is noexcept and records a
visible {"__jsonError": context} marker on failure.

This walks the source tree (comments stripped) and fails on any surviving
json::parse of a ToJson() result, so the pattern cannot creep back. The approved
helper is asserted present so the guard cannot pass merely because every
round-trip was deleted.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"

# Bounded by ; { } so it cannot bridge separate statements or blocks.
FORBIDDEN = re.compile(
    r"(?:nlohmann::json|json|Json)::parse\s*\([^;{}]*\.ToJson\(\)")
APPROVED = re.compile(r"ParseObjectOrError\s*\([^;{}]*\.ToJson\(\)")


def _strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", s)


class NoJsonParseOfToJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = []
        for pat in ("*.cpp", "*.hpp"):
            for path in SRC.rglob(pat):
                text = path.read_text(encoding="utf-8", errors="surrogateescape")
                cls.sources.append((path, _strip_c_comments(text)))

    def test_guard_is_not_vacuous(self):
        # The forbidden regex must catch every spelling and both exception modes,
        # and must NOT fire on the approved helper.
        bad = [
            'auto x = json::parse(cfg.ToJson());',
            'j["m"] = nlohmann::json::parse(manifest.ToJson());',
            'Json v = Json::parse(it->second.ToJson());',
            'auto s = json::parse(GetStats().ToJson());',
            'auto n = Json::parse(net.ToJson(), nullptr, false);',
        ]
        for snippet in bad:
            self.assertRegex(snippet, FORBIDDEN, f"guard missed: {snippet}")
        good = 'j["m"] = Utils::JSON::ParseObjectOrError(manifest.ToJson(), "manifest");'
        self.assertNotRegex(good, FORBIDDEN,
                            "guard wrongly flags the approved ParseObjectOrError form")
        self.assertRegex(good, APPROVED)

    def test_no_round_trip_survives_in_the_tree(self):
        offenders = []
        for path, text in self.sources:
            for m in FORBIDDEN.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                rel = path.relative_to(ROOT).as_posix()
                offenders.append(f"{rel}:{line}  {m.group(0).strip()}")
        self.assertEqual(
            [], offenders,
            "a serializer still round-trips through json::parse(x.ToJson()); route "
            "it through Utils::JSON::ParseObjectOrError instead:\n  "
            + "\n  ".join(offenders))

    def test_the_approved_helper_is_actually_used(self):
        # If this fails the guard above is vacuously green - the round-trips were
        # deleted rather than converted, which is not the fix.
        used = any(APPROVED.search(text) for _, text in self.sources)
        self.assertTrue(
            used, "no Utils::JSON::ParseObjectOrError(x.ToJson()) call is present, so "
            "the sub-object round-trips were removed, not converted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
