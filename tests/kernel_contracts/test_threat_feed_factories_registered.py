#!/usr/bin/env python3
"""Guard: every provider feed factory has a registrar (task 398).

A ThreatFeedConfig factory for a named provider that nothing registers is either dead or
forgotten, and both read as coverage that does not exist. CreatePhishTank was the first:
never registered, for a provider whose registration page says new user registration is
disabled and whose key-free download answered HTTP 429. CreateBotvrij was the second: never
registered, and pointing at a list that answers 404.

Builders for an endpoint the user supplies (MISP, STIX/TAXII, CSV) have no provider behind
them and are exempt, as is CreateDefault, the base of every factory.

ThreatIntelSource::PhishTank keeps its value: IOCEntry stores the source as that number in
the database file, so a removed or renumbered value would misname stored entries.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
FACTORY_HPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.hpp"
FACTORY_CPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.cpp"
FORMAT_HPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFormat.hpp"
BUILDERS = {"CreateDefault", "CreateMISP", "CreateSTIXTAXII", "CreateCSVFeed"}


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


def raw(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="surrogateescape")


class EveryProviderFactoryIsRegistered(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        header = strip_comments(raw(FACTORY_HPP))
        cls.factories = sorted(set(re.findall(r"static\s+ThreatFeedConfig\s+(Create\w+)\s*\(", header)))
        cls.uses = {}
        for path in SRC.rglob("*"):
            if path.suffix.lower() not in (".cpp", ".hpp", ".h", ".inl"):
                continue
            if path.resolve() in (FACTORY_HPP.resolve(), FACTORY_CPP.resolve()):
                continue
            text = raw(path)
            if "ThreatFeedConfig::Create" not in text:
                continue
            code = strip_comments(text)
            for name in re.findall(r"ThreatFeedConfig::(Create\w+)", code):
                cls.uses.setdefault(name, set()).add(str(path.relative_to(ROOT)))

    def test_the_factories_are_found(self):
        self.assertGreaterEqual(len(self.factories), 10,
                                f"expected at least 10 factories, parsed {self.factories}")
        for known in ("CreateFeodoTracker", "CreateETOpen", "CreateMalwareBazaar", "CreateBotvrij"):
            self.assertIn(known, self.factories)

    def test_every_provider_factory_has_a_registrar(self):
        orphans = [name for name in self.factories if name not in BUILDERS and name not in self.uses]
        self.assertEqual([], orphans,
                         "a feed factory nothing registers is dead or forgotten: remove it, or "
                         "register it where its licence allows")

    def test_phishtank_has_no_factory(self):
        self.assertNotIn("CreatePhishTank", self.factories,
                         "PhishTank's registration page says new user registration is disabled "
                         "and its key-free download answered HTTP 429")
        self.assertNotIn("phishtank", strip_comments(raw(FACTORY_CPP)).lower())

    def test_persisted_source_ids_keep_their_values(self):
        source = strip_comments(raw(FORMAT_HPP))
        self.assertRegex(source, r"\bPhishTank\s*=\s*111\s*,",
                         "IOCEntry stores the source by number; entries already stored with 111 "
                         "would be misnamed")
        self.assertRegex(source, r"\bBotvrij\s*=\s*117\s*,")


if __name__ == "__main__":
    unittest.main()
