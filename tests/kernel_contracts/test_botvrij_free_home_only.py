#!/usr/bin/env python3
"""Guard: Botvrij.eu is registered by the free Home product only, from its live list (task 398).

Botvrij.eu's terms: "You can use the data freely, at your own risk. You may not resell it,
on its own or as part of a larger package." The owner approved it for the free Home tier,
so it must never be registered by the engine every product shares, nor by a paid product.
Its FAQ advises against blocking on its lists alone, so a match is Suspicious. The factory
named /data/feed-osint/hashes.txt, which answers 404; the published SHA-256 list is
/data/misp.sha256.ADMIN.txt.

The parsing, the stored reputation and the scheduling are pinned by the FeedBotvrij gtests;
these checks pin where the feed may be registered, which a unit test cannot see.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
FACTORY = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.cpp"
FACTORY_HPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.hpp"
STORE = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelStore.cpp"
HOME_FEEDS = ROOT / "src/Products/Community/PhantomHome/ThreatIntel/HomeThreatFeeds.cpp"
HOME_ENTRY = ROOT / "src/Products/Community/PhantomHome/HomeProductEntry.cpp"
HOME_FEEDS_ITEM = r'<ClCompile Include="src\Products\Community\PhantomHome\ThreatIntel\HomeThreatFeeds.cpp" />'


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


def raw(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="surrogateescape")


class BotvrijIsAFreeHomeFeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.factory = function_body(strip_comments(raw(FACTORY)),
                                    "ThreatFeedConfig ThreatFeedConfig::CreateBotvrij()")

    def test_factory_found(self):
        self.assertTrue(self.factory, "CreateBotvrij not found")

    def test_the_published_sha256_list_is_requested(self):
        self.assertIn('config.endpoint.baseUrl = "https://www.botvrij.eu";', self.factory)
        self.assertIn('config.endpoint.path = "/data/misp.sha256.ADMIN.txt";', self.factory,
                      "the factory no longer requests the list Botvrij.eu publishes")
        self.assertNotIn("hashes.txt", self.factory, "/data/feed-osint/hashes.txt answers 404")
        self.assertIn("config.auth.method = AuthMethod::None;", self.factory)

    def test_a_match_is_suspicious_and_only_file_hashes_are_taken(self):
        self.assertIn("config.defaultReputation = ReputationLevel::Suspicious;", self.factory,
                      "Botvrij.eu advises against blocking on its lists alone")
        self.assertNotRegex(self.factory, r"ReputationLevel::(Malicious|Critical|HighRisk)")
        self.assertRegex(self.factory, r"config\.allowedTypes\s*=\s*\{\s*IOCType::FileHash\s*\}\s*;")

    def test_nothing_but_the_home_feed_module_registers_it(self):
        # Every mention outside comments, a function pointer included, counts as a use.
        allowed = {FACTORY.resolve(), FACTORY_HPP.resolve(), HOME_FEEDS.resolve()}
        users = []
        scanned = 0
        for path in SRC.rglob("*"):
            if path.suffix.lower() not in (".cpp", ".hpp", ".h", ".inl", ".c", ".cc", ".cxx"):
                continue
            scanned += 1
            text = raw(path)
            if "CreateBotvrij" not in text or path.resolve() in allowed:
                continue
            if "CreateBotvrij" in strip_comments(text):
                users.append(str(path.relative_to(ROOT)))
        self.assertGreater(scanned, 800, f"expected to scan >800 sources, scanned {scanned}")
        self.assertEqual([], users,
                         "Botvrij.eu's terms forbid reselling its data in a larger package; only "
                         "the free Home product may register it")
        self.assertIn("ThreatFeedConfig::CreateBotvrij()", strip_comments(raw(HOME_FEEDS)),
                      "the Home product no longer registers the feed")

    def test_the_registration_states_the_licence(self):
        # Comment text as prose: line breaks, comment markers and indentation collapsed.
        text = re.sub(r"\s+", " ", re.sub(r"(?m)^\s*(//+|/?\*+/?)", " ", raw(HOME_FEEDS)))
        for words in ("You may not resell it", "as part of a larger package", "paid edition"):
            self.assertIn(words, text, "the reason only a free product may register the feed is gone")

    def test_home_registers_it_once_the_engine_is_up(self):
        entry = raw(HOME_ENTRY)
        marker = entry.find("/*postCoreStart=*/")
        self.assertGreater(marker, 0, "the post-core-start hook is not found")
        code = strip_comments(entry)
        self.assertEqual(1, code.count("RegisterHomeFeeds()"),
                         "the Home feeds are registered never or more than once")
        hook = entry[marker:]
        self.assertIn("ThreatIntel::RegisterHomeFeeds();", hook[:hook.find("});")],
                      "the Home feeds are registered outside the post-core-start hook, before "
                      "the engine's feeds run")

    def test_the_store_passes_the_factory_config_unchanged(self):
        body = function_body(strip_comments(raw(STORE)),
                             "bool ThreatIntelStore::RegisterFeed(const ThreatFeedConfig& config)")
        self.assertTrue(body, "ThreatIntelStore::RegisterFeed not found")
        self.assertIn("m_impl->feedManager->AddFeed(config)", body)
        self.assertNotIn("FeedConfiguration", body, "the feed is described a second time (task 259)")

    def test_only_the_home_projects_compile_the_module(self):
        for project in ("ShadowStrikePhantomService.vcxproj", "PhantomHomeModules.vcxproj"):
            self.assertIn(HOME_FEEDS_ITEM, raw(ROOT / project), project + " does not compile it")
        for project in ("PhantomCoreLib.vcxproj", "PhantomEDR.vcxproj", "PhantomXDR.vcxproj"):
            self.assertNotIn("HomeThreatFeeds.cpp", raw(ROOT / project),
                             project + " is shared with or builds a paid product")


if __name__ == "__main__":
    unittest.main()
