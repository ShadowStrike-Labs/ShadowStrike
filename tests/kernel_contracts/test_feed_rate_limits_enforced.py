#!/usr/bin/env python3
"""Guard: every setting of a feed's RateLimitConfig is one the feed manager reads (task 431).

RateLimitConfig declared requestsPerMinute, burstLimit, useTokenBucket and respectRetryAfter.
Every factory set requestsPerMinute, and nothing read any of the four, so the limits a feed
declared held nothing back. The minute limit is now enforced with the hour and day limits of
task 413b, which the FeedRequestQuota gtests drive; the other three are gone. These checks
fail when a setting is declared that no code reads, which is how that defect looked.

A provider's Retry-After holds the feed through the scheduler whichever transport carried it
(task 431b); RetryAfterHoldsTheFeedForEitherTransport pins the WinINet side of that.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANAGER = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.cpp"
MANAGER_HPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.hpp"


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


def braced_body(code: str, start: int) -> str:
    """The text from the first "{" at or after @p start to its matching "}"."""
    brace = code.find("{", start)
    if start < 0 or brace < 0:
        return ""
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    return ""


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class EveryRateLimitSettingIsRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        header = read(MANAGER_HPP)
        cls.struct = braced_body(header, header.find("struct RateLimitConfig {"))
        # The settings are the plain members with an initializer; the runtime state is mutable.
        cls.settings = re.findall(r"^[ \t]*(?:uint32_t|uint64_t|int|bool|double)[ \t]+(\w+)[ \t]*=",
                                  cls.struct, re.M)
        cls.manager = read(MANAGER)

    def test_the_settings_are_found(self):
        self.assertTrue(self.struct, "struct RateLimitConfig not found")
        for name in ("requestsPerMinute", "requestsPerHour", "requestsPerDay", "minIntervalMs"):
            self.assertIn(name, self.settings)

    def test_every_setting_is_read_by_the_feed_manager(self):
        # A read names the member without assigning to it; the factories only assign.
        unread = [name for name in self.settings
                  if not re.search(r"\.\s*" + name + r"\b(?!\s*=[^=])", self.manager)]
        self.assertEqual([], unread, "RateLimitConfig declares settings no code reads, so a feed "
                                     "that sets them is held to nothing: " + ", ".join(unread))

    def test_the_minute_limit_is_checked_with_the_hour_and_day(self):
        start = self.manager.find("uint64_t ThreatIntelFeedManager::RequestQuotaFullUntil(")
        quota = braced_body(self.manager, start)
        self.assertTrue(quota, "RequestQuotaFullUntil not found")
        for span, limit in (("kMinuteMs", "requestsPerMinute"), ("kHourMs", "requestsPerHour"),
                            ("kDayMs", "requestsPerDay")):
            self.assertRegex(quota, r"FullUntil\(\s*nowMs,\s*FeedRequestWindow::" + span + r",\s*limits\." + limit + r"\)",
                             limit + " is not held to its own span")


class RetryAfterHoldsTheFeedForEitherTransport(unittest.TestCase):
    """Task 431b. WaitForRateLimit waited at most five minutes for a Retry-After and then sent,
    the WinINet transport cut the value to an hour, and the injected transport ignored it. The
    FeedRetryAfter gtests drive the hold through the injected client; the WinINet transport the
    product sends with needs a network, so its part is pinned here."""

    @classmethod
    def setUpClass(cls):
        cls.manager = read(MANAGER)

        def body(signature):
            return braced_body(cls.manager, cls.manager.find(signature))

        cls.fetch = body("HttpResponse ThreatIntelFeedManager::FetchFeedData(")
        cls.sync = body("SyncResult ThreatIntelFeedManager::ExecuteSync(")
        cls.wait = body("bool ThreatIntelFeedManager::WaitForRateLimit(FeedContext& context)")

    def test_functions_found(self):
        for name, text in (("FetchFeedData", self.fetch), ("ExecuteSync", self.sync),
                           ("WaitForRateLimit", self.wait)):
            self.assertTrue(text, name + " not found")

    def test_wininet_hands_the_header_back_with_the_response(self):
        self.assertRegex(self.fetch, r"HttpQueryInfoA\(\s*hRequest\.get\(\),\s*HTTP_QUERY_RETRY_AFTER,",
                         "WinINet does not ask for the Retry-After field by its own query")
        self.assertIn('response.headers["Retry-After"] =', self.fetch)
        self.assertNotIn("HTTP_QUERY_RAW_HEADERS_CRLF", self.fetch,
                         "a scan of the raw headers matches retry-after: inside another field")
        for applied in ("GetRetryAfter(", "HoldRequestsUntil(", "retryAfterUntilMs", "rateLimit"):
            self.assertNotIn(applied, self.fetch, "a transport applies the Retry-After itself, so "
                                                  "the other transport's answer is treated differently")

    def test_execute_sync_holds_the_feed_on_a_refusal_from_either_transport(self):
        fetch = self.sync.find("FetchFeedData(context, url)")
        refused = self.sync.find("if (!response.IsSuccess()) {", fetch)
        read_at = self.sync.find("response.GetRetryAfter()", refused)
        hold = self.sync.find("HoldRequestsUntil(context,", read_at)
        thrown = self.sync.find("throw std::runtime_error(result.errorMessage);", refused)
        self.assertGreater(fetch, 0)
        self.assertGreater(refused, fetch, "the response is not checked where it comes back")
        self.assertGreater(read_at, refused, "ExecuteSync does not read the Retry-After of a refusal")
        self.assertGreater(hold, read_at)
        self.assertLess(hold, thrown, "the refusal ends the sync before its Retry-After is held")
        self.assertEqual(1, self.manager.count(".GetRetryAfter()"), "the Retry-After is read in a second place")

    def test_nothing_waits_out_a_retry_after(self):
        self.assertNotRegex(self.wait, r"(?i)retry", "WaitForRateLimit holds a worker for a Retry-After")
        self.assertEqual(1, self.wait.count("sleep_for("), "WaitForRateLimit waits for more than minIntervalMs")


if __name__ == "__main__":
    unittest.main()
