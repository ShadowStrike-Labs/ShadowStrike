#!/usr/bin/env python3
"""Guard: nothing reports a sample submission that it never sends (tasks 425, 446).

QuarantineManager::SubmitSample sent nothing. It checked two settings that are off,
invented a submission ID, marked the entry submitted, counted it and logged "queued";
there was no queue, no network code and no consent model, so the quarantine record would
have claimed an upload that never happened. It is gone, with the settings, the entry's
flag and ID, the counter, the Submitted state and the request flag that only it used.
Three siblings went the same way (446): ScanEngine::SubmitSampleToCloud, whose upload
slept two seconds on a scan worker and whose GetCloudResult answered "CLEAN" from
invented engines; QuarantineDB::SubmitForAnalysis, which marked an entry Pending and
audited a submission; and FileReputation's four cloud sends, which returned true after
logging "Queued". The audit action an export and a backup recorded, Submitted, is
Exported.

A function reports a submission when it names, stores, counts, returns, logs or audits
one. This check fails on such a function unless it also calls a network transport, and
on a submission declared outside any function (a field, a state, a setting, a prototype)
unless the same sources hold a function that sends. A submission built for real, with
the user's consent, passes; another stub does not.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENGINE = "src/PhantomCore/Core/Engine/"
DATABASE = "src/PhantomCore/Database/"
FILESYSTEM = "src/PhantomCore/Core/FileSystem/"
UNITS = {
    "QuarantineManager": (ENGINE + "QuarantineManager.hpp", ENGINE + "QuarantineManager.cpp"),
    "QuarantineDB": (DATABASE + "QuarantineDB.hpp", DATABASE + "QuarantineDB.cpp"),
    "ScanEngine": (ENGINE + "ScanEngine.hpp", ENGINE + "ScanEngine.cpp"),
    "FileReputation": (FILESYSTEM + "FileReputation.hpp", FILESYSTEM + "FileReputation.cpp"),
}
# Functions the parser must find, so a parser that finds nothing cannot pass.
KNOWN = {
    "QuarantineManager": ("QuarantineManager::PreserveEvidence", "QuarantineManager::RestoreFile",
                          "CreateForensics"),
    "QuarantineDB": ("QuarantineDB::ExportEntry", "QuarantineDB::BackupQuarantine",
                     "QuarantineDB::QuarantineActionToString"),
    "ScanEngine": ("ScanEngine::QueryCloudReputation", "ScanEngine::CreateScanJob",
                   "GetVerdictString"),
    "FileReputation": ("CheckCloudConnectivity", "PerformCloudQuery",
                       "FileReputation::IsCloudAvailable"),
}

# What reports a submission. A bare Submit is ThreadPool::Submit: a job, not a sample.
CLAIM = re.compile(r"(?i)\w*submi(?:t\w+|ssion\w*)|\w*upload\w*|"
                   r"\bqueu\w*(?:\s+\w+){0,3}?\s+(?:report|submission|analysis)\b")
# What sends: the product's HTTP client and the Win32 calls that put bytes on the wire.
TRANSPORT = re.compile(r"\b(?:HttpRequest|HttpPost|HttpUploadFile|WinHttpSendRequest|"
                       r"WinHttpWriteData|HttpSendRequest(?:Ex)?[AW]?|InternetWriteFile|"
                       r"WSASend)\s*\(")
KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof", "alignof",
            "decltype", "noexcept", "static_assert", "defined"}
NAME = re.compile(r"(operator\s*[^\s(]+(?:\(\))?|~?[A-Za-z_]\w*(?:\s*<[^<>]*>)?"
                  r"(?:::~?[A-Za-z_]\w*(?:\s*<[^<>]*>)?)*)$")
SUFFIX = re.compile(r"\s*(?:const|volatile|override|final|&&|&|noexcept\s*\([^()]*\)|noexcept)\s*$")
TRAILING_RETURN = re.compile(r"\)\s*->\s*[\w:<>,\s*&]+$")


def _literal_end(text, i):
    """End (exclusive) of the string or character literal starting at text[i]."""
    quote = text[i]
    j = i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote or text[j] == "\n":
            return j + 1
        j += 1
    return j


def _raw_string_end(text, i):
    """End (exclusive) of the raw string whose opening quote is text[i], or None."""
    k = i - 1
    while k >= 0 and (text[k].isalnum() or text[k] == "_"):
        k -= 1
    if text[k + 1:i] not in ("R", "LR", "uR", "UR", "u8R"):
        return None
    paren = text.find("(", i)
    if paren < 0:
        return None
    delimiter = text[i + 1:paren]
    end = text.find(")" + delimiter + '"', paren)
    return len(text) if end < 0 else end + len(delimiter) + 2


def _is_char_literal(text, i):
    """A quote is a character literal unless it separates digits (1'000)."""
    k = i - 1
    while k >= 0 and (text[k].isalnum() or text[k] == "_"):
        k -= 1
    run = text[k + 1:i]
    return not run or run in ("L", "u", "U", "u8") or not run[0].isdigit()


def prepare(source):
    """(code, blank): comments removed, newlines kept; blank also empties every literal."""
    code, blank = [], []
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end < 0 else end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            kept = "\n" * source.count("\n", i, end)
            code.append(kept)
            blank.append(kept)
            i = end
        elif ch == '"' or (ch == "'" and _is_char_literal(source, i)):
            end = (_raw_string_end(source, i) if ch == '"' else None) or _literal_end(source, i)
            literal = source[i:end]
            inner, close = (literal[1:-1], literal[-1]) if len(literal) > 1 else ("", "")
            code.append(literal)
            blank.append(ch + "".join("\n" if c == "\n" else " " for c in inner) + close)
            i = end
        else:
            code.append(ch)
            blank.append(ch)
            i += 1
    return "".join(code), "".join(blank)


def function_name(header):
    """The name of the function whose body follows `header`, or None (a class, a
    namespace, an initializer, a control statement or a lambda)."""
    h = TRAILING_RETURN.sub(")", header.rstrip())
    while True:
        stripped = SUFFIX.sub("", h)
        if stripped == h:
            break
        h = stripped
    if not h.endswith(")"):
        return None
    depth = 0
    for j in range(len(h) - 1, -1, -1):
        if h[j] == ")":
            depth += 1
        elif h[j] == "(":
            depth -= 1
            if depth == 0:
                break
    else:
        return None
    m = NAME.search(h[:j].rstrip())
    if not m or m.group(1).split("::")[-1].strip() in KEYWORDS:
        return None
    return re.sub(r"\s+", "", m.group(1))


def function_spans(blank):
    """(head, start, end, name) of every function not nested in another one: head is
    where its declaration begins, start..end its body."""
    spans, stack, last = [], [], 0
    for m in re.finditer(r"[{};]", blank):
        if m.group() == "{":
            name = None if any(s[2] for s in stack) else function_name(blank[last:m.start()])
            stack.append((last, m.start(), name))
        elif m.group() == "}" and stack:
            head, start, name = stack.pop()
            if name:
                spans.append((head, start, m.end(), name))
        last = m.end()
    return spans


def violations(sources):
    """Every submission reported without a transport in `sources` [(label, text)]."""
    unsent, declared, sends = [], [], False
    for label, text in sources:
        code, blank = prepare(text)
        spans = function_spans(blank)
        for m in CLAIM.finditer(code):
            line = code.count("\n", 0, m.start()) + 1
            span = next((s for s in spans if s[0] <= m.start() < s[2]), None)
            if span is None:
                declared.append(f"{label}:{line}: {m.group(0)} (declared)")
            elif TRANSPORT.search(blank, span[1], span[2]):
                sends = True
            else:
                unsent.append(f"{label}:{line}: {m.group(0)} in {span[3]}")
    return unsent + ([] if sends else declared)


def read_unit(unit):
    return [(rel, (ROOT / rel).read_text(encoding="utf-8", errors="replace")) for rel in UNITS[unit]]


class TheCheckerReadsCode(unittest.TestCase):
    """The rules on code written for the purpose, so a checker that sees nothing fails."""

    STUB = '''std::string Q::SubmitSample(uint64_t id) {
        entry.flagged = true;
        SS_LOG_INFO(L"Q", L"Sample queued for analysis: %llu", id);  // "queued"
        return "SS-" + std::to_string(id);
    }'''

    def test_a_function_that_claims_a_submission_it_never_sends_is_caught(self):
        self.assertEqual(2, len(violations([("stub.cpp", self.STUB)])))

    def test_a_function_that_sends_passes(self):
        sends = '''bool Q::UploadSample(const std::wstring& url, const fs::path& file) {
            std::vector<uint8_t> response;
            return Utils::NetworkUtils::HttpUploadFile(url, file, response);
        }
        bool Q::SubmitSample(const std::wstring& url, const std::vector<uint8_t>& body) {
            std::vector<uint8_t> response;
            return Utils::NetworkUtils::HttpPost(url, body, response);
        }'''
        self.assertEqual([], violations([("sends.cpp", sends)]))

    def test_a_thread_pool_job_is_not_a_submission(self):
        job = '''void E::Run() {
            auto f = m_pool->Submit([this](const Ctx&) { if (x) { Scan(); } });
            (void)f;
        }'''
        self.assertEqual([], violations([("job.cpp", job)]))

    def test_a_declared_submission_needs_a_function_that_sends(self):
        header = "struct Entry {\n    bool sampleSubmitted = false;\n    std::wstring notes;\n};\n"
        self.assertEqual(["entry.hpp:2: sampleSubmitted (declared)"],
                         violations([("entry.hpp", header)]))

    def test_comments_do_not_count_and_strings_do(self):
        text = '// SubmitSample was removed\nvoid F() { Log(L"/* upload */"); }\n'
        self.assertEqual(["c.cpp:2: upload in F"], violations([("c.cpp", text)]))


class NothingReportsASubmissionItNeverSends(unittest.TestCase):
    def test_the_parser_finds_the_functions(self):
        for unit, names in KNOWN.items():
            found = set()
            for _, text in read_unit(unit):
                found.update(span[3] for span in function_spans(prepare(text)[1]))
            for name in names:
                with self.subTest(unit=unit, function=name):
                    self.assertIn(name, found, "the parser no longer finds this function")

    def test_no_source_reports_a_submission_without_a_transport(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertEqual([], violations(read_unit(unit)),
                                 "a submission is reported that nothing sends")


if __name__ == "__main__":
    unittest.main()
