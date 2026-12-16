#!/usr/bin/env python3
"""Guard: every user-to-kernel message goes through FilterConnection (task 363).

Two modules kept private protocols to the driver. FileLockManager sent an 8-byte
{command, dataLength} header with command 0x201, and FileSystemFilter sent policy
(type 201) and exclusion (type 202) messages framed with its own header, in
plaintext. The driver validates SHADOWSTRIKE_MESSAGE_HEADER, requires the
encrypted transport, and has no handler for any of those types, so none of them
was ever applied. Both senders were removed.

The structural rule that prevents the next one: FilterSendMessage is called only
by Communication/FilterConnection.cpp, the framed and encrypted transport, and
FilterConnectCommunicationPort only by Communication/FilterPortGate.cpp, which
serialises connects. A new private sender fails this test instead of failing
silently in the field.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"

ALLOWED_SENDERS = {"src/PhantomCore/Communication/FilterConnection.cpp"}
ALLOWED_CONNECTORS = {"src/PhantomCore/Communication/FilterPortGate.cpp"}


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


def callers_of(api: str) -> set:
    pattern = re.compile(r"\b" + re.escape(api) + r"\s*\(")
    found = set()
    for path in SRC.rglob("*"):
        if path.suffix.lower() not in (".cpp", ".hpp", ".h", ".c", ".cc", ".inl"):
            continue
        text = strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))
        if pattern.search(text):
            found.add(path.relative_to(ROOT).as_posix())
    return found


class SingleKernelSendPath(unittest.TestCase):
    def test_only_the_framed_transport_sends_to_the_driver(self):
        senders = callers_of("FilterSendMessage")
        self.assertEqual(
            senders, ALLOWED_SENDERS,
            "FilterSendMessage is called outside FilterConnection.cpp. A message that "
            "bypasses the framed, encrypted transport is refused by the driver; send it "
            "through FilterConnection and give the driver a handler for its type")

    def test_only_the_port_gate_connects(self):
        connectors = callers_of("FilterConnectCommunicationPort")
        self.assertEqual(
            connectors, ALLOWED_CONNECTORS,
            "FilterConnectCommunicationPort is called outside FilterPortGate.cpp; "
            "concurrent ungated connects contend on the driver's client-port lock")


if __name__ == "__main__":
    unittest.main(verbosity=2)
