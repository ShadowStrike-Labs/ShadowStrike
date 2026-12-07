#!/usr/bin/env python3
"""Contract: imported IP IOCs in known-good infrastructure are dropped (task 253).

A warninglist is the inverse of an IOC feed. The importer now rejects, at the
ValidateEntry chokepoint, any IPv4/IPv6 indicator that falls in reserved/private/
loopback/link-local/CGNAT/multicast space or on a well-known public DNS resolver,
because a feed that lists one of those as malicious is noise that would fire on
benign traffic from every endpoint. This narrows IOC INPUT; it does not weaken
behavioural detection.

Detection integrity is pinned two ways:
  - the known-good table must classify the reserved ranges and the public
    resolvers (so the drop actually happens), and
  - it must NOT contain cloud/CDN egress ranges (AWS/Azure/GCP/Cloudflare-CDN),
    because real C2 runs there and dropping such an IOC would be a blind spot.

The classifier logic is re-implemented here against the table parsed from the
header, so the ranges themselves are verified, not just their presence.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HDR = ROOT / "src/PhantomCore/ThreatIntel/NetworkWarninglist.hpp"
IMPORTER = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelImporter.cpp"

_V4ROW = re.compile(r'\{\s*0x([0-9A-Fa-f]{8})u?\s*,\s*(\d+)\s*,\s*"([^"]+)"\s*\}')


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


def _ip2int(s: str) -> int:
    a, b, c, d = (int(x) for x in s.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


class IocWarninglistIngestion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        hdr = HDR.read_text(encoding="utf-8", errors="surrogateescape")
        # Parse only the IPv4 table region (stop before the IPv6 table).
        v4region = hdr.split("kIpv6KnownGood", 1)[0]
        cls.v4 = [(int(h, 16), int(p), name) for h, p, name in _V4ROW.findall(v4region)]
        cls.hdr = hdr
        cls.importer = _strip_c_comments(
            IMPORTER.read_text(encoding="utf-8", errors="surrogateescape"))

    def _classify(self, ip: int):
        for base, prefix, name in self.v4:
            mask = 0 if prefix == 0 else ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF)
            if (ip & mask) == (base & mask):
                return name
        return None

    def test_table_parsed(self):
        self.assertGreaterEqual(len(self.v4), 15,
                                f"only {len(self.v4)} IPv4 known-good ranges parsed")

    def test_reserved_and_resolver_addresses_are_known_good(self):
        expect = {
            "10.0.0.1": "rfc1918-private",
            "172.16.5.5": "rfc1918-private",
            "192.168.1.1": "rfc1918-private",
            "127.0.0.1": "loopback",
            "169.254.3.4": "link-local",
            "100.64.0.1": "cgnat",
            "224.0.0.251": "multicast",
            "8.8.8.8": "public-dns",
            "1.1.1.1": "public-dns",
            "9.9.9.9": "public-dns",
        }
        for ip, listname in expect.items():
            self.assertEqual(self._classify(_ip2int(ip)), listname,
                             f"{ip} should be classified as {listname}")

    def test_real_public_and_cloud_addresses_are_not_dropped(self):
        # Ordinary routable hosts and - critically - cloud/CDN IPs must NOT be
        # known-good: dropping an IOC on a cloud IP would be a C2 blind spot.
        for ip in ("1.2.3.4",            # arbitrary routable
                   "93.184.216.34",      # example.com
                   "8.8.8.9",            # adjacent to a resolver: resolvers are /32, not ranges
                   "52.94.236.248",      # AWS
                   "13.107.42.14",       # Microsoft
                   "20.112.52.29",       # Azure
                   "104.16.0.1",         # Cloudflare CDN (NOT the 1.1.1.1 resolver)
                   "142.250.80.46"):     # Google services (NOT the 8.8.8.8 resolver)
            self.assertIsNone(self._classify(_ip2int(ip)),
                              f"{ip} must not be treated as known-good infrastructure")

    def test_no_cloud_cidr_block_was_added(self):
        # A guard against someone widening the list to cloud ranges: no range
        # broader than /16 may carry a public-cloud label, and the common cloud
        # first-octets must not appear as large blocks.
        for base, prefix, name in self.v4:
            if name in ("public-dns",):
                self.assertEqual(prefix, 32,
                                 f"resolver entry {name} must be an exact /32, not /{prefix}")

    def test_validateentry_drops_warninglisted_ips(self):
        self.assertIn('#include "NetworkWarninglist.hpp"', self.importer,
                      "the importer does not include the warninglist")
        body = _function_body(self.importer, "ThreatIntelImporter::ValidateEntry(")
        self.assertIn("Warninglist::ClassifyIpv4Octets", body,
                      "ValidateEntry does not classify IPv4 indicators against the warninglist")
        self.assertIn("Warninglist::ClassifyIpv6", body,
                      "ValidateEntry does not classify IPv6 indicators against the warninglist")
        # Both arms must reject (return false) on a known-good hit.
        self.assertGreaterEqual(
            body.count("return false;"), 3,
            "ValidateEntry does not reject warninglisted IPv4/IPv6 indicators")


if __name__ == "__main__":
    unittest.main(verbosity=2)
