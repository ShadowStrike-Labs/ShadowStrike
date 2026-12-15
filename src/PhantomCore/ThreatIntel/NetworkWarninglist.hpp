// ============================================================================
// NetworkWarninglist.hpp - known-good network infrastructure, the inverse of an
// IOC feed (task 253).
// ============================================================================
//
// A warninglist is a curated set of things that look suspicious to a naive
// detector but are not. Applied HERE at IOC INGESTION only, on both ingestion
// paths through ClassifyIndicator: the importer's ValidateEntry and the feed
// sync's ApplyFeedDefaults. An IP indicator that falls in known-good
// infrastructure is dropped, because a feed
// that lists it as "malicious" is a data-quality error, and acting on it fires
// on every machine (every host talks to 8.8.8.8 and to its own 10.x LAN). That
// is the "fires on everything => broken" case; dropping it makes IOC matching
// PRECISE, it does not remove real coverage.
//
// SCOPE IS DELIBERATELY NARROW, for detection integrity:
//   * INCLUDED - RFC-reserved / private / loopback / link-local / CGNAT /
//     multicast / documentation ranges, and the well-known public DNS
//     resolvers. An IP IOC for any of these is noise: no real internet C2 is
//     delivered by a feed entry that says "127.0.0.1" or "8.8.8.8" is malware,
//     and the malice of a resolved domain is the DOMAIN, never the resolver IP.
//   * EXCLUDED - cloud and CDN egress ranges (AWS/Azure/GCP/Cloudflare/Akamai).
//     Attackers routinely run C2 on cloud VMs and abuse CDNs, so a real C2 IOC
//     on a cloud IP is plausible and MUST NOT be dropped. Those ranges belong in
//     a confidence-DOWNWEIGHTING signal for behavioural detection, never in a
//     hard IOC-drop list. Not done here.
//   * DEFERRED - domain warninglists (Tranco top-10k, CDN domains) and TLS CA
//     lists. Domain matching needs eTLD+1 (Public Suffix List) awareness, which
//     is a separate prerequisite (release-gate task 256, Gate 3 item 2).
//
// The ranges below are RFC-authoritative constants, not fetched data, so there
// is nothing to go stale. The resolver set mirrors the MISP warninglists
// public-dns lists (misp-warninglists, CC0-1.0); refreshing it from that source
// is a follow-up, not a correctness gap.
// ============================================================================
#pragma once

#include <array>
#include <cstdint>

#include "ThreatIntelFormat.hpp"  // IOCEntry, IOCType

namespace ShadowStrike {
namespace ThreatIntel {
namespace Warninglist {

// ---------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------

struct Ipv4Range {
    uint32_t    base;    ///< network address, host byte order (octet0<<24 | ... | octet3)
    uint8_t     prefix;  ///< CIDR prefix length, 0-32
    const char* list;    ///< warninglist name this range belongs to
};

// Compile-time constant table. Order is immaterial; the scan stops at the first
// containing range.
inline constexpr Ipv4Range kIpv4KnownGood[] = {
    // RFC-reserved / special-use (IANA IPv4 Special-Purpose Address Registry).
    {0x00000000u,  8, "this-network"},        // 0.0.0.0/8      RFC1122
    {0x0A000000u,  8, "rfc1918-private"},      // 10.0.0.0/8     RFC1918
    {0x64400000u, 10, "cgnat"},                // 100.64.0.0/10  RFC6598
    {0x7F000000u,  8, "loopback"},             // 127.0.0.0/8    RFC1122
    {0xA9FE0000u, 16, "link-local"},           // 169.254.0.0/16 RFC3927
    {0xAC100000u, 12, "rfc1918-private"},      // 172.16.0.0/12  RFC1918
    {0xC0000000u, 24, "ietf-protocol"},        // 192.0.0.0/24   RFC6890
    {0xC0000200u, 24, "documentation"},        // 192.0.2.0/24   TEST-NET-1 RFC5737
    {0xC0A80000u, 16, "rfc1918-private"},      // 192.168.0.0/16 RFC1918
    {0xC6120000u, 15, "benchmarking"},         // 198.18.0.0/15  RFC2544
    {0xC6336400u, 24, "documentation"},        // 198.51.100.0/24 TEST-NET-2 RFC5737
    {0xCB007100u, 24, "documentation"},        // 203.0.113.0/24  TEST-NET-3 RFC5737
    {0xE0000000u,  4, "multicast"},            // 224.0.0.0/4    RFC5771
    {0xF0000000u,  4, "reserved"},             // 240.0.0.0/4    RFC1112 (incl. 255.255.255.255)

    // Well-known public DNS resolvers (exact /32). A feed entry for one of these
    // is noise; blocking it would break name resolution for the whole endpoint.
    {0x08080808u, 32, "public-dns"},           // 8.8.8.8        Google
    {0x08080404u, 32, "public-dns"},           // 8.8.4.4        Google
    {0x01010101u, 32, "public-dns"},           // 1.1.1.1        Cloudflare
    {0x01000001u, 32, "public-dns"},           // 1.0.0.1        Cloudflare
    {0x09090909u, 32, "public-dns"},           // 9.9.9.9        Quad9
    {0x95707070u, 32, "public-dns"},           // 149.112.112.112 Quad9
    {0xD043DEDEu, 32, "public-dns"},           // 208.67.222.222 OpenDNS
    {0xD043DCDCu, 32, "public-dns"},           // 208.67.220.220 OpenDNS
};

/// @brief Classify an IPv4 address (host byte order). Returns the matched
/// known-good list name, or nullptr if the address is not known-good
/// infrastructure.
[[nodiscard]] inline const char* ClassifyIpv4(uint32_t ipHostOrder) noexcept {
    for (const auto& r : kIpv4KnownGood) {
        const uint32_t mask = (r.prefix == 0)
            ? 0u
            : (0xFFFFFFFFu << (32 - r.prefix));
        if ((ipHostOrder & mask) == (r.base & mask)) {
            return r.list;
        }
    }
    return nullptr;
}

/// @brief Classify from four octets (octet[0] is the high octet, e.g. 10 in 10.x).
[[nodiscard]] inline const char* ClassifyIpv4Octets(
    uint8_t o0, uint8_t o1, uint8_t o2, uint8_t o3) noexcept {
    const uint32_t ip = (static_cast<uint32_t>(o0) << 24) |
                        (static_cast<uint32_t>(o1) << 16) |
                        (static_cast<uint32_t>(o2) << 8)  |
                         static_cast<uint32_t>(o3);
    return ClassifyIpv4(ip);
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

struct Ipv6Range {
    std::array<uint8_t, 16> base;  ///< network address, big-endian bytes
    uint8_t                 prefix; ///< CIDR prefix length, 0-128
    const char*             list;
};

inline constexpr Ipv6Range kIpv6KnownGood[] = {
    // ::/128 unspecified and ::1/128 loopback (RFC4291).
    {{{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, 128, "unspecified"},
    {{{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}, 128, "loopback"},
    // fc00::/7 unique local (RFC4193).
    {{{0xFC,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, 7, "unique-local"},
    // fe80::/10 link-local (RFC4291).
    {{{0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, 10, "link-local"},
    // ff00::/8 multicast (RFC4291).
    {{{0xFF,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, 8, "multicast"},
    // 2001:db8::/32 documentation (RFC3849).
    {{{0x20,0x01,0x0D,0xB8,0,0,0,0,0,0,0,0,0,0,0,0}}, 32, "documentation"},
    // Well-known IPv6 public resolvers (exact /128).
    {{{0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88}}, 128, "public-dns"}, // Google 2001:4860:4860::8888
    {{{0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11}}, 128, "public-dns"}, // Cloudflare 2606:4700:4700::1111
    {{{0x26,0x20,0x00,0xFE,0,0,0,0,0,0,0,0,0,0,0x00,0xFE}}, 128, "public-dns"},       // Quad9 2620:fe::fe
};

/// @brief Classify an IPv6 address (16 big-endian bytes). Returns the matched
/// known-good list name, or nullptr.
[[nodiscard]] inline const char* ClassifyIpv6(const uint8_t bytes[16]) noexcept {
    for (const auto& r : kIpv6KnownGood) {
        uint8_t fullBytes = r.prefix / 8;
        uint8_t remBits   = r.prefix % 8;
        bool match = true;
        for (uint8_t i = 0; i < fullBytes; ++i) {
            if (bytes[i] != r.base[i]) { match = false; break; }
        }
        if (match && remBits != 0) {
            const uint8_t m = static_cast<uint8_t>(0xFFu << (8 - remBits));
            if ((bytes[fullBytes] & m) != (r.base[fullBytes] & m)) {
                match = false;
            }
        }
        if (match) {
            return r.list;
        }
    }
    return nullptr;
}

/// @brief The known-good test every IOC ingestion path applies. Returns the
/// matched list name for an IPv4 or IPv6 indicator in known-good
/// infrastructure, and nullptr otherwise, including for every other type.
[[nodiscard]] inline const char* ClassifyIndicator(const IOCEntry& entry) noexcept {
    if (entry.type == IOCType::IPv4) {
        const auto& ip = entry.value.ipv4;
        return ClassifyIpv4Octets(ip.octets[0], ip.octets[1], ip.octets[2], ip.octets[3]);
    }
    if (entry.type == IOCType::IPv6) {
        return ClassifyIpv6(entry.value.ipv6.address.data());
    }
    return nullptr;
}

} // namespace Warninglist
} // namespace ThreatIntel
} // namespace ShadowStrike
