# Threat-intelligence feeds: licensing position and API keys

ShadowStrike Phantom can pull from public threat-intelligence feeds. Every feed that needs an
API key is licensed for non-commercial use on its free tier, so the product never ships a key.
Each installation supplies its own. This document records that position so that no build ever
bakes a key in.

## What each feed's free tier allows

| Feed | Key name in `feeds.credentials` | Free-tier terms |
|---|---|---|
| abuse.ch (MalwareBazaar, ThreatFox, URLhaus) | `ABUSECH_AUTH_KEY` | abuse.ch Terms of Use, effective 2025-11-04. Section 3.1 limits free access to not-for-profit purposes. Section 4 says commercial use may need a paid subscription, managed by Spamhaus, now the primary licensee of the abuse.ch datasets. |
| AlienVault OTX | `OTX_API_KEY` | The OTX EULA makes OTX free to end users for non-commercial use. |
| VirusTotal | `VIRUSTOTAL_API_KEY` | VirusTotal's Public vs Premium API page says the Public API "must not be used in commercial products or services". It is also capped at 500 requests a day and 4 a minute. |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | The free plan is for individuals. The feed downloads the blacklist, which that plan serves 5 times a day with up to 10,000 addresses, so the feed syncs every 6 hours, and the feed manager sends no sixth request within any 24 hours, across service restarts. The 1,000 a day the plan also lists are single-address checks, which the product does not make. |

These terms belong to the providers and can change. Check the current text before relying on
this table for a commercial deployment.

## Feeds that need no key

| Feed | Indicators | Registered by | Interval | A match is |
|---|---|---|---|---|
| Feodo Tracker (abuse.ch) | botnet command-and-control IP addresses | every product | 2 hours | Malicious |
| ET Open compromised IPs (Proofpoint) | IP addresses | every product | 6 hours | Suspicious |
| Botvrij.eu OSINT | SHA-256 hashes of files named in public threat reports | the free Home product only | 12 hours | Suspicious |

Botvrij.eu lets anyone use its data and forbids reselling it, "on its own or as part of a
larger package" (botvrij.eu, terms of use). Only a product that is given away may register it,
so the engine does not; the Home product does (`HomeThreatFeeds.cpp`). Its FAQ advises against
blocking on its lists alone, because they come from public reports. A match is therefore
Suspicious: it is reported, and blocked only in the BLOCK_SUSPICIOUS protection mode.

## Feeds the product does not use

- **PhishTank.** Its registration page says new user registration is disabled, so no user can
  obtain a key, and its key-free download answered HTTP 429 when checked on 2026-12-18. The
  product has no PhishTank feed.
- **VirusTotal.** Its terms rule this product out; see the first table.

## How the product meets them

- **Every installation supplies its own keys.** `FeedCredentials`
  (`src/PhantomCore/ThreatIntel/FeedCredentials.*`) reads `NAME=VALUE` lines from
  `<DataDirectory>\feeds.credentials`. A missing file is a normal state: the feeds that need a
  key stay disabled and the key-free ones still run.
- **The key file must be protected.** If the data directory is not hardened, `FeedCredentials`
  refuses the file, because any unprivileged process could rewrite it and put its own value
  into our outbound requests. The installer limits the directory to SYSTEM and Administrators
  (`packaging/installer/ContentComponent.wxs`). The service sets the same ACL again on first
  run.
- **Keys are never logged.** Diagnostics name a key and give its length, which is enough to
  tell "absent" from "present but wrong".
- **No key ships in the package or the repository.**
  - The installer payload has no credentials file.
  - `.gitignore` excludes `*.credentials`.
  - `tests/kernel_contracts/test_feed_keys_user_supplied.py` fails the build if a credentials
    file is tracked, a package references one, or a key value is assigned in any tracked file.
- **Feed data stays on the endpoint that pulled it.** It is used for that endpoint's own
  detection and is never proxied or passed on.

## How often a feed asks

Each feed has a limit for any minute, any hour and any 24 hours (`RateLimitConfig`; 0 means
no limit). The feed manager holds each limit as a sliding window over the times the feed's
requests were handed to the network. A request that never reached a connection is not
counted. Scheduled syncs, manual syncs and the retries of failed syncs all count. A sync that
a full window has no room for sends nothing: it ends `RateLimited`, does not count as a
failed sync, and is scheduled for the moment the window frees. The request times are kept
with the feed's sync history, so a restart does not reset a window.

| Feed | Any minute | Any hour | Any 24 hours |
|---|---|---|---|
| Feodo Tracker | 30 | 1,000 | 10,000 |
| ET Open compromised IPs | 10 | 1,000 | 10,000 |
| Botvrij.eu OSINT | 5 | 1,000 | 10,000 |
| URLhaus, MalwareBazaar, ThreatFox | 10 | 1,000 | 10,000 |
| AlienVault OTX | 100 | 10,000 | 10,000 |
| AbuseIPDB | 60 | 1,000 | 5 |
| Any other feed | 60 | 1,000 | 10,000 |

A feed has no burst or token-bucket setting: the windows already hold every minute, hour and
day to its limit, and a bucket would let its burst through on top of its rate. Two requests of
one feed are also at least `minIntervalMs` apart (100 ms unless a feed sets it). A sync waits
that out before it sends, so a feed may set at most a minute.

A provider that refuses a request with `Retry-After` gets no request from that feed before the
time it names. The feed's next sync is scheduled for that time, or later when the failed-sync
backoff asks for longer. A sync started before then, manual or scheduled, sends nothing and
ends `RateLimited` without counting as a failed sync. The time is kept with the feed's sync
history, so a restart does not ask early. A wait longer than 24 hours is held to 24 hours: a
daily quota frees within a day, and a provider that still wants the wait says so again. Both
forms of `Retry-After` are read: a number of seconds, or a date in the form every sender uses
(`Sun, 06 Nov 1994 08:49:37 GMT`). A date in an obsolete form holds nothing, and the feed is
then retried on the failed-sync backoff.

## What this means for shipped detection content

Because of these terms, the malware-hash section of the shipped signature database holds only
EICAR test hashes. Hash content comes from the user's own feeds through the updater. Shipping
redistributable hash content needs a source whose licence allows it. That work is tracked
separately and is not done by putting a key into the build.
