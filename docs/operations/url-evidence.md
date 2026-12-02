# URL evidence (what the address shows)

A built-in analysis connector, `url_evidence`, with one analyzer, `Suspicious_URL_Evidence`. It reads the address of each analysed
URL and records what it shows, as points with a reason for each. Nothing leaves the platform and no account is needed. Enable it in
Settings > Connectors (off by default).

**In this first release it only records.** The report has level `info`, so it never votes and cannot change a verdict. Read the
reports on real cases first; a later release can let the total count as a tier 3 "suspicious" (never "clean", never "malicious").

## What it looks for

| Fact | Group | Points | Example |
|---|---|---|---|
| A domain-like name before the `@` | obfuscation | 12 | `https://login.microsoft.com@evil.test/` |
| A character that looks like a slash in the host | obfuscation | 12 | `example.com∕evil.test` |
| An address written as a number, short form, hex or octal | obfuscation | 10 | `http://0x7f000001/`, `http://3232235777/` |
| A bare IP address as host | host | 6 | `http://203.0.113.9/` |
| A dynamic DNS name | host | 6 | `x.duckdns.org` |
| A site on a host anyone can register under | host | 4 | `alice.github.io`, `evil.pages.dev` |
| The company name on another host | brand | 10 | `meridiangroup.evil-site.com` |
| An email address, plain or Base64, in the link | target | 6 | `?e=am9yZGFu...` |
| Any of the above inside a URL inside the link (three layers) | nested | same, up to 12 | `/r?u=https%3A%2F%2Fevil.pages.dev` |

Each group has a cap (obfuscation 15, host 12, brand 10, target 6, nested 12), so facts that tend to come together count once.
The point values are a starting proposal: about ten points make the odds ten times larger. Check them against real cases before
anything counts.

**Watcher's names.** With the `watcher` connector enabled, its corporate keywords (`/api/dns_finder/keyword_monitored/`) and corporate domains (`/api/dns_finder/dns_monitored/`) are read at every sync (5 minutes), kept in the cache for an hour and used by the brand check beside the company domains. A keyword is used only if it has at least 5 letters, digits or hyphens. Both endpoints exist in Watcher 3.8 and 4.0. Without them the check uses the company domains alone.

The company's own domains (Watcher legit domains and your own) and allow-listed domains are skipped. Plain length, digit counts,
`https`, punycode on its own and a short TLD list are deliberately not facts: they do not separate phishing from normal links.

## Limits

- It does not know the mail's recipients, so "an address in the link" is any address, not necessarily the recipient's.
- It does not fetch the link, so it says nothing about the page.
- The free-host and dynamic DNS lists come from the bundled public suffix list and a short fixed list; a new provider is missed
  until the list is updated.
