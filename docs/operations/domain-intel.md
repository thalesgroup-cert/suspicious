# Domain intelligence (look-alikes and domain age)

A built-in analysis connector, `domain_intel`, with two analyzers and no outside account. Their results are ordinary analyzer
reports: they show in the case, enter the verdict explanation, and are weighted in **Settings > Analyzer scoring**. Enable it in
Settings > Connectors (off by default).

## Lookalike_Domain_1_0 (local)

Compares each analysed URL host, domain and mail-address domain with the organisation's own domains (the Watcher legit
domains and the domains in your own settings). It reports **suspicious** when the domain imitates one of them:

| Kind | Example for `meridiangroup.com` |
|---|---|
| `other_tld` | `meridiangroup.org` (same name, another top-level domain) |
| `lookalike_characters` | `meridiangr0up.com`, `rneridiangroup.com`, a Cyrillic `а` for `a`, punycode forms |
| `close_spelling` | `meridiangruop.com` (one or two characters off, or a swap) |
| `contains_company_name` | `secure-meridiangroup-login.net` (the name as a whole hyphen-separated word; names of 8+ characters) |

Never reported: the company's own domain and its subdomains, domains an administrator allow-listed, names shorter than 5
characters (too short to tell from other companies), IP addresses and single-label names. Nothing leaves the platform.

## Domain_Age_RDAP_1_0 (optional)

Asks the registry of the analysed domain when it was registered (RDAP, the registries' own protocol; the IANA bootstrap file
names the server and is cached for a day, each answer for a day). **Suspicious** when registered less than `young_days` ago
(default 30), otherwise **info**: age never proves a domain safe. No answer (a registry without RDAP, a timeout, no registration
event) is no report at all, never a failure.

It is **off by default** (`rdap_enabled`): it sends the analysed domain, and only that, from the platform to its registry. Company
and allow-listed domains are not looked up. If your deployment sends outbound traffic through a proxy, that proxy applies.

### A young domain and reputation "clean"

A reputation service answering "clean" about a domain registered a few days ago usually has not heard of it yet. While `Domain_Age_RDAP_1_0` reports a young domain, a "clean" vote from a trusted (tier 1 or 2) source is counted as no data, and the verdict says so. Flags are never discounted. Set `scoring.young_domain_clean_is_unknown` to `false` to turn this off. It has no effect while RDAP is off.

## Weight

Both analyzers start at weight **0.1** (tier 3), under the 0.2 of a new analyzer: they inform the verdict and do not drive it.
Check the effect on dev data with `manage.py score_replay` before raising the weight in production. A weight changed in
Settings is kept when the catalogue is synced again.

## Limits

- Only domains of the case's URLs, domains and mail addresses (data types `url`, `domain`, `mail`) that reach analysis.
- The company list is the Watcher legit domains plus your own domains: if it is empty, the connector's health says so and no
  look-alike can be judged.
- A look-alike is a signal, not proof: a legitimate partner can have a similar name. That is why the weight is low and the
  evidence (the kind and the company domain it resembles) is shown.
- Domain age relies on registrations seen by the registry; a long-registered domain that was recently taken over looks old.
