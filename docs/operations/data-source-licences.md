# Data source licences

Several threat-intelligence sources that Suspicious calls, or that analyzers on the roadmap would call, are free **only for
non-commercial use**. A CERT that protects a company is commercial use. Check each key your production Cortex holds against
this table before relying on it, and keep abuse.ch data out of anything that trains a model.

Checked on 2026-12-01 against the vendors' own pages unless marked otherwise. Terms change: re-read the page before a purchase
or a decision, and keep the date you checked.

| Source | Free tier terms for a company | Checked | What to do |
|---|---|---|---|
| **VirusTotal** public API | "The Public API must not be used in commercial products or services", "must not be used in business workflows that do not contribute new files"; 500 requests a day, 4 a minute ([official page](https://docs.virustotal.com/reference/public-vs-premium-api)) | Official page | Use a premium or Google Threat Intelligence key in production. Never upload reporter files to the public service |
| **Google Safe Browsing** | "The Safe Browsing API is for non-commercial use only"; "If you need a solution for commercial purposes, please refer to Web Risk" ([official page](https://developers.google.com/safe-browsing/v4/usage-limits)) | Official page | Use Web Risk (paid) instead |
| **abuse.ch** (URLhaus, ThreatFox, MalwareBazaar), terms effective 2025-11-04, updated 2026-10-21 | Free "for not-for-profit purposes, subject to usage limitations". Commercial use of the three "may require a paid subscription, which will be managed by Spamhaus"; a commercial user can qualify for free use after contributing consistently for six months. **"Data ... may not be used ... to customise, train, or otherwise improve any artificial intelligence model" without Spamhaus' written consent** (section 7.3) ([terms](https://abuse.ch/terms-of-use/)) | Official page | Ask Spamhaus for a quote or use the contributor route. Keep abuse.ch verdicts out of the `ai_model` label ledger until cleared in writing. An older MalwareBazaar FAQ page says commercial use is free: the terms above prevail |
| **Spamhaus** public DNSBL mirrors | Free for non-commercial use by small and medium organisations; use by companies, ISPs or commercial filter services needs a paid arrangement; the free Data Query Service is for non-commercial entities or small businesses with low volume | Summary of Spamhaus pages from a search, not read in full | Paid Data Query Service for production. The `SpamhausDBL` analyzer is already scored, so check the plan behind its key. Treat the 127.255.255.x answers as failures, not as "not listed" |
| **urlscan.io** free plan | Reported as personal use only, with public or unlisted scans that expose the URLs | **Not verified**: the official docs page I could reach does not say | Read the current plan page before use; prefer private scans on a paid plan, or search only |
| **AlienVault / LevelBlue OTX** | Reported as non-commercial under its EULA | **Not verified** | Ask LevelBlue, or leave it out |
| **PhishTank** | No new registrations since 2020 (reported) | Not verified | Do not plan around it |

## How to check what production uses

1. In production Cortex, list the enabled analyzers and, for each one that calls an outside service, which key and plan it holds.
2. In Suspicious, `Settings > Analyzer scoring` lists the analyzers that have run; the failed-analyzers banner on a case shows
   the ones that error (an expired free key looks like a failure).
3. For each source in the table: write down the plan, who owns the contract, and the date you checked.
4. Free public sandboxes and scanners publish what you submit: use hash lookups only, or a private plan, for reporter mail.

## Out of scope here

How to buy a licence, and the privacy review of sending reporter URLs to a third party (a separate question from the licence).
