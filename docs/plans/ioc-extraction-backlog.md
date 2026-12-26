# IOC extraction (backlog)

Brought up to date on 2026-12-26. Design: [IOC extraction](../specs/2026-12-25-ioc-extraction-design.md).

Parts 1 (extractor) and 2 (tables, mail pipeline, `ioc_compare`) are built. The setting `ioc.extractor` still defaults to `old`.

## Open
- Count true positives on real mail before making `new` the default: set `ioc.extractor` to `record`, judge values on the case page, then run `ioc_review_stats`.
- Part 3, findings on the case screen: built (see the [review design](../specs/2026-12-26-ioc-findings-review-design.md)). Still open, each with its own design: connector type mapping (MISP, TheHive, OCSF, including IP direction); analyzing host names; MISP warninglists.
- The app's link reader cuts a link with a bracketed IPv6 address at the `]`.
