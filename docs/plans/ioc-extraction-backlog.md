# IOC extraction (backlog)

Brought up to date on 2026-12-26. Design: [IOC extraction](../specs/2026-12-25-ioc-extraction-design.md).

Parts 1 (extractor) and 2 (tables, mail pipeline, `ioc_compare`) are built. The setting `ioc.extractor` still defaults to `old`.

## Open
- Count true positives on real mail before making `new` the default: no labelled set exists yet.
- Part 3, each with its own design: findings on the case screen; connector type mapping (MISP, TheHive, OCSF, including IP direction); analyzing host names; MISP warninglists.
- The app's link reader cuts a link with a bracketed IPv6 address at the `]`.
