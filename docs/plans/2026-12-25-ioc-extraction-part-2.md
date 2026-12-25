# IOC extraction, part 2: tables and mail pipeline

Spec: [design](../specs/2026-12-25-ioc-extraction-design.md). `ioc.extractor = old | new`, default `old`.

1. **Tables.** `ioc_extract` becomes a Django app: `Indicator`, `Sighting` (cascade with mail or group), orphan
   indicators purged by the nightly `delete_old_reports` task.
2. **Pipeline.** `ioc_extract/store.py`: `enabled()`, `run(raw)`, `artifacts(result)`, `save(mail, findings)`.
   With `new`, `EmailObservablesService` takes its artifacts from it (the old reading stays for links and flags),
   and QR addresses get `qr` sightings. A failure falls back to the old extraction.
   - Allow-listed values stay linked to the case as today (nothing is analyzed downstream); only the sighting says so.
   - The organisation's own domains are not sent on. Company addresses from sender headers are not sent on either,
     so a spoofed sender never creates a user account.
3. **Compare.** `manage.py ioc_compare [--limit N] [--values]`: both extractors on stored mails, per type, with the
   analyzer runs the switch would add. Read only; values are printed only with `--values`.
