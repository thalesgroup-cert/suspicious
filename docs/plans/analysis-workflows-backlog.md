# Analysis workflows (backlog)

Open entries only, brought up to date on 2026-12-26. Status: not designed; each item is a discussion topic first, not a commitment. Looked at and not planned (Karton, Sigma, the SIEM exposure lookup) is recorded in the loose-ends spec.

The three detection blocks are built: `base.unpack`, `connector.misp` and `base.yara`, with the YARA rules page. `base.unpack` is not in the starter workflow.

## Editor and triggers
- An expression editor and set-variable (brief item 12): closed on 2026-12-26, no rule needs more than the current conditions.
- More triggers (brief item 15): closed on 2026-12-26, the existing ones are enough (on finalisation in compare mode, by hand on a past case or a pasted mail, through the API).
- Boxes placed by hand, in a layout that stays put (needs positions stored with the definition).
- Last run results beside each step's settings.

## Detection blocks, still to check
- `connector.misp` has never run against a live MISP.
- YARA: the Helm chart needs its own rules mount. A scan could run in a process that can be stopped.
- Browser checks not run: `unpack-block.md`, `misp-lookup-block.md`, `yara-block.md`, `yara-rules-page.md`.
- Read each public feed's terms before pulling it into MISP (abuse.ch, OpenPhish and PhishTank restrict use or registration, according to secondary sources).

## File analysis
- Run the feeder road and production: do attachments reach the file analyzers? Search the Celery logs for `failed to start` with `FileNotFoundError`.
- Nothing deletes old uploads under `/app/case`; the retention period is not chosen.
