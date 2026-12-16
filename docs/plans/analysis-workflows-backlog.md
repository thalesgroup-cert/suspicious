# Analysis workflows: detection blocks (backlog)

Status: backlog, not designed. Raised on 2026-12-16. Each item is a discussion topic first, not a commitment.

## Proposed blocks, in the suggested order

1. **Bounded unpack step.** Today a zip is analysed as one file: inner files are not hashed, links inside them are not
   observables, a nested zip is not followed and a password-protected one is never opened. Extract with limits on depth,
   count and size, send each inner file through the checks, and try passwords found in the mail body.
2. **Known-indicator lookup in MISP.** Ask our own instance whether a URL, domain or hash is known, so mail data stays on
   the platform. "Not found" must never push towards Safe. Match the full URL on shared hosts, and let old entries weigh
   less. Read each public feed's terms before pulling it into MISP (abuse.ch, OpenPhish and PhishTank restrict use or
   registration, according to secondary sources).
3. **Native YARA check** (`base.yara`) on attachments and the HTML, each rule a fact with points. Needs `yara-python`,
   time limits on hostile input, a rule owner and a licence check per rule set. `pattern_watch` already covers regex
   rules on case text.
4. **SIEM exposure lookup** ("did anyone click or run it?"), only if the SOC wants it.

## Looked at and not planned

- **Karton:** a second orchestrator beside Celery and the workflow graph. Reconsider only for high-volume recursive
  unpacking, behind one connector engine. `karton-yaramatcher` and `karton-archive-extractor` are worth reading first.
- **Sigma:** searches log events, which Suspicious does not hold.

## Open checks on file analysis

- Run the feeder road and production: do attachments reach the file analyzers? Search the Celery logs for
  `failed to start` with `FileNotFoundError`.
- With YARA and the sandbox installed, see whether they or FileInfo open archives.
- Nothing deletes old uploads under `/app/case`.
- `_allowlist_file_and_hash` puts `/tmp/` before an absolute `tmp_path` (allow-listed attachments only).
- The attachment bomb limits of the upload API (`_check_zip_bomb`) do not apply to mail attachments.
