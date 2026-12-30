# Analysis options on the Settings page

## Intent

Part 2 of "set up everything in the web UI". CERT and Admin users change how
analysis behaves from the Settings page: no file, no Django admin. Every option
has a default, a reset button and a plain explanation.

Not in this part: images in the object store (part 3), platform settings such as
LDAP, SMTP or mailboxes (part 4), scoring weights (already on the page),
`scoring.mail_embedded_categorical` (kept for migration only).

## Approaches

1. **One list of options in the backend (picked).** Name, type, default, allowed
   values and help in one place; one API and one page section built from it.
   Adding an option is one entry. The screens look uniform.
2. A hand-written form per topic. Better tailored, much more code, defaults can
   drift between frontend and backend.
3. Django admin. Almost free, but CERT users are left out and raw JSON is
   accepted unchecked.

## The options

| Key | Type and limits | Code default |
|---|---|---|
| `url_analysis.enabled` | on/off | off (shipped settings: on) |
| `url_analysis.max_per_domain` | whole number, 1 to 100 | 5 |
| `url_analysis.shortener_domains` | list of domains, empty = built-in list | built-in |
| `url_analysis.suspicious_tlds` | list of endings, empty = built-in list | built-in |
| `analysis.reuse_hours` | hours for URL, domain, IP, hash: 0 (off) to 8760 | 0 |
| `derived_observables.enabled` | on/off | on |
| `scoring.recheck_mode` | off, log, enforce | off |
| `scoring.recheck_stages_hours` | 1 to 5 numbers above 0 | 1, 24, 72 |
| `scoring.recheck_daily_cap` | whole number, 0 or more | 2000 |
| `scoring.ai_recovery_mode` | off, log, on | off |
| `scoring.ai_recovery_days` | 0 or more | 3 |
| `scoring.trusted_authserv_ids` | list of mail server names | empty |
| `scoring.young_domain_clean_is_unknown` | on/off | on |
| `ioc.extractor` | old, new | old |
| `workflows.mode.mail` | off, compare | off |
| `workflows.retention_days` | whole number, 1 or more | 180 |
| `workflows.yara.shipped_rules` | on/off | on |

## Behavior

- **Storage.** A saved value is one `RuntimeConfig` row under the option's exact
  key, which the code already reads first. `seed_config` never writes these keys,
  so a deploy does not undo a save.
- **Default** means what applies without that row: the value from
  `settings.json` or the shipped defaults, else the code default. Reset deletes
  the row.
- **Effect** within 60 seconds at most, normally at once (the save clears the
  cache). No restart.
- **Validation** is in the backend, from the list. A refused value changes
  nothing and says why.
- **History.** A new table records key, old value, new value, user and time for
  each save and reset. The page shows the last change under each option, and "set
  outside this page" for a row with no record.
- **Confirmation** before `scoring.recheck_mode = enforce` and
  `scoring.ai_recovery_mode = on`, because both can change verdicts of closed
  cases.
- **Access.** `IsAdminOrCERT`, the same as the rest of Settings, for every option.

## Parts

- `settings/options.py`: the list and its validation.
- `GET /api/settings/analysis/`, `PUT` and `DELETE
  /api/settings/analysis/<key>/`. Unknown keys are refused.
- One "Analysis options" section in the Scoring group of the Settings page, with
  the headings URL analysis, Analysis volume, Re-checks, Mail trust and
  detection. Each option saves on its own.
- Tests: the validation, save and reset as read by `get_config`, permissions,
  and the page section. A browser check file in `docs/testing/browser-checks/`.
- A short note in `CONFIG.md`.

## Left to the builder

Field widgets, help wording, serializer layout.
