# YARA check for workflows: design

Status: waiting for approval.

## Why

A platform without Cortex has no YARA scanning, and Cortex does not see the files inside archives that the unpack step opens. The check `base.yara` scans both.

## Goals

- One check, fed by three rule sources: a starter set shipped with Suspicious, the folder Cortex already reads, and rules written in the web interface.
- A broken or slow rule, or a hostile file, never crashes a run, holds a worker for long, or reads as "nothing matched".

## Non-goals

Changing the live verdict or the starter workflow; sending web-interface or starter rules to Cortex; downloading public rule sets; replacing Cortex's YARA analyzer; `pattern_watch` (regex on case text).

## Approaches

- Folder only: least to build, changing a rule needs server access.
- Web interface only: easy to use, but ignores the rules Cortex already has.
- Shipped set only: useful at once, but nobody can add their own.
- **All three (chosen):** each covers what the others lack. Cost: more to build, so two parts.

## The check

- Scans each attachment, each file inside an attached archive, and the text and HTML bodies. One result per scanned item.
- A matching rule gives `meta: points` (0 to 15, default 4), in its own fact group capped at 15. Outputs: `matches`, `points`.
- A result names the rules that matched. Matched strings, file names and mail text never appear.
- No match adds nothing. `failed` when a scan timed out, a file was too large or stayed shut, or a rule source did not load. `nothing` when there is nothing to scan, `skipped` when there are no rules.
- Limits: 5 seconds per scan, 20 seconds per mail, 10 MB per file, the unpack step's own limits for archives.
- Rules cannot use `include`. New dependency: `yara-python`.

## Rule sources

Each source file or web rule is compiled on its own, so one broken rule costs only itself. A result says which source a rule came from, so two rules of one name stay apart.

## Part 1: shipped set and folder

- A few rules written for this project, so no borrowed licence: double extension with a program header, HTML that builds a file in the browser (smuggling), password form posting to another site, Office macro that runs at opening. Each with a matching and a non-matching made-up sample in the tests.
- `${YARA_PATH}/rules` mounted read-only in the web and worker containers; `.yar` and `.yara` files are read, changes are picked up without a restart. A setting turns the shipped set off.

## Part 2: rules in the web interface

- A page listing rules: add, edit, turn on or off, delete. A rule is saved only if it compiles; the error is shown.
- "Try on a case" runs a draft rule on one case and says whether it matched, within the same limits.
- Who: `manage_workflows`, as for workflows. Every change is recorded with its author and date, and earlier text is kept.
- At most 200 rules of 20 KB each.

## Left to the builder

Table layout, wording, how compiled rules are cached.
