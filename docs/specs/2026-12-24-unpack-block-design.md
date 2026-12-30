# Unpack block for workflows

## Intent

Today an archive is analyzed as one file: the attachment check reads the names in a zip, and nothing opens it. A workflow block that opens attached archives in memory lets us measure, on real mails and without risk to verdicts, what unpacking would find. First of three detection blocks (then MISP lookup, then YARA).

## Goals

- A check, `base.unpack` ("Inside archives"), available in the workflow editor. One result per attached archive.
- It reports: how many files, whether any is a program or script, whether there is an archive inside, whether something could not be opened (password, format, limit), how many links the inner files hold, and whether one of them is on your deny list.
- Inner files get the same name and type findings as attachments, so a disguised program inside an archive is a fact with points. What `base.attachments` already raises from a zip's name list is not counted twice.
- Password-protected zips are tried with a short list of candidate words from the mail body.

## Non-goals

- No change to live verdicts, to the shipped starter workflow or to published workflows.
- Inner files are not hashed into observables, sent to analyzers or stored.
- Office documents are not treated as archives, although they are zip files.
- No 7z or rar extraction and no AES zip: each needs a new dependency. They are reported as not opened.
- No calls out.

## Limits

Attachments are hostile input. Nothing is written to disk and nothing is executed.

| Limit | Value |
|---|---|
| Depth of archives inside archives | 3 |
| Files per attachment | 200 |
| Unpacked bytes per mail | 50 MB |
| Unpacked bytes per inner file | 10 MB |
| Candidate passwords | 20 |
| Time per mail (added after the branch review) | 20 s |

Sizes are counted while reading, not taken from the archive's own records. Reaching a limit is reported as "not fully opened", never as clean. Results name no inner file: a file name is the sender's text.

## Approaches

| Approach | Gives | Costs |
|---|---|---|
| A. Workflow block only (chosen) | Measured on real mails before it is trusted | No effect on verdicts |
| B. Also in live analysis | Inner files and links analyzed | Changes verdicts, adds analyzer load, extracts hostile files in the main path |

Chosen by the user: A. The extractor is its own module, so B can reuse it.

## Parts

- An extractor module with no Django dependency: bytes in, inner files and "why not opened" out. Formats from the standard library: zip, gzip, tar.
- The check in `workflows/checks.py`, built on the extractor and the existing attachment findings.
- Documentation in `docs/components/backend/workflows.md` and a browser check for the editor.

## Left to the builder

Which body words are password candidates, the wording of facts, and their points, in line with the attachment findings.
