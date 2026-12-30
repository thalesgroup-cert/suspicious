# Feeder without storage keys (object storage stage 4): design

Date: 2026-12-27. Status: approved and built on 2026-12-27. Revises stage 4 of the
[object store design](2026-10-23-object-store-providers-design.md).

## Why

The email feeder reads hostile mail all day and holds the storage access and secret key to do it. In the Compose
install that is the RustFS root account: whoever takes over the feeder reads and deletes every stored file.

## Goals

- A feeder configured by the backend holds no storage key.
- A submission is analyzed only after the backend has checked what was uploaded.
- Upgrading needs no file edited.

Not goals: a storage settings page (stage 3), moving files between stores (stage 5), deleting old submissions
(retention is a separate, open decision), taking the storage library out of the image.

## How it works

Three endpoints, for the `feeder` account only:

| Endpoint | Takes | Gives |
| --- | --- | --- |
| `POST /api/feeder/submissions/<id>/upload-links/` | the relative file names | one upload link per file |
| `POST /api/feeder/submissions/<id>/commit/` | reporter, reporter note, the file names | writes `_status.json` |
| `GET /api/feeder/storage/` | nothing | download links for the mail logos, and whether storage answers |

The feeder asks for links, sends each file with `requests`, then commits. The backend picks the bucket and the
prefix (`<id>/`). Links are signed for `storage.s3.endpoint`, the address the feeder already uploads to, and last
15 minutes.

**What the backend refuses.** An id that is not a single path segment; a file name that the scanner's own check on
object names would not accept (`..`, absolute names, control characters) or that is `_status.json`. Attachment names
come from senders, so no narrower list of characters. Also a submission id without `-submission`; more than 10000 files; a submission that is already committed (both endpoints);
a total size over 40 times `feeder.max_total_mb`, never under 1 GiB (the feeder states the size when it asks for links, and the commit measures it again and deletes a submission that is over); at commit, a missing file, or not exactly one report file at the top of the submission. The backend builds the lists of
mails and attachments in `_status.json` from what it finds in the store, with the rules the feeder uses today.
It also writes `files`, each name with its size and ETag. Upload links stay valid after the commit, so the scanner
takes only the files in that list, unchanged. A submission with no mail folder stays `todo` and is logged.

**When something fails.** If a link, an upload or the commit fails, the mail stays unread and is tried again, as
today. A refusal for size or file count is final: the reporter gets the same reply as for an over-limit mail, so it
is not retried forever. An upload that was never committed has no `_status.json` and the scanner ignores it.

**Health.** The feeder's storage health comes from `GET /api/feeder/storage/`, asked as often as the store is
probed today. A successful commit also counts.

**The shared bucket becomes the default.** `storage.s3.feeder_bucket`, when unset, is `suspicious-feeder`, in one
function used by the endpoints, the scanner and the case re-read. A new install sets none today, so the feeder
makes one bucket per mail. Buckets already written are still read by the old scanner.

**The key stops being sent.** `/api/config/feeder/` no longer carries `storage.s3.access_key` or `secret_key` to
the `feeder` account. The last-good configuration cache is rewritten without them at the next read.

**A feeder with its own `config.json`** and no `FEEDER_API_TOKEN` works as now, with its keys. The `minio`
library stays in the image for it.

## Approaches

| Approach | Trade-off | |
| --- | --- | --- |
| Upload links, then commit | The feeder sends files straight to the store; three small endpoints | **Picked** |
| Upload through the backend | No links to sign, but every mail passes through Django's memory and request limits | Fallback if a store cannot sign links |
| A storage key limited to the feeder bucket | No code in the feeder, but each store has its own way to make one, and the feeder could still read every submission | No |

## Differences from the October design

- The feeder **stays on the `storage` network**: the links point at RustFS, so it still has to reach it. No change
  to `network-check.sh`.
- The October design says an existing cleanup removes abandoned uploads. There is none. They stay, as every
  submission does until retention is decided.
- Mail logos are read from storage too; they get download links.
- The feeder image keeps the storage library (see above).
- Production needs no new network route: links go to the host the feeder already writes to.

## Upgrade

Roll out the backend and the feeder together: an older feeder gets no key from the new backend and cannot upload.
To roll back, roll both back; submissions already in `suspicious-feeder` are read only while
`storage.s3.feeder_bucket` names it.

## Tests

- Backend: each refusal above; only the `feeder` account; a committed submission is read by the scanner into a
  case; the feeder's configuration holds no key.
- Feeder: links, uploads and commit against a fake backend; a failed upload leaves the mail unread; a refusal
  replies once; no storage client is built in backend mode.
- On dev: a made-up report mail through GreenMail becomes a case, with RustFS. The shared-bucket path has not run
  on this install, so this run is what proves it.

## Left to the builder

Module layout, the exact request and answer fields, retry and timeout values.

## Stages 3 and 5, as agreed

Stage 3 shrinks to a read-only storage status with a Test button. Stage 5 is built only if production has files to
move from RustFS. Each gets its own short design.
