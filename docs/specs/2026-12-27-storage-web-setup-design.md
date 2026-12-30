# Setting up object storage from the web page

Date: 2026-12-27. Status: awaiting approval.

## Why

A new install should need no file edited. Storage is still set only in `settings.json` and `.env`;
Settings > Storage shows and tests it but changes nothing. Moving to AWS S3 or Google Cloud Storage,
including a sovereign domain, should be possible from that page.

## Goals

- Superusers set the provider, address, sign-in mode, keys and bucket names on Settings > Storage.
- A save takes effect in every process within about a minute, without a restart.
- Settings that do not work cannot be saved. A change that leaves files behind needs a confirmation.
- Installs that never use the form behave as before.

## Not in this change

Copying files between stores; encryption keys and expiry rules; the report bucket (it is a setting of
the Markdown report connector); `AI_BUNDLE_HOSTS` (stays in `.env`); the GCS `api_endpoint` (stays in the
file: the sign-in token is sent to it).

## Approaches

- **A (chosen).** The page edits the sections that already exist (`storage.provider`, `storage.s3`,
  `storage.gcs`), as the sign-in page does. Everything that reads them keeps working.
- B. A new storage profile overriding them. Cleaner switch, but every reader changes and there are two
  sources of truth.
- Writing `.env` or `settings.json` and restarting: the app cannot restart its own containers.

## The page

The current table and Test button stay, visible to whoever sees them today. Superusers also get a form:

- Provider: S3 compatible (RustFS, AWS) or Google Cloud Storage.
- S3: endpoint, TLS, region, sign-in (stored keys or platform identity), access key, secret key, and an
  optional address for signed links with its TLS switch.
- GCS: project, location, sign-in (platform identity or service account key), key file contents,
  universe domain, signing service account.
- Bucket names, one per purpose. A name fixed by an environment variable is shown locked.

A secret is never sent back to the browser; the field says that one is saved. Changing the S3 endpoint or
signed-link address, or returning to stored keys, requires typing the secret again, so a saved secret is never
used with a new server.

**Save** runs the storage test on the typed values first and saves only if no bucket fails. "Not created
yet" passes.

**Confirmation.** When the provider, endpoint, universe domain, project or a bucket name changes, the page
says that existing mails, attachments, reports and avatars stay in the old place unless copied by hand,
and asks to confirm. It asks without first looking for files (my call: simpler, and never wrong about an
old store that cannot be reached).

When the storage host is not the one `AI_BUNDLE_HOSTS` allows by default, the page shows the exact line
to set in `.env`, for model retraining.

## Backend

- `PUT /api/settings/storage/`, superusers only. Values are kept in `RuntimeConfig` with the page-value
  marks, so a later deploy does not overwrite them, and each save is logged (secrets only as "changed").
- Secrets are stored as `integrations.storage.s3_secret_key` and
  `integrations.storage.gcs_service_account_json`, the paths the shipped Vault policy allows. The old
  paths are still read while the new ones are empty. Without Vault or `SECRETS_MASTER_KEY` the page says
  secrets cannot be saved; platform sign-in still can.
- **Picking up a change.** A save writes a stamp. `get_store` rebuilds its clients when the stamp it built
  with differs. An unreadable or empty stamp keeps the current clients, so a database hiccup cannot move
  storage. The few places that keep a client or a bucket name from startup ask each time instead.
- **Avatars through the backend.** The avatar address becomes a short-lived signed address on the backend,
  which streams the file. Browsers then need no access to the store on any provider: no public address, no
  content-policy change, no proxy rule. The unused presigned-link helper for attachments goes.

If saved settings stop working later, the page still loads (they live in the database) and can be
corrected.

## Testing

Unit tests for validation, the refused save, the confirmation, the secret rule, the rebuild on a new
stamp and the avatar address; page tests for the form; a browser check file. On the dev stack: save the
current RustFS settings, rename one bucket and back, and confirm the worker picks it up. AWS and GCS
cannot be reached from here.
