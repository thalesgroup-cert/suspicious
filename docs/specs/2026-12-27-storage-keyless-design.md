# Object storage without stored keys

Date: 2026-12-27. Status: awaiting approval.

## Why

Suspicious is open source and runs on RustFS, AWS S3 or Google Cloud Storage, including sovereign
domains such as S3NS. Today the S3 provider needs a stored access key and secret, and the GCS provider
cannot be pointed at a sovereign domain. A deployment should be able to use its platform's own
identity, so that there is no long-lived storage secret to rotate or leak.

## Goals

- S3: sign in with the platform identity (AWS IAM role: IRSA, EKS Pod Identity, instance profile).
- GCS: work against a sovereign domain with Workload Identity.
- Existing installs behave as before, with no configuration change.

## Not in this change

- Setting up storage from the web page (next, its own design).
- Encryption keys, expiry rules, URL style.
- The Helm chart of any particular deployment.

## Approaches

- A. Blank S3 keys mean "use the platform". Smallest, but a key lost by mistake silently switches
  identity.
- **B (chosen).** An explicit `credentials` setting, as GCS already has. One more setting; the web page
  can later offer it as a choice.
- C. One setting per sign-in method. The AWS and Google libraries already read these from the
  environment.

## Design

**`storage.s3.credentials`**: `keys` (default) or `platform`. In `platform` mode the client is built
without keys, so the AWS library's default chain finds them and renews them; stored keys are ignored.
Any other value is a configuration error. `platform` requires `secure` (and `public_secure` for signed
links) to be true, because a temporary session token travels with each request and link.

**`storage.gcs.universe_domain`**: optional, for example `s3nsapis.fr`. Passed to the Google client,
which derives the API address, the link host and the signing service from it.

**Old mail scanner**: its configuration no longer reads `storage.s3` at all (nothing used it), and a
refused bucket listing no longer stops the feeder's submissions. After review: `platform` without an
identity builds no client (so the next call tries again), the Storage test rebuilds the clients, and the
default-bucket-name warning covers `platform` too.

**Storage page**: shows the sign-in mode and the universe domain. No secret is shown.

**Documentation**: `CONFIG.md` gains both settings, the permissions each platform needs (including the
permission to sign links on GCS), and the limit below.

## Known limit: long links on AWS

A link signed with temporary AWS credentials stops working when that session ends, whatever lifetime was
asked for. Model retraining hands out upload links for 4h15 at the start of a job, so on AWS in
`platform` mode a long run can fail when it uploads the model. This change documents it and does not
solve it. The later fix, if needed, is for the training server to ask for fresh links when it finishes.
Links signed by GCS through Workload Identity are not tied to the token's lifetime (up to 12 hours).

## Testing

Unit tests for the client arguments in each mode, the refused combinations, and the scanner
configuration; the current RustFS setup checked on the dev stack with the Storage page test. AWS and
S3NS cannot be reached from here: the operator confirms those with the same Test button.
