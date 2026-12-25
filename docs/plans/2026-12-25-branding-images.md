# Mail Images Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CERT and Admin users upload the two mail images on the Settings page; mails carry them as inline attachments.

**Architecture:** `common/branding.py` owns the two objects in the media bucket. `load_email_config()` hands the company logo to the existing templates as a `data:` URI, and each mail sender turns every `data:` image into a `cid:` attachment. The feeder reads the same objects with its MinIO client.

**Tech Stack:** Django 6, DRF, Pillow 13, cairosvg (import only), React 19, MUI v9, MinIO client (feeder).

**Spec:** [docs/specs/2026-12-25-branding-images-design.md](../specs/2026-12-25-branding-images-design.md)

## Global Constraints

- Slots and keys: `company` → `branding/company.png`, `suspicious` → `branding/suspicious.png`, in `storage.s3.media_bucket` (default `suspicious-media`).
- Upload: PNG, JPEG, GIF or WebP by content, at most 1 MB (1_048_576 bytes); stored as PNG within 600 by 400 pixels. No SVG.
- A storage failure never stops a mail.
- Permission on every endpoint: `IsAuthenticated, IsAdminOrCERT`.
- No mail changes its layout; templates change only where a task says so.
- UI strings use American spelling. Commit subjects at most 72 characters, Conventional Commits, no trailers.
- Test mails use made-up content and `.example` addresses only.
- Backend tests: `ww test backend --raw <labels>` from `Suspicious/Suspicious`; frontend: `ww test frontend --raw <name>`; feeder: throwaway container `ghcr.io/thalesgroup-cert/suspicious-feeder:test` with `requirements-dev.txt` installed under `/tmp`.

## Review Focus

1. A small file that decodes to a huge picture (decompression bomb): refused before decoding. Test in Task 1.
2. The object store down or the object missing while a mail is sent: the mail goes out without the image. Tests in Tasks 3 and 4.
3. The same image used twice in a mail: attached once. Test in Task 3.
4. The import run a second time, or after an upload: nothing is overwritten. Test in Task 3.
5. The plain-text part and the recipient of a mail with images: unchanged. Test in Task 3.

---

### Task 1: The image store

**Files:**
- Create: `Suspicious/Suspicious/common/branding.py`, `common/assets/suspicious.png` (the UI logo scaled to 120 px wide)
- Test: `Suspicious/Suspicious/common/tests/test_branding.py` (or `common/test_branding.py`, as the app already does)

**Interfaces:**
- Produces: `SLOTS: dict[str, str]` (slot → object key); `normalize(raw: bytes) -> bytes` (raises `ValueError` with a readable message); `read_image(slot) -> bytes | None` (None when absent; raises `StoreUnavailable` when the store fails); `data_uri(slot) -> str` (`""` when absent or unavailable, never raises); `save_image(slot, raw: bytes) -> str` (first 12 hex of the sha256 of what is stored); `delete_image(slot) -> None`; `default_image(slot) -> bytes | None` (the shipped file for `suspicious`, None for `company`).

- [ ] **Step 1: Write the failing tests**, with the fake store of `common/storage/fake.py`:
  - a 2000×100 JPEG comes out as PNG of width 600; a WebP and an animated GIF come out as one-frame PNG
  - refused: text bytes, SVG, BMP, 1_048_577 bytes, a PNG header declaring 20000×20000
  - `save_image` then `read_image` returns the stored bytes; `delete_image` then `read_image` is None; deleting twice is fine
  - `data_uri` starts with `data:image/png;base64,`, is `""` when absent and when the store raises
  - a second `read_image` within the cache time does not call the store; save and delete clear the cache; a store failure is not cached
- [ ] **Step 2: Run** `ww test backend --raw common`. Expected: import error.
- [ ] **Step 3: Write the module.** Check `Image.open(...).format` and `width * height <= 16_000_000` before loading; `thumbnail((600, 400))`; save as RGBA PNG. Cache 60 s in the Django cache. Bucket from `get_section("storage.s3")["media_bucket"]`; `ensure_bucket` before the first put.
- [ ] **Step 4: Run** the same command. Expected: OK.
- [ ] **Step 5: Commit** `feat(branding): keep the mail images in the object store`

### Task 2: API

**Files:**
- Modify: `Suspicious/Suspicious/api/views/settings.py`, `api/urls.py`
- Test: `Suspicious/Suspicious/api/tests/test_branding.py`

**Interfaces:**
- Consumes: Task 1.
- Produces: `GET /api/settings/branding/` → `{"images": [BrandingImage]}`; `PUT /api/settings/branding/<slot>/` (multipart, field `file`) → `BrandingImage`; `DELETE` same URL → `BrandingImage`. `BrandingImage`: `slot, label, help, image: str` (data URI of the upload, else of the shipped file, else `""`), `uploaded: bool, last_change: {"user", "at", "reset"} | null`. 400 `{"error"}`, 404 unknown slot, 503 `{"error"}` when the store fails.
- History: `SettingChange(key=f"branding.{slot}", new_value=<hash or null>, reset=...)`.

- [ ] **Step 1: Write the failing tests:** upload then GET shows `uploaded` and the user; DELETE returns to the default and records a reset; a refused file (400) and an unknown slot (404) change nothing; a user without the role gets 403 on all three; a failing store gives 503 and no history row; `file` missing gives 400.
- [ ] **Step 2: Run** `ww test backend --raw api.tests.test_branding`. Expected: 404 failures.
- [ ] **Step 3: Write the two views.** Check `upload.size` before reading it. Labels: "Company logo" (help: "Shown at the top of the mails Suspicious sends. Without one, the company name is written instead.") and "Suspicious logo" (help: "Shown only in the reply sent when a submission has no attached mail.").
- [ ] **Step 4: Run** `ww test backend --raw api settings`. Expected: OK.
- [ ] **Step 5: Commit** `feat(api): upload and reset the mail images`

### Task 3: Backend mails and the import of existing logos

**Files:**
- Create: `Suspicious/Suspicious/score_process/score_utils/send_mail/inline_images.py`, `settings/management/commands/import_logos.py`
- Modify: `send_mail/send_email_service.py`, `send_mail/utils.py` (`load_email_config`), `settings/config.py` (drop `email.logos` and `branding.assets` from `SCOPE_SECTIONS`), `deployment/Makefile` (after `seed_config --missing` in `up`, and in `seed-config`), `deployment/scripts/deploy.sh` (after `seed_config`), `suspicious/defaults.json`, `Suspicious/settings-sample.json`
- Test: `score_process` mail tests (new file `test_inline_images.py`), `settings/tests/test_import_logos.py`

**Interfaces:**
- Consumes: `data_uri`, `save_image`, `read_image`.
- Produces: `inline_images(html: str) -> tuple[str, list[MIMEImage]]`; command `import_logos`.

- [ ] **Step 1: Write the failing tests:**
  - `inline_images` replaces `src="data:image/png;base64,…"` and `svg+xml` by `cid:` ids, one attachment per distinct image, `Content-Disposition: inline`; broken base64 and `http` sources are left as they are
  - a mail built with an image is `multipart/alternative` of `text/plain` and `multipart/related` (html, image); without one it is as today
  - `load_email_config()["logos"]` is `{"company": uri, "company-png": uri}`, both `""` with no upload, whatever `email.logos` holds; the challenge mail gets its logo through the same function
  - a mail still sends when the store raises
  - `import_logos`: company from `company-png`, else `company-svg`, else `company`; `suspicious` from `acknowledge-badmail` only; data URI, raw base64 and SVG are all stored as PNG; an existing object is kept; a URL or path is named in the output and not fetched; a failing store warns and exits 0; a second run changes nothing
- [ ] **Step 2: Run** `ww test backend --raw score_process settings`. Expected: the new tests fail.
- [ ] **Step 3: Write the code.** The command reads the `email.logos` RuntimeConfig row, else `settings_get("email.logos")`, and the `logos` of an `email` row. SVG goes through `cairosvg.svg2png(bytestring=…, unsafe=False)` then `save_image`. Messages give names and reasons, never the image data.
- [ ] **Step 4: Run** `ww test backend --raw score_process settings connectors`. Expected: OK.
- [ ] **Step 5: Commit** `feat(mail): attach images to mails and import the old logos`

### Task 4: The feeder

**Files:**
- Modify: `email-feeder/classes/services/send_mail_service.py`, `minio_service.py`, `acknowledge_bad_mail_service.py`, `config_service.py` (pass `media_bucket`), `classes/models/configs/internals/minio.py` (`media_bucket: str = "suspicious-media"`), `internals/mail.py` (drop `logos`), `classes/templates/acknowledge_bad_mail.jinja2`, `main.py`, `email-feeder/config.json`
- Create: `email-feeder/classes/services/inline_images.py` (same function as Task 3), `classes/templates/suspicious.png` (same file as Task 1)
- Test: `email-feeder/tests/test_send_mail_service.py`, `tests/test_config_api.py`, new `tests/test_bad_mail_images.py`

**Interfaces:**
- Produces: `MinioService.read_bytes(bucket, object_name) -> bytes | None` (None on any error, logged); the ack service takes `image_loader: Callable[[str], str]` returning a data URI or `""` for a slot.

- [ ] **Step 1: Write the failing tests:** the sent message is `multipart/related` with the image attached once; with an upload the reply uses it; without one `company` is absent and `suspicious` is the shipped file; a failing store still sends; `media_bucket` comes through from the config API.
- [ ] **Step 2: Run** the feeder tests in the throwaway container. Expected: the new tests fail.
- [ ] **Step 3: Write the code.** Images are read at send time, so an upload needs no feeder restart. In the template the banner image loses `width="600"` and `width:100%`, keeps `max-width:100%;height:auto` and is centered, so a small image stays small and a 600 px banner looks as before.
- [ ] **Step 4: Run** all feeder tests. Expected: OK.
- [ ] **Step 5: Commit** `feat(feeder): read the mail images from the object store`

### Task 5: The Settings section

**Files:**
- Modify: `suspicious-ui/src/features/settings/api.ts`, `components/sections.tsx`, `pages/__tests__/SettingsPage.test.tsx`, `SettingsPage.a11y.test.tsx` (mocks and section list)
- Create: `components/BrandingPanel.tsx`, `components/__tests__/BrandingPanel.test.tsx`

**Interfaces:**
- Produces: `fetchBrandingImages()`, `uploadBrandingImage(slot, file: File)`, `resetBrandingImage(slot)`; section key and kind `branding` (group `integrations`, title "Branding", subtitle "Images in the mails Suspicious sends.").

- [ ] **Step 1: Write the failing tests:** both images with preview and help; choosing a file uploads it; a refused upload shows the server's message and keeps the old preview; a file over 1 MB is refused before sending; Reset is disabled without an upload; who changed it; load failure.
- [ ] **Step 2: Run** `ww test frontend --raw BrandingPanel`. Expected: module not found.
- [ ] **Step 3: Write the panel** on the pattern of `AnalysisOptionsPanel.tsx`: one card per image, preview with alt text, "Upload image" button over a file input (`accept="image/png,image/jpeg,image/gif,image/webp"`), Reset. An upload saves at once, so there is no unsaved state.
- [ ] **Step 4: Run** `ww test frontend --raw`, then lint and build in the toolchain container. Expected: all pass.
- [ ] **Step 5: Commit** `feat(ui): upload the mail images on the Settings page`

### Task 6: Docs and checks

**Files:**
- Modify: `CONFIG.md`, `CHANGELOG.md`, `docs/testing/browser-checks/README.md`
- Create: `docs/testing/browser-checks/branding-images.md`

- [ ] **Step 1: Write** the docs: where to upload, that `email.logos` is no longer read and was imported, that a logo given as a web address must be uploaded, and the browser check (upload each type, refused file, reset, preview in dark theme, a made-up test submission whose reply shows the images).
- [ ] **Step 2: Run** `ww test backend --raw suspicious settings api common connectors profiles score_process` (background). Expected: OK.
- [ ] **Step 3: Commit** `docs: mail images on the Settings page`
