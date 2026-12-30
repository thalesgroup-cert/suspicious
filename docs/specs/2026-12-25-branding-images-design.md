# Mail images from the object store

## Intent

Part 3 of "set up everything in the web UI". CERT and Admin users upload the
mail images on the Settings page. The images live in the object store, not as
base64 text in a settings file, and travel inside each mail as inline
attachments.

## What is wrong today

- Logos are base64 strings in `email.logos`, pasted into the mail HTML as
  `data:` images, which many mail clients block.
- The names do not match. The backend reads `company-svg`, `company-png`,
  `suspicious`, `final`; the sample file has `company`, `acknowledge`, `final`,
  `challenge`, `modif`. A company logo set as the sample shows never appears.
- `branding.assets` in the sample is read by nothing.

## Approaches

1. **Upload to the object store, attach to each mail (picked).** Works without
   the recipient reaching the platform; the feeder already has storage access.
2. Link to the image from the mail. Smaller mails, but the platform must be
   reachable by every recipient, and clients block remote images.
3. Keep the upload in the database. Simpler, but not the bucket that was asked
   for.

## The two images

| Image | Where it shows (as today) | Without an upload |
|---|---|---|
| Company logo | header of the acknowledgement, final, review and challenge mails, and of the feeder's reply | the company name as text |
| Suspicious logo | the feeder's "bad submission" reply only | the shipped Suspicious logo, small |

No mail changes its layout. Adding the Suspicious logo to the backend mails
would be a separate change.

## Behavior

- **Upload** on a new "Branding" section of the Settings page: PNG, JPEG, GIF or
  WebP, at most 1 MB. The server decodes it and stores it as a PNG no larger
  than 600 by 400 pixels, so a file that is not an image is refused, metadata is
  dropped, and every mail client can show it. An animated GIF becomes a still.
  SVG is not accepted.
- **Storage:** `branding/company.png` and `branding/suspicious.png` in the media
  bucket (`storage.s3.media_bucket`). **Reset** deletes the object. The page
  previews the current image and records who changed it, in the same history
  table as the analysis options.
- **Sending:** every `data:` image in a mail's HTML is turned into an inline
  attachment (`cid:`) as the mail is built. This covers the logos and the social
  icons with no template change, in the backend and in the feeder.
- **A storage failure never stops a mail.** It goes out without the image, and a
  warning is logged.
- **Existing logos** are moved over once by a command that `make up` and
  `make deploy` run. It accepts both sets of names, converts SVG to PNG, never
  overwrites an uploaded image, and does nothing when there is nothing to move.
  A logo given as a web address or file path is not fetched; the command names
  it so it can be uploaded by hand.
- After that, `email.logos` is ignored. It leaves the sample files and the
  feeder configuration, together with `branding.assets`.
- **Access:** `IsAdminOrCERT`.

## Not in this part

Text branding (company name, contact address, footer), links and SMTP settings
(part 4), the logo of the web interface itself, avatars, report screenshots.

## Parts

Backend image store and API; inline attachment in both mail senders; the feeder
reads the two objects; the import command; the Settings section; docs and a
browser check.

## Left to the builder

Cache lifetime for the image read, field layout, the pixel size of the shipped
default.
