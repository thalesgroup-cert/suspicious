# QR codes in a mail

QR phishing ("quishing") hides the link in a picture, so a link scanner sees nothing. Many of these codes are never an image
attachment at all: they are drawn with table cells or block characters, or sit in an inline image. They only exist in the
**rendered** mail, so Suspicious scans the preview image it already makes.

## How it works

1. The mail renderer draws the mail to a PNG, as before.
2. The PNG is sent to the renderer's `/scan` route. It runs inside the renderer container (no network, same seccomp profile),
   decodes QR, Micro QR and rMQR codes with `zxing-cpp`, and answers with the decoded text. Limits: 16 MB, 24 million
   pixels, 10 codes, 2,000 characters each, one scan at a time. It never fetches anything.
3. Each decoded web address becomes a URL artifact of the mail, tagged "QR code in the mail", and is analysed like any link in
   the mail (reputation, screenshot, derived observables).
4. The case shows a "QR code in the mail" section with the decoded text (a web address, a phone number, a Wi-Fi setup, plain
   text), as text, never as a link.

## Upgrading

The renderer image changes (it gains `zxing-cpp` and Pillow): rebuild or pull `suspicious-mail-renderer` with the backend. A
backend that talks to an older renderer simply finds no codes (the `/scan` route answers 404).

## Limits

- A QR served as a **remote** image is not in the preview, because the renderer never loads remote content, so it is not
  found here. Fetching it would be an outbound call from the platform; it is deliberately not done.
- Only mails read after the upgrade, and only when the preview rendered at ingestion. A preview rendered later by the retry
  sweeper is not scanned, and the case has already been analysed by then.
- QR codes inside attachments (a PDF or an image file) are the job of the Cortex `QrDecode` analyzer, as before.
- Text in images (OCR) is not read yet.
- A decoded payload that is not a web address (a phone number, a Wi-Fi setup) is shown but not analysed.
