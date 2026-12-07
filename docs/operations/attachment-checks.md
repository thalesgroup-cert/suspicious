# Attachment checks

A built-in analysis connector, `attachment_checks`, with one analyzer, `Suspicious_Attachment_Checks`. Off by default. Nothing is run or extracted and nothing leaves the platform.

It reads the reported mail's raw message from the object store (the `.eml` object of its submission) and looks at each attachment: its name, its first bytes and, for a zip, the list of its entries (names and flags, never the content). A mail with nothing to report gets no report: a check this shallow cannot call an attachment clean.

## What it finds

| Finding | Level | Meaning |
|---|---|---|
| `double_extension` | suspicious | a program named like a document: `invoice.pdf.exe` |
| `executable_attachment` | suspicious | a program or script sent as such (`.exe`, `.scr`, `.js`, `.vbs`, `.ps1`, `.jar`, `.lnk`, `.hta` and the like) |
| `rtl_override`, `invisible_name`, `padded_name` | suspicious | a right-to-left control (U+202E), invisible characters, or a run of spaces in the name, all of which hide the real extension |
| `type_mismatch` | suspicious, or info | the bytes are not what the extension says: a program, a page, an archive or an Office file named `.pdf`, `.png`... (suspicious); a JPEG named `.png` (info) |
| `archive_with_executable` | suspicious | a zip that lists a program or script |
| `macro_in_macro_free_name` | suspicious | a `.docx`, `.xlsx` or `.pptx` that holds a macro project, which that format cannot |
| `pdf_launch` | suspicious | a PDF that can launch a program (`/Launch`) |
| `archive_unlisted`, `encrypted_archive`, `office_macros`, `pdf_active`, `carrier_attachment`, `declared_type` | info | a zip whose directory is over 2 MB (not opened), a protected zip, a macro project in a macro-enabled Office file, a PDF with JavaScript or an open action, an `.iso`, `.html`, `.svg`, `.one`, `.chm` attachment, a Content-Type that is not what the bytes are |

The report has one taxonomy per kind, with the number of attachments concerned; the analyzer's level is the worst of them. Its weight starts at 0.1 (tier 3): it informs the verdict without driving it, and can be changed in Settings > Analyzer scoring. The `notes` list of the report says each finding in a sentence, with the attachment's name written so that a right-to-left control is visible (`‮`).

## Limits

Up to 50 attachments of 25 MB each and a 40 MB message; a zip is read through its directory only (500 entries; a directory over 2 MB, or a zip64 one, is not parsed at all). Real types are read from signatures (program, PDF, zip, Office 97, RTF, images, ISO, shortcut, 7z, RAR, page, script), not from libmagic. Office files are not opened beyond the zip directory and PDF objects are not parsed: the PDF tokens are searched in the first megabyte.

Tested on 300 reported phishing mails (19 with an attachment) and 1,401 legitimate mails (5 with one): no suspicious finding on either; three info findings on the phishing mails and one on the legitimate ones. The corpora hold few attachment attacks, so the unit tests carry the rest.

## Enable

Settings > Connectors > `attachment_checks`. The role name (`Suspicious_Attachment_Checks`) can be left alone.
