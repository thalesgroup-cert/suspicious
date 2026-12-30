# Feeder mailboxes: browser check
Built in: `feat/feeder-mailboxes`   Date: 2026-12-26
Needs: an Admin account and a CERT account without Admin; `/settings/email_feeder`; 1280 px window. Network panel open, filter on `mailboxes`. A throwaway IMAP test mailbox with no real mail. Changes data: delete the mailboxes you add.

## Steps
1. As Admin, open Settings, section "Email feeder". Expect: the status card, a "Mailboxes" card and an "Options" card. With no mailbox: "No mailbox yet: no mail is being collected." (on an install whose feeder reads its own `config.json`: a warning that adding one replaces them)
2. Press "Add mailbox". Expect: a dialog; Save and Test disabled until name, server, login and password are filled.
3. Fill in the test mailbox and press Test. Expect: `POST .../mailboxes/test/` 200, "The mailbox answers." Change the password to a wrong one, Test again. Expect: a sentence naming what failed, never the password.
4. Set Encryption to None. Expect: "Without encryption the password is sent in clear." and the certificate fields gone.
5. Save. Expect: the mailbox listed with server, port and folder. Within a minute, reload: "Last check: OK, ...".
6. Press Edit. Expect: the password field empty, "Leave empty to keep the saved one". Change the server: "Enter the password again to change the server.", Save disabled. Cancel.
7. Edit, change the folder, then press the browser's Back button with the dialog open. Expect: "Discard unsaved changes?".
8. Switch the mailbox off. Expect: `PATCH` 200, "Not read.". Switch it back on.
9. Options: set "Check interval (seconds)" to 3. Expect: a reason and no save. Set 30, Save, then Reset.
10. Press "Delete <name>". Expect: a confirmation; only "Delete" removes it.
11. Keyboard only: reach Add, Edit, Delete and the dialog's buttons with Tab; Escape closes the dialog. Then dark and high-contrast themes, and 390 px: no sideways scroll, no cut-off text.
12. Sign in as the CERT account. Expect: the status card and its switch work; no "Mailboxes" or "Options" card; no request to `mailboxes` or `feeder-options`; a direct `GET /api/settings/mailboxes/` answers 403.

## Report
step | PASS/FAIL | seen | screenshot
