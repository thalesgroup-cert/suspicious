# Outgoing mail: browser check
Built in: `feat/outgoing-mail`   Date: 2026-12-26
Needs: an Admin account with an e-mail address, and a CERT account without Admin; `/settings/outgoing_mail`; 1280 px window. Network panel open, filter on `outgoing-mail`. A throwaway test mail server whose inbox you can read. Changes data: note the current values first and put them back.

## Steps
1. As Admin, open Settings, section "Outgoing mail". Expect: Mail server, Sender and texts, Subject lines, Links and Social pages cards showing current values; the password field empty; Save disabled.
2. Set the test server and press "Send a test mail to me". Expect: `POST .../test/` 200, "Sent to <your address>.", and the mail in the test inbox.
3. Set a wrong port, test again. Expect: "The server could not be reached. ..." with no server output.
4. Change the server name. Expect: "Enter the password again to use another server or login." Save without it: a reason, nothing saved.
5. Switch STARTTLS off with a login set. Expect: "Without STARTTLS the password is sent in clear."
6. Change the team name, Save. Expect: "Saved.", Save disabled. Reload: still there, password field still empty.
7. In "Analysis finished", type `{result}`. Save. Expect: a reason naming what can be used.
8. Put `javascript:alert(1)` in "Submissions page". Save. Expect: refused.
9. Edit a field and leave the section. Expect: "Discard unsaved changes?".
10. Submit a made-up test mail and open the mails in the test inbox. Expect: the new team name, the links and subject lines you set.
11. Keyboard only reaches every field and both buttons. Dark and high-contrast themes, then 390 px: no sideways scroll.
12. As the CERT account: no "Outgoing mail" section; a direct `GET /api/settings/outgoing-mail/` answers 403.

## Report
step | PASS/FAIL | seen | screenshot
