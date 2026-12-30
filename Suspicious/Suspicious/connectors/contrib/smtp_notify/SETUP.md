## What it needs

An SMTP server. It sends the reporter an acknowledgement and then the verdict.

## Get it

Use your organisation's mail relay. For testing, the development extras file has a fake one, `greenmail`: server `greenmail`, port 3025, tls off.

## Settings

Nothing to fill in here. It uses the platform's mail settings, `email.smtp` and `email.content`:

- server and port of the relay.
- username and password, if the relay asks for them.
- tls on unless the relay cannot.

## Check it

Press Test connection. It only checks that the server answers, not the password or TLS, so then submit a mail from a mailbox you read. `server not configured` means `email.smtp.server` is empty. This connector is on by default.
