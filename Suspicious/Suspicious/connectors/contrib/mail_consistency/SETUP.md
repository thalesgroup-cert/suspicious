## What it needs

Nothing outside Suspicious. The directory checks need the LDAP login to be configured.

## Get it

Nothing to install. It is part of the Suspicious image.

## Settings

- directory_check and internal_sender_check: compare names and company addresses with your LDAP directory.
- name_attributes, mail_attributes, active_filter: how your directory stores names, addresses and active accounts.
- internal_sender_exceptions: shared or service mailboxes to leave alone.
- attachment_check: compare what the text says about attachments with what is attached.

## Check it

Enable it, then submit a test mail. Reply in a thread from a look-alike domain: the case reports it.

It only records what it finds. It never changes the verdict.
