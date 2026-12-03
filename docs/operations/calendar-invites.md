# Calendar invitations

Calendar invitations are a common phishing carrier: the mail is almost empty and the payload sits in the invitation's own fields
(a fake meeting link in LOCATION, a login link in DESCRIPTION, an impersonated ORGANIZER), which no mail reader shows as body text.
Suspicious now reads them.

## What is read

The iCalendar is read wherever it travels: an inline `text/calendar` part (the usual invitation), an `application/ics` or
`text/calendar` attachment, or any attachment whose name ends in `.ics`. From it:

- **Links** in LOCATION, DESCRIPTION, URL, the alternative HTML description, comments and the conference extensions (Google Meet,
  Teams): they become observables of the mail and are analysed like any link in the mail.
- **Addresses** of the organizer and the attendees: they become mail addresses of the mail.
- **A readable text** of the invitation (subject, organizer, attendees, when, where, details) for the cases below.

## When the invitation is the whole mail

A mail whose only body is a calendar part used to read as **"Encrypted email"** with no text, so nothing was analysed and the AI
had nothing to read. It now reads as its invitation, and that text is also added to the mail's reported text for the analyzers.
A mail with a real body keeps it. A calendar part that holds nothing readable is still treated as before.

## Limits

- It reads text, it does not judge it: the links are analysed by the usual analyzers, and the ICS file itself still goes to the file
  analyzers if it is an attachment.
- 512 KB of an invitation are read, at most 50 links and 100 addresses.
- Only the feeder (mailbox) path, the web submission form and the mail parser read invitations. A `.msg` (Outlook) item is
  converted before reaching them.
- Calendar links that only exist in a *remote* ICS (a `Calendar-Invite` header URL) are not fetched.
