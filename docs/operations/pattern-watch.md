# Pattern watch

Tell the SOC when a submission contains a pattern it cares about: a campaign name, an executive's name, a known
phrase, an invoice number format.

## How it works

1. An Admin or CERT member adds **watch rules** in Settings > Watch rules: a name, a pattern, whether the pattern is a
   regular expression, and which parts of a case to look in (subject, body, sender, URLs, attachment names; none
   selected means all of them). Matching is not case-sensitive. A keyword is matched as plain text, never as a regex.
2. The **Pattern watch** connector (Settings > Connectors, off by default) checks every case when it is finalised.
3. A hit is stored on the case (rule, field, a short excerpt), shown as a "Watch: <rule>" chip in the investigations
   list and in a "Watch rules" section of the case, and mailed once to the connector's `recipients` (comma-separated).
   Without recipients hits are recorded but nobody is mailed; add recipients and the hits not yet mailed go out the next
   time that case is finalised.

A hit never changes the verdict, the score or who is notified about the verdict.

## Limits

- The alert comes when the case is finalised, so it is as late as the analysis (usually minutes), not at submission.
- Only text is matched: the mail subject, body, sender, the URLs found, attachment file names. Not the content of
  attachments, and not images.
- Regex safety: a pattern is limited to 500 characters, a repeat nested inside a repeat (for example `(a+)+`) is
  refused when saved, and each text is cut at 100 000 characters. That check is only early feedback: every search also
  runs under a 0.5 second limit (the `regex` library), and a pattern that takes longer counts as no match and is
  logged as a warning, so a bad pattern cannot hold up a worker. Keep patterns simple anyway.
- Every rule change (added, switched on or off, removed) is written to the settings change history.
- A rule deleted later keeps its past hits on the cases, under the name it had.
