# Pattern watch

Tell the SOC when a submission contains a pattern it cares about: a campaign name, an executive's name, a known
phrase, an invoice number format.

## How it works

1. An Admin or CERT member adds **watch rules** in Settings > Watch rules: a name, a pattern, whether the pattern is a
   regular expression, and which parts of a case to look in (subject, body, sender, URLs, attachment names; none
   selected means all of them). Matching is not case-sensitive. A keyword is matched as plain text, never as a regex.
   **Add condition** gives the rule up to ten patterns, each with its own regex box and parts to look in, and either
   **all conditions** or **any condition** has to match. There is no "not" and no nesting. The excerpt of a hit is the
   first condition's match (all), or that of the first condition that matches (any).
2. The **Pattern watch** connector (Settings > Connectors, off by default) checks every case when it is finalised.
3. A hit is stored on the case (rule, field, a short excerpt), shown as a "Watch: <rule>" chip in the investigations
   list and in a "Watch rules" section of the case, and mailed once to the connector's `recipients` (comma-separated).
   Without recipients hits are recorded but nobody is mailed; add recipients and the hits not yet mailed go out the next
   time that case is finalised.

A hit never changes the verdict, the score or who is notified about the verdict.

## Trying a rule and counting its hits

To check a rule before adding it, type a case number beside it and press **Test on case**. The answer says whether it
matches and where; nothing is saved or mailed. Only cases you may see can be tried.

The list shows how many cases each rule has hit and the date of the last one. A hit is counted when a case is
finalised with the connector on, so a new rule shows none until then.

## Limits

- The alert comes when the case is finalised, so it is as late as the analysis (usually minutes), not at submission.
- Only text is matched: the mail subject, body, sender, the URLs found, attachment file names. Not the content of
  attachments, and not images.
- Regex safety: a pattern is limited to 500 characters, a repeat nested inside a repeat (for example `(a+)+`) is
  refused when saved (each condition is checked the same way), and each text is cut at 100 000 characters. That check is only early feedback: every search also
  runs under a 0.5 second limit (the `regex` library), and a pattern that takes longer counts as no match and is
  logged as a warning, so a bad pattern cannot hold up a worker. Keep patterns simple anyway.
- Every rule change (added, switched on or off, removed) is written to the settings change history.
- A rule deleted later keeps its past hits on the cases, under the name it had.
