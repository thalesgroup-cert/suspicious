# Browser checks for the Claude browser extension

One file per frontend change, written when the change is built. Each file is a script of prompts for the Claude browser extension (or a person) to click through the real UI after the unit tests pass. Unit tests cannot see layout, focus, colour or a slow network. These checks can.

## Rules for writing a check file

1. **Start from a state.** Name the account (role), the data it needs, the URL path and the theme or window size. Say how to make the data if it is missing. Never put a password, token or real mail in the file; the person running the check supplies a throwaway test account.
2. **One prompt, one action, one visible result.** "Open Filters, set Type to MAIL. Expect: the count chip says `N match`, the URL does not change, the table shows only MAIL rows." Not "test the filters".
3. **Say what to look at.** Name the exact text, control or colour to read, and the network request to watch (method, path, query) when the point is what the page asks the server.
4. **Give a pass line and a fail line.** `PASS:` what a working page shows. `FAIL:` the specific wrong thing, so the extension can report it without guessing.
5. **Cover the edges the unit tests skip.** Empty state, one result, more than one page, a slow or failing request, a phone-width window, keyboard only, and the dark and high-contrast themes.
6. **Read-only unless the check says otherwise.** A prompt that changes data (challenge, delete, save) says so, names the record to use, and says how to undo it.
7. **Report format.** End every file with the same block: for each step, `step number, PASS or FAIL, what was seen`, then a screenshot name for each FAIL.

## File template

```
# <Feature>: browser check
Built in: <branch or commit>   Date: <YYYY-MM-DD>
Needs: <role>, <data>, <URL>, <window size / theme>

## Steps
1. <action>. Expect: <result>.
   PASS: ...   FAIL: ...
...

## Report
step | PASS/FAIL | seen | screenshot
```

## Checks written so far

- [Submissions server-side paging](submissions-paging.md)
- [Operations: analyzer health](operations-analyzer-health.md)
- [Connector setup guides](connector-setup-guides.md)
- [Saving a connector's settings](connector-config-save.md)
- [No analysis engine notice](no-engine-notice.md)
- [Campaign page](campaign-page.md)
- [Inside archives check](unpack-block.md)
- [Known in MISP check](misp-lookup-block.md)
- [New IOC extraction](ioc-extraction-new.md)
- [Found in this mail](ioc-findings-review.md)
- [YARA rules check](yara-block.md)
- [YARA rules page](yara-rules-page.md)
- [Analysis options](analysis-options.md)
- [Redo when a file is gone](redo-missing-file.md)
- [Mail images](branding-images.md)
- [Feeder mailboxes](feeder-mailboxes.md)
- [Outgoing mail](outgoing-mail.md)
- [Sign-in settings](sign-in-settings.md)
- [Read-only API key](read-only-api-key.md)
- [Storage page](storage-status.md)
