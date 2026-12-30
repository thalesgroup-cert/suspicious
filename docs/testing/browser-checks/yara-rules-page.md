# YARA rules page: browser check
Built in: `feat/yara-web-rules`   Date: 2026-12-25
Needs: an account with `manage_workflows` and analyst access to a finished mail case whose mail holds the made-up word `zebra-marker`. Changes data: creates, changes and deletes one rule named `browser check`.

## Steps
1. Open Workflows and select "YARA rules". Expect: the page with a "New rule" button.
2. New rule, name `browser check`, keep the template, replace `text to look for` with `zebra-marker`. Enter the case number and Try. Expect: "matches" with the part it matched in; no mail text shown.
3. Delete the closing brace and Save. Expect: the reason it does not compile, without "line 0"; the dialog keeps your text.
4. Restore the brace and Save. Expect: the rule in the list, on, with your name and a UTC time.
5. Turn it off with its switch. Expect: it stays off after a reload.
6. Edit it. Expect: a history of two entries; "Use this text" restores an earlier text in the editor.
7. Delete it. Expect: a confirmation first, then it leaves the list.
8. Narrow the window to a phone width. Expect: nothing is cut off or unreachable.

## Report
step | PASS/FAIL | seen | screenshot
