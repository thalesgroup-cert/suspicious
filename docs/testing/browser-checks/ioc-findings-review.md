# Found in this mail: browser check
Built in: feat/ioc-findings-review   Date: 2026-12-26
Needs: a CERT account, a CISO account, one mail submitted after `ioc.extractor` was set to `record`, the Investigation
page, desktop width and then a phone width, light and dark.

Make the data: as CERT, Settings, set **Indicator extractor** to `record`. Submit a made-up mail whose text holds
`http://login.example.com/x`, `CVE-2026-12345` and, inside another link, a 32-character hex string.

## Steps
1. As CERT, open the case. Expect: a **Found in this mail** section at the end of the page, with `0 of N judged`.
   PASS: **For analysis** open (at most 20 values, then **Show all N**), **Recorded only (n)** and **Rejected (n)** folded.
   FAIL: no section, or a folded group shown open.
2. Read the values. Expect: plain monospace text. PASS: none is clickable. FAIL: any value is a link.
3. Press **Real** on one value. Expect: the button is filled, the count goes up by one, `PUT .../findings/<id>/` is 200.
4. Press **Real** again on the same value. Expect: the fill goes and the count goes down.
5. Press **Not real**, reload the page. Expect: the mark is still there.
6. Open **Rejected**, mark one. Expect: the same behavior, and the section stays usable.
7. Using only the keyboard, mark a value, then press Enter again. Expect: the mark is set, then cleared.
   FAIL: the focus is lost after the first press.
8. Phone width, then dark theme. Expect: no sideways scrolling; buttons under the value on a phone.
9. As CISO, open the same case. Expect: the values and the marks, no buttons.
10. Open a case whose mail arrived while the setting was `old`. Expect: no **Found in this mail** section.

Undo: set **Indicator extractor** back to its previous value.

## Report
step | PASS/FAIL | seen | screenshot
