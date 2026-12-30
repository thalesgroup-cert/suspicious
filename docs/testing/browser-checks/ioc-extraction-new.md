# New IOC extraction: browser check
Built in: `feat/ioc-sightings`   Date: 2026-12-25
Needs: an account that can submit mails and open Submissions; `ioc.extractor` set to `new` (operator); Cortex or another analysis engine enabled; desktop window.

Make the test mail: save this as `ioc-test.eml` (made up, nothing real).

```
From: "Account Team" <alerts@example.org>
To: someone@example.net
Subject: ioc extraction test
Content-Type: text/plain; charset=utf-8

Confirm at hxxps://login.example.com/verify today.
Or pay at http://1.1.1.1/pay
Logo: https://cdn.example.com/i/9e107d9d372bb6826bd81d3542a419d6/logo.png
Build 16.0.5.2, contact 10.0.0.1 internally.
```

## Steps
1. Open `/submit`, upload `ioc-test.eml` as a mail and send it. Expect: an accepted message with a submission.
   PASS: it appears on `/submissions` within a minute.   FAIL: an error, or nothing appears.
2. Open the submission, Analysis tab, "URLs" section. Expect: `https://login.example.com/verify` (written `hxxps://` in the mail), `http://1.1.1.1/pay` and the `cdn.example.com` logo link.
   PASS: all three.   FAIL: the defanged link or the link to the IP address is missing.
3. In the analyzer reports of the same tab, read what was analyzed. Expect: the sender's domain `example.org` and address `alerts@example.org`; the IP `1.1.1.1`.
   PASS: the sender is analyzed.   FAIL: no sender domain or address.
4. Look for hash, private-address and version reports. Expect: nothing for `9e107d9d372bb6826bd81d3542a419d6`, `10.0.0.1` or `16.0.5.2`.
   PASS: none of the three.   FAIL: any of them analyzed.
5. Submit a mail saved in HTML whose only content is `<img src="https://pixel.example.com/o.gif">`. Expect: no `pixel.example.com` link or report on the case.
   PASS: not listed.   FAIL: the image address is analyzed.
6. Submit one real-world shaped test of your own (an attached HTML file with a link). Expect: the link from the attachment is in the URLs section.
   PASS / FAIL.

Operator, to see what was recorded for the mail (values stay on the server):
`docker exec -w /app/Suspicious suspicious python manage.py shell -c "from ioc_extract.models import Sighting as S; [print(s.indicator.kind, s.place, s.decision, s.reason) for s in S.objects.order_by('-id')[:30]]"`

To go back: set `ioc.extractor` to `old`.

## Report
step | PASS/FAIL | seen | screenshot
