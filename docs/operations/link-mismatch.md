# Links that go elsewhere

Phishing mails often show a trusted address and link to another one: the text says `www.bank.example/login`, the link
opens `evil.test`. Suspicious now records these when it reads a mail and shows them in the case.

## What is reported

A link is reported when **its visible text looks like a web address** and the site it names is not the site it goes to.
Sites are compared by registered domain, so `corp.example` and `mail.corp.example` match, `alice.github.io` and
`bob.github.io` do not (shared hosts count as different sites).

Not reported: ordinary link text ("Click here", "Reset your password"), `mailto:`, `tel:`, `javascript:` and `#` links.

Links rewritten by a mail security gateway all point at the gateway, so they are decoded first and the original address
is compared. Decoded: Microsoft Safe Links, Proofpoint URL Defense v2 and v3, Cisco Secure Web and Barracuda. Mimecast
links are recognised but not decoded. A rewritten link that cannot be decoded is skipped, never reported.

## Where it shows

The case drawer has a "Links that go elsewhere" section: what the link shows and where it goes, as text, never as a link
you can click. The API has them as `case_infos.link_mismatches` on the investigation detail.

## What it does not do

- **It does not change the score or the verdict.** The first release only shows the finding, so false positives can be
  measured on real cases before it is allowed to count.
- Marketing mail often shows the brand and links to a tracking domain; those are reported too. Expect noise from
  newsletters until the rule has been tuned on real data.
- Only `<a>` links in the HTML part, the first 100 per mail. Mails read before this release have no record; there is no
  backfill. Mails without an HTML part have no link text to compare.
- A gateway that is not in the list above is not recognised as one, so its rewritten links look like mismatches.
