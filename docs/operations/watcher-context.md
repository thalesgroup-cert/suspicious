# Watcher as context

Watcher does not analyse a mail. It watches the outside: domains that imitate yours, the sites you have chosen to monitor, the domains you own. The `watcher_context` connector shows an analyst what Watcher knows about the domains in a case, **without saying what the verdict should be**.

It has one analyzer, `Watcher_Context_1_0`. Enable it in Settings > Connectors (off by default). It needs the `watcher` connector enabled and synced: it reads what that connector copies every 5 minutes, calls nothing, and keeps working while Watcher is down.

## What a report says

For each URL, domain, or sender address of a case, one report when Watcher mentions the domain (or its registered domain):

| Watcher knows it as | The report shows |
|---|---|
| A monitored site | its rating (1 Unknown, 2 Suspicious not harmful, 3 and 4 likely harmful, 5 and 6 Malicious) and, when set, the registrar, registration and expiry dates, IP, web status, takedown, legal and blocking requests, UDRP status |
| A legitimate domain | "listed as a legitimate domain" |
| A confirmed or suspected look-alike | its status, the source (dnstwist, certificate stream) and what it imitates |

A domain Watcher does not mention gets no report. **The level is always `info`: the report never votes and cannot change a verdict.** A site rated 5 appears here as context; whether it denies the link is decided by the deny list rules (see [Allow lists](allow-lists.md): ratings 3 to 6 deny, 1 and 2 do not).

## What is copied from Watcher

Besides the monitored and legitimate domains, the sync now keeps Watcher's `confirmed` and `suspected` detections (one request per status to `/api/dns_finder/threats_monitored/`), in the cache for an hour. `pending` detections are not copied: Watcher builds the whole list again for each page it serves and its certificate-stream detections can number in the tens of thousands. `false_positive` and `resolved` are deliberately not shown, and neither is a detection that Watcher 4 reports as already adopted as a legitimate domain (`legitimate: true`).

## Limits

- Fields such as the registration date are only as fresh as the last sync and as complete as Watcher's own checks; a site created through Watcher's API stays without them until Watcher's registry check has run.
- The domain match is exact on the host or its registered domain; a monitored subdomain does not match its parent.

## Watcher in the case: a tab, a preview and a button

When **both** the `watcher` and the `watcher_context` connectors are enabled and Watcher knows at least one domain of a submission, three things appear, in the Submissions drawer and in the Investigation drawer:

- a **Watcher (N)** tab: every domain of the case Watcher knows (the domains of its links, the domains found in the mail, and the sender's domain), where each appears (Link, Domain in the mail, Sender), and what Watcher says about it;
- a **Watcher** preview in the Overview tab: how many domains are known, the first three with their sentence, and a button that opens the tab;
- in the Submissions drawer's Analysis tab, an **About this domain** button in each URL group, for the domains of that group.

All read `GET /api/submissions/<id>/about-domains/`, which answers `domains` (links, tied to the URL groups) and `indicators` (every host, with its sources).

| Who | What is shown |
|---|---|
| The person who reported the mail (and anyone who can open the submission without analyst rights) | One plain sentence per fact: "Our security team has flagged this domain as suspicious", "...is keeping an eye on this domain", "This is one of our organisation's own domains", "This domain looks like one of ours. Our security monitoring has flagged it as a possible imitation." No rating, no registrar, no takedown or legal state, no name of the domain it imitates. |
| An analyst (CERT or Admin, or a CISO acting in their scope, not on their own submission: the same rule as the other analyst extras) | The same sentences, plus the details: Watcher's rating and its meaning, registrar, registration and expiry dates, IP, web status, takedown, legal and blocking requests, UDRP status, and for a look-alike its status, source and what it imitates. |

With either connector off, the endpoint answers `{"enabled": false}`: no tab, no preview, no button. A domain Watcher does not mention is left out; a case Watcher knows nothing about has no tab. Another reporter's submission answers 404 as usual.

## Confirmed look-alikes as evidence (`Watcher_Detection_1_0`)

A second analyzer in the same connector, **tier 2**, looks only at the look-alike detections Watcher has **confirmed** (never `suspected`). It starts in **recording mode**: the report is level `info` and its full report says what it would have said (`would_say: suspicious`, `counts: false`, the domain it imitates), so the SOC can review the reports on real mail first. Its summary never names the domain it imitates (a summary can reach a reporter).

Once you are satisfied, turn on the connector setting **`detection_counts`**: a confirmed detection then counts as `suspicious` at tier 2. It can never make a link Dangerous alone, but a trusted flag stops a tier-1 "clean" from making the link Safe (without it, a link to a confirmed imitation of your domain finishes Safe if reputation services have not heard of it). Sender domains are checked too. Statuses `false_positive`, `resolved`, `pending`, and (Watcher 4) already-adopted legitimate domains are never used.

## In the downloadable case report (HTML and Markdown)

Both formats of the case report (`GET /api/cases/<id>/report/` and `report.md`) carry what the connectors add:

- a **Watcher** section, when both Watcher connectors are on and Watcher knows a domain of the case: each domain, where it appears, and what Watcher says. The same split as the Watcher tab: a reporter who downloads the report gets the sentences; an analyst also gets the details (rating, registrar, dates, takedown, UDRP, what a look-alike imitates);
- in each flagged indicator's block, small tables and a line in the key findings for the built-in connectors that reported on it: **Address checks** (`url_evidence`: the points and the reason for each), **Look-alike of our domains** and **Domain age** (`domain_intel`), and **Watcher detection** (status, source, whether it counts in the verdict; the imitated domain for analysts only).

Both formats use the same data and the same escaping rules: in Markdown every outside value is escaped or in a code span, in HTML it is autoescaped.
