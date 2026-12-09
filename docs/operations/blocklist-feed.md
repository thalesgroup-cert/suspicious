# Blocklist feed

An authenticated endpoint that hands the indicators of confirmed phishing to the tools that can block them (proxy, DNS
resolver, firewall, EDR), so that a Dangerous verdict ends in a block and not only in a notification.

```
GET /api/blocklist/<kind>/        kind: domains | urls | ips | hashes
    ?days=30                      cases of the last N days (1 to 90)
    &limit=50000                  at most N indicators (up to 200000)
    &fmt=text|json                text (default): one indicator per line, nothing else
Authorization: Token <token>      the token of a BlocklistReader service account (or an Admin or CERT account)
```

`ETag` and `If-None-Match` are honoured: a poller that sends them gets `304 Not Modified` until the list changes. The answer is
cached for 60 seconds. Create the token for a dedicated service account, not for a person:

```bash
docker compose exec suspicious python manage.py create_service_token blocklist
```

It makes the user `svc-blocklist` in the `BlocklistReader` group, which holds the `read_blocklist` permission and nothing else, so a leaked feed token can read the feed and cannot change settings. The API also keeps such a token to the feed: any other endpoint a signed-in user can read (the statistics, the home summary, submissions, the profile) answers it `403 This token reads the blocklist feed only.` The rule follows the account, not the group name: an account that is in `BlocklistReader` and also holds a real role (an Admin, say) is not restricted. A token that belongs to an Admin or CERT account keeps working, but it carries far more than the feed needs; replace it.

## What is listed

An indicator is listed only when **all** of these hold:

1. It is **itself** judged malicious (its own verdict), not merely present in a dangerous mail. A legitimate site linked from a
   phishing mail is never listed.
2. It belongs to a case **created in the last `days` days that is still judged Dangerous**. An analyst who corrects a case to
   Safe (or a reporter's challenge that ends Safe) removes its indicators at the next poll, and an old indicator ages out.
3. It is not protected: your own domains and their subdomains (Watcher legit domains and own domains), allow-listed domains, IPs
   and file hashes (with the subdomains of an entry that opted in, once that is merged), campaign (phishing simulation) domains,
   public suffixes and shared hosts (`co.uk`, `github.io`), private, loopback, link-local and documentation addresses, single-label
   names. A URL is dropped when its host is protected.

The domain **deny list** (an administrator's own decision) is also listed, whatever its age. A value that contains a space, a
control character or is over 2,048 characters is dropped, so one entry can never split or forge a line of the feed.

## Using it

- **Plain list (EDL style):** point the device at `.../api/blocklist/domains/?fmt=text` with the token in the `Authorization`
  header. Devices that cannot send a header (some firewalls) need a small proxy in front that adds it.
- **JSON** returns `{"kind", "days", "count", "generated_at", "items": [...]}`.
- Poll every few minutes; the answer is cheap with `If-None-Match`.

## Limits

- It blocks what Suspicious judged malicious, and a verdict can be wrong. The window and the exclusions limit the harm; keep a
  review process on what your tools block (the audit line below names who fetched what).
- The default window is 30 days. Shorten it (`days=7`) for a firewall where each entry is costly.
- Only the indicators Suspicious stores per observable: the sender address and display name are not listed.
- There is no push to a device and no expiry per entry; the window is the expiry.
- Each request writes one log line with the account, the kind and the count.
