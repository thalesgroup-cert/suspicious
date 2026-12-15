# Analysis workflows: first measurement (2026-12-14)

The shipped starter mail workflow, `base` layer only, on three public sets of mail files. Code: branch
`feat/analysis-workflows` at `7f65d629`. No point or threshold was changed after reading these numbers.

**Do not compare the sets as if they were one sample.** They were collected by different people, in different ways and
at different times. Each label covers a whole set; no mail was reviewed one by one. A difference between sets can come
from the collection, not from the mails being harmful or not.

## Sets

| Set | Label used | Mails | Source |
|---|---|---|---|
| phishing_pot | Dangerous | 300 | <https://github.com/rf-peixoto/phishing_pot> by rf-peixoto (<https://www.linkedin.com/in/rf-peixoto>), CC BY-NC 4.0, lab test only |
| untroubled.org spam, 2025 | Unwanted | 10,830 | <https://www.untroubled.org/spam/2025.7z>; real spam, some of it phishing |
| lore.kernel.org `workflows` list, last 400 messages | Safe | 400 | <https://lore.kernel.org/workflows/>; public technical discussion |

No mail of these sets is in the repository.

## Setup

`manage.py workflow_compare --layers base` in a throwaway test container with no network, the code and the mail folders
read-only, an in-memory database and the development `settings.json`. The run took about 5 minutes.

- `scoring.trusted_authserv_ids` is empty. An authentication failure counts 2 points as unverified, never 3 or 6.
- One company domain, the fictional example one. No look-alike of a company domain fired, and this says nothing about
  a real company.
- No Watcher brand, and empty deny and allow lists.
- Mail files never prove a sender, so **no mail can be Safe**, the legitimate set included.
- No stored analyzer reports: the reputation check is skipped.
- All 400 kernel list mails have a `List-Id` header. The workflow treats them as machine mail and does not look for
  `fake_history`, `self_reply` or the attachment-text facts in them. Their zeros in the table below are not a
  false-positive measurement.

## Verdicts

No mail failed to be read, and no check failed.

| Set | Safe | Inconclusive | Suspicious | Dangerous |
|---|---|---|---|---|
| phishing_pot (Dangerous), 300 | 0 | 228 (76.0%) | 62 (20.7%) | 10 (3.3%) |
| untroubled 2025 (Unwanted), 10,830 | 0 | 8,333 (76.9%) | 2,444 (22.6%) | 53 (0.5%) |
| kernel list (Safe), 400 | 0 | 318 (79.5%) | 82 (20.5%) | 0 |

95% intervals: Dangerous called Safe 0/300 (0.0% to 1.3%); Safe called Dangerous 0/400 (0.0% to 1.0%); Inconclusive
70.9% to 80.5%, 76.1% to 77.7% and 75.3% to 83.2% in the order of the table. The 0 Dangerous called Safe is by
construction: no mail file can be Safe.

| Deciding rule | phishing_pot | untroubled | kernel list |
|---|---|---|---|
| `nothing-found` | 228 | 8,277 | 318 |
| `points-suspicious` | 62 | 2,444 | 82 |
| `points-dangerous` | 10 | 53 | 0 |
| `not-checked` | 0 | 56 | 0 |

The 56 `not-checked` mails have no `From` address that could be read, so the required domain check had no data.

## Facts, in how many mails

| Fact | phishing_pot | untroubled | kernel list |
|---|---|---|---|
| `address_in_url` | 7 | 1,940 | 82 |
| `attachment_kind_differs` | 0 | 1 | 0 |
| `attachment_missing` | 0 | 27 | 0 |
| `auth_fail_unverified` | 60 | 24 | 9 |
| `brand_on_other_host` | 0 | 4 | 0 |
| `carrier_attachment` | 0 | 5 | 0 |
| `date_skew` | 11 | 73 | 0 |
| `dynamic_dns` | 0 | 14 | 0 |
| `fake_history` | 3 | 1,136 | 0 |
| `fake_thread` | 6 | 508 | 2 |
| `free_hosting` | 63 | 1,252 | 8 |
| `inner_address_in_url` | 1 | 78 | 0 |
| `inner_free_hosting` | 4 | 52 | 0 |
| `invisible_text` | 2 | 74 | 0 |
| `ip_host` | 20 | 6 | 0 |
| `ip_host_disguised` | 4 | 0 | 0 |
| `mixed_alphabets` | 1 | 16 | 0 |
| `no_message_id` | 0 | 450 | 0 |
| `received_out_of_order` | 0 | 10 | 0 |
| `reply_to_differs` | 62 | 2,182 | 9 |
| `reply_to_lookalike` | 0 | 3 | 0 |
| `type_mismatch` | 3 | 0 | 0 |
| `userinfo_domain` | 11 | 30 | 0 |

## What to read in this

- The base checks alone do not separate these sets. Suspicious or Dangerous: 24% of phishing_pot, 23% of the spam, 21%
  of the legitimate list.
- All 82 false Suspicious on the kernel list carry `address_in_url`: 6 points, which is the Suspicious threshold on its
  own. In 64 of them every link with that fact points to `lore.kernel.org` itself, whose message links hold an id that
  has the shape of an address.
- Three phishing mails in four stay under 6 points. Of those 228, 100 carry at least one fact and 128 none.

Next measurement: past cases with an analyst verdict (`workflow_compare --cases`), which also reads the stored
reputation reports, with a trusted server and the real company domains configured.

## After part 1b

The same three sets and the same setup, run again on branch `feat/analysis-workflows-part1b` with the
checks `base.origin`, `base.link_text`, `base.content`, `base.wording`, shortened links and `base.seen_before`.
phishing_pot is by rf-peixoto, CC BY-NC 4.0 (links above).

**These are not blind numbers.** A first run of part 1b (at `3a84eb3f`) had 18, 287 and 2 mails Dangerous; the 2 were in
the legitimate set, with wording addressed to an AI in the text a reader sees. **After seeing those numbers** it was
decided that this wording keeps 10 points only when hidden, and counts 2 (`ai_directed_visible`) when visible. In the
same change: Outlook conditional comments are no hidden text, text written without spaces is counted by character, a
shared host shown alone is a shown address, and "confirm your email by clicking" asks for credentials.

A later review, not the numbers, found two ways around the content checks: text in the raw HTML could pass for the start
of a conditional comment and take hidden text out of the count, and wording for an AI in the unread plain part of an HTML
mail counted as visible. Both were closed. A further review found two false positives of that fix, template markers
counted as hidden text and line wrapping read as unseen wording. The numbers below were run with all of these fixed
(`fix(workflows): ignore template markers and line wrapping`), and nothing was changed after reading them.

The text above, "Next measurement" included, describes the first run. Past cases are still not measured: the
development database runs older code, so that comparison waits for compare mode on the development stack.

### Verdicts, before and after

No mail is Safe in either run. No mail failed to be read.

| Set | Run | Inconclusive | Suspicious | Dangerous |
|---|---|---|---|---|
| phishing_pot (Dangerous), 300 | before | 228 (76.0%) | 62 (20.7%) | 10 (3.3%) |
| | after | 183 (61.0%) | 99 (33.0%) | 18 (6.0%) |
| untroubled 2025 (Unwanted), 10,830 | before | 8,333 (76.9%) | 2,444 (22.6%) | 53 (0.5%) |
| | after | 6,873 (63.5%) | 3,673 (33.9%) | 284 (2.6%) |
| kernel list (Safe), 400 | before | 318 (79.5%) | 82 (20.5%) | 0 |
| | after | 318 (79.5%) | 82 (20.5%) | 0 |

95% intervals after: Dangerous called Safe 0/300 (0.0% to 1.3%), by construction; Safe called Dangerous 0/400 (0.0% to
1.0%); Inconclusive 55.4% to 66.3%, 62.6% to 64.4% and 75.3% to 83.2% in the order of the table.

| Deciding rule | phishing_pot | untroubled | kernel list |
|---|---|---|---|
| `nothing-found` | 180 | 6,779 | 318 |
| `points-suspicious` | 99 | 3,673 | 82 |
| `points-dangerous` | 18 | 284 | 0 |
| `not-checked` | 3 | 94 | 0 |

The only failed steps are `base.origin` answering "From could not be read": 8 mails of phishing_pot and 118 of the
spam. The check is required, so a mail where it fails and that reaches no threshold is `not-checked`. The `not-checked`
row is a total, not an addition: the first run already had 56 such spam mails, so the 94 are not all new (phishing_pot
had none, and has 3).

### New facts, in how many mails

| Fact | Points | phishing_pot (300) | untroubled (10,830) | kernel list (400) |
|---|---|---|---|---|
| `hidden_text` | 2 | 113 | 3,497 | 0 |
| `plain_html_differ` | 3 | 12 | 1,956 | 0 |
| `shown_address_differs` | 6 | 13 | 706 | 0 |
| `urgent` | 2 | 37 | 634 | 19 |
| `image_only` | 4 | 8 | 230 | 0 |
| `asks_payment` | 3 | 4 | 218 | 0 |
| `invisible_characters` | 3 | 12 | 198 | 0 |
| `asks_credentials` | 3 | 7 | 99 | 0 |
| `shortened_link` | 3 | 34 | 46 | 0 |
| `active_content` | 6 | 5 | 29 | 0 |
| `ai_directed_visible` | 2 | 0 | 2 | 2 |
| `ai_directed_text` | 10 | 0 | 0 | 0 |
| `data_link` | 10 | 0 | 1 | 0 |
| `form` | 6 | 3 | 0 | 0 |
| `password_form` | 12 | 0 | 0 | 0 |
| `unicode_tags` | 6 | 0 | 0 | 0 |
| `company_spoofed` | 9 | 0 | 0 | 0 |
| `company_reply_elsewhere` | 4 | 0 | 0 | 0 |
| `qr_code` | 3 | not read | not read | not read |

The counts of the earlier facts are the same as in the first run. `base.seen_before` gives no fact and is skipped on
mail files.

### What to read in this

- Suspicious or Dangerous went from 24% to 39% of phishing_pot, from 23% to 37% of the spam and stayed at 21% of the
  kernel list. Most of phishing_pot (61%) still stays under 6 points.
- The two kernel list mails that were Dangerous in the first run of part 1b are Suspicious: `address_in_url` (6) and
  `ai_directed_visible` (2). No mail of any set carries `ai_directed_text`, so these sets say nothing about hidden
  wording addressed to an AI.
- `urgent` fires on the legitimate list (19 of 400, 4.8%) about as often as on the spam (5.9%). On its own it is 2
  points and reaches no threshold.
- `hidden_text` is frequent in both unwanted sets. These sets do not show how often ordinary newsletters and business
  mail have it.

### What these sets cannot show

- There is no recent business HTML mail. The zeros of the HTML facts on the kernel list, a technical mailing list, are
  not a false-positive measurement.
- No trusted gateway is configured, so `company_spoofed` cannot fire and `base.origin` never answers `company`.
- Mail files never prove a sender, carry no QR reading, have no earlier cases and no stored analyzer reports.
