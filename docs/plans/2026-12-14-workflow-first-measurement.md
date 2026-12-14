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
