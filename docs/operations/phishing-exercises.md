# Phishing exercises

A phishing exercise (an authorised simulation run by the company) is reported by users like a real phish. Suspicious
tags those cases so the KPIs can show them apart from real threats.

## How a case gets the tag

- **Automatically**, when the case is scored: the case is an exercise if it refers to a domain of the campaign list
  (Settings > Campaign domains, the same list that keeps simulation domains out of MISP). The case refers to a
  domain through the **sender address**, the **host of any URL**, a **domain** or a **mail address** found in the
  mail, or the URL or domain of an observable group or a single indicator.
- The domain matches itself and its subdomains: `sim.test` matches `login.sim.test`. It does not match a look-alike
  (`evil-sim.test`, `sim.test.evil.tld`), and credentials in a URL do not change the host
  (`https://sim.test@evil.tld/` is `evil.tld`).
- **By an analyst**, with `PUT /api/investigations/<id>/exercise/`: `{"is_exercise": true}` marks the case,
  `false` says it is a real report, `null` hands it back to the automatic rule. An analyst's decision is final:
  scoring never changes it.
- A case that is tagged automatically and later loses its match (the domain is removed from the list) loses the tag
  the next time it is scored.

## Where it shows

- `is_exercise` on every investigation row and in the detail; the detail's `case_infos` also has `exercise_domain`
  (the campaign domain that matched) and `exercise_source` (`auto`, `analyst` or empty).
- `GET /api/investigations/?exercise=true|false|ALL` filters the list.
- `GET /api/dashboard/summary/` has `exercises`: the number of exercise cases in the month and scope. They are still
  counted in `reports` and in the outcomes, so no existing figure changes; "real reports" is `reports - exercises`.

## In the web UI

The dashboard Reports tile adds a line "N phishing exercises, M real" when the month has exercises.

Investigations show an **Exercise** chip, and the filters have a *Reports* choice (real only, exercises only). The
case drawer has a *Phishing exercise* section with the matched campaign domain; investigators can mark or unmark the
case and hand it back to the campaign list.

## Not done

Cases scored before this feature are tagged the next time they
are scored; there is no backfill command.
