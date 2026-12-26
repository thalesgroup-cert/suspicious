# UI backlog (open entries)

Open entries only, brought up to date on 2026-12-26. Everything fixed or set aside in the loose-ends work is recorded in `docs/specs/2026-12-19-loose-ends-design.md`. Each item is a discussion topic first, not a commitment.

## From theme review
- Status and verdict chips (DONE, SAFE) use the fixed `colorStore` greens with an alpha fill, not the theme's `success` colour; on high_contrast they pass 7:1 (7.85) but keep an alpha fill. Home, submissions.
- Primary-filled pills (table ID chips "232") keep white text on orange in summer, autumn and sunrise (about 3:1); `mkLight`/`mkDark` take `primary` as a bare colour, so a theme cannot set `primary.contrastText`. Home, submissions. Fix: let the helpers accept a contrastText, or set it in those three themes.

## Investigation page cycle (2026-10-13)
- Midnight contained primary buttons are 3.1:1 (theme change). 17 theme/shared-component contrast entries: `docs/plans/investigation-contrast-2026-10.tsv`.
- IOC-road override form shows the stored band score the Overview hides: product decision.

## Dashboard cycle (2026-10-13)
- Default month uses the browser clock, bucketing uses the server timezone: have `/scopes/` return the server's current month.
- Home still reads the cron-fed tables while the Dashboard is live, so the two can differ for the same month; Home scope counts ignore the new CISO group check (`api/views/home.py`, `scoped_case_queryset`).
- Weekly dangerous series and sparklines on the other KPI cards; country/region ranking for elevated users (replaces the dropped Groups toggle).
- Contrast in shared components: the Dashboard itself was swept in 7 of the 17 themes that existed then (the `lure` theme came later), the rest are not. The old Campaigns status chips (2.1 to 3.8:1) and metal's outlined labels (4.05:1) were measured on the replaced Campaigns page; the new page was swept in all 17 themes of the time (see the Campaigns cycle); the Settings cycle swept all 18, `lure` included.
- LDAP never removes old country groups, so a reporter who moves AU to FR counts in both.
- `materialise_dashboard_snapshots` still runs nightly (02:00) but nothing reads the snapshot: remove or wire a reader.

## Campaigns page cycle (2026-10-19)
- Map state (colour mode, filters, camera) is lost on the 2D/3D toggle.
- One cloud per category is a single mean and covariance: a multimodal category (a campaign plus background mail) gets one oversized ellipsoid. Per-cluster or per-campaign clouds would fix it.
- Weekly dangerous series and country/region ranking for elevated users (as on the Dashboard); first and last seen in the campaigns table are within the selected period, not over the campaign's life.
- Unclassified and Unwanted use two blue-greys that differ mainly in lightness (about 1.4:1 between them in light); both are always labelled, but a point-shape or pattern cue in the map would separate them.
- Contrast in shared components: the sidebar avatar initial is 2.7 to 4.35:1 in 8 themes (the Settings sweep sees it again, 2.8:1 or more in 5); themed hairline dividers are decorative gradients.
- Per-country scoping of campaigns needs reporter metadata (country, region) in the message store; today every figure is organisation-wide and the header says so.
- `materialise_dashboard_snapshots` is still unread by this page too.
- `mail-volume` still computes campaign bands that this page no longer reads (kept for old clients): keep them or stop computing them.

## Settings page cycle (2026-10-19)
- Test connection tests the saved configuration only (the UI says so); an endpoint that accepts a draft would let users test before saving.
- Profile has no unsaved-changes guard; `UnsavedProvider`, `useReportUnsaved` and `ConfirmDialog` from `features/settings` could be reused there.
- Contrast in shared components and theme definitions, listed in `settings-contrast-2026-10.tsv` and not changed: outlined field borders (MUI `notchedOutline` in `themes.ts`, 1.3 to 2.9:1 in 17 themes), switch thumb and track (MUI Switch palette, 1.0 to 2.9:1 in all 18 themes), input placeholders (MUI default opacity, 2.6 to 4.5:1 in 9 themes), the sidebar avatar initial (2.8 to 4.3:1 in 5 themes), and contained button labels where the theme's `contrastText` is under 4.5:1 on its fill (3.0 to 3.8:1 in 6 themes; `mkLight`/`mkDark` cannot set `primary.contrastText`, as noted under the Home cycle).
- The sweep does not cover snackbar variants, focus indicators, or hover states other than the bulk bar.
- The analyzer `tier` field (1 to 3) is accepted by `PATCH /settings/analyzers/<id>/` but cannot be edited in the UI.
- Brand-logo usage needs the owner's confirmation before merge (`features/settings/logos/LOGOS.md`: Chroma favicon carries a Streamline marker, TheHive is cropped to its emblem, Elasticsearch is filled with the brand colour on a white tile).

## From the Home page cycle
- After the per-variant typography merge, page titles in paper, renee, high_contrast, sunrise and spring dropped to base sizes (h4 16px). Settings and Home were captured; Profile, About, Campaigns, Investigation and NotFound were not. Check them in the page audits.
- Donut centre counts verdict buckets while the share card counts monthly submissions; the dev stats snapshot has totals without buckets. Decide whether the stats job should fill the buckets.
- CERT and CISO users no longer have an "Open investigation" shortcut in the Threat card; the sidebar and the spotlight button cover it.

## From the Submit page cycle
- S8 page-title scale decision (global): page titles use the base h4 (16px) while panel titles are h5 (14px); side-card titles are subtitle1.
- Scheme-less URLs such as "evil.example/login.php" are classified as unrecognised on both client and server (the domain regex rejects "/"). Consider classifying host/path as a URL on both sides.

## Settings follow-ups
- Per-type weight guard: the analyzer weight guard only keeps the total over all active analyzers above 0, but scoring divides per kind of evidence (`processing.py`), so zeroing every file or hash analyzer scores that evidence as Safe. A per-type guard needs a data-type field on `Analyzer` to know which analyzers handle which kind.

## Still to check after the 2026-12 click-through
- Page widths at 1024 px; copy buttons and column sort on a phone list; mobile app bar title weight; whether the first analyzer group and the observable panel can name different "worst"; the login page animations.
- Verdict accent bar keeps the INCONCLUSIVE colour while the chip slot shows a dash for a case still in progress; a re-analysed case hides only an old INCONCLUSIVE verdict; markdown links and rules in the AI summary show raw.
- Challenge flow: no visible confirmation after a challenge, "What to do" text unchanged on a challenged case, alert severity does not follow the proposed result, reporter named only as "The reporter".
- Dashboard: Reporters and Campaigns cards leave empty space; Campaigns Mix card has a blank area.
- CISO with no org units cannot save a scope and cannot close the scope modal.
- Focus returns to the page body after a drawer opened by deep link closes; mobile Campaigns shows its title twice.

## Settings on the web (2026-12)
- No Storage section: object storage is still set in `.env`.
- A superuser who is not in the Admin group cannot open Settings.
- Saving both sign-in cards with Vault is not atomic: a failure halfway can keep one new secret.
- Outlook shows no logo in the challenge mail and the feeder reply.
- A stored boolean of the wrong type can show the opposite of what runs.
- Not yet run in a browser: the scripts for sign-in, outgoing mail, feeder mailboxes, branding and analysis options in `docs/testing/browser-checks/`.
