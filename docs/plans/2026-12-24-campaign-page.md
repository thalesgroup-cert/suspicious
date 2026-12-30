# Campaign detail page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** A page at `/campaigns/:ref` that shows a recorded campaign's mails and refreshes itself.

**Architecture:** One read-only endpoint over `Campaign`/`CampaignMember`, a `ref` on summary rows so the table can link, and one React page that polls.

**Spec:** docs/specs/2026-12-24-campaign-page-design.md

## Global Constraints

- Permission `view_stats`; member rows through `scoped_case_queryset`; case links only with `investigate`.
- Member rows capped at 500, newest join first. No reporter names.
- Refresh every 30 s while the tab is visible.
- UI strings in American spelling; a browser check in `docs/testing/browser-checks/`.

## Review Focus

- A scoped CISO must not see a member, subject or title-bearing row outside their scope.
- A reference that is not a campaign (or is `summary`, `pca`) must not break the other campaign endpoints.
- A case still running carries no verdict: show none.
- A refresh that fails keeps the last data on screen and says so.
- The cached summary payload must not be changed by adding `ref`.

---

### Task 1: API

**Files:** `api/views/campaign_detail.py` (new), `api/urls.py`, `api/serializers/campaigns.py`, `api/views/campaigns.py`, test `api/tests/test_campaign_detail.py`

**Produces:** `GET /api/campaigns/<ref>/` → `{ref, title, members_total, dangerous, first_joined, last_joined, thehive_url, outside_scope, members: [{case_id, joined_at, subject, verdict, status}]}`; `verdict` is null until the case is finished. Summary rows gain `ref: str | null`.

- [ ] Failing tests: header counts, newest first, no verdict while running, 404, 403 without `view_stats`, scoped CISO sees only their rows and `outside_scope`, TheHive URL, summary `ref`.
- [ ] Implement; `ww test backend --raw api.tests.test_campaign_detail api.tests.test_campaigns_summary`; commit.

### Task 2: Frontend

**Files:** `features/campaigns/api.ts`, `pages/CampaignDetailPage.tsx` (new), `app/router.tsx`, `features/campaigns/components/CampaignTable.tsx`, `features/submissions/components/AiAssessmentSection.tsx`, tests, `docs/testing/browser-checks/campaign-page.md`, CHANGELOG

**Consumes:** Task 1's shapes.

- [ ] Failing tests: page shows header and rows, case link only with `investigate`, outside-scope note, not-found state, stale-data warning; table name links when `ref`; case campaign line links with `view_stats`.
- [ ] Implement; `ww test frontend --raw campaign Campaign AiAssessment`; tsc and eslint; commit.
