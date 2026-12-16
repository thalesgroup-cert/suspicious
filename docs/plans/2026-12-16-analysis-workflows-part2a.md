# Analysis Workflows, Part 2a (Editing Backend) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CERT and Admin users can copy, edit, check, try and publish a mail workflow through the API, and choose the one compare mode runs.

**Architecture:** A draft lives on the `Workflow` row and is saved with a revision number. `workflows/editing.py` holds the rules; `api/views/workflows.py` only translates HTTP. A `WorkflowChoice` row says which workflow a subject runs, and without one the shipped starter runs as today.

**Tech Stack:** Django 6, DRF, drf-spectacular, existing `workflows` app.

**Spec:** [2026-12-14-analysis-workflows-design.md](../specs/2026-12-14-analysis-workflows-design.md), part 2 and "Pages".

**Not in 2a:** the editor page (part 2b, planned once this API exists), live calls during "Try" (part 3 adds the first direct check), changing the mode from Settings, deleting a workflow.

## Global Constraints

- Permission `manage_workflows`, held by the `Admin` and `CERT` role groups only. A superuser outside them is refused.
- Published versions are immutable. A shipped workflow (name starting `Starter `) is never edited, only copied.
- At most 60 blocks (`graph.MAX_BLOCKS`); a definition is at most 200,000 bytes of JSON.
- Saving over a newer draft is refused and says who changed it.
- "Try" writes nothing to the database and starts no analyzer, mail or export.
- Compare mode still changes no verdict. No step of this plan touches `case_handler` or `score_process`.
- Publishing, creating a workflow and choosing the running one are written to the audit log, without the definition.
- Only the `mail` subject can be edited: it is the only one with checks and a run.

## Review Focus

1. Two people publish or save at once: one is refused, nothing is silently overwritten (Task 3).
2. Publishing an older definition again: the workflow goes back to that version, not to the newest (Task 3).
3. A definition of the wrong shape (a list, `null`, a block that is a string, huge): a 400 with problems, never a 500 (Tasks 3, 4).
4. "Try" on a case the user may not see: 404, the same answer as a case that does not exist (Task 5).
5. The chosen workflow has no published version: compare mode runs the starter (Task 2).

## Running the tests

`ww test backend <label>` from the repository root, for example `ww test backend workflows.tests.test_editing`.
A containerised run can leave a root-owned `Suspicious/Suspicious/gunicorn.conf.py`: check `git status` before committing.

All paths below are under `Suspicious/Suspicious/`.

---

### Task 1: The permission

**Files:**
- Modify: `profiles/roles.py`
- Create: `profiles/migrations/0020_manage_workflows_permission.py` (with `makemigrations profiles`)
- Create: `api/permissions/workflows.py`
- Test: `api/tests/test_workflows_api.py`

**Interfaces:**
- Produces: `CanManageWorkflows(HasPerm)`, `perm = "manage_workflows"`; label "Edit and publish analysis workflows"

- [ ] **Step 1: Write the failing test**

```python
from django.test import TestCase

from api.tests.test_ciso_submission_scope import _user
from profiles.roles import has_role_permission, sync_role_permissions


class PermissionTests(TestCase):
    def test_only_admin_and_cert_hold_it(self):
        sync_role_permissions()
        for groups, expected in ((["Admin"], True), (["CERT"], True), (["CISO"], False), ([], False)):
            user = _user("wf_" + "".join(groups or ["none"]), groups=groups)
            self.assertIs(has_role_permission(user, "manage_workflows"), expected, groups)
```

- [ ] **Step 2: Run** `ww test backend api.tests.test_workflows_api`, expect a failure for `Admin`.
- [ ] **Step 3: Add the permission** to `PERMISSIONS` and both roles, generate the migration (same shape as `0018_grant_all_scope_permission.py`), and check how that release granted it on upgrade (`sync_role_permissions` callers); do the same. Add the class.
- [ ] **Step 4: Run** the module and `profiles`, expect OK.
- [ ] **Step 5: Commit** `feat(workflows): permission to manage workflows`

### Task 2: Draft fields and the running workflow

**Files:**
- Modify: `workflows/models.py`, `workflows/starter/__init__.py`, `workflows/compare.py`, `workflows/management/commands/workflow_compare.py`
- Create: `workflows/migrations/0002_workflow_draft_and_choice.py`
- Test: `workflows/tests/test_running.py`

**Interfaces:**
- Produces: `Workflow.draft` (JSON, null), `.draft_revision` (positive int, 0), `.draft_by` (user, null), `.draft_at` (datetime, null);
  `WorkflowChoice(subject unique, workflow FK CASCADE, chosen_by null, chosen_at auto_now)`;
  `starter.running_version(subject: str) -> WorkflowVersion`

- [ ] **Step 1: Write the failing test**

```python
from django.test import TestCase

from workflows.models import Workflow, WorkflowChoice, WorkflowVersion
from workflows.starter import current_version, running_version


class RunningVersionTests(TestCase):
    def test_without_a_choice_the_starter_runs(self):
        self.assertEqual(running_version("mail"), current_version("mail"))

    def test_the_chosen_workflow_runs(self):
        mine = Workflow.objects.create(name="Mine", subject="mail")
        version = WorkflowVersion.objects.create(workflow=mine, number=1, definition={}, digest="d")
        Workflow.objects.filter(pk=mine.pk).update(current=version)
        WorkflowChoice.objects.create(subject="mail", workflow=mine)
        self.assertEqual(running_version("mail"), version)

    def test_a_chosen_workflow_never_published_falls_back_to_the_starter(self):
        empty = Workflow.objects.create(name="Empty", subject="mail")
        WorkflowChoice.objects.create(subject="mail", workflow=empty)
        self.assertEqual(running_version("mail"), current_version("mail"))
```

- [ ] **Step 2: Run** `ww test backend workflows.tests.test_running`, expect `ImportError`.
- [ ] **Step 3: Implement.** `compare.start_safely` calls `running_version("mail")`. In `workflow_compare._definition`, use the running version when a choice exists (read only, publish nothing) and name it in `source`.
- [ ] **Step 4: Run** `ww test backend workflows`, expect OK.
- [ ] **Step 5: Commit** `feat(workflows): draft fields and the running workflow`

### Task 3: Editing rules

**Files:**
- Create: `workflows/editing.py`
- Modify: `workflows/starter/__init__.py` (`_publish` takes `note` and `user`)
- Test: `workflows/tests/test_editing.py`

**Interfaces:**
- Consumes: `graph.validate`, `checks.declared_outputs`, `starter._publish`
- Produces:
  - `MAX_DEFINITION = 200_000`
  - `class Refused(Exception)` with `.code` (`conflict`, `invalid`, `shipped`, `name`), `.detail: str`, `.extra: dict`
  - `shipped(workflow) -> bool`
  - `problems(definition) -> list[dict]` (`block`, `message`); never raises
  - `create(name: str, copy_of: Workflow, user) -> Workflow`
  - `save_draft(workflow: Workflow, definition, revision: int, user) -> tuple[int, list[dict]]` (new revision, problems)
  - `publish(workflow: Workflow, revision: int, note: str, user) -> WorkflowVersion`
  - `use(workflow: Workflow, user) -> None`

Rules: a draft with problems is saved (work in progress) but not published. A draft over `MAX_DEFINITION`, or not an object, is `invalid`. `save_draft` is one conditional update on `draft_revision`. `publish` locks the workflow row, compares the revision, validates, publishes with `digest = sha256(json.dumps(definition, sort_keys=True, separators=(",", ":")))` and sets `current` to the returned version, which may be an older number. `use` needs a `current` version. A name is 1 to 100 characters, unique, and may not start with `Starter`.

- [ ] **Step 1: Write the failing test**

```python
from django.test import TestCase

from api.tests.test_ciso_submission_scope import _user
from workflows import editing
from workflows.models import WorkflowChoice
from workflows.starter import current_version, load


class EditingTests(TestCase):
    def setUp(self):
        self.ann, self.bo = _user("ed_ann"), _user("ed_bo")
        self.starter = current_version("mail").workflow
        self.mine = editing.create("Mine", self.starter, self.ann)

    def definition(self, label):
        d = load("mail")
        d["blocks"]["lists"]["label"] = label
        return d

    def save_and_publish(self, label):
        self.mine.refresh_from_db()
        revision, found = editing.save_draft(self.mine, self.definition(label), self.mine.draft_revision, self.ann)
        self.assertEqual(found, [])
        return editing.publish(self.mine, revision, label, self.ann)

    def refused(self, code, call, *args):
        with self.assertRaises(editing.Refused) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_a_copy_starts_from_the_current_definition_and_is_not_published(self):
        self.assertEqual(self.mine.draft, load("mail"))
        self.assertIsNone(self.mine.current)

    def test_names(self):
        for name in ("Mine", "Starter other", "", "x" * 101):
            self.refused("name", editing.create, name, self.starter, self.ann)

    def test_the_shipped_workflow_is_not_edited(self):
        self.refused("shipped", editing.save_draft, self.starter, load("mail"), 0, self.ann)
        self.refused("shipped", editing.publish, self.starter, 0, "", self.ann)

    def test_saving_over_a_newer_draft_is_refused_and_says_who(self):
        old = self.mine.draft_revision
        editing.save_draft(self.mine, self.definition("first"), old, self.bo)
        error = self.refused("conflict", editing.save_draft, self.mine, self.definition("second"), old, self.ann)
        self.assertEqual(error.extra["changed_by"], "ed_bo")

    def test_publishing_a_revision_that_moved_is_refused(self):
        self.refused("conflict", editing.publish, self.mine, self.mine.draft_revision - 1, "", self.ann)

    def test_going_back_to_an_older_definition_makes_it_current_again(self):
        first = self.save_and_publish("one")
        self.save_and_publish("two")
        again = self.save_and_publish("one")
        self.mine.refresh_from_db()
        self.assertEqual((again.pk, self.mine.current_id), (first.pk, first.pk))

    def test_bad_shapes_never_raise_anything_but_refused(self):
        for bad in (None, [], "x", {"blocks": {"a": "b"}, "links": "c"}, {"blocks": {"a": "x" * 300_000}}):
            self.assertTrue(editing.problems(bad), bad if not bad else type(bad))
        self.refused("invalid", editing.save_draft, self.mine, [], self.mine.draft_revision, self.ann)
        revision, found = editing.save_draft(self.mine, {"blocks": {}, "links": []}, self.mine.draft_revision, self.ann)
        self.assertTrue(found)
        self.refused("invalid", editing.publish, self.mine, revision, "", self.ann)

    def test_use_needs_a_published_version(self):
        self.refused("invalid", editing.use, self.mine, self.ann)
        self.save_and_publish("one")
        self.mine.refresh_from_db()
        editing.use(self.mine, self.ann)
        self.assertEqual(WorkflowChoice.objects.get(subject="mail").workflow, self.mine)
```

`create` sets `draft_revision` to 1, so "revision minus one" is a stale one.

- [ ] **Step 2: Run** `ww test backend workflows.tests.test_editing`, expect `ImportError`.
- [ ] **Step 3: Implement `workflows/editing.py`.**
- [ ] **Step 4: Run** `ww test backend workflows`, expect OK.
- [ ] **Step 5: Commit** `feat(workflows): draft, publish and choose a workflow`

### Task 4: API

**Files:**
- Create: `api/views/workflows.py`
- Modify: `api/urls.py`, `api/audit.py`
- Test: `api/tests/test_workflows_api.py`

**Interfaces:**
- Consumes: `editing`, `CanManageWorkflows`, `compare.mode`
- Produces, all under `permission_classes = [IsAuthenticated, CanManageWorkflows]`:

| URL name | Method and path | Answers |
|---|---|---|
| `workflows` | GET `workflows/` | `{mode, workflows: [summary]}` |
| `workflows` | POST `workflows/` `{name, copy_of}` | 201, detail |
| `workflow-blocks` | GET `workflows/blocks/` | `{checks: [{key, label, layer, outputs}], operators, overs, joins, check_ways, max_blocks}` |
| `workflow-detail` | GET `workflows/<id>/` | detail |
| `workflow-draft` | PUT `workflows/<id>/draft/` `{definition, revision}` | `{revision, problems}` |
| `workflow-publish` | POST `workflows/<id>/publish/` `{revision, note}` | `{number}` |
| `workflow-version` | GET `workflows/<id>/versions/<number>/` | `{number, definition, note, published_by, published_at}` |
| `workflow-use` | POST `workflows/<id>/use/` | 204 |

`summary`: `id, name, subject, shipped, running, number, published_by, published_at`. `detail`: summary plus `revision, draft` (the current definition when there is no draft), `draft_by, draft_at, versions: [{number, note, published_by, published_at}]`. People are usernames.
`Refused` maps to: `conflict` 409 with `detail` and `extra`; the others 400 with `detail` and `extra` (`invalid` carries `problems`).
`api/audit.py`: `log_workflow_change(*, user, action, workflow_id, version, ip)` on logger `audit.workflows`, `action` one of `create`, `publish`, `use`.

- [ ] **Step 1: Write the failing test**

```python
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from workflows.starter import current_version


@override_settings(ROOT_URLCONF="suspicious.urls")
class WorkflowApiTests(TestCase):
    def setUp(self):
        sync_role_permissions()
        self.starter = current_version("mail").workflow
        self.client = APIClient()
        self.client.force_authenticate(_user("api_cert", groups=["CERT"]))

    def url(self, name, *args):
        return reverse(name, args=args)

    def test_others_are_refused_on_every_endpoint(self):
        self.client.force_authenticate(_user("api_ciso", groups=["CISO"]))
        pk = self.starter.pk
        calls = [("get", "workflows", ()), ("post", "workflows", ()), ("get", "workflow-blocks", ()),
                 ("get", "workflow-detail", (pk,)), ("put", "workflow-draft", (pk,)),
                 ("post", "workflow-publish", (pk,)), ("get", "workflow-version", (pk, 1)),
                 ("post", "workflow-use", (pk,))]
        for method, name, args in calls:
            self.assertEqual(getattr(self.client, method)(self.url(name, *args)).status_code, 403, name)

    def test_copy_edit_publish_use(self):
        made = self.client.post(self.url("workflows"), {"name": "Mine", "copy_of": self.starter.pk}, format="json")
        self.assertEqual(made.status_code, 201)
        pk, body = made.data["id"], {"definition": made.data["draft"], "revision": made.data["revision"]}
        saved = self.client.put(self.url("workflow-draft", pk), body, format="json")
        self.assertEqual(saved.data["problems"], [])
        stale = self.client.put(self.url("workflow-draft", pk), body, format="json")
        self.assertEqual((stale.status_code, stale.data["changed_by"]), (409, "api_cert"))
        with self.assertLogs("audit.workflows", "INFO") as logs:
            published = self.client.post(self.url("workflow-publish", pk),
                                         {"revision": saved.data["revision"], "note": "first"}, format="json")
            self.assertEqual(self.client.post(self.url("workflow-use", pk)).status_code, 204)
        self.assertEqual((published.data["number"], len(logs.records)), (1, 2))
        listed = self.client.get(self.url("workflows")).data
        self.assertEqual([w["name"] for w in listed["workflows"] if w["running"]], ["Mine"])

    def test_wrong_input_is_a_400_or_404(self):
        for body in ({}, {"name": "x"}, {"name": "x", "copy_of": "y"}, {"name": "x", "copy_of": 999999}):
            self.assertIn(self.client.post(self.url("workflows"), body, format="json").status_code, (400, 404), body)
        for body in ({}, {"definition": None, "revision": 1}, {"definition": {}, "revision": "a"}):
            got = self.client.put(self.url("workflow-draft", self.starter.pk), body, format="json")
            self.assertEqual(got.status_code, 400, body)
        self.assertEqual(self.client.get(self.url("workflow-detail", 999999)).status_code, 404)

    def test_blocks_lists_every_check(self):
        got = self.client.get(self.url("workflow-blocks")).data
        self.assertIn("base.lists", [c["key"] for c in got["checks"]])
        self.assertEqual(got["max_blocks"], 60)
```

With no choice row, `running` is true for the starter.

- [ ] **Step 2: Run** `ww test backend api.tests.test_workflows_api`, expect `NoReverseMatch`.
- [ ] **Step 3: Implement** with `APIView` classes, one serializer per request body, `extend_schema` as in `api/views/workflow_run.py`.
- [ ] **Step 4: Run** `ww test backend api workflows`, expect OK.
- [ ] **Step 5: Commit** `feat(api): edit and publish workflows`

### Task 5: Try on a past case

**Files:**
- Modify: `api/views/workflows.py`, `api/views/workflow_run.py`, `api/urls.py`
- Test: `api/tests/test_workflows_api.py`

**Interfaces:**
- Consumes: `runner.execute(definition, material, budget_s=30)`, `material.from_case`, `compare._rows`, `scoped_case_queryset`, `has_elevated_view`
- Produces: POST `workflows/<id>/try/` `{case_id}` (URL name `workflow-try`), answering the same fields as the case's workflow run report, plus `reports_expired: bool`.
  In `workflow_run.py`, split `_payload(run)` into `_report(definition, rows) -> {"steps", "not_reached"}` plus the run fields, so both use it.

Rules: runs the saved draft, or the current definition. Invalid definition: 400 with `problems`. Not a mail case, or not visible to this user: 404 `Investigation not found.`. One try at a time per user with `cache.add`, as in `case_assistant.py` (429). `reports_expired` is true when the case is older than 30 days, the default of `delete_old_analyzer_reports`.

- [ ] **Step 1: Write the failing test.** The cases are those of `CisoSubmissionScopeBase`; the stored mail is not built, so `road_of` and `from_case` are patched where the view imports them.

```python
from unittest import mock

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase
from workflows.material import from_bytes
from workflows.models import WorkflowRun, WorkflowStep

MAIL = b"From: a@b.example\nSubject: s\n\nhello\n"


@override_settings(ROOT_URLCONF="suspicious.urls")
class TryTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        sync_role_permissions()
        self.starter = current_version("mail").workflow
        self.as_user(_user("try_cert", groups=["CERT"]))

    def post(self, case_id):
        url = reverse("workflow-try", args=[self.starter.pk])
        return self.client.post(url, {"case_id": case_id}, format="json")

    def test_try_answers_a_report_and_writes_nothing(self):
        before = (WorkflowRun.objects.count(), WorkflowStep.objects.count(), self.in_scope.results)
        with mock.patch("api.views.workflows.road_of", return_value="mail"), \
                mock.patch("api.views.workflows.from_case", return_value=from_bytes(MAIL)):
            got = self.post(self.in_scope.pk)
        self.in_scope.refresh_from_db()
        self.assertEqual(got.status_code, 200)
        self.assertTrue(got.data["steps"])
        self.assertIn(got.data["level"], ("Safe", "Inconclusive", "Suspicious", "Dangerous"))
        self.assertEqual((WorkflowRun.objects.count(), WorkflowStep.objects.count(), self.in_scope.results), before)

    def test_try_hides_missing_and_non_mail_cases_alike(self):
        for case_id, road in ((999999, "mail"), (self.in_scope.pk, "ioc")):
            with mock.patch("api.views.workflows.road_of", return_value=road):
                got = self.post(case_id)
            self.assertEqual((got.status_code, got.data["detail"]), (404, "Investigation not found."))
```

Add a test that the reporter of a case, holding only `CISO` plus a hand-added `manage_workflows`, gets the same 404 (`has_elevated_view` refuses one's own submission).

- [ ] **Step 2: Run** the module, expect `NoReverseMatch`.
- [ ] **Step 3: Implement.** No transaction writes: build `WorkflowRun()` unsaved only to reuse `compare._rows`.
- [ ] **Step 4: Run** `ww test backend api workflows`, expect OK.
- [ ] **Step 5: Commit** `feat(api): try a workflow on a past case`

### Task 6: Documentation

**Files:**
- Modify: `../../docs/components/backend/workflows.md`, `workflows/README.md`

- [ ] **Step 1: Document** the permission, the endpoints, the draft and publish rules, which workflow runs, and that "Try" writes nothing.
- [ ] **Step 2: Run the whole backend suite** (`ww test backend`), expect OK apart from the known flaky campaign task test, which also fails on `main`.
- [ ] **Step 3: Commit** `docs(workflows): the editing API`
