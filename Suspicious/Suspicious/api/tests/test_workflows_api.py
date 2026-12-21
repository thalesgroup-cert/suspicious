"""The workflow editing API: who may use it, drafts and publishing, and trying a draft on a past case."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import Group, Permission, User
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase, _user
from case_handler.models import Case
from profiles.roles import has_role_permission, sync_role_permissions
from workflows import replay
from workflows.material import from_bytes
from workflows.models import Workflow, WorkflowRun, WorkflowStep
from workflows.starter import current_version


class PermissionTests(TestCase):
    def test_only_admin_and_cert_hold_it(self):
        sync_role_permissions()
        for groups, expected in ((["Admin"], True), (["CERT"], True), (["CISO"], False), ([], False)):
            user = _user("wf_" + "".join(groups or ["none"]), groups=groups)
            self.assertIs(has_role_permission(user, "manage_workflows"), expected, groups)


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
                 ("post", "workflow-use", (pk,)),
                 ("patch", "workflow-detail", (pk,)), ("delete", "workflow-detail", (pk,))]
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

    def test_a_definition_is_imported_as_a_new_draft(self):
        definition = current_version("mail").definition
        made = self.client.post(self.url("workflows"), {"name": "Imported", "definition": definition}, format="json")
        self.assertEqual(made.status_code, 201)
        self.assertEqual((made.data["draft"], made.data["problems"], made.data["number"]), (definition, [], None))

    def test_a_bad_import_is_refused_and_leaves_nothing_behind(self):
        good = current_version("mail").definition
        odd_label = {**good, "blocks": {**good["blocks"], "lists": {**good["blocks"]["lists"], "label": {"a": 1}}}}
        before = Workflow.objects.count()
        for body in ({"definition": {}}, {"definition": [1]}, {"definition": {"blocks": {"a": 1}, "links": []}},
                     {"definition": odd_label}, {"definition": good, "copy_of": self.starter.pk}):
            got = self.client.post(self.url("workflows"), {"name": "Imported", **body}, format="json")
            self.assertEqual(got.status_code, 400, str(body)[:60])
        self.assertEqual(Workflow.objects.count(), before)

    def _mine(self, name="Mine"):
        return self.client.post(self.url("workflows"), {"name": name, "copy_of": self.starter.pk}, format="json").data["id"]

    def test_rename(self):
        pk, _ = self._mine(), self._mine("Other")
        with self.assertLogs("audit.workflows", "INFO"):
            got = self.client.patch(self.url("workflow-detail", pk), {"name": "  Ours "}, format="json")
        self.assertEqual((got.status_code, got.data["name"]), (200, "Ours"))
        for name in ("Other", "Starter two", "", "x" * 101):
            got = self.client.patch(self.url("workflow-detail", pk), {"name": name}, format="json")
            self.assertEqual(got.status_code, 400, name[:20])
        got = self.client.patch(self.url("workflow-detail", self.starter.pk), {"name": "Mine2"}, format="json")
        self.assertEqual(got.status_code, 400)
        self.assertEqual(Workflow.objects.get(pk=pk).name, "Ours")

    def test_delete(self):
        pk = self._mine()
        with self.assertLogs("audit.workflows", "INFO"):
            self.assertEqual(self.client.delete(self.url("workflow-detail", pk)).status_code, 204)
        self.assertFalse(Workflow.objects.filter(pk=pk).exists())
        self.assertEqual(self.client.delete(self.url("workflow-detail", self.starter.pk)).status_code, 400)

    def test_the_chosen_workflow_and_one_with_runs_are_kept(self):
        pk = self._mine()
        self.client.post(self.url("workflow-publish", pk), {"revision": 1, "note": ""}, format="json")
        self.client.post(self.url("workflow-use", pk))
        chosen = self.client.delete(self.url("workflow-detail", pk))
        self.assertEqual(chosen.status_code, 400)
        self.assertIn("running", chosen.data["detail"])
        self.client.post(self.url("workflow-use", self.starter.pk))
        case = Case.objects.create(description="", reporter=_user("run_owner"))
        WorkflowRun.objects.create(case=case, version=Workflow.objects.get(pk=pk).current, mode="compare")
        ran = self.client.delete(self.url("workflow-detail", pk))
        self.assertEqual(ran.status_code, 400)
        self.assertIn("results", ran.data["detail"])
        self.assertTrue(Workflow.objects.filter(pk=pk).exists())

    def _patch(self, pk, **body):
        return self.client.patch(self.url("workflow-detail", pk), body, format="json")

    def _row(self, pk):
        return next(w for w in self.client.get(self.url("workflows")).data["workflows"] if w["id"] == pk)

    def test_a_description_is_saved_and_listed(self):
        pk = self._mine()
        self.assertEqual(self._row(pk)["description"], "")
        with self.assertLogs("audit.workflows", "INFO"):
            got = self._patch(pk, description="  Stricter on links ")
        self.assertEqual((got.status_code, got.data["name"], got.data["description"]), (200, "Mine", "Stricter on links"))
        self.assertEqual(self._row(pk)["description"], "Stricter on links")
        self.assertEqual(self._patch(pk, description="").data["description"], "")
        for body in ({"description": "x" * 501}, {}, {"name": "Ours", "description": "x" * 501}):
            self.assertEqual(self._patch(pk, **body).status_code, 400, str(body)[:30])
        self.assertEqual(self._row(pk)["name"], "Mine")  # nothing of a refused change is kept
        self.assertEqual(self._patch(self.starter.pk, description="x").status_code, 400)

    def test_an_archived_workflow_is_marked_and_cannot_be_run(self):
        pk = self._mine()
        self.client.post(self.url("workflow-publish", pk), {"revision": 1, "note": ""}, format="json")
        self.assertFalse(self._row(pk)["archived"])
        with self.assertLogs("audit.workflows", "INFO"):
            self.assertTrue(self._patch(pk, archived=True).data["archived"])
        self.assertTrue(self._row(pk)["archived"])
        refused = self.client.post(self.url("workflow-use", pk))
        self.assertEqual(refused.status_code, 400)
        self.assertIn("Unarchive", refused.data["detail"])
        self.assertFalse(self._patch(pk, archived=False).data["archived"])
        self.assertEqual(self.client.post(self.url("workflow-use", pk)).status_code, 204)
        self.assertEqual(self._patch(pk, archived=True).status_code, 400)  # it is the one that runs
        self.assertEqual(self._patch(self.starter.pk, archived=True).status_code, 400)

    def test_the_list_says_who_last_edited(self):
        pk = self._mine()
        rows = {w["id"]: w for w in self.client.get(self.url("workflows")).data["workflows"]}
        self.assertEqual(rows[pk]["edited_by"], "api_cert")
        self.assertIsNotNone(rows[pk]["edited_at"])
        self.assertIsNone(rows[self.starter.pk]["edited_by"])

    def test_wrong_input_is_a_400_or_404(self):
        for body in ({}, {"name": "x"}, {"name": "x", "copy_of": "y"}, {"name": "x", "copy_of": 999999}):
            self.assertIn(self.client.post(self.url("workflows"), body, format="json").status_code, (400, 404), body)
        for body in ({}, {"definition": None, "revision": 1}, {"definition": {}, "revision": "a"}):
            got = self.client.put(self.url("workflow-draft", self.starter.pk), body, format="json")
            self.assertEqual(got.status_code, 400, body)
        self.assertEqual(self.client.get(self.url("workflow-detail", 999999)).status_code, 404)

    def test_detail_lists_the_problems_of_a_saved_draft(self):
        made = self.client.post(self.url("workflows"), {"name": "Mine", "copy_of": self.starter.pk}, format="json")
        pk = made.data["id"]
        self.assertEqual(made.data["problems"], [])
        self.client.put(self.url("workflow-draft", pk), {"definition": {"blocks": {}, "links": []},
                                                          "revision": made.data["revision"]}, format="json")
        self.assertTrue(self.client.get(self.url("workflow-detail", pk)).data["problems"])

    def test_a_body_nested_too_deep_is_a_400(self):
        body = '{"revision": 0, "definition": ' + "[" * 200_000 + "]" * 200_000 + "}"
        got = self.client.put(self.url("workflow-draft", self.starter.pk), body, content_type="application/json")
        self.assertEqual(got.status_code, 400)

    def test_blocks_lists_every_check(self):
        got = self.client.get(self.url("workflow-blocks")).data
        self.assertIn("base.lists", [c["key"] for c in got["checks"]])
        self.assertEqual(got["max_blocks"], 60)
        self.assertTrue(all(c["description"] for c in got["checks"]))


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

    def test_published_runs_the_published_version_and_not_the_draft(self):
        Workflow.objects.filter(pk=self.starter.pk).update(draft={"blocks": {}, "links": []})
        url = reverse("workflow-try", args=[self.starter.pk])
        with mock.patch("api.views.workflows.road_of", return_value="mail"), \
                mock.patch("api.views.workflows.from_case", return_value=from_bytes(MAIL)):
            got = self.client.post(url, {"case_id": self.in_scope.pk, "published": True}, format="json")
        self.assertEqual((got.status_code, got.data["version"]), (200, current_version("mail").number))

    def test_try_hides_missing_and_non_mail_cases_alike(self):
        for case_id, road in ((999999, "mail"), (self.in_scope.pk, "ioc")):
            with mock.patch("api.views.workflows.road_of", return_value=road):
                got = self.post(case_id)
            self.assertEqual((got.status_code, got.data["detail"]), (404, "Investigation not found."))

    def test_a_404_suggests_recent_cases_the_user_may_try(self):
        Case.objects.filter(pk=self.in_scope.pk).update(finalized_at=timezone.now())
        with mock.patch("api.views.workflows.road_of", return_value="mail"):
            got = self.post(999999)
        self.assertEqual((got.status_code, got.data["detail"]), (404, "Investigation not found."))
        self.assertEqual(got.data["suggestions"], [self.in_scope.pk])

    def test_a_404_for_a_case_that_is_not_theirs_suggests_none_of_its_kind(self):
        with mock.patch("api.views.workflows.road_of", return_value="ioc"):
            got = self.post(self.in_scope.pk)
        self.assertEqual((got.status_code, got.data["suggestions"]), (404, []))

    def test_the_reporter_of_a_case_gets_the_same_404_as_for_a_missing_one(self):
        self.ciso.groups.add(Group.objects.get(name="CISO"))
        self.ciso.groups.get(name="CISO").permissions.add(Permission.objects.get(codename="manage_workflows"))
        self.in_scope.reporter = self.ciso
        self.in_scope.save(update_fields=["reporter"])
        self.as_user(self.ciso)
        with mock.patch("api.views.workflows.road_of", return_value="mail"):
            got = self.post(self.in_scope.pk)
        self.assertEqual((got.status_code, got.data["detail"]), (404, "Investigation not found."))


@override_settings(ROOT_URLCONF="suspicious.urls")
class TryPastedTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        sync_role_permissions()
        cache.clear()
        self.starter = current_version("mail").workflow
        self.as_user(_user("pasted_cert", groups=["CERT"]))

    def post(self, body):
        return self.client.post(reverse("workflow-try-pasted", args=[self.starter.pk]), body, format="json")

    def test_a_pasted_mail_is_run_and_nothing_is_written(self):
        before = (WorkflowRun.objects.count(), WorkflowStep.objects.count(), Case.objects.count())
        got = self.post({"mail": MAIL.decode()})
        self.assertEqual(got.status_code, 200)
        self.assertTrue(got.data["steps"])
        self.assertIsNone(got.data["today"])
        self.assertIn(got.data["level"], ("Safe", "Inconclusive", "Suspicious", "Dangerous"))
        self.assertTrue(got.data["path"])
        self.assertEqual((WorkflowRun.objects.count(), WorkflowStep.objects.count(), Case.objects.count()), before)

    def test_a_try_shows_what_a_text_pattern_matched_and_stores_none_of_it(self):
        definition = {
            "blocks": {"start": {"type": "start"}, "re": {"type": "check", "check": "base.regex", "field": "body", "pattern": "hello"},
                       "end": {"type": "end"}},
            "links": [{"from": "start", "way": "next", "to": "re"}, {"from": "re", "way": "done", "to": "end"}],
        }
        made = Workflow.objects.create(name="Pattern", subject="mail", draft=definition)
        got = self.client.post(reverse("workflow-try-pasted", args=[made.pk]), {"mail": MAIL.decode()}, format="json")
        details = [i["detail"] for step in got.data["steps"] for i in step["items"]]
        self.assertIn('found: "hello"', details)
        self.assertEqual(WorkflowRun.objects.count() + WorkflowStep.objects.count(), 0)

    def test_published_with_nothing_published_is_a_400(self):
        made = Workflow.objects.create(name="Unpublished", subject="mail", draft=current_version("mail").definition)
        url = reverse("workflow-try-pasted", args=[made.pk])
        got = self.client.post(url, {"mail": MAIL.decode(), "published": True}, format="json")
        self.assertEqual((got.status_code, got.data["detail"]), (400, "Nothing is published yet."))

    def test_an_empty_or_huge_or_missing_mail_is_a_400(self):
        for body in ({}, {"mail": ""}, {"mail": "x" * 2_000_001}, {"mail": 5}):
            self.assertEqual(self.post(body).status_code, 400, str(body)[:30])

    def test_a_workflow_with_problems_is_refused_with_them(self):
        Workflow.objects.filter(pk=self.starter.pk).update(draft={"blocks": {}, "links": []})
        got = self.post({"mail": MAIL.decode()})
        self.assertEqual(got.status_code, 400)
        self.assertTrue(got.data["problems"])

    def test_another_try_still_running_gets_a_429(self):
        cache.add(f"workflow_try:pending:{User.objects.get(username='pasted_cert').pk}", 1, 60)
        self.assertEqual(self.post({"mail": MAIL.decode()}).status_code, 429)

    def test_those_without_the_permission_are_refused(self):
        self.as_user(_user("pasted_ciso", groups=["CISO"]))
        self.assertEqual(self.post({"mail": MAIL.decode()}).status_code, 403)


@override_settings(ROOT_URLCONF="suspicious.urls")
class ReplayTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        sync_role_permissions()
        self.starter = current_version("mail").workflow
        self.as_user(_user("replay_cert", groups=["CERT"]))
        cache.clear()  # the pending-replay lock outlives a test
        self.in_scope.finalized_at = timezone.now()
        self.in_scope.save(update_fields=["finalized_at"])

    def start(self, **body):
        url = reverse("workflow-replay", args=[self.starter.pk])
        with mock.patch("api.views.workflows.road_of", return_value="mail"), \
                mock.patch("api.views.workflows.replay_draft") as task:
            got = self.client.post(url, body, format="json")
        return got, task

    def test_start_queues_the_scoped_cases_and_answers_a_job_id(self):
        got, task = self.start(limit=10)
        self.assertEqual(got.status_code, 202)
        args = task.delay.call_args.args
        self.assertEqual((args[0], args[2]), (got.data["job"], [self.in_scope.pk]))
        self.assertEqual(got.data["total"], 1)

    def test_start_refuses_a_second_replay_while_one_runs(self):
        self.start()
        got, _ = self.start()
        self.assertEqual(got.status_code, 429)

    def test_start_with_no_case_to_replay_is_a_400(self):
        Case.objects.update(finalized_at=None)
        got, task = self.start()
        self.assertEqual(got.status_code, 400)
        task.delay.assert_not_called()

    def test_limit_is_bounded(self):
        for bad in (0, 201, "x"):
            cache.clear()
            self.assertEqual(self.start(limit=bad)[0].status_code, 400, bad)

    def test_the_job_reports_progress_and_each_case_verdict(self):
        got, task = self.start()
        job, definition = got.data["job"], task.delay.call_args.args[1]
        with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
            replay.run(job, definition, [self.in_scope.pk], self.cert_id())
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, job]))
        self.assertEqual((out.data["state"], out.data["done"], out.data["total"]), ("done", 1, 1))
        row = out.data["rows"][0]
        self.assertEqual(row["case_id"], self.in_scope.pk)
        self.assertIn(row["level"], ("Safe", "Inconclusive", "Suspicious", "Dangerous"))
        self.assertEqual(row["changed"], row["level"] != row["today"])

    def test_a_case_that_cannot_run_is_a_row_with_an_error_and_the_job_goes_on(self):
        got, task = self.start()
        job, definition = got.data["job"], task.delay.call_args.args[1]
        with mock.patch("workflows.replay.from_case", side_effect=ValueError("boom")):
            replay.run(job, definition, [self.in_scope.pk, 999999], self.cert_id())
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, job])).data
        self.assertEqual((out["state"], out["done"]), ("done", 2))
        self.assertEqual([r["error"] for r in out["rows"]], ["This case could not be run.", "The investigation is gone."])

    def test_another_user_cannot_read_the_job(self):
        got, _ = self.start()
        self.as_user(_user("other_cert", groups=["CERT"]))
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, got.data["job"]]))
        self.assertEqual(out.status_code, 404)

    def test_a_row_says_when_the_reports_of_an_old_case_are_gone(self):
        got, task = self.start()
        Case.objects.filter(pk=self.in_scope.pk).update(creation_date=timezone.now() - timedelta(days=31))
        with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
            replay.run(got.data["job"], task.delay.call_args.args[1], [self.in_scope.pk], self.cert_id())
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, got.data["job"]]))
        self.assertIs(out.data["rows"][0]["reports_expired"], True)

    def test_a_recent_case_is_not_marked_expired(self):
        got, task = self.start()
        with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
            replay.run(got.data["job"], task.delay.call_args.args[1], [self.in_scope.pk], self.cert_id())
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, got.data["job"]]))
        self.assertIs(out.data["rows"][0]["reports_expired"], False)

    def test_a_row_carries_the_date_of_the_case(self):
        got, task = self.start()
        with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
            replay.run(got.data["job"], task.delay.call_args.args[1], [self.in_scope.pk], self.cert_id())
        out = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, got.data["job"]]))
        self.assertTrue(out.data["rows"][0]["created"].startswith(str(self.in_scope.creation_date.year)))

    def test_a_case_without_a_comparable_verdict_is_not_a_change(self):
        for today in ("Failure", "Unchallenged", "AllowListed"):
            cache.clear()
            Case.objects.filter(pk=self.in_scope.pk).update(results=today)
            got, task = self.start()
            with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
                replay.run(got.data["job"], task.delay.call_args.args[1], [self.in_scope.pk], self.cert_id())
            row = self.client.get(reverse("workflow-replay-status", args=[self.starter.pk, got.data["job"]])).data["rows"][0]
            self.assertEqual((row["today"], row["changed"], row["comparable"]), (today, False, False), today)

    def test_it_writes_nothing(self):
        got, task = self.start()
        before = (WorkflowRun.objects.count(), WorkflowStep.objects.count(), self.in_scope.results)
        with mock.patch("workflows.replay.from_case", return_value=from_bytes(MAIL)):
            replay.run(got.data["job"], task.delay.call_args.args[1], [self.in_scope.pk], self.cert_id())
        self.in_scope.refresh_from_db()
        self.assertEqual((WorkflowRun.objects.count(), WorkflowStep.objects.count(), self.in_scope.results), before)

    def cert_id(self):
        return User.objects.get(username="replay_cert").pk
