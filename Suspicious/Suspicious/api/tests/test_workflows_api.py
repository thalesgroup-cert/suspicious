"""The workflow editing API: who may use it, drafts and publishing, and trying a draft on a past case."""
from unittest import mock

from django.contrib.auth.models import Group, Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase, _user
from profiles.roles import has_role_permission, sync_role_permissions
from workflows.material import from_bytes
from workflows.models import WorkflowRun, WorkflowStep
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

    def test_the_reporter_of_a_case_gets_the_same_404_as_for_a_missing_one(self):
        self.ciso.groups.add(Group.objects.get(name="CISO"))
        self.ciso.groups.get(name="CISO").permissions.add(Permission.objects.get(codename="manage_workflows"))
        self.in_scope.reporter = self.ciso
        self.in_scope.save(update_fields=["reporter"])
        self.as_user(self.ciso)
        with mock.patch("api.views.workflows.road_of", return_value="mail"):
            got = self.post(self.in_scope.pk)
        self.assertEqual((got.status_code, got.data["detail"]), (404, "Investigation not found."))
