"""The workflow editing API: who may use it, drafts and publishing, and trying a draft on a past case."""
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from api.tests.test_ciso_submission_scope import _user
from profiles.roles import has_role_permission, sync_role_permissions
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

    def test_blocks_lists_every_check(self):
        got = self.client.get(self.url("workflow-blocks")).data
        self.assertIn("base.lists", [c["key"] for c in got["checks"]])
        self.assertEqual(got["max_blocks"], 60)
