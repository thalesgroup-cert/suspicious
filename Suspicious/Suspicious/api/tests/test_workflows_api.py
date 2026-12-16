"""The workflow editing API: who may use it, drafts and publishing, and trying a draft on a past case."""
from django.test import TestCase

from api.tests.test_ciso_submission_scope import _user
from profiles.roles import has_role_permission, sync_role_permissions


class PermissionTests(TestCase):
    def test_only_admin_and_cert_hold_it(self):
        sync_role_permissions()
        for groups, expected in ((["Admin"], True), (["CERT"], True), (["CISO"], False), ([], False)):
            user = _user("wf_" + "".join(groups or ["none"]), groups=groups)
            self.assertIs(has_role_permission(user, "manage_workflows"), expected, groups)
