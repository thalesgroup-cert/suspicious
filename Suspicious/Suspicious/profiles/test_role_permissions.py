"""The declared permissions and the role groups that hold them. Who gets in is pinned by api/tests/test_has_perm.py
(the six role checks) and api/tests/test_scope_roles_contract.py (submissions and dashboard scope)."""
from django.contrib.auth.models import Group, Permission
from django.test import TestCase

from profiles.roles import APP_LABEL, PERMISSIONS, ROLE_PERMISSIONS, sync_role_permissions


class DeclarationTest(TestCase):
    def test_every_granted_permission_is_declared_and_every_declared_one_is_granted(self):
        declared = {code for code, _ in PERMISSIONS}
        granted = {code for codes in ROLE_PERMISSIONS.values() for code in codes}
        self.assertEqual(declared, granted)
        self.assertEqual(Permission.objects.filter(content_type__app_label=APP_LABEL, codename__in=declared).count(), len(declared))

    def test_sync_is_idempotent_and_keeps_a_permission_added_by_hand(self):
        sync_role_permissions()
        self.assertEqual(sync_role_permissions(), 0)
        cert = Group.objects.get(name="CERT")
        extra = Permission.objects.get(content_type__app_label=APP_LABEL, codename="manage_ai_model")
        cert.permissions.add(extra)
        sync_role_permissions()
        self.assertTrue(cert.permissions.filter(pk=extra.pk).exists())

    def test_a_removed_permission_is_given_back_and_a_scope_group_gets_none(self):
        admin = Group.objects.get(name="Admin")
        admin.permissions.clear()
        self.assertEqual(sync_role_permissions(), len(ROLE_PERMISSIONS["Admin"]))
        self.assertEqual(admin.permissions.count(), len(ROLE_PERMISSIONS["Admin"]))
        self.assertEqual(Group.objects.get_or_create(name="FR")[0].permissions.count(), 0)
