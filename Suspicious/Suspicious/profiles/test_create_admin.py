import os
from io import StringIO
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase

from profiles.roles import has_role_permission


class CreateAdminTests(TestCase):
    def test_the_new_account_can_open_the_settings_and_others_are_left_alone(self):
        earlier = User.objects.create_superuser("earlier", "earlier@example.com", "x")
        with mock.patch.dict(os.environ, {"DJANGO_SUPERUSER_PASSWORD": "made-up-pass-1"}):
            call_command("create_admin", interactive=False, username="first", email="first@example.com", stdout=StringIO())
        first = User.objects.get(username="first")
        self.assertTrue(first.is_superuser)
        self.assertTrue(has_role_permission(first, "manage_settings"))
        self.assertFalse(earlier.groups.exists())
