"""/auth/me and the login response carry the user's role permissions, so the UI can ask for a permission, not a group."""
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from api.serializers.auth import LoginUserSerializer
from profiles.roles import ROLE_PERMISSIONS

User = get_user_model()


def _user(name, groups=(), **flags):
    user = User.objects.create_user(name, f"{name}@meridian.example", "pw-12345", **flags)
    user.groups.set([Group.objects.get_or_create(name=g)[0] for g in groups])
    return user


class AuthPermissionsTest(TestCase):
    def me(self, user):
        client = APIClient()
        client.force_authenticate(user)
        response = client.get(reverse("me"))
        self.assertEqual(response.status_code, 200, response.content)
        return response.data

    def test_each_role_gets_exactly_its_permissions_sorted(self):
        for role, codes in ROLE_PERMISSIONS.items():
            with self.subTest(role=role):
                data = self.me(_user(f"u-{role}", [role]))
                self.assertEqual(data["permissions"], sorted(codes))
                self.assertEqual(data["groups"], [role])  # groups stay, for the identity checks

    def test_two_roles_give_the_union(self):
        data = self.me(_user("both", ["CISO", "CERT"]))
        self.assertEqual(data["permissions"], sorted(set(ROLE_PERMISSIONS["CISO"]) | set(ROLE_PERMISSIONS["CERT"])))

    def test_nobody_special_gets_none(self):
        for key, groups, flags in (("plain", [], {}), ("country", ["FR"], {}), ("staff", [], {"is_staff": True})):
            with self.subTest(user=key):
                self.assertEqual(self.me(_user(key, groups, **flags))["permissions"], [])

    def test_a_superuser_without_a_group_gets_the_feeder_configuration_only(self):
        self.assertEqual(self.me(_user("root", is_superuser=True))["permissions"], ["manage_feeder", "manage_sign_in"])

    def test_the_login_user_carries_them_too(self):
        user = _user("login", ["CERT"])
        self.assertEqual(LoginUserSerializer(user).data["permissions"], sorted(ROLE_PERMISSIONS["CERT"]))


class AppVersionTest(TestCase):
    def version(self):
        client = APIClient()
        client.force_authenticate(_user("v.user"))
        return client.get(reverse("me")).data["version"]

    @override_settings(APP_VERSION="1.10.0")
    def test_me_names_the_release_the_image_was_built_from(self):
        self.assertEqual(self.version(), "1.10.0")

    def test_a_build_without_a_release_says_dev(self):
        self.assertEqual(self.version(), "dev")
