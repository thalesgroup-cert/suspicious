from django.contrib.auth.models import Group, User
from django.test import TestCase
from django.urls import reverse

from case_handler.models import Case
from profiles.user_picker import user_label


class LabelTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            "jordan.kim@x.test", "jordan.kim@x.test", "pw", first_name="Jordan", last_name="Kim")
        self.user.groups.add(Group.objects.get_or_create(name="CERT")[0], Group.objects.get_or_create(name="Admin")[0])  # migrate creates the role groups

    def test_the_name_comes_before_the_address(self):
        self.assertEqual(user_label(User.objects.get(pk=self.user.pk)), "Jordan Kim (jordan.kim@x.test)")

    def test_groups_are_shown_only_when_they_were_prefetched(self):
        plain = User.objects.get(pk=self.user.pk)
        with self.assertNumQueries(0):
            user_label(plain)
        loaded = User.objects.prefetch_related("groups").get(pk=self.user.pk)
        with self.assertNumQueries(0):
            self.assertEqual(user_label(loaded), "Jordan Kim (jordan.kim@x.test) · Admin, CERT")

    def test_a_user_with_no_name_is_the_address(self):
        bare = User.objects.create_user("bare@x.test", "bare@x.test", "pw")
        self.assertEqual(user_label(bare), "bare@x.test")


class AdminTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.root = User.objects.create_superuser("root@x.test", "root@x.test", "pw")
        cls.jordan = User.objects.create_user(
            "jordan.kim@x.test", "jordan.kim@x.test", "pw", first_name="Jordan", last_name="Kim")
        cls.jordan.groups.add(Group.objects.get_or_create(name="CERT")[0])
        cls.case = Case.objects.create(description="", reporter=cls.jordan)

    def setUp(self):
        self.client.force_login(self.root)

    def test_the_user_list_shows_names_and_groups_and_filters_by_group(self):
        page = self.client.get(reverse("admin:auth_user_changelist"))
        self.assertContains(page, "Jordan Kim")
        self.assertContains(page, "CERT")
        only = self.client.get(reverse("admin:auth_user_changelist"), {"groups__id__exact": Group.objects.get(name="CERT").pk})
        self.assertContains(only, ">jordan.kim@x.test</a>")
        self.assertNotContains(only, ">root@x.test</a>")  # the header names the logged-in user too

    def test_the_autocomplete_of_a_case_reporter_reads_with_the_name(self):
        data = self.client.get(reverse("admin:autocomplete"), {
            "term": "kim", "app_label": "case_handler", "model_name": "case", "field_name": "reporter"}).json()
        self.assertEqual([r["text"] for r in data["results"]], ["Jordan Kim (jordan.kim@x.test) · CERT"])
        self.assertEqual(data["results"][0]["id"], str(self.jordan.pk))

    def test_the_autocomplete_searches_the_address_and_the_name(self):
        for term in ("jordan.kim@x", "Jordan", "Kim"):
            data = self.client.get(reverse("admin:autocomplete"), {
                "term": term, "app_label": "case_handler", "model_name": "case", "field_name": "reporter"}).json()
            self.assertEqual(len(data["results"]), 1, term)

    def test_the_other_admins_with_a_user_field_use_the_autocomplete(self):
        for app, model in (("case_handler", "case"), ("profiles", "userprofile"), ("profiles", "cisoprofile"),
                           ("dashboard", "usercasesmonthlystats"), ("settings", "allowlistdomain"),
                           ("settings", "denylistdomain"), ("settings", "campaigndomainallowlist"),
                           ("settings", "allowlistfile"), ("settings", "allowlistfiletype")):
            with self.subTest(model=model):
                page = self.client.get(reverse(f"admin:{app}_{model}_add"))
                self.assertEqual(page.status_code, 200)
                self.assertContains(page, "admin-autocomplete")

    def test_a_case_is_found_by_the_email_of_its_reporter(self):
        page = self.client.get(reverse("admin:case_handler_case_changelist"), {"q": "jordan.kim@x"})
        self.assertContains(page, f'value="{self.case.pk}"')

    def test_the_api_key_form_lists_users_by_name(self):
        page = self.client.get(reverse("admin:profiles_apikey_add"))
        self.assertContains(page, "Jordan Kim (jordan.kim@x.test)")
