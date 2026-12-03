from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from settings.models import AllowListDomain, ListChangeLog

User = get_user_model()


def _client(group):
    u = User.objects.create_user(f"u_{group}", password="p")
    u.groups.add(Group.objects.get_or_create(name=group)[0])
    c = APIClient()
    c.force_authenticate(u)
    return c, u


class IncludeSubdomainsApiTest(TestCase):
    def setUp(self):
        self.c, self.user = _client("Admin")
        self.c.post(reverse("settings-list", kwargs={"section": "domains_allow"}), {"values": ["corp.example"]}, format="json")
        self.entry = AllowListDomain.objects.get()

    def _url(self, section="domains_allow"):
        return reverse("settings-list-delete", kwargs={"section": section, "item_id": self.entry.id})

    def test_rows_carry_the_flag_off_by_default(self):
        rows = self.c.get(reverse("settings-list", kwargs={"section": "domains_allow"})).json()["results"]
        self.assertEqual(rows[0]["include_subdomains"], False)

    def test_an_admin_can_turn_it_on_and_off_and_it_is_audited(self):
        r = self.c.patch(self._url(), {"include_subdomains": True}, format="json")
        self.assertEqual((r.status_code, r.json()["include_subdomains"]), (200, True))
        self.assertTrue(AllowListDomain.objects.get().include_subdomains)
        self.c.patch(self._url(), {"include_subdomains": False}, format="json")
        log = list(ListChangeLog.objects.filter(action="changed").order_by("id").values_list("value", flat=True))
        self.assertEqual(log, ["corp.example (include_subdomains=on)", "corp.example (include_subdomains=off)"])

    def test_other_fields_and_other_sections_are_refused(self):
        self.assertEqual(self.c.patch(self._url(), {"domain": "x.test"}, format="json").status_code, 400)
        self.assertEqual(self.c.patch(self._url(), {}, format="json").status_code, 400)
        self.assertEqual(self.c.patch(self._url("domains_deny"), {"include_subdomains": True}, format="json").status_code, 400)

    def test_an_unknown_row_is_404(self):
        url = reverse("settings-list-delete", kwargs={"section": "domains_allow", "item_id": 99999})
        self.assertEqual(self.c.patch(url, {"include_subdomains": True}, format="json").status_code, 404)

    def test_a_plain_user_cannot_change_it(self):
        c, _ = _client("Reporter")
        self.assertIn(c.patch(self._url(), {"include_subdomains": True}, format="json").status_code, (401, 403))
        self.assertFalse(AllowListDomain.objects.get().include_subdomains)
