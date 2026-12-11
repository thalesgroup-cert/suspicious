from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasFileOrMail
from mail_feeder.models import Mail

User = get_user_model()


class LinkMismatchApiTest(TestCase):
    def setUp(self):
        self.u = User.objects.create_user("lm", password="p")
        self.u.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.c = APIClient()
        self.c.force_authenticate(self.u)

    def _case(self, mismatches):
        mail = Mail.objects.create(subject="s", mail_from="a@x.test", date=timezone.now(), link_mismatches=mismatches)
        case = Case.objects.create(description="", reporter=self.u)
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.save(update_fields=["fileOrMail"])
        return case

    def test_the_detail_carries_the_mismatches(self):
        m = [{"shown": "bank.example", "target": "https://evil.test/"}]
        r = self.c.get(reverse("investigation-details", args=[self._case(m).id])).json()
        self.assertEqual(r["case_infos"]["link_mismatches"], m)

    def test_a_case_without_any_has_an_empty_list(self):
        r = self.c.get(reverse("investigation-details", args=[self._case([]).id])).json()
        self.assertEqual(r["case_infos"]["link_mismatches"], [])
        plain = Case.objects.create(description="", reporter=self.u)
        self.assertEqual(self.c.get(reverse("investigation-details", args=[plain.id])).json()["case_infos"]["link_mismatches"], [])
