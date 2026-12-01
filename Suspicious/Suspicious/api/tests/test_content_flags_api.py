from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasFileOrMail
from mail_feeder.models import Mail

User = get_user_model()


class ContentFlagsApiTest(TestCase):
    def setUp(self):
        self.u = User.objects.create_user("cf", password="p")
        self.u.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.c = APIClient()
        self.c.force_authenticate(self.u)

    def _case(self, flags):
        mail = Mail.objects.create(subject="s", mail_from="a@x.test", date=timezone.now(), content_flags=flags)
        case = Case.objects.create(description="", reporter=self.u)
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.save(update_fields=["fileOrMail"])
        return case

    def test_the_detail_carries_the_flags(self):
        flags = [{"flag": "ai_directed_text", "detail": "ignore_instructions"}]
        r = self.c.get(reverse("investigation-details", args=[self._case(flags).id])).json()
        self.assertEqual(r["case_infos"]["content_flags"], flags)

    def test_no_flags_and_no_mail_give_an_empty_list(self):
        self.assertEqual(self.c.get(reverse("investigation-details", args=[self._case([]).id])).json()["case_infos"]["content_flags"], [])
        plain = Case.objects.create(description="", reporter=self.u)
        self.assertEqual(self.c.get(reverse("investigation-details", args=[plain.id])).json()["case_infos"]["content_flags"], [])
