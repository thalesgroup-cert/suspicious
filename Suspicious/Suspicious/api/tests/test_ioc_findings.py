from django.contrib.auth.models import Group, User
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasFileOrMail
from ioc_extract import store
from ioc_extract.models import Indicator, Review
from mail_feeder.models import Mail
from profiles.models import CISOProfile

RAW = b"From: x@sender-bad.com\nSubject: s\nContent-Type: text/plain\n\nhttps://evil-bank.com/a CVE-2026-12345\n"


def _user(name, group):
    user = User.objects.create_user(username=name, password="pw-12345")
    user.groups.add(Group.objects.get_or_create(name=group)[0])
    return user


def _case(reporter, n):
    mail = Mail.objects.create(subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id=f"find-{n}")
    case = Case.objects.create(reporter=reporter, description="")
    case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
    case.save()
    store.save(mail, store.run(RAW).findings)
    return case, mail


@override_settings(ROOT_URLCONF="suspicious.urls")
class FindingsApiTest(TestCase):
    def setUp(self):
        self.cert, self.ciso = _user("cert", "CERT"), _user("ciso", "CISO")
        self.case, self.mail = _case(self.cert, 1)
        self.cve = Indicator.objects.get(kind="cve")
        self.client = APIClient()
        self.client.force_authenticate(self.cert)

    def _list(self, case=None):
        return self.client.get(reverse("investigation-findings", args=[(case or self.case).id]))

    def _mark(self, payload, indicator=None, case=None):
        args = [(case or self.case).id, (indicator or self.cve).id]
        return self.client.put(reverse("investigation-finding", args=args), payload, format="json")

    def test_a_finding_is_listed_marked_and_cleared(self):
        self.assertEqual(self._mark({"real": False}).status_code, 200)
        rows = {r["id"]: r for r in self._list().json()["findings"]}
        self.assertEqual((rows[self.cve.id]["value"], rows[self.cve.id]["real"]), ("CVE-2026-12345", False))
        self.assertEqual(Review.objects.get().reviewer, self.cert)
        self.assertEqual(self._mark({"real": None}).status_code, 200)
        self.assertFalse(Review.objects.exists())

    def test_bad_payloads_are_refused(self):
        for payload in ({}, {"real": "maybe"}, {"other": True}):
            with self.subTest(payload=payload):
                self.assertEqual(self._mark(payload).status_code, 400)

    def test_a_value_of_another_mail_is_not_found(self):
        other, mail = _case(self.cert, 2)
        store.save(mail, [])
        self.assertEqual(self._mark({"real": True}, case=other).status_code, 404)
        self.assertEqual(self._list(other).json()["findings"], [])

    def test_a_case_without_a_mail_has_no_findings(self):
        bare = Case.objects.create(reporter=self.cert, description="")
        self.assertEqual(self._list(bare).json(), {"findings": []})
        self.assertEqual(self._mark({"real": True}, case=bare).status_code, 404)

    def test_a_ciso_reads_but_does_not_mark_and_a_reporter_does_neither(self):
        self.client.force_authenticate(self.ciso)
        self.assertEqual(self._mark({"real": True}).status_code, 403)
        self.client.force_authenticate(User.objects.create_user(username="plain", password="pw-12345"))
        self.assertEqual(self._list().status_code, 403)
        self.assertEqual(self._mark({"real": True}).status_code, 403)

    def test_the_migrations_match_the_models(self):
        call_command("makemigrations", "ioc_extract", check=True, dry_run=True, verbosity=0)

    def test_form_data_without_an_answer_keeps_the_mark(self):
        self._mark({"real": True})
        url = reverse("investigation-finding", args=[self.case.id, self.cve.id])
        self.assertEqual(self.client.put(url, {"rea": "1"}, format="multipart").status_code, 400)
        self.assertTrue(Review.objects.get().real)

    def test_a_ciso_reads_only_within_their_scope(self):
        self.client.force_authenticate(self.ciso)
        CISOProfile.objects.update_or_create(user=self.ciso, defaults={"scope": "ALL"})
        self.assertEqual(self._list().status_code, 200)
        CISOProfile.objects.filter(user=self.ciso).update(scope="another-region")
        self.ciso.refresh_from_db()
        self.client.force_authenticate(User.objects.get(pk=self.ciso.pk))
        self.assertEqual(self._list().status_code, 404)
