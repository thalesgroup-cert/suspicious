"""A read-only API key reads and changes nothing."""
from django.contrib.admin.sites import site
from django.test import RequestFactory
from django.utils import timezone
from knox.models import AuthToken
from rest_framework.test import APITestCase

from api.authentication import KNOX_COOKIE_NAME
from api.serializers.investigations import private_addresses
from api.tests.test_service_token_scope import make
from case_handler.models import Case
from mail_feeder.models import Mail, MailHeader
from profiles.models import APIKey
from profiles.roles import sync_role_permissions


class ReadOnlyKeyTest(APITestCase):
    @classmethod
    def setUpTestData(cls):
        sync_role_permissions()

    def key(self, username, read_only):
        user, token = make(username, ["CERT"])
        APIKey.objects.create(auth_token=AuthToken.objects.get(user=user), read_only=read_only)
        return token

    def call(self, method, token, cookie=False, url="/api/profile/"):
        self.client.cookies.clear()
        self.client.credentials()
        if cookie:
            self.client.cookies[KNOX_COOKIE_NAME] = token
        else:
            self.client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        return getattr(self.client, method)(url)

    def test_a_read_only_key_reads(self):
        token = self.key("ro", True)
        for cookie in (False, True):
            with self.subTest(cookie=cookie):
                for method in ("get", "options"):
                    url = "/api/stats/total-cases/"
                    self.assertEqual(self.call(method, token, cookie, url).status_code, 200)

    def test_a_read_only_key_is_refused_reads_that_write_or_give_credentials(self):
        token, normal = self.key("ro", True), self.key("rw", False)
        for url in ("/api/profile/", "/api/profile/colors/", "/api/config/backend/", "/api/settings/email-feeder/",
                    "/api/cases/1/mail-preview.png"):
            with self.subTest(url=url):
                response = self.call("get", token, url=url)
                self.assertEqual(response.status_code, 403)
                self.assertIn("read only", response.content.decode())
                self.assertNotIn("read only", self.call("get", normal, url=url).content.decode())

    def test_a_read_only_key_is_refused_every_write_by_header_and_cookie(self):
        token = self.key("ro", True)
        for method in ("post", "put", "patch", "delete"):
            for cookie in (False, True):
                with self.subTest(method=method, cookie=cookie):
                    response = self.call(method, token, cookie)
                    self.assertEqual(response.status_code, 403)
                    self.assertIn("read only", str(response.data["detail"]))

    def test_a_normal_key_and_a_login_token_still_write(self):
        _, login = make("human", ["CERT"])
        for token in (self.key("rw", False), login):
            self.assertNotEqual(self.call("patch", token).status_code, 403)

    def test_me_says_whether_the_key_is_read_only(self):
        for name, read_only in (("ro", True), ("rw", False)):
            response = self.call("get", self.key(name, read_only), url="/api/auth/me/")
            self.assertIs(response.data["read_only_key"], read_only)
        _, login = make("human", ["CERT"])
        self.assertIs(self.call("get", login, url="/api/auth/me/").data["read_only_key"], False)

    def test_the_admin_sets_read_only_at_creation_and_not_after(self):
        admin = site._registry[APIKey]
        user, _ = make("boss")
        user.is_superuser = True
        request = RequestFactory().get("/")
        request.user = user
        form_class = admin.get_form(request)
        form = form_class(data={"user": user.pk, "expiration": "30", "read_only": "on"})
        self.assertTrue(form.is_valid(), form.errors)
        admin._notify_key_created = lambda *a: None
        self.addCleanup(vars(admin).pop, "_notify_key_created")
        key = APIKey()
        admin.save_model(request, key, form, change=False)
        self.assertTrue(APIKey.objects.get(pk=key.pk).read_only)
        edit = admin.get_form(request, key)(instance=key)
        self.assertTrue(edit.fields["read_only"].disabled)


class PrivateAddressesTest(APITestCase):
    def test_the_reporter_and_the_recipient_of_a_mail_case(self):
        user, _ = make("rep")
        user.email = "Rep@Corp.example"
        user.save()
        mail = Mail(to="victim@corp.example", reportedBy="Forwarder <fwd@corp.example>")
        link = type("Link", (), {"mail": mail})()
        case = Case(reporter=user)
        case._state.fields_cache["fileOrMail"] = link
        self.assertEqual(private_addresses(case),
                         ["fwd@corp.example", "rep@corp.example", "victim@corp.example"])

    def test_copies_and_malformed_values_are_kept(self):
        user, _ = make("rep")
        mail = Mail(to="vic@corp.example; two@corp.example", cc="o'brien@corp.example", bcc="b@corp.example",
                    reportedBy="fwd@corp.example")
        self.assertEqual(private_addresses(self.case(user, mail)), [
            "b@corp.example", "fwd@corp.example", "o'brien@corp.example", "two@corp.example", "vic@corp.example"])

    def test_the_stored_header_gives_the_recipient_the_column_lost(self):
        user, _ = make("rep")
        header = MailHeader.objects.create(fuzzy_hash="1", header_value=str({
            "From": "bad@evil.example", "To": "Müller, Jörg <vic@corp.example>", "CC": "cc@corp.example"}))
        mail = Mail(to="müller", mail_header=header)
        self.assertEqual(private_addresses(self.case(user, mail)), ["cc@corp.example", "vic@corp.example"])

    def test_an_unreadable_header_is_ignored(self):
        user, _ = make("rep")
        for text in ("not a dict", "[1]", "{"):
            header = MailHeader.objects.create(fuzzy_hash=text, header_value=text)
            self.assertEqual(private_addresses(self.case(user, Mail(mail_header=header))), [])

    def test_a_shared_header_is_read_only_when_its_mails_name_the_same_people(self):
        user, _ = make("rep")
        header = MailHeader.objects.create(fuzzy_hash="2", header_value=str({"To": "vic@corp.example"}))
        first = Mail.objects.create(subject="s", to="x", reportedBy="r", date=timezone.now(), mail_header=header)
        Mail.objects.create(subject="s", to="x", reportedBy="r", date=timezone.now(), mail_header=header)
        self.assertIn("vic@corp.example", private_addresses(self.case(user, first)))
        Mail.objects.create(subject="s", to="other", reportedBy="r", date=timezone.now(), mail_header=header)
        self.assertNotIn("vic@corp.example", private_addresses(self.case(user, first)))

    def case(self, user, mail):
        case = Case(reporter=user)
        case._state.fields_cache["fileOrMail"] = type("Link", (), {"mail": mail})()
        return case
