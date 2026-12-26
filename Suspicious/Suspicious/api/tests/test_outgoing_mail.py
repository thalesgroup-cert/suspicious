"""Outgoing mail on the Settings page: Admins and superusers only."""
import copy
from unittest import mock

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase

from api.tests.test_mailboxes import SecretStoreMixin, client_for
from settings.config import get_section
from settings.models import RuntimeConfig, SettingChange
from suspicious import _config_common
from suspicious.secrets import _write_to_db

URL = "/api/settings/outgoing-mail/"
TEST = URL + "test/"
SERVER = {"server": "smtp.corp.example", "port": 587, "tls": True, "username": "robot@corp.example"}


class OutgoingMailTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.file = _config_common.load_defaults()
        patcher = mock.patch("suspicious._config_common.load_settings", lambda: self.file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.admin = client_for("adm", "Admin", email="adm@corp.example")

    def put(self, **body):
        return self.admin.put(URL, body, format="json")

    def test_only_admins_reach_it(self):
        cert = client_for("cert", "CERT")
        self.assertEqual(cert.get(URL).status_code, 403)
        self.assertEqual(cert.put(URL, {}, format="json").status_code, 403)
        self.assertEqual(cert.post(TEST, {}, format="json").status_code, 403)

    def test_saves_and_never_returns_the_password(self):
        res = self.put(smtp={**SERVER, "password": "pw-made-up"}, sender="soc@corp.example",
                       content={"team_name": "Blue Team"}, links={"glossary": "https://glossary.example"},
                       socials={"linkedin": "https://social.example/a"}, templates={"final": "Done {case_id}"})
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data["smtp"], {**SERVER, "has_password": True})
        self.assertNotIn("pw-made-up", str(res.data) + str(list(SettingChange.objects.values())))
        self.assertEqual(get_section("email.smtp")["password"], "pw-made-up")
        self.assertEqual(get_section("email")["content"]["team_name"], "Blue Team")
        self.assertEqual(get_section("branding")["contact_email"], "soc@corp.example")
        self.assertEqual(get_section("email")["templates"]["final"], "Done {case_id}")
        self.assertEqual(res.data["socials"]["linkedin"], "https://social.example/a")
        self.assertEqual(res.data["socials"]["youtube"], "")

    def test_saving_back_what_is_shown_changes_nothing_and_asks_no_password(self):
        self.file["email"]["smtp"] = {"server": "old.corp.example", "username": "u@corp.example",
                                      "password": "from-the-file"}
        shown = self.admin.get(URL).data
        self.assertTrue(shown["smtp"].pop("has_password"))
        self.assertEqual(self.put(**shown).status_code, 200)
        self.assertEqual(get_section("email.smtp")["password"], "from-the-file")

    def test_the_password_is_asked_again_when_it_would_go_elsewhere(self):
        self.put(smtp={**SERVER, "password": "pw-made-up"})
        for change in ({"server": "evil.example"}, {"port": 25}, {"tls": False}, {"username": "other@corp.example"}):
            with self.subTest(change=change):
                for call in (self.put(smtp={**SERVER, **change}),
                             self.admin.post(TEST, {"smtp": {**SERVER, **change}}, format="json")):
                    self.assertEqual(call.status_code, 400)
                    self.assertIn("password", call.data["error"].lower())
        self.assertEqual(get_section("email.smtp")["server"], "smtp.corp.example")

    def test_a_relay_without_a_login_needs_no_password(self):
        self.assertEqual(self.put(smtp={**SERVER, "username": ""}).status_code, 200)

    def test_refuses_what_would_break_a_mail(self):
        for body in ({"smtp": {**SERVER, "server": "a b"}}, {"smtp": {**SERVER, "port": 70000}},
                     {"sender": "not-an-address"}, {"links": {"submissions": "javascript:alert(1)"}},
                     {"links": {"inquiry": "ftp://x.example"}}, {"socials": {"linkedin": "x"}},
                     {"templates": {"final": "{result}"}}, {"templates": {"review": "{case_id.__class__}"}},
                     {"templates": {"review": "a\nBcc: x"}}, {"templates": {"review": ""}},
                     {"content": {"footer": ["x"]}}, {"nope": 1}):
            with self.subTest(body=body):
                self.assertEqual(self.put(**body).status_code, 400)
        self.assertFalse(SettingChange.objects.exists())

    def test_a_deploy_keeps_what_the_page_saved(self):
        self.file["email"]["content"] = {"team_name": "From the file", "footer": "File footer"}
        self.put(content={"team_name": "From the page"})
        with mock.patch("settings.management.commands.seed_config.load_file", return_value=copy.deepcopy(self.file)), \
                mock.patch("settings.management.commands.seed_config.load_settings") as cached, \
                mock.patch("settings.management.commands.seed_config.settings_get",
                           lambda key, default=None: _config_common.dotted_get(self.file, key, default)):
            cached.cache_clear.return_value = None
            call_command("seed_config", stdout=mock.Mock())
        self.assertEqual(get_section("email")["content"]["team_name"], "From the page")

    def test_a_save_keeps_the_four_server_values_the_page_showed(self):
        self.put(smtp={"server": "smtp.corp.example", "port": 587, "tls": False, "username": "",
                       "password": ""})
        saved = RuntimeConfig.objects.get(key="email.smtp").value
        self.assertEqual((saved["port"], saved["tls"], saved["username"]), (587, False, ""))

    def test_the_stored_password_does_not_follow_a_server_changed_in_the_file(self):
        self.file["email"]["smtp"] = {"server": "a.example", "port": 587, "tls": True, "username": "u@a.example",
                                      "password": "a-password"}
        self.put(smtp={"server": "a.example", "port": 587, "tls": True, "username": "u@a.example",
                       "password": "typed-on-the-page"})
        self.assertEqual(get_section("email.smtp")["password"], "typed-on-the-page")
        self.assertNotIn("password_server", get_section("email.smtp"))
        row = RuntimeConfig.objects.get(key="email.smtp")
        row.value = {**row.value, "server": "b.example"}  # as a deploy would, from a changed settings.json
        row.save()
        cache.clear()
        self.assertEqual(get_section("email.smtp")["password"], "a-password")

    def test_prefer_settings_keeps_the_password_of_the_file(self):
        self.put(smtp={**SERVER, "password": "typed-on-the-page"})
        self.file["email"]["smtp"] = {**self.file["email"].get("smtp", {}), "server": SERVER["server"],
                                      "password": "from-the-file"}
        with mock.patch.dict("os.environ", {"SECRETS_PREFER_SETTINGS": "1"}):
            self.assertEqual(get_section("email.smtp")["password"], "from-the-file")

    def test_an_emptied_server_needs_no_password(self):
        self.put(smtp={**SERVER, "password": "pw-made-up"})
        self.assertEqual(self.put(smtp={**SERVER, "server": ""}).status_code, 200)

    def test_a_server_without_a_sender_is_refused(self):
        self.file["branding"]["contact_email"] = ""
        res = self.put(smtp={**SERVER, "username": ""})
        self.assertEqual(res.status_code, 400)
        self.assertIn("Sender", res.data["error"])

    def send(self, **body):
        return self.admin.post(TEST, {"smtp": {**SERVER, "password": "pw-made-up"}, "sender": "soc@corp.example",
                                      **body}, format="json")

    def test_the_test_mail_goes_to_the_one_who_asks(self):
        with mock.patch("score_process.score_utils.send_mail.send_email_service.smtplib.SMTP") as smtp:
            res = self.send()
        self.assertEqual((res.data["ok"], res.data["recipient"]), (True, "adm@corp.example"))
        sender, recipient, _ = smtp.return_value.sendmail.call_args.args
        self.assertEqual((sender, recipient), ("soc@corp.example", "adm@corp.example"))
        smtp.return_value.starttls.assert_called_once()
        smtp.return_value.login.assert_called_once_with(user="robot@corp.example", password="pw-made-up")

    def test_each_failing_step_is_named_without_the_servers_words(self):
        for step, broken in (("connect", None), ("encryption", "starttls"), ("login", "login"), ("send", "sendmail")):
            with self.subTest(step=step), \
                    mock.patch("score_process.score_utils.send_mail.send_email_service.smtplib.SMTP") as smtp:
                if broken is None:
                    smtp.side_effect = OSError("internal detail")
                else:
                    getattr(smtp.return_value, broken).side_effect = OSError("internal detail")
                res = self.send()
                self.assertEqual((res.data["ok"], res.data["step"]), (False, step))
                self.assertNotIn("internal detail", res.data["error"])

    def test_a_test_uses_the_stored_password_for_the_stored_server(self):
        self.put(smtp={**SERVER, "password": "pw-made-up"})
        _write_to_db("integrations.smtp.password", "changed-elsewhere")
        with mock.patch("score_process.score_utils.send_mail.send_email_service.smtplib.SMTP") as smtp:
            self.admin.post(TEST, {"smtp": SERVER, "sender": "soc@corp.example"}, format="json")
        smtp.return_value.login.assert_called_once_with(user="robot@corp.example", password="changed-elsewhere")

    def test_an_account_without_an_address_is_told_so(self):
        other = client_for("adm2", "Admin")
        res = other.post(TEST, {"smtp": SERVER}, format="json")
        self.assertEqual(res.status_code, 400)
        self.assertIn("address", res.data["error"])
