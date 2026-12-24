"""Without TheHive, a challenge reaches the CERT users by mail: only the SMTP socket is faked here."""
import logging
import smtplib
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.test import TestCase

from case_handler.models import Case
from settings.models import RuntimeConfig
from tasp.services.challenge import CaseChallengeService


class CertMailTest(TestCase):
    def setUp(self):
        cache.clear()
        RuntimeConfig.objects.create(scope="backend", key="email.smtp", value={
            "server": "smtp.example", "port": 25, "username": "soc@corp.example"})
        group = Group.objects.get_or_create(name="CERT")[0]
        for name in ("one", "two"):
            User.objects.create_user(name, f"{name}@cert.example", "x").groups.add(group)
        reporter = User.objects.create_user("rep", "rep@corp.example", "x")
        self.case = Case.objects.create(description="", reporter=reporter, is_challenged=True)

    def _notify(self, **smtp_effects):
        with mock.patch("tasp.services.challenge.thehive_ready", return_value=False), \
             mock.patch("smtplib.SMTP") as smtp:
            smtp.return_value.sendmail.side_effect = smtp_effects.get("sendmail")
            CaseChallengeService(self.case, logging.getLogger("t")).notify()
        return smtp

    def test_a_case_without_a_mail_is_sent_to_every_cert_address(self):
        smtp = self._notify()
        self.assertEqual(smtp.call_args.args[:2], ("smtp.example", 25))
        sent = sorted(c.args[1] for c in smtp.return_value.sendmail.call_args_list)
        self.assertEqual(sent, ["one@cert.example", "two@cert.example"])

    def test_one_refused_address_does_not_stop_the_others(self):
        smtp = self._notify(sendmail=[smtplib.SMTPRecipientsRefused({}), None])
        self.assertEqual(smtp.return_value.sendmail.call_count, 2)

    def test_it_fails_loudly_when_nobody_could_be_told(self):
        with self.assertRaises(smtplib.SMTPException):
            self._notify(sendmail=smtplib.SMTPException("down"))
