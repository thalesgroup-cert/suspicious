from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase

from score_process.score_utils.send_mail import modification_service
from score_process.score_utils.send_mail.models import EmailSubjectsConfig, SuspiciousConfig
from score_process.score_utils.send_mail.modification_service import ModificationEmailService
from score_process.score_utils.send_mail.service import MailNotificationService

CONFIG = {"links": {"submissions": "https://portal.test/s", "glossary": "g", "inquiry": "i", "inquiry_text": "t"},
          "content": {"team_name": "CERT"}, "logos": {}, "socials": {}, "smtp": {}}


def case(results="Dangerous"):
    return MagicMock(id=12, results=results, fileOrMail=None, nonFileIocs=None, verdict_explanation=None)


def render(reassessed, previous=""):
    with patch.object(modification_service, "load_email_config", return_value=CONFIG):
        service = ModificationEmailService("subject", "cert@x.test", "r@x.test", "Alice", case(),
                                           reassessed=reassessed, previous_result=previous)
        return service.render_html(subject="subject", recipient_name="Alice")


class ReassessedTemplateTests(TestCase):
    def test_the_reassessed_wording_says_it_was_automatic_and_what_it_was_before(self):
        html = render(True, "Safe")
        self.assertIn("analysed your submission again", html)
        self.assertIn("(it was Safe)", html)
        self.assertIn("automatic second analysis", html)
        self.assertNotIn("cybersecurity engineer", html)
        self.assertNotIn("issued following analyst review", html)

    def test_the_analyst_review_mail_is_unchanged(self):
        html = render(False)
        self.assertIn("Following a first automated analysis", html)
        self.assertIn("issued following analyst review", html)
        self.assertNotIn("analysed your submission again", html)

    def test_a_previous_verdict_that_is_not_known_is_left_out(self):
        self.assertNotIn("(it was", render(True, ""))


class SendReassessedTests(TestCase):
    def setUp(self):
        self.svc = MailNotificationService(
            SuspiciousConfig(email="cert@x.test"),
            EmailSubjectsConfig(acknowledgement="a", review="r", final="f"))
        self.user = get_user_model().objects.create(username="bob", email="bob@x.test")

    def test_the_default_subject_names_the_case_and_the_verdict(self):
        fake = MagicMock(id=5, results="Dangerous", reporter=self.user)
        with patch("score_process.score_utils.send_mail.service.ModificationEmailService") as email:
            self.svc.send_reassessed(fake, "Safe")
        kwargs = email.call_args.kwargs
        self.assertTrue(kwargs["reassessed"])
        self.assertEqual(kwargs["previous_result"], "Safe")
        self.assertEqual(kwargs["subject"], "Suspicious: case #5 was analysed again: Dangerous")
        email.return_value._send_action.assert_called_once()

    def test_the_system_mailbox_and_a_reporter_without_address_get_nothing(self):
        for email in ("cert@x.test", ""):
            user = get_user_model().objects.create(username=f"u{len(email)}", email=email)
            with patch("score_process.score_utils.send_mail.service.ModificationEmailService") as service:
                self.svc.send_reassessed(MagicMock(id=6, results="Dangerous", reporter=user), "Safe")
            service.assert_not_called()
