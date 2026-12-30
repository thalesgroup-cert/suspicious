"""A relay without a login gets a real sender, and no server means no mail rather than an error."""
from unittest import mock

from django.test import SimpleTestCase

from score_process.score_utils.send_mail.acknowledge_service import AcknowledgementEmailService
from score_process.score_utils.send_mail.send_email_service import SendMailService
from score_process.score_utils.send_mail.service import MailNotificationService


class NoServerTests(SimpleTestCase):
    def test_no_server_sends_nothing(self):
        with mock.patch("score_process.score_utils.send_mail.send_email_service.smtplib.SMTP") as smtp:
            SendMailService.send_html({"server": ""}, sender="a@x.example", recipient="b@x.example",
                                      subject="s", html="h")
        smtp.assert_not_called()

    def test_the_acknowledgement_is_sent_from_the_sender_address(self):
        service = MailNotificationService(mock.Mock(email="soc@x.example"), mock.Mock())
        mail = mock.Mock(is_received=True, user_reception_informed=False)
        with mock.patch.object(service, "_can_notify", return_value=True), \
                mock.patch.object(service, "_get_profile", return_value=None), \
                mock.patch("score_process.score_utils.send_mail.service.build_user_infos"), \
                mock.patch("score_process.score_utils.send_mail.service.AcknowledgementEmailService") as ack:
            service.send_acknowledgement(mail)
        self.assertEqual(ack.call_args.kwargs["sender"], "soc@x.example")

    def test_without_sender_or_login_the_from_is_not_the_word_none(self):
        with mock.patch.object(AcknowledgementEmailService, "_load_config", return_value={"smtp": {}}), \
                mock.patch.object(AcknowledgementEmailService, "_load_template"):
            self.assertEqual(AcknowledgementEmailService().sender, "")
