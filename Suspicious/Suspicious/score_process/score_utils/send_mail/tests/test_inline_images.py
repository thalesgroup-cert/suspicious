"""Mail images travel as inline attachments, and a mail goes out with or without them."""
import base64
import email
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, TestCase

from common.storage.base import StoreError
from score_process.score_utils.send_mail.inline_images import inline_images
from score_process.score_utils.send_mail.send_email_service import SendMailService
from score_process.score_utils.send_mail.utils import load_email_config

PNG = base64.b64encode(b"\x89PNG-one").decode()
SVG = base64.b64encode(b"<svg/>").decode()


class InlineImagesTests(SimpleTestCase):
    def test_each_distinct_data_image_is_attached_once(self):
        html = (f'<img src="data:image/png;base64,{PNG}" alt="a"><img alt="b" src=\'data:image/png;base64,{PNG}\'>'
                f'<img src="data:image/svg+xml;base64,{SVG}">')
        out, parts = inline_images(html)
        self.assertNotIn("data:image", out)
        self.assertEqual([p.get_content_type() for p in parts], ["image/png", "image/svg+xml"])
        for part in parts:
            self.assertTrue(part["Content-Disposition"].startswith("inline"))
            self.assertIn("cid:" + part["Content-ID"].strip("<>"), out)
        self.assertEqual(out.count("cid:" + parts[0]["Content-ID"].strip("<>")), 2)
        self.assertEqual(parts[0].get_payload(decode=True), b"\x89PNG-one")

    def test_other_sources_are_left_alone(self):
        html = '<img src="https://x.example/a.png"><img src="data:image/png;base64,@@@">'
        self.assertEqual(inline_images(html), (html, []))


class BuiltMailTests(SimpleTestCase):
    def _build(self, html):
        service = SendMailService("h", 25, "", "")
        service._SendMailService__server = server = mock.MagicMock()
        service.publish_email("s", "from@suspicious.example", "to@suspicious.example", html)
        self.assertEqual(server.sendmail.call_args.args[1], "to@suspicious.example")
        return email.message_from_string(server.sendmail.call_args.args[2])

    def test_a_mail_with_an_image(self):
        msg = self._build(f'<p>Hello</p><img src="data:image/png;base64,{PNG}">')
        self.assertEqual(msg.get_content_type(), "multipart/alternative")
        plain, related = msg.get_payload()
        self.assertEqual((plain.get_content_type(), related.get_content_type()), ("text/plain", "multipart/related"))
        self.assertIn(b"Hello", plain.get_payload(decode=True))
        self.assertEqual([p.get_content_type() for p in related.get_payload()], ["text/html", "image/png"])

    def test_a_mail_without_an_image_is_as_before(self):
        msg = self._build("<p>Hello</p>")
        self.assertEqual([p.get_content_type() for p in msg.get_payload()], ["text/plain", "text/html"])


class CompanyLogoTests(TestCase):
    def test_the_logo_comes_from_the_store_not_the_settings(self):
        with mock.patch("common.branding.data_uri", return_value="data:image/png;base64,QQ==") as uri:
            logos = load_email_config()["logos"]
        uri.assert_called_once_with("company")
        self.assertEqual(logos, dict.fromkeys(("company", "company-png", "company-svg"), "data:image/png;base64,QQ=="))

    def test_a_failing_store_gives_no_logo(self):
        with mock.patch("common.branding.get_store", side_effect=StoreError("unavailable", "down")):
            self.assertEqual(set(load_email_config()["logos"].values()), {""})

    def test_a_rendered_mail_shows_the_uploaded_logo(self):
        from score_process.score_utils.send_mail.tests.test_reassessed_mail import case
        from score_process.score_utils.send_mail.modification_service import ModificationEmailService

        with mock.patch("common.branding.data_uri", return_value="data:image/png;base64,QQ=="):
            service = ModificationEmailService("s", "cert@x.example", "r@x.example", "Alice", case())
            html = service.render_html(subject="s", recipient_name="Alice")
        self.assertIn('<img src="data:image/png;base64,QQ=="', html)

    def test_the_challenge_mail_uses_the_same_logo(self):
        from connectors.contrib.thehive.challenge import ChallengeToTheHiveService

        service = ChallengeToTheHiveService.__new__(ChallengeToTheHiveService)
        service.config = {"email": {"logos": {"company": "from-the-file"}}}
        service.subject, service.case = "s", SimpleNamespace(fileOrMail=None)
        service.challenger = mock.MagicMock()
        service.challenger.groups.all.return_value = []
        with mock.patch("common.branding.data_uri", return_value="data:image/png;base64,QQ=="), \
             mock.patch.object(ChallengeToTheHiveService, "_build_case_context", return_value={}):
            self.assertEqual(service._context()["logos"], {"company": "data:image/png;base64,QQ=="})
