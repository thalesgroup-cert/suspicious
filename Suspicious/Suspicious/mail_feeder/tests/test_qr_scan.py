from unittest.mock import MagicMock, patch

import requests
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from mail_feeder.email_handler.email_handler import EmailHandlerService
from mail_feeder.models import Mail, MailArtifact
from mail_feeder.utils.email_observables.models import ObservablesResult
from mail_feeder.utils.email_observables.services import EmailObservablesService
from mail_feeder.utils.email_preview.eml2png_renderer import Eml2PngRenderer


def _resp(status=200, payload=None, bad_json=False):
    r = MagicMock(status_code=status)
    if bad_json:
        r.json.side_effect = ValueError("not json")
    else:
        r.json.return_value = payload
    return r


class ScanQrClientTest(SimpleTestCase):
    def scan(self, **kw):
        with patch("mail_feeder.utils.email_preview.eml2png_renderer.requests.Session") as sess:
            post = sess.return_value.__enter__.return_value.post
            if "exc" in kw:
                post.side_effect = kw["exc"]
            else:
                post.return_value = kw["resp"]
            out = Eml2PngRenderer().scan_qr(b"\x89PNG...")
            return out, post

    def test_the_decoded_texts_come_back_and_the_call_goes_to_the_renderer_scan_route(self):
        out, post = self.scan(resp=_resp(payload={"codes": [{"text": "https://a.test/x", "format": "QRCode"}, {"text": ""}], "count": 1}))
        self.assertEqual(out, ["https://a.test/x"])
        self.assertTrue(post.call_args.args[0].endswith("/scan"))
        self.assertEqual(post.call_args.kwargs["headers"], {"Content-Type": "image/png"})

    def test_every_failure_means_no_codes_and_never_raises(self):
        for kw in ({"resp": _resp(503)}, {"resp": _resp(422)}, {"resp": _resp(bad_json=True)},
                   {"resp": _resp(payload=["unexpected"])}, {"exc": requests.ConnectionError("down")},
                   {"exc": requests.Timeout()}):
            with self.subTest(kw=list(kw)):
                self.assertEqual(self.scan(**kw)[0], [])


class RecordQrCodesTest(TestCase):
    def setUp(self):
        self.mail = Mail.objects.create(subject="s", mail_from="a@x.test", date=timezone.now(), mail_id="m1")
        self.handler = EmailHandlerService()

    def record(self, texts):
        self.handler.preview_renderer = MagicMock(scan_qr=MagicMock(return_value=texts))
        self.handler._record_qr_codes(self.mail, b"png")
        self.mail.refresh_from_db()

    def test_a_web_address_becomes_a_url_artifact_and_a_flag(self):
        self.record(["https://qr.evil-pay.com/pay?id=7"])
        self.assertEqual(self.mail.content_flags, [{"flag": "qr_code", "detail": "https://qr.evil-pay.com/pay?id=7"}])
        art = MailArtifact.objects.get(mail=self.mail)
        self.assertEqual(art.artifactIsUrl.url.address, "https://qr.evil-pay.com/pay?id=7")

    def test_other_payloads_are_flagged_but_not_made_into_urls(self):
        self.record(["WIFI:S:corp;T:WPA;P:secret;;", "tel:+33123456789", "http://ok.evil-pay.com/a"])
        self.assertEqual(MailArtifact.objects.filter(mail=self.mail).count(), 1)
        self.assertIn("tel:+33123456789", self.mail.content_flags[0]["detail"])

    def test_no_code_changes_nothing(self):
        self.record([])
        self.assertEqual(self.mail.content_flags, [])
        self.assertFalse(MailArtifact.objects.filter(mail=self.mail).exists())

    def test_an_older_qr_flag_is_replaced_and_other_flags_kept(self):
        self.mail.content_flags = [{"flag": "hidden_text", "detail": "x"}, {"flag": "qr_code", "detail": "old"}]
        self.mail.save()
        self.record(["https://new.example/"])
        self.assertEqual([f["flag"] for f in self.mail.content_flags], ["hidden_text", "qr_code"])
        self.assertEqual(self.mail.content_flags[1]["detail"], "https://new.example/")

    def test_the_detail_is_capped(self):
        self.record(["https://x.example/" + "a" * 2000])
        self.assertLessEqual(len(self.mail.content_flags[0]["detail"]), 500)


class RichObservablesKeepTheQrFlagTest(TestCase):
    def test_flags_from_the_parser_are_merged_not_overwritten(self):
        mail = Mail.objects.create(subject="s", mail_from="a@x.test", date=timezone.now(), mail_id="m2",
                                   content_flags=[{"flag": "qr_code", "detail": "https://q.example/"}])
        svc = EmailObservablesService()
        result = ObservablesResult(content_flags=[{"flag": "hidden_text", "detail": "h"}])
        with patch.object(EmailObservablesService, "extract_observables", return_value=result):
            svc.handle_rich_observables("m2", mail, {}, "/tmp")
        mail.refresh_from_db()
        self.assertEqual({f["flag"] for f in mail.content_flags}, {"qr_code", "hidden_text"})
