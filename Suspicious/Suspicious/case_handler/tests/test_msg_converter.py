"""Converting an Outlook .msg to .eml keeps the sender, and a mail without a sender is still read."""
import os
import tempfile
from email import message_from_bytes, policy
from email.message import Message
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from case_handler.case_utils.form_handlers.mail import converters
from mail_feeder.email_parser.parser import parse_email


def fake_msg(sender="Felix Herrenschmidt", header=None, sender_email="", **over):
    h = None
    if header is not None:
        h = Message()
        for k, v in header.items():
            h[k] = v
    return SimpleNamespace(
        sender=sender, senderEmail=sender_email, to="soc@meridian.example", cc="", subject="Invoice", body="Please pay",
        attachments=[], header=h, **over)


def convert(msg):
    with tempfile.TemporaryDirectory() as d, mock.patch.object(converters.extract_msg, "Message", return_value=msg):
        eml = converters.convert_msg_to_eml(os.path.join(d, "x.msg"))
        raw = open(eml, "rb").read()
    return message_from_bytes(raw, policy=policy.default)


class MsgConverterTest(SimpleTestCase):
    def test_the_sender_comes_from_the_original_headers_when_the_msg_only_has_a_display_name(self):
        out = convert(fake_msg(header={"From": "Felix <felix@meridian.example>", "Date": "Tue, 01 Dec 2026 09:00:00 +0000",
                                       "Message-ID": "<abc@meridian.example>", "Reply-To": "help@meridian.example"}))
        self.assertEqual(out["From"], "Felix <felix@meridian.example>")
        self.assertEqual((out["Date"], out["Message-ID"], out["Reply-To"]),
                         ("Tue, 01 Dec 2026 09:00:00 +0000", "<abc@meridian.example>", "help@meridian.example"))

    def test_without_transport_headers_it_falls_back_to_what_the_msg_says(self):
        self.assertEqual(convert(fake_msg(sender="Felix <felix@meridian.example>"))["From"], "Felix <felix@meridian.example>")
        self.assertEqual(convert(fake_msg(sender="Felix H", sender_email="felix@meridian.example"))["From"], "felix@meridian.example")
        self.assertIn("Felix H", convert(fake_msg(sender="Felix H"))["From"])
        self.assertIsNone(convert(fake_msg(sender="", header={"Subject": "x"}))["Date"])

    def test_a_header_the_mail_library_refuses_is_left_out_not_fatal(self):
        out = convert(fake_msg(header={"From": "a@b.test", "Message-ID": "<ok@b.test>"}))
        self.assertEqual(out["Message-ID"], "<ok@b.test>")
        with mock.patch.object(converters, "_original_header", side_effect=lambda m, n: "bad\r\nInjected: 1" if n == "Date" else ""):
            self.assertIsNone(convert(fake_msg())["Date"])

    def test_a_msg_with_no_address_anywhere_still_becomes_a_parsed_email(self):
        """The reported failure: the .msg gave no sender at all, the converter wrote an empty From, the parser raised and no case
        was created."""
        out = convert(fake_msg(sender=""))
        with tempfile.TemporaryDirectory() as d:
            data = parse_email(out, d, "ref-1", reported_by="felix@meridian.example")
        self.assertEqual(data.from_addr, "")
        self.assertEqual(data.reportedSubject, "Invoice")
        self.assertIn("Please pay", data.reportedText[0])
