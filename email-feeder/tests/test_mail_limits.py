"""A fetched mail with headers over the limit reaches the parsers only as the stand-in."""
import email
import logging
import pathlib
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from classes.services import mail_limits
from classes.services.mailbox_service import Mailbox

BIG = "a" * (mail_limits.MAX_HEADER + 1)
OVERSIZED = ("From: s@evil.example\nSubject: bad\nX-A: " + BIG + "\n\nbody\n").encode()
REPORTER = b"From: rep@corp.example\nSubject: report\nContent-Type: multipart/mixed; boundary=b\n\n--b\n"


def forwarding(part: bytes) -> bytes:
    return REPORTER + part + b"\n--b--\n"


class MailLimitTest(unittest.TestCase):
    def submissions(self, raw):
        """The mails process_unseen_email hands on, with the stored .eml of each."""
        service = Mailbox.__new__(Mailbox)
        client = MagicMock()
        client.fetch.return_value = ("OK", [(b"1", raw)])
        with tempfile.TemporaryDirectory() as tmp:
            service._Mailbox__mail_client = client
            service._Mailbox__logger = logging.getLogger("test")
            service._Mailbox__tmp_path = tmp
            found = service.process_unseen_email(b"1")
            stored = [next(pathlib.Path(m.case_path).glob("*.eml")).read_bytes() for m in found]
        return found, stored

    def test_the_copy_matches_the_backend_file(self):
        here = pathlib.Path(mail_limits.__file__)
        backend = here.parents[3] / "Suspicious/Suspicious/common/mail_limits.py"
        if not backend.exists():
            self.skipTest("feeder checked out alone")
        self.assertEqual(here.read_bytes(), backend.read_bytes())

    def test_oversized_reporter_mail_is_one_report_of_the_stand_in(self):
        found, stored = self.submissions(OVERSIZED)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].reported_by, "s@evil.example")
        self.assertTrue(mail_limits.is_refused_stand_in(stored[0]))

    def test_oversized_attached_mail_keeps_the_reporter(self):
        found, stored = self.submissions(forwarding(b"Content-Type: message/rfc822\n\n" + OVERSIZED))
        self.assertEqual([m.reported_by for m in found], ["rep@corp.example"])
        self.assertTrue(mail_limits.is_refused_stand_in(stored[0]))

    def test_outlook_attachment_with_oversized_headers_is_not_converted(self):
        msg = MagicMock(headerText="X-A: " + BIG, subject="s", to="t@corp.example", cc=None, sender="s@evil.example")
        part = b'Content-Type: application/vnd.ms-outlook\nContent-Disposition: attachment; filename="m.msg"\n\nole'
        with patch("extract_msg.openMsg", return_value=msg), \
                patch.object(Mailbox, "_convert_msg_to_email", side_effect=RuntimeError) as convert:
            found, stored = self.submissions(forwarding(part))
        convert.assert_not_called()
        self.assertTrue(mail_limits.is_refused_stand_in(stored[0]))
