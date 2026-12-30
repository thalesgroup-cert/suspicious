"""A web upload with headers over the limit reaches the parsers only as the stand-in."""
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from case_handler.case_utils.form_handlers.mail import mail_form
from common import mail_limits

BIG = "a" * (mail_limits.MAX_HEADER + 1)
NORMAL = b"From: s@evil.example\nSubject: hello\n\nbody\n"
OVERSIZED = b"From: s@evil.example\nX-A: " + BIG.encode() + b"\n\nbody\n"


def outlook(headers="", subject="hello"):
    return SimpleNamespace(headerText=headers, subject=subject, to="t@corp.example", cc=None,
                           sender="s@evil.example", close=lambda: None)


class WebUploadLimitTests(SimpleTestCase):
    def upload(self, name, content, msg=None):
        """What the handler leaves in user_submission.eml before parsing, and whether a conversion ran."""
        seen = {}

        def capture(handler, parsed, prefix, local_dir):
            seen["eml"] = (Path(local_dir) / "user_submission.eml").read_bytes()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(content)
            handler = mail_form.MailFormHandler.__new__(mail_form.MailFormHandler)
            handler.user = SimpleNamespace(username="rep@corp.example")
            handler.base_path = Path(tmp) / "cases"
            handler.minio = SimpleNamespace(client=None)

            def convert(source):
                out = Path(source).with_suffix(".eml")
                out.write_bytes(NORMAL)
                return str(out)

            with mock.patch.object(mail_form.ProcessEmailService, "process_submitted_email", capture), \
                    mock.patch.object(mail_form, "convert_msg_to_eml", side_effect=convert) as converted, \
                    mock.patch("extract_msg.openMsg", return_value=msg or outlook()):
                handler.handle(SimpleNamespace(name=name, temporary_file_path=lambda: str(path)))
        return seen["eml"], converted.called

    def test_normal_eml_is_untouched(self):
        self.assertEqual(self.upload("m.eml", NORMAL)[0], NORMAL)

    def test_oversized_eml_becomes_the_stand_in(self):
        self.assertTrue(mail_limits.is_refused_stand_in(self.upload("m.eml", OVERSIZED)[0]))

    def test_normal_msg_is_converted(self):
        self.assertEqual(self.upload("m.msg", b"ole"), (NORMAL, True))

    def test_msg_with_oversized_stored_headers_is_not_converted(self):
        eml, converted = self.upload("m.msg", b"ole-bytes", outlook(headers="X-A: " + BIG))
        self.assertFalse(converted)
        self.assertTrue(mail_limits.is_refused_stand_in(eml))
        self.assertIn(b"original.msg", eml)

    def test_msg_with_an_oversized_field_is_not_converted(self):
        eml, converted = self.upload("m.msg", b"ole", outlook(subject=BIG))
        self.assertFalse(converted)
        self.assertTrue(mail_limits.is_refused_stand_in(eml))
