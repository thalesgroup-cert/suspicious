"""Two mails from one sender in the same second get their own working folder."""
import logging
from unittest import mock

from classes.services.mailbox_service import Mailbox

RAW = b"From: Jordan <jordan.kim@meridian.example>\r\nTo: suspicious@meridian.example\r\nSubject: Fwd\r\n\r\nbody\r\n"


def _mailbox(tmp_path):
    mb = Mailbox.__new__(Mailbox)
    mb._Mailbox__logger = logging.getLogger("test")
    mb._Mailbox__tmp_path = tmp_path
    mb._Mailbox__mail_client = mock.MagicMock()
    mb._Mailbox__mail_client.fetch.return_value = (None, [(b"1", RAW)])
    return mb


def _folders(tmp_path):
    return sorted(p.name for p in tmp_path.iterdir() if p.is_dir())


def test_same_sender_same_second_gets_two_folders(tmp_path):
    mb = _mailbox(tmp_path)
    with mock.patch.object(Mailbox, "_parse_email_data", side_effect=RuntimeError("stop after the folder is made")):
        for email_id, ref in ((b"1", "261201133123-f39b1ed7fba2"), (b"2", "261201133123-d29f0eb5c4d7")):
            try:
                mb.process_inbox_email(email_id, ref)
            except RuntimeError:
                pass
    assert _folders(tmp_path) == [
        "jordan.kim-submission-261201133123-d29f0eb5c4d7",
        "jordan.kim-submission-261201133123-f39b1ed7fba2",
    ]


def test_a_hostile_reference_cannot_leave_the_working_directory(tmp_path):
    mb = _mailbox(tmp_path)
    with mock.patch.object(Mailbox, "_parse_email_data", side_effect=RuntimeError("stop")):
        try:
            mb.process_inbox_email(b"1", "../../etc/261201133123-abc")
        except RuntimeError:
            pass
    assert all(p.resolve().parent == tmp_path.resolve() for p in tmp_path.iterdir())
