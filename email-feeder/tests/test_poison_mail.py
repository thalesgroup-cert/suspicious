"""A mail the parser cannot read is given up after a few tries; a transient failure never loses a mail."""
import email.errors
import logging
import unittest
from unittest.mock import MagicMock

import classes.models.mail_exceptions
from classes.services.mailbox_service import MAX_POISON_TRIES, Mailbox


def service(side_effect):
    s = Mailbox.__new__(Mailbox)
    s._Mailbox__logger = logging.getLogger("test-poison")
    s._Mailbox__mail_client = MagicMock()
    s.process_unseen_email = MagicMock(side_effect=side_effect)
    s.mark_emails_as_seen = MagicMock()
    return s


class PoisonMailTest(unittest.TestCase):
    def cycles(self, s, ids, n):
        for _ in range(n):
            s.process_unseen_emails(ids)

    def test_an_unreadable_mail_is_marked_seen_after_the_limit_and_not_before(self):
        s = service(email.errors.HeaderWriteError("folded header contains newline"))
        self.cycles(s, [b"62"], MAX_POISON_TRIES - 1)
        s.mark_emails_as_seen.assert_not_called()
        self.cycles(s, [b"62"], 1)
        s.mark_emails_as_seen.assert_called_once_with([b"62"])

    def test_a_transient_failure_is_never_given_up(self):
        for error in (OSError("storage down"), classes.models.mail_exceptions.MailboxOperationError("imap"), ConnectionError("x")):
            with self.subTest(error=type(error).__name__):
                s = service(error)
                self.cycles(s, [b"7"], MAX_POISON_TRIES * 3)
                s.mark_emails_as_seen.assert_not_called()

    def test_a_success_clears_the_count(self):
        bad = email.errors.HeaderWriteError("x")
        s = service([bad] * (MAX_POISON_TRIES - 1) + [[]] + [bad] * (MAX_POISON_TRIES - 1))
        self.cycles(s, [b"5"], MAX_POISON_TRIES * 2 - 1)
        s.mark_emails_as_seen.assert_not_called()

    def test_a_good_mail_after_a_bad_one_is_still_processed(self):
        good = ["response"]
        s = service(lambda eid: (_ for _ in ()).throw(email.errors.HeaderWriteError("x")) if eid == b"62" else good)
        out = s.process_unseen_emails([b"62", b"63"])
        self.assertEqual(out, good)

    def test_giving_up_is_logged_once(self):
        s = service(email.errors.HeaderWriteError("x"))
        with self.assertLogs("test-poison", level="ERROR") as logs:
            self.cycles(s, [b"62"], MAX_POISON_TRIES + 2)
        self.assertEqual(sum("giving up" in m for m in logs.output), 1)

    def test_a_failed_marking_does_not_stop_the_other_mails(self):
        s = service(email.errors.HeaderWriteError("x"))
        s.mark_emails_as_seen.side_effect = classes.models.mail_exceptions.MailboxOperationError("imap")
        self.cycles(s, [b"1", b"2"], MAX_POISON_TRIES)  # must not raise
