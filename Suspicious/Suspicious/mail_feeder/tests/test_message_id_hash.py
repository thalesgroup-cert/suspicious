from datetime import datetime, timezone
from io import StringIO
from unittest import mock

from django.core.management import call_command
from django.test import TestCase

from ai_model.messageid import match_case, message_id_hash
from case_handler.models import Case, CaseHasFileOrMail
from django.contrib.auth.models import User
from mail_feeder.models import Mail, MailHeader

HEADERS = "{'Message-ID': ['<abc.1@evil.example>'], 'From': ['x@evil.example']}"


def _mail(header_value=HEADERS, **kw):
    header = MailHeader.objects.create(header_value=header_value, fuzzy_hash="h") if header_value else None
    return Mail.objects.create(
        subject="s", reportedBy="r", date=datetime(2026, 1, 1, tzinfo=timezone.utc), to="t", mail_id="m",
        mail_header=header, **kw)


def _case(mail):
    user = User.objects.get_or_create(username="u")[0]
    case = Case.objects.create(description="d", reporter=user)
    case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
    case.save()
    return case


class HashOnSaveTests(TestCase):
    def test_a_mail_with_a_message_id_stores_its_hash(self):
        self.assertEqual(_mail().message_id_hash, message_id_hash("abc.1@evil.example"))

    def test_a_mail_without_one_stores_the_marker_not_empty(self):
        self.assertEqual(_mail("{'From': ['x@evil.example']}").message_id_hash, Mail.NO_MESSAGE_ID)

    def test_a_mail_with_no_header_yet_stays_unfilled(self):
        self.assertEqual(_mail(None).message_id_hash, "")

    def test_a_partial_save_still_writes_the_hash(self):
        mail = _mail(None)
        mail.mail_header = MailHeader.objects.create(header_value=HEADERS, fuzzy_hash="h")
        mail.save(update_fields=["mail_header"])
        self.assertEqual(Mail.objects.get(pk=mail.pk).message_id_hash, message_id_hash("abc.1@evil.example"))


class IngestedHeaderFormatTests(TestCase):
    """email_contract stores str(dict[str, str]): one plain string per header, not a list."""

    def test_a_string_valued_header_gives_its_hash(self):
        mail = _mail(str({"Message-ID": "<abc.1@evil.example>", "From": "x@evil.example"}))
        self.assertEqual(mail.message_id_hash, message_id_hash("abc.1@evil.example"))

    def test_a_string_valued_header_is_matched_to_its_case(self):
        case = _case(_mail(str({"Message-ID": "<abc.1@evil.example>"})))
        self.assertEqual(match_case("<abc.1@evil.example>"), case)


class MatchCaseTests(TestCase):
    def test_a_filled_mail_is_found_without_the_header_scan(self):
        case = _case(_mail())
        with mock.patch("ai_model.messageid._headers", side_effect=AssertionError("scanned")):
            self.assertEqual(match_case("<ABC.1@evil.example>"), case)

    def test_an_unknown_id_does_not_scan_once_everything_is_filled(self):
        _case(_mail())
        with mock.patch("ai_model.messageid._headers", side_effect=AssertionError("scanned")):
            self.assertIsNone(match_case("<other@evil.example>"))

    def test_an_unfilled_mail_is_still_found_by_the_old_scan(self):
        mail = _mail()
        Mail.objects.filter(pk=mail.pk).update(message_id_hash="")  # as before the backfill
        case = _case(mail)
        self.assertEqual(match_case("<abc.1@evil.example>"), case)


class BackfillTests(TestCase):
    def test_fills_only_the_unfilled_mails_with_a_header(self):
        a, b, c = _mail(), _mail("{'From': ['x@e.example']}"), _mail(None)
        Mail.objects.filter(pk__in=[a.pk, b.pk]).update(message_id_hash="")
        out = StringIO()
        call_command("backfill_message_id_hash", stdout=out)
        self.assertEqual(Mail.objects.get(pk=a.pk).message_id_hash, message_id_hash("abc.1@evil.example"))
        self.assertEqual(Mail.objects.get(pk=b.pk).message_id_hash, Mail.NO_MESSAGE_ID)
        self.assertEqual(Mail.objects.get(pk=c.pk).message_id_hash, "")
        self.assertIn("2 mails filled", out.getvalue())

    def test_a_row_that_cannot_be_parsed_gets_the_marker_and_the_run_finishes(self):
        bad, good = _mail("{'X': None}"), _mail()
        Mail.objects.filter(pk__in=[bad.pk, good.pk]).update(message_id_hash="")
        call_command("backfill_message_id_hash", stdout=StringIO())
        self.assertEqual(Mail.objects.get(pk=bad.pk).message_id_hash, Mail.NO_MESSAGE_ID)
        self.assertEqual(Mail.objects.get(pk=good.pk).message_id_hash, message_id_hash("abc.1@evil.example"))

    def test_the_column_has_a_database_default_so_old_code_can_still_insert(self):
        self.assertTrue(Mail._meta.get_field("message_id_hash").has_db_default())

    def test_the_model_matches_its_migrations(self):
        call_command("makemigrations", "mail_feeder", "--check", "--dry-run", stdout=StringIO())
