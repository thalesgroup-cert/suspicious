"""Calendar invitations: their links and people are read, wherever the invitation sits in the mail."""
import email
import email.policy
import json
import os
import tempfile
from email.message import EmailMessage
from pathlib import Path

from django.test import SimpleTestCase

from case_handler.case_utils.form_handlers.mail.email_processing.parser import EmailParser
from mail_feeder.mail_utils.meioc import email_analysis

ICS = (b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:1@evil.example\r\nSUMMARY:Urgent payroll review\r\n"
       b"ORGANIZER;CN=HR:mailto:hr@evil-pay.com\r\nATTENDEE;CN=Bob:mailto:bob@corp.example\r\nDTSTART:20261202T100000Z\r\n"
       b"LOCATION:https://evil-pay.com/join\r\nDESCRIPTION:Open https://evil-pay.com/login to confirm\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
URLS = {"https://evil-pay.com/join", "https://evil-pay.com/login"}


def _base():
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "HR <hr@evil-pay.com>", "victim@corp.example", "Invitation: Urgent payroll review"
    m["Date"], m["Message-ID"] = "Tue, 01 Dec 2026 09:00:00 +0000", "<x@evil-pay.com>"
    return m


def inline_with_bodies():  # the usual invite: plain + html + text/calendar
    m = _base()
    m.set_content("You are invited.")
    m.add_alternative("<p>You are invited.</p>", subtype="html")
    m.add_alternative(ICS, maintype="text", subtype="calendar", params={"method": "REQUEST"})
    return m


def calendar_only():
    m = _base()
    m.set_content(ICS, maintype="text", subtype="calendar", params={"method": "REQUEST"})
    return m


def ics_attachment():
    m = _base()
    m.set_content("See attached invitation.")
    m.add_attachment(ICS, maintype="application", subtype="ics", filename="invite.ics")
    return m


def text_calendar_attachment():
    m = _base()
    m.set_content("Please check")
    m.add_attachment(ICS, maintype="text", subtype="calendar", filename="invite.ics")
    return m


def renamed_ics():  # an invitation whose declared type is generic but whose file name says .ics
    m = _base()
    m.set_content("Please check")
    m.add_attachment(ICS, maintype="application", subtype="octet-stream", filename="meeting.ICS")
    return m


def analyse(message) -> dict:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.eml")
        Path(path).write_bytes(message.as_bytes())
        return json.loads(email_analysis(path, True, False, False, False))


class EmailAnalysisReadsInvitationsTest(SimpleTestCase):
    def test_every_way_of_carrying_an_invitation_yields_its_links_and_people(self):
        for build in (inline_with_bodies, calendar_only, ics_attachment, text_calendar_attachment, renamed_ics):
            with self.subTest(build.__name__):
                result = analyse(build())
                self.assertTrue(URLS <= set((result.get("urls") or {}).values()), result.get("urls"))
                emails = set(result.get("body_email") or [])
                self.assertTrue({"hr@evil-pay.com", "bob@corp.example"} <= emails, emails)

    def test_an_invitation_attachment_is_still_recorded_as_an_attachment(self):
        names = [a["filename"] for a in (analyse(ics_attachment()).get("attachments") or [])]
        self.assertEqual(names, ["invite.ics"])

    def test_a_mail_without_an_invitation_is_unchanged(self):
        m = _base()
        m.set_content("No link here")
        self.assertEqual((analyse(m).get("urls") or {}), {})

    def test_a_broken_invitation_does_not_stop_the_mail_from_being_read(self):
        m = _base()
        m.set_content("Plain body with https://normal-link.com/x")
        m.add_attachment(b"BEGIN:VCALENDAR\r\n\xff\xfe\x00 garbage", maintype="text", subtype="calendar", filename="bad.ics")
        self.assertIn("https://normal-link.com/x", set((analyse(m).get("urls") or {}).values()))


class WebParserCalendarOnlyTest(SimpleTestCase):
    def parse(self, message):
        with tempfile.TemporaryDirectory() as d:
            return EmailParser(Path(d), "ref")._extract_body(email.message_from_bytes(message.as_bytes(), policy=email.policy.default))

    def test_a_calendar_only_mail_reads_as_its_invitation(self):
        plain, html = self.parse(calendar_only())
        self.assertNotEqual(plain, "Encrypted email")
        self.assertIn("Subject: Urgent payroll review", plain)
        self.assertIn("https://evil-pay.com/join", plain)
        self.assertEqual(plain, html)

    def test_a_mail_with_a_body_keeps_it(self):
        plain, _ = self.parse(inline_with_bodies())
        self.assertEqual(plain.strip(), "You are invited.")

    def test_an_empty_calendar_part_is_still_a_placeholder(self):
        m = _base()
        m.set_content(b"nonsense", maintype="text", subtype="calendar")
        self.assertEqual(self.parse(m)[0], "Encrypted email")
