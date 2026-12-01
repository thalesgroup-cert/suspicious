"""The feeder's copy of the calendar reader (same cases as Suspicious/Suspicious/common/tests/test_calendar_text.py)."""
import unittest

from classes.services.calendar_text import Invite, parse_ics, render

ICS = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:1@x\r\n"
    "SUMMARY:Urgent payroll review\r\n"
    "ORGANIZER;CN=\"HR Dept: Payroll\":mailto:hr@evil-pay.com\r\n"
    "ATTENDEE;CN=Bob;RSVP=TRUE:mailto:bob@corp.example\r\n"
    "ATTENDEE;CN=Carol:mailto:carol@corp.example\r\n"
    "DTSTART:20261202T100000Z\r\n"
    "LOCATION:https://evil-pay.com/join\\, room 4\r\n"
    "DESCRIPTION:Open https://evil-pay.com/login to confirm\\nthen see\r\n"
    "  https://second.example-pay.net/a?b=1&c=2). Thanks\r\n"
    "URL:https://evil-pay.com/event/9\r\n"
    "X-GOOGLE-CONFERENCE:https://meet.evil-pay.com/abc\r\n"
    "END:VEVENT\r\nEND:VCALENDAR\r\n"
)


class ParseIcsTest(unittest.TestCase):
    def test_reads_the_fields_a_mail_reader_never_shows(self):
        inv = parse_ics(ICS)
        self.assertEqual(inv.summary, "Urgent payroll review")
        self.assertEqual(inv.organizer, "HR Dept: Payroll <hr@evil-pay.com>")  # a colon inside a quoted parameter is not the separator
        self.assertEqual(inv.attendees, ["Bob <bob@corp.example>", "Carol <carol@corp.example>"])
        self.assertEqual(inv.when, "20261202T100000Z")
        self.assertEqual(inv.location, "https://evil-pay.com/join, room 4")  # \\, unescaped
        self.assertIn("then see", inv.description)

    def test_every_link_is_found_once_whatever_property_it_sits_in(self):
        inv = parse_ics(ICS)
        self.assertEqual(inv.urls, [
            "https://evil-pay.com/join", "https://evil-pay.com/login", "https://second.example-pay.net/a?b=1&c=2",
            "https://evil-pay.com/event/9", "https://meet.evil-pay.com/abc",
        ])  # folded line joined, trailing ")." cut, no duplicates

    def test_addresses_of_the_people_are_collected(self):
        self.assertEqual(parse_ics(ICS).emails, ["hr@evil-pay.com", "bob@corp.example", "carol@corp.example"])

    def test_bytes_lf_only_and_lowercase_names_work(self):
        inv = parse_ics(b"begin:vcalendar\nsummary:Hi\nlocation:https://a-b.com/x\nend:vcalendar\n")
        self.assertEqual((inv.summary, inv.urls), ("Hi", ["https://a-b.com/x"]))

    def test_garbage_never_raises_and_is_empty(self):
        for raw in (None, "", b"", b"\xff\xfe\x00", "not a calendar", "A:\n:B\n;;;\n", "SUMMARY" * 100000):
            inv = parse_ics(raw)
            self.assertIsInstance(inv, Invite)
        self.assertTrue(parse_ics("not a calendar").empty)

    def test_size_and_count_are_capped(self):
        many = "BEGIN:VEVENT\n" + "".join(f"DESCRIPTION:https://h{i}.example-x.com/\n" for i in range(200)) + "END:VEVENT\n"
        self.assertEqual(len(parse_ics(many).urls), 50)
        big = "SUMMARY:a\n" + "X-JUNK:" + "z" * (600 * 1024) + "\nLOCATION:https://too-late.com/\n"
        self.assertEqual(parse_ics(big).urls, [])  # past the 512 KB cap

    def test_render_is_one_labelled_line_per_field(self):
        text = render(parse_ics(ICS))
        self.assertTrue(text.startswith("Calendar invitation\nSubject: Urgent payroll review\nOrganizer: HR Dept: Payroll <hr@evil-pay.com>"))
        self.assertIn("Where: https://evil-pay.com/join, room 4", text)
        self.assertEqual(render(Invite()), "")


# --- the feeder's own readers ---------------------------------------------------------------------------------------------

import email
import email.policy
import logging

from classes.models.email_contract import extract_text_parts
from classes.services.mailbox_service import Mailbox


def _mb():
    mb = Mailbox.__new__(Mailbox)
    mb._Mailbox__logger = logging.getLogger("test")
    return mb


def _msg(raw: bytes):
    return email.message_from_bytes(raw, policy=email.policy.default)


CAL_ONLY = (b"From: hr@evil-pay.com\r\nTo: v@corp.example\r\nSubject: Invitation\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n"
            + ICS.encode())
ALT = (b"From: hr@evil-pay.com\r\nSubject: Invitation\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nJoin us\r\n"
       b"--b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n" + ICS.encode() + b"\r\n--b--\r\n")


class FeederCalendarTest(unittest.TestCase):
    def test_a_calendar_only_mail_reads_as_its_invitation_not_as_encrypted(self):
        plain, html = _mb().extract_body(_msg(CAL_ONLY))
        self.assertNotEqual(plain, "Encrypted email")
        self.assertIn("Subject: Urgent payroll review", plain)
        self.assertIn("https://evil-pay.com/join", plain)
        self.assertEqual(plain, html)

    def test_a_real_body_is_left_alone(self):
        plain, _ = _mb().extract_body(_msg(ALT))
        self.assertEqual(plain.strip(), "Join us")

    def test_a_calendar_part_without_content_is_still_a_placeholder(self):
        plain, _ = _mb().extract_body(_msg(b"From: a@b.c\r\nContent-Type: text/calendar\r\n\r\nnonsense\r\n"))
        self.assertEqual(plain, "Encrypted email")

    def test_the_invitation_joins_the_reported_text(self):
        parts = extract_text_parts(_msg(ALT))
        self.assertEqual(len(parts), 2)
        self.assertTrue(any("https://evil-pay.com/login" in p for p in parts))
        self.assertFalse(any("BEGIN:VCALENDAR" in p for p in parts))  # the readable form, not the raw iCalendar
        self.assertEqual(extract_text_parts(_msg(CAL_ONLY))[0].splitlines()[0], "Calendar invitation")
