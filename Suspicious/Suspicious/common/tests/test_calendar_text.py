from django.test import SimpleTestCase

from common.calendar_text import Invite, parse_ics, render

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


class ParseIcsTest(SimpleTestCase):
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
