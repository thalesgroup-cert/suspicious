import base64
import email
import email.policy
import quopri
import time
from types import SimpleNamespace

from django.test import SimpleTestCase

from common import mail_limits as limits


def mail(*headers, body="made-up body"):
    return ("\n".join(headers) + "\n\n" + body + "\n").encode()


def value(size):
    return "a" * size


def attached(inner: bytes) -> bytes:
    return (b"From: r@corp.example\nContent-Type: multipart/mixed; boundary=b\n\n"
            b"--b\nContent-Type: message/rfc822\n\n" + inner + b"\n--b--\n")


class OversizedHeadersTests(SimpleTestCase):
    def test_one_header_at_the_limit_passes_and_one_past_it_is_refused(self):
        self.assertFalse(limits.oversized_headers(mail("X-A: " + value(limits.MAX_HEADER))))
        self.assertTrue(limits.oversized_headers(mail("X-A: " + value(limits.MAX_HEADER + 1))))

    def test_long_headers_add_up(self):
        full = limits.MAX_LONG_TOTAL // limits.MAX_HEADER
        headers = [f"X-{i}: {value(limits.MAX_HEADER)}" for i in range(full)]
        self.assertFalse(limits.oversized_headers(mail(*headers)))
        self.assertTrue(limits.oversized_headers(mail(*headers, "X-Z: " + value(limits.LONG_HEADER + 1))))

    def test_many_short_headers_do_not_add_up(self):
        self.assertFalse(limits.oversized_headers(mail(*[f"X-{i}: {value(1000)}" for i in range(100)])))

    def test_attached_mail_is_checked(self):
        self.assertTrue(limits.oversized_headers(attached(mail("X-A: " + value(limits.MAX_HEADER + 1)))))
        self.assertFalse(limits.oversized_headers(attached(mail("Subject: hello"))))

    def test_mail_nested_too_deep_is_refused(self):
        inner = mail("Subject: hello")
        for level in range(limits.MAX_DEPTH + 1):
            inner = (f"Content-Type: multipart/mixed; boundary=b{level}\n\n--b{level}\n"
                     "Content-Type: message/rfc822\n\n").encode() + inner + f"\n--b{level}--\n".encode()
        self.assertTrue(limits.oversized_headers(inner))

    def test_hostile_megabyte_headers_answer_quickly(self):
        for header in ('From: ' + '"' * 1_000_000, "Content-Type: text/plain" + ";" * 1_000_000):
            started = time.monotonic()
            raw = limits.guard(mail(header), wrap=True)
            self.assertLess(time.monotonic() - started, 20)
            self.assertTrue(limits.is_refused_stand_in(attached_payload(raw)))


def attached_payload(wrapper: bytes) -> bytes:
    part = next(p for p in email.message_from_bytes(wrapper).walk() if p.get_content_type() == "message/rfc822")
    return part.get_payload(0).as_bytes()


class StandInTests(SimpleTestCase):
    def setUp(self):
        self.raw = mail("From: Sender <s@evil.example>", "Subject: " + value(600),
                        "X-A: " + value(limits.MAX_HEADER + 1))

    def test_an_accepted_mail_is_returned_unchanged(self):
        raw = mail("From: s@evil.example")
        self.assertIs(limits.guard(raw), raw)

    def test_stand_in_keeps_the_original_and_cuts_from_and_subject(self):
        stand = limits.guard(self.raw)
        msg = email.message_from_bytes(stand)
        self.assertIn("s@evil.example", msg["From"])
        subject = email.message_from_bytes(stand, policy=email.policy.default)["Subject"]
        self.assertEqual(str(subject), value(limits.MAX_FIELD))
        original = next(p for p in msg.walk() if p.get_filename() == limits.ORIGINAL_NAME)
        self.assertEqual(original.get_payload(decode=True), self.raw)
        self.assertFalse(limits.oversized_headers(stand))
        self.assertTrue(limits.is_refused_stand_in(stand))

    def test_wrapper_carries_the_reporter_and_the_stand_in(self):
        wrapper = limits.guard(self.raw, wrap=True)
        self.assertIn("s@evil.example", email.message_from_bytes(wrapper)["From"])
        self.assertFalse(limits.oversized_headers(wrapper))

    def test_a_small_attachment_of_that_name_is_not_a_stand_in(self):
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["From"] = "s@evil.example"
        msg.set_content("x")
        msg.add_attachment(b"Subject: small\n\nx\n", maintype="application", subtype="octet-stream",
                           filename=limits.ORIGINAL_NAME)
        self.assertFalse(limits.is_refused_stand_in(msg.as_bytes()))


class ReviewGapTests(SimpleTestCase):
    BIG = "X-A: " + "a" * (limits.MAX_HEADER + 1)

    def test_encoded_attached_mails_are_checked(self):
        inner = mail(self.BIG)
        for cte, encoded in (("base64", base64.encodebytes(inner)), ("quoted-printable", quopri.encodestring(inner))):
            with self.subTest(cte):
                part = f"Content-Type: message/rfc822\nContent-Transfer-Encoding: {cte}\n\n".encode() + encoded
                self.assertTrue(limits.oversized_headers(multipart(part)))
        name = "=?utf-8?B?" + base64.b64encode("é.eml".encode()).decode() + "?="
        part = (f'Content-Type: application/octet-stream; name="{name}"\nContent-Transfer-Encoding: base64\n\n'
                ).encode() + base64.encodebytes(inner)
        self.assertTrue(limits.oversized_headers(multipart(part)))

    def test_many_short_headers_have_a_ceiling(self):
        headers = [f"X-{i}: {value(2000)}" for i in range(70)]
        self.assertTrue(limits.oversized_headers(mail(*headers)))

    def test_address_headers_have_a_lower_ceiling(self):
        third = limits.MAX_ADDRESS_TOTAL // 3 + 1
        self.assertTrue(limits.oversized_headers(mail(*[f"{n}: {value(third)}" for n in ("To", "Cc", "Bcc")])))
        self.assertFalse(limits.oversized_headers(mail(f"To: {value(limits.MAX_HEADER)}",
                                                       f"Cc: {value(limits.MAX_HEADER - 100)}")))

    def test_a_cut_from_never_becomes_another_address(self):
        for padding in (478, 484, 2000):
            with self.subTest(padding):
                raw = mail(f'From: "{"n" * padding}" <reporter@corp.example.com>', self.BIG)
                sender = email.message_from_bytes(limits.stand_in(raw))["From"]
                self.assertEqual(sender, "reporter@corp.example.com")
        sender = email.message_from_bytes(limits.stand_in(mail("From: " + "a" * 600 + "@evil.example", self.BIG)))
        self.assertEqual(sender["From"], "unknown@unknown.invalid")

    def outlook(self, headers="", attachments=()):
        return SimpleNamespace(headerText=headers, subject="s", to="", cc=None, sender="s@evil.example",
                               attachments=list(attachments))

    def test_outlook_message_inside_a_message_is_checked(self):
        inner = self.outlook(headers=self.BIG)
        outer = self.outlook(attachments=[SimpleNamespace(data=inner)])
        self.assertTrue(limits.oversized_headers(limits.oversized_msg_block(outer)))

    def test_outlook_repeated_address_lines_are_added_up(self):
        msg = self.outlook(headers="\n".join(f"To: {value(2000)}" for _ in range(10)))
        self.assertTrue(limits.oversized_headers(limits.oversized_msg_block(msg)))
        self.assertIsNone(limits.oversized_msg_block(self.outlook(headers="To: a@corp.example")))

    def test_report_guard_replaces_only_the_oversized_attached_mail(self):
        report = (b"From: rep@corp.example\nContent-Type: multipart/mixed; boundary=b\n\n"
                  b"--b\nContent-Type: message/rfc822\n\n" + mail("From: a@evil.example", "Subject: fine")
                  + b"\n--b\nContent-Type: message/rfc822\n\n" + mail("From: c@evil.example", self.BIG)
                  + b"\n--b--\n")
        checked = limits.guard_report(report)
        outer = email.message_from_bytes(checked)
        self.assertEqual(outer["From"], "rep@corp.example")
        inner = [p.get_payload(0) for p in outer.walk() if p.get_content_type() == "message/rfc822"]
        self.assertEqual([m["From"] for m in inner[:2]], ["a@evil.example", "c@evil.example"])
        self.assertEqual([limits.is_refused_stand_in(m.as_bytes()) for m in inner[:2]], [False, True])
        clean = mail("From: rep@corp.example")
        self.assertIs(limits.guard_report(clean), clean)

    def test_the_attached_mails_of_one_report_share_a_budget(self):
        inner = mail(f"To: {value(16000)}", f"Cc: {value(16000)}")
        report = (b"From: rep@corp.example\nContent-Type: multipart/mixed; boundary=b\n\n"
                  + b"".join(b"--b\nContent-Type: message/rfc822\n\n" + inner + b"\n" for _ in range(6))
                  + b"--b--\n")
        mails = [p.get_payload(0) for p in email.message_from_bytes(limits.guard_report(report)).walk()
                 if p.get_content_type() == "message/rfc822"]
        self.assertEqual([m["From"] == "unknown@unknown.invalid" for m in mails[:6]], [False] * 4 + [True] * 2)


def multipart(part: bytes) -> bytes:
    return (b"From: r@corp.example\nContent-Type: multipart/mixed; boundary=b\n\n--b\n" + part + b"\n--b--\n")
