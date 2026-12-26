import email
import email.policy
import time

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
        self.assertFalse(limits.oversized_headers(mail(*[f"X-{i}: {value(1000)}" for i in range(200)])))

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
