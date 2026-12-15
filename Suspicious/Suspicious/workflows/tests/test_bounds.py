"""Header shapes whose parsing costs the square of their length: the workflow cuts them first and says so."""
import email
import email.policy
import signal
import time
import tracemalloc
from unittest import mock

from django.test import TestCase

from connectors.contrib.attachment_checks.checks import attachments
from workflows.checks import CHECKS, FAILED
from workflows.material import HEADERS_CUT, MAX_BODY, from_bytes
from workflows.runner import execute
from workflows.starter import load

from . import mails

H = (b"From: Jean <jean@northwind-supplies.example>\r\nTo: sam@meridiangroup.example\r\n"
     b"Message-ID: <1@northwind-supplies.example>\r\nDate: Thu, 03 Dec 2026 10:15:00 +0000\r\n")
SHAPES = {
    "encoded words": H + b"Subject: " + b"=?utf-8?q?a?= " * 10_000 + b"\r\n\r\nhi",
    "quotes in From": b"From: " + b'"' * 100_000 + b"\r\n\r\nhi",
    "Content-Type parameters": H + b"Subject: x\r\nContent-Type: text/plain; "
    + b"; ".join(b"p%d=%d" % (i, i) for i in range(8_000)) + b"\r\n\r\nhi",
    "RFC 2231 parameters": H + b"Subject: x\r\nContent-Type: text/plain; "
    + b" ".join(b"name*%d*=AAAA;" % i for i in range(4_000)) + b"\r\n\r\nhi",
    "1 MB Subject": H + b"Subject: " + b"pay invoice urgent " * 55_000 + b"\r\n\r\nhi",
    "100,000 Cc addresses": H + b"Subject: x\r\nCc: "
    + b", ".join(b"a%d@e%d.example" % (i, i) for i in range(100_000)) + b"\r\n\r\nhi",
    "eight address headers of quotes": b"".join(
        b"%s: %s\r\n" % (name, b'"' * 7_000) for name in
        (b"From", b"Sender", b"Reply-To", b"To", b"Cc", b"Bcc", b"Resent-From", b"Resent-To")) + b"\r\nhi",
    "1,000 parts with long Content-Type parameters": H + b"Subject: x\r\nMIME-Version: 1.0\r\n"
    b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n' + b"".join(
        b"--b\r\nContent-Type: text/plain; " + b"; ".join(b"p%d=%d" % (i, i) for i in range(800))[:7_900]
        + b"\r\n\r\nx\r\n" for _ in range(1_000)) + b"--b--\r\n",
    "address headers of dots": b"".join(b"%s: %d%s\r\n" % (name, n, b"." * 15_900) for n, name in
                                        enumerate((b"From", b"From", b"From", b"Reply-To"))) + b"\r\nhi",
    "tiny addresses in a plain To": H.replace(b"To: sam@meridiangroup.example\r\n", b"") + b"Subject: x\r\nTo: "
    + b",".join(b"%d@e" % i for i in range(20_000)) + b"\r\n\r\nhi",
    "'<' then dots in From": b"From: <" + b"." * 16_000 + b"\r\n\r\nhi",
    "quoted dots in From": b"From: " + b'". "' * 4_000 + b"\r\n\r\nhi",
    "distinct parts with quoted Content-Type": H + b"Subject: x\r\nMIME-Version: 1.0\r\n"
    b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n' + b"".join(
        b'--b\r\nContent-Type: text/plain; p%d; name="' % i + b'"' * 1_100 + b"\r\n\r\nx\r\n" for i in range(300))
    + b"--b--\r\n",
}
QUICK = ("address headers of dots", "tiny addresses in a plain To", "'<' then dots in From", "quoted dots in From")  # under 2 s each
FILLER = b"".join(b"X-Filler-%d: %s\r\n" % (i, b"f" * 70) for i in range(1_000))  # 89 KB before the real headers


def realistic() -> bytes:
    """An ordinary large header block: a long thread, a 150-name To, a vendor header and a DKIM signature."""
    msg = mails._message()
    msg["References"] = " ".join(f"<{n}.thread@northwind-supplies.example>" for n in range(40))
    msg.replace_header("To", ", ".join(f'"Lastname{n}, Firstname{n}" <first{n}.last{n}@meridiangroup.example>'
                                       for n in range(150)))
    msg["X-Vendor-Antispam-Report"] = " ".join(f"KEY{n}:VALUE{n};" for n in range(500))[:7_500]
    msg["DKIM-Signature"] = "v=1; a=rsa-sha256; d=northwind-supplies.example; s=s1; h=from:to:subject; b=" + "A" * 1_500
    return msg.as_bytes()
LIMIT_S = 10  # generous: under 2 s on a quiet machine, with tracemalloc on
LIMIT_MB = 100


class _Late(BaseException):  # not caught by the checks' own guard
    pass


def _late(*_):
    raise _Late


def measured(raw):
    """(record, seconds, peak MB) of the starter workflow on a mail file; stops past twice the limit."""
    old = signal.signal(signal.SIGALRM, _late)
    signal.setitimer(signal.ITIMER_REAL, 2 * LIMIT_S)
    tracemalloc.start()
    start = time.monotonic()
    try:
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            record = execute(load("mail"), from_bytes(raw))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        peak = tracemalloc.get_traced_memory()[1] / 1e6
        tracemalloc.stop()
    return record, time.monotonic() - start, peak


class HeaderBoundsTests(TestCase):
    def test_each_shape_is_cut_and_finishes_in_bounded_time_and_memory(self):
        for name, raw in SHAPES.items():
            with self.subTest(name):
                try:
                    record, seconds, peak = measured(raw)
                except _Late:
                    self.fail(f"{name}: past {2 * LIMIT_S} s")
                self.assertLess(seconds, LIMIT_S, name)
                self.assertLess(peak, LIMIT_MB, name)
                details = [r.detail for s in record.steps for r in s.results if r.status == FAILED]
                self.assertIn(HEADERS_CUT, details, name)
                self.assertNotEqual(record.verdict.level, "Safe", name)
                if name in QUICK:
                    self.assertLess(seconds, 2, name)

    def test_a_cut_header_never_proves_the_sender(self):
        raw = mails.company_sender().replace(b"Subject: ", b"Subject: " + b"word " * 5_000, 1)
        with mails.ours(trusted=["mx.meridiangroup.example"]), \
                mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            self.assertTrue(from_bytes(mails.company_sender(), headers_trusted=True).sender_proven)
            material = from_bytes(raw, headers_trusted=True)
        self.assertTrue(material.headers_cut)
        self.assertFalse(material.sender_proven)

    def test_an_ordinary_mail_is_not_cut(self):
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            self.assertFalse(from_bytes(mails.newsletter()).headers_cut)
            material = from_bytes(realistic())
        self.assertFalse(material.headers_cut)
        self.assertEqual(len(material.msg["To"].addresses), 150)

    def test_filler_before_the_real_headers_keeps_them_and_counts(self):
        msg = mails._message()
        msg.add_attachment(b"MZ" + b"\0" * 50, maintype="application", subtype="octet-stream", filename="a.pdf.exe")
        raw = FILLER + msg.as_bytes()
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            material = from_bytes(raw)
            record = execute(load("mail"), material)
        self.assertTrue(material.headers_cut)
        self.assertIn("jean.dupont@northwind-supplies.example", str(material.msg["From"]))
        self.assertEqual(material.msg.get_content_type(), "multipart/mixed")
        steps = {s.block: s for s in record.steps}
        self.assertEqual([r.item.label for r in steps["attachments"].results if r.item], ["attachment 1"])
        self.assertIn("padded_header_block", [f.key for r in steps["headers"].results for f in r.facts])

    def test_the_padding_fact_counts_three_points(self):
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            record = execute(load("mail"), from_bytes(FILLER + mails.plain()))
        facts = {f.key: f for s in record.steps if s.block == "headers" for r in s.results for f in r.facts}
        self.assertEqual(facts["padded_header_block"].points, 3)

    def test_a_second_from_after_kept_filler_still_counts(self):
        dkim = b"DKIM-Signature: v=1; b=" + b"A" * 7_970 + b"\r\n"  # 7,994 bytes kept: eight fill the budget
        raw = b"From: Other <other@elsewhere.example>\r\n" + dkim * 9 + mails.plain()
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            material = from_bytes(raw)
            record = execute(load("mail"), material)
        self.assertTrue(material.headers_padded)
        self.assertEqual(len(material.msg.get_all("From")), 2)
        keys = [f.key for s in record.steps if s.block == "headers" for r in s.results for f in r.facts]
        self.assertIn("many_from", keys)
        self.assertIn("padded_header_block", keys)

    def test_the_gateway_top_authentication_results_stays_first_in_a_padded_block(self):
        top = b"Authentication-Results: mx.meridiangroup.example; dmarc=fail header.from=meridiangroup.example\r\n"
        raw = top + FILLER + mails.company_sender(stamp="relay.elsewhere.example")
        with mails.ours():
            material = from_bytes(raw)
        results = material.msg.get_all("Authentication-Results")
        self.assertTrue(str(results[0]).startswith("mx.meridiangroup.example"), results)
        self.assertEqual(len(results), 2)

    def test_a_padded_list_mail_keeps_its_machine_mail_headers(self):
        msg = mails._message()
        for name, text in (("Return-Path", "<bounce@lists.northwind-supplies.example>"),
                           ("X-Originating-IP", "[192.0.2.10]"), ("List-Id", "<news.northwind-supplies.example>"),
                           ("Auto-Submitted", "auto-generated"), ("Precedence", "bulk"),
                           ("List-Unsubscribe", "<https://northwind-supplies.example/unsubscribe>")):
            msg[name] = text
        with mails.ours():
            material = from_bytes(FILLER + msg.as_bytes())
        for name in ("Return-Path", "X-Originating-IP", "List-Id", "Auto-Submitted", "Precedence", "List-Unsubscribe"):
            self.assertIsNotNone(material.msg[name], name)

    def test_a_500_name_to_is_kept_whole(self):
        msg = mails._message()
        msg.replace_header("To", ", ".join(f'"Lastname{n}, Firstname{n}" <firstname{n}.lastname{n}@meridiangroup.example>'
                                           for n in range(500)))
        raw = msg.as_bytes()
        self.assertGreater(len(raw), 35_000)
        with mails.ours():
            start = time.monotonic()
            material = from_bytes(raw)
            addresses = material.msg["To"].addresses
            seconds = time.monotonic() - start
        self.assertFalse(material.headers_cut)
        self.assertEqual(len(addresses), 500)
        self.assertLess(seconds, 2)

    def test_a_forwarded_chain_is_not_cut(self):
        msg = mails._message()
        for level in range(10):
            outer = mails._message(subject=f"Fwd: level {level}")
            for n in range(120):  # about 30 KB of headers in each forwarded mail
                outer["Received"] = f"from relay{n}.northwind-supplies.example (relay{n}.northwind-supplies.example " \
                                    f"[192.0.2.{n % 250}]) by mx{n}.northwind-supplies.example with ESMTPS id {'A' * 120}"
            outer.add_attachment(msg)
            msg = outer
        with mails.ours():
            material = from_bytes(msg.as_bytes())
        self.assertFalse(material.headers_cut)

    def test_a_newsletter_with_200_inline_images_is_not_cut(self):
        msg = mails._message(subject="Our news", body="See the news on the web.")
        msg.add_alternative("<html><body>" + "".join(f'<img src="cid:image{n:03}.png@01DA1234">' for n in range(200))
                            + "</body></html>", subtype="html")
        html = msg.get_payload()[1]
        for n in range(200):
            html.add_related(b"\x89PNG\r\n" + bytes([n]), maintype="image", subtype="png",
                             cid=f"<image{n:03}.png@01DA1234>", filename=f"image{n:03}.png")
        with mails.ours():
            material = from_bytes(msg.as_bytes())
        self.assertFalse(material.headers_cut)

    def test_a_long_rfc_2231_file_name_is_not_cut(self):
        msg = mails._message()
        msg.add_attachment(b"%PDF-1.4\n", maintype="application", subtype="pdf", filename="\u6587" * 200 + ".pdf")
        with mails.ours():
            material = from_bytes(msg.as_bytes())
        self.assertFalse(material.headers_cut)
        self.assertEqual(list(material.msg.iter_attachments())[0].get_filename(), "\u6587" * 200 + ".pdf")


ANCHORS = H + b"Subject: x\r\nContent-Type: text/html\r\n\r\n" + b'<a href="h">y</a>' * 1_000_000  # 17 MB


class BodyBoundsTests(TestCase):
    """The checks read at most MAX_BODY characters of each body part; a part that was longer is cut, and says so."""

    def test_17_mb_of_anchors_is_cut_and_the_conversation_check_finishes_quickly(self):
        """The conversation check reads the body with code shared with the live analysis, which has no cap of its own:
        it took 165 s on this mail. Each body check now reads at most MAX_BODY characters (about 2.5 s each here)."""
        start = time.monotonic()
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            material = from_bytes(ANCHORS)
            results = CHECKS["base.conversation"].run(material)
        self.assertLess(time.monotonic() - start, 5)
        self.assertTrue(material.headers_cut)
        self.assertIn((FAILED, HEADERS_CUT), [(r.status, r.detail) for r in results])

    def test_a_cut_body_part_is_marked_and_never_proves_the_sender(self):
        for subtype in ("plain", "html"):
            with self.subTest(subtype):
                msg = email.message_from_bytes(mails.company_sender(), policy=email.policy.default)
                msg.set_content("a" * (MAX_BODY + 10), subtype=subtype)
                with mails.ours(trusted=["mx.meridiangroup.example"]), \
                        mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
                    material = from_bytes(msg.as_bytes(), headers_trusted=True)
                self.assertTrue(material.headers_cut)
                self.assertFalse(material.sender_proven)
                self.assertEqual(len(material.msg.get_content()), MAX_BODY + 1)  # bodies() then reads MAX_BODY

    def test_a_body_part_at_the_cap_is_not_cut(self):
        msg = email.message_from_bytes(mails.company_sender(), policy=email.policy.default)
        msg.set_content("a" * (MAX_BODY - 1) + "\n")
        with mails.ours(trusted=["mx.meridiangroup.example"]), \
                mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            material = from_bytes(msg.as_bytes(), headers_trusted=True)
        self.assertFalse(material.headers_cut)
        self.assertTrue(material.sender_proven)

    def test_a_cut_part_keeps_its_headers(self):
        """A named inline text part cut to the cap is still an attachment, with its name and its charset."""
        msg = mails._message()
        msg.add_attachment(("\u00e9" * (MAX_BODY + 10)).encode("latin-1"), maintype="text", subtype="plain",
                           filename="notes.txt", disposition="inline", cte="quoted-printable")
        msg.get_payload()[1].set_param("charset", "iso-8859-1")
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
            material = from_bytes(msg.as_bytes())
        self.assertTrue(material.headers_cut)
        [part] = attachments(material.msg)
        self.assertEqual((part.get_filename(), part.get_content_disposition()), ("notes.txt", "inline"))
        self.assertEqual(part.get_content(), "\u00e9" * (MAX_BODY + 1))  # bodies() still sees it was cut
