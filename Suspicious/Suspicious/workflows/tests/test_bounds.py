"""Header shapes whose parsing costs the square of their length: the workflow cuts them first and says so."""
import signal
import time
import tracemalloc
from unittest import mock

from django.test import TestCase

from workflows.checks import FAILED
from workflows.material import from_bytes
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
}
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
                self.assertIn("a header was too long and was cut", details, name)
                self.assertNotEqual(record.verdict.level, "Safe", name)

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
