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
}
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
