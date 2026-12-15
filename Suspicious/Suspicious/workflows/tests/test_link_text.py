import json
import time
from types import SimpleNamespace
from unittest import mock

from django.test import TestCase

from workflows.checks import CHECKS, DONE, FAILED
from workflows.material import MAX_BODY, bodies, from_bytes, from_case, parse

from . import mails

BANK = '<a href="https://login.evil.example/secret-path?u=sam">https://www.bank.example/account</a>'
QR = "https://qr-target.example/token-9f8e"


def html_mail(html: str, plain: str = "See the web page.") -> bytes:
    msg = mails._message(body=plain)
    msg.add_alternative(html, subtype="html")
    return msg.as_bytes()


def from_stored(raw, flags=()):
    case = SimpleNamespace(pk=7, fileOrMail=SimpleNamespace(mail=SimpleNamespace(content_flags=list(flags))))
    with mails.ours(), mock.patch("workflows.material.mail_archive_for", return_value=object()), \
            mock.patch("workflows.material.read_eml", return_value=raw), \
            mock.patch("workflows.material.collect_case_targets", return_value=[]), \
            mock.patch("workflows.material.ai_may_be_overruled", return_value=False):
        return from_case(case)


def link_text(material):
    with mails.ours():
        return CHECKS["base.link_text"].run(material)


def of_file(html):
    with mails.ours():
        return link_text(from_bytes(html_mail(html)))


class LinkTextTests(TestCase):
    def test_a_shown_address_that_goes_to_another_site(self):
        [result] = of_file(BANK + BANK.replace("login.evil", "other.evil"))
        self.assertEqual((result.status, result.item, result.outputs),
                         (DONE, None, {"mismatches": 2, "qr_code": False, "points": 6}))
        self.assertEqual([(f.key, f.points, f.note) for f in result.facts],
                         [("shown_address_differs", 6, "A link shows bank.example and goes to evil.example.")])

    def test_a_link_that_shows_words_is_not_judged(self):
        [result] = of_file('<a href="https://evil.example/x">Click here</a>')
        self.assertEqual((result.status, result.outputs["mismatches"], result.facts), (DONE, 0, []))

    def test_a_rewritten_link_is_judged_on_the_original(self):
        wrapped = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2F{}%2Fx&data=1"
        link = '<a href="{}">https://bank.example</a>'
        [same] = of_file(link.format(wrapped.format("bank.example")))
        [other] = of_file(link.format(wrapped.format("evil.example")))
        self.assertEqual((same.outputs["mismatches"], other.outputs["mismatches"]), (0, 1))
        self.assertIn("goes to evil.example", other.facts[0].note)

    def test_an_ip_address_target_is_not_named_as_a_domain(self):
        [result] = of_file('<a href="http://192.0.2.7/x">bank.example</a>')
        self.assertEqual(result.facts[0].note, "A link shows bank.example and goes to an IP address.")

    def test_a_case_with_a_qr_code(self):
        material = from_stored(html_mail(BANK), [{"flag": "qr_code", "detail": QR}])
        [result] = link_text(material)
        self.assertEqual(result.outputs, {"mismatches": 1, "qr_code": True, "points": 9})
        self.assertEqual([(f.key, f.points) for f in result.facts], [("shown_address_differs", 6), ("qr_code", 3)])
        said = json.dumps([result.outputs, result.detail, [f.note for f in result.facts]])
        for secret in ("qr-target", "token-9f8e", "secret-path", "u=sam"):
            self.assertNotIn(secret, said)

    def test_qr_flags_that_cannot_be_read_are_failed(self):
        results = link_text(from_stored(html_mail(BANK), flags=[None]))
        self.assertEqual([(r.status, r.detail) for r in results][1:], [(FAILED, "the QR code flags could not be read")])

    def test_a_mail_file_has_no_qr_reading(self):
        [result] = of_file("<p>Hello</p>")
        self.assertEqual((result.status, result.outputs["qr_code"], result.detail),
                         (DONE, False, "QR codes are not read from a mail file"))

    def test_an_attached_page_is_not_read(self):
        msg = mails._message()
        msg.add_attachment(BANK, subtype="html", filename="page.html")
        with mails.ours():
            [result] = link_text(from_bytes(msg.as_bytes()))
        self.assertEqual(result.outputs["mismatches"], 0)

    def test_a_cut_body_is_never_clean(self):
        html, plain, truncated = bodies(parse(html_mail("x" * (MAX_BODY + 10), "y" * 10)))
        self.assertEqual((sum(map(len, html)), truncated), (MAX_BODY, True))
        self.assertLess(sum(map(len, plain)), 20)
        results = of_file(BANK + "x" * MAX_BODY)
        self.assertEqual([(r.status, r.detail) for r in results][1:], [(FAILED, "the body was not read in full")])
        self.assertEqual(results[0].outputs["mismatches"], 1)

    def test_links_past_the_limit_are_never_clean(self):
        results = of_file('<a href="https://bank.example">ok</a>' * 1000 + BANK)
        self.assertEqual([r.status for r in results], [DONE, FAILED])

    def test_hostile_html_is_read_in_bounded_time(self):
        for html in ('<a href="https://evil.example">' * 60000, "<div>" * 100000 + "</span>" * 100000,
                     "<a " * 600000, "<!" * 900000, BANK * 20000,
                     '<a href="http://a.example">x' * 70000):
            with self.subTest(html[:20]):
                started = time.monotonic()
                of_file(html)
                self.assertLess(time.monotonic() - started, 30)


class ShortenerTests(TestCase):
    def links(self, url):
        with mails.ours():
            material = from_bytes(mails._message(body=f"see {url} now\n").as_bytes())
            [result] = CHECKS["base.links"].run(material)
        return result

    def test_a_shortened_link(self):
        result = self.links("https://bit.ly/secret-path")
        [fact] = [f for f in result.facts if f.key == "shortened_link"]
        self.assertEqual((fact.group, fact.points), ("shortener", 3))
        self.assertIn("bit.ly", fact.note)
        self.assertNotIn("secret-path", fact.note)

    def test_a_look_alike_host_is_not_a_shortener(self):
        for url in ("https://bit.ly.evil.example/x", "https://notbit.ly/x"):
            self.assertNotIn("shortened_link", [f.key for f in self.links(url).facts], url)
