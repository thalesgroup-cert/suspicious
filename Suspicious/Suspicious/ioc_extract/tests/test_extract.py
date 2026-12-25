import io
import base64
import io
import time
import zipfile
import zipfile
from email.message import EmailMessage

from django.test import SimpleTestCase

from ioc_extract.extract import MAX_VALUES, extract

MD5 = "9e107d9d372bb6826bd81d3542a419d6"
SHA1 = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
SHA256 = "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"


def mail(body="hello", *, html=False, headers=None, attachments=()):
    msg = EmailMessage()
    for name, value in (headers or {}).items():
        msg[name] = value
    msg.set_content(body, subtype="html" if html else "plain")
    for data, main, sub, name in attachments:
        msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return msg.as_bytes()


def found(raw, **options):
    return extract(raw, **options).findings


def analyzed(raw, **options):
    return {(f.kind, f.value) for f in found(raw, **options) if f.decision == "analyze"}


def url(address, domain):
    return {("url", address), ("domain", domain)}


E = "evil-bank.com"
# name, body ("html:" for an HTML mail), what an analyst wants analyzed
CASES = [
    ("plain url", f"Go to https://login.{E}/verify now", url(f"https://login.{E}/verify", E)),
    ("trailing period", f"See https://{E}/a.", url(f"https://{E}/a", E)),
    ("in parentheses", f"(see https://{E}/a) today", url(f"https://{E}/a", E)),
    ("in square brackets", f"[https://{E}/a]", url(f"https://{E}/a", E)),
    ("own parentheses", "https://en.wikipedia.org/wiki/Foo_(bar)",
     url("https://en.wikipedia.org/wiki/Foo_(bar)", "wikipedia.org")),
    ("markdown link", f"[click](https://{E}/md)", url(f"https://{E}/md", E)),
    ("followed by comma", f"https://{E}/a, then", url(f"https://{E}/a", E)),
    ("www without scheme", f"visit www.{E}/x", url(f"http://www.{E}/x", E)),
    ("bare domain", f"Our partner {E} asked", {("domain", E)}),
    ("punycode url", "https://xn--pypal-4ve.com/s", url("https://xn--pypal-4ve.com/s", "xn--pypal-4ve.com")),
    ("unicode domain url", "https://pаypal.com/s", url("https://pаypal.com/s", "pаypal.com")),
    ("ip url", "http://203.0.114.9/p.exe", {("url", "http://203.0.114.9/p.exe"), ("ipv4", "203.0.114.9")}),
    ("ipv6 url", "http://[2606:4700::1111]/x", {("url", "http://[2606:4700::1111]/x"), ("ipv6", "2606:4700::1111")}),
    ("defang hxxp", "hxxps://evil-bank[.]com/login", url(f"https://{E}/login", E)),
    ("defang (.)", "http://evil-bank(.)com/x", url(f"http://{E}/x", E)),
    ("defang [://]", f"https[://]{E}/x", url(f"https://{E}/x", E)),
    ("defang domain", "C2: evil-bank[.]com", {("domain", E)}),
    ("defang ip", "beacon to 45.77.12[.]9", {("ipv4", "45.77.12.9")}),
    ("defang mail", "from boss[at]evil-bank[.]com", {("email", f"boss@{E}")}),
    ("plain ipv4", "Connection from 45.77.12.9 refused", {("ipv4", "45.77.12.9")}),
    ("ipv4 with port", "C2 at 45.77.12.9:8443.", {("ipv4", "45.77.12.9")}),
    ("private ip", "gateway 192.168.1.1", set()),
    ("version string", "Update to version 6.1.7601.17514 today", set()),
    ("version 4 parts", "Office build 16.0.5.2", set()),
    ("impossible ip", "ref 999.300.1.2", set()),
    ("section number", "See section 2.4.1.3 of the policy", set()),
    ("plain ipv6", "source 2606:4700:4700::1111 seen", {("ipv6", "2606:4700:4700::1111")}),
    ("md5", f"File hash: {MD5}", {("md5", MD5)}),
    ("sha1", f"SHA1 {SHA1}", {("sha1", SHA1)}),
    ("sha256", f"sha256={SHA256}", {("sha256", SHA256)}),
    ("sha512 recorded only", f"sha512 {SHA256 * 2}", set()),
    ("uppercase sha256", SHA256.upper(), {("sha256", SHA256)}),
    ("hash in url path", f"https://cdn.{E}/i/{MD5}/l.png", url(f"https://cdn.{E}/i/{MD5}/l.png", E)),
    ("token in url query", f"https://{E}/t?uid={MD5}&s={SHA1}", url(f"https://{E}/t?uid={MD5}&s={SHA1}", E)),
    ("html tracking pixel", f'html:<p>Hi</p><img src="https://t.shop.com/o/{MD5}.gif">',
     set()),  # drawn, not followed: recorded only
    ("html link with token", f'html:<a href="https://shop.com/c?k={MD5}">offer</a>',
     url(f"https://shop.com/c?k={MD5}", "shop.com")),
    ("html class hash", f'html:<div class="c-{MD5}" id="x{SHA1}">hi</div>', set()),
    ("html css hex", f'html:<style>.a_{MD5} {{color:red}}</style><p>hi</p>', set()),
    ("message id quoted", f"Message-ID: <{MD5}@mail.shop.com>", set()),
    ("mail address", f"write to help@{E}", {("email", f"help@{E}")}),
    ("image at 2x", "asset logo@2x.png attached", set()),
    ("file names", "Please open invoice.zip and report.pdf", set()),
    ("cid image", 'html:<img src="cid:image001.png@01DB.1234"><p>hi</p>', set()),
    ("mailto link", f'html:<a href="mailto:ceo@{E}">mail</a>', {("email", f"ceo@{E}")}),
    ("data uri", 'html:<a href="data:text/html;base64,PGI+aGk8L2I+">x</a>', set()),
    ("anchor and relative", 'html:<a href="#top">top</a><a href="/terms">t</a>', set()),
    ("tel link", 'html:<a href="tel:+33123456789">call</a>', set()),
    ("javascript link", 'html:<a href="javascript:void(0)">x</a>', set()),
    ("two urls glued", f"https://{E}/a<https://{E}/b>",
     {("url", f"https://{E}/a"), ("url", f"https://{E}/b"), ("domain", E)}),
    ("sentence without a space", "That is the end.It works", set()),
    ("code and time", "std::vector at 12:34:56 on aa:bb:cc:dd:ee:ff", set()),
    ("prose at and dot", "meet me at noon (at) the dot, call f(.) then x[at] home", set()),
]


class CaseTests(SimpleTestCase):
    def test_what_is_analyzed(self):
        for name, body, want in CASES:
            with self.subTest(name):
                raw = mail(body.removeprefix("html:"), html=body.startswith("html:"))
                self.assertEqual(analyzed(raw), want)

    def test_a_safelinks_target_is_analyzed(self):
        raw = mail("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-bank.com%2Fp&data=05")
        self.assertIn(("url", f"https://{E}/p"), analyzed(raw))


class PlaceTests(SimpleTestCase):
    X = "https://probe.evil-bank.com/x"

    def places(self, raw, **options):
        return {f.place for f in found(raw, **options) if f.value == self.X and f.kind == "url"}

    def test_html_places(self):
        X = self.X
        for place, body in (
            ("link", f'<a href="{X}">x</a>'), ("link", f'<map><area href="{X}"></map>'),
            ("html", f"<p>go to {X}</p>"), ("form", f'<form action="{X}"><input></form>'),
            ("refresh", f'<meta http-equiv="refresh" content="0;url={X}">'), ("frame", f'<iframe src="{X}"></iframe>'),
            ("image", f'<img src="{X}">'), ("css", f'<div style="background:url({X})">x</div>'),
            ("css", f"<style>b {{background: url('{X}')}}</style>"),
        ):
            with self.subTest(body):
                self.assertEqual(self.places(mail(body, html=True)), {place})

    def test_subject_calendar_and_qr(self):
        self.assertEqual(self.places(mail(headers={"Subject": f"see {self.X}"})), {"subject"})
        ics = f"BEGIN:VCALENDAR\nBEGIN:VEVENT\nLOCATION:{self.X}\nEND:VEVENT\nEND:VCALENDAR\n".encode()
        self.assertEqual(self.places(mail(attachments=[(ics, "text", "calendar", "i.ics")])), {"calendar"})
        self.assertEqual(self.places(mail(), qr_texts=[self.X]), {"qr"})

    def test_attachments_by_content(self):
        link = f'<a href="{self.X}">x</a>'.encode()
        svg = f'<svg xmlns="http://www.w3.org/2000/svg"><a href="{self.X}"/></svg>'.encode()
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("inner.txt", self.X)
        for part in ((link, "text", "html", "a.html"), (link, "application", "octet-stream", "a.html"),
                     (svg, "image", "svg+xml", "a.svg"), (self.X.encode(), "text", "plain", "a.txt"),
                     (zipped.getvalue(), "application", "zip", "a.zip")):
            with self.subTest(part[3] + part[2]):
                findings = found(mail(attachments=[part]))
                self.assertTrue([f for f in findings if f.value == self.X and f.place in ("attachment", "link")])
                self.assertIn(("filename", part[3]), {(f.kind, f.value) for f in findings})
        self.assertIn("inner.txt", {f.value for f in found(mail(attachments=[(zipped.getvalue(), "application", "zip", "a.zip")]))})

    def test_headers(self):
        raw = mail(headers={
            "From": '"Bank Support" <a@sender-bad.com>', "Reply-To": "x@reply-bad.com", "Return-Path": "<y@bounce-bad.com>",
            "Received": "from mx.bad.net (mx.bad.net [45.77.12.9]) by mx.corp.com with ESMTP id 1;",
            "X-Originating-IP": "[45.77.12.10]", "User-Agent": "Mailer 1.0", "Message-ID": "<abc@bad.net>",
            "To": "victim@corp.com", "Subject": "Urgent",
        })
        got = {(f.kind, f.value, f.place, f.decision) for f in found(raw)}
        self.assertLessEqual({
            ("email", "a@sender-bad.com", "from", "analyze"), ("domain", "sender-bad.com", "from", "analyze"),
            ("domain", "reply-bad.com", "reply-to", "analyze"), ("domain", "bounce-bad.com", "return-path", "analyze"),
            ("ipv4", "45.77.12.9", "received", "record"), ("ipv4", "45.77.12.10", "x-originating-ip", "record"),
            ("display_name", "Bank Support", "from", "record"), ("user_agent", "Mailer 1.0", "user-agent", "record"),
            ("message_id", "<abc@bad.net>", "message-id", "record"), ("subject", "Urgent", "subject", "record"),
        }, got)
        self.assertNotIn("victim@corp.com", {value for _, value, _, _ in got})  # recipients are not indicators


class RuleTests(SimpleTestCase):
    def one(self, raw, kind, value, **options):
        return [f for f in found(raw, **options) if (f.kind, f.value) == (kind, value)]

    def test_a_rejected_value_is_kept_with_its_reason(self):
        for body, kind, value, reason in (
            (f"https://{E}/i/{MD5}", "md5", MD5, "inside a URL"),
            ("gateway 192.168.1.1", "ipv4", "192.168.1.1", "not a public address"),
            ("build 16.0.5.2", "ipv4", "16.0.5.2", "version or section number"),
        ):
            with self.subTest(body):
                (finding,) = self.one(mail(body), kind, value)
                self.assertEqual((finding.decision, finding.reason), ("rejected", reason))
        (finding,) = self.one(mail(f'<p class="c{MD5} {MD5}">x</p>', html=True), "md5", MD5)
        self.assertEqual(finding.reason, "in HTML markup")

    def test_what_was_written_is_kept(self):
        (finding,) = self.one(mail("see hxxps://evil-bank[.]com/a"), "url", f"https://{E}/a")
        self.assertEqual(finding.raw, "hxxps://evil-bank[.]com/a")

    def test_recorded_only_kinds(self):
        body = (f"host login.{E} CVE-2026-12345 call +33 1 23 45 67 89 pay GB82 WEST 1234 5698 7654 32 "
                f"send 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 or 0x52908400098527886E0F7030069857D2E4169EE7 "
                f"ssdeep 96:s4Ud1Lj96aoNHqSnGx+NlqzGDI:s4EBp96aoFSzqzy open invoice.zip")
        got = {(f.kind, f.value) for f in found(mail(body)) if f.decision == "record"}
        self.assertLessEqual({
            ("hostname", f"login.{E}"), ("cve", "CVE-2026-12345"), ("phone", "+33123456789"),
            ("iban", "GB82WEST12345698765432"), ("wallet", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
            ("wallet", "0x52908400098527886E0F7030069857D2E4169EE7"),
            ("ssdeep", "96:s4Ud1Lj96aoNHqSnGx+NlqzGDI:s4EBp96aoFSzqzy"), ("filename", "invoice.zip"),
        }, got)

    def test_a_wrong_checksum_is_not_an_iban_or_a_wallet(self):
        kinds = {f.kind for f in found(mail("GB00 WEST 1234 5698 7654 32 and 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3"))}
        self.assertFalse({"iban", "wallet"} & kinds)

    def test_allow_listed_and_own_domains_are_recorded_not_analyzed(self):
        raw = mail(f"https://{E}/a and https://intranet.corp.com/b")
        options = {"own_domains": ["corp.com"], "allowed": lambda kind, value: (kind, value) == ("domain", E)}
        self.assertEqual(analyzed(raw, **options), {("url", f"https://{E}/a")})
        reasons = {(f.kind, f.value): f.reason for f in found(raw, **options)}
        self.assertEqual(reasons["domain", E], "allow-listed")
        self.assertEqual(reasons["url", "https://intranet.corp.com/b"], "own domain")

    def test_the_cap_keeps_the_analyzed_values_first(self):
        body = " ".join(f"192.168.{n // 250}.{n % 250 + 1}" for n in range(MAX_VALUES + 5)) + f" https://{E}/z"
        result = extract(mail(body))
        self.assertIn(f"https://{E}/z", {f.value for f in result.findings})
        self.assertEqual(len({(f.kind, f.value) for f in result.findings}), MAX_VALUES)
        self.assertEqual(result.dropped, 7)

    def test_hostile_text_stays_fast(self):
        began = time.monotonic()
        for body in ("a" * 300_000, "a." * 150_000, "a@" * 100_000, "1:" * 150_000, "http://" * 40_000,
                     "+1 " * 100_000, "[" * 200_000):
            extract(mail(body))
        self.assertLess(time.monotonic() - began, 20)

    def test_garbage_gives_nothing(self):
        for raw in (b"", b"\x00\xff" * 100, b"Content-Type: multipart/mixed; boundary=x\n\n--x"):
            extract(raw)


U = f"https://{E}/x"
A = f'<a href="{U}">c</a>'


def raw_mail(body, content_type="text/plain; charset=utf-8", headers=""):
    body = body if isinstance(body, bytes) else body.encode()
    return f"{headers}Content-Type: {content_type}\n\n".encode() + body


def values(raw, decision="analyze", **options):
    return {f.value for f in found(raw, **options) if f.decision == decision}


class HostileMailTests(SimpleTestCase):
    """One test per finding of the branch review."""

    def test_an_archive_look_alike_does_not_hide_a_text_body(self):
        empty_zip = b"PK\x05\x06" + bytes(18)
        for body, content_type in ((b"MSCF " + A.encode(), "text/html"), (f"BZh hello {U}", "text/plain"),
                                   ("x" * 257 + "ustar " + U, "text/plain"), (A.encode() + empty_zip, "text/html"),
                                   (A, 'text/html; name="a.iso"'), (U, 'text/plain; name="a.zip"'),
                                   (A, 'text/html; name="a.ics"')):
            with self.subTest(content_type, body=body[:10]):
                self.assertIn(U, values(raw_mail(body, content_type)))

    def test_the_real_sender_is_found_behind_a_broken_or_spoofed_from(self):
        for header in ("support@example.com <x@evil-bank.com>", "[Bank] <x@evil-bank.com>",
                       "Bank (Support <x@evil-bank.com>", "x@evil-bank.com, a@["):
            with self.subTest(header):
                self.assertLessEqual({"x@evil-bank.com", E}, values(raw_mail("hi", headers=f"From: {header}\n")))
        spoof = raw_mail("hi", headers="From: support@example.com <x@evil-bank.com>\n")
        self.assertNotIn("support@example.com", values(spoof))
        self.assertIn("support@example.com", values(spoof, "record"))

    def test_deep_nesting_still_gives_the_headers_and_links(self):
        parts = "".join(f"--b{i}\nContent-Type: multipart/mixed; boundary=b{i + 1}\n\n" for i in range(1500))
        raw = (f"From: x@sender-bad.com\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\n{U}\n{parts}").encode()
        self.assertLessEqual({U, "x@sender-bad.com"}, values(raw))

    def test_any_charset_name_is_survived(self):
        for charset in ("idna", "undefined", '"a\x00b"', "nope"):
            with self.subTest(charset):
                self.assertIn(U, values(raw_mail(A, f"text/html; charset={charset}")))

    def test_padding_does_not_hide_a_link(self):
        self.assertIn(U, values(raw_mail("<!--" + "x" * 1_200_000 + "-->" + A, "text/html")))

    def test_a_cut_mail_says_so(self):
        result = extract(raw_mail("x " * 3_000_000 + U))
        self.assertTrue(result.truncated)

    def test_one_flooded_place_does_not_push_out_the_others(self):
        plain = " ".join(f"https://n{n}.example.com/" for n in range(MAX_VALUES))
        raw = (f"Content-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/plain\n\n{plain}\n"
               f"--b\nContent-Type: text/html\n\n{A}\n--b--\n").encode()
        self.assertIn(U, values(raw))
        crowd = ", ".join(f"a{n}@n{n}.example.com" for n in range(400))
        self.assertIn(U, values(raw_mail(A, "text/html", headers=f"From: {crowd}\n")))

    def test_links_are_read_as_a_browser_reads_them(self):
        for markup, url in (
            (f'<a href="{U}" href="https://example.com/">c</a>', U),
            (f'<a href="https://{E}\\@example.com/x">c</a>', f"https://{E}/@example.com/x"),
            (f'<a href="ht\ntps://{E}/x">c</a>', U), (f'<a href="\x01{U}">c</a>', U),
            (f'<a href="https:/{E}/x">c</a>', U), (f'<a href="https:\\\\{E}/x">c</a>', U),
            (f'<base href="https://{E}/"><a href="x">c</a>', U),
            (f'<meta http-equiv="refresh" content="0;{U}">', U), (f'<a href="//{E}/x">c</a>', U),
            (f'<object data="{U}"></object>', U),
        ):
            with self.subTest(markup):
                self.assertIn(url, values(raw_mail(markup, "text/html")))
                self.assertNotIn("example.com", values(raw_mail(markup, "text/html")))

    def test_punctuation_and_script_around_a_url(self):
        for body in (f"请访问{U}", f"{U}，谢谢", f"“{U}”", f"*{U}*", f"_{U}_", f"{U}– now", f"[{U}]({U})",
                     U.replace("-bank", "​-bank")):
            with self.subTest(body):
                self.assertEqual({v for v in values(mail(body)) if "://" in v}, {U})
        both = values(mail("https://a-evil.com,https://b-evil.com"))
        self.assertLessEqual({"https://a-evil.com", "https://b-evil.com"}, both)

    def test_a_country_domain_that_looks_like_a_file_is_still_a_sender(self):
        for address in ("x@banco-evil.com.py", "x@evil.sh"):
            with self.subTest(address):
                self.assertIn(address, values(raw_mail("hi", headers=f"From: {address}\n")))
                self.assertIn(address, values(mail(f"write {address}")))
        self.assertNotIn("logo@2x.png", values(mail("see logo@2x.png")))

    def test_a_references_line_with_a_link_is_a_link(self):
        for name in ("References", "In-Reply-To", "Message-ID"):
            with self.subTest(name):
                self.assertIn(U, values(mail(f"{name}: <{U}>")))

    def test_numeric_hosts_are_addresses(self):
        for host in ("760024073", "0x2d.0x4d.0xc.0x9", "45.77.3081", "45.77.12.9."):
            with self.subTest(host):
                self.assertIn("45.77.12.9", values(mail(f"go http://{host}/x")))
        self.assertIn("http://intranet/x", values(mail("go http://intranet/x"), "record"))

    def test_received_lines(self):
        raw = raw_mail("hi", headers="Received: from a ([IPv6:2606:4700:4700::1111]) by b [10.0.0.1];\n")
        self.assertIn("2606:4700:4700::1111", values(raw, "record"))
        self.assertIn("10.0.0.1", values(raw, "rejected"))

    def test_mailto_values_are_checked(self):
        got = values(raw_mail(f'<a href="mailto:a@{E},b@evil-two.com">m</a><a href="mailto:evil-three.com">n</a>'
                              f'<a href="mailto:c%40{E}">o</a>', "text/html"))
        self.assertLessEqual({f"a@{E}", "b@evil-two.com", f"c@{E}"}, got)
        self.assertNotIn("evil-three.com", got)

    def test_attachment_forms(self):
        inner = f"From: boss@evil-two.com\nSubject: pay\n\n{U}\n".encode()
        locked = io.BytesIO()
        with zipfile.ZipFile(locked, "w") as archive:
            archive.writestr("invoice.exe", "x")
        data = bytearray(locked.getvalue())
        data[6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1  # mark the member encrypted
        for name, part, expected in (
            ("utf-16", (A.encode("utf-16"), "text", "html", "a.html"), U),
            ("script", (f'<script>location.href="{U}"</script>'.encode(), "text", "html", "a.html"), U),
            ("eml", (inner, "application", "octet-stream", "a.eml"), "boss@evil-two.com"),
        ):
            with self.subTest(name):
                got = values(mail(attachments=[part]))
                self.assertIn(expected, got)
        attached = (b"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\n\n" + inner
                    + b"\n--b--\n")
        self.assertLessEqual({U, "boss@evil-two.com"}, values(attached))
        encoded = base64.encodebytes(inner).decode()
        self.assertIn(U, values(raw_mail(encoded, "message/rfc822", headers="Content-Transfer-Encoding: base64\n")))
        self.assertIn("invoice.exe", values(mail(attachments=[(bytes(data), "application", "zip", "a.zip")]), "record"))

    def test_a_calendar_description_is_read_as_text(self):
        ics = f"BEGIN:VCALENDAR\nBEGIN:VEVENT\nDESCRIPTION:see hxxps://{E}[.]invalid\\, 45.77.12.9\nEND:VEVENT\nEND:VCALENDAR\n"
        self.assertIn("45.77.12.9", values(raw_mail(ics, "text/calendar")))

    def test_a_failing_caller_argument_loses_nothing(self):
        def boom(kind, value):
            raise RuntimeError
        self.assertIn(U, {f.value for f in extract(mail(U), allowed=boom, qr_texts=[None]).findings})

    def test_a_failed_checksum_does_not_erase_the_text_under_it(self):
        self.assertIn("1e117d9d372bb6826bd81d3542a419d6", values(mail("1e117d9d372bb6826bd81d3542a419d6")))
        self.assertIn("AB12CDEF0123456789ABCDEF01234567".lower(), values(mail("AB12CDEF0123456789ABCDEF01234567")))
        self.assertIn("evil.com", values(mail("ORDER AB12 3456 EVIL.COM now")))

    def test_small_things(self):
        self.assertIn(("phone", "+33123456789"), {(f.kind, f.value) for f in found(mail("+33 (0)1 23 45 67 89"))})

    def test_hostile_shapes_stay_fast(self):
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
            for n in range(45):
                archive.writestr(f"{n}.txt", "a.com " * 170_000)
        for name, raw in (
            ("defanged words", raw_mail(" ".join(f"a{n}[.]com" for n in range(40_000)))),
            ("zip of text", mail(attachments=[(zipped.getvalue(), "application", "zip", "a.zip")])),
            ("semicolons", raw_mail("hi", "text/plain" + ";" * 100_000)),
            ("quotes", raw_mail("hi", headers="From: " + '"' * 100_000 + "\n")),
            ("subject", raw_mail("hi", headers="Subject: " + "a " * 200_000 + "\n")),
        ):
            with self.subTest(name):
                began = time.monotonic()
                extract(raw)
                self.assertLess(time.monotonic() - began, 15)


class SecondReviewTests(SimpleTestCase):
    def test_real_sender_forms(self):
        decoys = " ".join(f"a{n}@example.com" for n in range(20))
        for header, address in (
            (f"x@{E} <", f"x@{E}"), (f"x@{E} <>", f"x@{E}"), (f"x@{E} (<)", f"x@{E}"),
            (f'"{decoys}" <x@{E}>', f"x@{E}"), ('"' + "a" * 9000 + f'" <x@{E}>', f"x@{E}"),
            (f'<"x y"@{E}>', f"x y@{E}"), (f"<x!@{E}>", f"x!@{E}"), (f"<x @ {E}>", f"x@{E}"), (f"x@(c){E}", f"x@{E}"),
            (f"<{'a' * 70}@{E}>", f"{'a' * 70}@{E}"), (f"<o'brien@{E}>", f"o'brien@{E}"),
            (f"<SRS0=ab/c=XY=example.com=user@{E}>", f"srs0=ab/c=xy=example.com=user@{E}"),
        ):
            with self.subTest(header[:40]):
                self.assertLessEqual({address, E}, values(raw_mail("hi", headers=f"From: {header}\n")))

    def test_marks_and_labels_do_not_hide_a_body(self):
        inner = f"From: boss@evil-two.com\n\n{U}\n"
        for name, raw in (
            ("false bom", raw_mail(b"\xff\xfe" + A.encode(), "text/html; charset=utf-8")),
            ("punycode", raw_mail(A, "text/html; charset=punycode")),
            ("ics name", raw_mail("<!--BEGIN:VCALENDAR-->" + A, 'text/html; name="a.ics"')),
            ("false base64", raw_mail(inner, "message/rfc822", headers="Content-Transfer-Encoding: base64\n")),
        ):
            with self.subTest(name):
                self.assertIn(U, values(raw))

    def test_attachments_do_not_use_up_the_body(self):
        big, bad = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("a.txt", " " * 5_000_000)
        nest = "".join(f"--b{i}\nContent-Type: multipart/mixed; boundary=b{i + 1}\n\n" for i in range(1500))
        with zipfile.ZipFile(bad, "w") as archive:
            archive.writestr("a.eml", "Content-Type: multipart/mixed; boundary=b0\n\n" + nest)
            archive.writestr("b.html", A)
        first = (b"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/zip; name=a.zip\n"
                 b"Content-Transfer-Encoding: base64\n\n" + base64.encodebytes(big.getvalue())
                 + f"--b\nContent-Type: text/html\n\n{A}\n--b--\n".encode())
        self.assertIn(U, values(first))
        self.assertIn(U, values(mail(attachments=[(bad.getvalue(), "application", "zip", "a.zip")])))

    def test_link_forms(self):
        for markup, url in ((f'<a href="/\\{E}/x">c</a>', U),
                            (f'<base href="https://{E}/"><a href="x?next=https://example.com">c</a>',
                             f"{U}?next=https://example.com"),
                            (f'<script>a="https:\\/\\/{E}\\/x"</script>', U)):
            with self.subTest(markup):
                self.assertIn(url, values(raw_mail(markup, "text/html")))
        self.assertIn(E, values(mail(f"https://{E}请点击")))
        self.assertIn("BE68539007547034", values(mail("BE68 5390 0754 7034 PAID NOW"), "record"))

    def test_a_calendar_url_line_is_not_crowded_out(self):
        crowd = " ".join(f"https://n{n}.example.com/" for n in range(60))
        ics = f"BEGIN:VCALENDAR\nBEGIN:VEVENT\nDESCRIPTION:{crowd}\nURL:{U}\nEND:VEVENT\nEND:VCALENDAR\n"
        self.assertIn(U, values(raw_mail(ics, "text/calendar")))


class ImageAndStyleTests(SimpleTestCase):
    def test_what_only_draws_the_mail_is_recorded_not_analyzed(self):
        for markup in (f'<img src="{U}">', f'<table background="{U}"></table>', f'<div style="background:url({U})">x</div>',
                       f'<style>p {{ background: url({U}) }}</style>', f'<svg><image href="{U}"/></svg>'):
            with self.subTest(markup):
                raw = raw_mail(markup, "text/html")
                self.assertEqual(values(raw), set())
                self.assertEqual({(f.kind, f.decision, f.reason) for f in found(raw) if f.value in (U, E)},
                                 {("url", "record", "image or style"), ("domain", "record", "image or style")})

    def test_a_value_also_linked_is_still_analyzed(self):
        self.assertLessEqual({U, E}, values(raw_mail(f'<img src="{U}">{A}', "text/html")))
        self.assertIn(E, values(raw_mail(f'<img src="{U}">', "text/html", headers=f"From: x@{E}\n")))


class HashInAddressTests(SimpleTestCase):
    def test_a_token_of_an_address_is_never_a_hash(self):
        for body in (f"{E}/i/{MD5}", f"evil-bank[.]com/i/{MD5}", f"//{E}/i/{MD5}", f"45.77.12.9/i/{MD5}",
                     f"ftp://{E}/{MD5}", f"/unsubscribe/{MD5}", f"index.php?uid={MD5}", f"?a=1&s={MD5}",
                     f"https://{E}/i/ {MD5}", f"https://{E}/i/\n{MD5}", f"https://{E}/t?uid=\n{MD5}"):
            with self.subTest(body):
                raw = mail(body)
                self.assertNotIn(MD5, values(raw))
                self.assertIn("inside a URL", {f.reason for f in found(raw) if f.value == MD5})

    def test_a_hash_written_as_a_hash_is_still_analyzed(self):
        for body in (MD5, f"md5={MD5}", f"MD5: {MD5}", f"md5/sha1 of the file: {MD5}", f"https://{E}/\n{MD5}",
                     f"see https://{E}/report.\n{MD5}"):
            with self.subTest(body):
                self.assertIn(MD5, values(mail(body)))
