import email
import email.policy
from unittest import mock

from django.test import SimpleTestCase
from jinja2 import meta

from score_process.score_utils.send_mail.send_email_service import SendMailService
from score_process.score_utils.send_mail.text_part import html_to_text
from score_process.score_utils.send_mail.utils import load_email_template

class _Anything:
    """Stands in for any variable a template asks for: every attribute, item and call gives it back, it prints as
    nothing and is false and empty."""

    def __getattr__(self, name):
        return self

    def __getitem__(self, key):
        return self

    def __call__(self, *args, **kwargs):
        return self

    def __iter__(self):
        return iter(())

    def __str__(self):
        return ""

    def __bool__(self):
        return False

    def __len__(self):
        return 0

    def __float__(self):
        return 0.0

    def __int__(self):
        return 0

    __index__ = __int__


TEMPLATES = ("acknowledgement_email.jinja2", "challenge_email.jinja2", "final_email.jinja2", "modification_email.jinja2")


class HtmlToTextTest(SimpleTestCase):
    def test_blocks_become_lines_and_a_table_row_stays_on_one_line(self):
        text = html_to_text("<h1>Verdict</h1><p>Do not click.</p><table><tr><td>From</td><td>a@x.test</td></tr>"
                            "<tr><td>Score</td><td>9</td></tr></table>")
        self.assertEqual(text.split("\n"), ["Verdict", "", "Do not click.", "", "From a@x.test", "Score 9", ""])

    def test_a_link_gets_its_address_unless_the_text_already_shows_it(self):
        text = html_to_text('<a href="https://portal.example/c/1">Track my submission</a> '
                            '<a href="https://portal.example/x">https://portal.example/x</a> '
                            '<a href="mailto:cert@x.test">cert@x.test</a> <a href="javascript:alert(1)">go</a>')
        self.assertIn("Track my submission (https://portal.example/c/1)", text)
        self.assertEqual(text.count("https://portal.example/x"), 1)
        self.assertEqual(text.count("cert@x.test"), 1)
        self.assertNotIn("javascript", text)

    def test_script_style_head_and_the_preview_padding_are_dropped(self):
        text = html_to_text("<html><head><title>t</title><style>p{color:red}</style></head><body>"
                            "<div style='display:none'>͏‌ ͏‌</div><script>x()</script>"
                            "<p>Hello</p></body></html>")
        self.assertEqual(text, "Hello\n")

    def test_an_image_is_its_alt_text_or_nothing(self):
        self.assertEqual(html_to_text('<p>A<img src="data:image/png;base64,AAAA" alt="Logo">B</p>'), "ALogoB\n")
        self.assertEqual(html_to_text('<p>A<img src="x.png">B</p>'), "AB\n")

    def test_entities_accents_and_empty_input(self):
        self.assertEqual(html_to_text("<p>Pi&egrave;ce &amp; jointe : café</p>"), "Pièce & jointe : café\n")
        self.assertEqual(html_to_text(""), "\n")
        self.assertEqual(html_to_text(None), "\n")

    def test_long_runs_of_blank_lines_collapse(self):
        self.assertEqual(html_to_text("<p>a</p><br><br><br><br><p>b</p>"), "a\n\nb\n")

    def test_the_real_templates_give_a_readable_text_with_no_markup(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                template = load_email_template(name)
                source = template.environment.loader.get_source(template.environment, name)[0]
                names = meta.find_undeclared_variables(template.environment.parse(source))
                text = html_to_text(template.render({n: _Anything() for n in names}))
                self.assertGreater(len(text), 200)
                for leftover in ("<", ">", "{{", "{%", "͏", "‌"):
                    self.assertNotIn(leftover, text)


class MessageShapeTest(SimpleTestCase):
    def _sent(self, html):
        service = SendMailService(host="h", port=25, login="l", password="p")
        service._SendMailService__server = mock.Mock()
        service.publish_email(subject="Verdict", sender="cert@x.test", recipient="user@x.test", html=html)
        return email.message_from_string(service._SendMailService__server.sendmail.call_args.args[2],
                                         policy=email.policy.default)

    def test_the_mail_is_text_first_and_html_last(self):
        message = self._sent("<h1>Décision</h1><p>Do not click <a href='https://p.example/1'>here</a>.</p>")
        self.assertEqual(message.get_content_type(), "multipart/alternative")
        self.assertEqual([part.get_content_type() for part in message.iter_parts()], ["text/plain", "text/html"])
        self.assertIn("Décision", message.get_body(preferencelist=("plain",)).get_content())
        self.assertIn("here (https://p.example/1)", message.get_body(preferencelist=("plain",)).get_content())
        self.assertIn("<h1>", message.get_body(preferencelist=("html",)).get_content())

    def test_the_headers_are_unchanged(self):
        message = self._sent("<p>x</p>")
        self.assertEqual((message["From"], message["To"], message["Subject"]), ("cert@x.test", "user@x.test", "Verdict"))
