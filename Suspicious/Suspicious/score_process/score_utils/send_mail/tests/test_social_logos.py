"""The social icons go out as attachments: none may be an SVG, which mail gateways refuse."""
from django.test import SimpleTestCase

from score_process.score_utils.send_mail.social_logos import SOCIAL_LOGOS


class SocialLogosTests(SimpleTestCase):
    def test_every_icon_is_a_png(self):
        for branch, icons in SOCIAL_LOGOS.items():
            for name, uri in icons.items():
                with self.subTest(branch=branch, name=name):
                    self.assertTrue(uri.startswith("data:image/png;base64,"))
