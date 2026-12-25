from unittest.mock import patch

from django.test import TestCase

from url_process.url_utils.url_handler import URLHandler


class BareQueryTests(TestCase):
    """``validators`` calls these no URL, and they were kept as a domain only: never analyzed."""

    def test_a_web_link_it_refuses_is_still_a_link(self):
        for url in ("https://evil-bank.com/a?token", "https://evil-bank.com/a?x=1&flag", "http://evil-bank.com/a|b",
                    "https://evil-bank.com:8443/a?t"):
            with self.subTest(url), patch("ioc_extract.store.enabled", return_value=False):
                link, domain = URLHandler().handle_url(url)
                self.assertEqual(link.address, url)
                self.assertIsNotNone(domain)

    def test_what_is_not_a_link_stays_one(self):
        for value in ("evil-bank.com", "not a link", "https://nodot/a?t", "https://evil-bank.com/a b"):
            with self.subTest(value), patch("ioc_extract.store.enabled", return_value=False):
                self.assertIsNone(URLHandler().handle_url(value)[0])
