"""The analysis options a CERT or Admin user may change, and what is accepted for each."""
from unittest import mock

from django.test import SimpleTestCase

from case_handler import ai_recovery, recheck
from settings.options import OPTIONS, clean, default_of
from workflows import compare


class OptionTests(SimpleTestCase):
    def test_the_options_are_the_ones_of_the_design(self):
        self.assertEqual(len(OPTIONS), 18)
        self.assertEqual(OPTIONS["scoring.recheck_mode"].confirm, ("enforce",))
        self.assertEqual(OPTIONS["scoring.ai_recovery_mode"].confirm, ("on",))

    def test_the_modes_are_the_ones_the_code_reads(self):
        self.assertEqual(OPTIONS["scoring.recheck_mode"].choices, recheck.MODES)
        self.assertEqual(OPTIONS["scoring.ai_recovery_mode"].choices, ai_recovery.MODES)
        self.assertEqual(OPTIONS["workflows.mode.mail"].choices, (compare.OFF, compare.COMPARE))

    def test_refused_values(self):
        for key, value in [
            ("url_analysis.enabled", "true"), ("url_analysis.max_per_domain", True),
            ("url_analysis.max_per_domain", 0), ("url_analysis.max_per_domain", 101),
            ("url_analysis.max_per_domain", 2.5), ("scoring.ai_recovery_days", float("nan")),
            ("scoring.ai_recovery_days", float("inf")), ("scoring.recheck_mode", "on"),
            ("scoring.recheck_stages_hours", []), ("scoring.recheck_stages_hours", [1, 2, 3, 4, 5, 6]),
            ("scoring.recheck_stages_hours", [0]), ("scoring.recheck_stages_hours", [100000000]),
            ("url_analysis.suspicious_tlds", ["co.uk"]), ("analysis.reuse_hours", {"url": 8761}),
            ("analysis.reuse_hours", {"file": 1}), ("url_analysis.suspicious_tlds", "zip"),
            ("url_analysis.suspicious_tlds", ["two words"]), ("url_analysis.suspicious_tlds", [1]),
            ("url_analysis.shortener_domains", ["a" * 254]),
            ("scoring.trusted_authserv_ids", [f"mx{i}" for i in range(201)]),
        ]:
            with self.subTest(key=key, value=str(value)[:40]), self.assertRaises(ValueError):
                clean(OPTIONS[key], value)

    def test_a_typed_list_is_cleaned(self):
        self.assertEqual(clean(OPTIONS["url_analysis.suspicious_tlds"], [" .ZIP ", "", "mov", "zip"]), ["zip", "mov"])
        self.assertEqual(clean(OPTIONS["scoring.trusted_authserv_ids"], [" MX.Example.com "]), ["MX.Example.com"])

    def test_zero_keeps_every_workflow_run(self):
        self.assertEqual(clean(OPTIONS["workflows.retention_days"], 0), 0)

    def test_uploads_are_kept_30_days_and_zero_keeps_them_all(self):
        option = OPTIONS["uploads.retention_days"]
        self.assertEqual(option.default, 30)
        self.assertEqual(clean(option, 0), 0)
        for value in (-1, 3651, 1.5, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                clean(option, value)

    def test_missing_reuse_types_are_zero(self):
        self.assertEqual(clean(OPTIONS["analysis.reuse_hours"], {"url": 24}),
                         {"url": 24, "domain": 0, "ip": 0, "hash": 0})

    def test_default_follows_the_settings_file_then_the_code(self):
        with mock.patch("settings.options.settings_get", lambda key, default=None: default):
            self.assertIs(default_of(OPTIONS["url_analysis.enabled"]), False)
        with mock.patch("settings.options.settings_get", lambda key, default=None: True):
            self.assertIs(default_of(OPTIONS["url_analysis.enabled"]), True)
        with mock.patch("settings.options.settings_get", lambda key, default=None: None):
            self.assertEqual(default_of(OPTIONS["url_analysis.max_per_domain"]), 5)
