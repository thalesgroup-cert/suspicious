"""normalize_email: one definition of "the same address" (lower case, plus the domain aliases of settings.json)."""
from unittest.mock import patch

from django.test import SimpleTestCase

from profiles import email_identity as ei
from suspicious.config_schema import EmailConfig

ALIASES = {"meridiangroup.com.au": "au.meridiangroup.com", "meridian.co.nz": "nz.meridiangroup.com"}


def aliases(mapping):
    return patch("settings.config.get_section", return_value={"domain_aliases": mapping})


class NormalizeTest(SimpleTestCase):
    def test_case_is_folded_in_the_local_part_and_the_domain(self):
        with aliases({}):
            self.assertEqual(ei.normalize_email("Tom.Mehan@MeridianGroup.COM"), "tom.mehan@meridiangroup.com")

    def test_surrounding_space_is_dropped(self):
        with aliases({}):
            self.assertEqual(ei.normalize_email("  tom.mehan@meridiangroup.com \n"), "tom.mehan@meridiangroup.com")

    def test_an_aliased_domain_becomes_its_canonical_domain(self):
        with aliases(ALIASES):
            self.assertEqual(ei.normalize_email("Tom.Mehan@meridiangroup.com.au"), "tom.mehan@au.meridiangroup.com")
            self.assertEqual(ei.normalize_email("tom.mehan@MERIDIANGROUP.COM.AU"), "tom.mehan@au.meridiangroup.com")
            self.assertEqual(ei.normalize_email("sam@meridian.co.nz"), "sam@nz.meridiangroup.com")

    def test_the_canonical_domain_and_other_domains_are_left_alone(self):
        with aliases(ALIASES):
            self.assertEqual(ei.normalize_email("tom.mehan@au.meridiangroup.com"), "tom.mehan@au.meridiangroup.com")
            self.assertEqual(ei.normalize_email("tom@elsewhere.example"), "tom@elsewhere.example")

    def test_only_the_exact_domain_is_aliased_not_a_subdomain_or_a_suffix_look_alike(self):
        with aliases(ALIASES):
            self.assertEqual(ei.normalize_email("tom@mail.meridiangroup.com.au"), "tom@mail.meridiangroup.com.au")
            self.assertEqual(ei.normalize_email("tom@evilmeridiangroup.com.au"), "tom@evilmeridiangroup.com.au")
            self.assertEqual(ei.normalize_email("tom@meridiangroup.com.au.evil.example"), "tom@meridiangroup.com.au.evil.example")

    def test_it_is_idempotent(self):
        with aliases(ALIASES):
            for raw in ("Tom.Mehan@meridiangroup.com.au", "a@b.example", "  X@Y.Example "):
                once = ei.normalize_email(raw)
                self.assertEqual(ei.normalize_email(once), once)

    def test_things_that_are_not_an_address_come_back_lower_case_and_stripped_not_raised(self):
        with aliases(ALIASES):
            self.assertEqual(ei.normalize_email("E12345"), "e12345")
            self.assertEqual(ei.normalize_email(""), "")
            self.assertEqual(ei.normalize_email(None), "")
            self.assertEqual(ei.normalize_email("a@b@meridiangroup.com.au"), "a@b@au.meridiangroup.com")  # the last @ splits

    def test_the_same_person_on_two_domains_normalizes_to_one_address(self):
        with aliases(ALIASES):
            self.assertEqual(ei.normalize_email("Tom.Mehan@meridiangroup.com.au"), ei.normalize_email("tom.mehan@au.meridiangroup.com"))
            self.assertTrue(ei.same_address("Tom.Mehan@meridiangroup.com.au", "tom.mehan@au.meridiangroup.com"))
            self.assertFalse(ei.same_address("tom.mehan@meridiangroup.com.au", "tim.mehan@au.meridiangroup.com"))


class ConfigTest(SimpleTestCase):
    def test_no_setting_means_no_aliases(self):
        with patch("settings.config.get_section", return_value={}):
            self.assertEqual(ei.domain_aliases(), {})
            self.assertEqual(ei.normalize_email("Tom@X.Example"), "tom@x.example")

    def test_the_map_is_read_lower_cased_and_trimmed(self):
        with aliases({" MeridianGroup.COM.AU ": " AU.MeridianGroup.com "}):
            self.assertEqual(ei.domain_aliases(), {"meridiangroup.com.au": "au.meridiangroup.com"})

    def test_a_bad_entry_is_ignored_and_the_good_ones_still_work(self):
        bad = {"a.example": "a.example", "b.example": "c.example", "c.example": "d.example", "x@y.example": "z.example",
               "": "k.example", "g.example": "", "ok.example": "canon.example", "n.example": 5}
        with aliases(bad), self.assertLogs("profiles.email_identity", level="WARNING") as logs:
            got = ei.domain_aliases()
        self.assertEqual(got, {"ok.example": "canon.example"})
        self.assertGreaterEqual(len(logs.output), 1)

    def test_a_section_that_is_not_a_mapping_is_ignored(self):
        for value in (None, [], "x", 3):
            with self.subTest(value=value), aliases(value):
                self.assertEqual(ei.domain_aliases(), {})


class ProblemMessageTest(SimpleTestCase):
    def test_each_kind_of_mistake_is_named_so_it_can_be_found_in_the_settings(self):
        self.assertIn("itself", ei.check_aliases({"a.example": "a.example"})[1][0])
        self.assertIn("chain or a cycle", ei.check_aliases({"a.example": "b.example", "b.example": "a.example"})[1][0])
        self.assertIn("not a bare domain", ei.check_aliases({"a@x.example": "b.example"})[1][0])
        self.assertIn("empty", ei.check_aliases({"a.example": ""})[1][0])


class SchemaTest(SimpleTestCase):
    def test_a_good_map_is_accepted_and_normalized(self):
        cfg = EmailConfig(domain_aliases={"A.example": "B.example", "c.example": "b.example"})
        self.assertEqual(cfg.domain_aliases, {"a.example": "b.example", "c.example": "b.example"})

    def test_it_defaults_to_empty(self):
        self.assertEqual(EmailConfig().domain_aliases, {})

    def test_a_cycle_a_chain_or_a_self_alias_fails_the_configuration_loudly(self):
        for bad in ({"a.example": "b.example", "b.example": "a.example"},
                    {"a.example": "b.example", "b.example": "c.example"},
                    {"a.example": "a.example"},
                    {"a@x.example": "b.example"},
                    {"a.example": "b.example/path"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    EmailConfig(domain_aliases=bad)
