from django.core.cache import cache
from django.test import SimpleTestCase

from connectors.contrib.mail_consistency import checks
from connectors.contrib.mail_consistency.directory import Directory, Employee, normal_name


class NormalNameTest(SimpleTestCase):
    def test_the_same_person_written_in_different_ways(self):
        want = frozenset({"jean", "dupont"})
        for value in ("Jean Dupont", "JEAN DUPONT", "Dupont, Jean", "Jean  Dupont", "Jéan Dupont", "Dr. Jean Dupont",
                      "Jean Dupont (Vendor)", "Jean Dupont [external]", '"Jean Dupont"', "Dupont Jean"):
            with self.subTest(value=value):
                self.assertEqual(normal_name(value), want)

    def test_what_is_not_a_person_name(self):
        for value in ("", None, "Jean", "Support", "Agent 007", "jean@vendor.example", "a b c d e f g h"):
            with self.subTest(value=value):
                self.assertIsNone(normal_name(value))

    def test_accents_are_folded(self):
        self.assertEqual(normal_name("Léa Müller"), normal_name("Lea Muller"))


class FakeConnection:
    def __init__(self, entries=None, error=None):
        self.entries, self.error, self.calls = entries or [], error, []

    def search_ext_s(self, base, scope, filterstr, attrlist=None, sizelimit=0, timeout=-1):
        self.calls.append({"base": base, "filter": filterstr, "attrs": attrlist, "sizelimit": sizelimit, "timeout": timeout})
        if self.error:
            raise self.error
        return self.entries


def entry(name, mail, attr="displayName"):
    return (f"uid={mail},dc=meridian,dc=example", {attr: [name.encode()], "cn": [name.encode()], "mail": [mail.encode()]})


def make(conn, **kw):
    return Directory(connect=lambda: conn, base_dn="dc=meridian,dc=example", **kw)


class DirectoryTest(SimpleTestCase):
    def setUp(self):
        cache.clear()

    def test_only_an_exact_match_of_the_normalised_name_is_returned(self):
        conn = FakeConnection([entry("Jean Dupont", "jean.dupont@meridian.example"), entry("Marie Dupont", "marie.dupont@meridian.example"),
                               entry("Jean Duponte", "jean.duponte@meridian.example")])
        found = make(conn).employees_named("Dupont, Jean")
        self.assertEqual(found, [Employee("Jean Dupont", ("jean.dupont@meridian.example",))])

    def test_the_search_asks_for_active_people_with_every_name_part_and_is_bounded(self):
        conn = FakeConnection()
        make(conn).employees_named("Jean Dupont")
        call = conn.calls[0]
        self.assertEqual(call["filter"], "(&(Tpresent=true)(|(&(displayName=*dupont*)(displayName=*jean*))(&(cn=*dupont*)(cn=*jean*))))")
        self.assertEqual(call["base"], "dc=meridian,dc=example")
        self.assertLessEqual(call["sizelimit"], 25)
        self.assertGreater(call["timeout"], 0)
        self.assertIn("mail", call["attrs"])

    def test_filter_characters_in_a_name_cannot_widen_the_search(self):
        import re

        for hostile in ("Jean Dupont*)(uid=*", "Jean Dup\\ont", "Jean )(|(objectClass=*"):
            conn = FakeConnection()
            make(conn).employees_named(hostile)
            self.assertEqual(len(conn.calls), 1, hostile)
            # only letters reach the filter, so no clause can be added
            values = re.findall(r"=\*([^*]*)\*", conn.calls[0]["filter"])
            self.assertTrue(values and all(re.fullmatch(r"[^\W\d_]+", v) for v in values), values)

    def test_the_attributes_and_the_active_filter_are_settings(self):
        conn = FakeConnection([entry("Jean Dupont", "jean@meridian.example", attr="gecos")])
        found = make(conn, name_attrs=("gecos",), active_filter="(objectClass=inetOrgPerson)").employees_named("Jean Dupont")
        self.assertEqual(len(found), 1)
        self.assertEqual(conn.calls[0]["filter"], "(&(objectClass=inetOrgPerson)(|(&(gecos=*dupont*)(gecos=*jean*))))")

    def test_an_accented_name_is_searched_in_both_spellings(self):
        conn = FakeConnection([entry("Léa Müller", "lea@meridian.example")])
        found = make(conn).employees_named("Léa Müller")
        self.assertEqual([e.name for e in found], ["Léa Müller"])
        self.assertIn("(|(displayName=*müller*)(displayName=*muller*))", conn.calls[0]["filter"])
        self.assertIn("(|(displayName=*léa*)(displayName=*lea*))", conn.calls[0]["filter"])

    def test_an_answer_is_cached_and_a_failure_is_not(self):
        conn = FakeConnection([entry("Jean Dupont", "jean@meridian.example")])
        d = make(conn)
        d.employees_named("Jean Dupont")
        d.employees_named("Dupont Jean")
        self.assertEqual(len(conn.calls), 1)
        failing = FakeConnection(error=OSError("down"))
        self.assertIsNone(make(failing).employees_named("Marie Curie"))
        self.assertIsNone(make(failing).employees_named("Marie Curie"))
        self.assertEqual(len(failing.calls), 2)

    def test_a_name_that_cannot_be_a_person_is_not_searched(self):
        conn = FakeConnection()
        self.assertEqual(make(conn).employees_named("Support"), [])
        self.assertEqual(conn.calls, [])

    def test_an_ldap_error_means_unknown(self):
        import ldap
        self.assertIsNone(make(FakeConnection(error=ldap.SERVER_DOWN())).employees_named("Jean Dupont"))
        self.assertIsNone(make(FakeConnection(error=ldap.SIZELIMIT_EXCEEDED())).employees_named("Jean Dupont"))


class StubDirectory:
    def __init__(self, people):
        self.people = people

    def employees_named(self, name):
        return self.people


JEAN = [Employee("Jean Dupont", ("jean.dupont@meridian.example",))]


class DisplayNameCheckTest(SimpleTestCase):
    own = {"meridian.example"}

    def run_check(self, name, address, people, own=None):
        return checks.display_name_of_employee(name, address, StubDirectory(people), self.own if own is None else own)

    def test_an_employees_name_on_an_outside_address(self):
        facts = self.run_check("Jean Dupont", "jean.dupont@vendor.example", JEAN)
        self.assertEqual([f.key for f in facts], ["display_name_of_employee"])
        self.assertEqual(facts[0].points, 4)
        self.assertNotIn("meridian", facts[0].note)  # nothing from the directory is shown

    def test_a_free_mail_address_counts_for_more(self):
        for address in ("jean.dupont@gmail.com", "jdupont@hotmail.fr", "jean@libero.it", "jean@yahoo.es"):
            with self.subTest(address=address):
                self.assertEqual(self.run_check("Jean Dupont", address, JEAN)[0].points, 8)

    def test_a_name_shared_by_several_employees_counts_for_half(self):
        many = [Employee("Jean Dupont", (f"j{i}@meridian.example",)) for i in range(3)]
        self.assertEqual(self.run_check("Jean Dupont", "jean@vendor.example", many)[0].points, 2)
        self.assertEqual(self.run_check("Jean Dupont", "jean@gmail.com", many)[0].points, 4)

    def test_our_own_domains_and_their_subdomains_are_not_outside(self):
        for address in ("jean.dupont@meridian.example", "jean@mail.meridian.example"):
            with self.subTest(address=address):
                self.assertEqual(self.run_check("Jean Dupont", address, JEAN), [])

    def test_the_employee_writing_from_their_own_other_address_is_not_an_impostor(self):
        self.assertEqual(self.run_check("Jean Dupont", "jean.dupont@meridian.example", JEAN), [])
        mine = [Employee("Jean Dupont", ("jean.dupont@meridian.example", "jdupont@gmail.com"))]
        self.assertEqual(self.run_check("Jean Dupont", "jdupont@gmail.com", mine), [])

    def test_no_match_unknown_or_nothing_to_judge(self):
        self.assertEqual(self.run_check("Jean Dupont", "x@vendor.example", []), [])
        self.assertEqual(self.run_check("Jean Dupont", "x@vendor.example", None), [])
        self.assertEqual(self.run_check("", "x@vendor.example", JEAN), [])
        self.assertEqual(self.run_check("Jean Dupont", "not-an-address", JEAN), [])
        self.assertEqual(checks.display_name_of_employee("Jean Dupont", "x@vendor.example", None, self.own), [])


class PagedConnection:
    """search_ext + result3, as the paged search of the self-test uses; ``rows`` maps a filter to its entries."""

    def __init__(self, rows=None, error=None):
        self.rows, self.error, self.calls = rows or {}, error, []

    def search_ext(self, base, scope, filterstr, attrlist=None, serverctrls=None, timeout=-1):
        if self.error:
            raise self.error
        self.calls.append({"base": base, "filter": filterstr, "controls": serverctrls})
        return len(self.calls)

    def result3(self, msgid, timeout=-1):
        filterstr = self.calls[msgid - 1]["filter"]
        page = next((v for k, v in self.rows.items() if k in filterstr), [])
        return (101, page[:5], msgid, [])


class SelfTestTest(SimpleTestCase):
    def conn(self, active, named):
        return PagedConnection({"(|(displayName=*)(cn=*))": named, "(Tpresent=true)": active})

    def run_test(self, conn, **kw):
        return Directory(connect=lambda: conn, base_dn="dc=meridian,dc=example", **kw).self_test()

    def test_a_directory_that_fits_the_settings(self):
        people = [entry("Jean Dupont", "j@meridian.example"), entry("Marie Curie", "m@meridian.example")]
        result = self.run_test(self.conn(people, people))
        self.assertEqual((result.reachable, result.active, result.named), (True, 2, 2))

    def test_an_active_filter_that_matches_nobody(self):
        result = self.run_test(self.conn([], []))
        self.assertEqual((result.reachable, result.active), (True, 0))

    def test_active_people_without_a_full_name_in_the_attributes(self):
        one_word = [("uid=a", {"displayName": [b"jdupont"], "mail": [b"a@meridian.example"]})]
        result = self.run_test(self.conn(one_word, one_word))
        self.assertEqual((result.active, result.named), (1, 0))
        none = [("uid=a", {"mail": [b"a@meridian.example"]})]
        self.assertEqual(self.run_test(self.conn(none, [])).named, 0)

    def test_the_search_is_one_small_page(self):
        conn = self.conn([], [])
        self.run_test(conn)
        self.assertTrue(all(c["controls"] and c["controls"][0].size <= 10 for c in conn.calls))

    def test_an_unreachable_directory(self):
        result = self.run_test(PagedConnection(error=OSError("down")))
        self.assertFalse(result.reachable)
        self.assertEqual(result.error, "OSError")
        self.assertEqual((result.active, result.named), (0, 0))

    def test_the_settings_reach_the_filters(self):
        conn = PagedConnection()
        self.run_test(conn, name_attrs=("gecos",), active_filter="(objectClass=inetOrgPerson)")
        self.assertEqual(conn.calls[0]["filter"], "(objectClass=inetOrgPerson)")
        self.assertEqual(conn.calls[1]["filter"], "(&(objectClass=inetOrgPerson)(|(gecos=*)))")
