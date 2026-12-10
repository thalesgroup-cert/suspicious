from email.message import EmailMessage
from unittest import mock

from django.test import SimpleTestCase

from connectors import engines
from connectors.base import CatalogEntry
from connectors.contrib.mail_consistency import connector as mod
from connectors.contrib.mail_consistency.connector import MAIL_CONSISTENCY, MailConsistencyConnector
from connectors.contrib.mail_consistency.directory import Employee, SelfTest

ENTRY = CatalogEntry(MAIL_CONSISTENCY, MAIL_CONSISTENCY, ("mail_archive",))

PASTED = """Please use the new account below.

From: Jean Dupont <jean.dupont@northwind-supplies.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Sam Whitfield <sam.whitfield@meridian.example>
Subject: Invoice 8841

""" + "Hello Sam, the invoice for the March delivery is attached and payable within thirty days. " * 4


def mail(frm="Jean Dupont <jean.dupont@northwind-suppl1es.example>", body=PASTED, threaded=True):
    msg = EmailMessage()
    msg["From"] = frm
    msg["To"] = "Sam Whitfield <sam.whitfield@meridian.example>"
    msg["Subject"] = "Invoice 8841"
    if threaded:
        msg["In-Reply-To"] = "<8841@northwind-supplies.example>"
    msg.set_content(body)
    return msg


class StubDirectory:
    def __init__(self, people):
        self.people = people

    def employees_named(self, name):
        return self.people


def start(msg, value="7", config=None, directory=None, own=("meridian.example",)):
    raw = msg.as_bytes() if msg is not None else None
    with mock.patch.object(mod.Case.objects, "select_related") as qs, \
            mock.patch.object(mod, "mail_archive_for", return_value=object() if raw is not None else None), \
            mock.patch.object(mod, "read_eml", return_value=raw), \
            mock.patch.object(mod, "company_domains", return_value=set(own)), \
            mock.patch.object(mod, "build_directory", return_value=directory) as build:
        qs.return_value.filter.return_value.first.return_value = mock.Mock()
        out = MailConsistencyConnector(config or {}).start(ENTRY, "mail_archive", value)
        return out, build


class ConnectorTests(SimpleTestCase):
    def test_manifest_catalog_and_the_role(self):
        m = MailConsistencyConnector.manifest
        m.validate()
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("mail_consistency", "analysis", False))
        self.assertEqual({f.key for f in m.config_schema}, {"directory_check", "name_attributes", "active_filter", "mail_attributes", "internal_sender_check", "internal_sender_exceptions", "attachment_check"})
        c = MailConsistencyConnector({})
        self.assertEqual([e.name for e in c.catalog(data_type="mail_archive")], [MAIL_CONSISTENCY])
        self.assertEqual(c.catalog(data_type="url"), [])
        self.assertEqual(c.catalog(data_type="mail_archive")[0].weight, 0.1)
        with mock.patch("settings.config.get_section", return_value={"analyzers": {}}):
            self.assertEqual(engines._roles()["consistency"], MAIL_CONSISTENCY)
        kept = engines.select_analyzers("mail_archive", "7", [ENTRY], {"consistency": MAIL_CONSISTENCY})
        self.assertEqual([e.name for e in kept], [MAIL_CONSISTENCY])

    def test_a_hijack_is_recorded_as_information_with_its_facts_and_never_votes(self):
        out, _ = start(mail())
        summary = out.finished.summary["taxonomies"]
        self.assertEqual({t["level"] for t in summary}, {"info"})
        full = out.finished.full["results"][0]
        self.assertEqual(full["mode"], "log")
        self.assertEqual([f["key"] for f in full["facts"]], ["thread_lookalike"])
        self.assertEqual(summary[0]["value"], str(full["points"]))
        self.assertTrue(full["notes"])

    def test_a_quiet_mail_gets_no_report(self):
        out, _ = start(mail("Jean Dupont <jean.dupont@northwind-supplies.example>"))
        self.assertIsNone(out)

    def test_nothing_to_read_gets_no_report(self):
        self.assertIsNone(start(None)[0])                      # no stored message
        self.assertIsNone(start(mail(), "not-a-number")[0])
        self.assertIsNone(MailConsistencyConnector({}).start(ENTRY, "url", "https://x.test"))

    def test_a_store_outage_is_no_report_not_a_wrong_one(self):
        with mock.patch.object(mod.Case.objects, "select_related") as qs, \
                mock.patch.object(mod, "mail_archive_for", return_value=object()), \
                mock.patch.object(mod, "read_eml", side_effect=OSError("down")):
            qs.return_value.filter.return_value.first.return_value = mock.Mock()
            self.assertIsNone(MailConsistencyConnector({}).start(ENTRY, "mail_archive", "7"))

    def test_the_directory_is_asked_only_when_switched_on_and_configured(self):
        outside = mail("Jean Dupont <jean@vendor.example>", body="Hello")
        jean = StubDirectory([Employee("Jean Dupont", ("jean.dupont@meridian.example",))])
        out, build = start(outside, directory=jean)
        self.assertEqual([f["key"] for f in out.finished.full["results"][0]["facts"]], ["display_name_of_employee"])
        self.assertEqual(build.call_count, 1)
        out, build = start(outside, directory=jean, config={"directory_check": False})
        self.assertIsNone(out)
        build.assert_not_called()
        out, _ = start(outside, directory=None)            # no LDAP configured: the other checks still run, this one is skipped
        self.assertIsNone(out)

    def test_settings_reach_the_directory(self):
        with mock.patch.object(mod, "Directory") as directory_class, mock.patch.object(mod, "ldap_configured", return_value=True):
            mod.build_directory({"name_attributes": " displayName , gecos ", "active_filter": "(objectClass=person)"})
        directory_class.assert_called_once_with(name_attrs=("displayName", "gecos"), active_filter="(objectClass=person)", mail_attrs=("mail",))
        with mock.patch.object(mod, "ldap_configured", return_value=False):
            self.assertIsNone(mod.build_directory({}))
        with mock.patch.object(mod, "Directory") as directory_class, mock.patch.object(mod, "ldap_configured", return_value=True):
            mod.build_directory({})
        directory_class.assert_called_once_with(name_attrs=("displayName", "cn"), active_filter="(Tpresent=true)", mail_attrs=("mail",))


class HealthTests(SimpleTestCase):
    def health(self, config=None, directory=None, configured=True):
        with mock.patch.object(mod, "ldap_configured", return_value=configured), mock.patch.object(mod, "build_directory", return_value=directory):
            return MailConsistencyConnector(config or {}).health_check()

    def stub(self, **kw):
        return mock.Mock(mail_attrs=("mail",), self_test=mock.Mock(return_value=SelfTest(**{"reachable": True, "active": 5, "named": 5, "mailed": 5, "error": "", **kw})),
                         active_filter="(Tpresent=true)", name_attrs=("displayName", "cn"))

    def test_a_directory_that_fits_is_verified(self):
        h = self.health(directory=self.stub())
        self.assertTrue(h.ok)
        self.assertIn("verified", h.detail)

    def test_a_filter_that_matches_nobody_is_unhealthy_and_says_why(self):
        h = self.health(directory=self.stub(active=0, named=0))
        self.assertFalse(h.ok)
        self.assertIn("(Tpresent=true)", h.detail)
        self.assertIn("cannot fire", h.detail)

    def test_attributes_without_a_full_name_are_unhealthy_and_say_why(self):
        h = self.health(directory=self.stub(named=0))
        self.assertFalse(h.ok)
        self.assertIn("displayName", h.detail)
        self.assertIn("cannot fire", h.detail)

    def test_an_unreachable_directory_is_unhealthy(self):
        h = self.health(directory=self.stub(reachable=False, active=0, named=0, error="SERVER_DOWN"))
        self.assertFalse(h.ok)
        self.assertIn("SERVER_DOWN", h.detail)

    def test_not_asking_the_directory_is_healthy_and_says_so(self):
        for kwargs in ({"config": {"directory_check": False}}, {"configured": False}):
            with self.subTest(kwargs=kwargs):
                h = self.health(directory=None, **kwargs)
                self.assertTrue(h.ok)
                self.assertIn("does not ask", h.detail)
        h = self.health(directory=None, configured=False)
        self.assertIn("not configured", h.detail)


class InternalSenderConnectorTests(SimpleTestCase):
    class People(StubDirectory):
        def __init__(self, lookup):
            super().__init__([])
            from connectors.contrib.mail_consistency.directory import Lookup
            self.lookup = Lookup(*lookup)

        def person_with_address(self, address):
            return self.lookup

    def inside(self):
        return mail("Marc Lefevre <jean.dupont@meridian.example>", body="Hello")

    def test_a_company_address_the_directory_does_not_know(self):
        out, _ = start(self.inside(), directory=self.People(("absent",)))
        self.assertEqual([f["key"] for f in out.finished.full["results"][0]["facts"]], ["unknown_internal_sender"])

    def test_the_check_can_be_switched_off_and_exceptions_are_read(self):
        out, _ = start(self.inside(), directory=self.People(("absent",)), config={"internal_sender_check": False})
        self.assertIsNone(out)
        out, _ = start(self.inside(), directory=self.People(("absent",)), config={"internal_sender_exceptions": "x@meridian.example, jean.*@meridian.example"})
        self.assertIsNone(out)

    def test_the_attachment_check_runs_by_default_and_can_be_switched_off(self):
        msg = mail("Jean Dupont <jean.dupont@northwind-supplies.example>", body="Hello,\n\nPlease find attached the invoice.\n", threaded=False)
        out, _ = start(msg)
        self.assertEqual([f["key"] for f in out.finished.full["results"][0]["facts"]], ["attachment_missing"])
        out, _ = start(msg, config={"attachment_check": False})
        self.assertIsNone(out)

    def test_the_mail_attributes_are_a_setting(self):
        with mock.patch.object(mod, "Directory") as directory_class, mock.patch.object(mod, "ldap_configured", return_value=True):
            mod.build_directory({"mail_attributes": "mail, otherMailbox"})
        self.assertEqual(directory_class.call_args.kwargs["mail_attrs"], ("mail", "otherMailbox"))

    def test_health_says_when_no_active_person_has_an_address_in_the_attributes(self):
        h = HealthTests().health(directory=HealthTests().stub(mailed=0))
        self.assertFalse(h.ok)
        self.assertIn("mail_attributes", h.detail)
        off = HealthTests().health(config={"internal_sender_check": False}, directory=HealthTests().stub(mailed=0))
        self.assertTrue(off.ok)
