from datetime import datetime, timedelta, timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase

from case_handler.models import Case
from connectors import engines
from connectors.base import CatalogEntry
from connectors.contrib.domain_intel import connector as mod
from connectors.contrib.domain_intel import rdap
from connectors.contrib.domain_intel.connector import DOMAIN_AGE, LOOKALIKE, DomainIntelConnector
from connectors.contrib.domain_intel.names import Registrable
from connectors.models import ConnectorState
from connectors.registry import ConnectorRegistry
from cortex_job.models import Analyzer, AnalyzerReport
from domain_process.models import Domain
from settings.models import AllowListDomain
from url_process.models import URL

OURS = frozenset({"meridiangroup.com", "corp-group.co.uk"})


def make(**config):
    return DomainIntelConnector(config)


def entry(name):
    return CatalogEntry(name, name, ("url", "domain", "mail"))


EVIL_SITE = Registrable("evil-site", "com")


class ManifestAndCatalogTest(SimpleTestCase):
    def test_manifest(self):
        m = DomainIntelConnector.manifest
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("domain_intel", "analysis", False))
        self.assertEqual([(f.key, f.type, f.default) for f in m.config_schema], [("rdap_enabled", "bool", False), ("young_days", "int", 30)])

    def test_rdap_is_off_unless_it_is_exactly_true(self):
        for value in (None, False, "true", 1, "yes"):
            self.assertEqual([e.name for e in make(rdap_enabled=value).catalog()], [LOOKALIKE])
        self.assertEqual([e.name for e in make(rdap_enabled=True).catalog()], [LOOKALIKE, DOMAIN_AGE])

    def test_catalog_by_type_and_name_and_the_starting_weight(self):
        c = make(rdap_enabled=True)
        self.assertEqual([e.name for e in c.catalog(data_type="mail")], [LOOKALIKE])
        self.assertEqual([e.name for e in c.catalog(data_type="url")], [LOOKALIKE, DOMAIN_AGE])
        self.assertEqual([e.name for e in c.catalog(name=DOMAIN_AGE)], [DOMAIN_AGE])
        self.assertEqual(c.catalog(data_type="file"), [])
        self.assertTrue(all(e.weight == 0.1 for e in c.catalog()))

    def test_health_names_what_is_missing_and_never_calls_out(self):
        with mock.patch.object(mod, "company_domains", return_value=frozenset()):
            h = make().health_check()
        self.assertFalse(h.ok)
        self.assertIn("no company domain", h.detail)
        with mock.patch.object(mod, "company_domains", return_value=OURS):
            self.assertEqual(make().health_check().detail, "2 company domains; RDAP off")
            self.assertEqual(make(rdap_enabled=True).health_check().detail, "2 company domains; RDAP on")


class StartTest(TestCase):
    def setUp(self):
        cache.clear()
        p = mock.patch.object(mod, "company_domains", return_value=OURS)
        p.start()
        self.addCleanup(p.stop)

    def start(self, name, data_type, value, **config):
        return make(**config).start(entry(name), data_type, value)

    def level(self, result):
        return result.finished.summary["taxonomies"][0]["level"]

    def test_a_lookalike_in_a_url_a_domain_and_a_mail_address(self):
        for data_type, value in (("url", "https://login.meridiangr0up.com/x"), ("domain", "meridiangr0up.com"),
                                 ("mail", "it-support@meridiangr0up.com")):
            with self.subTest(data_type=data_type):
                r = self.start(LOOKALIKE, data_type, value)
                self.assertEqual(self.level(r), "suspicious")
                tax = r.finished.summary["taxonomies"][0]
                self.assertEqual((tax["namespace"], tax["predicate"], tax["value"]), ("Lookalike", "lookalike_characters", "meridiangroup.com"))
                self.assertEqual(r.finished.data_type, data_type)

    def test_no_finding_is_no_report(self):
        self.assertIsNone(self.start(LOOKALIKE, "url", "https://google.com/"))
        self.assertIsNone(self.start(LOOKALIKE, "mail", "nobody"))
        self.assertIsNone(self.start(LOOKALIKE, "url", ""))

    def test_the_company_its_subdomains_and_allow_listed_domains_are_skipped(self):
        self.assertIsNone(self.start(LOOKALIKE, "url", "https://www.meridiangroup.com/"))
        self.assertIsNone(self.start(LOOKALIKE, "domain", "mail.corp-group.co.uk"))
        AllowListDomain.objects.create(domain=Domain.objects.create(value="meridiangr0up.com"))
        self.assertIsNone(self.start(LOOKALIKE, "domain", "meridiangr0up.com"))

    def test_domain_age_young_old_and_unknown(self):
        now = datetime.now(timezone.utc)
        with mock.patch.object(mod, "registration_date", return_value=now - timedelta(days=3)):
            r = self.start(DOMAIN_AGE, "url", "https://newly-made.com/x", rdap_enabled=True)
        tax = r.finished.summary["taxonomies"][0]
        self.assertEqual((tax["level"], tax["namespace"], tax["predicate"], tax["value"]), ("suspicious", "DomainAge", "RegisteredDaysAgo", "3"))
        self.assertEqual(r.finished.full["results"][0]["threat"], "young domain")
        with mock.patch.object(mod, "registration_date", return_value=now - timedelta(days=4000)):
            self.assertEqual(self.level(self.start(DOMAIN_AGE, "domain", "old-site.com", rdap_enabled=True)), "info")
        with mock.patch.object(mod, "registration_date", return_value=None):
            self.assertIsNone(self.start(DOMAIN_AGE, "domain", "mystery.com", rdap_enabled=True))

    def test_the_young_threshold_is_configurable(self):
        created = datetime.now(timezone.utc) - timedelta(days=45)
        with mock.patch.object(mod, "registration_date", return_value=created):
            self.assertEqual(self.level(self.start(DOMAIN_AGE, "domain", "x-site.com", rdap_enabled=True)), "info")
            self.assertEqual(self.level(self.start(DOMAIN_AGE, "domain", "x-site.com", rdap_enabled=True, young_days=90)), "suspicious")
            self.assertEqual(self.level(self.start(DOMAIN_AGE, "domain", "x-site.com", rdap_enabled=True, young_days="bad")), "info")

    def test_domain_age_never_asks_when_rdap_is_off_or_the_domain_is_ours(self):
        with mock.patch.object(mod, "registration_date") as ask:
            self.assertIsNone(self.start(DOMAIN_AGE, "domain", "x-site.com"))
            self.assertIsNone(self.start(DOMAIN_AGE, "domain", "meridiangroup.com", rdap_enabled=True))
            self.assertIsNone(self.start(DOMAIN_AGE, "domain", "10.0.0.1", rdap_enabled=True))
        ask.assert_not_called()


def _resp(status=200, payload=None, content=b"x"):
    r = mock.MagicMock(status_code=status, content=content)
    r.json.return_value = payload
    r.raise_for_status.return_value = None
    return r


class RdapTest(TestCase):
    def setUp(self):
        cache.clear()

    def lookup(self, responses, domain=None):
        domain = domain or EVIL_SITE
        session = mock.MagicMock()
        session.__enter__.return_value = session
        session.get.side_effect = responses
        with mock.patch.object(rdap, "make_session", return_value=session):
            return rdap.registration_date(domain), session

    BOOT = {"services": [[["com", "net"], ["https://rdap.verisign.example/com/v1/"]], [["uk"], ["http://insecure.example/"]],
                         [["io"], ["https://10.1.2.3/"]]]}

    def test_the_registration_event_is_read_from_the_registry_the_bootstrap_names(self):
        answer = {"events": [{"eventAction": "last changed", "eventDate": "2026-11-01T00:00:00Z"},
                             {"eventAction": "registration", "eventDate": "2026-11-20T08:30:00Z"}]}
        created, session = self.lookup([_resp(payload=self.BOOT), _resp(payload=answer)])
        self.assertEqual(created, datetime(2026, 11, 20, 8, 30, tzinfo=timezone.utc))
        self.assertEqual(session.get.call_args_list[1].args[0], "https://rdap.verisign.example/com/v1/domain/evil-site.com")

    def test_answers_and_the_bootstrap_are_cached(self):
        answer = {"events": [{"eventAction": "registration", "eventDate": "2026-11-20T08:30:00Z"}]}
        self.lookup([_resp(payload=self.BOOT), _resp(payload=answer)])
        created, session = self.lookup([])  # nothing may be asked again
        self.assertIsNotNone(created)
        session.get.assert_not_called()
        _, session = self.lookup([_resp(payload=answer)], domain=Registrable("other", "net"))  # bootstrap cached, new domain asked
        self.assertEqual(session.get.call_count, 1)

    def test_a_missing_event_an_unknown_tld_a_failure_all_mean_no_data_and_the_miss_is_cached(self):
        for responses in ([_resp(payload=self.BOOT), _resp(payload={"events": []})],
                          [_resp(payload=self.BOOT), _resp(status=404)],
                          [_resp(payload=self.BOOT), _resp(payload={"events": []}, content=b"x" * (rdap.MAX_BODY + 1))],
                          [OSError("down")]):
            cache.clear()
            created, _ = self.lookup(responses)
            self.assertIsNone(created)
        cache.clear()
        created, _ = self.lookup([_resp(payload=self.BOOT)], domain=Registrable("site", "org"))  # no server for org
        self.assertIsNone(created)
        _, session = self.lookup([], domain=Registrable("site", "org"))  # the miss is remembered
        session.get.assert_not_called()

    def test_only_https_servers_named_by_host_are_used(self):
        for suffix in ("uk", "io"):
            cache.clear()
            created, session = self.lookup([_resp(payload=self.BOOT)], domain=Registrable("site", suffix))
            self.assertIsNone(created)
            self.assertEqual(session.get.call_count, 1)  # the bootstrap only: no call to the unsafe server

    def test_no_suffix_no_lookup(self):
        self.assertIsNone(rdap.registration_date(Registrable("localhost", "")))


class PipelineTest(TestCase):
    """Real engines.dispatch: a lookalike URL gets an analyzer report and a low-weight, tier 3 analyzer row."""

    def setUp(self):
        cache.clear()
        registry = ConnectorRegistry()
        registry.register(DomainIntelConnector)
        for target in ("connectors.engines.registry", "connectors.delivery.registry", "connectors.dispatch.registry"):
            p = mock.patch(target, registry)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("settings.config.get_section", side_effect=lambda n: {"integrations.domain_intel": {}}.get(n, {}))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(mod, "company_domains", return_value=OURS)
        p.start()
        self.addCleanup(p.stop)
        ConnectorState.objects.create(name="domain_intel", enabled=True)
        self.user = get_user_model().objects.create_user(username="di", password="x")

    def test_dispatch_stores_a_report_for_a_lookalike_and_nothing_for_an_ordinary_url(self):
        case = Case.objects.create(description="", reporter=self.user)
        evil = URL.objects.create(address="https://meridiangr0up.com/login")
        fine = URL.objects.create(address="https://example.org/")
        self.assertEqual(len(engines.dispatch(evil, "url", case)), 1)
        self.assertEqual(engines.dispatch(fine, "url", case), [])
        report = AnalyzerReport.objects.get()
        self.assertEqual((report.analyzer.name, report.status, report.type), (LOOKALIKE, "Success", "url"))
        self.assertEqual(report.level, "suspicious")
        analyzer = Analyzer.objects.get(name=LOOKALIKE)
        self.assertEqual((analyzer.source, analyzer.tier, analyzer.weight), ("domain_intel", 3, 0.1))

    def test_syncing_the_catalogue_creates_the_rows_with_the_low_weight_and_rdap_only_when_on(self):
        n = engines.sync_connector_catalog("domain_intel", make())
        self.assertEqual(n, 1)
        n = engines.sync_connector_catalog("domain_intel", make(rdap_enabled=True))
        self.assertEqual(n, 2)
        self.assertEqual(set(Analyzer.objects.filter(source="domain_intel", weight=0.1).values_list("name", flat=True)), {LOOKALIKE, DOMAIN_AGE})
