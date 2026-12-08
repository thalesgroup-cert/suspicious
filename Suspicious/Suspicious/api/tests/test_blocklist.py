import io
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from knox.models import AuthToken
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasNonFileIocs, ObservableGroup, ObservableGroupArtifact
from domain_process.models import Domain
from hash_process.models import Hash
from ip_process.models import IP
from settings.models import (
    AllowListDomain, AllowListFile, AllowListIp, CampaignDomainAllowList, DenyListDomain, WatcherLegitDomain,
)
from url_process.models import URL

User = get_user_model()
SHA = "ab" * 32


def _user(name, group=None):
    u = User.objects.create_user(name, password="p")
    if group:
        u.groups.add(Group.objects.get_or_create(name=group)[0])
    return u


def _dom(value, level="malicious"):
    return Domain.objects.create(value=value, ioc_level=level)


class BlocklistTest(TestCase):
    def setUp(self):
        cache.clear()
        self.cert = _user("cert", "CERT")
        self.user = _user("plain")
        self.c = APIClient()
        self.c.force_authenticate(self.cert)
        self.reporter = _user("rep")

    def case(self, results="Dangerous", age_days=0, **kw):
        case = Case.objects.create(description="", reporter=self.reporter, results=results, **kw)
        if age_days:
            Case.objects.filter(pk=case.pk).update(creation_date=timezone.now() - timedelta(days=age_days))
        return case

    def group_case(self, *, domains=(), urls=(), ips=(), hashes=(), **kw):
        case = self.case(**kw)
        group = ObservableGroup.objects.create()
        for d in domains:
            ObservableGroupArtifact.objects.create(group=group, artifact_type="DOMAIN", domain=d)
        for u in urls:
            ObservableGroupArtifact.objects.create(group=group, artifact_type="URL", url=u)
        for i in ips:
            ObservableGroupArtifact.objects.create(group=group, artifact_type="IP", ip=i)
        for h in hashes:
            ObservableGroupArtifact.objects.create(group=group, artifact_type="HASH", hash=h)
        Case.objects.filter(pk=case.pk).update(observable_group=group)
        return case

    def get(self, kind, client=None, **params):
        return (client or self.c).get(reverse("blocklist", args=[kind]), params)

    def lines(self, kind, **params):
        r = self.get(kind, **params)
        self.assertEqual(r.status_code, 200, r.content)
        return r.content.decode().splitlines()

    # ── what is listed ────────────────────────────────────────────────────────────────────────────────────────────

    def test_each_kind_lists_the_malicious_observables_of_a_dangerous_case(self):
        self.group_case(
            domains=[_dom("evil-pay.com")], urls=[URL.objects.create(address="https://evil-pay.com/login", ioc_level="malicious")],
            ips=[IP.objects.create(address="45.33.32.156", ioc_level="malicious")],
            hashes=[Hash.objects.create(value=SHA.upper(), ioc_level="malicious")])
        self.assertEqual(self.lines("domains"), ["evil-pay.com"])
        self.assertEqual(self.lines("urls"), ["https://evil-pay.com/login"])
        self.assertEqual(self.lines("ips"), ["45.33.32.156"])
        self.assertEqual(self.lines("hashes"), [SHA])  # lower-cased

    def test_a_legitimate_site_linked_from_a_dangerous_case_is_not_listed(self):
        self.group_case(domains=[_dom("evil-pay.com"), _dom("microsoft.com", "safe"), _dom("news.example-site.com", "info")])
        self.assertEqual(self.lines("domains"), ["evil-pay.com"])

    def test_mail_and_single_ioc_cases_are_read_too(self):
        from mail_feeder.models import ArtifactIsUrl, Mail, MailArtifact
        from case_handler.models import CaseHasFileOrMail

        case = self.case()
        mail = Mail.objects.create(subject="s", mail_from="a@x.test", date=timezone.now())
        art = MailArtifact.objects.create(mail=mail, artifact_type="URL", artifact_score=0, artifact_confidence=0)
        art.artifactIsUrl = ArtifactIsUrl.objects.create(url=URL.objects.create(address="https://from-mail.com/x", ioc_level="malicious"), artifact=art)
        art.save(update_fields=["artifactIsUrl"])
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.nonFileIocs = CaseHasNonFileIocs.objects.create(case=case, url=URL.objects.create(address="https://single.com/y", ioc_level="malicious"))
        case.save(update_fields=["fileOrMail", "nonFileIocs"])
        self.assertEqual(self.lines("urls"), ["https://from-mail.com/x", "https://single.com/y"])

    def test_a_case_an_analyst_corrected_to_safe_or_that_is_too_old_drops_out(self):
        self.group_case(domains=[_dom("kept-evil.com")])
        self.group_case(domains=[_dom("corrected.com")], results="Safe")
        self.group_case(domains=[_dom("suspicious-only.com")], results="Suspicious")
        self.group_case(domains=[_dom("ancient-evil.com")], age_days=45)
        self.assertEqual(self.lines("domains"), ["kept-evil.com"])
        self.assertEqual(self.lines("domains", days=60), ["ancient-evil.com", "kept-evil.com"])

    def test_the_deny_list_is_listed_whatever_the_age(self):
        DenyListDomain.objects.create(domain=Domain.objects.create(value="Denied-Site.com."), user=self.cert)
        self.assertEqual(self.lines("domains"), ["denied-site.com"])

    # ── what is never listed ──────────────────────────────────────────────────────────────────────────────────────

    def test_protected_domains_are_never_listed_and_neither_are_their_urls(self):
        company, allowed, campaign = _dom("meridiangroup.com"), _dom("trusted-partner.com"), _dom("sim-phish.test-co.com")
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="meridiangroup.com"))
        AllowListDomain.objects.create(domain=allowed, user=self.cert)
        CampaignDomainAllowList.objects.create(domain=Domain.objects.create(value="test-co.com"), user=self.cert)
        urls = [URL.objects.create(address=a, ioc_level="malicious") for a in
                ("https://login.meridiangroup.com/x", "https://trusted-partner.com/y", "https://sim-phish.test-co.com/z", "https://evil-pay.com/ok")]
        self.group_case(domains=[company, allowed, campaign, _dom("evil-pay.com"), _dom("login.meridiangroup.com")], urls=urls)
        self.assertEqual(self.lines("domains"), ["evil-pay.com"])
        self.assertEqual(self.lines("urls"), ["https://evil-pay.com/ok"])

    def test_a_public_suffix_or_a_bare_label_is_never_listed(self):
        self.group_case(domains=[_dom("co.uk"), _dom("github.io"), _dom("localhost"), _dom("evil-pay.com")])
        self.assertEqual(self.lines("domains"), ["evil-pay.com"])

    def test_private_and_reserved_addresses_and_allow_listed_ones_are_never_listed(self):
        ips = [IP.objects.create(address=a, ioc_level="malicious") for a in
               ("10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.1.1", "::1", "not-an-ip", "45.33.32.156", "93.184.216.34")]
        AllowListIp.objects.create(ip=IP.objects.create(address="93.184.216.34"), user=self.cert)
        self.group_case(ips=ips)
        self.assertEqual(self.lines("ips"), ["45.33.32.156"])

    def test_an_allow_listed_hash_is_never_listed(self):
        good = Hash.objects.create(value="cd" * 32, ioc_level="malicious")
        bad = Hash.objects.create(value=SHA, ioc_level="malicious")
        AllowListFile.objects.create(linked_file_hash=Hash.objects.create(value="CD" * 32), user=self.cert)
        self.group_case(hashes=[good, bad])
        self.assertEqual(self.lines("hashes"), [SHA])

    def test_a_value_that_could_split_or_forge_lines_is_dropped(self):
        urls = [URL.objects.create(address=a, ioc_level="malicious") for a in
                ("https://evil-pay.com/a\nhttps://google.com/", "https://evil-pay.com/b c", "https://evil-pay.com/ok", "https://evil-pay.com/\x00",
                 "https://evil-pay.com/" + "x" * 3000)]
        self.group_case(urls=urls)
        self.assertEqual(self.lines("urls"), ["https://evil-pay.com/ok"])

    # ── the endpoint ──────────────────────────────────────────────────────────────────────────────────────────────

    def test_json_limit_and_sort_order(self):
        self.group_case(domains=[_dom("c-evil.com"), _dom("a-evil.com"), _dom("b-evil.com")])
        r = self.get("domains", fmt="json", limit=2)
        body = r.json()
        self.assertEqual((r["Content-Type"], body["kind"], body["count"], body["items"]), ("application/json", "domains", 2, ["a-evil.com", "b-evil.com"]))
        self.assertEqual(r["X-Blocklist-Count"], "2")

    def test_text_is_plain_with_one_line_each_and_nothing_else(self):
        self.group_case(domains=[_dom("a-evil.com"), _dom("b-evil.com")])
        r = self.get("domains")
        self.assertTrue(r["Content-Type"].startswith("text/plain"))
        self.assertEqual(r.content, b"a-evil.com\nb-evil.com\n")
        self.assertEqual(self.get("urls").content, b"")  # an empty list is an empty body, not an error

    def test_etag_gives_304_until_the_list_changes(self):
        self.group_case(domains=[_dom("a-evil.com")])
        first = self.get("domains")
        again = self.c.get(reverse("blocklist", args=["domains"]), HTTP_IF_NONE_MATCH=first["ETag"])
        self.assertEqual((again.status_code, again.content), (304, b""))
        cache.clear()
        self.group_case(domains=[_dom("b-evil.com")])
        changed = self.c.get(reverse("blocklist", args=["domains"]), HTTP_IF_NONE_MATCH=first["ETag"])
        self.assertEqual(changed.status_code, 200)
        self.assertNotEqual(changed["ETag"], first["ETag"])

    def test_bad_parameters_and_kinds(self):
        self.assertEqual(self.get("nothing").status_code, 404)
        for params in ({"days": "x"}, {"days": 0}, {"days": 91}, {"limit": 0}, {"limit": 200001}, {"fmt": "xml"}):
            with self.subTest(params=params):
                self.assertEqual(self.get("domains", **params).status_code, 400)

    def test_a_blocklist_reader_reads_the_feed_and_nothing_else(self):
        reader = _user("feed")
        reader.groups.add(Group.objects.get_or_create(name="BlocklistReader")[0])
        _, token = AuthToken.objects.create(user=reader)
        feed = APIClient()
        feed.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        self.assertEqual(self.get("domains", client=feed).status_code, 200)
        # not a settings account: the Admin/CERT-only endpoints stay closed
        self.assertEqual(feed.get(reverse("settings-watch-rules")).status_code, 403)

    def test_only_admin_and_cert_with_a_token(self):
        self.assertEqual(APIClient().get(reverse("blocklist", args=["domains"])).status_code, 401)
        plain = APIClient()
        plain.force_authenticate(self.user)
        self.assertEqual(self.get("domains", client=plain).status_code, 403)
        _, token = AuthToken.objects.create(user=self.cert)
        tokened = APIClient()
        tokened.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        self.assertEqual(self.get("domains", client=tokened).status_code, 200)
        _, ptoken = AuthToken.objects.create(user=self.user)
        tokened.credentials(HTTP_AUTHORIZATION=f"Token {ptoken}")
        self.assertEqual(self.get("domains", client=tokened).status_code, 403)


class ServiceTokenTest(TestCase):
    def run_command(self, scope):
        out = io.StringIO()
        call_command("create_service_token", scope, stdout=out)
        return out.getvalue().strip()

    def test_the_blocklist_token_reads_the_feed_and_the_account_holds_only_that_role(self):
        token = self.run_command("blocklist")
        user = get_user_model().objects.get(username="svc-blocklist")
        self.assertEqual(list(user.groups.values_list("name", flat=True)), ["BlocklistReader"])
        self.assertFalse(user.is_staff or user.is_superuser)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        self.assertEqual(client.get(reverse("blocklist", args=["domains"])).status_code, 200)
        self.assertEqual(client.get(reverse("settings-watch-rules")).status_code, 403)

    def test_the_feeder_scope_still_works_and_an_unknown_scope_is_refused(self):
        self.assertTrue(self.run_command("feeder"))
        self.assertTrue(get_user_model().objects.get(username="svc-feeder").groups.filter(name="feeder").exists())
        with self.assertRaises(CommandError):
            self.run_command("nonsense")
