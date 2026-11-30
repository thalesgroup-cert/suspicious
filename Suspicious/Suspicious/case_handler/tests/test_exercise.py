from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from case_handler.exercise import case_domains, set_exercise, tag_exercise
from case_handler.models import Case, CaseHasFileOrMail, ObservableGroup, ObservableGroupArtifact
from domain_process.models import Domain
from email_process.models import MailAddress
from mail_feeder.models import ArtifactIsDomain, ArtifactIsMailAddress, ArtifactIsUrl, Mail, MailArtifact
from settings.models import CampaignDomainAllowList
from url_process.models import URL


def _mail_case(user, mail_from="boss@corp.example", urls=(), domains=()):
    mail = Mail.objects.create(subject="s", reportedBy=user.username, date=timezone.now(), to="a@x.test",
                               mail_id=f"m{Mail.objects.count()}", mail_from=mail_from)
    case = Case.objects.create(reporter=user, description="")
    case.fileOrMail = CaseHasFileOrMail.objects.create(mail=mail, case=case)
    case.save()
    for address in urls:
        ma = MailArtifact.objects.create(mail=mail, artifact_type="URL")
        ma.artifactIsUrl = ArtifactIsUrl.objects.create(url=URL.objects.create(address=address), artifact=ma)
        ma.save(update_fields=["artifactIsUrl"])
    for value in domains:
        ma = MailArtifact.objects.create(mail=mail, artifact_type="DOMAIN")
        ma.artifactIsDomain = ArtifactIsDomain.objects.create(
            domain=Domain.objects.get_or_create(value=value)[0], artifact=ma)
        ma.save(update_fields=["artifactIsDomain"])
    return case


class ExerciseTagTest(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("rep", "", "x")
        self.analyst = get_user_model().objects.create_user("an", "", "x")
        CampaignDomainAllowList.objects.create(domain=Domain.objects.create(value="sim.test"), user=self.analyst)

    def test_a_link_on_a_simulation_domain_tags_the_case(self):
        case = _mail_case(self.user, urls=["https://login.sim.test/pay?x=1"])
        tag_exercise(case)
        case.refresh_from_db()
        self.assertEqual((case.is_exercise, case.exercise_domain, case.exercise_source), (True, "sim.test", "auto"))

    def test_the_domain_itself_matches(self):
        case = _mail_case(self.user, urls=["http://sim.test/"])
        tag_exercise(case)
        self.assertTrue(Case.objects.get(pk=case.pk).is_exercise)

    def test_the_sender_domain_matches_with_a_display_name(self):
        case = _mail_case(self.user, mail_from='"HR Team" <hr@mail.sim.test>')
        tag_exercise(case)
        case.refresh_from_db()
        self.assertEqual((case.is_exercise, case.exercise_domain), (True, "sim.test"))

    def test_a_domain_artifact_matches(self):
        case = _mail_case(self.user, domains=["track.sim.test"])
        tag_exercise(case)
        self.assertTrue(Case.objects.get(pk=case.pk).is_exercise)

    def test_a_mail_address_artifact_matches(self):
        case = _mail_case(self.user)
        ma = MailArtifact.objects.create(mail=case.fileOrMail.mail, artifact_type="MailAddress")
        ArtifactIsMailAddress.objects.create(mail_address=MailAddress.objects.create(address="Someone <x@track.sim.test>"),
                                             artifact=ma)
        tag_exercise(case)
        case.refresh_from_db()
        self.assertEqual((case.is_exercise, case.exercise_domain), (True, "sim.test"))

    def test_lookalikes_and_other_domains_do_not_match(self):
        for urls in (["https://sim.test.evil.tld/"], ["https://evil-sim.test/"], ["https://notsim.test/"],
                     ["https://corp.example/"], ["https://corp.example@evil.tld/"]):
            with self.subTest(urls=urls):
                case = _mail_case(self.user, urls=urls)
                tag_exercise(case)
                case.refresh_from_db()
                self.assertEqual((case.is_exercise, case.exercise_domain, case.exercise_source), (False, "", ""))

    def test_credentials_in_a_url_do_not_fake_a_simulation(self):
        case = _mail_case(self.user, urls=["https://sim.test@evil.tld/login"])
        tag_exercise(case)
        self.assertFalse(Case.objects.get(pk=case.pk).is_exercise)

    def test_an_observable_group_url_matches(self):
        group = ObservableGroup.objects.create()
        ObservableGroupArtifact.objects.create(group=group, artifact_type="URL",
                                               url=URL.objects.create(address="https://a.sim.test/x"))
        case = Case.objects.create(reporter=self.user, description="", observable_group=group)
        tag_exercise(case)
        self.assertTrue(Case.objects.get(pk=case.pk).is_exercise)

    def test_an_empty_campaign_list_tags_nothing(self):
        CampaignDomainAllowList.objects.all().delete()
        case = _mail_case(self.user, urls=["https://sim.test/"])
        tag_exercise(case)
        self.assertFalse(Case.objects.get(pk=case.pk).is_exercise)

    def test_removing_the_domain_from_the_list_clears_an_automatic_tag(self):
        case = _mail_case(self.user, urls=["https://sim.test/"])
        tag_exercise(case)
        CampaignDomainAllowList.objects.all().delete()
        tag_exercise(case)
        case.refresh_from_db()
        self.assertEqual((case.is_exercise, case.exercise_domain, case.exercise_source), (False, "", ""))

    def test_an_analyst_decision_is_never_overridden(self):
        match = _mail_case(self.user, urls=["https://sim.test/"])
        none = _mail_case(self.user, urls=["https://corp.example/"])
        set_exercise(match, False, self.analyst)
        set_exercise(none, True, self.analyst)
        for case in (match, none):
            tag_exercise(case)
            case.refresh_from_db()
        self.assertEqual((match.is_exercise, match.exercise_source), (False, "analyst"))
        self.assertEqual((none.is_exercise, none.exercise_source), (True, "analyst"))

    def test_none_hands_the_case_back_to_the_automatic_rule(self):
        case = _mail_case(self.user, urls=["https://sim.test/"])
        set_exercise(case, False, self.analyst)
        set_exercise(case, None, self.analyst)
        case.refresh_from_db()
        self.assertEqual((case.is_exercise, case.exercise_source, case.exercise_domain), (True, "auto", "sim.test"))

    def test_case_domains_collects_hosts_senders_and_domains_once(self):
        case = _mail_case(self.user, mail_from="A <a@Mail.Example.org>", urls=["https://X.example.org/p", "http://x.example.org/q"],
                          domains=["d.example.org"])
        self.assertEqual(case_domains(case), {"mail.example.org", "x.example.org", "d.example.org"})


class ApplyVerdictHookTest(TestCase):
    def setUp(self):
        self.case = Case.objects.create(reporter=get_user_model().objects.create_user("r2", "", "x"), description="")

    def _verdict(self):
        return mock.Mock(final_score=1.0, final_confidence=1.0, result="Safe", n_scored=1, is_denylisted=False,
                         list_reason="", inconclusive_reason="", rationale=())

    def test_scoring_tags_the_case(self):
        from score_process.scoring.apply import apply_verdict
        with mock.patch("score_process.scoring.apply.save_case_results"), \
                mock.patch("score_process.scoring.apply.update_kpi_and_user_stats"), \
                mock.patch("score_process.scoring.apply.tag_exercise") as tag:
            apply_verdict(self.case, self._verdict())
        tag.assert_called_once_with(self.case)

    def test_a_tagging_failure_never_fails_the_verdict(self):
        from score_process.scoring.apply import apply_verdict
        with mock.patch("score_process.scoring.apply.save_case_results"), \
                mock.patch("score_process.scoring.apply.update_kpi_and_user_stats"), \
                mock.patch("score_process.scoring.apply.tag_exercise", side_effect=RuntimeError("db")):
            apply_verdict(self.case, self._verdict())
        self.case.refresh_from_db()
        self.assertEqual(self.case.results, "Safe")
