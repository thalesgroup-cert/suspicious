from unittest import mock

from django.test import SimpleTestCase

from connectors import delivery
from connectors.base import EVENT_CASE_REASSESSED, VALID_EVENTS, CaseEvent
from connectors.contrib.smtp_notify.connector import SmtpNotifyConnector
from connectors.events import build_case_event


class CaseReassessedEventTest(SimpleTestCase):
    def test_it_is_a_valid_event_with_a_hook(self):
        self.assertIn("case_reassessed", VALID_EVENTS)
        self.assertEqual(delivery._HOOKS[EVENT_CASE_REASSESSED], "on_case_reassessed")

    def test_the_event_carries_the_previous_verdict_and_old_payloads_still_load(self):
        case = mock.Mock(id=7, status="Done", results="Dangerous", final_score=9.0, confidence=0.9)
        case.reporter.email = "r@x.test"
        event = build_case_event("case_reassessed", case, previous_results="Safe")
        self.assertEqual((event.results, event.previous_results), ("Dangerous", "Safe"))
        self.assertEqual(CaseEvent.from_dict(event.to_dict()), event)
        old = event.to_dict()
        del old["previous_results"]  # queued before the upgrade
        self.assertEqual(CaseEvent.from_dict(old).previous_results, "")
        self.assertEqual(build_case_event("case_finalised", case).previous_results, "")

    def test_the_reporter_notification_connector_listens_and_tells_the_reporter(self):
        manifest = SmtpNotifyConnector.manifest
        manifest.validate()
        self.assertIn("case_reassessed", manifest.events)
        fake_case = mock.Mock()
        with mock.patch("connectors.contrib.smtp_notify.connector.Case") as case_model, \
                mock.patch("connectors.contrib.smtp_notify.connector.MailNotificationService") as svc:
            case_model.objects.select_related.return_value.get.return_value = fake_case
            SmtpNotifyConnector({}).on_case_reassessed(mock.Mock(case_id=7, previous_results="Safe"))
        svc.from_settings.return_value.send_reassessed.assert_called_once_with(fake_case, "Safe")


class ReassessedHooksTest(SimpleTestCase):
    """The connectors that act on a verdict listen to case_reassessed. The blocklist feed needs no hook: it reads
    Case.results and each indicator's level when it is asked for."""

    def test_misp_updates_the_event_like_a_finalised_case(self):
        from connectors.contrib.misp.connector import MISPConnector

        self.assertIn("case_reassessed", MISPConnector.manifest.events)
        MISPConnector.manifest.validate()
        with mock.patch("connectors.contrib.misp.connector.Case") as case_model, \
                mock.patch("connectors.contrib.misp.connector.MISPService") as service:
            MISPConnector({}).on_case_reassessed(mock.Mock(case_id=7))
        service.assert_called_once_with(primary=True)
        service.return_value.update_misp.assert_called_once_with(case_model.objects.get.return_value)

    def test_misp_replaces_a_stale_detection_tag_and_keeps_the_others(self):
        from connectors.contrib.misp.events import MISPEventManager

        def tag(name):
            item = mock.Mock()
            item.name = name  # Mock(name=...) would name the mock, not set the attribute
            return item

        safe, other, dangerous = tag("level::SAFE"), tag("other:tag"), tag("level::DANGEROUS")
        event = mock.Mock(uuid="u-1", tags=[safe, other, dangerous])
        manager = MISPEventManager(mock.Mock())
        manager._drop_stale_detection_tags(event, "level::DANGEROUS")
        manager._misp.untag.assert_called_once_with("u-1", "level::SAFE")
        self.assertEqual([t.name for t in event.tags], ["other:tag", "level::DANGEROUS"])

    def test_a_tag_that_cannot_be_removed_does_not_block_the_push(self):
        from connectors.contrib.misp.events import MISPEventManager

        stale = mock.Mock()
        stale.name = "level::SAFE"
        event = mock.Mock(uuid="u-2", tags=[stale])
        manager = MISPEventManager(mock.Mock())
        manager._misp.untag.side_effect = RuntimeError("down")
        manager._drop_stale_detection_tags(event, "level::DANGEROUS")  # does not raise

    def test_the_siem_indexes_it_with_its_own_action(self):
        from connectors.contrib.elastic_siem.connector import ElasticSiemConnector

        self.assertIn("case_reassessed", ElasticSiemConnector.manifest.events)
        ElasticSiemConnector.manifest.validate()
        connector = ElasticSiemConnector({})
        event = mock.Mock(case_id=7)
        with mock.patch.object(ElasticSiemConnector, "_forward") as forward:
            connector.on_case_reassessed(event)
        forward.assert_called_once_with(event, "case_reassessed")

    def test_xsoar_opens_the_incident_a_case_now_qualifies_for(self):
        from connectors.contrib.xsoar.connector import XsoarConnector

        self.assertIn("case_reassessed", XsoarConnector.manifest.events)
        XsoarConnector.manifest.validate()
        event = mock.Mock(case_id=7)
        with mock.patch.object(XsoarConnector, "on_case_finalised") as finalised:
            XsoarConnector({}).on_case_reassessed(event)
        finalised.assert_called_once_with(event)
