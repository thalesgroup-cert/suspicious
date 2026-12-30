import functools
from unittest import mock

import requests

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase

from case_handler.models import Case, ObservableGroup
from connectors.base import CaseEvent, EVENT_CASE_FINALISED, EVENT_CASE_MODIFIED, EVENT_CASE_REASSESSED
from connectors.contrib.ai_narration.adapters import current_narration, verdict_key
from connectors.contrib.ai_narration.connector import AiNarrationConnector, _plain
from connectors.contrib.ai_narration.select import PROVIDERS
from connectors.models import ConnectorState
from connectors.registry import registry


def provider_mock(name):
    """Swap PROVIDERS[name] for a mock, passed to the test as an extra arg."""
    def decorator(test):
        @functools.wraps(test)
        def wrapper(self, *args, **kwargs):
            replacement = mock.Mock()
            with mock.patch.dict(PROVIDERS, {name: replacement}):
                return test(self, replacement, *args, **kwargs)
        return wrapper
    return decorator


class AiNarrationManifestTest(SimpleTestCase):
    def test_manifest_valid_and_not_enabled_by_default(self):
        m = AiNarrationConnector.manifest
        m.validate()
        self.assertFalse(m.enabled_by_default)
        self.assertEqual(m.events, (EVENT_CASE_FINALISED, EVENT_CASE_REASSESSED))

    def test_registered_as_a_builtin(self):
        registry.discover()
        self.assertIn("ai_narration", registry.names())

    def test_openai_compatible_fields_declared(self):
        fields = {f.key: f for f in AiNarrationConnector.manifest.config_schema}
        for key in (
            "narration_provider", "openai_compatible_base_url",
            "openai_compatible_api_key", "openai_compatible_model",
        ):
            self.assertIn(key, fields)
        self.assertEqual(fields["openai_compatible_api_key"].type, "secret")
        self.assertIsNone(fields["openai_compatible_base_url"].default)
        self.assertIsNone(fields["openai_compatible_model"].default)
        self.assertFalse(fields["openai_compatible_model"].required)
        self.assertEqual(fields["narration_provider"].default, "ollama")


class AiNarrationHealthCheckTest(SimpleTestCase):
    def test_external_provider_configured_reports_ok(self):
        connector = AiNarrationConnector({"openai_api_key": "sk-x"})
        status = connector.health_check()
        self.assertTrue(status.ok)
        self.assertIn("openai", status.detail)

    @mock.patch("connectors.contrib.ai_narration.connector.requests.get")
    def test_ollama_fallback_reachable_reports_ok(self, mock_get):
        mock_get.return_value = mock.Mock()
        mock_get.return_value.raise_for_status = lambda: None
        connector = AiNarrationConnector({})
        status = connector.health_check()
        self.assertTrue(status.ok)
        self.assertIn("ollama", status.detail)

    @mock.patch("connectors.contrib.ai_narration.connector.requests.get")
    def test_ollama_fallback_unreachable_reports_not_ok(self, mock_get):
        mock_get.side_effect = ConnectionError("refused")
        connector = AiNarrationConnector({})
        status = connector.health_check()
        self.assertFalse(status.ok)
        self.assertIn("ollama", status.detail)


def _response(status_code):
    response = mock.Mock(status_code=status_code)
    response.raise_for_status.side_effect = (
        requests.HTTPError(f"{status_code}") if status_code >= 400 else None
    )
    return response


class AiNarrationMalformedProviderHealthCheckTest(SimpleTestCase):
    @mock.patch("connectors.contrib.ai_narration.connector.requests.get")
    def test_non_string_narration_provider_does_not_raise(self, mock_get):
        mock_get.return_value = _response(200)
        for value in (5, ["openai_compatible"]):
            status = AiNarrationConnector({"narration_provider": value}).health_check()
            self.assertTrue(status.ok)
            self.assertIn("ollama", status.detail)


class AiNarrationOpenAICompatibleHealthCheckTest(SimpleTestCase):
    _CONFIG = {
        "narration_provider": "openai_compatible",
        "openai_compatible_base_url": "https://gw.internal/v1/",
    }

    def _check(self, config=None, **get_kwargs):
        with mock.patch("connectors.contrib.ai_narration.connector.requests.get", **get_kwargs) as mock_get:
            status = AiNarrationConnector(config or self._CONFIG).health_check()
        return status, mock_get

    def test_2xx_reports_ok_and_probes_models_route(self):
        status, mock_get = self._check(return_value=_response(200))
        self.assertTrue(status.ok)
        self.assertIn("reachable", status.detail)
        self.assertEqual(mock_get.call_args[0][0], "https://gw.internal/v1/models")
        self.assertEqual(mock_get.call_args[1]["timeout"], 5)

    def test_404_reports_ok_with_no_models_route(self):
        status, _ = self._check(return_value=_response(404))
        self.assertTrue(status.ok)
        self.assertIn("no /models route", status.detail)

    def test_401_and_403_report_authentication_failed(self):
        for code in (401, 403):
            status, _ = self._check(return_value=_response(code))
            self.assertFalse(status.ok)
            self.assertIn("authentication failed", status.detail)

    def test_other_4xx_and_5xx_report_not_ok_with_detail(self):
        for code in (400, 429, 500, 503):
            status, _ = self._check(return_value=_response(code))
            self.assertFalse(status.ok)
            self.assertIn(str(code), status.detail)

    def test_timeout_and_connection_error_report_not_ok_without_raising(self):
        for exc in (requests.Timeout("slow"), requests.ConnectionError("refused")):
            status, _ = self._check(side_effect=exc)
            self.assertFalse(status.ok)
            self.assertIn("openai_compatible", status.detail)

    def test_unset_base_url_reports_not_ok_without_calling_endpoint(self):
        for config in ({"narration_provider": "openai_compatible"},
                       {"narration_provider": "openai_compatible", "openai_compatible_base_url": " "}):
            status, mock_get = self._check(config)
            self.assertFalse(status.ok)
            self.assertIn("openai_compatible_base_url not set", status.detail)
            mock_get.assert_not_called()

    def test_api_key_sent_as_bearer_when_set(self):
        _, mock_get = self._check({**self._CONFIG, "openai_compatible_api_key": "k-test"},
                                  return_value=_response(200))
        self.assertEqual(mock_get.call_args[1]["headers"]["Authorization"], "Bearer k-test")

    def test_no_authorization_header_without_key(self):
        _, mock_get = self._check(return_value=_response(200))
        self.assertNotIn("Authorization", mock_get.call_args[1]["headers"])


def _event(case, status="Done", name=EVENT_CASE_FINALISED):
    return CaseEvent(
        event=name, case_id=case.id, status=status, results=case.results,
        final_score=case.final_score, confidence=case.final_confidence,
        reporter_email="", created_at="2026-09-21T00:00:00+00:00",
    )


class AiNarrationOnCaseFinalisedTest(TestCase):
    def setUp(self):
        reporter = get_user_model().objects.create_user(username="r3", password="x")
        group = ObservableGroup.objects.create(label="g3")
        self.case = Case.objects.create(
            observable_group=group, reporter=reporter, description="",
            results="Dangerous", final_score=9.2, final_confidence=88,
            verdict_explanation={"band": "Dangerous", "confidence": 88, "decisive_rule": "embedded-ioc-escalation"},
        )
        self.connector = AiNarrationConnector({})

    @provider_mock("ollama")
    def test_non_done_status_skips_without_calling_provider(self, mock_generate):
        self.connector.on_case_finalised(_event(self.case, status="Ongoing"))
        mock_generate.assert_not_called()

    @provider_mock("ollama")
    def test_unknown_band_skips_without_calling_provider(self, mock_generate):
        self.case.results = "Failure"
        self.case.save(update_fields=["results"])
        self.connector.on_case_finalised(_event(self.case, status="Done"))
        mock_generate.assert_not_called()

    @provider_mock("ollama")
    def test_happy_path_logs_pass_status_with_narration(self, mock_generate):
        mock_generate.return_value = "This case is Dangerous: an authoritative source confirmed it malicious."
        with self.assertLogs("connectors.contrib.ai_narration", level="INFO") as cm:
            self.connector.on_case_finalised(_event(self.case, status="Done"))
        mock_generate.assert_called_once()
        joined = " ".join(cm.output)
        self.assertIn(f"case={self.case.id}", joined)
        self.assertIn("provider=ollama", joined)
        self.assertIn("status=PASS", joined)

    @provider_mock("ollama")
    def test_fail_status_logs_with_reasons(self, mock_generate):
        mock_generate.return_value = "This item is completely safe, nothing to worry about."
        with self.assertLogs("connectors.contrib.ai_narration", level="INFO") as cm:
            self.connector.on_case_finalised(_event(self.case, status="Done"))
        self.assertEqual(mock_generate.call_count, 2)  # one retry after a lock failure
        joined = " ".join(cm.output)
        self.assertIn(f"case={self.case.id}", joined)
        self.assertIn("provider=ollama", joined)
        self.assertIn("status=FAIL", joined)
        self.assertNotIn("reasons=[]", joined)

    @provider_mock("ollama")
    def test_provider_failure_propagates(self, mock_generate):
        mock_generate.side_effect = RuntimeError("ollama unreachable")
        with self.assertRaises(RuntimeError):
            self.connector.on_case_finalised(_event(self.case, status="Done"))
        mock_generate.assert_called_once()  # a provider error is not retried

    _PASS = "This case is Dangerous: an authoritative source confirmed it malicious."
    _FAIL = "This item is completely safe, nothing to worry about."

    @provider_mock("ollama")
    def test_pass_stores_the_narration_on_the_case(self, mock_generate):
        mock_generate.return_value = self._PASS
        self.connector.on_case_finalised(_event(self.case))
        self.case.refresh_from_db()
        stored = self.case.narration
        self.assertEqual(stored["text"], self._PASS)
        self.assertEqual(stored["provider"], "ollama")
        self.assertEqual(stored["model"], "qwen2.5:7b-instruct")
        self.assertTrue(stored["generated_at"])
        self.assertEqual(current_narration(self.case), stored)

    @provider_mock("ollama")
    def test_log_line_carries_no_narration_text(self, mock_generate):
        mock_generate.return_value = self._PASS
        with self.assertLogs("connectors.contrib.ai_narration", level="INFO") as cm:
            self.connector.on_case_finalised(_event(self.case))
        joined = " ".join(cm.output)
        self.assertNotIn("authoritative source", joined)
        self.assertIn(f"length={len(self._PASS)}", joined)

    @provider_mock("ollama")
    def test_fail_twice_stores_nothing_and_keeps_a_current_narration(self, mock_generate):
        kept = {"text": "Earlier.", "provider": "ollama", "model": "m", "generated_at": "t",
                "verdict": verdict_key(self.case)}
        self.case.narration = kept
        self.case.save(update_fields=["narration"])
        mock_generate.return_value = self._FAIL
        self.connector.on_case_finalised(_event(self.case))
        self.case.refresh_from_db()
        self.assertEqual(self.case.narration, kept)

    @provider_mock("ollama")
    def test_fail_twice_drops_a_narration_of_an_older_verdict(self, mock_generate):
        self.case.narration = {"text": "Old.", "provider": "ollama", "model": "m", "generated_at": "t",
                               "verdict": ["Safe", 0.0]}
        self.case.save(update_fields=["narration"])
        mock_generate.return_value = self._FAIL
        self.connector.on_case_finalised(_event(self.case))
        self.case.refresh_from_db()
        self.assertIsNone(self.case.narration)

    @provider_mock("ollama")
    def test_retry_once_and_store_the_second_when_it_passes(self, mock_generate):
        mock_generate.side_effect = [self._FAIL, self._PASS]
        self.connector.on_case_finalised(_event(self.case))
        self.assertEqual(mock_generate.call_count, 2)
        self.case.refresh_from_db()
        self.assertEqual(self.case.narration["text"], self._PASS)

    @provider_mock("ollama")
    def test_narration_is_hidden_once_the_verdict_changes(self, mock_generate):
        mock_generate.return_value = self._PASS
        self.connector.on_case_finalised(_event(self.case))
        self.case.refresh_from_db()
        self.case.results, self.case.final_score = "Safe", 0.0
        self.assertIsNone(current_narration(self.case))
        self.case.results, self.case.final_score = "Dangerous", 3.0
        self.assertIsNone(current_narration(self.case))


class AiNarrationReviewFollowUpTest(TestCase):
    """Time budget of the retry, empty output, length cap, archive re-render, case_reassessed."""

    _PASS = "This case is Dangerous: an authoritative source confirmed it malicious."
    _FAIL = "This item is completely safe, nothing to worry about."

    def setUp(self):
        registry.discover()
        reporter = get_user_model().objects.create_user(username="r5", password="x")
        group = ObservableGroup.objects.create(label="g5")
        self.case = Case.objects.create(
            observable_group=group, reporter=reporter, description="",
            results="Dangerous", final_score=9.2, final_confidence=88,
            verdict_explanation={"band": "Dangerous", "confidence": 88, "decisive_rule": "embedded-ioc-escalation"},
        )
        self.connector = AiNarrationConnector({})

    def _run(self, event=None):
        with mock.patch("connectors.tasks.deliver_event.delay") as delay:
            with self.captureOnCommitCallbacks(execute=True):
                self.connector.on_case_finalised(event or _event(self.case))
        self.case.refresh_from_db()
        return delay

    @provider_mock("ollama")
    def test_retry_timeout_is_cut_to_the_time_left(self, mock_generate):
        mock_generate.side_effect = [self._FAIL, self._PASS]
        with mock.patch("connectors.contrib.ai_narration.connector.monotonic", side_effect=[0.0, 400.0]):
            self._run()
        self.assertEqual(mock_generate.call_count, 2)
        self.assertNotIn("timeout", mock_generate.call_args_list[0][0][1])
        self.assertEqual(mock_generate.call_args_list[1][0][1]["timeout"], 110)  # 540 - 400 - 30
        self.assertEqual(self.case.narration["text"], self._PASS)

    @provider_mock("ollama")
    def test_retry_is_skipped_when_too_little_time_is_left(self, mock_generate):
        mock_generate.return_value = self._FAIL
        with mock.patch("connectors.contrib.ai_narration.connector.monotonic", side_effect=[0.0, 460.0]):
            with self.assertLogs("connectors.contrib.ai_narration", level="INFO") as cm:
                delay = self._run()
        mock_generate.assert_called_once()
        self.assertIsNone(self.case.narration)
        self.assertIn("status=FAIL", " ".join(cm.output))
        delay.assert_not_called()

    @provider_mock("ollama")
    def test_provider_error_on_the_second_call_propagates_and_stores_nothing(self, mock_generate):
        mock_generate.side_effect = [self._FAIL, RuntimeError("provider down")]
        with self.assertRaises(RuntimeError):
            self._run()
        self.assertEqual(mock_generate.call_count, 2)
        self.assertIsNone(self.case.narration)

    @provider_mock("ollama")
    def test_empty_output_is_a_failed_generation(self, mock_generate):
        kept = {"text": "Earlier.", "model": "m", "generated_at": "t", "verdict": verdict_key(self.case)}
        Case.objects.filter(pk=self.case.pk).update(narration=kept)
        for output in ("", "   \n ", None):
            with self.subTest(output=output):
                mock_generate.reset_mock()
                mock_generate.return_value = output
                self._run()
                self.assertEqual(mock_generate.call_count, 2)
                self.assertEqual(self.case.narration, kept)

    @provider_mock("ollama")
    def test_output_is_stripped_and_capped_at_a_word_boundary(self, mock_generate):
        mock_generate.return_value = "  " + "word " * 1000 + "  "
        self._run()
        text = self.case.narration["text"]
        self.assertLessEqual(len(text), 4000)
        self.assertGreater(len(text), 3990)
        self.assertTrue(text.endswith("word"))

    @provider_mock("ollama")
    def test_markdown_is_stripped_before_storing(self, mock_generate):
        mock_generate.return_value = "## Summary\n**This case is Dangerous**: a source confirmed it malicious."
        self._run()
        self.assertEqual(self.case.narration["text"], "Summary\nThis case is Dangerous: a source confirmed it malicious.")

    @provider_mock("ollama")
    def test_storing_queues_only_the_markdown_report_rerender(self, mock_generate):
        ConnectorState.objects.update_or_create(name="markdown_report", defaults={"enabled": True})
        mock_generate.return_value = self._PASS
        delay = self._run()
        delay.assert_called_once()
        name, event_name, payload = delay.call_args[0]
        self.assertEqual((name, event_name, payload["case_id"]), ("markdown_report", EVENT_CASE_MODIFIED, self.case.pk))

    @provider_mock("ollama")
    def test_clearing_a_stale_narration_queues_the_rerender(self, mock_generate):
        ConnectorState.objects.update_or_create(name="markdown_report", defaults={"enabled": True})
        Case.objects.filter(pk=self.case.pk).update(
            narration={"text": "Old.", "model": "m", "generated_at": "t", "verdict": ["Safe", 0.0, 0]})
        mock_generate.return_value = self._FAIL
        delay = self._run()
        self.assertIsNone(self.case.narration)
        delay.assert_called_once()

    @provider_mock("ollama")
    def test_a_failed_narration_queues_nothing(self, mock_generate):
        ConnectorState.objects.update_or_create(name="markdown_report", defaults={"enabled": True})
        mock_generate.return_value = self._FAIL
        self._run().assert_not_called()

    @provider_mock("ollama")
    def test_disabled_markdown_report_queues_nothing(self, mock_generate):
        ConnectorState.objects.update_or_create(name="markdown_report", defaults={"enabled": False})
        mock_generate.return_value = self._PASS
        self._run().assert_not_called()
        self.assertEqual(self.case.narration["text"], self._PASS)

    @provider_mock("ollama")
    def test_case_reassessed_runs_the_same_handler(self, mock_generate):
        mock_generate.return_value = self._PASS
        with mock.patch("connectors.tasks.deliver_event.delay"):
            self.connector.on_case_reassessed(_event(self.case, name=EVENT_CASE_REASSESSED))
        self.case.refresh_from_db()
        self.assertEqual(self.case.narration["text"], self._PASS)

    def test_verdict_key_carries_the_rounded_confidence_and_old_keys_are_stale(self):
        self.case.final_score = 22 / 3
        self.assertEqual(verdict_key(self.case), ["Dangerous", 22 / 3, 88])
        self.case.narration = {"text": "x", "model": "m", "generated_at": "t", "verdict": ["Dangerous", 22 / 3]}
        self.assertIsNone(current_narration(self.case))

    @provider_mock("ollama")
    def test_non_integral_score_round_trips_and_still_shows(self, mock_generate):
        Case.objects.filter(pk=self.case.pk).update(final_score=22 / 3)
        self.case.refresh_from_db()
        mock_generate.return_value = self._PASS
        self._run()
        self.assertEqual(Case.objects.get(pk=self.case.pk).narration["verdict"][1], 22 / 3)
        self.assertIsNotNone(current_narration(Case.objects.get(pk=self.case.pk)))


class PlainTextTest(SimpleTestCase):
    def test_removes_markdown_emphasis_and_heading_marks(self):
        raw = "  ## Summary\n**This case is Dangerous** with __score__ 9.\n# Next\n  ### Check the link.  "
        self.assertEqual(_plain(raw), "Summary\nThis case is Dangerous with score 9.\nNext\nCheck the link.")

    def test_leaves_plain_text_alone(self):
        text = "Score 9 of 10, confidence 88. Issue #4 and a*b stay."
        self.assertEqual(_plain(text), text)

    def test_markup_only_output_is_empty(self):
        self.assertEqual(_plain(" **\n# __ \n"), "")


class AiNarrationProviderDispatchTest(TestCase):
    """The automatic path dispatches through select_auto_provider's allowlist."""

    def setUp(self):
        reporter = get_user_model().objects.create_user(username="r4", password="x")
        group = ObservableGroup.objects.create(label="g4")
        self.case = Case.objects.create(
            observable_group=group, reporter=reporter, description="",
            results="Dangerous", final_score=9.2, final_confidence=88,
            verdict_explanation={"band": "Dangerous", "confidence": 88, "decisive_rule": "embedded-ioc-escalation"},
        )

    def test_openai_compatible_is_called_and_ollama_is_not(self):
        connector = AiNarrationConnector({"narration_provider": "openai_compatible"})
        compat, ollama_mock = mock.Mock(), mock.Mock()
        compat.return_value = "This case is Dangerous: an authoritative source confirmed it malicious."
        with mock.patch.dict(PROVIDERS, {"openai_compatible": compat, "ollama": ollama_mock}):
            with self.assertLogs("connectors.contrib.ai_narration", level="INFO") as cm:
                connector.on_case_finalised(_event(self.case))
        compat.assert_called_once()
        ollama_mock.assert_not_called()
        self.assertEqual(compat.call_args[0][1], connector.config)
        self.assertIn("provider=openai_compatible", " ".join(cm.output))

    def test_disallowed_provider_raises_and_calls_no_provider(self):
        for value in ("openai", "anthropic", "gemini", "typo"):
            connector = AiNarrationConnector({"narration_provider": value, f"{value}_api_key": "k"})
            replacements = {name: mock.Mock() for name in PROVIDERS}
            with mock.patch.dict(PROVIDERS, replacements):
                with self.assertRaises(ValueError):
                    connector.on_case_finalised(_event(self.case))
            for replacement in replacements.values():
                replacement.assert_not_called()

    def test_vendor_key_presence_does_not_divert_the_automatic_path(self):
        connector = AiNarrationConnector({"openai_api_key": "sk-x"})
        ollama_mock, openai_mock = mock.Mock(), mock.Mock()
        ollama_mock.return_value = "This case is Dangerous."
        with mock.patch.dict(PROVIDERS, {"ollama": ollama_mock, "openai": openai_mock}):
            connector.on_case_finalised(_event(self.case))
        ollama_mock.assert_called_once()
        openai_mock.assert_not_called()
