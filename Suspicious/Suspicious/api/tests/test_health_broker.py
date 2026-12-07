from unittest.mock import patch

from django.test import TestCase


class HealthBrokerProbeTest(TestCase):
    def test_broker_down_is_reported_but_not_fatal(self):
        with patch("api.views.health._check_broker", return_value=False), \
             patch("api.views.health._check_cortex", return_value=None):
            resp = self.client.get("/api/health/")
        self.assertEqual(resp.status_code, 200)
        self.assertIs(resp.json()["checks"]["broker"], False)

    def test_probe_returns_false_when_connect_raises(self):
        from api.views.health import _check_broker
        with patch("celery.current_app.connection_for_read", side_effect=OSError("down")):
            self.assertFalse(_check_broker())


class HealthDiskProbeTest(TestCase):
    def get(self, rows=None, error=None):
        with patch("api.views.health._check_broker", return_value=True), patch("api.views.health._check_cortex", return_value=True):
            if error:
                with patch("common.disk_monitor.evaluate", side_effect=error):
                    return self.client.get("/api/health/")
            with patch("common.disk_monitor.evaluate", return_value=rows):
                return self.client.get("/api/health/")

    def test_a_filling_disk_is_reported_but_never_fails_the_probe(self):
        rows = [{"label": "db", "path": "/watch/db", "percent": 95.0, "free": 5, "level": "critical", "used": 95, "total": 100}]
        resp = self.get(rows)
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["disk"], {"status": "critical", "paths": [{"label": "db", "percent": 95.0, "free": 5, "level": "critical"}]})
        self.assertEqual(body["status"], "ok")
        self.assertNotIn("/watch/db", str(body))  # the path stays out of an unauthenticated answer

    def test_nothing_monitored_is_ok_and_a_failing_check_is_unknown(self):
        self.assertEqual(self.get([]).json()["disk"], {"status": "ok", "paths": []})
        resp = self.get(error=RuntimeError("boom"))
        self.assertEqual((resp.status_code, resp.json()["disk"]["status"]), (200, "unknown"))
