from collections import namedtuple
from unittest.mock import patch

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase

from common import disk_monitor as dm

Usage = namedtuple("Usage", "total used free")
GIB = 1024 ** 3


def section(**values):
    return patch.object(dm, "get_section", return_value=values)


class SettingsTests(SimpleTestCase):
    def test_defaults_when_nothing_is_set(self):
        with section():
            cfg = dm.settings()
        self.assertEqual([p["path"] for p in cfg["paths"]], ["/app/log", "/app/case"])
        self.assertEqual((cfg["warn"], cfg["critical"], cfg["alert_email"]), (80.0, 90.0, []))

    def test_paths_may_be_strings_or_labelled_and_junk_is_dropped(self):
        with section(paths=["/data", {"label": "db", "path": "/watch/db"}, {"label": "no path"}, 5, None]):
            cfg = dm.settings()
        self.assertEqual(cfg["paths"], [{"label": "/data", "path": "/data"}, {"label": "db", "path": "/watch/db"}])

    def test_thresholds_fall_back_on_junk_and_critical_is_never_below_warning(self):
        with section(warn_percent="x", critical_percent=0):
            cfg = dm.settings()
        self.assertEqual((cfg["warn"], cfg["critical"]), (80.0, 90.0))
        with section(warn_percent=95, critical_percent=85):
            cfg = dm.settings()
        self.assertEqual((cfg["warn"], cfg["critical"]), (95.0, 95.0))

    def test_recipients_may_be_a_list_or_a_comma_separated_string_and_must_look_like_addresses(self):
        with section(alert_email="a@x.test, b@x.test ,nonsense"):
            self.assertEqual(dm.settings()["alert_email"], ["a@x.test", "b@x.test"])
        with section(alert_email=["c@x.test", 5, "d"]):
            self.assertEqual(dm.settings()["alert_email"], ["c@x.test"])

    def test_the_reminder_has_a_floor_and_a_default(self):
        with section(reminder_hours=0):
            self.assertEqual(dm.settings()["reminder_hours"], 1.0)
        with section(reminder_hours="soon"):
            self.assertEqual(dm.settings()["reminder_hours"], 24.0)

    def test_level(self):
        self.assertEqual([dm.level(p, 80, 90) for p in (10, 79.9, 80, 89.9, 90, 100)],
                         ["ok", "ok", "warn", "warn", "critical", "critical"])


class EvaluateTests(SimpleTestCase):
    cfg = {"paths": [{"label": "db", "path": "/watch/db"}, {"label": "gone", "path": "/nope"}, {"label": "bad", "path": "/bad"}],
           "warn": 80.0, "critical": 90.0}

    def test_each_existing_path_gets_its_use_and_level_and_missing_ones_are_left_out(self):
        def usage(path):
            if path == "/bad":
                raise OSError("denied")
            return Usage(100 * GIB, 85 * GIB, 15 * GIB)

        with patch.object(dm.os.path, "isdir", side_effect=lambda p: p != "/nope"), patch.object(dm.shutil, "disk_usage", side_effect=usage):
            rows = dm.evaluate(self.cfg)
        self.assertEqual([r["label"] for r in rows], ["db"])
        self.assertEqual((rows[0]["percent"], rows[0]["level"], rows[0]["free"]), (85.0, "warn", 15 * GIB))

    def test_paths_on_the_same_filesystem_are_one_row(self):
        from types import SimpleNamespace

        cfg = {"paths": [{"label": "logs", "path": "/a"}, {"label": "cases", "path": "/b"}, {"label": "db", "path": "/c"}],
               "warn": 80.0, "critical": 90.0}
        devices = {"/a": 1, "/b": 1, "/c": 2}
        with patch.object(dm.os.path, "isdir", return_value=True), patch.object(dm.shutil, "disk_usage", return_value=Usage(100, 50, 50)), \
                patch.object(dm.os, "stat", side_effect=lambda p: SimpleNamespace(st_dev=devices[p])):
            rows = dm.evaluate(cfg)
        self.assertEqual([(r["label"], r["path"]) for r in rows], [("logs and cases", "/a"), ("db", "/c")])

    def test_an_empty_filesystem_size_is_not_a_division_by_zero(self):
        with patch.object(dm.os.path, "isdir", return_value=True), patch.object(dm.shutil, "disk_usage", return_value=Usage(0, 0, 0)):
            self.assertEqual(dm.evaluate({"paths": [{"label": "x", "path": "/x"}], "warn": 80.0, "critical": 90.0})[0]["percent"], 0.0)

    def test_worst_and_describe(self):
        rows = [{"level": "ok"}, {"level": "critical"}, {"level": "warn"}]
        self.assertEqual((dm.worst(rows), dm.worst([])), ("critical", "ok"))
        text = dm.describe({"label": "db", "path": "/d", "percent": 91.5, "free": 8 * GIB, "total": 100 * GIB})
        self.assertEqual(text, "db (/d): 91.5% used, 8.0 GiB free of 100.0 GiB")


def row(path, percent, lvl):
    return {"label": path, "path": path, "total": 100 * GIB, "used": int(percent * GIB), "free": int((100 - percent) * GIB),
            "percent": percent, "level": lvl}


class AlertStateTests(TestCase):
    def setUp(self):
        self.path = "/state-test"
        cache.delete(dm._state_key({"path": self.path}))

    def test_an_alert_on_the_way_up_once_then_silence_until_the_reminder(self):
        now = 1_000_000.0
        self.assertEqual([k for k, _ in dm.due_alerts([row(self.path, 82, "warn")], 24, now)], ["warn"])
        self.assertEqual(dm.due_alerts([row(self.path, 83, "warn")], 24, now + 600), [])
        self.assertEqual([k for k, _ in dm.due_alerts([row(self.path, 83, "warn")], 24, now + 24 * 3600 + 1)], ["reminder"])

    def test_going_from_warning_to_critical_alerts_again(self):
        now = 2_000_000.0
        dm.due_alerts([row(self.path, 82, "warn")], 24, now)
        self.assertEqual([k for k, _ in dm.due_alerts([row(self.path, 93, "critical")], 24, now + 600)], ["critical"])

    def test_back_to_normal_is_said_once(self):
        now = 3_000_000.0
        dm.due_alerts([row(self.path, 95, "critical")], 24, now)
        self.assertEqual([k for k, _ in dm.due_alerts([row(self.path, 40, "ok")], 24, now + 600)], ["recovered"])
        self.assertEqual(dm.due_alerts([row(self.path, 40, "ok")], 24, now + 1200), [])

    def test_a_drop_from_critical_to_warning_is_no_news_and_a_new_rise_alerts_again(self):
        now = 4_000_000.0
        dm.due_alerts([row(self.path, 95, "critical")], 24, now)
        self.assertEqual(dm.due_alerts([row(self.path, 85, "warn")], 24, now + 600), [])
        self.assertEqual([k for k, _ in dm.due_alerts([row(self.path, 95, "critical")], 24, now + 1200)], ["critical"])

    def test_a_filesystem_that_was_never_a_problem_says_nothing(self):
        self.assertEqual(dm.due_alerts([row(self.path, 10, "ok")], 24, 5_000_000.0), [])


class RunTests(TestCase):
    def setUp(self):
        self.path = "/run-test"
        cache.delete(dm._state_key({"path": self.path}))
        self.rows = [row(self.path, 93.0, "critical")]

    def run_with(self, **cfg):
        config = {"paths": [], "warn": 80.0, "critical": 90.0, "reminder_hours": 24.0, "alert_email": [], **cfg}
        with patch.object(dm, "settings", return_value=config), patch.object(dm, "evaluate", return_value=self.rows), \
                patch.object(dm, "_mail") as mail:
            return dm.run(), mail

    def test_a_critical_disk_is_logged_as_an_error_and_mailed_once(self):
        with self.assertLogs("common.disk_monitor", level="ERROR") as logs:
            result, mail = self.run_with(alert_email=["soc@x.test"])
        self.assertIn("93.0% used", logs.output[0])
        self.assertEqual((result["worst"], result["mails"]), ("critical", 1))
        subject, lines = mail.call_args.args[1], mail.call_args.args[2]
        self.assertEqual(subject, "[Suspicious] Disk space critical")
        self.assertTrue(lines[0].startswith("Disk space critical: /run-test"))
        self.assertIn("critical at 90%", lines[-1])
        _, second = self.run_with(alert_email=["soc@x.test"])  # nothing new: no second mail
        second.assert_not_called()

    def test_without_a_recipient_it_only_logs(self):
        result, mail = self.run_with()
        mail.assert_not_called()
        self.assertEqual((result["mails"], len(result["alerts"])), (0, 1))

    def test_a_mail_that_cannot_be_sent_is_logged_and_the_check_goes_on(self):
        with patch.object(dm, "settings", return_value={"paths": [], "warn": 80.0, "critical": 90.0, "reminder_hours": 24.0,
                                                        "alert_email": ["soc@x.test"]}), \
                patch.object(dm, "evaluate", return_value=self.rows), patch.object(dm, "_mail", side_effect=OSError("smtp down")):
            with self.assertLogs("common.disk_monitor", level="ERROR") as logs:
                result = dm.run()
        self.assertEqual(result["mails"], 0)
        self.assertTrue(any("not sent" in line for line in logs.output))

    def test_the_mail_is_built_from_the_smtp_settings(self):
        sent = []
        with patch("score_process.score_utils.send_mail.send_email_service.SendMailService.send_html",
                   side_effect=lambda smtp, **kw: sent.append((smtp, kw))), \
                patch("score_process.score_utils.send_mail.utils.load_email_config", return_value={"smtp": {"server": "s"}}), \
                patch.object(dm, "get_section", return_value={"contact_email": "cert@x.test"}):
            dm._mail(["a@x.test", "b@x.test"], "subject", ["one", "two"])
        self.assertEqual([kw["recipient"] for _, kw in sent], ["a@x.test", "b@x.test"])
        self.assertEqual(sent[0][1]["sender"], "cert@x.test")
        self.assertEqual(sent[0][1]["html"], "<p>one</p><p>two</p>")

    def test_the_beat_task_is_scheduled(self):
        from django.conf import settings

        self.assertEqual(settings.CELERY_BEAT_SCHEDULE["check-disk-space"]["task"], "tasp.tasks.check_disk_space")
