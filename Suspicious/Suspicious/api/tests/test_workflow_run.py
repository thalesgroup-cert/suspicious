"""GET /api/investigations/<id>/workflow-run/: who reads a compare run, and what it holds."""
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase, _user
from api.tests.test_url_ondemand import _build_case_with_non_file_ioc, _make_url
from workflows.models import Workflow, WorkflowRun, WorkflowStep, WorkflowVersion


def _fact(points, note, group="brand"):
    return {"key": "k", "group": group, "points": points, "note": note}


@override_settings(ROOT_URLCONF="suspicious.urls")
class WorkflowRunViewTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        self.analyst = _user("wr_cert", groups=["CERT"])
        workflow = Workflow.objects.create(name="Mail test", subject="mail")
        self.version = WorkflowVersion.objects.create(workflow=workflow, number=3, definition={}, digest="d")

    def make_run(self, case=None, state="done", **fields):
        values = {"level": "Dangerous", "score": 8, "confidence": 80, "points": 16, "rule": "points-dangerous",
                  "reason": "The facts add up to 16 points.", "current_result": "Suspicious",
                  "finished_at": timezone.now(), **fields}
        return WorkflowRun.objects.create(case=case or self.in_scope, version=self.version, mode="compare",
                                          state=state, **values)

    def step(self, run, position, block, label, **fields):
        return WorkflowStep.objects.create(run=run, position=position, block=block, label=label, **fields)

    def get(self, user, case=None):
        url = reverse("investigation-workflow-run", kwargs={"case_id": (case or self.in_scope).id})
        return self.as_user(user).get(url)

    def test_run_is_grouped_by_check_worst_item_first_and_time_counted_once(self):
        run = self.make_run(left_out={"link": 280})
        self.step(run, 0, "lists", "Allow and deny lists", layer="base", status="done", way="done", duration_ms=5)
        self.step(run, 1, "deny_listed", "On a deny list?", way="otherwise", duration_ms=1)
        shared = {"layer": "base", "way": "done", "duration_ms": 1000, "item_type": "link"}
        self.step(run, 2, "links", "Links", status="done", item="https://a.example/", facts=[_fact(3, "small")], **shared)
        self.step(run, 2, "links", "Links", status="done", item="https://b.example/",
                  facts=[_fact(4, "lesser"), _fact(10, "brand on a foreign host")], **shared)
        self.step(run, 2, "links", "Links", status="failed", detail="ValueError", item="https://c.example/", **shared)
        self.step(run, 3, "end", "End")

        data = self.get(self.analyst).data["run"]

        self.assertEqual(
            {k: data[k] for k in ("workflow", "version", "duration_ms", "today", "level", "points", "rule", "left_out")},
            {"workflow": "Mail test", "version": 3, "duration_ms": 1006, "today": "Suspicious", "level": "Dangerous",
             "points": 16, "rule": "points-dangerous", "left_out": {"link": 280}})
        self.assertEqual([s["label"] for s in data["steps"]], ["Allow and deny lists", "Links"])
        links = data["steps"][1]
        # failed wins over done: a reader must not take a partly checked list for a clear one
        self.assertEqual((links["status"], links["points"]), ("failed", 10))  # brand group is capped at 10
        self.assertEqual([i["item"] for i in links["items"]],
                         ["https://b.example/", "https://a.example/", "https://c.example/"])
        self.assertEqual(links["items"][0]["facts"], [{"points": 10, "note": "brand on a foreign host"},
                                                      {"points": 4, "note": "lesser"}])
        self.assertEqual(links["items"][2]["detail"], "ValueError")

    def test_the_path_names_every_block_run_in_order_with_the_way_it_took(self):
        run = self.make_run()
        self.step(run, 0, "lists", "Allow and deny lists", layer="base", status="done", way="done", duration_ms=5,
                  facts=[_fact(3, "small")])
        self.step(run, 1, "deny_listed", "On a deny list?", way="otherwise", duration_ms=1)
        self.step(run, 2, "end", "End")

        data = self.get(self.analyst).data["run"]

        self.assertEqual([p["block"] for p in data["path"]], ["lists", "deny_listed", "end"])
        self.assertEqual([p["way"] for p in data["path"]], ["done", "otherwise", ""])
        self.assertEqual(data["path"][0], {"block": "lists", "way": "done", "status": "done", "points": 3, "duration_ms": 5})
        self.assertEqual(data["path"][1]["status"], "")  # a decision has no status
        self.assertEqual(data["steps"][0]["block"], "lists")

    def test_checks_the_run_never_reached_are_named(self):
        self.version.definition = {"blocks": {
            "start": {"type": "start"},
            "lists": {"type": "check", "check": "base.lists"},
            "headers": {"type": "check", "check": "base.headers"},
            "links": {"type": "check", "check": "base.links", "label": "Links of the mail"},
            "end": {"type": "end"},
        }}
        self.version.save()
        run = self.make_run()
        self.step(run, 0, "lists", "Allow and deny lists", status="done")
        self.assertEqual(self.get(self.analyst).data["run"]["not_reached"], ["Headers", "Links of the mail"])

    def test_a_block_without_a_type_is_not_an_error(self):
        self.version.definition = {"blocks": {"odd": {}, "links": {"type": "check", "check": "base.links"}}}
        self.version.save()
        self.make_run()
        self.assertEqual(self.get(self.analyst).data["run"]["not_reached"], ["Links"])

    def test_a_case_without_a_run_costs_few_queries(self):
        self.get(self.analyst)  # warm the permission caches
        # none of them loads what the investigation page shows: roles, the case, the run
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(self.get(self.analyst).data, {"run": None})
        sql = [q["sql"] for q in queries.captured_queries]
        self.assertFalse([s for s in sql if "watch" in s or "fileormail" in s.lower()], sql)
        self.assertLessEqual(len(sql), 6, sql)

    def test_step_points_add_the_message_to_the_worst_item(self):
        run = self.make_run()
        self.step(run, 0, "domains", "Domains", status="done", facts=[_fact(3, "sender", "lookalike")])
        self.step(run, 0, "domains", "Domains", status="done", item="x.example", facts=[_fact(6, "x", "lookalike")])
        self.step(run, 0, "domains", "Domains", status="done", item="y.example", facts=[_fact(2, "y", "lookalike")])
        self.assertEqual(self.get(self.analyst).data["run"]["steps"][0]["points"], 9)

    def test_sources_give_name_and_verdict_and_a_failed_source_says_so(self):
        run = self.make_run()
        source = {"tier": 1, "weight": 1.0, "confidence": None, "evidence": "", "failed": False}
        self.step(run, 0, "reputation", "Reputation sources", status="done", item="a", sources=[
            {**source, "name": "Clean", "verdict": "clean"}, {**source, "name": "Down", "verdict": "no-data", "failed": True}])
        self.step(run, 0, "reputation", "Reputation sources", status="done", item="b",
                  sources=[{**source, "name": "Bad", "verdict": "malicious"}])
        items = self.get(self.analyst).data["run"]["steps"][0]["items"]
        self.assertEqual(items[0]["sources"], [{"name": "Bad", "verdict": "malicious"}])
        self.assertEqual(items[1]["sources"], [{"name": "Clean", "verdict": "clean"}, {"name": "Down", "verdict": "failed"}])

    def test_newest_done_run_wins_and_no_run_gives_null(self):
        self.assertEqual(self.get(self.analyst).data, {"run": None})
        self.make_run(state="failed")
        self.assertEqual(self.get(self.analyst).data, {"run": None})
        self.make_run(level="Safe")
        self.make_run(level="Suspicious")
        self.make_run(state="pending", level="")
        self.assertEqual(self.get(self.analyst).data["run"]["level"], "Suspicious")

    def test_access_is_that_of_the_case_assistant(self):
        self.make_run()
        self.assertEqual(self.get(_user("wr_admin", groups=["Admin"])).status_code, 200)
        self.assertEqual(self.get(self.ciso).status_code, 200)
        self.assertEqual(self.get(self.ciso, self.out_scope).status_code, 404)
        self.assertEqual(self.get(self.emea_reporter).status_code, 403)
        self.set_scope("ALL")  # in the queryset, so only the analyst-view check refuses
        own = _build_case_with_non_file_ioc(self.ciso, _make_url("https://mine.example.com/"))
        self.make_run(own)
        self.assertEqual(self.get(self.ciso, own).status_code, 404)

    def test_get_only(self):
        url = reverse("investigation-workflow-run", kwargs={"case_id": self.in_scope.id})
        self.assertEqual(self.as_user(self.analyst).post(url).status_code, 405)

    def test_query_count_does_not_grow_with_items(self):
        counts = []
        for items in (1, 20):
            run = self.make_run()
            for n in range(items):
                self.step(run, n, f"b{n}", "Links", status="done", item=str(n))
            self.get(self.analyst)  # warm the permission caches
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(self.get(self.analyst).status_code, 200)
            counts.append(len(queries))
        self.assertEqual(counts[0], counts[1])
