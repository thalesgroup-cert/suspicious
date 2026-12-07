from types import SimpleNamespace

from django.test import SimpleTestCase

from cortex_job.cortex_utils.latest import newest_per_key


def report(name, status, n):
    return SimpleNamespace(analyzer=name, status=status, n=n)


def pick(reports):
    return [(r.analyzer, r.n) for r in newest_per_key(reports, lambda r: r.analyzer)]


class NewestPerKeyTests(SimpleTestCase):
    """Reports come newest first, as the callers sort them."""

    def test_the_newest_report_stands_for_an_analyzer(self):
        self.assertEqual(pick([report("a", "Success", 3), report("a", "Success", 2), report("b", "Success", 1)]),
                         [("a", 3), ("b", 1)])

    def test_a_newer_failure_does_not_replace_an_older_success(self):
        self.assertEqual(pick([report("a", "Failure", 3), report("a", "Success", 2)]), [("a", 2)])

    def test_a_report_still_running_does_not_replace_an_older_success(self):
        self.assertEqual(pick([report("a", "InProgress", 3), report("a", "Success", 2)]), [("a", 2)])

    def test_the_newest_success_wins_over_older_ones_and_failures(self):
        reports = [report("a", "Failure", 4), report("a", "Success", 3), report("a", "Failure", 2), report("a", "Success", 1)]
        self.assertEqual(pick(reports), [("a", 3)])

    def test_without_any_success_the_newest_report_stands_so_a_failure_is_still_seen(self):
        self.assertEqual(pick([report("a", "Failure", 3), report("a", "InProgress", 2)]), [("a", 3)])

    def test_the_order_of_first_appearance_is_kept(self):
        reports = [report("a", "Failure", 5), report("b", "Success", 4), report("a", "Success", 3)]
        self.assertEqual(pick(reports), [("a", 3), ("b", 4)])

    def test_other_statuses_never_beat_an_older_success_and_two_failures_keep_the_newest(self):
        self.assertEqual(pick([report("a", "Failure", 2), report("a", "Failure", 1)]), [("a", 2)])
        self.assertEqual(pick([report("a", "Deleted", 2), report("a", "Success", 1)]), [("a", 1)])
