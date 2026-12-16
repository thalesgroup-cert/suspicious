"""The rules of editing a workflow: drafts, publishing, choosing the running one."""
from django.test import TestCase

from api.tests.test_ciso_submission_scope import _user
from workflows import editing
from workflows.models import WorkflowChoice
from workflows.starter import current_version, load


class EditingTests(TestCase):
    def setUp(self):
        self.ann, self.bo = _user("ed_ann"), _user("ed_bo")
        self.starter = current_version("mail").workflow
        self.mine = editing.create("Mine", self.starter, self.ann)

    def definition(self, label):
        d = load("mail")
        d["blocks"]["lists"]["label"] = label
        return d

    def save_and_publish(self, label):
        self.mine.refresh_from_db()
        revision, found = editing.save_draft(self.mine, self.definition(label), self.mine.draft_revision, self.ann)
        self.assertEqual(found, [])
        return editing.publish(self.mine, revision, label, self.ann)

    def refused(self, code, call, *args):
        with self.assertRaises(editing.Refused) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_a_copy_starts_from_the_current_definition_and_is_not_published(self):
        self.assertEqual(self.mine.draft, load("mail"))
        self.assertIsNone(self.mine.current)

    def test_names(self):
        for name in ("Mine", "Starter other", "", "x" * 101):
            self.refused("name", editing.create, name, self.starter, self.ann)

    def test_the_shipped_workflow_is_not_edited(self):
        self.refused("shipped", editing.save_draft, self.starter, load("mail"), 0, self.ann)
        self.refused("shipped", editing.publish, self.starter, 0, "", self.ann)

    def test_saving_over_a_newer_draft_is_refused_and_says_who(self):
        old = self.mine.draft_revision
        editing.save_draft(self.mine, self.definition("first"), old, self.bo)
        error = self.refused("conflict", editing.save_draft, self.mine, self.definition("second"), old, self.ann)
        self.assertEqual(error.extra["changed_by"], "ed_bo")

    def test_publishing_a_revision_that_moved_is_refused(self):
        self.refused("conflict", editing.publish, self.mine, self.mine.draft_revision - 1, "", self.ann)

    def test_going_back_to_an_older_definition_makes_it_current_again(self):
        first = self.save_and_publish("one")
        self.save_and_publish("two")
        again = self.save_and_publish("one")
        self.mine.refresh_from_db()
        self.assertEqual((again.pk, self.mine.current_id), (first.pk, first.pk))

    def test_bad_shapes_never_raise_anything_but_refused(self):
        for bad in (None, [], "x", {"blocks": {"a": "b"}, "links": "c"}, {"blocks": {"a": "x" * 300_000}}):
            self.assertTrue(editing.problems(bad), bad if not bad else type(bad))
        self.refused("invalid", editing.save_draft, self.mine, [], self.mine.draft_revision, self.ann)
        revision, found = editing.save_draft(self.mine, {"blocks": {}, "links": []}, self.mine.draft_revision, self.ann)
        self.assertTrue(found)
        self.refused("invalid", editing.publish, self.mine, revision, "", self.ann)

    def test_use_needs_a_published_version(self):
        self.refused("invalid", editing.use, self.mine, self.ann)
        self.save_and_publish("one")
        self.mine.refresh_from_db()
        editing.use(self.mine, self.ann)
        self.assertEqual(WorkflowChoice.objects.get(subject="mail").workflow, self.mine)
