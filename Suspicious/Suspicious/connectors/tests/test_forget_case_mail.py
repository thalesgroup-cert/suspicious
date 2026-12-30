"""Deleting a case removes its mail from the vector store, or it keeps counting towards campaigns."""
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase

from case_handler.models import Case
from connectors.tasks import forget_case_mail


class ForgetCaseMailTests(TestCase):
    def test_deleting_cases_queues_the_removal_after_the_commit(self):
        user = User.objects.create_user("u", "u@x.io", "pw-12345")
        ids = [Case.objects.create(description="d", reporter=user).pk for _ in range(2)]
        with mock.patch("connectors.tasks.forget_case_mail.delay") as delay:
            with self.captureOnCommitCallbacks() as callbacks:
                Case.objects.all().delete()  # the admin's bulk delete
            delay.assert_not_called()  # a rolled back delete must keep the mail
            for callback in callbacks:
                callback()
        self.assertEqual(sorted(c.args[0] for c in delay.call_args_list), ids)

    def test_the_mail_is_removed_from_every_collection_by_case_id(self):
        collections = {"suspicious": mock.Mock(), "suspicious_mails": mock.Mock()}
        client = mock.Mock()
        listed = [mock.Mock() for _ in collections]
        for item, name in zip(listed, collections):
            item.name = name  # the pinned chromadb lists objects; Mock(name=...) would not set it
        client.list_collections.return_value = listed
        client.get_collection.side_effect = lambda name: collections[name]
        with mock.patch("common.clients.get_chroma_client", return_value=client):
            forget_case_mail(7)
        for collection in collections.values():
            collection.delete.assert_called_once_with(where={"suspicious_case_id": "7"})

    def test_an_unreachable_store_is_retried(self):
        with mock.patch("common.clients.get_chroma_client", side_effect=ConnectionError("down")), \
                mock.patch.object(forget_case_mail, "retry", side_effect=RuntimeError("retry")) as retry:
            with self.assertRaisesMessage(RuntimeError, "retry"):
                forget_case_mail(7)
        self.assertEqual(retry.call_args.kwargs["countdown"], 60)  # no jitter: the waits add up to 31 minutes

    def test_the_last_retry_logs_and_ends(self):
        # a stack with no ChromaDB must not fill the result store with failed tasks
        with mock.patch("common.clients.get_chroma_client", side_effect=ConnectionError("down")), \
                self.assertLogs("connectors.tasks", "ERROR") as logs:
            self.assertIsNone(forget_case_mail.apply(args=(7,), retries=forget_case_mail.max_retries).get())
        self.assertIn("ConnectionError", logs.output[0])
