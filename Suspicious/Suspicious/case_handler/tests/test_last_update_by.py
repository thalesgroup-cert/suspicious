from django.contrib.auth.models import User
from django.test import TestCase

from case_handler.models import Case


class LastUpdateByTest(TestCase):
    def test_deleting_the_last_editor_keeps_the_case(self):
        reporter = User.objects.create_user(username="r", password="pw-12345")
        analyst = User.objects.create_user(username="a", password="pw-12345")
        case = Case.objects.create(reporter=reporter, description="", last_update_by=analyst)
        analyst.delete()
        case.refresh_from_db()
        self.assertIsNone(case.last_update_by)

    def test_deleting_the_reporter_still_deletes_their_cases(self):
        reporter = User.objects.create_user(username="r", password="pw-12345")
        Case.objects.create(reporter=reporter, description="")
        reporter.delete()
        self.assertEqual(Case.objects.count(), 0)
