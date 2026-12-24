from io import StringIO

from django.core.management import call_command
from django.test import TestCase

from case_handler.models import Case


class FinalizedIndexTests(TestCase):
    def test_finalized_at_is_indexed_for_the_30_day_queue(self):
        self.assertTrue(Case._meta.get_field("finalized_at").db_index)

    def test_the_model_matches_its_migrations(self):
        call_command("makemigrations", "case_handler", "--check", "--dry-run", stdout=StringIO())
