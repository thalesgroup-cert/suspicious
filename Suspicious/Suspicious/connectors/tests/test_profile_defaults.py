"""A fresh install starts with the connectors its compose profiles can serve."""
import os
from unittest import mock

from django.test import TestCase

from connectors.delivery import get_state
from connectors.models import ConnectorState


class ProfileDefaultTests(TestCase):
    def setUp(self):
        ConnectorState.objects.all().delete()

    def enabled(self, name, profiles):
        env = {} if profiles is None else {"COMPOSE_PROFILES": profiles}
        with mock.patch.dict(os.environ, env):
            if profiles is None:
                os.environ.pop("COMPOSE_PROFILES", None)
            return get_state(name).enabled

    def test_platform_alone_starts_without_cortex_and_chromadb(self):
        self.assertFalse(self.enabled("cortex", ""))
        self.assertFalse(self.enabled("chromadb", ""))

    def test_a_listed_profile_keeps_the_manifest_default(self):
        self.assertTrue(self.enabled("cortex", "cortex, search"))
        self.assertFalse(self.enabled("chromadb", "cortex, search"))
        self.assertTrue(self.enabled("smtp_notify", ""))  # no service of its own
        self.assertFalse(self.enabled("case_search", "search"))  # off by default stays off

    def test_without_compose_the_manifest_decides(self):
        self.assertTrue(self.enabled("cortex", None))
        ConnectorState.objects.all().delete()
        self.assertTrue(self.enabled("cortex", "unset"))

    def test_an_existing_choice_is_never_changed(self):
        ConnectorState.objects.create(name="cortex", enabled=True)
        self.assertTrue(self.enabled("cortex", ""))
