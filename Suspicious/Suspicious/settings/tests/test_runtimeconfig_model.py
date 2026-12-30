import json

from django.test import TestCase

from settings.models import RuntimeConfig


class RuntimeConfigModelTest(TestCase):
    def test_jsonfield_preserves_types(self):
        RuntimeConfig.objects.create(key="x.int", value=42)
        RuntimeConfig.objects.create(key="x.bool", value=True)
        RuntimeConfig.objects.create(key="x.list", value=["a", "b"])
        assert RuntimeConfig.objects.get(key="x.int").value == 42
        assert RuntimeConfig.objects.get(key="x.bool").value is True
        assert RuntimeConfig.objects.get(key="x.list").value == ["a", "b"]

    def test_key_is_unique(self):
        RuntimeConfig.objects.create(key="dup", value=1)
        with self.assertRaises(Exception):
            RuntimeConfig.objects.create(key="dup", value=2)

    def test_scope_defaults_to_backend(self):
        rc = RuntimeConfig.objects.create(key="x.y", value=1)
        assert rc.scope == "backend"

    def test_same_key_allowed_in_two_scopes(self):
        RuntimeConfig.objects.create(scope="shared", key="storage.s3", value={"a": 1})
        RuntimeConfig.objects.create(scope="feeder", key="storage.s3", value={"a": 2})
        assert RuntimeConfig.objects.filter(key="storage.s3").count() == 2

    def test_scope_key_unique_together(self):
        RuntimeConfig.objects.create(scope="shared", key="dup", value=1)
        with self.assertRaises(Exception):
            RuntimeConfig.objects.create(scope="shared", key="dup", value=2)


class RuntimeConfigAdminFormTest(TestCase):
    def form(self, key, value):
        from settings.admin import RuntimeConfigAdmin
        from django.contrib.admin.sites import site

        form_class = RuntimeConfigAdmin(RuntimeConfig, site).get_form(None)
        return form_class(data={"scope": "backend", "key": key, "value": json.dumps(value)})

    def test_a_bad_connector_url_is_refused_naming_the_field_not_the_value(self):
        form = self.form("integrations.ai_model", {"url": "http://user:pw@ai_inference:8090"})
        self.assertFalse(form.is_valid())
        self.assertIn("'url'", "".join(form.errors["value"]))
        self.assertNotIn("pw", str(form.errors))

    def test_a_valid_url_and_a_non_connector_key_are_saved(self):
        self.assertTrue(self.form("integrations.ai_model", {"url": "http://ai_inference:8090"}).is_valid())
        self.assertTrue(self.form("storage.s3", {"url": "file:///x"}).is_valid())


class TrustedAuthservIdsFormTest(TestCase):
    def valid(self, value):
        from settings.admin import RuntimeConfigForm

        return RuntimeConfigForm(data={"scope": "backend", "key": "scoring.trusted_authserv_ids",
                                       "value": json.dumps(value)}).is_valid()

    def test_only_a_list_of_server_names_is_saved(self):
        assert self.valid(["mx.example.com"])
        for wrong in ("mx.example.com", {"mx.example.com": True}, [5], [""]):
            assert not self.valid(wrong), wrong
