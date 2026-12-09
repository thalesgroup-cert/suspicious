"""The published OpenAPI types match what the serializers return (found by fuzzing: method fields defaulted to string)."""
from django.test import SimpleTestCase
from drf_spectacular.generators import SchemaGenerator


class SchemaTypesTest(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.components = SchemaGenerator().get_schema(request=None, public=True)["components"]["schemas"]

    def prop(self, schema, name):
        return self.components[schema]["properties"][name]

    def test_groups_is_a_list_of_names(self):
        for schema in ("User", "UserProfile", "Me"):
            if schema in self.components and "groups" in self.components[schema]["properties"]:
                p = self.prop(schema, "groups")
                self.assertEqual(p["type"], "array", schema)
                self.assertEqual(p["items"]["type"], "string", schema)

    def test_the_me_endpoint_groups_are_not_a_string(self):
        hits = [(n, s["properties"]["groups"]) for n, s in self.components.items() if "groups" in s.get("properties", {}) and "permissions" in s["properties"]]
        self.assertTrue(hits, "no schema with groups and permissions found")
        for name, p in hits:
            self.assertEqual(p["type"], "array", name)

    def test_submission_details_method_fields_have_real_types(self):
        d = "SubmissionDetails"
        self.assertEqual(self.prop(d, "analyzer_reports")["type"], "array")
        self.assertEqual(self.prop(d, "url_artifacts")["type"], "array")
        self.assertEqual(self.prop(d, "case_infos")["type"], "object")
        ai = self.prop(d, "ai_assessment")
        self.assertEqual(ai["type"], "object")
        self.assertTrue(ai.get("nullable"))
