from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from api.utils.case_report_jinja import TemplateSecurityError, render_template_string


class RunawayTemplates(SimpleTestCase):
    def test_a_huge_string_repeat_is_refused(self):
        with self.assertRaises(TemplateSecurityError):
            render_template_string("{{ 'x' * 1000000000 }}", {})

    def test_runaway_output_is_cut_off(self):
        src = "{% for a in range(1000) %}{% for b in range(1000) %}{{ 'yyyyyyyy' }}{% endfor %}{% endfor %}"
        with self.assertRaises(TemplateSecurityError):
            render_template_string(src, {})

    def test_a_small_repeat_still_works(self):
        self.assertEqual(render_template_string("{{ '-' * 5 }}", {}), "-----")


class RuntimeErrorsAreTheAuthorsToFix(TestCase):
    def test_saving_a_template_that_divides_by_zero_is_a_400_not_a_500(self):
        user = User.objects.create_user("tpl-author", password="x")
        c = APIClient()
        c.force_authenticate(user)
        for url, method in (("/api/profile/report-template/", c.put),
                            ("/api/profile/report-template/preview/", c.post)):
            r = method(url, {"content": "{{ 1 / 0 }}"}, format="json")
            self.assertEqual(r.status_code, 400, url)
