"""A mail can be written with no submissions link set."""
from unittest import mock

from django.test import SimpleTestCase

from score_process.score_utils.send_mail.final_service import FinalEmailService
from score_process.score_utils.send_mail.modification_service import ModificationEmailService


class NoPortalLinkTests(SimpleTestCase):
    def portal_url(self, service, *args, links):
        this = mock.MagicMock()
        this.config, this.theme_ctx, this.case.id = {"links": links}, {}, 7
        service.render_html(this, *args)
        return this.template.render.call_args.kwargs["portal_url"]

    def test_the_final_and_the_changed_verdict_mail_render_without_it(self):
        for service, args in ((FinalEmailService, ("s",)), (ModificationEmailService, ("s", "R"))):
            with self.subTest(service=service.__name__):
                self.assertEqual(self.portal_url(service, *args, links={}), "")
                self.assertEqual(self.portal_url(service, *args, links={"submissions": "https://p.example"}),
                                 "https://p.example?q=7&open=7")
