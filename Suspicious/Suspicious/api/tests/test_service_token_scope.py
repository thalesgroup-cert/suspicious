"""A feed token reads the blocklist feed and nothing else (found by the 2026-12 authorization matrix: it also read the
aggregate stats and the home summary, as any signed-in user does)."""
import json

from django.contrib.auth.models import Group, User
from django.test import SimpleTestCase
from drf_spectacular.generators import SchemaGenerator
from knox.models import AuthToken
from rest_framework.test import APITestCase

from api.authentication import KNOX_COOKIE_NAME
from profiles.roles import sync_role_permissions

OTHER = ["/api/stats/total-cases/", "/api/home/summary/", "/api/auth/me/", "/api/submissions/", "/api/profile/"]


def make(username, groups=()):
    user = User.objects.create_user(username, password="x")
    for g in groups:
        user.groups.add(Group.objects.get_or_create(name=g)[0])
    _, token = AuthToken.objects.create(user)
    return user, token


class ServiceTokenScopeTest(APITestCase):
    @classmethod
    def setUpTestData(cls):
        sync_role_permissions()

    def get(self, url, token, cookie=False):
        self.client.cookies.clear()
        self.client.credentials()
        if cookie:
            self.client.cookies[KNOX_COOKIE_NAME] = token
        else:
            self.client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        return self.client.get(url).status_code

    def test_the_feed_token_reads_the_feed(self):
        _, token = make("svc", ["BlocklistReader"])
        self.assertEqual(self.get("/api/blocklist/domains/", token), 200)

    def test_the_feed_token_reads_nothing_else_by_header_or_cookie(self):
        _, token = make("svc", ["BlocklistReader"])
        for url in OTHER:
            for cookie in (False, True):
                with self.subTest(url=url, cookie=cookie):
                    self.assertEqual(self.get(url, token, cookie), 403)

    def test_the_health_probe_still_answers_a_feed_token(self):
        _, token = make("svc", ["BlocklistReader"])
        self.assertEqual(self.get("/api/health/", token), 200)

    def test_an_account_that_also_holds_a_role_is_not_restricted(self):
        _, token = make("both", ["BlocklistReader", "CERT"])
        for url in ("/api/stats/total-cases/", "/api/home/summary/", "/api/auth/me/"):
            with self.subTest(url=url):
                self.assertEqual(self.get(url, token), 200)

    def test_an_ordinary_user_is_not_restricted(self):
        _, token = make("plain")
        for url in OTHER:
            with self.subTest(url=url):
                self.assertEqual(self.get(url, token), 200)

    def test_a_bad_token_is_still_a_401(self):
        self.assertEqual(self.get("/api/stats/total-cases/", "not-a-token"), 401)


# Recorded from the schema before the authentication classes changed. The shapes are compared as a set, not counted: a new
# endpoint adds an operation and must not break this; losing a scheme from the published schema must.
SCHEMES = {"knoxApiToken": {"description": 'Token-based authentication with required prefix "Token"', "in": "header",
                            "name": "Authorization", "type": "apiKey"}}
SHAPES = {'[{"knoxApiToken": []}, {"TokenAuth": []}]', '[{"knoxApiToken": []}, {"TokenAuth": []}, {}]',
          '[{"TokenAuth": []}]', '[{"TokenAuth": []}, {}]'}


class SchemaSecurityUnchangedTest(SimpleTestCase):
    def test_the_published_authentication_is_the_same(self):
        d = SchemaGenerator().get_schema(request=None, public=True)
        self.assertEqual(d["components"].get("securitySchemes"), SCHEMES)
        shapes = {json.dumps(op.get("security"), sort_keys=True) for ops in d["paths"].values() for op in ops.values()}
        self.assertEqual(shapes, SHAPES)
