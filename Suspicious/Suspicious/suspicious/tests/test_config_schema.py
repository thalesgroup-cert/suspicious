"""Tests for the settings.json schema validator (M8)."""

import unittest

from suspicious.config_schema import (
    ConfigValidationError,
    SuspiciousConfig,
    validate_config,
)


def _minimal_valid() -> dict:
    return {
        "app": {
            "secret_key": (
                "k" * 64
            ),
        },
        "database": {
            "name": "db_suspicious",
            "user": "suspicious",
            "password": "secret",
        },
    }


class ValidateConfigTests(unittest.TestCase):
    def test_minimal_valid_config_passes(self):
        cfg = validate_config(_minimal_valid())
        self.assertEqual(cfg["app"]["secret_key"], "k" * 64)
        self.assertEqual(cfg["database"]["name"], "db_suspicious")
        self.assertEqual(cfg["redis"]["cache_host"], "redis_cache")
        self.assertEqual(cfg["observability"]["opentelemetry"]["enabled"], False)

    def test_missing_secret_key_rejected(self):
        raw = _minimal_valid()
        del raw["app"]["secret_key"]
        with self.assertRaises(ConfigValidationError) as ctx:
            validate_config(raw)
        self.assertIn("app.secret_key", str(ctx.exception))

    def test_missing_database_password_rejected(self):
        raw = _minimal_valid()
        del raw["database"]["password"]
        with self.assertRaises(ConfigValidationError) as ctx:
            validate_config(raw)
        self.assertIn("database.password", str(ctx.exception))

    def test_short_secret_key_rejected(self):
        raw = _minimal_valid()
        raw["app"]["secret_key"] = "short"
        with self.assertRaises(ConfigValidationError):
            validate_config(raw)

    def test_placeholder_secret_key_rejected(self):
        raw = _minimal_valid()
        raw["app"]["secret_key"] = "changeme1234567890"
        with self.assertRaises(ConfigValidationError) as ctx:
            validate_config(raw)
        self.assertIn("placeholder", str(ctx.exception).lower())

    def test_unknown_keys_are_allowed(self):
        raw = _minimal_valid()
        raw["app"]["future_field"] = "tolerated"
        raw["unknown_section"] = {"foo": "bar"}
        cfg = validate_config(raw)
        self.assertEqual(cfg["app"]["future_field"], "tolerated")
        self.assertEqual(cfg["unknown_section"]["foo"], "bar")

    def test_replica_block_optional(self):
        raw = _minimal_valid()
        raw["database"]["replica"] = {"host": "db_replica"}
        cfg = validate_config(raw)
        self.assertEqual(cfg["database"]["replica"]["host"], "db_replica")

    def test_typed_access_via_pydantic_model(self):
        cfg = SuspiciousConfig.model_validate(_minimal_valid())
        self.assertEqual(cfg.database.host, "localhost")
        self.assertFalse(cfg.app.debug)


class SecureRedirectExemptTests(unittest.TestCase):
    def _app(self, **extra):
        raw = _minimal_valid()
        raw["app"].update(extra)
        return raw

    def test_default_is_empty(self):
        self.assertEqual(validate_config(_minimal_valid())["app"]["secure_redirect_exempt"], [])

    def test_patterns_are_accepted(self):
        cfg = validate_config(self._app(secure_redirect_exempt=[r"^api/config/", r"^health$"]))
        self.assertEqual(cfg["app"]["secure_redirect_exempt"], [r"^api/config/", r"^health$"])

    def test_an_invalid_regex_is_rejected_with_its_position(self):
        with self.assertRaises(ConfigValidationError) as ctx:
            validate_config(self._app(secure_redirect_exempt=[r"^ok/", r"(unclosed"]))
        message = str(ctx.exception)
        self.assertIn("app.secure_redirect_exempt", message)
        self.assertIn("(unclosed", message)

    def test_a_string_instead_of_a_list_is_rejected(self):
        with self.assertRaises(ConfigValidationError):
            validate_config(self._app(secure_redirect_exempt="^api/config/"))

