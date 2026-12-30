
import base64
import hashlib
import logging
import ssl
import urllib.parse

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.utils.crypto import get_random_string
from knox.models import AuthToken
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from django.shortcuts import redirect

from api.views.auth import _set_auth_cookies
from profiles.email_identity import find_user, normalize_email
from settings.config import get_section, plain_section
from settings.sign_in import STATUS_CACHE_KEY
from suspicious.ca_file import ca_file

try:
    import jwt
    from jwt import PyJWKClient
    _PYJWT_AVAILABLE = True
except ImportError:
    _PYJWT_AVAILABLE = False

logger = logging.getLogger(__name__)
User = get_user_model()

_DISCOVERY_CACHE_KEY = "oidc:discovery"
_DISCOVERY_CACHE_TTL = 3600
_STATUS_CACHE_TTL = 30


# Guards

def oidc_config() -> dict:
    """The provider's settings of the moment; empty when they cannot be read."""
    try:
        return get_section("authentication.oidc")
    except Exception as exc:  # noqa: BLE001  # local sign-in does not depend on them
        logger.error("OIDC settings could not be read (%s)", type(exc).__name__)
        return {}


def _oidc_enabled(cfg: dict) -> bool:
    """True only when all three required settings are non-empty."""
    return all(cfg.get(key) for key in ("server_url", "client_id", "client_secret"))


def _ca(cfg: dict) -> str | None:
    return ca_file(cfg["ca_certificate"]) if cfg.get("ca_certificate") else None


def _frontend_error(code: str) -> str:
    """Build a redirect URL that LoginPage.tsx will interpret as an SSO error."""
    return _frontend_url(f"/login?sso_error={urllib.parse.quote(code)}")


def _frontend_url(path: str = "/") -> str:
    trusted = getattr(settings, "CSRF_TRUSTED_ORIGINS", [])
    base = trusted[0].rstrip("/") if trusted else ""
    return f"{base}{path}"


# OIDC Discovery

def _get_discovery(cfg: dict) -> dict:
    """
    Fetch and cache the provider's OpenID Connect discovery document, per provider and CA, for
    _DISCOVERY_CACHE_TTL seconds so we don't hit the IdP on every login request.
    """
    server_url = cfg["server_url"].rstrip("/")
    key = hashlib.sha256(f"{server_url}\n{cfg.get('ca_certificate') or ''}".encode()).hexdigest()
    cache_key = f"{_DISCOVERY_CACHE_KEY}:{key}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    url = f"{server_url}/.well-known/openid-configuration"

    try:
        resp = requests.get(url, timeout=5, verify=_ca(cfg) or True)
        resp.raise_for_status()
        doc = resp.json()
    except requests.RequestException as exc:
        logger.error("OIDC discovery fetch failed: %s", exc, exc_info=True)
        raise

    cache.set(cache_key, doc, _DISCOVERY_CACHE_TTL)
    return doc


# PKCE helpers

def _generate_pkce_pair() -> dict:
    """
    Generate a PKCE S256 code_verifier / code_challenge pair.
    The verifier is a 64-char random string; the challenge is its
    SHA-256 hash encoded as URL-safe base64 without padding.
    """
    code_verifier = get_random_string(64)
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("utf-8")
    return {"code_verifier": code_verifier, "code_challenge": code_challenge}


# Redirect URI

def _redirect_uri(request, cfg: dict) -> str:
    override = cfg.get("redirect_uri")
    if override:
        return override
    return request.build_absolute_uri("/api/oidc/callback/")


# GET /api/oidc/status/

class OIDCStatusView(APIView):
    """Whether the login page offers single sign-on. Cached briefly: anyone may ask."""
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = []  # cached, and a login page load must not use up what the sign-in itself may spend

    def get(self, request):
        enabled = cache.get(STATUS_CACHE_KEY)
        if enabled is None:
            try:  # the secret store is asked only once a provider is named
                plain = plain_section("authentication.oidc")
            except Exception:  # noqa: BLE001
                plain = {}
            enabled = bool(plain.get("server_url") and plain.get("client_id")) and _oidc_enabled(oidc_config())
            cache.set(STATUS_CACHE_KEY, enabled, _STATUS_CACHE_TTL)
        return Response({"enabled": enabled})


# GET /api/oidc/login/

class OIDCLoginView(APIView):
    """
    Step 1 of the OIDC flow.

    Generates state (CSRF token), nonce (replay protection), and a PKCE
    S256 pair. Stores all three in the session, then redirects the browser
    to the provider's authorization_endpoint.
    """
    permission_classes = [AllowAny]

    def get(self, request):
        cfg = oidc_config()
        if not _oidc_enabled(cfg):
            logger.warning("OIDC login attempted but SSO is not configured.")
            return redirect(_frontend_error("provider_unavailable"))

        try:
            discovery = _get_discovery(cfg)
        except Exception:
            return redirect(_frontend_error("provider_unavailable"))

        state = get_random_string(32)
        nonce = get_random_string(32)
        pkce  = _generate_pkce_pair()

        request.session["oidc_state"]         = state
        request.session["oidc_nonce"]         = nonce
        request.session["oidc_code_verifier"] = pkce["code_verifier"]
        request.session.save()

        scopes = cfg.get("scopes") or "openid email profile"

        params = {
            "response_type":         "code",
            "client_id":             cfg["client_id"],
            "redirect_uri":          _redirect_uri(request, cfg),
            "scope":                 scopes,
            "state":                 state,
            "nonce":                 nonce,
            "code_challenge":        pkce["code_challenge"],
            "code_challenge_method": "S256",
        }

        auth_url = (
            f"{discovery['authorization_endpoint']}?"
            f"{urllib.parse.urlencode(params)}"
        )
        return redirect(auth_url)


# GET /api/oidc/callback/

class OIDCCallbackView(APIView):
    """
    Step 2 of the OIDC flow.

    Validates state → exchanges code (with PKCE verifier) → validates
    id_token signature via JWKS → verifies nonce → gets-or-creates user
    → issues a Knox token and sets it as an httpOnly cookie, then redirects
    the SPA to /login?sso=1. The token never appears in the URL or in logs.
    """
    permission_classes = [AllowAny]

    def get(self, request):
        # ── Provider-side error ──────────────────────────────────────────
        if "error" in request.GET:
            error = request.GET.get("error", "unknown")
            logger.warning("OIDC provider returned error: %s", error)
            # codeql[py/url-redirection]: _frontend_url always prepends the
            # admin-configured CSRF_TRUSTED_ORIGINS[0] + a hardcoded "/login"
            # path: `error` only ever reaches the percent-encoded
            # `sso_error` query VALUE, never the scheme/host/path, so there's
            # no attacker-controlled redirect target here.
            return redirect(_frontend_error(error))

        code  = request.GET.get("code")
        state = request.GET.get("state")

        if not code or not state:
            return redirect(_frontend_error("missing_params"))

        # ── State verification (CSRF protection) ─────────────────────────
        session_state    = request.session.pop("oidc_state",         None)
        session_nonce    = request.session.pop("oidc_nonce",         None)
        code_verifier    = request.session.pop("oidc_code_verifier", None)

        if not session_state or state != session_state:
            logger.warning("OIDC state mismatch: possible CSRF attack")
            return redirect(_frontend_error("state_mismatch"))

        if not code_verifier:
            logger.warning("OIDC code_verifier missing from session")
            return redirect(_frontend_error("state_mismatch"))

        # ── Discovery ────────────────────────────────────────────────────
        cfg = oidc_config()
        if not _oidc_enabled(cfg):
            return redirect(_frontend_error("provider_unavailable"))
        try:
            discovery = _get_discovery(cfg)
        except Exception:
            return redirect(_frontend_error("provider_unavailable"))

        # ── Token exchange ───────────────────────────────────────────────
        try:
            token_resp = requests.post(
                discovery["token_endpoint"],
                data={
                    "grant_type":    "authorization_code",
                    "code":          code,
                    "redirect_uri":  _redirect_uri(request, cfg),
                    "client_id":     cfg["client_id"],
                    "code_verifier": code_verifier,
                },
                auth=(cfg["client_id"], cfg["client_secret"]),
                verify=_ca(cfg) or True,
                timeout=10,
            )
            token_resp.raise_for_status()
            token_data = token_resp.json()
        except requests.RequestException as exc:
            logger.error("OIDC token exchange failed: %s", exc, exc_info=True)
            return redirect(_frontend_error("token_exchange_failed"))

        id_token_raw = token_data.get("id_token")
        access_token = token_data.get("access_token")

        if not id_token_raw:
            logger.error("OIDC token response missing id_token")
            return redirect(_frontend_error("token_exchange_failed"))

        # ── ID token validation ───────────────────────────────────────────
        claims = _validate_id_token(id_token_raw, discovery, session_nonce, cfg)
        if claims is None:
            return redirect(_frontend_error("token_validation_failed"))

        # Userinfo (optional: claims may already have what we need)
        email = claims.get("email")
        if not email and access_token:
            try:
                userinfo_resp = requests.get(
                    discovery["userinfo_endpoint"],
                    headers={"Authorization": f"Bearer {access_token}"},
                    verify=_ca(cfg) or True,
                    timeout=10,
                )
                userinfo_resp.raise_for_status()
                userinfo = userinfo_resp.json()
                email = userinfo.get("email", "")
                claims.setdefault("given_name",  userinfo.get("given_name",  ""))
                claims.setdefault("family_name", userinfo.get("family_name", ""))
                claims.setdefault("preferred_username", userinfo.get("preferred_username", ""))
            except requests.RequestException as exc:
                logger.error("OIDC userinfo fetch failed: %s", exc, exc_info=True)
                return redirect(_frontend_error("userinfo_failed"))

        if not email:
            logger.error("OIDC: no email claim in id_token or userinfo")
            return redirect(_frontend_error("userinfo_failed"))

        # ── Get-or-create user ───────────────────────────────────────────
        try:
            user = _get_or_create_user(claims, email)
        except Exception as exc:
            logger.error("OIDC user resolution failed: %s", exc, exc_info=True)
            return redirect(_frontend_error("user_resolution_failed"))

        if not user.is_active:
            return redirect(_frontend_error("account_disabled"))

        # ── Issue Knox token ─────────────────────────────────────────────
        token_instance, knox_token = AuthToken.objects.create(user=user)
        (
            token_instance.expiry.isoformat() if token_instance.expiry else ""
        )

        logger.info(
            "OIDC login successful: user=%s email=%s",
            user.username, email,
        )

        ttl = settings.REST_KNOX.get("TOKEN_TTL")
        max_age = int(ttl.total_seconds()) if ttl else 36_000

        response = redirect(_frontend_url("/login?sso=1"))
        _set_auth_cookies(response, knox_token, max_age, secure=not settings.DEBUG)
        return response


# ID token validation

def _validate_id_token(
    id_token_raw: str,
    discovery: dict,
    session_nonce: str | None,
    cfg: dict,
) -> dict | None:
    """
    Validate the id_token and return its claims, or None on failure.

    With PyJWT[cryptography] installed (recommended):
      • Fetches the provider's JWKS
      • Verifies the signature algorithm matches the provider's advertised list
      • Validates aud (must match the client ID), iss, exp, nbf
      • Verifies the nonce claim

    Without PyJWT (fallback: not recommended for production):
      • Base64-decodes the payload without signature verification
      • Only verifies the nonce claim
    """
    if _PYJWT_AVAILABLE:
        return _validate_id_token_pyjwt(id_token_raw, discovery, session_nonce, cfg)

    if not settings.DEBUG:
        logger.error(
            "PyJWT not installed and DEBUG is off, refusing to validate "
            "OIDC id_token without signature verification. "
            "Install PyJWT[cryptography]."
        )
        return None

    logger.warning(
        "PyJWT not installed, falling back to unverified id_token decode. "
        "DEBUG is on so this is permitted, but install PyJWT[cryptography] "
        "for any non-development use."
    )
    return _validate_id_token_fallback(id_token_raw, session_nonce)


def _validate_id_token_pyjwt(
    id_token_raw: str,
    discovery: dict,
    session_nonce: str | None,
    cfg: dict,
) -> dict | None:
    """Full validation using PyJWT + JWKS."""
    try:
        ca = _ca(cfg)
        jwks_client = PyJWKClient(discovery["jwks_uri"],
                                  ssl_context=ssl.create_default_context(cafile=ca) if ca else None)
        signing_key = jwks_client.get_signing_key_from_jwt(id_token_raw)

        algorithms = discovery.get(
            "id_token_signing_alg_values_supported", ["RS256"]
        )

        claims = jwt.decode(
            id_token_raw,
            signing_key.key,
            algorithms=algorithms,
            audience=cfg["client_id"],
            issuer=discovery["issuer"],
            leeway=10,
        )
    except Exception as exc:
        logger.error("OIDC id_token validation failed: %s", exc, exc_info=True)
        return None

    if session_nonce and claims.get("nonce") != session_nonce:
        logger.warning("OIDC nonce mismatch")
        return None

    return claims


def _validate_id_token_fallback(
    id_token_raw: str,
    session_nonce: str | None,
) -> dict | None:
    """
    Fallback: decode payload without signature verification.
    Only verifies the nonce. Use only in development or when the IdP
    does not expose a JWKS endpoint.
    """
    try:
        payload_part = id_token_raw.split(".")[1]
        padded = payload_part + "=" * (-len(payload_part) % 4)
        import base64 as _base64
        import json as _json
        claims = _json.loads(_base64.urlsafe_b64decode(padded))
    except Exception as exc:
        logger.error("OIDC id_token decode failed: %s", exc, exc_info=True)
        return None

    if session_nonce and claims.get("nonce") != session_nonce:
        logger.warning("OIDC nonce mismatch (fallback validator)")
        return None

    return claims


# User resolution

def _get_or_create_user(claims: dict, email: str) -> "User":
    """
    Map OIDC claims to a local Django user.

    Lookup strategy:
      1. By email: most stable cross-provider identifier.
      2. Fall back to preferred_username or sub if email is absent
         (shouldn't happen after the email guard in the callback, but
         defensive programming is warranted here).

    Name fields are updated on every login so they stay in sync with the
    directory (e.g. after a legal name change).
    """
    email = normalize_email(email)

    username = (
        claims.get("preferred_username")
        or claims.get("sub")
        or email.split("@")[0]
        or "oidc_user"
    )[:150]

    first_name = (
        claims.get("given_name")
        or (claims.get("name", "").split() or [""])[0]
    )[:150]

    last_name  = (claims.get("family_name") or "")[:150]

    # One lookup for SSO and for the mail feeder, through the domain aliases (profiles.email_identity). A person who already has
    # an account under another address of theirs, or two accounts for one address, no longer stops the login.
    user, created = find_user(email), False
    if user is None:
        user, created = User.objects.get_or_create(
            email=email,
            defaults={
                "username":   username,
                "first_name": first_name,
                "last_name":  last_name,
            },
        )

    if not created:
        update_fields = []
        if first_name and user.first_name != first_name:
            user.first_name = first_name
            update_fields.append("first_name")
        if last_name and user.last_name != last_name:
            user.last_name = last_name
            update_fields.append("last_name")
        if update_fields:
            user.save(update_fields=update_fields)

    logger.info(
        "OIDC user resolved: username=%s email=%s created=%s",
        user.username, email, created,
    )
    return user