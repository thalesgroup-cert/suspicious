"""The only part that talks to Suspicious: GET requests, to one address, with one key."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

LOCAL = {"localhost", "127.0.0.1", "::1"}
MAX_ANSWER = 20 * 1024 * 1024
TIMEOUT = 30


class ApiError(Exception):
    """One line for the user. It never holds the key or anything the server answered."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, url: str, key: str, ca_bundle: str | None = None):
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            raise ApiError("SUSPICIOUS_URL is not an address.") from None
        if not (parts.hostname and (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL))):
            raise ApiError("SUSPICIOUS_URL must be an https address (http is accepted for localhost only).")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ApiError("SUSPICIOUS_URL must be a plain address: no user, password, query or fragment.")
        if not re.fullmatch(r"[!-~]+", key):
            raise ApiError("SUSPICIOUS_API_KEY is missing or is not an API key.")
        self.base = url.rstrip("/") + "/api/"
        self._key = key
        try:
            self.context = ssl.create_default_context(cafile=ca_bundle or None)
        except (OSError, ssl.SSLError):
            raise ApiError("SUSPICIOUS_CA_BUNDLE could not be read as a certificate file.") from None
        handlers = [_NoRedirect(), urllib.request.HTTPSHandler(context=self.context)]
        if parts.scheme == "http":
            handlers.append(urllib.request.ProxyHandler({}))  # plain http stays on this machine
        self._opener = urllib.request.build_opener(*handlers)

    def get(self, path: str, **params) -> dict:
        query = "?" + urllib.parse.urlencode(params) if params else ""
        request = urllib.request.Request(  # noqa: S310  # scheme checked in __init__
            self.base + path + query,
            headers={"Authorization": f"Token {self._key}", "Accept": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT) as response:
                body = response.read(MAX_ANSWER + 1)
        except urllib.error.HTTPError as error:
            raise ApiError(_refusal(error.code)) from None
        except (OSError, http.client.HTTPException, ValueError) as error:
            reason = getattr(error, "reason", error)
            raise ApiError(f"Suspicious could not be reached ({type(reason).__name__}).") from None
        if len(body) > MAX_ANSWER:
            raise ApiError("Suspicious sent an answer that is too large.")
        try:
            answer = json.loads(body)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise ApiError("Suspicious sent an answer that is not the expected JSON; check SUSPICIOUS_URL.")
        return answer

    def check_read_only(self) -> None:
        if self.get("auth/me/").get("read_only_key") is not True:
            raise ApiError('This key can write. Create an API key with "Read only" ticked and use that one.')


def _refusal(status: int) -> str:
    if status == 401:
        return "Suspicious refused the API key (wrong or expired)."
    if status == 403:
        return "The account of this key may not see this."
    if status == 404:
        return "Not found."
    if 300 <= status < 400:
        return "Suspicious answered with a redirect, which is not followed; check SUSPICIOUS_URL."
    return f"Suspicious answered HTTP {status}."
