"""Storage for a feeder configured by the backend: signed links instead of a storage key.

The same calls as ``PrefixSink`` (``store``) and the parts of ``MinioService`` the loop uses (``connect``, ``probe``,
``read_bytes``). No error raised here carries a signed link: they are logged.
"""
import logging
import os
import pathlib
import typing

import requests

import classes.models.submission_contract as sc

logger = logging.getLogger("email-feeder.minio")

_BACKEND_TIMEOUT = (5, 60)  # the commit lists and writes in the store
_UPLOAD_TIMEOUT = (10, 300)
_IMAGE_TIMEOUT = (3, 5)  # a reply must not wait on a store that hangs
_FINAL = ("too_many", "too_large")


class Refused(Exception):
    """The backend will never take this submission: it is over a limit."""


def _check(response) -> None:
    if response.status_code >= 300:
        raise requests.HTTPError(f"HTTP {response.status_code}")


class BackendStorage:
    def __init__(self, backend_url: str, token: str):
        self._base = backend_url.rstrip("/") + "/api/feeder/"
        self._auth = {"Authorization": f"Token {token}"}
        self.session = requests.Session()
        self.session.trust_env = False  # no proxy from the environment between the feeder and the store
        self._verify = os.environ.get("SSL_CERT_FILE") or True  # the store's certificate
        # the backend is checked as the submit calls check it, which also read REQUESTS_CA_BUNDLE
        self._backend_verify = os.environ.get("REQUESTS_CA_BUNDLE") or self._verify

    def connect(self) -> None:
        """Nothing to open: every call is a request."""

    def _backend(self, method: str, path: str, **kwargs):
        response = self.session.request(method, self._base + path, headers=self._auth, verify=self._backend_verify,
                                        timeout=_BACKEND_TIMEOUT, allow_redirects=False, **kwargs)
        if response.status_code == 400:
            try:
                code = response.json().get("code")
            except (ValueError, AttributeError):
                code = None
            if code in _FINAL:
                raise Refused(code)
        _check(response)
        return response.json()

    def _put(self, link: str, path: pathlib.Path) -> None:
        with open(path, "rb") as handle:
            # an empty file object would be sent chunked, which S3 refuses
            data: typing.Any = handle if path.stat().st_size else b""
            try:
                response = self.session.request("PUT", link, data=data, verify=self._verify,
                                                timeout=_UPLOAD_TIMEOUT, allow_redirects=False)
            except requests.RequestException as exc:
                raise requests.HTTPError(f"upload failed ({type(exc).__name__})") from None
        _check(response)

    def store(self, submission_dir: pathlib.Path, submission_id: str,
              reported_by: str, reporter_note: str = "") -> None:
        files = {p.relative_to(submission_dir).as_posix(): p for p in submission_dir.rglob("*") if p.is_file()}
        files.pop(sc.STATUS_OBJECT_NAME, None)
        names = sorted(files)
        path = f"submissions/{submission_id}/"
        links = self._backend("POST", path + "upload-links/", json={
            "files": names, "bytes": sum(files[name].stat().st_size for name in names)})["links"]
        for name in names:
            self._put(links[name], files[name])
        self._backend("POST", path + "commit/", json={
            "files": names, "reported_by": reported_by, "reporter_note": reporter_note})
        logger.info("Stored submission %s (%d file(s))", submission_id, len(names))

    def probe(self) -> None:
        """Raises when the backend or its store does not answer (the health check)."""
        if not self._backend("GET", "storage/").get("ok"):
            raise RuntimeError("the backend cannot reach the object store")

    def read_bytes(self, bucket_name: str, object_name: str) -> bytes | None:
        """A mail image, or None. ``bucket_name`` is the backend's business. Never raises."""
        slot = pathlib.PurePosixPath(object_name).stem
        try:
            link = self._backend("GET", "storage/")["images"].get(slot)
            if not link:
                return None
            response = self.session.request("GET", link, verify=self._verify, timeout=_IMAGE_TIMEOUT,
                                            allow_redirects=False)
            if response.status_code == 404:  # nobody uploaded this image
                return None
            _check(response)
            return response.content
        except Exception as exc:  # noqa: BLE001  # a mail goes out without its image
            logger.warning("Could not read the mail image '%s': %s", slot, type(exc).__name__)
            return None
