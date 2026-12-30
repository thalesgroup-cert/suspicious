"""The certificate files a config.json names are put into it before the backend imports it."""
import io
import json

import inline_certificates

CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
KEY = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"


def run(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    inline_certificates.main()
    return out.getvalue()


def box(monkeypatch, **conf):
    config = {"mail-connectors": {"imaps": {"a": conf}}}
    return json.loads(run(monkeypatch, json.dumps(config)))["mail-connectors"]["imaps"]["a"]


def test_the_files_are_read(monkeypatch, tmp_path):
    for name, text in (("ca.pem", CERT), ("cert.pem", CERT), ("key.pem", KEY)):
        (tmp_path / name).write_text(text)
    got = box(monkeypatch, rootcafile=str(tmp_path / "ca.pem"), certfile=str(tmp_path / "cert.pem"),
              keyfile=str(tmp_path / "key.pem"))
    assert (got["rootca_pem"], got["client_cert_pem"], got["client_key_pem"]) == (CERT, CERT, KEY)


def test_a_file_holding_certificate_and_key_is_split(monkeypatch, tmp_path):
    (tmp_path / "both.pem").write_text(KEY + CERT)
    got = box(monkeypatch, certfile=str(tmp_path / "both.pem"))
    assert (got["client_cert_pem"], got["client_key_pem"]) == (CERT, KEY)


def test_a_file_that_is_not_there_is_left_named(monkeypatch, tmp_path):
    got = box(monkeypatch, rootcafile=str(tmp_path / "nope.pem"))
    assert got == {"rootcafile": str(tmp_path / "nope.pem")}


def test_what_is_not_the_expected_json_is_passed_on(monkeypatch):
    for text in ("{broken", '{"mail-connectors": []}', ""):
        assert run(monkeypatch, text) == text
