"""A feeder configured by the backend uploads through signed links and holds no storage key."""
import pathlib
from unittest import mock

import pytest
import requests

from classes.services import backend_storage as bs
from classes.services import config_service

SID = "rita-submission-261227"


def response(status=200, body=None):
    res = mock.Mock(status_code=status)
    res.json.return_value = body or {}
    res.content = b"png"
    res.raise_for_status.side_effect = requests.HTTPError(str(status)) if status >= 400 else None
    return res


@pytest.fixture
def submission(tmp_path):
    base = tmp_path / SID
    (base / "261227-ab" / "attachments").mkdir(parents=True)
    (base / "rita-submission.eml").write_bytes(b"wrapper")
    (base / "261227-ab" / "ref.eml").write_bytes(b"inner")
    (base / "261227-ab" / "attachments" / "empty.txt").write_bytes(b"")
    return base


def service(answers):
    """A BackendStorage whose session answers from ``answers`` and records every call."""
    store = bs.BackendStorage("http://suspicious:9020/", "tok")
    calls = []

    def request(method, url, **kw):
        data = kw.get("data")
        calls.append((method, url, kw.get("json"), data.read() if hasattr(data, "read") else data,
                      kw.get("headers") or {}))
        for fragment, answer in answers.items():
            if fragment in url:
                return answer
        return response()

    store.session.request = request
    return store, calls


def links(files):
    return response(body={"links": {f: f"http://rustfs:9000/b/{f}?sig" for f in files}})


FILES = ["261227-ab/attachments/empty.txt", "261227-ab/ref.eml", "rita-submission.eml"]


def test_links_then_uploads_then_commit(submission):
    store, calls = service({"upload-links": links(FILES)})
    store.store(submission, SID, "rita@corp.example", "note")
    assert [c[0] for c in calls] == ["POST", "PUT", "PUT", "PUT", "POST"]
    base = f"http://suspicious:9020/api/feeder/submissions/{SID}/"
    assert calls[0][1:3] == (base + "upload-links/", {"files": FILES, "bytes": 12})
    assert calls[-1][1:3] == (base + "commit/", {"files": FILES, "reported_by": "rita@corp.example",
                                                 "reporter_note": "note"})
    assert [c[3] for c in calls[1:4]] == [b"", b"inner", b"wrapper"]  # an empty file is sent with no chunking
    assert calls[0][4] == {"Authorization": "Token tok"}
    assert all("Authorization" not in c[4] for c in calls[1:4])  # the token never goes to the store


def test_the_session_takes_nothing_from_the_environment():
    assert bs.BackendStorage("http://x", "t").session.trust_env is False


@pytest.mark.parametrize("code", ["too_many", "too_large"])
def test_a_refusal_for_size_is_final(submission, code):
    store, _ = service({"upload-links": response(400, {"code": code})})
    with pytest.raises(bs.Refused):
        store.store(submission, SID, "r", "")


@pytest.mark.parametrize("answers", [
    {"upload-links": response(409, {"code": "committed"})},
    {"upload-links": response(503)},
    {"upload-links": links(FILES), "rustfs": response(403)},
    {"upload-links": links(FILES), "commit": response(400, {"code": "missing"})},
])
def test_any_other_failure_raises_so_the_mail_stays_unread(submission, answers):
    store, calls = service(answers)
    with pytest.raises(requests.HTTPError):
        store.store(submission, SID, "r", "")
    assert not any("commit" in c[1] for c in calls) or "commit" in answers


def test_images_and_health_come_from_one_answer():
    answer = response(body={"ok": True, "images": {"company": "http://rustfs:9000/m/c?sig"}})
    store, calls = service({"feeder/storage": answer})
    store.probe()
    assert store.read_bytes("any", "branding/company.png") == b"png"
    assert store.read_bytes("any", "branding/other.png") is None
    store, _ = service({"feeder/storage": response(body={"ok": False, "images": {}})})
    with pytest.raises(RuntimeError):
        store.probe()
    store, _ = service({"feeder/storage": response(500)})
    assert store.read_bytes("any", "branding/company.png") is None  # never raises


def test_an_image_never_uploaded_is_no_image():
    store, _ = service({"feeder/storage": response(body={"ok": True, "images": {"company": "http://rustfs/c"}}),
                        "rustfs": response(404)})
    assert store.read_bytes("any", "branding/company.png") is None


def test_the_backends_configuration_means_links_and_drops_local_keys():
    merged = config_service._api_to_feeder_json({"storage": {"s3": {"endpoint": "rustfs:9000"}}})
    assert (merged["s3"]["via_backend"], merged["s3"]["access_key"], merged["s3"]["secret_key"]) == (True, "", "")


def test_a_runtime_configured_by_the_backend_builds_no_storage_client(monkeypatch):
    import main

    monkeypatch.setenv("BACKEND_URL", "http://suspicious:9020")
    monkeypatch.setenv("FEEDER_API_TOKEN", "tok")
    config = mock.Mock()
    config.minio.via_backend = True
    with mock.patch.object(main.classes.services.minio_service, "MinioService") as direct, \
            mock.patch.object(main.classes.services.acknowledge_bad_mail_service, "AcknowledgeBadMailService"), \
            mock.patch.object(main.Runtime, "apply", lambda self, c: self._services(c)):
        runtime = main.Runtime(config)
    direct.assert_not_called()
    assert isinstance(runtime.sink, bs.BackendStorage) and runtime.minio_service is runtime.sink


def test_a_refused_submission_is_answered_once_and_marked_read(submission):
    import main

    mail = mock.Mock(submission_dir=str(submission), reported_by="r", reporter_note="")
    mail.original_mail = mock.Mock(id=b"1", attachments=[], raw_eml_bytes=b"")
    mailbox, ack, sink = mock.Mock(), mock.Mock(), mock.Mock()
    mailbox.config.name = "box"
    mailbox.fetch_unseen_emails_and_process.return_value = [mail]
    sink.store.side_effect = bs.Refused("too_large")
    with mock.patch.object(main, "partition_submissions", return_value=([str(submission)], [])), \
            mock.patch.object(main.classes.services.caps, "check_caps"):
        main.process_emails_from_mailboxes(mock.Mock(), ack, [mailbox], sink, sink=sink)
    ack.send_bad_mail_ack.assert_called_once_with(mail)
    mailbox.mark_emails_as_seen.assert_called_once_with(email_ids=[b"1"])


def test_a_failed_upload_names_no_link(submission):
    store, _ = service({"upload-links": links(FILES), "rustfs": response(403)})
    with pytest.raises(requests.HTTPError) as error:
        store.store(submission, SID, "r", "")
    assert "sig" not in str(error.value) and "rustfs" not in str(error.value)


def test_the_backend_is_checked_against_the_configured_ca(monkeypatch, submission):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/ca/internal.pem")
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    store = bs.BackendStorage("https://suspicious", "tok")
    seen = []

    def request(method, url, **kw):
        seen.append((method, kw["verify"]))
        return links(FILES) if "upload-links" in url else response()

    store.session.request = request
    store.store(submission, SID, "r", "")
    assert [v for m, v in seen if m == "POST"] == ["/ca/internal.pem"] * 2
    assert [v for m, v in seen if m == "PUT"] == [True] * 3  # the store may have a public certificate


def test_the_links_request_says_how_much_is_coming(submission):
    store, calls = service({"upload-links": links(FILES)})
    store.store(submission, SID, "r", "")
    assert calls[0][2] == {"files": FILES, "bytes": 12}
