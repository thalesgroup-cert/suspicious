"""The feeder's configuration comes from the backend and changes without a restart."""
import json
import logging
import pathlib
import tempfile
from unittest import mock

import pytest

import classes.services.config_service as cs
import classes.services.mail_client_service as mail_client
import main
from classes.models.configs.internals.imap import IMAPConfig
from classes.services import acknowledge_bad_mail_service as ack

LOG = logging.getLogger("t")


def box(host="imap.corp.example", password="p", enable=True, **over):
    return {"enable": enable, "host": host, "port": 993, "login": "u@corp.example", "password": password,
            "mailbox_to_monitor": "INBOX", "rootca_pem": None, "client_cert_pem": None, "client_key_pem": None, **over}


def answer(imaps=None, interval=10, smtp="smtp.corp.example"):
    return {"storage": {"s3": {"endpoint": "rustfs:9000", "access_key": "AK", "secret_key": "SK"}},
            "email": {"smtp": {"server": smtp}},
            "mail-connectors": {"imap": {}, "imaps": imaps or {}},
            "timer-inbox-emails": interval, "imap-idle": False,
            "caps": {"max_attachment_bytes": 5, "max_attachments": 2, "max_total_bytes": 9}}


def config(**kw):
    return cs.classes.models.configs.main_config.MainConfig.from_json(cs._api_to_feeder_json(answer(**kw)))


def test_everything_comes_from_the_answer():
    mc = config(imaps={"phishing": box()}, interval=42)
    phishing = mc.mail_connectors.imaps["phishing"]
    assert (phishing.name, phishing.use_ssl) == ("phishing", True)
    assert (mc.timer_inbox_emails, mc.imap_idle, mc.caps.max_attachments) == (42, False, 2)
    assert str(mc.working_path) == "/app/case"


def test_a_cache_that_cannot_be_written_does_not_lose_the_answer():
    response = mock.Mock(**{"json.return_value": answer()})
    with mock.patch.object(cs.requests, "get", return_value=response):
        mc = cs.load_config_from_api("http://b", "t", pathlib.Path("/nonexistent/cache.json"), retries=1)
    assert mc.minio.endpoint == "rustfs:9000"


@pytest.mark.parametrize("pem", [("CA-PEM", None, None), (None, "CERT-PEM", "KEY-PEM")])
def test_certificates_from_the_page_are_used_and_leave_no_file(pem):
    ca, cert, key = pem
    conf = IMAPConfig(**box(rootca_pem=ca, client_cert_pem=cert, client_key_pem=key), use_ssl=True)
    seen = []
    context = mock.Mock()
    context.load_cert_chain.side_effect = lambda path, keyfile=None: seen.append((path, pathlib.Path(path).read_text()))
    with mock.patch.object(mail_client.ssl, "create_default_context", return_value=context) as made, \
            mock.patch.object(mail_client.imaplib, "IMAP4_SSL"):
        mail_client.MailClient(conf, LOG).login()
    assert made.call_args.kwargs["cadata"] == ca
    if cert:
        path, text = seen[0]
        assert "CERT-PEM" in text and "KEY-PEM" in text and not pathlib.Path(path).exists()
    else:
        assert not seen


class FakeMailbox:
    fail: set = set()

    def __init__(self, config, logger, tmp_path):
        self.config = config
        self.logged_out = False

    def login(self):
        if self.config.host in self.fail:
            raise OSError("down")

    def logout(self):
        self.logged_out = True


@pytest.fixture
def runtime(monkeypatch):
    FakeMailbox.fail = set()
    monkeypatch.setattr(main.classes.services.mailbox_service, "Mailbox", FakeMailbox)
    monkeypatch.setenv("BACKEND_URL", "http://b")
    monkeypatch.setenv("FEEDER_API_TOKEN", "t")
    monkeypatch.setattr(main.classes.services.backend_storage, "BackendStorage", mock.Mock())
    monkeypatch.setattr(main.classes.services.minio_service, "MinioService", mock.Mock())
    return main.Runtime(config(imaps={"a": box("a.example"), "b": box("b.example")}))


def hosts(runtime):
    return sorted(m.config.host for m in runtime.mailboxes)


def test_a_changed_answer_adds_removes_and_replaces_mailboxes(runtime):
    old = {m.config.host: m for m in runtime.mailboxes}
    runtime.apply(config(imaps={"a": box("a.example", password="new"), "c": box("c.example")}))
    assert hosts(runtime) == ["a.example", "c.example"]
    assert old["a.example"].logged_out and old["b.example"].logged_out


def test_a_mailbox_that_failed_is_named_and_retried(runtime):
    FakeMailbox.fail = {"c.example"}
    wanted = config(imaps={"a": box("a.example"), "c": box("c.example")})
    runtime.apply(wanted)
    assert hosts(runtime) == ["a.example"] and runtime.errors == {"c": "OSError"}
    FakeMailbox.fail = set()
    runtime.apply(wanted)
    assert hosts(runtime) == ["a.example", "c.example"] and runtime.errors == {}


def test_a_failed_refetch_keeps_the_mailboxes(runtime):
    assert runtime.refresh(mock.Mock(side_effect=RuntimeError("backend down"))) is False
    assert hosts(runtime) == ["a.example", "b.example"]


def test_no_mailbox_at_all_is_not_an_error(runtime):
    runtime.apply(config())
    assert runtime.mailboxes == []


def test_a_long_interval_still_picks_up_a_change_within_a_minute(monkeypatch):
    slept = []
    monkeypatch.setattr(main.time, "sleep", slept.append)
    refreshed = iter([False, True])
    main._wait_for_next_cycle(config(interval=3600), [], 3600, LOG, refresh=lambda: next(refreshed))
    assert slept == [60, 60]


def test_without_an_smtp_server_no_reply_is_sent_and_it_says_so_once(caplog):
    service = ack.AcknowledgeBadMailService(config(smtp="").mail, LOG)
    mail = mock.Mock()
    mail.original_mail.from_address = "a.user@corp.example"
    with mock.patch.object(ack.classes.services.send_mail_service, "SendMailService") as smtp, \
            caplog.at_level(logging.WARNING):
        service.send_bad_mail_ack(mail)
        service.send_bad_mail_ack(mail)
    smtp.assert_not_called()
    assert caplog.text.count("No SMTP server") == 1


def test_the_loop_waits_instead_of_exiting_when_nothing_is_configured(monkeypatch):
    monkeypatch.setenv("BACKEND_URL", "http://b")
    monkeypatch.setenv("FEEDER_API_TOKEN", "t")
    monkeypatch.setattr(main, "_start_health_server", lambda: None)
    monkeypatch.setattr(main.classes.services.backend_storage, "BackendStorage", mock.Mock())
    monkeypatch.setattr(main.pathlib.Path, "mkdir", lambda *a, **k: None)
    answers = mock.Mock(side_effect=[RuntimeError("not registered yet"), config()])
    monkeypatch.setattr(main.classes.services.config_service, "load_config_from_api", answers)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(main, "_wait_for_next_cycle", mock.Mock(side_effect=KeyboardInterrupt))
    assert main.main() == 0
    assert answers.call_count == 2


def test_with_neither_a_token_nor_a_file_it_waits(monkeypatch, caplog):
    monkeypatch.delenv("BACKEND_URL", raising=False)
    monkeypatch.delenv("FEEDER_API_TOKEN", raising=False)
    monkeypatch.setattr(main, "_start_health_server", lambda: None)
    monkeypatch.setattr(main.classes.services.config_service, "load_config",
                        mock.Mock(side_effect=FileNotFoundError()))
    monkeypatch.setattr(main.time, "sleep", mock.Mock(side_effect=KeyboardInterrupt))
    assert main.main() == 0


def local_file(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "mail-connectors": {"imap": {}, "imaps": {"from-file": box("file.example")}},
        "working-path": "/srv/case", "timer-inbox-emails": 77,
        "s3": {"endpoint": "stale:9000", "access_key": "x", "secret_key": "y"}}))
    return path


def fetched(tmp_path, api, local):
    with mock.patch.object(cs.requests, "get", return_value=mock.Mock(**{"json.return_value": api})):
        return cs.load_config_from_api("http://b", "t", tmp_path / "cache.json", retries=1, local_path=local)


def test_the_file_keeps_its_mailboxes_while_the_page_has_none_configured(tmp_path):
    api = {k: v for k, v in answer().items() if k in ("storage", "email")}
    mc = fetched(tmp_path, api, local_file(tmp_path))
    assert list(mc.mail_connectors.imaps) == ["from-file"]
    assert (mc.timer_inbox_emails, str(mc.working_path), mc.minio.endpoint) == (77, "/srv/case", "rustfs:9000")


def test_the_page_wins_over_the_file_once_configured(tmp_path):
    mc = fetched(tmp_path, answer(imaps={"page": box()}), local_file(tmp_path))
    assert list(mc.mail_connectors.imaps) == ["page"]
    assert (mc.timer_inbox_emails, str(mc.working_path)) == (10, "/srv/case")


def test_no_local_file_is_not_an_error(tmp_path):
    api = {k: v for k, v in answer().items() if k in ("storage", "email")}
    mc = fetched(tmp_path, api, tmp_path / "config.json")
    assert not mc.mail_connectors.imaps and not mc.mail_connectors.imap


def test_a_broken_local_file_keeps_the_last_good_configuration(tmp_path):
    api = {k: v for k, v in answer().items() if k in ("storage", "email")}
    path = local_file(tmp_path)
    fetched(tmp_path, api, path)
    path.write_text("{broken")
    assert list(fetched(tmp_path, api, path).mail_connectors.imaps) == ["from-file"]


def test_a_broken_local_file_does_not_matter_once_the_page_is_used(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{broken")
    assert list(fetched(tmp_path, answer(imaps={"page": box()}), path).mail_connectors.imaps) == ["page"]


def test_a_mailbox_that_stops_answering_is_logged_in_again(runtime):
    old = {m.config.host: m for m in runtime.mailboxes}
    main._mailbox_failed("a", "MailboxOperationError")
    assert runtime.refresh(lambda: runtime.config) is True  # the loop reads it without waiting out the interval
    assert hosts(runtime) == ["a.example", "b.example"]
    new = {m.config.host: m for m in runtime.mailboxes}
    assert old["a.example"].logged_out and new["a.example"] is not old["a.example"]
    assert new["b.example"] is old["b.example"]


def test_in_file_mode_a_mailbox_unreachable_at_start_is_retried(monkeypatch, runtime):
    FakeMailbox.fail = {"a.example"}
    monkeypatch.delenv("BACKEND_URL", raising=False)
    monkeypatch.delenv("FEEDER_API_TOKEN", raising=False)
    monkeypatch.setattr(main, "_start_health_server", lambda: None)
    monkeypatch.setattr(main.pathlib.Path, "mkdir", lambda *a, **k: None)
    from_file = config(imaps={"a": box("a.example")})
    from_file.minio.via_backend = False  # a config.json: storage keys of its own, no backend
    load = mock.Mock(return_value=from_file)
    monkeypatch.setattr(main.classes.services.config_service, "load_config", load)
    monkeypatch.setattr(main, "process_emails_from_mailboxes", mock.Mock())
    monkeypatch.setattr(main, "_probe_minio_if_due", lambda s: None)
    started = []

    def wait(config, mailboxes, interval, logger, refresh=None):
        FakeMailbox.fail = set()
        started.append(refresh())
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "_wait_for_next_cycle", wait)
    assert main.main() == 0
    assert started == [True]
    assert load.call_count == 1  # the file is read again on SIGHUP only
