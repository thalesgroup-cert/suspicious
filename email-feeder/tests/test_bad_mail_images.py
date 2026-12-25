"""The reply to a submission without a mail carries its images as attachments."""
import base64
import email
import logging
from unittest import mock

from classes.models.configs.internals.mail import MailConfig
from classes.services import acknowledge_bad_mail_service as ack
from classes.services.inline_images import inline_images
from classes.services.minio_service import MinioService
from classes.services.send_mail_service import SendMailService

PNG = base64.b64encode(b"\x89PNG-one").decode()
URI = "data:image/png;base64," + PNG


def _service(images):
    config = MailConfig.model_construct(
        tls=False, username="feeder@suspicious.example", server="s", password="p", port=25, group="CERT",
        company_name="c", company_url="u", suspicious_web="w", socials={}, glossary="g", inquiry="i",
        inquiry_text="t")
    return ack.AcknowledgeBadMailService(config, logging.getLogger("t"),
                                         image_loader=lambda slot: images.get(slot, ""))


def _html(images):
    return _service(images).get_html("s", "feeder@suspicious.example", "r@x.example", "R")


def test_uploaded_images_are_in_the_reply():
    other = "data:image/png;base64," + base64.b64encode(b"\x89PNG-two").decode()
    html = _html({"company": URI, "suspicious": other})
    assert URI in html and other in html


def test_without_an_upload_only_the_shipped_logo_is_shown():
    html = _html({})
    assert html.count("data:image/png;base64,") == 1
    assert 'width="600"' not in html.split("data:image/png;base64,")[1].split(">")[0]


def test_the_sent_mail_attaches_each_image_once():
    service = SendMailService(host="h", port=25, login="l", password="p")
    service._SendMailService__server = server = mock.Mock()
    service.publish_email("s", "feeder@suspicious.example", "r@x.example",
                          f'<img src="{URI}"><img src="{URI}">')
    msg = email.message_from_string(server.sendmail.call_args.args[2])
    assert msg.get_content_type() == "multipart/related"
    assert [p.get_content_type() for p in msg.get_payload()] == ["text/html", "image/png"]
    assert inline_images("<p>x</p>") == ("<p>x</p>", [])


def test_the_loader_reads_the_bucket_and_gives_nothing_when_it_cannot():
    store = mock.Mock()
    store.read_bytes.return_value = b"\x89PNG-one"
    assert ack.image_loader(store, "media")("company") == URI
    store.read_bytes.assert_called_once_with("media", "branding/company.png")
    store.read_bytes.return_value = None
    assert ack.image_loader(store, "media")("company") == ""


def test_read_bytes_never_raises():
    service = MinioService(mock.Mock())
    assert service.read_bytes("media", "x") is None  # not connected
    client = mock.Mock()
    client.get_object.side_effect = OSError("down")
    service._MinioService__image_client = client
    assert service.read_bytes("media", "x") is None


def test_an_image_read_gives_up_fast_so_a_hanging_store_does_not_hold_mails():
    config = mock.Mock(endpoint="rustfs:9000", access_key="a", secret_key="s", secure=False)
    service = MinioService(config)
    service.connect()
    pool = service._MinioService__image_client._http.connection_pool_kw
    assert pool["timeout"].connect_timeout <= 3 and pool["timeout"].read_timeout <= 5
    assert pool["retries"].total is False and pool["cert_reqs"] == "CERT_REQUIRED"


def test_a_missing_bucket_is_logged_and_a_missing_image_is_not(caplog):
    service = MinioService(mock.Mock())
    client = mock.Mock()
    service._MinioService__image_client = client
    for code, logged in (("NoSuchKey", False), ("NoSuchBucket", True)):
        error = OSError("no")
        error.code = code
        client.get_object.side_effect = error
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="email-feeder.minio"):
            assert service.read_bytes("media", "x") is None
        assert bool(caplog.records) is logged


def test_logos_left_in_the_local_config_are_named_at_start(caplog):
    with caplog.at_level(logging.WARNING, logger="email-feeder"):
        MailConfig(tls=False, server="s", password="p", logos={"company": "SECRET-VALUE"})
    assert "mail.logos" in caplog.text and "SECRET-VALUE" not in caplog.text
