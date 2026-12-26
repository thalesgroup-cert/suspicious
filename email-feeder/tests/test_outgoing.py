"""The reply mail goes out through a relay that wants no login too."""
import logging
from unittest import mock

import pytest

import classes.services.acknowledge_bad_mail_service as ack
import classes.services.config_service as cs
from classes.services.send_mail_service import SendMailService


@pytest.mark.parametrize("user,password,logs_in", [("u", "p", True), ("", "", False), ("u", "", False),
                                                   ("", "p", False)])
def test_logs_in_only_with_a_login_and_a_password(user, password, logs_in):
    with mock.patch("classes.services.send_mail_service.smtplib.SMTP") as smtp:
        service = SendMailService("relay.example", 25, user, password)
        service.connect()
        service.login()
    assert smtp.return_value.login.called is logs_in


def mail_config(username):
    api = {"email": {"smtp": {"server": "relay.example", "username": username, "password": "", "tls": False}},
           "branding": {"contact_email": "soc@corp.example"}}
    merged = cs._api_to_feeder_json(api)
    return cs.classes.models.configs.main_config.MainConfig.from_json(merged).mail


@pytest.mark.parametrize("username,sender", [("", "soc@corp.example"), ("robot@corp.example", "robot@corp.example")])
def test_the_reply_is_sent_from_the_login_or_else_the_sender_address(username, sender):
    service = ack.AcknowledgeBadMailService(mail_config(username), logging.getLogger("t"))
    with mock.patch.object(ack.classes.services.send_mail_service, "SendMailService") as smtp:
        service.send_user_acknowledgement_email("a.user@corp.example")
    assert smtp.return_value.publish_email.call_args.kwargs["sender"] == sender
