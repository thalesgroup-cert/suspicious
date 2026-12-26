"""
This module provides different interfaces allowing the parsing all the configs
from a JSON object.

Mail configuration will be used to both template the email response and send it
using an SMTP client.
"""

import logging

import pydantic


class MailConfig(pydantic.BaseModel):
    tls: bool
    """The server Protocol"""

    server: str
    """The SMTP server host."""

    port: int = 25
    """The SMTP server port."""

    username: str = "SUSPICIOUS"
    """The name of the user sending the response email."""

    password: str
    """The password of the user sending the response email."""

    sender: str = ""
    """The sender address, used when there is no login to send from."""

    footer: str = "Limited Distribution"
    """The email footer."""

    group: str = "Your Cybersecurity Team Name"
    """The cybersecurity team name."""

    suspicious_web: str = "https://suspicious.test/submissions/"
    """The URL to the Suspicious web interface."""

    company_name: str = "test.com"
    """The name of the company hosting the Suspicious service."""

    company_url: str = "https://www.test.com/en"
    """The URL to the company's website."""

    socials: dict[str, str] = pydantic.Field(default_factory=dict[str, str])
    """The social URLs to the company's pages. (facebook, twitter, ...)"""

    glossary: str = "https://glossary_to_cyber terms"
    """The URL to the glossary page."""

    inquiry: str = "mailto:inquryemail@yourcompany.com"
    """The company's email address to write to for inquiry request."""

    inquiry_text: str = "inquryemail@yourcompany.com"
    """The label text for the inquiry email address button."""

    security: str = "mailto:yoursecuritymail@yourcompany.com"
    """The company's email address to write to for security concerns."""

    security_msg: str = "yoursecuritymail@yourcompany.com"
    """The label text for the security email address button."""

    @pydantic.model_validator(mode="before")
    @classmethod
    def _name_the_logos_no_longer_read(cls, data):
        if isinstance(data, dict) and data.get("logos"):
            logging.getLogger("email-feeder").warning(
                "mail.logos in config.json is no longer read: upload the images on the Settings page")
        return data
