import email.mime.multipart
import email.mime.text
import logging
import smtplib

from .inline_images import inline_images
from .text_part import html_to_text


logger = logging.getLogger(__name__)

DEFAULT_MAX_RETRIES = 3
DEFAULT_BASE_DELAY = 1


def _reject_header_crlf(*values: str) -> None:
    """Guard the raw-smtplib boundary against header/SMTP injection.

    smtplib.sendmail and compat32 MIME do not sanitise embedded newlines the
    way Django's EmailMessage does, so a CR/LF in an address or subject could
    inject extra headers or SMTP commands. Reporter addresses are normally
    already regex-clean; this is defence in depth.
    """
    for value in values:
        if "\r" in value or "\n" in value:
            raise ValueError("email header value contains a newline (possible injection)")


SMTP_TIMEOUT = 10


class SendMailService:
    __server: smtplib.SMTP | None = None

    def __init__(
        self, host: str, port: int, login: str, password: str,
        timeout: float = SMTP_TIMEOUT,
    ) -> None:
        self.__host = host
        self.__port = port
        self.__login = login
        self.__password = password
        self.__timeout = timeout

    @classmethod
    def send_html(
        cls,
        smtp: dict,
        *,
        sender: str,
        recipient: str,
        subject: str,
        html: str,
    ) -> None:
        """Build a service from an ``smtp`` config dict and run the full
        connect -> (optional) STARTTLS -> login -> publish -> close sequence.

        Shared by every email service's ``_send_action`` so the send dance —
        and the config-key/default mapping — lives in one place.
        """
        if not smtp.get("server"):
            logger.warning("no mail server is set: a mail was not sent")
            return
        service = cls(
            host=smtp.get("server", ""),
            port=smtp.get("port", 587),
            login=smtp.get("username", ""),
            password=smtp.get("password", ""),
            timeout=smtp.get("timeout", SMTP_TIMEOUT),
        )
        service.connect()
        if smtp.get("tls"):
            service.start_tls()
        service.login()
        service.publish_email(
            subject=subject, sender=sender, recipient=recipient, html=html
        )
        service.close()

    def connect(self) -> None:
        self.__server = smtplib.SMTP(self.__host, self.__port, timeout=self.__timeout)

    def start_tls(self) -> None:
        self.__server.starttls()

    def login(self) -> None:
        # Skip auth entirely when no credentials are configured (e.g. an
        # internal relay that doesn't require it) — calling login() with
        # empty creds would raise instead of sending anonymously.
        if self.__login and self.__password:
            self.__server.login(user=self.__login, password=self.__password)

    def __create_mail(
        self,
        subject: str,
        sender: str,
        recipient: str,
        html: str,
    ) -> str:
        _reject_header_crlf(str(sender), str(recipient), str(subject))
        # RFC 2046 section 5.1.4: the plainest version first, the richest last (the one clients show)
        msg = email.mime.multipart.MIMEMultipart("alternative")
        msg["From"] = sender
        msg["To"] = str(recipient)
        msg["Subject"] = str(subject)

        msg.attach(email.mime.text.MIMEText(html_to_text(html), "plain", "utf-8"))
        html, images = inline_images(html)
        rich = email.mime.text.MIMEText(html, "html")
        if images:
            related = email.mime.multipart.MIMEMultipart("related")
            for part in (rich, *images):
                related.attach(part)
            rich = related
        msg.attach(rich)

        return msg.as_string()

    def publish_email(
        self,
        subject: str,
        sender: str,
        recipient: str,
        html: str,
    ) -> None:
        if self.__server is None:
            raise Exception("The SMTP server is not connected.")

        message = self.__create_mail(
            subject=subject, sender=sender, recipient=recipient, html=html
        )

        self.__server.sendmail(sender, recipient, message)

    def close(self):
        if self.__server is None:
            raise Exception("The SMTP server is not connected.")

        self.__server.quit()
