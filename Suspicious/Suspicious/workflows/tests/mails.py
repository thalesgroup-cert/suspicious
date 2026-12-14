"""Test mails, built here with EmailMessage on .example domains. Each builder returns the raw bytes."""
from contextlib import ExitStack, contextmanager
from email.message import EmailMessage
from unittest import mock

OURS = frozenset({"meridiangroup.example"})

PASTED = """Please use the new account below.

From: Jean Dupont <jean.dupont@northwind-supplies.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Sam Whitfield <sam.whitfield@meridiangroup.example>
Subject: Invoice 8841

""" + "Hello Sam, the invoice for the March delivery is attached and payable within thirty days. " * 4


def _message(frm="Jean Dupont <jean.dupont@northwind-supplies.example>", subject="Invoice 8841",
             body="Hello Sam,\nthe invoice is at https://northwind-supplies.example/invoices/8841 as agreed.\nJean\n"):
    msg = EmailMessage()
    if frm:
        msg["From"] = frm
    msg["To"] = "Sam Whitfield <sam.whitfield@meridiangroup.example>"
    msg["Subject"] = subject
    msg["Message-ID"] = "<8841.1@northwind-supplies.example>"
    msg["Date"] = "Thu, 03 Dec 2026 10:15:00 +0000"
    msg.set_content(body)
    return msg


def plain() -> bytes:
    return _message().as_bytes()


def executable_attachment() -> bytes:
    msg = _message()
    msg.add_attachment(b"MZ" + b"\x00" * 200, maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
    return msg.as_bytes()


def lookalike_sender() -> bytes:
    return _message(frm="Sam Whitfield <sam.whitfield@rneridiangroup.example>").as_bytes()


def forged_thread() -> bytes:
    return _message(subject="RE: Invoice 8841", body=PASTED).as_bytes()


def newsletter(links=300) -> bytes:
    msg = _message(subject="Our news", body="See the news on the web.")
    html = "".join(f'<p><a href="https://news{i}.northwind-supplies.example/item/{i}">Item {i}</a></p>' for i in range(links))
    msg.add_alternative(f"<html><body>{html}</body></html>", subtype="html")
    msg["List-Unsubscribe"] = "<https://northwind-supplies.example/unsubscribe>"
    return msg.as_bytes()


def company_sender(stamp="mx.meridiangroup.example") -> bytes:
    """A mail that says it comes from the company, with an Authentication-Results anyone can write, and no link."""
    msg = _message(frm="CEO <ceo@meridiangroup.example>", body="Please call me back today.\n")
    msg["Authentication-Results"] = f"{stamp}; spf=pass smtp.mailfrom=meridiangroup.example; dmarc=pass header.from=meridiangroup.example"
    return msg.as_bytes()


def no_from() -> bytes:
    return _message(frm="").as_bytes()


def two_from() -> bytes:
    return plain().replace(b"From: ", b"From: Other <other@elsewhere.example>\nFrom: ", 1)


def bad_charset() -> bytes:
    msg = EmailMessage()
    msg["From"] = "Jean <jean@northwind-supplies.example>"
    msg["To"] = "sam.whitfield@meridiangroup.example"
    msg["Subject"] = "=?x-unknown-zz?q?Invoice=FF?="
    raw = msg.as_bytes() + (b'Content-Type: text/plain; charset="x-unknown-zz"\nContent-Transfer-Encoding: 8bit\n\n'
                            b"Hello \xff\xfe see https://northwind-supplies.example/pay \x00\x1b now\n")
    return raw


def truncated_mime() -> bytes:
    raw = executable_attachment()
    return raw[: len(raw) // 2]


@contextmanager
def ours(company=OURS, keywords=frozenset(), trusted=None):
    """The company's domains and the trusted gateways, as the connector tests patch them."""
    with ExitStack() as stack:
        stack.enter_context(mock.patch("workflows.material.company_domains", return_value=company))
        stack.enter_context(mock.patch("workflows.material.watcher_brand", return_value=(keywords, frozenset())))
        stack.enter_context(mock.patch("connectors.contrib.domain_intel.connector.company_domains", return_value=company))
        stack.enter_context(mock.patch("workflows.material.get_config", return_value=trusted))
        stack.enter_context(mock.patch("workflows.checks.get_config", return_value=trusted))
        yield
