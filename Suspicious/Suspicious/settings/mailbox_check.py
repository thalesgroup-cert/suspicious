"""Try a mailbox: log in and open the folder read-only. No mail is listed, read or changed."""
from __future__ import annotations

import imaplib
import os
import ssl
import tempfile

_SAID = {
    "connect": "The server could not be reached. Check the server name, the port and the encryption.",
    "certificate": "The server's certificate is not trusted. Paste your company's certificate.",
    "client": "The client certificate and key do not work together.",
    "login": "The server refused the login. Check the login and the password.",
    "folder": "The login works, but the folder cannot be opened.",
}


def _result(step: str = "", said: str = "") -> dict:
    return {"ok": not step, "step": step, "error": _SAID[said or step] if step else ""}


def _context(ca_cert: str, client_cert: str, client_key: str) -> ssl.SSLContext:
    context = ssl.create_default_context(cadata=ca_cert or None)
    if client_cert and client_key:
        # load_cert_chain takes only a file: owner-only, and gone as soon as it is read.
        handle, path = tempfile.mkstemp()
        try:
            with os.fdopen(handle, "w") as out:
                out.write(f"{client_cert.strip()}\n{client_key.strip()}\n")
            context.load_cert_chain(path)
        finally:
            os.unlink(path)
    return context


def check_mailbox(*, host, port, encryption, login, password, folder,
                  ca_cert="", client_cert="", client_key="", timeout=10) -> dict:
    try:
        context = _context(ca_cert, client_cert, client_key) if encryption == "tls" else None
    except (ssl.SSLError, ValueError):
        return _result("connect", "client")
    try:
        if context is None:
            imap = imaplib.IMAP4(host, port, timeout=timeout)
        else:
            imap = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=timeout)
    except ssl.SSLCertVerificationError:
        return _result("connect", "certificate")
    except (OSError, imaplib.IMAP4.error, ValueError):
        return _result("connect")
    step = "login"
    try:
        imap.login(login, password)
        step = "folder"
        status, _ = imap.select('"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"', readonly=True)
        return _result() if status == "OK" else _result("folder")
    except (OSError, imaplib.IMAP4.error, ValueError):
        return _result(step)
    finally:
        try:
            imap.logout()
        except (OSError, imaplib.IMAP4.error):
            pass
