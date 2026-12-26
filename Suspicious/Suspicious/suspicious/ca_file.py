"""A CA certificate saved on the Settings page, as the file the LDAP and HTTP libraries ask for."""
import hashlib
import os
import tempfile
from functools import lru_cache


@lru_cache(maxsize=1)
def _directory() -> str:
    return tempfile.mkdtemp(prefix="suspicious-ca-")  # this user's only


def ca_file(pem: str) -> str:
    path = os.path.join(_directory(), hashlib.sha256(pem.encode()).hexdigest() + ".pem")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(pem)
    return path
