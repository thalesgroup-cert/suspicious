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
        handle, temporary = tempfile.mkstemp(dir=_directory())
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(pem)
        os.replace(temporary, path)  # never read half-written
    return path
