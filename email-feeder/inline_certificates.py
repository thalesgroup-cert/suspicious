"""Put the certificate files a config.json names into the JSON itself, on stdin to stdout.

The paths are the feeder container's, so this runs there, ahead of the backend's one-time import. A file
that cannot be read is left as its path, for the import to name. Anything unexpected is passed on as it is.
"""
import json
import pathlib
import re
import sys

BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----\n?", re.DOTALL)


def _blocks(path: object, private: bool) -> str:
    """The certificates, or the private keys, of one PEM file; empty when there is nothing to read."""
    try:
        text = pathlib.Path(path).read_text() if isinstance(path, str) and path else ""
    except (OSError, ValueError):
        return ""
    return "".join(m.group(0) for m in BLOCK.finditer(text) if m.group(1).endswith("PRIVATE KEY") is private)


def inline(conf: dict) -> None:
    found = {
        "rootca_pem": _blocks(conf.get("rootcafile"), private=False),
        "client_cert_pem": _blocks(conf.get("certfile"), private=False),
        # a certfile may hold its key too
        "client_key_pem": _blocks(conf.get("keyfile"), private=True) or _blocks(conf.get("certfile"), private=True),
    }
    conf.update({name: pem for name, pem in found.items() if pem})


def main() -> None:
    text = sys.stdin.read()
    try:
        config = json.loads(text)
        for conf in (config["mail-connectors"].get("imaps") or {}).values():
            inline(conf)
    except (ValueError, KeyError, TypeError, AttributeError):
        sys.stdout.write(text)
        return
    json.dump(config, sys.stdout)


if __name__ == "__main__":
    main()
