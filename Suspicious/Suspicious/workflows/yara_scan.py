"""The YARA rules of the check: the shipped file and the folder Cortex also reads, each file compiled on its own.

A rule cannot ``include`` another file. A file that does not load is said, never dropped in silence.
"""
from __future__ import annotations

import math
import re
import time
from pathlib import Path

import yara
from django.conf import settings

from settings.config import get_config

SHIPPED = Path(__file__).parent / "yara"
FOLDER = "/app/yara-rules"  # the rules/ directory of YARA_PATH, mounted read-only
SUFFIXES = {".yar", ".yara", ".yas"}
SCAN_SECONDS, MAIL_SECONDS = 5, 20
DEFAULT_POINTS, MAX_POINTS = 4, 15
_EXTERNALS = {"filename": "", "extension": ""}
_COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_compiled: dict[str, tuple[tuple[int, int], object]] = {}  # path -> (changed, size), the rules or None


def shipped_on() -> bool:
    return get_config("workflows.yara.shipped_rules", True) is not False


def _index_only(path: Path, text: str) -> bool:
    """Cortex's ``index.yar`` only includes the other files, which are all read here anyway."""
    lines = [line.strip() for line in _COMMENTS.sub("", text).splitlines()]
    return path.stem == "index" and all(not line or line.startswith("include") for line in lines)


def _compile(path: Path):
    stat = path.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    kept = _compiled.get(str(path))
    if kept is None or kept[0] != stamp:
        text = path.read_text(errors="replace")
        try:
            rules = "" if _index_only(path, text) else yara.compile(source=text, includes=False, externals=_EXTERNALS)
        except yara.Error:
            rules = None
        kept = _compiled[str(path)] = (stamp, rules)
    return kept[1]


def load() -> tuple[list[tuple[str, object]], list[str]]:
    """(source, rules) of each file, and the files that did not load."""
    roots = ([("shipped", SHIPPED)] if shipped_on() else []) + [("folder", Path(getattr(settings, "YARA_RULES_DIR", FOLDER)))]
    sources, broken = [], []
    for source, root in roots:
        for path in sorted(p for p in root.rglob("*") if p.suffix.lower() in SUFFIXES):
            try:
                rules = _compile(path)
            except OSError:
                rules = None
            if rules is None:
                broken.append(f"{source}/{path.relative_to(root)}")
            elif rules:
                sources.append((source, rules))
    return sources, broken


def match(rules, data: bytes, name: str, timeout: int):
    name = name.lower()
    return rules.match(data=data, timeout=timeout, externals={"filename": name, "extension": Path(name).suffix},
                       console_callback=lambda _: None)  # a rule's console.log would write mail content to the log


def _points(meta: dict) -> int:
    value = meta.get("points")
    return max(0, min(value, MAX_POINTS)) if type(value) is int else DEFAULT_POINTS


def scan(sources, data: bytes, name: str, deadline: float) -> dict[str, int]:
    """``source/rule`` and its points for each rule that matches. ``deadline`` is the mail's; raises
    ``yara.TimeoutError`` when it, or this buffer's own time, runs out."""
    deadline = min(deadline, time.monotonic() + SCAN_SECONDS)
    found = {}
    for source, rules in sources:
        left = deadline - time.monotonic()
        if left <= 0:
            raise yara.TimeoutError("out of time")
        for hit in match(rules, data, name, math.ceil(left)):
            found[f"{source}/{hit.rule}"] = _points(hit.meta)
    return found
