"""The YARA rules of the check: the shipped file, the folder Cortex also reads and the rules written in the web
interface, each compiled on its own.

A rule cannot ``include`` another file. A file that does not load is said, never dropped in silence.
"""
from __future__ import annotations

import math
import os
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
_INCLUDE = re.compile(r'include\s+"([^"]*)"')
_compiled: dict[str, tuple[tuple[int, int], object]] = {}  # path -> (changed, size), what _read gave


def shipped_on() -> bool:
    return get_config("workflows.yara.shipped_rules", True) is not False


def _includes(text: str) -> list[str] | None:
    """The files a file only includes, as Cortex's ``index.yar`` does; None when it holds anything else."""
    lines = [line.strip() for line in _COMMENTS.sub("", text).splitlines() if line.strip()]
    found = [_INCLUDE.fullmatch(line) for line in lines]
    return [m[1] for m in found] if all(found) else None


def _read(path: Path):
    """The compiled rules of a file, the targets of a file that only includes, or None when it does not load."""
    stat = path.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    kept = _compiled.get(str(path))
    if kept is None or kept[0] != stamp:
        try:
            text = path.read_bytes().decode("utf-8")  # read otherwise, a pattern would silently stop matching
            targets = _includes(text)
            rules = targets if targets is not None else compile_rules(text)
        except (UnicodeDecodeError, yara.Error):
            rules = None
        kept = _compiled[str(path)] = (stamp, rules)
    return kept[1]


def _files(root: Path, broken: list[str]) -> list[Path]:
    def unread(error):
        broken.append(f"folder/{os.path.relpath(error.filename, root)}")

    found = []
    # os.walk, not rglob: a folder that cannot be read must be said, not passed over
    for folder, folders, names in os.walk(root, onerror=unread):
        # Kubernetes mounts a ConfigMap as "..<date>/" with links to its files at the top: read each once
        folders[:] = [f for f in folders if not f.startswith("..")]
        broken += [f"folder/{os.path.relpath(os.path.join(folder, f), root)} is a link" for f in folders
                   if os.path.islink(os.path.join(folder, f))]  # not followed: a link may loop
        found += [Path(folder, n) for n in names if Path(n).suffix.lower() in SUFFIXES]
    return sorted(found)


def compile_rules(text: str):
    """The compiled rules of one rule text; raises ``yara.Error``. A rule cannot include a file."""
    return yara.compile(source=text, includes=False, externals=_EXTERNALS)


def _web_rules(broken: list[str]) -> list[tuple[str, object]]:
    """The rules written in the web interface, compiled once per revision in each process."""
    from .models import YaraRule

    sources = []
    for rule in YaraRule.objects.filter(enabled=True).order_by("name"):
        name, stamp = f"web/{rule.name}", (rule.revision, rule.updated_at)
        kept = _compiled.get(f"web:{rule.pk}")
        if kept is None or kept[0] != stamp:
            try:
                rules = compile_rules(rule.text)
            except yara.Error:  # compiled when saved: another yara version may refuse it
                rules = None
            kept = _compiled[f"web:{rule.pk}"] = (stamp, rules)
        if kept[1] is None:
            broken.append(name)
        else:
            sources.append((name, kept[1]))
    return sources


def load() -> tuple[list[tuple[str, object]], list[str]]:
    """(where the rules come from, rules) of each file, and what did not load."""
    roots = ([("shipped", SHIPPED)] if shipped_on() else []) + [("folder", Path(getattr(settings, "YARA_RULES_DIR", FOLDER)))]
    sources, broken = [], []
    for source, root in roots:
        files, includes = _files(root, broken), []
        for path in files:
            try:
                rules = _read(path)
            except OSError:
                rules = None
            name = f"{source}/{path.relative_to(root)}"
            if rules is None:
                broken.append(name)
            elif isinstance(rules, list):
                includes += [(name, path.parent / target) for target in rules]
            else:
                sources.append((source if source == "shipped" else name, rules))
        read = {os.path.normpath(p) for p in files}
        broken += [f"{name} includes a file that is not read" for name, target in includes
                   if os.path.normpath(target) not in read]
    sources += _web_rules(broken)
    return sources, broken


def match(rules, data: bytes, name: str, timeout: int, warned: list):
    name = name.lower().encode("utf-8", "replace").decode()  # an archive member's name may hold raw bytes

    def warn(*warning):  # past its match limit YARA stops recording, and a condition may then read false
        warned.append(warning[0])
        return yara.CALLBACK_CONTINUE

    return rules.match(data=data, timeout=timeout, externals={"filename": name, "extension": Path(name).suffix},
                       warnings_callback=warn,
                       console_callback=lambda _: None)  # a rule's console.log would write mail content to the log


def _points(meta: dict) -> int:
    value = meta.get("points")
    return max(0, min(value, MAX_POINTS)) if type(value) is int else DEFAULT_POINTS


def scan(sources, data: bytes, name: str, deadline: float, found: dict[str, int]) -> bool:
    """Put ``source/rule`` and its points in ``found`` for each rule that matches: what matched before a failure stays.
    True when a rule reached YARA's match limit. ``deadline`` is the mail's; raises ``yara.TimeoutError`` when it, or
    this buffer's own time, runs out."""
    deadline = min(deadline, time.monotonic() + SCAN_SECONDS)
    warned: list = []
    for source, rules in sources:
        left = deadline - time.monotonic()
        if left <= 0:
            raise yara.TimeoutError("out of time")
        for hit in match(rules, data, name, math.ceil(left), warned):
            found[f"{source}/{hit.rule}"] = _points(hit.meta)
    return bool(warned)
