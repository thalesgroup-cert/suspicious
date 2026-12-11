"""What the attachments of a reported mail give away, from the message itself.

Pure functions over an ``email.message.EmailMessage``: nothing is run, opened or extracted. An attachment's name and its
first bytes are read, and for a zip its central directory (the list of names and flags, never the content). Every finding
has a ``kind``, a ``level`` (``suspicious`` for a disguise or a program, ``info`` for a fact worth knowing) and a short
sentence for the analyst.

A mail with nothing to say gets no report: a check this shallow cannot call an attachment clean.

Sources: RFC 2183 (Content-Disposition filename), RFC 2231 and RFC 2047 (encoded names, decoded by the standard library),
Unicode UAX #9 (bidirectional controls, the right-to-left override trick), the PKWARE zip format (general purpose bit 0 =
encrypted entry), the PDF reference (/JavaScript, /Launch, /OpenAction).
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import asdict, dataclass

MAX_ATTACHMENTS = 50
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_ZIP_NAMES = 500
MAX_ZIP_DIRECTORY = 2 * 1024 * 1024  # bytes of central directory read; zipfile builds an object per entry (about 600 bytes each)
HEAD = 4096
PDF_SCAN = 1024 * 1024

# A program or a script a person runs by opening it.
EXECUTABLE_EXT = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "jar", "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1",
    "hta", "lnk", "cpl", "reg", "msc", "sh", "apk",
})
# What a person expects to open safely: the extension a disguise borrows.
DECOY_EXT = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "bmp", "odt",
    "ods", "zip",
})
# Formats phishing uses to carry a page or a payload past a filter, and which a person also sends in good faith.
CARRIER_EXT = frozenset({"iso", "img", "vhd", "vhdx", "chm", "one", "html", "htm", "xhtml", "shtml", "svg"})

BIDI = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏")
INVISIBLE = frozenset("​‌‍⁠﻿­")
PADDING = re.compile(r" {5,}")

# What each extension should be, by its first bytes.
EXPECT: dict[str, frozenset[str]] = {
    "pdf": frozenset({"pdf"}), "png": frozenset({"png"}), "jpg": frozenset({"jpeg"}), "jpeg": frozenset({"jpeg"}),
    "gif": frozenset({"gif"}), "doc": frozenset({"ole"}), "xls": frozenset({"ole"}), "ppt": frozenset({"ole"}),
    "docx": frozenset({"zip"}), "xlsx": frozenset({"zip"}), "pptx": frozenset({"zip"}), "docm": frozenset({"zip"}),
    "xlsm": frozenset({"zip"}), "zip": frozenset({"zip"}), "rtf": frozenset({"rtf"}),
    "txt": frozenset({"text"}), "csv": frozenset({"text"}),
}
# Real types that make a mismatch worth a flag: something that runs, or a page, or a container.
CONCERNING_REAL = frozenset({"exe", "elf", "lnk", "html", "svg", "script", "zip", "iso", "ole", "rar", "7z"})
EXECUTABLE_REAL = frozenset({"exe", "elf", "lnk"})
MACRO_FREE_EXT = frozenset({"docx", "xlsx", "pptx"})


@dataclass(frozen=True)
class Finding:
    kind: str
    level: str  # "suspicious" or "info"
    filename: str
    detail: str


def sniff(data: bytes) -> str:
    """The real type of ``data`` from its first bytes, ``"unknown"`` when none of the known signatures matches."""
    head = data[:HEAD]
    if head[:2] == b"MZ" and len(data) > 64:
        return "exe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:5] == b"%PDF-" or b"%PDF-" in head[:1024]:
        return "pdf"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:5] == b"{\\rtf":
        return "rtf"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if head[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46":
        return "lnk"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if head[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[0x8001:0x8006] == b"CD001":
        return "iso"
    text = head.decode("utf-8", errors="ignore").lstrip("﻿ \t\r\n").lower()
    if text.startswith(("<!doctype html", "<html", "<head", "<body", "<script", "<iframe", "<form")):
        return "html"
    if text.startswith(("<svg", "<?xml")) and "<svg" in text:
        return "svg"
    if text.startswith("#!"):
        return "script"
    if head and all(b in b"\t\r\n" or 32 <= b < 127 or b >= 128 for b in head) and b"\x00" not in head:
        return "text"
    return "unknown"


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[1].lower().strip() if "." in name else ""


def _shown(name: str) -> str:
    """The name as an analyst should read it: control characters spelled out, so a right-to-left override is seen."""
    return "".join(f"\\u{ord(c):04x}" if c in BIDI or c in INVISIBLE or ord(c) < 32 else c for c in name)[:120]


def name_findings(name: str) -> list[Finding]:
    found: list[Finding] = []
    shown = _shown(name)
    if any(c in BIDI for c in name):
        found.append(Finding("rtl_override", "suspicious", shown,
                             "The name holds a right-to-left control: the end of the name is shown in another order, "
                             "which hides the real extension."))
    if any(c in INVISIBLE for c in name):
        found.append(Finding("invisible_name", "suspicious", shown, "The name holds invisible characters."))
    if PADDING.search(name):
        found.append(Finding("padded_name", "suspicious", shown,
                             "A long run of spaces pushes the real extension out of sight."))
    parts = [p.lower().strip() for p in name.split(".")]
    if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXT and (parts[-2] in DECOY_EXT or parts[-2] in EXECUTABLE_EXT):
        found.append(Finding("double_extension", "suspicious", shown,
                             f"A program (.{parts[-1]}) named like a document (.{parts[-2]}): a double extension."))
    elif _ext(name) in EXECUTABLE_EXT:
        found.append(Finding("executable_attachment", "suspicious", shown,
                             f"A program or script (.{_ext(name)}) sent as an attachment."))
    elif _ext(name) in CARRIER_EXT:
        found.append(Finding("carrier_attachment", "info", shown,
                             f".{_ext(name)} files carry pages or payloads past filters; legitimate mail sends them too."))
    return found


def type_findings(name: str, declared: str, data: bytes) -> list[Finding]:
    found: list[Finding] = []
    shown, ext, real = _shown(name), _ext(name), sniff(data)
    if real in EXECUTABLE_REAL and ext not in EXECUTABLE_EXT:
        found.append(Finding("type_mismatch", "suspicious", shown,
                             f"The bytes are a program ({real}), the name says .{ext or 'nothing'}."))
    elif ext in EXPECT and real not in EXPECT[ext] and real != "unknown":
        level = "suspicious" if real in CONCERNING_REAL else "info"
        found.append(Finding("type_mismatch", level, shown,
                             f"The name says .{ext}, the bytes are {real}."))
    elif declared and ext == "pdf" and declared not in ("application/pdf", "application/octet-stream") and real == "pdf":
        found.append(Finding("declared_type", "info", shown, f"Declared as {declared}, the bytes are a PDF."))
    return found


def _directory_too_big(data: bytes) -> bool:
    """True when the zip's end record says its central directory is over MAX_ZIP_DIRECTORY bytes, or is zip64 (size or
    entry count at the marker value). zipfile would parse every entry before we keep the first MAX_ZIP_NAMES: a 25 MB
    zip of empty entries cost about 230 MB and 1.5 s in a worker."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if end < 0 or len(data) < end + 22:
        return False  # not a zip we can size: let zipfile refuse it
    entries, size = struct.unpack_from("<H4xI", data, end + 10)
    return size > MAX_ZIP_DIRECTORY or size == 0xFFFFFFFF or entries == 0xFFFF


def zip_findings(name: str, ext: str, data: bytes) -> list[Finding]:
    """The central directory of a zip: names and flags only. Nothing is extracted."""
    found: list[Finding] = []
    shown = _shown(name)
    if _directory_too_big(data):
        return [Finding("archive_unlisted", "info", shown,
                        "The archive lists an unusually large number of entries: it was not opened.")]
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()[:MAX_ZIP_NAMES]
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return found
    names = [i.filename for i in infos]
    inside = sorted({_ext(n) for n in names if _ext(n) in EXECUTABLE_EXT})
    if inside:
        found.append(Finding("archive_with_executable", "suspicious", shown,
                             f"The archive holds a program or script ({', '.join('.' + e for e in inside)})."))
    if any(i.flag_bits & 0x1 for i in infos):
        found.append(Finding("encrypted_archive", "info", shown,
                             "The archive is password protected: its content cannot be scanned (the password is often in the mail)."))
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        if ext in MACRO_FREE_EXT:
            found.append(Finding("macro_in_macro_free_name", "suspicious", shown,
                                 f"The name says .{ext}, a format without macros, but the file holds a macro project."))
        else:
            found.append(Finding("office_macros", "info", shown, "The Office file holds a macro project."))
    return found


def pdf_findings(name: str, data: bytes) -> list[Finding]:
    scan = data[:PDF_SCAN]
    shown = _shown(name)
    if b"/Launch" in scan:
        return [Finding("pdf_launch", "suspicious", shown, "The PDF can launch a program or a file (/Launch).")]
    active = [label for token, label in ((b"/JavaScript", "JavaScript"), (b"/JS", "JavaScript"), (b"/OpenAction", "an action at opening"))
              if token in scan]
    if active:
        return [Finding("pdf_active", "info", shown, f"The PDF carries {' and '.join(sorted(set(active)))}.")]
    return []


def attachments(msg) -> list:
    """The parts that are attachments: a filename, or a disposition that says so. Containers and message bodies are not."""
    parts = []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_type() == "message/rfc822":
            continue
        disposition = (part.get_content_disposition() or "").lower()
        if part.get_filename() or disposition == "attachment":
            parts.append(part)
        if len(parts) >= MAX_ATTACHMENTS:
            break
    return parts


def analyse_message(msg) -> dict:
    """Every attachment of ``msg``: ``{"attachments": [...], "findings": [Finding...]}``. Never raises on a hostile message:
    a part that cannot be read is skipped and counted."""
    rows, findings, unreadable = [], [], 0
    for part in attachments(msg):
        name = (part.get_filename() or "").strip()
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001 -- a broken encoding in one part must not stop the others
            unreadable += 1
            continue
        if len(data) > MAX_ATTACHMENT_BYTES:
            unreadable += 1
            continue
        declared = (part.get_content_type() or "").lower()
        real = sniff(data)
        own = name_findings(name) if name else []
        own += type_findings(name, declared, data)
        if real == "zip":
            own += zip_findings(name, _ext(name), data)
        if real == "pdf":
            own += pdf_findings(name, data)
        findings += own
        rows.append({"name": _shown(name), "size": len(data), "declared": declared, "real": real,
                     "findings": sorted({f.kind for f in own})})
    return {"attachments": rows, "findings": findings, "unreadable": unreadable}


def taxonomies(findings: list[Finding]) -> list[dict]:
    """One taxonomy per kind of finding, worst level first: the analyzer's level is the worst of them."""
    by_kind: dict[str, list[Finding]] = {}
    for f in findings:
        by_kind.setdefault(f.kind, []).append(f)
    rank = {"suspicious": 0, "info": 1}
    rows = [{"level": "suspicious" if any(g.level == "suspicious" for g in group) else "info",
             "namespace": "Attachments", "predicate": kind, "value": str(len(group))}
            for kind, group in by_kind.items()]
    return sorted(rows, key=lambda r: (rank[r["level"]], r["predicate"]))[:10]


def notes(findings: list[Finding]) -> list[str]:
    seen, out = set(), []
    for f in sorted(findings, key=lambda f: 0 if f.level == "suspicious" else 1):
        line = f"{f.filename}: {f.detail}" if f.filename else f.detail
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out[:12]


def findings_as_dicts(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings][:50]
