"""Open an attached archive in memory: inner files, and why something stayed shut.

Attachments are hostile input. Nothing is written to disk or executed, every size is counted while reading (never
taken from the archive's own records), and only the standard library is used. What another tool would extract and
this one passes over is always said, in ``shut``.
"""
from __future__ import annotations

import gzip
import io
import lzma
import struct
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field

from connectors.contrib.attachment_checks.checks import EXECUTABLE_EXT, _directory_too_big

MAX_DEPTH = 3  # archives inside archives, the attachment itself included
MAX_FILES = 200  # members of one attachment that are tried, read or not
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_BYTES = 50 * 1024 * 1024  # unpacked, of one mail
MAX_SECONDS = 20  # of one mail: decrypting ZipCrypto is pure Python
CHUNK = 64 * 1024

LIMIT, PASSWORD, FORMAT, DAMAGED = "limit", "password", "format", "damaged"
# what a hostile or broken archive raises; a worker's time limit is none of these and passes through
_BROKEN = (zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error, struct.error, OSError, EOFError,
           ValueError, KeyError, IndexError, NotImplementedError, RuntimeError)
_UNSUPPORTED = (b"Rar!", b"7z\xbc\xaf\x27\x1c", b"BZh", b"\xfd7zXZ\x00", b"MSCF", b"\x28\xb5\x2f\xfd")
_ARCHIVE_NAMES = (".zip", ".gz", ".tgz", ".tar", ".7z", ".rar", ".bz2", ".xz", ".iso", ".img", ".cab", ".ace", ".lzh",
                  ".zst", ".arj")
# a part of these kinds is nothing an Office document holds: with one, the zip is an archive like another
_NOT_A_DOCUMENT_PART = tuple(f".{e}" for e in EXECUTABLE_EXT) + (".html", ".htm") + _ARCHIVE_NAMES


@dataclass
class Budget:
    """What may still be spent on the attachments of one mail."""
    bytes_left: int = MAX_BYTES
    deadline: float | None = None

    def __post_init__(self):
        if self.deadline is None:
            self.deadline = time.monotonic() + MAX_SECONDS

    def late(self) -> bool:
        return time.monotonic() > self.deadline


@dataclass
class Unpacked:
    files: list[tuple[str, bytes]] = field(default_factory=list)
    nested: bool = False  # an archive inside
    shut: set[str] = field(default_factory=set)  # why something was not opened
    unopened: list[str] = field(default_factory=list)  # the names of members that were seen and not read


def _office(data: bytes) -> bool:
    """An OOXML or OpenDocument file: a zip that is a document, not an archive. A marker's name alone is no proof."""
    if _directory_too_big(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            names = {i.filename for i in infos}
            if not {"[Content_Types].xml", "_rels/.rels"} <= names:
                first = infos[0] if infos else None
                if not (first and first.filename == "mimetype" and first.compress_type == zipfile.ZIP_STORED
                        and first.file_size < 100
                        and archive.read(first).startswith(b"application/vnd.oasis.opendocument")):
                    return False
    except _BROKEN:
        return False
    return not any(name.lower().endswith(_NOT_A_DOCUMENT_PART) for name in names)


def _is_zip(data: bytes) -> bool:
    """As ``zipfile`` sees it, so also behind other bytes: unzip tools open those."""
    try:
        return zipfile.is_zipfile(io.BytesIO(data))
    except _BROKEN:
        return False


def archive_kind(data: bytes, name: str = "") -> str:
    """"zip", "gzip", "tar", "unsupported" (an archive we cannot open) or "" (not an archive)."""
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[257:262] == b"ustar":
        return "tar"
    if data.startswith(_UNSUPPORTED) or data[32769:32774] == b"CD001":
        return "unsupported"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06") or _is_zip(data):
        return "" if _office(data) else "zip"
    return "unsupported" if name.lower().endswith(_ARCHIVE_NAMES) else ""


class _Walk:
    def __init__(self, passwords: list[str], budget: Budget):
        self.passwords = [p.encode("utf-8", "ignore") for p in passwords]
        self.budget = budget
        self.tried = 0
        self.out = Unpacked()

    def read(self, stream, cap: int = MAX_FILE_BYTES) -> bytes | None:
        """The stream's bytes, None (and a limit) when they are over a cap. Charged as read, also when a read fails."""
        chunks, size = [], 0
        while True:
            if self.budget.late():
                break
            chunk = stream.read(CHUNK)
            if not chunk:
                return b"".join(chunks)
            size += len(chunk)
            self.budget.bytes_left -= len(chunk)
            if size > cap or self.budget.bytes_left < 0:
                break
            chunks.append(chunk)
        self.out.shut.add(LIMIT)
        return None

    def full(self) -> bool:
        if self.tried < MAX_FILES and not self.budget.late():
            return False
        self.out.shut.add(LIMIT)
        return True

    def keep(self, name: str, data: bytes, depth: int) -> None:
        self.out.files.append((name, data))
        if archive_kind(data, name):
            self.out.nested = True
            self.open(data, name, depth + 1)

    def open(self, data: bytes, name: str, depth: int) -> None:
        kind = archive_kind(data, name)
        if depth > MAX_DEPTH:
            self.out.shut.add(LIMIT)
        elif kind == "unsupported":
            self.out.shut.add(FORMAT)
        elif kind:
            try:
                getattr(self, f"open_{kind}")(data, name, depth)
            except _BROKEN:
                self.out.shut.add(DAMAGED)

    def open_zip(self, data: bytes, name: str, depth: int) -> None:
        if _directory_too_big(data):
            self.out.shut.add(LIMIT)
            return
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if infos and min(i.header_offset for i in infos) > 0:
                self.out.shut.add(DAMAGED)  # bytes before the first member: another archive, or a disguise
            if not infos and len(data) > zipfile.sizeEndCentDir + len(archive.comment):
                self.out.shut.add(DAMAGED)  # an empty directory in front of which something else lies
            for info in infos:
                if info.is_dir():
                    continue
                if self.full():
                    return
                self.tried += 1
                inner = None
                # bzip2 and LZMA members are decompressed without a bound on one read; AES (99) needs a dependency
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    self.out.shut.add(PASSWORD if info.compress_type == 99 else FORMAT)
                else:
                    try:
                        inner = self.member(archive, info)
                    except _BROKEN:
                        self.out.shut.add(DAMAGED)
                if inner is None:
                    self.out.unopened.append(info.filename)
                else:
                    self.keep(info.filename, inner, depth)

    def member(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
        # zipfile stops at the declared size; raised here, the data is read to its end and the CRC tells a lie apart
        info.file_size = MAX_FILE_BYTES + CHUNK + 1  # past the cap by a whole read, so the cap is what stops it
        if not info.flag_bits & 0x1:
            with archive.open(info) as stream:
                return self.read(stream)
        for password in list(self.passwords):
            if self.budget.late():
                self.out.shut.add(LIMIT)
                return None
            try:
                with archive.open(info, pwd=password) as stream:
                    inner = self.read(stream)
            except (RuntimeError, zipfile.BadZipFile, zlib.error):  # a wrong password
                continue
            self.passwords.remove(password)
            self.passwords.insert(0, password)  # one password usually opens every member
            return inner
        self.out.shut.add(PASSWORD)
        return None

    def open_gzip(self, data: bytes, name: str, depth: int) -> None:
        name = name[:-3] if name.lower().endswith(".gz") else name
        inner = None
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                inner = self.read(stream)
        finally:
            if inner is None:
                self.out.unopened.append(name)
        if inner is None:
            return
        if archive_kind(inner) == "tar":  # a .tar.gz is one archive, not one inside another
            self.open(inner, name, depth)
        elif not self.full():
            self.tried += 1
            self.keep(name, inner, depth)

    def open_tar(self, data: bytes, name: str, depth: int) -> None:
        end = 0
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if member.offset_data + member.size > len(data):
                    self.out.shut.add(DAMAGED)
                    return
                end = archive.offset
                if member.isdir() or member.issym() or member.islnk():
                    continue
                if not member.isfile():  # other tools extract an unknown type as a file
                    self.out.shut.add(FORMAT)
                    self.out.unopened.append(member.name)
                    continue
                if self.full():
                    return
                self.tried += 1
                inner = self.read(archive.extractfile(member))
                if inner is None:
                    self.out.unopened.append(member.name)
                else:
                    self.keep(member.name, inner, depth)
        if data[end:].strip(b"\x00"):
            self.out.shut.add(DAMAGED)  # tarfile stops quietly at a header it cannot read


def unpack(data: bytes, name: str, passwords: list[str], budget: Budget) -> Unpacked:
    walk = _Walk(passwords, budget)
    walk.open(data, name, 1)
    return walk.out
