"""Open an attached archive in memory: inner files, and why something stayed shut.

Attachments are hostile input. Nothing is written to disk or executed, every size is counted while reading (never
taken from the archive's own records), and only the standard library is used.
"""
from __future__ import annotations

import gzip
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field

from connectors.contrib.attachment_checks.checks import _directory_too_big

MAX_DEPTH = 3  # archives inside archives, the attachment itself included
MAX_FILES = 200  # of one attachment
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_BYTES = 50 * 1024 * 1024  # unpacked, of one mail

LIMIT, PASSWORD, FORMAT, DAMAGED = "limit", "password", "format", "damaged"
# what a hostile or broken archive raises; a worker's time limit is none of these and passes through
_BROKEN = (zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error, struct.error, OSError, EOFError,
           ValueError, KeyError, IndexError, NotImplementedError, RuntimeError)
_UNSUPPORTED = (b"Rar!", b"7z\xbc\xaf\x27\x1c", b"BZh", b"\xfd7zXZ\x00")


@dataclass
class Budget:
    """Bytes still allowed to be unpacked, shared by the attachments of one mail."""
    bytes_left: int = MAX_BYTES


@dataclass
class Unpacked:
    files: list[tuple[str, bytes]] = field(default_factory=list)
    nested: bool = False  # an archive inside
    shut: set[str] = field(default_factory=set)  # why something was not opened


def _office(data: bytes) -> bool:
    """An OOXML or OpenDocument file: a zip that is a document, not an archive."""
    if _directory_too_big(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = set(archive.namelist())
    except _BROKEN:
        return False
    return "[Content_Types].xml" in names or "mimetype" in names


def archive_kind(data: bytes) -> str:
    """"zip", "gzip", "tar", "unsupported" (an archive we cannot open) or "" (not an archive)."""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "" if _office(data) else "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[257:262] == b"ustar":
        return "tar"
    return "unsupported" if data.startswith(_UNSUPPORTED) else ""


class _Walk:
    def __init__(self, passwords: list[str], budget: Budget):
        self.passwords = [p.encode() for p in passwords]
        self.budget = budget
        self.out = Unpacked()

    def read(self, stream, cap: int = MAX_FILE_BYTES) -> bytes | None:
        """The stream's bytes, None (and a limit) when they are over the cap or over what the mail may still unpack."""
        allowed = min(cap, self.budget.bytes_left)
        data = stream.read(allowed + 1)
        self.budget.bytes_left -= min(len(data), self.budget.bytes_left)
        if len(data) > allowed:
            self.out.shut.add(LIMIT)
            return None
        return data

    def full(self) -> bool:
        if len(self.out.files) < MAX_FILES:
            return False
        self.out.shut.add(LIMIT)
        return True

    def keep(self, name: str, data: bytes, depth: int) -> None:
        if self.full():
            return
        self.out.files.append((name, data))
        if archive_kind(data):
            self.out.nested = True
            self.open(data, name, depth + 1)

    def open(self, data: bytes, name: str, depth: int) -> None:
        kind = archive_kind(data)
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
            for info in archive.infolist():
                if self.full():
                    return
                if info.is_dir():
                    continue
                # bzip2 and LZMA members are decompressed without a bound on one read; AES (99) needs a dependency
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    self.out.shut.add(PASSWORD if info.compress_type == 99 else FORMAT)
                    continue
                try:
                    inner = self.member(archive, info)
                except _BROKEN:
                    self.out.shut.add(DAMAGED)
                    continue
                if inner is not None:
                    self.keep(info.filename, inner, depth)

    def member(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
        if not info.flag_bits & 0x1:
            with archive.open(info) as stream:
                return self.read(stream)
        for password in list(self.passwords):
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
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            inner = self.read(stream)
        if inner is None:
            return
        if archive_kind(inner) == "tar":  # a .tar.gz is one archive, not one inside another
            self.open(inner, name, depth)
        else:
            self.keep(name[:-3] if name.lower().endswith(".gz") else name, inner, depth)

    def open_tar(self, data: bytes, name: str, depth: int) -> None:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if self.full():
                    return
                if member.isfile():
                    if member.offset_data + member.size > len(data):
                        self.out.shut.add(DAMAGED)
                        return
                    inner = self.read(archive.extractfile(member))
                    if inner is not None:
                        self.keep(member.name, inner, depth)


def unpack(data: bytes, name: str, passwords: list[str], budget: Budget) -> Unpacked:
    walk = _Walk(passwords, budget)
    walk.open(data, name, 1)
    return walk.out
