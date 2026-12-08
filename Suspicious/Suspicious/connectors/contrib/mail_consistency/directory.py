"""Look a person up in the company directory (LDAP), live, to learn whether a sender's display name is an active employee's.

Nothing is copied into our database: one bounded search per name, cached for a few minutes, so "active" is what the
directory says now. Which attributes hold the name and what "active" means are settings (the defaults follow the existing
LDAP code: ``displayName``, ``cn`` and ``(Tpresent=true)``). A failure means "unknown", never "no": the check then says nothing.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass

from django.core.cache import cache

from .thread import _fold

logger = logging.getLogger(__name__)

DEFAULT_NAME_ATTRS = ("displayName", "cn")
DEFAULT_ACTIVE_FILTER = "(Tpresent=true)"
CACHE_SECONDS = 600
SIZE_LIMIT = 25
TIMEOUT_SECONDS = 5
_TITLES = frozenset({"dr", "mr", "mrs", "ms", "prof", "m", "mme", "mlle", "sig", "sra", "sr", "dott", "ing", "phd", "jr"})


SELF_TEST_PAGE = 5


@dataclass(frozen=True)
class SelfTest:
    """What a small sample of the directory says about the settings (see ``Directory.self_test``)."""
    reachable: bool
    active: int  # active people found in the sample: 0 means the active filter (or the base DN) matches nobody
    named: int  # of the active people with a name attribute, how many have a full name there
    error: str = ""


@dataclass(frozen=True)
class Employee:
    name: str
    mails: tuple  # every address the directory holds for the person


def _parts(value):
    """The words of a person's name as (raw, folded) pairs, sorted, ignoring case, titles, punctuation and a bracketed note
    ("(Vendor)"); None when it cannot be a person's name: one word, digits, an address, or too many words."""
    if not value or "@" in str(value):
        return None
    text = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", str(value)[:200]).replace("'", "").replace("’", "")
    if any(c.isdigit() for c in text):
        return None
    pairs = {(t, _fold(t)) for t in re.split(r"[\W_]+", text.casefold()) if t}
    pairs = sorted(p for p in pairs if p[1] not in _TITLES)
    return pairs if 2 <= len(pairs) <= 6 else None


def normal_name(value) -> frozenset | None:
    """The parts of a person's name, ignoring case, accents, order, titles, punctuation and a bracketed note ("(Vendor)").
    None when it cannot be a person's name: one word, digits, an address, or too many words."""
    pairs = _parts(value)
    return frozenset(folded for _, folded in pairs) if pairs else None


def _text(raw) -> str:
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)


class Directory:
    """``connect`` returns a bound LDAP connection (default: the one the login uses); ``base_dn`` defaults to the login's."""

    def __init__(self, name_attrs=DEFAULT_NAME_ATTRS, active_filter=DEFAULT_ACTIVE_FILTER, connect=None, base_dn=None):
        self.name_attrs = tuple(name_attrs)
        self.active_filter = active_filter
        self._connect = connect
        self._base_dn = base_dn

    def _key(self, wanted: frozenset) -> str:
        raw = " ".join(sorted(wanted)) + "|" + ",".join(self.name_attrs) + "|" + self.active_filter
        return "mail_consistency:dir:" + hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _filter(self, pairs) -> str:
        """Every word of the name must appear in the same name attribute, in its own spelling or without accents (the
        directory may hold "Müller" while a mail shows "Muller"). Only letters reach the filter."""
        import ldap

        def word(attr, raw, folded):
            esc = ldap.filter.escape_filter_chars
            return f"({attr}=*{esc(raw)}*)" if raw == folded else f"(|({attr}=*{esc(raw)}*)({attr}=*{esc(folded)}*))"

        per_attr = "".join("(&" + "".join(word(attr, r, f) for r, f in pairs) + ")" for attr in self.name_attrs)
        return f"(&{self.active_filter}(|{per_attr}))"

    def _search(self, pairs):
        import ldap

        connection = self._connect() if self._connect else _login_connection()
        base = self._base_dn or _login_base_dn()
        try:
            return connection.search_ext_s(base, ldap.SCOPE_SUBTREE, self._filter(pairs),
                                           [*self.name_attrs, "mail"], sizelimit=SIZE_LIMIT, timeout=TIMEOUT_SECONDS)
        finally:
            if hasattr(connection, "unbind_s"):
                try:
                    connection.unbind_s()
                except Exception:  # noqa: BLE001 -- closing must not hide the answer
                    pass

    def _page(self, connection, filterstr, attrs):
        """One small page of entries: a paged search, so a big directory is not an error and nothing large is read."""
        import ldap
        from ldap.controls import SimplePagedResultsControl

        base = self._base_dn or _login_base_dn()
        control = SimplePagedResultsControl(True, size=SELF_TEST_PAGE, cookie="")
        msgid = connection.search_ext(base, ldap.SCOPE_SUBTREE, filterstr, attrs, serverctrls=[control], timeout=TIMEOUT_SECONDS)
        _, data, _, _ = connection.result3(msgid, timeout=TIMEOUT_SECONDS)
        return [(dn, attrs_) for dn, attrs_ in data or [] if dn]

    def self_test(self) -> SelfTest:
        """Does the configuration fit this directory? A wrong attribute or active filter finds nobody, which looks exactly like
        "no impersonation": so test it on a small sample of real entries instead of waiting for a silent failure."""
        try:
            connection = self._connect() if self._connect else _login_connection()
            try:
                active = self._page(connection, self.active_filter, ["mail"])
                has_name = "".join(f"({attr}=*)" for attr in self.name_attrs)
                named_rows = self._page(connection, f"(&{self.active_filter}(|{has_name}))", list(self.name_attrs))
            finally:
                if hasattr(connection, "unbind_s"):
                    try:
                        connection.unbind_s()
                    except Exception:  # noqa: BLE001 -- closing must not hide the answer
                        pass
        except Exception as exc:  # noqa: BLE001 -- any failure is a finding to report, not an error to raise
            return SelfTest(False, 0, 0, type(exc).__name__)
        named = sum(1 for _, attrs in named_rows if any(normal_name(_text(v)) for a in self.name_attrs for v in attrs.get(a, [])))
        return SelfTest(True, len(active), named)

    def employees_named(self, display_name) -> list[Employee] | None:
        """The active employees whose name is ``display_name``; [] when none or when it is not a person's name; None when the
        directory could not be asked."""
        pairs = _parts(display_name)
        if not pairs:
            return []
        wanted = frozenset(folded for _, folded in pairs)
        key = self._key(wanted)
        cached = cache.get(key)
        if cached is not None:
            return [Employee(name, tuple(mails)) for name, mails in cached]
        try:
            results = self._search(pairs)
        except Exception as exc:  # noqa: BLE001 -- an unreachable directory must not stop the analysis
            logger.warning("mail_consistency: the directory could not be asked (%s)", type(exc).__name__)
            return None
        found = []
        for dn, attrs in results or []:
            if dn is None:
                continue
            names = [_text(v) for attr in self.name_attrs for v in attrs.get(attr, [])]
            if any(normal_name(n) == wanted for n in names):
                found.append(Employee(names[0], tuple(_text(m).lower() for m in attrs.get("mail", []))))
        cache.set(key, [(e.name, list(e.mails)) for e in found], CACHE_SECONDS)
        return found


def _login_connection():
    from profiles.profiles_utils.ldap import Ldap

    return Ldap().initialize_ldap()


def _login_base_dn() -> str:
    from settings.config import get_section

    return get_section("authentication.ldap").get("base_dn", "")
