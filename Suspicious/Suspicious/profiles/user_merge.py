"""Merging the duplicate accounts of one person.

Two accounts are the same person when their addresses are the same after ``normalize_email`` (case and the domain aliases of
settings.json). Only active accounts are paired, so a merged secondary, which is deactivated and never deleted, does not come
back, and a second run finds nothing to do. The canonical account is the SSO one (named by an employee id rather than an
address); two feeder accounts keep the one on the canonical address. Anything not clear-cut (three accounts, two SSO accounts,
two alike, a staff or superuser secondary) is listed and left for a person to decide.

Every step both describes and does its work from the same code, so a dry run and an apply cannot differ. An apply is one
transaction per pair: a conflict nobody planned for rolls that pair back and is reported, and the other pairs still merge.

What moves: every foreign key to the user, except the cases below. What does not: the reserved role groups, direct
permissions and tokens of the secondary (it is deactivated, and Knox refuses an inactive user's token). The profile, the CISO
profile and the monthly stats have a uniqueness rule and are merged by hand-written steps."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db import DatabaseError, transaction

from profiles.email_identity import normalize_email
from profiles.profiles_utils.ldap import RESERVED_GROUP_NAMES, Ldap

logger = logging.getLogger(__name__)
User = get_user_model()

# Relations with a uniqueness rule or a security meaning, each handled by its own step below (or left alone, for tokens).
SPECIAL = (("profiles.UserProfile", "user"), ("profiles.CISOProfile", "user"),
           ("profiles.UserReportTemplate", "user"),
           ("dashboard.UserCasesMonthlyStats", "user"), ("knox.AuthToken", "user"))


class MergeConflict(Exception):
    """A relation that cannot be moved safely."""


@dataclass
class Duplicates:
    identity: str
    users: list
    canonical: object = None
    secondary: object = None
    skip: str | None = None
    notes: list = field(default_factory=list)


# --- the relations --------------------------------------------------------------------------------------------------------
def special_relations() -> list[tuple]:
    return [(apps.get_model(label), name) for label, name in SPECIAL]


def relations() -> list[tuple]:
    """(model, field name) for every reverse relation to the user model."""
    return [(rel.related_model, rel.field.name) for rel in User._meta.related_objects]


def _unique_on(model, name: str) -> bool:
    f = model._meta.get_field(name)
    if f.unique:
        return True
    if any(name in group for group in model._meta.unique_together):
        return True
    return any(name in (getattr(c, "fields", None) or ()) for c in model._meta.constraints)


def relations_needing_a_decision() -> list[tuple]:
    """Relations that are neither a plain foreign key nor handled by a step: many-to-many, or with a uniqueness rule."""
    special = {(m, n) for m, n in special_relations()}
    out = []
    for rel in User._meta.related_objects:
        pair = (rel.related_model, rel.field.name)
        if pair in special:
            continue
        if rel.many_to_many or _unique_on(*pair):
            out.append(pair)
    return out


def _movable() -> list[tuple]:
    special = {(m, n) for m, n in special_relations()}
    return [p for p in relations() if p not in special]


def _move_relation(model, field_name: str, secondary, canonical) -> int:
    return model._base_manager.filter(**{field_name: secondary}).update(**{field_name: canonical})


# --- pairing ---------------------------------------------------------------------------------------------------------------
def _identity(user) -> str | None:
    for value in (user.email, user.username):
        if isinstance(value, str) and "@" in value:
            return normalize_email(value)
    return None


def find_duplicate_groups(identity: str | None = None) -> list[Duplicates]:
    wanted = normalize_email(identity) if identity else None
    by_identity: dict[str, list] = {}
    for user in User.objects.filter(is_active=True).order_by("date_joined", "id"):
        key = _identity(user)
        if key and (wanted is None or key == wanted):
            by_identity.setdefault(key, []).append(user)
    groups = []
    for key, users in sorted(by_identity.items()):
        if len(users) < 2:
            continue
        group = Duplicates(key, users)
        if len(users) > 2:
            group.skip = "three or more active accounts share this address; choose by hand"
        else:
            named_by_id = [u for u in users if "@" not in u.username]
            if len(named_by_id) == 1:
                group.canonical = named_by_id[0]
            elif len(named_by_id) > 1:
                group.skip = "more than one account is named by an id rather than an address; choose by hand"
            else:
                on_canonical = [u for u in users if (u.email or u.username).strip().lower() == key]
                if len(on_canonical) == 1:
                    group.canonical = on_canonical[0]
                else:
                    group.skip = "the two accounts look alike; choose by hand"
            if group.canonical is not None:
                group.secondary = next(u for u in users if u != group.canonical)
                if group.secondary.is_superuser or group.secondary.is_staff:
                    group.skip = "the secondary account is privileged (staff or superuser); merge it by hand"
        groups.append(group)
    return groups


# --- the steps (each describes, and does when apply is set) --------------------------------------------------------------
def _row(ctx, action, detail="", count=0, status=None):
    return {"pair": ctx["pair"], "identity": ctx["identity"], "canonical": ctx["canonical"].username,
            "secondary": ctx["secondary"].username, "action": action, "detail": detail, "count": count,
            "status": status or ("applied" if ctx["apply"] else "planned")}


def _relations_step(ctx):
    rows = []
    for model, name in _movable():
        count = model._base_manager.filter(**{name: ctx["secondary"]}).count()
        if count:
            if ctx["apply"]:
                _move_relation(model, name, ctx["secondary"], ctx["canonical"])
            rows.append(_row(ctx, f"move {model._meta.label}.{name}", count=count))
    return rows


def _stats_step(ctx):
    model = apps.get_model("dashboard.UserCasesMonthlyStats")
    counters = [f.name for f in model._meta.concrete_fields if f.get_internal_type() in
                {"PositiveIntegerField", "IntegerField", "BigIntegerField", "PositiveBigIntegerField", "SmallIntegerField"} and not f.primary_key]
    rows = []
    for stat in model._base_manager.filter(user=ctx["secondary"]).order_by("year", "month"):
        month = f"{stat.year}-{stat.month}"
        values = {c: getattr(stat, c) for c in counters if getattr(stat, c)}
        mine = model._base_manager.filter(user=ctx["canonical"], month=stat.month, year=stat.year).first()
        if mine is None:
            if ctx["apply"]:
                model._base_manager.filter(pk=stat.pk).update(user=ctx["canonical"])
            rows.append(_row(ctx, "move stats month", f"{month}: {values}", 1))
        else:
            if ctx["apply"]:
                for c in counters:
                    setattr(mine, c, getattr(mine, c) + getattr(stat, c))
                mine.save()
                stat.delete()
            rows.append(_row(ctx, "add stats month", f"{month}: {values}", 1))
    return rows


def _profile_step(model):
    def step(ctx):
        theirs = model._base_manager.filter(user=ctx["secondary"]).first()
        if theirs is None:
            return []
        mine = model._base_manager.filter(user=ctx["canonical"]).first()
        label = model._meta.label
        if mine is None:
            if ctx["apply"]:
                model._base_manager.filter(pk=theirs.pk).update(user=ctx["canonical"])
            return [_row(ctx, f"move profile {label}", count=1)]
        filled, dropped = [], []
        for f in model._meta.concrete_fields:
            if f.primary_key or f.name == "user" or f.get_internal_type() not in {"CharField", "TextField"}:
                continue
            mine_v, theirs_v = getattr(mine, f.name), getattr(theirs, f.name)
            if theirs_v and not mine_v:
                filled.append(f.name)
                if ctx["apply"]:
                    setattr(mine, f.name, theirs_v)
            elif theirs_v and mine_v and theirs_v != mine_v:
                dropped.append(f"{f.name}={theirs_v!r}")
        if ctx["apply"]:
            mine.save()
            theirs.delete()
        return [_row(ctx, f"merge profile {label}", f"filled: {', '.join(filled) or '-'}; dropped: {', '.join(dropped) or '-'}", 1)]
    return step


def _groups_step(ctx):
    names = set(ctx["secondary"].groups.values_list("name", flat=True))
    have = set(ctx["canonical"].groups.values_list("name", flat=True))
    add = sorted(names - RESERVED_GROUP_NAMES - have)
    left = sorted(names & RESERVED_GROUP_NAMES)
    rows = []
    if add:
        if ctx["apply"]:
            ctx["canonical"].groups.add(*Group.objects.filter(name__in=add))
        rows.append(_row(ctx, "add groups", ", ".join(add), len(add)))
    if left:
        rows.append(_row(ctx, "groups left out", ", ".join(left), len(left)))
    return rows


def _permissions_step(ctx):
    codes = sorted(ctx["secondary"].user_permissions.values_list("codename", flat=True))
    return [_row(ctx, "permissions left out", ", ".join(codes), len(codes))] if codes else []


def _deactivate_step(ctx):
    if ctx["apply"]:
        ctx["secondary"].is_active = False
        ctx["secondary"].save(update_fields=["is_active"])
    s = ctx["secondary"]
    return [_row(ctx, "deactivate secondary", f"kept as username={s.username!r} email={s.email!r}; tokens stay on it and stop working", 1)]


def _report_template_step(ctx):
    """A stored template's object key names its owner, so it cannot move: it stays on the secondary."""
    model = apps.get_model("profiles.UserReportTemplate")
    if not model._base_manager.filter(user=ctx["secondary"]).exists():
        return []
    return [_row(ctx, "leave report template", "its stored key is bound to the secondary account; upload it again on the canonical one", 1)]


STEPS = (_relations_step, _stats_step, _profile_step(apps.get_model("profiles.UserProfile")),
         _profile_step(apps.get_model("profiles.CISOProfile")), _report_template_step, _groups_step, _permissions_step, _deactivate_step)


def _directory_rows(ctx):
    """(rows, stop). Compare the canonical account's id with the directory ``uid`` of that address."""
    canonical = ctx["canonical"]
    if "@" in canonical.username:
        return [_row(ctx, "directory check", "the canonical account is named by an address: no uid to compare")], False
    uids = Ldap.directory_uids(ctx["identity"])
    if uids is None:
        return [_row(ctx, "directory check", "the directory could not be searched: not checked")], False
    if not uids:
        return [_row(ctx, "directory check", "no directory entry for this address: not checked")], False
    if canonical.username.lower() in {u.lower() for u in uids}:
        return [_row(ctx, "directory check", f"uid {canonical.username} matches")], False
    return [_row(ctx, "directory check", f"directory uid {', '.join(uids)} differs from {canonical.username}: not merged", status="skipped")], True


def merge_all(apply: bool = False, identity: str | None = None, limit: int | None = None, check_directory: bool = False) -> list[dict]:
    rows: list[dict] = []
    groups = find_duplicate_groups(identity)
    for number, group in enumerate(groups[:limit] if limit else groups, start=1):
        if group.skip:
            users = ", ".join(u.username for u in group.users)
            rows.append({"pair": number, "identity": group.identity, "canonical": "", "secondary": users, "action": "skip",
                         "detail": group.skip, "count": 0, "status": "skipped"})
            continue
        ctx = {"pair": number, "identity": group.identity, "canonical": group.canonical, "secondary": group.secondary, "apply": apply}
        if check_directory:
            checked, stop = _directory_rows(ctx)
            if stop:
                rows += checked
                continue
        else:
            checked = []
        try:
            with transaction.atomic():
                made = list(checked)
                for step in STEPS:
                    made += step(ctx)
        except (DatabaseError, MergeConflict) as exc:
            logger.exception("merge of %s failed and was rolled back", group.identity)
            rows.append(_row(ctx, "merge", f"rolled back: {type(exc).__name__}: {exc}", status="failed"))
            continue
        for r in made:
            logger.info("%s %s <- %s: %s %s (%s)", r["status"], r["canonical"], r["secondary"], r["action"], r["detail"], r["count"])
        rows += made
    return rows
