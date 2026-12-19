"""The shape of a workflow: which block can run next, which were skipped, how a decision chooses a way out.

Pure data in, data out: the definition is JSON typed by a person, and mail values read by a decision are data, never code.
A block has a type (start, check, decision, end). Start has one way out, ``next``; a check leaves by ``done``, ``no_data``
or ``failed``; a decision has the ``way`` of each branch plus ``otherwise``. A way with no link goes to the end block.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import patterns

MAX_BLOCKS = 60
TYPES = ("start", "check", "decision", "end")
OPERATORS = ("is", "is_not", "at_least", "at_most", "contains")
OVERS = ("any", "all", "count")
JOINS = ("all", "any")
OTHERWISE = "otherwise"
CHECK_WAYS = ["done", "no_data", "failed"]


@dataclass(frozen=True)
class Problem:
    block: str  # "" when the problem is about the whole definition
    message: str


def _dicts(value) -> dict:
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, dict)} if isinstance(value, dict) else {}


def _blocks(definition) -> dict:
    return _dicts(definition.get("blocks")) if isinstance(definition, dict) else {}


def _ways(block: dict) -> list[str]:
    if block.get("type") == "check":
        return CHECK_WAYS
    if block.get("type") != "decision":
        return [] if block.get("type") == "end" else ["next"]  # a block of unknown type is reported once, not on every link
    branches = block.get("branches")
    named = [b["way"] for b in branches if isinstance(b, dict) and isinstance(b.get("way"), str)] if isinstance(branches, list) else []
    return [*named, OTHERWISE]


def _links(definition, blocks: dict) -> list[tuple[str, str, str]]:
    """(from, way, to) of the well-formed links between existing blocks, plus an implicit link to the end block from
    every way that has none."""
    raw = definition.get("links") if isinstance(definition, dict) else None
    links = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and all(isinstance(item.get(k), str) for k in ("from", "way", "to")) \
                and item["from"] in blocks and item["to"] in blocks:
            links.append((item["from"], item["way"], item["to"]))
    ends = [i for i, b in blocks.items() if b.get("type") == "end"]
    if len(ends) == 1:
        linked = {(a, w) for a, w, _ in links}
        links += [(i, w, ends[0]) for i, b in blocks.items() for w in _ways(b) if (i, w) not in linked]
    return links


def _known(blocks: dict, taken: dict) -> dict:
    """``taken`` with a way the block does not have read as its failure way, so that a run can still reach the end."""
    out = dict(taken)
    for block, way in taken.items():
        if block not in blocks:
            continue
        ways = _ways(blocks[block])
        if ways and way not in ways:
            out[block] = {"check": "failed", "decision": OTHERWISE}.get(str(blocks[block].get("type")), "next")
    return out


def _incoming(links) -> dict[str, list[tuple[str, str]]]:
    found: dict[str, list[tuple[str, str]]] = {}
    for a, w, b in links:
        found.setdefault(b, []).append((a, w))
    return found


def _skipped(blocks: dict, links, taken: dict) -> set[str]:
    """The unreached blocks: a block is unreached when it has incoming links and each comes from a finished block that
    chose another way, or from an unreached block. A block is looked at again only when one before it became unreached."""
    incoming, after = _incoming(links), {}
    for a, _, b in links:
        after.setdefault(a, []).append(b)
    unreached: set[str] = set()
    todo = list(blocks)
    while todo:
        block = todo.pop()
        if block in unreached or block in taken or block not in incoming:
            continue
        if all(a in unreached or (a in taken and taken[a] != w) for a, w in incoming[block]):
            unreached.add(block)
            todo += after.get(block, [])
    return unreached


def unreached(definition: dict, taken: dict[str, str]) -> set[str]:
    blocks = _blocks(definition)
    return _skipped(blocks, _links(definition, blocks), _known(blocks, taken))


def ready(definition: dict, taken: dict[str, str]) -> list[str]:
    """Blocks that can run now: every incoming link comes from a finished or unreached block and at least one was taken.
    The end block waits until every other block is finished or unreached."""
    blocks = _blocks(definition)
    links = _links(definition, blocks)
    taken = _known(blocks, taken)
    skipped = _skipped(blocks, links, taken)
    settled = skipped | set(taken)
    into = _incoming(links)
    out = []
    for block, body in blocks.items():
        if block in taken or block in skipped:
            continue
        incoming = into.get(block, [])
        if body.get("type") == "end":
            if all(i == block or i in settled for i in blocks) and any(a in taken and taken[a] == w for a, w in incoming):
                out.append(block)
        elif not incoming:
            if body.get("type") == "start":
                out.append(block)
        elif all(a in settled for a, _ in incoming) and any(a in taken and taken[a] == w for a, w in incoming):
            out.append(block)
    return out


def _compare(op: str, left, right) -> bool:
    try:
        if op == "is":
            return left == right
        if op == "is_not":
            return left != right
        if op == "at_least":
            return left >= right
        if op == "at_most":
            return left <= right
        if op == "contains":
            return right in left
    except TypeError:
        pass
    return False


def _holds(condition, results: dict) -> bool:
    if not isinstance(condition, dict):
        return False
    source, name = condition.get("block"), condition.get("output")
    items = results.get(source) if isinstance(source, str) and isinstance(results, dict) else None
    items = [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []
    op, value = condition.get("op"), condition.get("value")
    if not isinstance(name, str):
        return False
    over = condition.get("over", "any")
    if over == "count":
        if not any(name in i for i in items):
            return False
        return _compare(op, sum(1 for i in items if i.get(name)), value)
    hits = [name in i and _compare(op, i[name], value) for i in items]
    if over == "all":
        return bool(hits) and all(hits)
    return any(hits)


def decide(block: dict, results: dict[str, list[dict]]) -> str:
    """The way out of a decision: the first branch whose conditions hold, ``otherwise`` when none does."""
    branches = block.get("branches") if isinstance(block, dict) else None
    for branch in branches if isinstance(branches, list) else []:
        if not isinstance(branch, dict) or not isinstance(branch.get("conditions"), list) or not branch["conditions"]:
            continue
        held = [_holds(c, results) for c in branch["conditions"]]
        if (any(held) if branch.get("join") == "any" else all(held)):
            return str(branch.get("way"))
    return OTHERWISE


def _ancestors(links, block: str) -> set[str]:
    seen, todo = set(), [block]
    while todo:
        current = todo.pop()
        for a, _, b in links:
            if b == current and a not in seen:
                seen.add(a)
                todo.append(a)
    return seen


def _loop(links, blocks: dict, start: str) -> str | None:
    """The block a loop comes back to, found by a depth-first walk from the start block."""
    state: dict[str, int] = {}
    stack = [(start, iter([b for a, _, b in links if a == start]))]
    state[start] = 1
    while stack:
        node, children = stack[-1]
        for child in children:
            if state.get(child) == 1:
                return child
            if child not in state:
                state[child] = 1
                stack.append((child, iter([b for a, _, b in links if a == child])))
                break
        else:
            state[node] = 2
            stack.pop()
    return None


def validate(definition: dict, outputs: dict[str, dict[str, str]]) -> list[Problem]:
    """Everything wrong with a definition, as problems naming the block. Never raises: the definition is typed by a person."""
    found: list[Problem] = []
    if not isinstance(definition, dict):
        return [Problem("", "The workflow must be an object with blocks and links.")]
    outputs = outputs if isinstance(outputs, dict) else {}
    raw = definition.get("blocks")
    if not isinstance(raw, dict):
        return [Problem("", "The workflow has no blocks.")]
    if len(raw) > MAX_BLOCKS:  # the rest is not read: its cost grows with the size
        return [Problem("", f"A workflow can have at most {MAX_BLOCKS} blocks.")]
    blocks = {}
    for ident, body in raw.items():
        if not isinstance(ident, str) or not isinstance(body, dict):
            found.append(Problem(str(ident)[:60], "A block must be an object with a type."))
        else:
            blocks[ident] = body
    starts = [i for i, b in blocks.items() if b.get("type") == "start"]
    ends = [i for i, b in blocks.items() if b.get("type") == "end"]
    if len(starts) != 1:
        found.append(Problem("", "A workflow needs exactly one start block."))
    if len(ends) != 1:
        found.append(Problem("", "A workflow needs exactly one end block."))

    for ident, body in blocks.items():
        kind = body.get("type")
        if kind not in TYPES:
            found.append(Problem(ident, f"Unknown block type {str(kind)[:40]!r}."))
        elif kind == "check" and (not isinstance(body.get("check"), str) or body["check"] not in outputs):
            found.append(Problem(ident, f"Unknown check {str(body.get('check'))[:60]!r}."))
        elif kind == "check" and body["check"] == patterns.KEY and (why := patterns.problem(body)):
            found.append(Problem(ident, why))

    links = []
    raw_links = definition.get("links")
    if not isinstance(raw_links, list):
        found.append(Problem("", "The workflow has no list of links."))
        raw_links = []
    for item in raw_links:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in ("from", "way", "to")):
            found.append(Problem("", "A link needs from, way and to, each a block id or a way name."))
            continue
        a, way, b = item["from"], item["way"], item["to"]
        if a not in blocks or b not in blocks:
            missing = b if a in blocks else a
            found.append(Problem(a if a in blocks else "", f"A link goes to or from the unknown block {missing[:60]!r}."))
        elif way not in _ways(blocks[a]):
            found.append(Problem(a, f"The block has no way out named {way[:40]!r}."))
        elif blocks[b].get("type") == "start":
            found.append(Problem(b, "Nothing can link to the start block."))
        else:
            links.append((a, way, b))
    links += [(i, w, ends[0]) for i, b in blocks.items() if len(ends) == 1 for w in _ways(b)
              if (i, w) not in {(a, x) for a, x, _ in links}]

    if len(starts) == 1:
        loop = _loop(links, blocks, starts[0])
        if loop:
            found.append(Problem(loop, "The block is part of a loop: a path leads back to it."))
        reached, todo = {starts[0]}, [starts[0]]
        while todo:
            current = todo.pop()
            for a, _, b in links:
                if a == current and b not in reached:
                    reached.add(b)
                    todo.append(b)
        found += [Problem(i, "No path from the start block reaches this block.") for i in blocks if i not in reached]

    for ident, body in blocks.items():
        if body.get("type") == "decision":
            found += _check_decision(ident, body, blocks, links, outputs)
    return found


def _check_decision(ident: str, body: dict, blocks: dict, links, outputs: dict) -> list[Problem]:
    found = []
    branches = body.get("branches")
    if not isinstance(branches, list):
        return [Problem(ident, "A decision needs a list of branches.")]
    earlier = _ancestors(links, ident)
    names = [b["way"] for b in branches if isinstance(b, dict) and isinstance(b.get("way"), str)]
    for name in sorted({n for n in names if names.count(n) > 1}):
        found.append(Problem(ident, f"Two branches are named {name[:40]!r}: each way out needs its own name."))
    for branch in branches:
        if not isinstance(branch, dict) or not isinstance(branch.get("way"), str):
            found.append(Problem(ident, "A branch needs a way name."))
            continue
        if branch["way"] == OTHERWISE:
            found.append(Problem(ident, "A branch cannot be named 'otherwise': that is the way out when none matches."))
        if branch.get("join") not in JOINS:
            found.append(Problem(ident, f"Branch {branch['way'][:40]!r}: join must be 'all' or 'any'."))
        conditions = branch.get("conditions")
        if not isinstance(conditions, list) or not conditions:
            found.append(Problem(ident, f"Branch {branch['way'][:40]!r} has no condition."))
            continue
        for condition in conditions:
            found += _check_condition(ident, condition, blocks, earlier, outputs)
    return found


def _check_condition(ident: str, condition, blocks: dict, earlier: set, outputs: dict) -> list[Problem]:
    if not isinstance(condition, dict):
        return [Problem(ident, "A condition must be an object.")]
    source, name = condition.get("block"), condition.get("output")
    if condition.get("op") not in OPERATORS:
        return [Problem(ident, f"Unknown operator {str(condition.get('op'))[:40]!r}.")]
    if condition.get("over", "any") not in OVERS:
        return [Problem(ident, f"Unknown 'over' {str(condition.get('over'))[:40]!r}: use any, all or count.")]
    if not isinstance(source, str) or source not in blocks:
        return [Problem(ident, f"The condition reads the unknown block {str(source)[:60]!r}.")]
    if source not in earlier:
        return [Problem(ident, f"The condition reads {source!r}, which does not come earlier in the flow.")]
    check = blocks[source].get("check")
    declared = outputs.get(check) if blocks[source].get("type") == "check" and isinstance(check, str) else None
    if not isinstance(declared, dict) or not isinstance(name, str) or name not in declared:
        return [Problem(ident, f"The block {source!r} has no output named {str(name)[:60]!r}.")]
    if "value" not in condition:
        return [Problem(ident, f"The condition on {name!r} has no value.")]
    value = condition["value"]
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    count = condition.get("over") == "count"
    if (count or condition["op"] in ("at_least", "at_most")) and not number:
        return [Problem(ident, f"The condition on {name!r} needs a number.")]
    kind = declared[name]
    if condition["op"] == "contains" and (count or kind != "str"):
        return [Problem(ident, f"'contains' reads text only, not {name!r}.")]
    if not count and ((kind == "bool" and not isinstance(value, bool)) or (kind == "int" and not number)
                      or (kind == "str" and not isinstance(value, str))):
        return [Problem(ident, f"The condition on {name!r} needs a value of type {kind}.")]
    return []
