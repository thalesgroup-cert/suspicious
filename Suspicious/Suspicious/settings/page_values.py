"""Which settings a person changed on the connector page, so seed_config (run at every deploy) keeps them.

A flat ``{dotted path: value}`` on the RuntimeConfig row. Every other field keeps following settings.json.
"""
from __future__ import annotations


def _leaves(node: dict, prefix: str = ""):
    for key, value in node.items():
        if isinstance(value, dict):
            yield from _leaves(value, f"{prefix}{key}.")
        else:
            yield f"{prefix}{key}", value


_MISSING = object()  # not there at all, unlike None: an instance removed on the page


def _get(node, path: str):
    for part in path.split("."):
        node = node.get(part, _MISSING) if isinstance(node, dict) else _MISSING
    return node


def _overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def record(page_values: dict, before: dict, sent: dict) -> dict:
    """``page_values`` plus what this save changed. The page sends every field, so only differences count."""
    changed = {path: value for path, value in _leaves(sent)
               if (_get(before, path) != value and not (_get(before, path) in (_MISSING, None) and value == ""))
               or page_values.get(path, value) != value}  # a record follows what the page saved last
    kept = {p: v for p, v in page_values.items() if not any(_overlap(p, c) for c in changed)}
    return {**kept, **changed}


def apply(file_value: dict, page_values: dict) -> dict:
    """Write the page's values over ``file_value`` in place. Returns those still needed: one the file now
    holds too is dropped, so the file leads that field again."""
    needed = {p: v for p, v in page_values.items() if _get(file_value, p) != v}
    for path, value in needed.items():
        *parents, leaf = path.split(".")
        node = file_value
        for part in parents:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        node[leaf] = value
    return needed
