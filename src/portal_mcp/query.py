"""Server-side filtering of JSON results, so only the fields the agent needs come back.

fields: dot paths to keep. Lists are walked automatically, so "tickets.id" keeps the id of every
        ticket. "[]" is accepted and ignored ("tickets[].id"); "*" matches every key of an object
        (for maps keyed by id). Example: ["record_count", "tickets.id", "tickets.client.name"].
where:  conditions that filter the first list on their path. "tickets.status=Open" keeps the
        tickets whose status is Open. Operators: = (or ==), !=, ~ (contains, case-insensitive),
        !~, >, >=, <, <=. Several conditions are combined with AND.
"""
from __future__ import annotations

import json
import re
from typing import Any

COND = re.compile(r"^\s*(?P<path>[^=!~<>]+?)\s*(?P<op>==|!=|!~|>=|<=|=|~|>|<)\s*(?P<value>.*?)\s*$")


def _tokens(path: str) -> list[str]:
    return [t for t in path.replace("[]", "").strip().strip(".").split(".") if t]


def _key(obj: dict, k: str):
    """Exact key, or the same key in another case."""
    if k in obj:
        return k
    low = k.lower()
    for kk in obj:
        if str(kk).lower() == low:
            return kk
    return None


# ------------------------------------------------------------------ fields
def pick(data: Any, fields: list[str] | None) -> Any:
    """Keep only the given paths (structure is preserved; lists are mapped)."""
    paths = [f for f in (fields or []) if f and f.strip()]
    if not paths:
        return data
    tree: dict = {}
    for p in paths:
        node = tree
        toks = _tokens(p)
        for i, t in enumerate(toks):
            last = i == len(toks) - 1
            if last:
                node[t] = True
            else:
                nxt = node.get(t)
                if nxt is True:
                    break  # a shorter path already keeps the whole value
                node = node.setdefault(t, {})
    return _apply(data, tree)


def _apply(v: Any, tree) -> Any:
    if tree is True:
        return v
    if isinstance(v, list):
        return [_apply(x, tree) for x in v]
    if isinstance(v, dict):
        out: dict = {}
        for k, sub in tree.items():
            if k == "*":
                for kk, vv in v.items():
                    out[kk] = _apply(vv, sub)
                continue
            kk = _key(v, k)
            if kk is not None:
                out[kk] = _apply(v[kk], sub)
        return out
    return v


# ------------------------------------------------------------------ where
def parse_condition(cond: str) -> tuple[list[str], str, Any]:
    m = COND.match(cond or "")
    if not m or not _tokens(m["path"]):
        raise ValueError(f"Bad condition {cond!r}: use 'path op value', e.g. 'tickets.status=Open' or 'items.count>3'.")
    raw = m["value"]
    try:
        value = json.loads(raw)
    except Exception:
        value = raw.strip("'\"")
    return _tokens(m["path"]), m["op"], value


def where(data: Any, conditions: list[str] | None) -> Any:
    for c in [c for c in (conditions or []) if c and c.strip()]:
        toks, op, value = parse_condition(c)
        data = _filter(data, toks, op, value)
    return data


def _filter(v: Any, toks: list[str], op: str, value: Any) -> Any:
    if isinstance(v, list):
        return [x for x in v if _matches(_values(x, toks), op, value)]
    if isinstance(v, dict) and toks:
        k = _key(v, toks[0])
        if k is None:
            return v
        out = dict(v)
        out[k] = _filter(v[k], toks[1:], op, value)
        return out
    return v


def _values(v: Any, toks: list[str]) -> list:
    """All values at a path inside one item (lists inside the item are walked)."""
    if not toks:
        return v if isinstance(v, list) else [v]
    if isinstance(v, list):
        return [y for x in v for y in _values(x, toks)]
    if isinstance(v, dict):
        k = _key(v, toks[0])
        return _values(v[k], toks[1:]) if k is not None else []
    return []


def _num(x):
    if isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        return x
    try:
        return float(str(x))
    except Exception:
        return None


def _one(a: Any, op: str, b: Any) -> bool:
    if op in ("=", "=="):
        if a == b:
            return True
        return a is not None and b is not None and str(a).lower() == str(b).lower()
    if op in ("~", "!~"):
        hit = a is not None and str(b).lower() in str(a).lower()
        return hit if op == "~" else not hit
    x, y = _num(a), _num(b)
    if x is None or y is None:
        x, y = str(a), str(b)
        if a is None:
            return False
    return {">": x > y, ">=": x >= y, "<": x < y, "<=": x <= y}[op]


def _matches(values: list, op: str, value: Any) -> bool:
    if op == "!=":
        return not any(_one(a, "=", value) for a in values)
    if op == "!~":
        return all(_one(a, "!~", value) for a in values)
    return any(_one(a, op, value) for a in values)
