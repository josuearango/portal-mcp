import pytest

from portal_mcp.query import parse_condition, pick, where

DATA = {
    "record_count": 3,
    "tickets": [
        {"id": 1, "status": "Open", "age": 5, "client": {"name": "Alpha", "notes": "x" * 50}, "tags": ["vip"]},
        {"id": 2, "status": "Closed", "age": 1, "client": {"name": "Beta", "notes": "y"}, "tags": []},
        {"id": 3, "status": "open", "age": 9, "client": {"name": "Gamma", "notes": "z"}, "tags": ["new", "vip"]},
    ],
    "byId": {"a": {"name": "A", "x": 1}, "b": {"name": "B", "x": 2}},
}


def test_pick_keeps_only_paths_and_walks_lists():
    out = pick(DATA, ["record_count", "tickets.id", "tickets[].client.name"])
    assert out == {"record_count": 3, "tickets": [{"id": 1, "client": {"name": "Alpha"}},
                                                  {"id": 2, "client": {"name": "Beta"}},
                                                  {"id": 3, "client": {"name": "Gamma"}}]}


def test_pick_wildcard_case_insensitive_and_root_list():
    assert pick(DATA, ["byid.*.name"]) == {"byId": {"a": {"name": "A"}, "b": {"name": "B"}}}
    assert pick(DATA["tickets"], ["id"]) == [{"id": 1}, {"id": 2}, {"id": 3}]
    assert pick(DATA, []) is DATA
    assert pick(DATA, ["tickets", "tickets.id"])["tickets"][0]["client"]["name"] == "Alpha"  # whole value kept


@pytest.mark.parametrize("cond, ids", [
    ("tickets.status=open", [1, 3]),            # case-insensitive equality
    ("tickets.status!=Open", [2]),
    ("tickets.age>3", [1, 3]),
    ("tickets.age<=5", [1, 2]),
    ("tickets.client.name~amm", [3]),
    ("tickets.client.name!~a", []),
    ("tickets.tags=vip", [1, 3]),               # any element of a list field
    ("tickets.id=2", [2]),
])
def test_where_filters_the_first_list(cond, ids):
    assert [t["id"] for t in where(DATA, [cond])["tickets"]] == ids


def test_where_and_pick_together():
    out = pick(where(DATA, ["tickets.status=Open", "tickets.age>6"]), ["tickets.id"])
    assert out == {"tickets": [{"id": 3}]}
    assert [t["id"] for t in where(DATA["tickets"], ["status=Closed"])] == [2]


def test_bad_conditions():
    with pytest.raises(ValueError):
        parse_condition("no operator here")
    with pytest.raises(ValueError):
        parse_condition("=value")
    assert parse_condition('a.b = "x y"') == (["a", "b"], "=", "x y")
    assert parse_condition("n>=3") == (["n"], ">=", 3)
