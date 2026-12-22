"""Server-level checks that need no browser: tool list, annotations, refusals, write previews, filters."""
import asyncio
import json
import time

import pytest

from portal_mcp.browser import Browser
from portal_mcp.config import Config, Site
from portal_mcp.server import build_server

READ_ONLY = {"portal_status", "portal_open", "portal_calls", "portal_get", "portal_batch_get",
             "portal_text", "portal_tree", "portal_screenshot"}
CHANGES_DATA = {"portal_write", "portal_click", "portal_type", "portal_select", "portal_press"}
NOT_SENT = {"portal_click_dry_run", "portal_write_preview"}


def _hint(ann, name):
    camel = name.split("_")[0] + "".join(w.title() for w in name.split("_")[1:])
    return getattr(ann, name, None) if getattr(ann, name, None) is not None else getattr(ann, camel, None)


def config(tmp_path=None, writes=False):
    kw = {}
    if tmp_path is not None:
        kw = {"output_dir": tmp_path / "out", "state_dir": tmp_path / "state"}
    return Config(cdp_url="http://127.0.0.1:9", **kw, sites={
        "demo": Site(name="demo", url="https://demo.example.com", allow_writes=writes),
        "other": Site(name="other", url="https://other.example.com"),
    })


def server(tmp_path=None, writes=False):
    return build_server(config(tmp_path, writes))


def test_tools_and_annotations():
    tools = {t.name: t for t in asyncio.run(server().list_tools())}
    assert set(tools) == READ_ONLY | CHANGES_DATA | NOT_SENT
    for name in READ_ONLY:
        assert _hint(tools[name].annotations, "read_only_hint") is True, name
    for name in CHANGES_DATA:
        assert _hint(tools[name].annotations, "read_only_hint") is False, name
        assert _hint(tools[name].annotations, "destructive_hint") is True, name
    for name in NOT_SENT:
        assert _hint(tools[name].annotations, "destructive_hint") is False, name


async def _call(mcp, tool, args):
    """(is_error, parsed result or error text)."""
    try:
        res = await mcp.call_tool(tool, args)
    except Exception as e:  # some SDK versions raise instead of returning is_error
        return True, str(e)
    if isinstance(res, tuple):  # (content, structured)
        res = res[0]
    content = getattr(res, "content", res)
    text = " ".join(getattr(c, "text", "") for c in content)
    err = bool(getattr(res, "is_error", None) or getattr(res, "isError", None))
    try:
        return err, json.loads(text)
    except Exception:
        return err, text


@pytest.mark.parametrize("tool, args, expected", [
    ("portal_write", {"site": "demo", "path": "/api/x", "body": "{}", "confirm": "x"}, "Writes are disabled"),
    ("portal_write_preview", {"site": "demo", "path": "/api/x", "body": "{}"}, "Writes are disabled"),
    ("portal_write", {"site": "nope", "path": "/api/x", "confirm": "x"}, "Unknown site"),
    ("portal_write_preview", {"site": "demo", "path": "/api/x", "method": "GET"}, "method must be one of"),
])
def test_write_refusals_need_no_browser(tool, args, expected):
    err, out = asyncio.run(_call(server(), tool, args))
    assert err and expected in str(out)


def test_write_needs_a_matching_one_time_preview(tmp_path):
    async def run():
        mcp = server(tmp_path, writes=True)
        args = {"site": "demo", "path": "/api/tickets/5/notes", "method": "POST",
                "body": json.dumps({"note": "done", "sendemail": True, "to": "user@client.example", "password": "p4ss"})}
        err, prev = await _call(mcp, "portal_write_preview", args)
        assert not err and prev["sent"] is False and prev["confirm"]
        assert prev["request"]["body"]["password"] == "[REDACTED]"
        assert any("user@client.example" in x for x in prev["possible_side_effects"])

        err, out = await _call(mcp, "portal_write", {**args, "confirm": "deadbeef"})
        assert err and "confirm token" in str(out)
        err, out = await _call(mcp, "portal_write", {**args, "body": "{}", "confirm": prev["confirm"]})
        assert err and "differ from the previewed request" in str(out)
        # Right token and arguments: it gets as far as the browser (not running here).
        err, out = await _call(mcp, "portal_write", {**args, "confirm": prev["confirm"]})
        assert err and "not running" in str(out)
        err, out = await _call(mcp, "portal_write", {**args, "confirm": prev["confirm"]})
        assert err and "confirm token" in str(out)  # used once
        log = (tmp_path / "out" / "audit.jsonl").read_text(encoding="utf-8")
        lines = [json.loads(x) for x in log.splitlines()]
        assert [x["phase"] for x in lines] == ["sending", "error"]  # the browser is not running here
        assert lines[0]["body"]["password"] == "[REDACTED]" and "not running" in lines[1]["error"]
        assert "p4ss" not in log

    asyncio.run(run())


def test_portal_calls_filters_and_unique_files(tmp_path):
    async def run():
        mcp = server(tmp_path)
        br = mcp._portal_browser
        data = {"record_count": 2, "tickets": [{"id": 1, "status": "Open", "client": {"name": "A"}, "big": "x" * 999},
                                               {"id": 2, "status": "Closed", "client": {"name": "B"}, "big": "y"}]}
        br.captures["demo"].append({"n": 1, "time": "00:00:00", "method": "GET", "status": 200,
                                    "url": "https://demo.example.com/api/tickets", "bytes": 10, "data": data,
                                    "note": None, "_request": None})
        err, out = await _call(mcp, "portal_calls", {"site": "demo", "n": 1, "fields": ["tickets.id", "tickets.client.name"],
                                                    "where": ["tickets.status=open"]})
        assert not err and json.loads(out["data"]) == {"tickets": [{"id": 1, "client": {"name": "A"}}]}
        assert out["record_count"] == 2
        many = await asyncio.gather(*[_call(mcp, "portal_calls", {"site": "demo", "n": 1, "save": True}) for _ in range(8)])
        paths = {o["saved_to"] for _, o in many}
        assert len(paths) == 8
        with open(next(iter(paths)), encoding="utf-8") as fh:
            assert json.load(fh) == data  # the file keeps the full JSON

    asyncio.run(run())


def test_locks_are_per_site():
    br = server()._portal_browser
    cfg = br.cfg
    assert br.lock(cfg.sites["demo"]) is br.lock(cfg.sites["demo"])
    assert br.lock(cfg.sites["demo"]) is not br.lock(cfg.sites["other"])


def test_tab_claims_between_servers(tmp_path):
    cfg = config(tmp_path)
    a, b = Browser(cfg), Browser(cfg)
    assert not a.claimed_by_other("T1")
    a.claim("T1")
    assert not a.claimed_by_other("T1") and b.claimed_by_other("T1")
    a._claim_file("T1").write_text(json.dumps({"owner": a.owner, "at": time.time() - 4000}), encoding="utf-8")
    assert not b.claimed_by_other("T1")  # stale claims expire
    b.claim("T1")
    assert a.claimed_by_other("T1")
    b._tids["page"] = "T1"
    a.release_claims()  # not a's claim: kept
    assert a.claimed_by_other("T1")
    b.release_claims()
    assert not a.claimed_by_other("T1")


def test_type_after_values():
    err, out = asyncio.run(_call(server(), "portal_type", {"site": "demo", "value": "x", "label": "Due", "after": "submit"}))
    assert err and "after must be one of" in str(out)
