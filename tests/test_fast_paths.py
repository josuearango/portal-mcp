"""Field masking in portal_tree, batches across sites, the reused app request and its write rules, and
reconnecting after Playwright's helper died. Fakes stand in for the browser, so no browser is needed."""
import asyncio
import json
import time

import pytest

import portal_mcp.browser as browser_mod
import portal_mcp.server as server_mod
from portal_mcp.browser import BrowserError
from portal_mcp.config import AppRequest, Config, Site
from portal_mcp.server import build_server

from test_server import _call


def make(tmp_path, **sites):
    cfg = Config(cdp_url="http://127.0.0.1:9", output_dir=tmp_path / "out", state_dir=tmp_path / "state",
                 sites={n: Site(name=n, url=f"https://{n}.example.com", **kw) for n, kw in sites.items()})
    mcp = build_server(cfg)
    return mcp, mcp._portal_browser


class FakePage:
    def __init__(self, host, loc=None):
        self.url = f"https://{host}.example.com/"
        self.loc = loc
        self.frames = []

    def locator(self, selector):
        return self.loc

    def is_closed(self):
        return False


# --------------------------------------------------------------------------- portal_tree
class FakeRoleLocator:
    def __init__(self, secret):
        self.secret = secret

    async def evaluate_all(self, js):
        return self.secret


class FakeTreeLocator:
    def __init__(self, snap, secret_names):
        self.snap, self.secret_names = snap, secret_names
        self.first = self

    async def aria_snapshot(self, timeout=None):
        return self.snap

    def get_by_role(self, role, name=None, exact=None):
        return FakeRoleLocator(name in self.secret_names)


def test_portal_tree_hides_values_of_secret_fields(tmp_path):
    mcp, br = make(tmp_path, demo={})
    snap = "\n".join(['- textbox "User name": demo', '- textbox "Key": made-up-secret-9',
                      '- textbox "Password": made-up-pw-1', '- textbox "Title": a ticket title'])
    page = FakePage("demo", FakeTreeLocator(snap, {"Key"}))   # "Key" is type=password in the page

    async def fake_page(site, navigate=True):
        return page
    br.page = fake_page
    err, out = asyncio.run(_call(mcp, "portal_tree", {"site": "demo"}))
    assert not err
    tree = out["tree"]
    assert "made-up-secret-9" not in tree and "made-up-pw-1" not in tree
    assert "demo" in tree and "a ticket title" in tree


# --------------------------------------------------------------------------- batches across sites
def ok_json(u):
    return {"url": u, "method": "GET", "status": 200, "contentType": "application/json", "text": json.dumps({"u": u})}


def test_batch_across_sites_runs_in_parallel_and_isolates_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(server_mod, "TAB_MARGIN", 0)
    mcp, br = make(tmp_path, fast={}, slow={}, dead={}, stuck={})

    async def fake_page(site, navigate=True):
        if site.name == "dead":
            raise BrowserError("the tab of dead closed")
        return FakePage(site.name)

    async def fake_direct(p, reqs, t):
        host = p.url.split("//")[1].split(".")[0]
        await asyncio.sleep({"fast": 0.05, "slow": 0.6, "stuck": 30}[host])
        return [ok_json(u) for u, *_ in reqs]

    br.page, br.direct = fake_page, fake_direct
    t0 = time.time()
    err, out = asyncio.run(_call(mcp, "portal_batch_get", {
        "batch": {"fast": ["/api/a", "/api/b"], "slow": ["/api/c"], "dead": ["/api/d"], "stuck": ["/api/e"]},
        "timeout_seconds": 1}))
    took = time.time() - t0
    assert not err, out
    assert took < 2.5, took          # in parallel, and the stuck site is cut off at its own limit
    by = {s["site"]: s for s in out["sites"]}
    assert "error" not in by["fast"] and "error" not in by["slow"]
    assert "closed" in by["dead"]["error"] and "No answer from stuck" in by["stuck"]["error"]
    assert [r["site"] for r in out["results"]] == ["fast", "fast", "slow", "dead", "stuck"]
    assert json.loads(out["results"][2]["data"]) == {"u": "https://slow.example.com/api/c"}


def test_batch_input_checks(tmp_path):
    mcp, br = make(tmp_path, a={}, b={})
    for args, msg in [({"site": "a", "paths": ["/x"], "batch": {"b": ["/y"]}}, "not both"),
                      ({"batch": {"a": []}}, "non-empty list"),
                      ({"batch": {"nope": ["/x"]}}, "Unknown site"),
                      ({"paths": ["/x"]}, "Say which site"),
                      ({"batch": {"a": [f"/{i}" for i in range(26)]}}, "At most 25"),
                      ({"batch": {"a": ["/login"]}}, "sign-in or token")]:
        err, out = asyncio.run(_call(mcp, "portal_batch_get", args))
        assert err and msg in str(out), (args, out)


def test_batch_one_site_keeps_its_shape(tmp_path):
    mcp, br = make(tmp_path, a={})

    async def fake_page(site, navigate=True):
        return FakePage("a")

    async def fake_direct(p, reqs, t):
        return [ok_json(u) for u, *_ in reqs]

    br.page, br.direct = fake_page, fake_direct
    err, out = asyncio.run(_call(mcp, "portal_batch_get", {"site": "a", "paths": ["/api/1", "/api/2"]}))
    assert not err and out["site"] == "a" and len(out["results"]) == 2 and "sites" not in out


# --------------------------------------------------------------------------- the reused app request
class FakeResp:
    def __init__(self, status):
        self.status = status
        self.headers = {"content-type": "application/json"}

    async def body(self):
        return b'{"ok": true}'

    async def dispose(self):
        pass


class FakeRoute:
    """A request the app sent: each fetch returns the next status (0 means no answer)."""

    def __init__(self, method, statuses):
        self.request = type("R", (), {"method": method})()
        self.statuses = list(statuses)
        self.sent = []

    async def fetch(self, **kw):
        self.sent.append(kw)
        st = self.statuses.pop(0)
        if st == 0:
            raise TimeoutError("Timeout 1000ms exceeded")
        return FakeResp(st)


APP = {"auth": "app", "allow_writes": True,
       "app_request": AppRequest(pattern="**/api/**", write_pattern="**/api/**")}


def keep(br, site, kind, route):
    br._templates[(site, kind)] = {"route": route, "t": time.time(), "born": time.time(), "page": FakePage(site)}


async def write(mcp, body='{"note": "x"}'):
    args = {"site": "app", "path": "/api/items/1/notes", "method": "POST", "body": body}
    err, prev = await _call(mcp, "portal_write_preview", args)
    assert not err
    return await _call(mcp, "portal_write", {**args, "confirm": prev["confirm"]})


def fresh_counter(br, status=201):
    calls = []

    async def fresh(p, site, reqs, t, writing):
        calls.append(reqs)
        return [{"url": reqs[0][0], "method": reqs[0][1], "status": status, "contentType": "application/json",
                 "text": "{}", "via": "app-request"}]

    async def fake_page(site, navigate=True):
        return FakePage(site.name)

    br._via_app_fresh, br.page = fresh, fake_page
    return calls


def test_write_after_401_is_sent_once_more_with_a_fresh_app_request(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    route = FakeRoute("POST", [401])
    keep(br, "app", "write", route)
    calls = fresh_counter(br)
    err, out = asyncio.run(write(mcp))
    assert not err and out["status"] == 201 and "retried_after_401" in out
    assert len(route.sent) == 1 and len(calls) == 1
    assert route.sent[0]["post_data"] == '{"note": "x"}' and route.sent[0]["max_retries"] == 0
    assert ("app", "write") not in br._templates


def test_write_without_answer_is_never_sent_again(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    route = FakeRoute("POST", [0])
    keep(br, "app", "write", route)
    calls = fresh_counter(br)
    err, out = asyncio.run(write(mcp))
    assert not err and out["outcome"] == "unknown" and "portal_get" in out["note"]
    assert len(route.sent) == 1 and calls == []
    assert ("app", "write") not in br._templates
    log = [json.loads(x) for x in (tmp_path / "out" / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert log[-1]["outcome"] == "unknown"


@pytest.mark.parametrize("status", [200, 403, 500])
def test_other_write_answers_are_returned_as_they_are(tmp_path, status):
    mcp, br = make(tmp_path, app=APP)
    route = FakeRoute("POST", [status])
    keep(br, "app", "write", route)
    calls = fresh_counter(br)
    err, out = asyncio.run(write(mcp))
    assert not err and out["status"] == status and calls == [] and len(route.sent) == 1
    assert ("app", "write") in br._templates


def test_fresh_write_answered_401_is_not_retried(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    calls = fresh_counter(br, status=401)
    err, out = asyncio.run(write(mcp))
    assert not err and out["status"] == 401 and len(calls) == 1 and "retried_after_401" not in out


def test_reads_reuse_the_app_request_without_the_tab(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    route = FakeRoute("GET", [200, 200])
    keep(br, "app", "read", route)

    async def no_tab(site, navigate=True):
        raise AssertionError("the tab should not be needed")
    br.page = no_tab
    err, out = asyncio.run(_call(mcp, "portal_batch_get", {"site": "app", "paths": ["/api/a", "/api/b"]}))
    assert not err and [r["status"] for r in out["results"]] == [200, 200]
    assert {r["via"] for r in out["results"]} == {"app-request (reused)"}


def test_rejected_read_falls_back_to_a_fresh_app_request(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    keep(br, "app", "read", FakeRoute("GET", [401]))
    calls = fresh_counter(br, status=200)
    err, out = asyncio.run(_call(mcp, "portal_get", {"site": "app", "path": "/api/a"}))
    assert not err and out["status"] == 200 and len(calls) == 1
    assert ("app", "read") not in br._templates


def test_kept_app_request_expires(tmp_path):
    mcp, br = make(tmp_path, app=APP)
    s = br.cfg.sites["app"]
    keep(br, "app", "read", FakeRoute("GET", []))
    assert br.has_template(s)
    br._templates[("app", "read")]["t"] -= s.app_request.reuse_seconds + 1
    assert not br.has_template(s)
    s.app_request.reuse_seconds = 0
    keep(br, "app", "read", FakeRoute("GET", []))
    assert not br.has_template(s)


# --------------------------------------------------------------------------- dead connection
class FakeCDP:
    async def detach(self):
        pass


class FakeBrowser:
    def __init__(self, mode="ok"):
        self.mode = mode
        self.contexts = [object()]

    def is_connected(self):
        return True

    async def new_browser_cdp_session(self):
        if self.mode == "dead":
            raise RuntimeError("Target page, context or browser has been closed")
        if self.mode == "slow":
            await asyncio.sleep(1)
        return FakeCDP()


class FakePW:
    def __init__(self):
        self.stopped = False
        self.chromium = self

    async def connect_over_cdp(self, url, timeout=None):
        return FakeBrowser()

    async def stop(self):
        self.stopped = True


def test_reconnects_when_the_helper_process_died(tmp_path, monkeypatch):
    import playwright.async_api as pw_api

    _, br = make(tmp_path, a={})
    old_pw, new_pw = FakePW(), FakePW()

    class Starter:
        async def start(self):
            return new_pw

    monkeypatch.setattr(pw_api, "async_playwright", lambda: Starter())

    async def run():
        br._browser, br._pw = FakeBrowser("dead"), old_pw
        b = await br.connect()
        await asyncio.sleep(0.05)
        return b

    b = asyncio.run(run())
    assert b.mode == "ok" and br.reconnects == 1 and br._pw is new_pw and old_pw.stopped


def test_a_slow_browser_is_not_dead(tmp_path, monkeypatch):
    monkeypatch.setattr(browser_mod, "ALIVE_TIMEOUT", 0.05)
    _, br = make(tmp_path, a={})
    br._browser = FakeBrowser("slow")
    assert asyncio.run(br._alive()) is True
    br._browser = FakeBrowser("dead")
    br._checked = 0
    assert asyncio.run(br._alive()) is False
