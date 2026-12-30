"""End-to-end smoke test: real browser, real MCP server over stdio, public sites + a local fake portal.

It starts a *headless* Chrome with a throwaway profile on its own port (default 9450), so it never
touches your normal browser or your portal-mcp browser. Run:

    python tests/smoke_test.py                 # public sites + local fake portal
    python tests/smoke_test.py --skip-public   # offline: local fake portal only

Public sites used (read-only, plus an echo endpoint): httpbin.org, jsonplaceholder.typicode.com,
the-internet.herokuapp.com. The local fake portal simulates a single-page app that keeps a bearer
token in memory, an anti-CSRF header, an SSO sign-in page, a slow query and an API on another origin,
to prove that portal-mcp can use all of them without ever returning a secret.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from contextlib import AsyncExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from portal_mcp.launch import cdp_alive, launch_browser  # noqa: E402

TOKEN = "fake-" + secrets.token_hex(16)        # the "app's" bearer token: must never come back
COOKIE = "c-" + secrets.token_hex(12)          # an HttpOnly session cookie: must never come back
CSRF = "x-" + secrets.token_hex(12)            # an anti-CSRF header the app adds: must never come back
RECOVERY_KEY = "-".join(f"{secrets.randbelow(10**6):06d}" for _ in range(8))   # BitLocker-style key
SEEN = {"items_created": 0, "notes_created": 0, "auth_ok": 0, "auth_missing": 0}

PAGE = """<!doctype html><html><head><title>Fake portal</title></head><body>
<h1>Fake portal</h1><div id="out">loading</div><div id="prio">priority: none</div>
<label>Title <input name="title" aria-label="Title"></label>
<label>Password <input type="password" name="pw" aria-label="Password"></label>
<select aria-label="Priority" onchange="document.getElementById('prio').innerText='priority: '+this.value">
  <option>Low</option><option>High</option></select>
<button type="button" onclick="document.getElementById('out').innerText='clicked ' + Date.now()">Show time</button>
<button type="button" onclick="save()">Save item</button>
<p>""" + "Dashboard: 12 open tickets, 3 devices offline, 4 reports due, 2 alerts and 9 users in 3 groups. " * 8 + """</p>
<script>
const T = "__TOKEN__";   // a real SPA would keep this in memory after sign-in
const C = "__CSRF__";    // and this anti-CSRF value
const H = {Authorization: 'Bearer ' + T};
fetch('/api/me', {headers: H}).then(r => document.getElementById('out').innerText = 'loaded ' + r.status);
fetch('/api/heartbeat', {method: 'POST', headers: {...H, 'Content-Type': 'application/json'}, body: '{}'});
fetch('/capi/csrf', {headers: {'X-CSRF-Token': C}});
async function save() {
  await fetch('/api/items', {method: 'POST', headers: {...H, 'Content-Type': 'application/json'},
    body: JSON.stringify({title: document.querySelector('[name=title]').value, password: 'typed-secret'})});
}
</script></body></html>"""

SSO_PAGE = """<!doctype html><html><head><title>Sign in</title></head><body>
<button onclick="location='/sso-callback?next=' + encodeURIComponent('__NEXT__')">Sign in with SSO</button></body></html>"""

MEMBERS_OUT = """<!doctype html><html><head><title>Members</title></head><body>
<p>Please sign in to continue</p>
<button onclick="location='/sso-callback?next=%2Fmembers'">Sign in with SSO</button></body></html>"""

MEMBERS_IN = """<!doctype html><html><head><title>Members</title></head><body>
<h1>Members area</h1><p>""" + "Welcome back. Your queue, reports and devices are below. " * 12 + "</p></body></html>"

FORM = """<!doctype html><html><head><title>Form</title></head><body>
<form onsubmit="event.preventDefault(); n = (window.n || 0) + 1; window.n = n; document.getElementById('sub').innerText = 'submitted ' + n">
<label>Note <input name="note" aria-label="Note"></label><label>Other <input name="other" aria-label="Other"></label>
<button type="submit">Save</button></form><div id="sub">submitted 0</div>
<p>""" + "A form with two fields and a save button, long enough not to look like a sign-in page. " * 8 + "</p></body></html>"

LIST = {"record_count": 3, "tickets": [
    {"id": 1, "status": "Open", "client": {"name": "Alpha"}, "details": "a" * 300},
    {"id": 2, "status": "Closed", "client": {"name": "Beta"}, "details": "b" * 300},
    {"id": 3, "status": "Open", "client": {"name": "Gamma"}, "details": "c" * 300},
]}


class FakePortal(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype: str, extra_headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, extra_headers=()):
        self._send(code, json.dumps(obj).encode(), "application/json", extra_headers)

    def _html(self, html: str):
        self._send(200, html.encode(), "text/html")

    def _authed(self):
        ok = self.headers.get("Authorization") == f"Bearer {TOKEN}"
        SEEN["auth_ok" if ok else "auth_missing"] += 1
        return ok

    def _cookie(self, name_value: str) -> bool:
        return name_value in (self.headers.get("Cookie") or "")

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path == "/":
            self._html(PAGE.replace("__TOKEN__", TOKEN).replace("__CSRF__", CSRF))
        elif u.path == "/api/expired":   # as if the app's token had expired
            self._authed()
            self._json(401, {"error": "token expired"})
        elif u.path.startswith("/api/"):
            if not self._authed():
                return self._json(401, {"error": "unauthorized"})
            self._json(200, {"path": self.path, "ok": True, "access_token": TOKEN,
                             "nested": {"note": f"Bearer {TOKEN}"}, "items": [{"id": 1}, {"id": 2}]})
        elif u.path == "/set-cookie":
            self._json(200, {"ok": True}, [("Set-Cookie", f"fp_session={COOKIE}; HttpOnly; Path=/")])
        elif u.path == "/capi/csrf":
            if not self._cookie(f"fp_session={COOKIE}") or self.headers.get("X-CSRF-Token") != CSRF:
                return self._json(403, {"error": "missing csrf"})
            self._json(200, {"ok": True, "csrf": self.headers.get("X-CSRF-Token")})
        elif u.path.startswith("/capi/"):
            if not self._cookie(f"fp_session={COOKIE}"):
                return self._json(401, {"error": "no cookie"})
            self._json(200, {"user": "demo", "session_id": COOKIE, "echo_cookie": self.headers.get("Cookie")})
        elif u.path == "/open/slow":
            time.sleep(float(qs.get("s", ["3"])[0]))
            self._json(200, {"ok": True, "slow": True})
        elif u.path == "/open/gateway":
            self._json(504, {"error": "gateway timeout"})
        elif u.path == "/open/list":
            self._json(200, LIST)
        elif u.path == "/open/keys":
            self._json(200, {"info": f"recovery key {RECOVERY_KEY}", "ref": "order CUST-1234 shipped"})
        elif u.path == "/open/data":
            self._json(200, {"from": "the api host", "ok": True})
        elif u.path == "/sso":
            self._html(SSO_PAGE.replace("__NEXT__", qs.get("redirect_to", ["/"])[0]))
        elif u.path == "/sso-callback":
            nxt = qs.get("next", ["/"])[0]
            self._send(302, b"", "text/plain", [("Set-Cookie", "fp_sso=1; Path=/"), ("Location", nxt)])
        elif u.path == "/members":
            self._html(MEMBERS_IN if self._cookie("fp_sso=1") else MEMBERS_OUT)
        elif u.path == "/form":
            self._html(FORM)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode() or "{}"
        if self.path == "/capi/notes":
            if not self._cookie(f"fp_session={COOKIE}") or self.headers.get("X-CSRF-Token") != CSRF:
                return self._json(403, {"error": "missing csrf"})
            SEEN["notes_created"] += 1
            return self._json(201, {"created": json.loads(body)})
        if not self.path.startswith("/api/"):
            return self._json(404, {})
        if not self._authed():
            return self._json(401, {"error": "unauthorized"})
        if self.path == "/api/items":
            SEEN["items_created"] += 1
            return self._json(201, {"created": json.loads(body)})
        self._json(200, {"ok": True})


class Run:
    def __init__(self):
        self.ok = 0
        self.failed: list[str] = []
        self.outputs: list[str] = []

    def check(self, name: str, cond: bool, detail: str = ""):
        if cond:
            self.ok += 1
            print(f"  PASS  {name}")
        else:
            self.failed.append(name)
            print(f"  FAIL  {name}  {detail[:400]}")


def result(res) -> tuple[bool, dict | str, list]:
    is_error = bool(getattr(res, "is_error", None) or getattr(res, "isError", False))
    texts = [c.text for c in res.content if getattr(c, "type", "") == "text"]
    others = [c for c in res.content if getattr(c, "type", "") != "text"]
    raw = texts[0] if texts else ""
    try:
        data = json.loads(raw)
    except Exception:
        data = raw
    return is_error, data, others


async def main(args) -> int:
    work = Path(args.workdir or tempfile.mkdtemp(prefix="portal-mcp-smoke-"))
    work.mkdir(parents=True, exist_ok=True)
    if cdp_alive(args.port):
        print(f"Port {args.port} is already in use by a browser; pick another with --port.")
        return 2

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakePortal)
    fport = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    sites = {
        "fakeapp": {"url": f"http://localhost:{fport}", "auth": "app", "allow_writes": True,
                    "app_request": {"pattern": "**/api/me", "trigger": "reload", "write_pattern": "**/api/heartbeat"}},
        "fakecookie": {"url": f"http://127.0.0.1:{fport}", "allow_writes": True, "api_hosts": [f"localhost:{fport}"],
                       "sso_button": "Sign in with SSO"},
    }
    if not args.skip_public:
        sites.update({
            "httpbin": {"url": "https://httpbin.org", "allow_writes": True},
            "jsonph": {"url": "https://jsonplaceholder.typicode.com"},
            "herokuapp": {"url": "https://the-internet.herokuapp.com", "start_path": "/login"},
        })
    cfg_path = work / "sites.json"
    cfg_path.write_text(json.dumps({"cdp_url": f"http://127.0.0.1:{args.port}", "output_dir": str(work / "output"),
                                    "extra_secret_patterns": [r"CUST-\d{4}"], "check_for_updates": False,
                                    "sites": sites}, indent=1),
                        encoding="utf-8")

    print(f"Launching headless browser on 127.0.0.1:{args.port} (profile in {work})")
    proc = launch_browser(args.port, work / "profile", headless=True)
    run = Run()
    t_start = time.time()
    env = dict(os.environ, PORTAL_MCP_HOME=str(work))
    params = StdioServerParameters(command=sys.executable, args=["-m", "portal_mcp", "serve", "--config", str(cfg_path)],
                                   env=env, cwd=str(ROOT))
    try:
        async with AsyncExitStack() as stack:
            async def client() -> ClientSession:
                r, w = await stack.enter_async_context(stdio_client(params))
                sess = await stack.enter_async_context(ClientSession(r, w))
                await sess.initialize()
                return sess

            s = await client()

            async def call(tool, _session=None, **kw):
                t0 = time.time()
                err, data, other = result(await (_session or s).call_tool(tool, kw))
                run.outputs.append(json.dumps(data) if not isinstance(data, str) else data)
                return err, data, other, round(time.time() - t0, 2)

            async def write(**kw):
                """The two-step write: preview, then send with the confirm token."""
                like = {"like_call": kw["like_call"]} if kw.get("like_call") else {}
                err, prev, _, _ = await call("portal_write_preview", site=kw["site"], path=kw["path"],
                                             method=kw.get("method", "POST"), body=kw.get("body", ""), **like)
                if err:
                    return err, prev, [], 0
                return await call("portal_write", confirm=prev["confirm"], **kw)

            tools = {t.name: t for t in (await s.list_tools()).tools}
            print(f"\n{len(tools)} tools: {', '.join(sorted(tools))}")
            run.check("15 tools exposed", len(tools) == 15, str(sorted(tools)))
            wa = tools["portal_write"].annotations
            ga = tools["portal_get"].annotations
            run.check("portal_write is marked destructive", bool(getattr(wa, "destructive_hint", None) or getattr(wa, "destructiveHint", None)))
            run.check("portal_get is marked read-only", bool(getattr(ga, "read_only_hint", None) or getattr(ga, "readOnlyHint", None)))

            err, st, _, _ = await call("portal_status")
            run.check("portal_status: browser running", not err and st.get("running") is True, str(st))

            print("\nLocal fake portal (bearer token kept by the app)")
            err, d, _, sec = await call("portal_get", site="fakeapp", path="/api/items?x=1")
            run.check(f"app mode GET reuses the app's request ({sec}s)", not err and d.get("status") == 200 and d.get("via") == "app-request", str(d))
            run.check("token redacted in returned data", not err and "[REDACTED]" in d.get("data", "") and TOKEN not in json.dumps(d), str(d))
            err, d, _, sec = await call("portal_batch_get", site="fakeapp", paths=["/api/a", "/api/b", "/api/c"])
            run.check(f"app mode batch of 3 GETs reuses the kept app request, no reload ({sec}s)",
                      not err and [x["status"] for x in d["results"]] == [200, 200, 200]
                      and {x.get("via") for x in d["results"]} == {"app-request (reused)"}, str(d))
            err, d, _, sec = await call("portal_batch_get", batch={"fakeapp": ["/api/a"], "fakecookie": ["/capi/whoami"]})
            run.check(f"batch across two sites ({sec}s)",
                      not err and [x["site"] for x in d["results"]] == ["fakeapp", "fakecookie"]
                      and d["results"][0].get("status") == 200 and "error" not in d["results"][1], str(d))
            before = SEEN["items_created"]
            err, d, _, _ = await call("portal_write", site="fakeapp", path="/api/items", method="POST", body='{"title": "x"}', confirm="nope")
            run.check("portal_write without a valid preview token is refused", err and "confirm token" in str(d) and SEEN["items_created"] == before, str(d))
            err, d, _, _ = await call("portal_write_preview", site="fakeapp", path="/api/items", method="POST",
                                      body='{"title": "via app", "notify": true, "cc": "someone@example.org"}')
            run.check("portal_write_preview shows side effects and sends nothing",
                      not err and d.get("sent") is False and d.get("confirm") and SEEN["items_created"] == before
                      and any("someone@example.org" in x for x in d.get("possible_side_effects", [])), str(d))
            err, d, _, _ = await write(site="fakeapp", path="/api/items", method="POST", body='{"title": "via app"}')
            run.check("app mode write (reuses the app's POST)", not err and d.get("status") == 201 and SEEN["items_created"] == before + 1, str(d))
            err, d, _, sec = await write(site="fakeapp", path="/api/items", method="POST", body='{"title": "second"}')
            run.check(f"second app write reuses the kept request and is sent once ({sec}s)",
                      not err and d.get("status") == 201 and d.get("via") == "app-request (reused)"
                      and SEEN["items_created"] == before + 2, str(d))

            err, d, _, _ = await call("portal_get", site="fakecookie", path="/api/me")
            run.check("cookie mode on a header-auth API gets 401 + hint", not err and d.get("status") == 401 and "auth: app" in d.get("hint", ""), str(d))
            await call("portal_open", site="fakecookie", path="/set-cookie")
            err, d, _, _ = await call("portal_get", site="fakecookie", path="/capi/whoami")
            run.check("cookie mode GET sends the HttpOnly cookie", not err and d.get("status") == 200 and '"user": "demo"' in d.get("data", ""), str(d))
            run.check("cookie and session id redacted", COOKIE not in json.dumps(d), str(d))

            err, d, _, _ = await call("portal_open", site="fakecookie", path="/")
            run.check("portal_open returns text, session active", not err and "Fake portal" in d.get("text", "") and d.get("session") == "active", str(d))
            csrf_calls = [c for c in d.get("calls", []) if "/capi/csrf" in c["url"]] if not err else []
            err, d, _, _ = await call("portal_type", site="fakecookie", value="draft item", label="Title")
            run.check("portal_type into a normal field", not err, str(d))
            err, d, _, _ = await call("portal_type", site="fakecookie", value="x", label="Password")
            run.check("portal_type refuses a password field", err and "password" in str(d).lower(), str(d))
            # what the user or the browser's autofill would do: a password in the field, then "show password"
            made_up = "made-up-" + secrets.token_hex(6)
            await fill_password(args.port, made_up)
            err, d, _, _ = await call("portal_tree", site="fakecookie")
            run.check("portal_tree hides a typed password", not err and made_up not in json.dumps(d)
                      and "[REDACTED]" in d.get("tree", "") and "draft item" in d.get("tree", ""), str(d)[:400])
            await fill_password(args.port, made_up, reveal=True)
            err, d, _, _ = await call("portal_tree", site="fakecookie")
            run.check("portal_tree hides a password shown with 'show password'", not err and made_up not in json.dumps(d), str(d)[:400])
            err, d, _, _ = await call("portal_screenshot", site="fakecookie")
            run.check("portal_screenshot works with password fields masked", not err, str(d)[:300])
            err, d, _, _ = await call("portal_select", site="fakecookie", option="High", label="Priority")
            run.check("portal_select picks an option", not err and "priority: High" in d.get("text", ""), str(d))
            err, d, _, _ = await call("portal_click", site="fakecookie", role="button", name="Show time")
            run.check("portal_click", not err and "clicked" in d.get("text", "") and not d.get("writes_sent"), str(d))
            err, d, _, _ = await call("portal_press", site="fakecookie", key="Tab")
            run.check("portal_press", not err, str(d))
            err, d, _, _ = await call("portal_text", site="fakecookie", selector="#prio")
            run.check("portal_text with selector", not err and d.get("text") == "priority: High", str(d))
            before = SEEN["items_created"]
            err, d, _, _ = await call("portal_click_dry_run", site="fakecookie", role="button", name="Save item")
            blocked = d.get("blocked_requests", []) if not err else []
            run.check("dry run captures the POST without sending it",
                      not err and blocked and blocked[0]["method"] == "POST" and blocked[0]["url"].endswith("/api/items")
                      and SEEN["items_created"] == before, str(d))
            run.check("dry run redacts secrets in the body and lists side effects",
                      blocked and blocked[0]["body"].get("title") == "draft item" and blocked[0]["body"].get("password") == "[REDACTED]"
                      and blocked[0].get("possible_side_effects"), str(blocked))
            err, d, _, _ = await call("portal_click", site="fakecookie", role="button", name="Save item")
            ws = d.get("writes_sent", []) if not err else []
            run.check("a click that saves reports the write it sent",
                      SEEN["items_created"] == before + 1 and any(w["method"] == "POST" and w["url"].endswith("/api/items") for w in ws), str(d))

            print("\nImprovements: replay, filters, timeouts, CORS, sessions, locks, tabs, typing, audit")
            run.check("the page's anti-CSRF call was captured", bool(csrf_calls), "no /capi/csrf call")
            n = csrf_calls[-1]["n"] if csrf_calls else 0
            err, d, _, _ = await call("portal_get", site="fakecookie", path="/capi/csrf")
            run.check("without the app's headers the API refuses (403 + like_call hint)",
                      not err and d.get("status") == 403 and "like_call" in d.get("hint", ""), str(d))
            err, d, _, _ = await call("portal_get", site="fakecookie", path="/capi/csrf", like_call=n)
            run.check("like_call replays the app's headers (200) without returning them",
                      not err and d.get("status") == 200 and d.get("via", "").startswith("replay") and CSRF not in json.dumps(d), str(d))
            before = SEEN["notes_created"]
            err, d, _, _ = await write(site="fakecookie", path="/capi/notes", method="POST", body='{"text": "hello"}', like_call=n)
            run.check("write with like_call sends once with the app's headers",
                      not err and d.get("status") == 201 and SEEN["notes_created"] == before + 1, str(d))

            err, d, _, _ = await call("portal_get", site="fakecookie", path="/open/list",
                                      fields=["record_count", "tickets.id", "tickets.client.name"], where=["tickets.status=Open"])
            data = json.loads(d["data"]) if not err and d.get("data") else {}
            run.check("fields + where return only what was asked",
                      data == {"record_count": 3, "tickets": [{"id": 1, "client": {"name": "Alpha"}}, {"id": 3, "client": {"name": "Gamma"}}]}, str(d))
            err, d, _, sec = await call("portal_get", site="fakecookie", path="/open/slow?s=6", timeout_seconds=1)
            run.check(f"timeout_seconds stops a slow call with a clear error ({sec}s)",
                      not err and d.get("status") == 0 and d.get("timed_out") and "timeout_seconds" in d.get("hint", "") and sec < 4, str(d))
            err, d, _, _ = await call("portal_get", site="fakecookie", path="/open/gateway")
            run.check("504 gets a 'narrow the query' hint", not err and d.get("status") == 504 and "Narrow it" in d.get("hint", ""), str(d))
            err, d, _, _ = await call("portal_get", site="fakecookie", path=f"http://localhost:{fport}/open/data")
            run.check("API on another origin (CORS) works through the browser context",
                      not err and d.get("status") == 200 and d.get("via") == "browser-context" and "CORS" in d.get("note", ""), str(d))
            err, d, _, _ = await call("portal_get", site="fakecookie", path="/open/keys")
            run.check("BitLocker keys and configured patterns are redacted",
                      not err and RECOVERY_KEY not in json.dumps(d) and "CUST-1234" not in json.dumps(d) and "[REDACTED]" in d.get("data", ""), str(d))

            err, d, _, _ = await call("portal_open", site="fakeapp", path="/sso?redirect_to=%2Fdashboard")
            run.check("an /sso?redirect_to=... page is 'login_required'", not err and d.get("session") == "login_required", str(d))
            err, d, _, _ = await call("portal_open", site="fakeapp", path="/members")
            run.check("a page that only asks to sign in is 'login_required' (by content)",
                      not err and d.get("session") == "login_required" and "sign" in d.get("session_reason", ""), str(d))
            err, d, _, sec = await call("portal_get", site="fakeapp", path="/api/while-signed-out")
            run.check(f"the kept app request works while the tab shows a sign-in page, if the portal accepts it ({sec}s)",
                      not err and d.get("status") == 200 and d.get("via") == "app-request (reused)", str(d))
            err, d, _, sec = await call("portal_get", site="fakeapp", path="/api/expired")
            run.check(f"rejected kept request + sign-in page: fails fast with a clear error ({sec}s)",
                      err and "sign-in page" in str(d) and sec < 10, str(d))
            await call("portal_open", site="fakeapp", path="/")
            err, d, _, _ = await call("portal_open", site="fakecookie", path="/members")
            run.check("sso_button signs back in automatically",
                      not err and d.get("session") == "active" and d.get("session_renewed") and "Members area" in d.get("text", ""), str(d))

            slow = asyncio.create_task(call("portal_get", site="fakecookie", path="/open/slow?s=4"))
            await asyncio.sleep(0.3)
            err, d, _, fast_sec = await call("portal_get", site="fakeapp", path="/api/during-slow")
            _, _, _, slow_sec = await slow
            run.check(f"a slow call on one site does not block another site ({fast_sec}s vs {slow_sec}s)",
                      not err and d.get("status") == 200 and fast_sec < slow_sec - 1, str(d))
            # the same site: a long page load holds the tab, but a read with the kept app request needs no tab
            await call("portal_get", site="fakeapp", path="/api/warm-up")
            slow = asyncio.create_task(call("portal_open", site="fakeapp", path="/open/slow?s=4", wait_seconds=0))
            await asyncio.sleep(0.3)
            err, d, _, fast_sec = await call("portal_get", site="fakeapp", path="/api/during-page-load")
            _, _, _, slow_sec = await slow
            run.check(f"a long page load does not hold up an API read on the same site ({fast_sec}s vs {slow_sec}s)",
                      not err and d.get("status") == 200 and fast_sec < 2 and slow_sec >= 3.5, str(d))

            await call("portal_open", site="fakecookie", path="/?who=a")
            s2 = await client()
            err, d, _, _ = await call("portal_open", _session=s2, site="fakecookie", path="/?who=b")
            run.check("a second client gets its own tab", not err and "who=b" in d.get("url", ""), str(d))
            err, d, _, _ = await call("portal_text", site="fakecookie", selector="h1")
            run.check("the first client's tab was not taken over", not err and "who=a" in d.get("url", ""), str(d))

            await call("portal_open", site="fakecookie", path="/form")
            err, d, _, _ = await call("portal_type", site="fakecookie", value="first", label="Note", after="enter")
            run.check("after='enter' submits the form (the risk)", not err and "submitted 1" in d.get("text", ""), str(d))
            err, d, _, _ = await call("portal_type", site="fakecookie", value="second", label="Note", after="tab")
            run.check("after='tab' commits the field without submitting", not err and "submitted 1" in d.get("text", ""), str(d))
            err, d, _, _ = await call("portal_type", site="fakecookie", value="third", label="Other", after="blur")
            run.check("after='blur' leaves the field without submitting", not err and "submitted 1" in d.get("text", ""), str(d))

            err, a, _, _ = await call("portal_screenshot", site="fakecookie")
            err2, b, _, _ = await call("portal_screenshot", site="fakecookie")
            run.check("screenshots get unique file names", not err and not err2 and a["saved_to"] != b["saved_to"], f"{a} {b}")

            log_path = work / "output" / "audit.jsonl"
            log = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
            entries = [json.loads(x) for x in log.splitlines()]
            run.check("audit log records sent writes and writes caused by clicks",
                      any(e.get("phase") == "done" and e.get("status") == 201 for e in entries)
                      and any(e.get("event") == "write_observed" and e["url"].endswith("/api/items") for e in entries), log[:600])
            run.check("audit log has no secrets", "typed-secret" not in log and TOKEN not in log and CSRF not in log, log[:600])

            if not args.skip_public:
                print("\nPublic sites")
                err, d, _, sec = await call("portal_open", site="httpbin", path="/")
                calls = d.get("calls", []) if not err else []
                spec = [c for c in calls if "spec.json" in c["url"]]
                run.check(f"portal_open captures the page's JSON calls ({sec}s)", bool(spec), str(d)[:400])
                if spec:
                    err, d, _, _ = await call("portal_calls", site="httpbin", n=spec[-1]["n"], max_chars=2000)
                    run.check("portal_calls returns the captured JSON", not err and "paths" in d.get("data", ""), str(d)[:300])
                err, d, _, sec = await call("portal_get", site="jsonph", path="/todos/1")
                run.check(f"portal_get public JSON API ({sec}s)", not err and d.get("status") == 200 and "userId" in d.get("data", ""), str(d))
                err, d, _, sec = await call("portal_batch_get", site="jsonph", paths=["/todos/1", "/users/1", "/posts/1", "/comments/1"],
                                            fields=["id", "title"])
                run.check(f"portal_batch_get 4 GETs with fields ({sec}s)",
                          not err and all(x["status"] == 200 for x in d["results"]) and '"userId"' not in json.dumps(d), str(d)[:300])
                await call("portal_open", site="httpbin", path="/cookies/set?demo_pref=darkmode")
                err, d, _, _ = await call("portal_get", site="httpbin", path="/headers")
                run.check("echoed Cookie header is redacted", not err and d.get("status") == 200 and "darkmode" not in d.get("data", "")
                          and '"Cookie": "[REDACTED]"' in d.get("data", ""), str(d)[:500])
                err, d, _, _ = await call("portal_get", site="httpbin", path="/oauth/token")
                run.check("refuses token endpoints", err and "token endpoint" in str(d), str(d))
                err, d, _, _ = await call("portal_get", site="https://example.org", path="/")
                run.check("refuses unlisted sites", err and "Unknown site" in str(d), str(d))
                err, d, _, _ = await call("portal_get", site="jsonph", path="https://httpbin.org/get")
                run.check("refuses a foreign host inside a site", err and "not a host of site" in str(d), str(d))
                err, d, _, _ = await call("portal_write_preview", site="jsonph", path="/posts", body='{"title": "x"}')
                run.check("refuses writes when allow_writes is false", err and "Writes are disabled" in str(d), str(d))
                err, d, _, _ = await write(site="httpbin", path="/anything", method="POST",
                                           body='{"title": "hello", "password": "p4ss"}')
                run.check("portal_write to an echo endpoint", not err and d.get("status") == 200 and '"title": "hello"' in d.get("data", ""), str(d)[:400])
                run.check("secrets in the echoed write are redacted", "p4ss" not in json.dumps(d) and "darkmode" not in json.dumps(d), str(d)[:400])
                await call("portal_open", site="httpbin", path="/forms/post")
                err, d, _, _ = await call("portal_type", site="httpbin", value="Test Customer", label="Customer name")
                run.check("portal_type on a public form", not err, str(d))
                err, d, _, _ = await call("portal_tree", site="httpbin", max_chars=3000)
                run.check("portal_tree returns the accessibility tree", not err and "button" in d.get("tree", ""), str(d)[:300])
                err, d, other, _ = await call("portal_screenshot", site="httpbin")
                run.check("portal_screenshot returns an image and a file",
                          not err and other and Path(d["saved_to"]).exists(), str(d))
                err, d, _, _ = await call("portal_click_dry_run", site="httpbin", role="button", name="Submit order")
                b = d.get("blocked_requests", []) if not err else []
                run.check("dry run on a public form shows the POST it would send",
                          b and b[0]["method"] == "POST" and b[0]["url"].endswith("/post") and b[0]["body"].get("custname") == "Test Customer", str(d)[:400])
                err, d, _, _ = await call("portal_open", site="herokuapp", path="/login")
                run.check("a public sign-in page is 'login_required'", not err and d.get("session") == "login_required", str(d)[:300])
                err, d, _, _ = await call("portal_type", site="herokuapp", value="someone", label="Username")
                run.check("portal_type refuses sign-in pages", err and "sign-in page" in str(d), str(d))

            blob = "\n".join(run.outputs)
            run.check("no token, cookie, CSRF value or recovery key in ANY tool output",
                      TOKEN not in blob and COOKIE not in blob and CSRF not in blob and RECOVERY_KEY not in blob
                      and "darkmode" not in blob)
            run.check("fake portal saw the app's auth header on every reused call", SEEN["auth_ok"] >= 6, str(SEEN))
    finally:
        httpd.shutdown()
        await close_browser(args.port, proc)
        if not args.keep and not args.workdir:
            shutil.rmtree(work, ignore_errors=True)

    total = run.ok + len(run.failed)
    print(f"\n{run.ok}/{total} checks passed in {time.time() - t_start:.1f}s")
    if run.failed:
        print("FAILED: " + "; ".join(run.failed))
    return 0 if not run.failed else 1


async def fill_password(port: int, value: str, reveal: bool = False) -> None:
    """Type into the fake portal's password field from outside portal-mcp, as the user or autofill would."""
    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        b = await pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=10000)
        for p in b.contexts[0].pages:
            if await p.locator("input[name=pw]").count():
                await p.fill("input[name=pw]", value)
                if reveal:
                    await p.evaluate("document.querySelector('input[name=pw]').type = 'text'")
        # disconnect only: the browser keeps running for the rest of the test


async def close_browser(port: int, proc):
    try:
        from playwright.async_api import async_playwright

        async with async_playwright() as pw:
            b = await pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=5000)
            cdp = await b.new_browser_cdp_session()
            await cdp.send("Browser.close")
    except Exception:
        pass
    if proc is not None:
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9450, help="CDP port for the throwaway browser (not your real one)")
    ap.add_argument("--skip-public", action="store_true", help="only the local fake portal (no internet)")
    ap.add_argument("--workdir", help="keep profile, config and output here")
    ap.add_argument("--keep", action="store_true", help="do not delete the temp folder")
    sys.exit(asyncio.run(main(ap.parse_args())))
