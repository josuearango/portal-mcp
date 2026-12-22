"""The browser side: connect to the user's dedicated Chrome over CDP and work inside portal tabs.

API calls run with the browser's own credentials, never with credentials read by portal-mcp:
  * cookie-based portals: fetch(url, {credentials: 'include'}) from the portal's tab;
  * header-based portals (bearer token kept by the web app): reuse one of the app's own requests
    with Playwright's route.fetch, so the app's header goes along;
  * an API host on another origin (blocked by CORS in the page) and replays of a call the app
    made: Playwright's request context of the browser, which adds the browser's cookies itself
    (and, for a replay, the headers of the app's request). portal-mcp never returns them.
"""
from __future__ import annotations

import asyncio
import atexit
import json
import os
import re
import secrets
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import Config, Site
from .heuristics import PAGE_PROBE_JS, login_page
from .safety import (
    WRITE_METHODS,
    is_noise_host,
    is_sensitive_url,
    redact,
    redact_body,
    redact_text,
    redact_url,
)

FETCH_JS = r"""async ([reqs, maxBytes, timeoutMs]) => Promise.all(reqs.map(async ([u, m, b, ct]) => {
  const t0 = performance.now();
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const o = {method: m, credentials: 'include', signal: ac.signal, headers: {'Accept': 'application/json, text/plain, */*'}};
    if (b !== null && b !== undefined && b !== '') { o.body = b; o.headers['Content-Type'] = ct || 'application/json'; }
    const r = await fetch(u, o);
    const t = await r.text();
    const out = {status: r.status, ms: Math.round(performance.now() - t0), contentType: r.headers.get('content-type') || '',
                 finalUrl: r.url, redirected: r.redirected, bytes: t.length};
    if (t.length > maxBytes) { out.tooLarge = true; out.text = ''; } else { out.text = t; }
    return out;
  } catch (e) {
    const timedOut = ac.signal.aborted;
    return {status: 0, ms: Math.round(performance.now() - t0), timedOut,
            error: timedOut ? 'timed out' : String(e).slice(0, 300)};
  } finally { clearTimeout(timer); }
}))"""

CLAIM_TTL = 1800  # seconds a tab stays reserved for the server that last used it
DROP_HEADERS = {"content-length", "cookie", "host", "connection", "transfer-encoding"}


class BrowserError(RuntimeError):
    pass


class Browser:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.owner = f"{os.getpid()}-{secrets.token_hex(3)}"   # this server process, for tab claims
        self._pw = None
        self._browser = None
        self._pages: dict[str, Any] = {}
        self._tids: dict[Any, str] = {}
        self._hooked: set[tuple[str, int]] = set()
        self.captures: dict[str, list[dict]] = defaultdict(list)
        self.writes: dict[str, list[dict]] = defaultdict(list)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._connect_lock = asyncio.Lock()
        atexit.register(self.release_claims)

    def lock(self, site: Site) -> asyncio.Lock:
        """One lock per site: a slow call on one portal never blocks another portal."""
        return self._locks[site.name]

    # ------------------------------------------------------------------ connection
    async def connect(self):
        async with self._connect_lock:
            if self._browser is not None and self._browser.is_connected():
                return self._browser
            from playwright.async_api import async_playwright

            if self._pw is None:
                self._pw = await async_playwright().start()
            try:
                self._browser = await self._pw.chromium.connect_over_cdp(self.cfg.cdp_url, timeout=30000)
            except Exception:
                try:
                    await self._pw.stop()
                except Exception:
                    pass
                self._pw = None
                raise BrowserError(
                    f"The portal-mcp browser is not running at {self.cfg.cdp_url}. Ask the user to start it with "
                    "`portal-mcp browser` (or scripts/launch-browser), sign in to their portals in that window, "
                    "and leave it open."
                ) from None
            self._pages.clear()
            self._tids.clear()
            self._hooked.clear()
            return self._browser

    async def close(self):
        """Disconnect (the browser itself keeps running)."""
        try:
            if self._browser is not None:
                await self._browser.close()
        except Exception:
            pass
        try:
            if self._pw is not None:
                await self._pw.stop()
        except Exception:
            pass
        self.release_claims()
        self._browser = self._pw = None
        self._pages.clear()

    async def is_running(self) -> bool:
        try:
            await self.connect()
            return True
        except BrowserError:
            return False

    async def context(self):
        b = await self.connect()
        if not b.contexts:
            raise BrowserError("The browser has no default context; restart it with `portal-mcp browser`.")
        return b.contexts[0]

    def open_tabs(self, ctx, site: Site) -> list:
        return [p for p in ctx.pages if urlparse(p.url).netloc.lower() == site.host]

    # ------------------------------------------------------------------ one tab per client
    # Several portal-mcp servers (one per agent) can share one browser. Each server claims the tabs it
    # works in (a small file per tab under state_dir), so two agents never drive the same tab.
    def _claim_file(self, tid: str) -> Path:
        return self.cfg.state_dir / "tab-claims" / (re.sub(r"[^A-Za-z0-9_-]", "_", tid) + ".json")

    def claimed_by_other(self, tid: str) -> bool:
        try:
            c = json.loads(self._claim_file(tid).read_text(encoding="utf-8"))
        except Exception:
            return False
        return c.get("owner") != self.owner and time.time() - float(c.get("at", 0)) < CLAIM_TTL

    def release_claims(self) -> None:
        """Free this server's tabs for other servers (called on exit)."""
        for tid in list(self._tids.values()):
            f = self._claim_file(tid)
            try:
                if json.loads(f.read_text(encoding="utf-8")).get("owner") == self.owner:
                    f.unlink()
            except Exception:
                pass

    def claim(self, tid: str) -> None:
        f = self._claim_file(tid)
        try:
            f.parent.mkdir(parents=True, exist_ok=True)
            tmp = f.with_suffix(f".{self.owner}.tmp")
            tmp.write_text(json.dumps({"owner": self.owner, "at": time.time()}), encoding="utf-8")
            os.replace(tmp, f)
        except Exception:
            pass

    async def _tid(self, ctx, p) -> str | None:
        if p in self._tids:
            return self._tids[p]
        try:
            cdp = await ctx.new_cdp_session(p)
            try:
                info = await cdp.send("Target.getTargetInfo")
            finally:
                await cdp.detach()
            self._tids[p] = info["targetInfo"]["targetId"]
            return self._tids[p]
        except Exception:
            return None

    async def page(self, site: Site, navigate: bool = True):
        """The tab used for a site: this server's tab, or an open tab of that host that no other server is
        using, or a new tab (on start_path unless navigate=False, for callers that navigate right away)."""
        ctx = await self.context()
        p = self._pages.get(site.name)
        if p is not None and not p.is_closed():
            tid = await self._tid(ctx, p)
            if tid is None or not self.claimed_by_other(tid):
                if tid:
                    self.claim(tid)
                return p
            del self._pages[site.name]  # another agent took this tab over: use another one
        mine = {id(x) for x in self._pages.values()}
        existing = []
        if self.cfg.reuse_tabs:
            for t in self.open_tabs(ctx, site):
                if id(t) in mine:
                    continue
                tid = await self._tid(ctx, t)
                if tid and self.claimed_by_other(tid):
                    continue
                existing.append(t)
        p = existing[0] if existing else await ctx.new_page()
        tid = await self._tid(ctx, p)
        if tid:
            self.claim(tid)
        if (site.name, id(p)) not in self._hooked:  # a tab picked up again keeps its listeners
            self._hooked.add((site.name, id(p)))
            p.on("response", lambda r, s=site: asyncio.ensure_future(self._capture(s, r)))
            p.on("request", lambda r, s=site: self._on_request(s, r))
        self._pages[site.name] = p
        if not existing and navigate:
            await p.goto(site.absolute(site.start_path), wait_until="domcontentloaded")
            await self.settle(p, 3)
        return p

    @staticmethod
    async def settle(p, seconds: float):
        try:
            await p.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass
        if seconds > 0:
            await p.wait_for_timeout(int(seconds * 1000))

    # ------------------------------------------------------------------ capture of what the page loads
    async def _capture(self, site: Site, r):
        try:
            url = r.url
            u = urlparse(url)
            if is_sensitive_url(url) or is_noise_host(u.netloc, self.cfg.extra_noise_hosts):
                return
            ct = (r.headers or {}).get("content-type", "")
            if "json" not in ct:
                return
            body = await r.body()
            note = None
            if len(body) > self.cfg.max_body_bytes:
                data, note = None, f"response too large ({len(body)} bytes); call it with portal_get(save=True)"
            else:
                try:
                    data = redact(json.loads(body), self.cfg.extra_secret_keys)
                except Exception:
                    return
            lst = self.captures[site.name]
            lst.append({
                "n": (lst[-1]["n"] + 1) if lst else 1,
                "time": time.strftime("%H:%M:%S"),
                "method": r.request.method,
                "status": r.status,
                "url": redact_url(url, self.cfg.extra_secret_keys),
                "bytes": len(body),
                "data": data,
                "note": note,
                "_request": r.request,   # kept in memory for portal_get/portal_write(like_call=n); never returned
            })
            del lst[: -self.cfg.max_captures_per_site]
        except Exception:
            pass

    def _on_request(self, site: Site, req):
        """Remember every write the tab sends (for the audit log and the 'writes_sent' of each action)."""
        try:
            if req.method not in WRITE_METHODS:
                return
            u = urlparse(req.url)
            if is_noise_host(u.netloc, self.cfg.extra_noise_hosts):
                return
            try:
                body = req.post_data
            except Exception:
                body = None
            lst = self.writes[site.name]
            lst.append({"n": (lst[-1]["n"] + 1) if lst else 1, "time": time.strftime("%H:%M:%S"),
                        "method": req.method, "url": redact_url(req.url, self.cfg.extra_secret_keys),
                        "body": redact_body(body, self.cfg.extra_secret_keys, 4000)})
            del lst[:-200]
        except Exception:
            pass

    def last_write(self, site: Site) -> int:
        lst = self.writes[site.name]
        return lst[-1]["n"] if lst else 0

    def writes_since(self, site: Site, since: int) -> list[dict]:
        return [w for w in self.writes[site.name] if w["n"] > since]

    def last_n(self, site: Site) -> int:
        lst = self.captures[site.name]
        return lst[-1]["n"] if lst else 0

    def calls_since(self, site: Site, since: int) -> list[dict]:
        return [
            {"n": c["n"], "method": c["method"], "status": c["status"], "bytes": c["bytes"], "url": c["url"][:240]}
            for c in self.captures[site.name]
            if c["n"] > since
        ]

    def captured(self, site: Site, n: int) -> dict:
        for c in self.captures[site.name]:
            if c["n"] == n:
                return c
        raise ValueError(f"Call {n} is not in the captured calls of {site.name!r} any more (only the last "
                         f"{self.cfg.max_captures_per_site} are kept). Open the page again with portal_open and "
                         "pick a fresh n from 'calls'.")

    # ------------------------------------------------------------------ page helpers
    async def text(self, p, selector: str | None, max_chars: int) -> str:
        loc = p.locator(selector).first if selector else p.locator("body")
        t = await loc.inner_text(timeout=10000)
        t = re.sub(r"[\u200b-\u200f\u00ad]", "", t)
        t = re.sub(r"[ \t]+\n", "\n", t)
        t = re.sub(r"\n\s*\n+", "\n\n", t).strip()
        return self._redact_page_text(t)[:max_chars]

    def _redact_page_text(self, t: str) -> str:
        """Pages that are raw JSON (an API URL opened in the tab) get the full JSON redaction."""
        start = min([i for i in (t.find("{"), t.find("[")) if i >= 0], default=-1)
        if 0 <= start <= 40:
            try:
                return json.dumps(redact(json.loads(t[start:]), self.cfg.extra_secret_keys), ensure_ascii=False, indent=1)
            except Exception:
                pass
        return redact_text(t)

    def session_state(self, site: Site, url: str) -> str:
        """From the URL only (cheap)."""
        return "login_required" if site.login_required(url) else "active"

    async def check_session(self, site: Site, p) -> tuple[str, str]:
        """From the URL and from what the page shows: ('active' | 'login_required', reason)."""
        if site.login_required(p.url):
            return "login_required", "sign-in URL"
        try:
            probe = await p.evaluate(PAGE_PROBE_JS)
        except Exception:
            return "active", ""
        why = login_page(probe.get("head", ""), int(probe.get("len", 0)), bool(probe.get("pw")), site.login_text)
        return ("login_required", why) if why else ("active", "")

    async def renew_sso(self, site: Site, p) -> bool:
        """Click the portal's own SSO button (opt-in per site with `sso_button`). Never types anything:
        it only works when the identity provider signs the user in without asking. True if signed in."""
        if not site.sso_button or urlparse(p.url).netloc.lower() != site.host:
            return False
        name = re.compile(re.escape(site.sso_button), re.I)
        loc = p.get_by_role("button", name=name)
        if not await loc.count():
            loc = p.get_by_role("link", name=name)
        if not await loc.count():
            loc = p.get_by_text(name)
        if not await loc.count():
            return False
        await loc.first.click(timeout=10000)
        for _ in range(25):
            await p.wait_for_timeout(1000)
            if urlparse(p.url).netloc.lower() == site.host:
                try:
                    await p.wait_for_load_state("domcontentloaded", timeout=5000)
                except Exception:
                    pass
                state, _ = await self.check_session(site, p)
                if state == "active":
                    return True
        return False

    # ------------------------------------------------------------------ API calls
    async def direct(self, p, reqs: list[tuple[str, str, str | None, str | None]], timeout_s: float) -> list[dict]:
        """fetch() from the page with the page's cookies. reqs: (url, method, body, content_type)."""
        res = await p.evaluate(FETCH_JS, [[list(r) for r in reqs], self.cfg.max_body_bytes, int(timeout_s * 1000)])
        for r, (u, m, _, _) in zip(res, reqs):
            r["url"], r["method"] = u, m
            r["via"] = "page-fetch"
        return res

    async def context_fetch(self, p, reqs: list[tuple[str, str, str | None, str | None]], timeout_s: float,
                            like=None, via: str = "browser-context") -> list[dict]:
        """Send requests through the browser's request context (not subject to CORS). The browser's cookies are
        added by Playwright; with `like` (a request the app made), that request's headers are reused too
        (anti-CSRF tokens, custom auth). portal-mcp never returns those headers or cookies."""
        ctx = await self.context()
        origin = "{0.scheme}://{0.netloc}".format(urlparse(p.url))
        if like is not None:
            base = {k: v for k, v in like.headers.items() if k.lower() not in DROP_HEADERS}
        else:
            base = {"accept": "application/json, text/plain, */*", "origin": origin, "referer": p.url}
        max_bytes = self.cfg.max_body_bytes

        async def one(url: str, method: str, body: str | None, ct: str | None) -> dict:
            t0 = time.time()
            h = dict(base)
            if body:
                h = {k: v for k, v in h.items() if k.lower() != "content-type"}
                h["content-type"] = ct or "application/json"
            try:
                resp = await ctx.request.fetch(url, method=method, headers=h, data=body if body else None,
                                               timeout=timeout_s * 1000, fail_on_status_code=False)
                try:
                    raw = await resp.body()
                    out = {"url": url, "method": method, "status": resp.status, "ms": int((time.time() - t0) * 1000),
                           "contentType": resp.headers.get("content-type", ""), "bytes": len(raw), "via": via}
                    if resp.url and resp.url != url:
                        out.update(finalUrl=resp.url, redirected=True)
                    if len(raw) > max_bytes:
                        out.update(tooLarge=True, text="")
                    else:
                        out["text"] = raw.decode("utf-8", errors="replace")
                    return out
                finally:
                    await resp.dispose()
            except Exception as e:
                msg = str(e)
                timed_out = "timeout" in msg.lower()
                return {"url": url, "method": method, "status": 0, "ms": int((time.time() - t0) * 1000), "via": via,
                        "timedOut": timed_out, "error": "timed out" if timed_out else msg[:300]}

        return list(await asyncio.gather(*[one(*r) for r in reqs]))

    async def via_app(self, p, site: Site, reqs: list[tuple[str, str, str | None, str | None]],
                      timeout_s: float) -> list[dict]:
        """Reuse one of the app's own requests (with its own auth header) to call our URLs.

        Reads use the first GET matching app_request.pattern; writes use the first POST/PUT/PATCH
        matching app_request.write_pattern (so the app's JSON content-type comes along). The app's
        own request then continues unchanged. Headers are never read or returned.
        """
        ar = site.app_request
        if ar is None:
            raise BrowserError(f"Site {site.name!r} has no app_request section in the config.")
        writing = any(m in WRITE_METHODS for _, m, _, _ in reqs)
        pattern = ar.write_pattern if writing else ar.pattern
        trigger = (ar.write_trigger or ar.trigger) if writing else ar.trigger
        if not pattern:
            raise BrowserError(
                f"Site {site.name!r} uses auth: app, so writes need app_request.write_pattern: the glob of a "
                "POST/PUT/PATCH request the web app itself sends (see the README, 'Header-auth portals')."
            )
        t = (trigger or "reload").strip()
        if t in ("reload", "none") or t.startswith("click:"):
            # Reloading (or clicking on) a sign-in page never makes the app send its API request.
            state, why = await self.check_session(site, p)
            if state == "login_required":
                raise BrowserError(
                    f"The {site.name} tab is on a sign-in page ({why}), so the app sends no request to reuse. Ask the "
                    "user to sign in in the portal-mcp browser window (or open a page of the portal with "
                    "portal_open), then retry."
                )
        loop = asyncio.get_running_loop()
        done: asyncio.Future = loop.create_future()
        state = {"used": False}
        max_bytes = self.cfg.max_body_bytes

        async def one(route, url: str, method: str, body: str | None) -> dict:
            t0 = time.time()
            try:
                kw: dict[str, Any] = {"url": url, "timeout": timeout_s * 1000}
                if method != route.request.method:
                    kw["method"] = method
                if writing:
                    kw["post_data"] = body or ""   # "" replaces the app's own body (never resend it)
                resp = await route.fetch(**kw)
                raw = await resp.body()
                ct = resp.headers.get("content-type", "")
                out = {"url": url, "method": method, "status": resp.status, "ms": int((time.time() - t0) * 1000),
                       "contentType": ct, "bytes": len(raw), "via": "app-request"}
                if len(raw) > max_bytes:
                    out.update(tooLarge=True, text="")
                else:
                    out["text"] = raw.decode("utf-8", errors="replace")
                return out
            except Exception as e:
                timed_out = "timeout" in str(e).lower()
                return {"url": url, "method": method, "status": 0, "ms": int((time.time() - t0) * 1000),
                        "timedOut": timed_out, "error": "timed out" if timed_out else str(e)[:300], "via": "app-request"}

        async def handler(route):
            req = route.request
            wanted = (req.method in WRITE_METHODS) if writing else (req.method == "GET")
            if state["used"] or not wanted or is_sensitive_url(req.url):
                await route.continue_()
                return
            state["used"] = True
            try:
                res = await asyncio.gather(*[one(route, u, m, b) for u, m, b, _ in reqs])
                if not done.done():
                    done.set_result(res)
            except Exception as e:  # pragma: no cover
                if not done.done():
                    done.set_exception(e)
            finally:
                try:
                    await route.continue_()
                except Exception:
                    pass

        await p.route(pattern, handler)
        try:
            await self._trigger(p, site, trigger)
            return await asyncio.wait_for(done, ar.timeout_seconds + timeout_s)
        except asyncio.TimeoutError:
            raise BrowserError(
                f"The app did not send a request matching {pattern!r} after trigger {trigger!r}. Use portal_open "
                "and look at 'calls' to pick a pattern the page really sends (or check that the session is active)."
            ) from None
        finally:
            try:
                await p.unroute(pattern, handler)
            except Exception:
                pass

    @staticmethod
    async def _trigger(p, site: Site, trigger: str):
        t = (trigger or "reload").strip()
        if t == "none":
            return
        if t == "reload":
            await p.reload(wait_until="domcontentloaded")
        elif t.startswith("click:"):
            await p.get_by_text(t[len("click:"):].strip(), exact=False).first.click(timeout=15000)
        else:
            await p.goto(site.absolute(t), wait_until="domcontentloaded")


def shape_result(r: dict, extra_keys, max_chars: int) -> dict:
    """Parse and redact one raw API result into what the agent sees."""
    out: dict[str, Any] = {
        "url": redact_url(r.get("url", ""), extra_keys),
        "method": r.get("method"),
        "status": r.get("status", 0),
        "ms": r.get("ms"),
        "via": r.get("via"),
    }
    if r.get("error"):
        out["error"] = redact_text(r["error"])
        if r.get("timedOut"):
            out["timed_out"] = True
        return out
    if r.get("redirected") and r.get("finalUrl"):
        out["final_url"] = redact_url(r["finalUrl"], extra_keys)
    out["bytes"] = r.get("bytes")
    if r.get("tooLarge"):
        out["note"] = "response larger than max_body_bytes; raise it in the config if you need it"
        out["data"] = None
        return out
    text = r.get("text") or ""
    try:
        out["data"] = redact(json.loads(text), extra_keys) if text.strip() else None
        out["_json"] = True
    except Exception:
        out["content_type"] = r.get("contentType", "")
        out["_raw_text"] = text[:20000]
        out["text"] = redact_text(text[: min(max_chars, 4000)])
        out["_json"] = False
    return out


COUNT_KEYS = ("record_count", "totalCount", "total_count", "total", "count", "page_no", "page_size", "@odata.count")


def summarize_counts(data: Any) -> dict:
    if isinstance(data, dict):
        return {k: data[k] for k in COUNT_KEYS if k in data and isinstance(data[k], (int, float, str))}
    if isinstance(data, list):
        return {"items": len(data)}
    return {}
