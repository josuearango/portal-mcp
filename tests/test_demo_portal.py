"""The Acme Helpdesk demo portal: sign-in with a code, cookie session, JSON API, writes, and redaction."""
import http.cookiejar
import json
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from portal_mcp import demo_portal
from portal_mcp.heuristics import login_url, side_effects
from portal_mcp.safety import redact


@pytest.fixture()
def portal():
    srv = demo_portal.make_server(0, quiet=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    yield srv, base, opener
    srv.shutdown()
    srv.server_close()


def call(opener, url, data=None, method=None, ctype=None):
    body = None
    headers = {}
    if isinstance(data, dict) and ctype == "form":
        body, headers["Content-Type"] = urllib.parse.urlencode(data).encode(), "application/x-www-form-urlencoded"
    elif data is not None:
        body, headers["Content-Type"] = json.dumps(data).encode(), ctype or "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=5) as r:
            return r.status, r.geturl(), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.geturl(), e.read().decode()


def sign_in(srv, base, opener):
    status, url, page = call(opener, base + "/login", {"username": "demo", "password": "acme-demo"}, ctype="form")
    assert url.endswith("/login/verify") and "Enter your code" in page
    status, url, page = call(opener, base + "/login/verify", {"code": srv.state.last_code}, ctype="form")
    assert status == 200 and url == base + "/" and "Signed in as Demo Agent" in page


def test_sign_in_needs_password_and_code(portal):
    srv, base, opener = portal
    assert call(opener, base + "/api/tickets")[0] == 401
    status, url, page = call(opener, base + "/")
    assert url.endswith("/login") and "Sign in" in page and login_url(url)
    _, _, page = call(opener, base + "/login", {"username": "demo", "password": "nope"}, ctype="form")
    assert "Wrong user name or password" in page
    call(opener, base + "/login", {"username": "demo", "password": "acme-demo"}, ctype="form")
    _, _, page = call(opener, base + "/login/verify", {"code": "000000" if srv.state.last_code != "000000" else "111111"},
                      ctype="form")
    assert "wrong or expired" in page
    assert call(opener, base + "/api/me")[0] == 401
    sign_in(srv, base, opener)
    status, _, body = call(opener, base + "/api/me")
    assert status == 200 and json.loads(body)["name"] == "Demo Agent"
    call(opener, base + "/logout")
    assert call(opener, base + "/api/me")[0] == 401


def test_api_filters_and_ticket_details(portal):
    srv, base, opener = portal
    sign_in(srv, base, opener)
    _, _, body = call(opener, base + "/api/tickets?status=open&priority=high")
    data = json.loads(body)
    ids = [t["id"] for t in data["tickets"]]
    assert 1042 in ids and data["count"] == len(ids) >= 3
    assert all(t["status"] == "open" and t["priority"] == "high" for t in data["tickets"])
    closed = json.loads(call(opener, base + "/api/tickets?status=closed")[2])
    assert closed["count"] == 10 and all(t["closed_at"] for t in closed["tickets"])
    _, _, body = call(opener, base + "/api/tickets/1042")
    t = json.loads(body)
    assert t["client"] == "Cedar Ridge Law" and t["notes"] and t["actions"]["add_note"]["path"] == "/api/tickets/1042/notes"
    assert call(opener, base + "/api/tickets/9999")[0] == 404


def test_secrets_in_the_portal_are_redacted_by_portal_mcp(portal):
    srv, base, opener = portal
    sign_in(srv, base, opener)
    raw = call(opener, base + "/api/clients")[2]
    assert "Bluebird-Guest-2026" in raw  # the portal returns them ...
    shown = json.dumps(redact(json.loads(raw)))
    assert "Bluebird-Guest-2026" not in shown and "bb-7Qm2-xP9t-kL4w" not in shown  # ... portal-mcp never shows them
    assert "Maria Lopez" in shown


def test_writes(portal):
    srv, base, opener = portal
    sign_in(srv, base, opener)
    url = base + "/api/tickets/1042/notes"
    assert call(opener, url, {"text": "x"}, ctype="text/plain")[0] == 415
    assert call(opener, url, {"text": ""})[0] == 400
    assert call(opener, url, {"text": "x", "visibility": "internal", "notify_client": True})[0] == 400
    note = {"text": "Called the user; the laptop still needs a restart.", "visibility": "public", "notify_client": True}
    status, _, body = call(opener, url, note)
    assert status == 201 and json.loads(body)["client_notified"] is True
    t = json.loads(call(opener, base + "/api/tickets/1042")[2])
    assert t["notes"][-1]["text"] == note["text"] and t["notes"][-1]["visibility"] == "public"
    assert any("notify_client" in s for s in side_effects("POST", url, note))  # the preview warns about the email
    status, _, body = call(opener, base + "/api/tickets/1042", {"status": "closed"}, method="PATCH")
    assert status == 200 and json.loads(body)["closed_at"]
    assert call(opener, base + "/api/tickets/1042", {"status": "gone"}, method="PATCH")[0] == 400
    fresh = demo_portal.make_server(0, quiet=True)  # nothing is kept: a new server starts from the same data
    assert fresh.state.tickets[1042]["status"] == "open"
    fresh.server_close()


def test_pages_load_their_data_from_the_api(portal):
    srv, base, opener = portal
    sign_in(srv, base, opener)
    _, _, home = call(opener, base + "/")
    _, _, ticket = call(opener, base + "/tickets/1042")
    assert "fetch('/api/tickets'" in home and "fetch('/api/tickets/'+id" in ticket
    assert "DEMO · fake data" in home
