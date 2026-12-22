"""Acme Helpdesk: a fake service-desk portal to try portal-mcp safely, or to record a demo.

    portal-mcp demo            # http://127.0.0.1:8765, reachable from this computer only

It behaves like a small real portal: a sign-in page with a password and a one-time code (printed in the
terminal), a cookie session, a web app that loads its data from an internal JSON API, and writes (a note on
a ticket, a status change). Every client, ticket and secret in it is made up, and it keeps nothing on disk.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USER, PASSWORD, AGENT = "demo", "acme-demo", "Demo Agent"
DEFAULT_PORT = 8765
SESSION_SECONDS = 8 * 3600
CODE_SECONDS = 5 * 60
STATUSES = ("open", "pending", "closed")
PRIORITIES = ("urgent", "high", "normal", "low")

# Made-up clients. The Wi-Fi password and VPN secret are there on purpose: portal-mcp redacts them.
CLIENTS = [
    {"id": 1, "name": "Bluebird Dental", "contact": "Maria Lopez", "email": "it@bluebird-dental.example",
     "plan": "Managed IT", "wifi_password": "Bluebird-Guest-2026", "vpn_shared_secret": "bb-7Qm2-xP9t-kL4w"},
    {"id": 2, "name": "Cedar Ridge Law", "contact": "Tom Becker", "email": "office@cedarridgelaw.example",
     "plan": "Managed IT + Security", "wifi_password": "CedarRidge!Office", "vpn_shared_secret": "cr-3Hd8-Lq2v-Zr6n"},
    {"id": 3, "name": "Lakeside Veterinary", "contact": "Priya Shah", "email": "manager@lakesidevet.example",
     "plan": "Managed IT", "wifi_password": "LakesidePets2026", "vpn_shared_secret": "lv-9Tk4-Wm1c-Pd5s"},
    {"id": 4, "name": "Summit Roofing", "contact": "Jake Miller", "email": "jake@summitroofing.example",
     "plan": "Break/fix", "wifi_password": "SummitCrew#1", "vpn_shared_secret": "sr-2Fb6-Nx8q-Hy3j"},
    {"id": 5, "name": "Harbor Street Bakery", "contact": "Lena Ortiz", "email": "lena@harborbakery.example",
     "plan": "Break/fix", "wifi_password": "CroissantTime", "vpn_shared_secret": "hb-5Rw7-Gk2m-Ta9e"},
]

# id, client id, title, priority, status, assignee, opened (days ago), closed (days ago)
TICKETS = [
    (1031, 4, "Printer offline in the main office", "normal", "closed", "Sam Rivera", 20, 18),
    (1032, 1, "New hire: set up laptop and email", "normal", "closed", "Alex Chen", 16, 12),
    (1033, 2, "Phishing email reported by reception", "high", "closed", AGENT, 14, 13),
    (1034, 3, "Backup job failed two nights in a row", "high", "closed", "Sam Rivera", 11, 9),
    (1035, 5, "POS tablet keeps dropping Wi-Fi", "normal", "closed", "Alex Chen", 9, 6),
    (1036, 1, "X-ray workstation slow to sign in", "normal", "closed", AGENT, 8, 4),
    (1037, 4, "Shared mailbox for estimates", "low", "closed", "Alex Chen", 7, 3),
    (1038, 2, "Renew the certificate of the client portal", "high", "closed", "Sam Rivera", 7, 2),
    (1039, 3, "Replace failing disk in the front desk PC", "normal", "closed", AGENT, 6, 1),
    (1040, 5, "Add two users to the accounting app", "low", "closed", "Alex Chen", 5, 1),
    (1041, 1, "Front desk phone has no dial tone", "urgent", "open", "Sam Rivera", 2, None),
    (1042, 2, "Laptop won't boot after BIOS update", "high", "open", AGENT, 1, None),
    (1043, 3, "MFA prompts not arriving for the practice manager", "high", "open", AGENT, 1, None),
    (1044, 4, "VPN disconnects every 10 minutes", "high", "pending", "Alex Chen", 3, None),
    (1045, 5, "Website contact form sends no emails", "normal", "open", "Sam Rivera", 2, None),
    (1046, 1, "Order replacement toner", "low", "open", "Alex Chen", 1, None),
    (1047, 2, "Shared drive access for the new paralegal", "normal", "pending", AGENT, 4, None),
    (1048, 3, "Update antivirus on the surgery PC", "normal", "open", "Sam Rivera", 0, None),
    (1049, 4, "Outlook asks for the password again and again", "high", "open", "Alex Chen", 0, None),
    (1050, 5, "Camera system needs remote access", "low", "pending", AGENT, 6, None),
]

FIRST_NOTES = {
    1042: "BIOS update from the vendor tool stopped at 60%. Next: BIOS recovery with the key combination.",
    1044: "Asked the client to send the router model and a photo of its status lights.",
    1047: "Waiting for the managing partner to approve the access.",
}


def _stamp(days_ago: int, hour: int, minute: int) -> str:
    day = dt.date.today() - dt.timedelta(days=days_ago)
    return dt.datetime(day.year, day.month, day.day, hour, minute).isoformat(timespec="minutes")


class State:
    """Sessions, pending sign-in codes and the tickets, kept in memory only."""

    def __init__(self, quiet: bool = False):
        self.quiet = quiet
        self.lock = threading.Lock()
        self.sessions: dict[str, float] = {}
        self.codes: dict[str, tuple[str, float]] = {}
        self.last_code = ""
        self.clients = {c["id"]: dict(c) for c in CLIENTS}
        self.tickets: dict[int, dict] = {}
        self.next_note = 1
        for tid, cid, title, prio, status, who, opened, closed in TICKETS:
            client = self.clients[cid]
            t = {"id": tid, "title": title, "client_id": cid, "client": client["name"], "priority": prio,
                 "status": status, "assignee": who, "opened_at": _stamp(opened, 9, tid % 50),
                 "updated_at": _stamp(closed if closed is not None else max(opened - 1, 0), 15, tid % 40),
                 "closed_at": _stamp(closed, 16, tid % 30) if closed is not None else None,
                 "description": f"Reported by {client['contact']} ({client['name']}).", "notes": []}
            if tid in FIRST_NOTES:
                t["notes"].append(self._note(FIRST_NOTES[tid], "internal", who, t["opened_at"]))
            self.tickets[tid] = t

    def say(self, msg: str) -> None:
        if not self.quiet:
            print(f"[acme] {msg}", flush=True)

    def _note(self, text: str, visibility: str, by: str, at: str | None = None) -> dict:
        note = {"id": self.next_note, "at": at or dt.datetime.now().isoformat(timespec="minutes"), "by": by,
                "visibility": visibility, "text": text}
        self.next_note += 1
        return note

    def new_code(self) -> str:
        mfa_id, code = secrets.token_urlsafe(16), f"{secrets.randbelow(10**6):06d}"
        with self.lock:
            self.codes[mfa_id] = (code, time.time() + CODE_SECONDS)
            self.last_code = code
        self.say(f"Sign-in code: {code} (valid for 5 minutes)")
        return mfa_id

    def check_code(self, mfa_id: str | None, code: str) -> bool:
        with self.lock:
            entry = self.codes.get(mfa_id or "")
            if not entry or entry[1] < time.time():
                return False
            if not secrets.compare_digest(entry[0], code.strip()):
                return False
            del self.codes[mfa_id]
            return True

    def pending(self, mfa_id: str | None) -> bool:
        entry = self.codes.get(mfa_id or "")
        return bool(entry and entry[1] >= time.time())

    def start(self) -> str:
        sid = secrets.token_urlsafe(24)
        with self.lock:
            self.sessions[sid] = time.time() + SESSION_SECONDS
        self.say("Signed in.")
        return sid

    def signed_in(self, sid: str | None) -> bool:
        exp = self.sessions.get(sid or "")
        return bool(exp and exp >= time.time())

    def end(self, sid: str | None) -> None:
        with self.lock:
            self.sessions.pop(sid or "", None)

    # ------------------------------------------------------------------ API views
    def summary(self, t: dict) -> dict:
        return {k: t[k] for k in ("id", "title", "client", "priority", "status", "assignee", "opened_at",
                                  "updated_at", "closed_at")} | {"notes": len(t["notes"])}

    def list_tickets(self, q: dict) -> dict:
        rows = list(self.tickets.values())
        for key in ("status", "priority", "assignee"):
            if q.get(key):
                want = {v.strip().lower() for v in q[key].split(",")}
                rows = [t for t in rows if t[key].lower() in want]
        if q.get("client"):
            rows = [t for t in rows if q["client"].lower() in t["client"].lower() or q["client"] == str(t["client_id"])]
        if q.get("q"):
            rows = [t for t in rows if q["q"].lower() in t["title"].lower()]
        rows.sort(key=lambda t: (STATUSES.index(t["status"]), PRIORITIES.index(t["priority"]), -t["id"]))
        return {"count": len(rows), "tickets": [self.summary(t) for t in rows]}

    def ticket(self, tid: int) -> dict | None:
        t = self.tickets.get(tid)
        if t is None:
            return None
        client = self.clients[t["client_id"]]
        return t | {"contact": {"name": client["contact"], "email": client["email"]}, "actions": {
            "add_note": {"method": "POST", "path": f"/api/tickets/{tid}/notes", "content_type": "application/json",
                         "body": {"text": "string", "visibility": "internal | public",
                                  "notify_client": "true to email the client (public notes only)"}},
            "set_status": {"method": "PATCH", "path": f"/api/tickets/{tid}", "content_type": "application/json",
                           "body": {"status": " | ".join(STATUSES)}}}}

    def add_note(self, tid: int, body: dict) -> tuple[int, dict]:
        t = self.tickets.get(tid)
        if t is None:
            return 404, {"error": f"no ticket {tid}"}
        text, vis = str(body.get("text") or "").strip(), body.get("visibility", "internal")
        notify = body.get("notify_client") is True
        if not text or len(text) > 2000:
            return 400, {"error": "text is required (at most 2000 characters)"}
        if vis not in ("internal", "public"):
            return 400, {"error": "visibility must be internal or public"}
        if notify and vis != "public":
            return 400, {"error": "notify_client is only allowed on public notes"}
        with self.lock:
            note = self._note(text, vis, AGENT)
            t["notes"].append(note)
            t["updated_at"] = note["at"]
        email = self.clients[t["client_id"]]["email"]
        self.say(f"Note added to #{tid} ({vis})" + (f"; email sent to {email} (not really: this is a demo)" if notify else ""))
        return 201, {"ticket": tid, "note": note, "client_notified": notify}

    def set_status(self, tid: int, body: dict) -> tuple[int, dict]:
        t = self.tickets.get(tid)
        if t is None:
            return 404, {"error": f"no ticket {tid}"}
        status = body.get("status")
        if status not in STATUSES:
            return 400, {"error": "status must be one of " + ", ".join(STATUSES)}
        now = dt.datetime.now().isoformat(timespec="minutes")
        with self.lock:
            t.update(status=status, updated_at=now, closed_at=now if status == "closed" else None)
        self.say(f"Ticket #{tid} set to {status}")
        return 200, self.summary(t)


# ---------------------------------------------------------------------- pages
CSS = """
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;color:#1d2433;background:#f4f6fa}
header{display:flex;align-items:center;gap:12px;padding:12px 24px;background:#1f3a5f;color:#fff}
header b{font-size:18px}.badge{background:#f5b301;color:#1d2433;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:700}
header .who{margin-left:auto;font-size:14px}header a{color:#cfe0ff}
main{max-width:1080px;margin:24px auto;padding:0 24px}.card{background:#fff;border:1px solid #dde3ec;border-radius:10px;padding:20px 24px;margin-bottom:16px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eef1f6;font-size:14px}
th{color:#5b6478;font-weight:600}tbody tr{cursor:pointer}tbody tr:hover{background:#f6f9ff}
.tabs button{border:1px solid #c9d3e3;background:#fff;border-radius:16px;padding:4px 14px;margin-right:6px;cursor:pointer}
.tabs button.on{background:#1f3a5f;color:#fff;border-color:#1f3a5f}
.p-urgent{color:#b42318;font-weight:700}.p-high{color:#c4320a;font-weight:600}
.login{max-width:380px;margin:72px auto}label{display:block;margin:12px 0 4px;font-weight:600}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid #c9d3e3;border-radius:6px;font:inherit}
button.go{margin-top:16px;width:100%;padding:10px;border:0;border-radius:6px;background:#1f3a5f;color:#fff;font-weight:600;cursor:pointer}
.hint{background:#fff8e1;border:1px solid #f5d77a;border-radius:6px;padding:8px 12px;font-size:14px}.err{color:#b42318;font-weight:600}
.note{border-left:3px solid #c9d3e3;padding:4px 12px;margin:10px 0}.note.public{border-color:#1f6feb}.muted{color:#5b6478;font-size:13px}
.row{display:flex;gap:12px;align-items:center}.row>*{flex:1}.check{display:flex;gap:8px;align-items:center;margin-top:12px}.check input{width:auto}
"""


def _page(title: str, body: str, who: str = "") -> str:
    user = (f"<span class='who'>Signed in as {html.escape(who)} · <a href='/logout'>Sign out</a></span>"
            if who else "")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><style>{CSS}</style></head><body>"
            f"<header><b>Acme Helpdesk</b><span class='badge'>DEMO · fake data</span>{user}</header>{body}</body></html>")


def login_page(error: str = "") -> str:
    err = f"<p class='err'>{html.escape(error)}</p>" if error else ""
    return _page("Sign in · Acme Helpdesk", f"""<main class='login'><div class='card'><h2>Sign in</h2>{err}
<form method='post' action='/login'><label for='u'>User name</label><input id='u' name='username' autocomplete='username' required>
<label for='p'>Password</label><input id='p' name='password' type='password' autocomplete='current-password' required>
<button class='go' type='submit'>Sign in</button></form>
<p class='hint'>Demo account: <b>{USER}</b> / <b>{PASSWORD}</b>. After it, a one-time code appears in the
terminal where <code>portal-mcp demo</code> runs.</p></div></main>""")


def verify_page(error: str = "") -> str:
    err = f"<p class='err'>{html.escape(error)}</p>" if error else ""
    return _page("Verify · Acme Helpdesk", f"""<main class='login'><div class='card'><h2>Enter your code</h2>{err}
<p>We sent a 6-digit code. In this demo it is printed in the terminal.</p>
<form method='post' action='/login/verify'><label for='c'>Code</label>
<input id='c' name='code' inputmode='numeric' autocomplete='one-time-code' maxlength='6' required>
<button class='go' type='submit'>Verify</button></form></div></main>""")


TICKETS_JS = """
const tabs=document.querySelectorAll('[data-status]');
function cell(tr,text,cls){const td=document.createElement('td');td.textContent=text;if(cls)td.className=cls;tr.appendChild(td);}
async function load(status){
  tabs.forEach(b=>b.classList.toggle('on',b.dataset.status===status));
  const r=await fetch('/api/tickets'+(status?'?status='+status:''),{headers:{Accept:'application/json'}});
  if(r.status===401){location.href='/login';return;}
  const d=await r.json(),rows=document.getElementById('rows');rows.textContent='';
  for(const t of d.tickets){const tr=document.createElement('tr');
    cell(tr,'#'+t.id);cell(tr,t.title);cell(tr,t.client);cell(tr,t.priority,'p-'+t.priority);cell(tr,t.status);
    cell(tr,t.assignee);cell(tr,t.updated_at.replace('T',' '));tr.onclick=()=>{location.href='/tickets/'+t.id;};rows.appendChild(tr);}
  document.getElementById('count').textContent=d.count+' tickets';
}
tabs.forEach(b=>b.onclick=()=>load(b.dataset.status));load('open');
"""

TICKET_JS = """
const id=Number(location.pathname.split('/').pop());
function set(sel,text){document.querySelector(sel).textContent=text;}
async function load(){
  const r=await fetch('/api/tickets/'+id,{headers:{Accept:'application/json'}});
  if(r.status===401){location.href='/login';return;}
  if(!r.ok){set('#title','Ticket not found');return;}
  const t=await r.json();
  set('#title','#'+t.id+' '+t.title);
  set('#meta',t.client+' · '+t.priority+' priority · '+t.status+' · assigned to '+t.assignee+' · opened '+t.opened_at.replace('T',' '));
  set('#desc',t.description+' Contact: '+t.contact.name+'.');
  const box=document.getElementById('notes');box.textContent='';
  for(const n of t.notes){const d=document.createElement('div');d.className='note '+n.visibility;
    const m=document.createElement('div');m.className='muted';m.textContent=n.at.replace('T',' ')+' · '+n.by+' · '+n.visibility;
    const p=document.createElement('div');p.textContent=n.text;d.append(m,p);box.appendChild(d);}
  if(!t.notes.length)box.textContent='No notes yet.';
}
document.getElementById('note-form').onsubmit=async e=>{e.preventDefault();const f=e.target;
  const body={text:f.text.value,visibility:f.visibility.value,notify_client:f.notify.checked};
  const r=await fetch('/api/tickets/'+id+'/notes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();set('#form-msg',r.ok?'Note added.':'Not added: '+d.error);if(r.ok){f.reset();load();}};
load();
"""


def app_page(view: str) -> str:
    if view == "tickets":
        body = """<main><div class='card'><div class='row'><h2>Tickets</h2><span id='count' class='muted' style='text-align:right'></span></div>
<div class='tabs'><button data-status='open'>Open</button><button data-status='pending'>Pending</button>
<button data-status='closed'>Closed</button><button data-status=''>All</button></div>
<table><thead><tr><th>#</th><th>Title</th><th>Client</th><th>Priority</th><th>Status</th><th>Assignee</th><th>Updated</th></tr></thead>
<tbody id='rows'></tbody></table></div></main><script>""" + TICKETS_JS + "</script>"
        return _page("Tickets · Acme Helpdesk", body, AGENT)
    body = """<main><p><a href='/'>&larr; All tickets</a></p><div class='card'><h2 id='title'>Loading…</h2>
<p id='meta' class='muted'></p><p id='desc'></p></div>
<div class='card'><h3>Notes</h3><div id='notes'></div></div>
<div class='card'><h3>Add a note</h3><form id='note-form'><textarea name='text' rows='3' required></textarea>
<div class='row'><div><label for='v'>Visibility</label><select id='v' name='visibility'><option value='internal'>Internal</option>
<option value='public'>Public (client can see it)</option></select></div>
<label class='check'><input type='checkbox' name='notify'> Email the client</label></div>
<button class='go' type='submit'>Add note</button> <span id='form-msg' class='muted'></span></form></div></main><script>""" + TICKET_JS + "</script>"
    return _page("Ticket · Acme Helpdesk", body, AGENT)


# ---------------------------------------------------------------------- server
class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeHelpdesk/1.0"

    def log_message(self, *args) -> None:  # quiet: State.say prints what matters
        pass

    @property
    def st(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def _cookie(self, name: str) -> str | None:
        jar = SimpleCookie(self.headers.get("Cookie", ""))
        return jar[name].value if name in jar else None

    def _send(self, status: int, body: str, ctype: str, headers: list[tuple[str, str]] | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, obj: dict) -> None:
        self._send(status, json.dumps(obj, indent=1), "application/json")

    def _html(self, status: int, body: str, headers: list[tuple[str, str]] | None = None) -> None:
        self._send(status, body, "text/html; charset=utf-8", headers)

    def _redirect(self, to: str, headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        for k, v in headers or []:
            self.send_header(k, v)
        self.end_headers()

    def _read(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(n, 64_000))

    def _form(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self._read().decode("utf-8", "replace")).items()}

    def _route(self) -> tuple[str, dict[str, str]]:
        u = urlparse(self.path)
        return (u.path.rstrip("/") or "/"), {k: v[0] for k, v in parse_qs(u.query).items()}

    def do_GET(self) -> None:  # noqa: N802
        path, q = self._route()
        if path == "/login":
            return self._html(200, login_page())
        if path == "/login/verify":
            return self._html(200, verify_page()) if self.st.pending(self._cookie("acme_mfa")) else self._redirect("/login")
        if path == "/logout":
            self.st.end(self._cookie("acme_session"))
            return self._redirect("/login", [("Set-Cookie", "acme_session=; Max-Age=0; Path=/")])
        signed_in = self.st.signed_in(self._cookie("acme_session"))
        if path.startswith("/api/"):
            if not signed_in:
                return self._json(401, {"error": "not signed in", "sign_in": "/login"})
            return self._api_get(path, q)
        if not signed_in:
            return self._redirect("/login")
        if path == "/":
            return self._html(200, app_page("tickets"))
        if re.fullmatch(r"/tickets/\d+", path):
            return self._html(200, app_page("ticket"))
        return self._html(404, _page("Not found · Acme Helpdesk", "<main><div class='card'>Page not found.</div></main>", AGENT))

    def _api_get(self, path: str, q: dict[str, str]) -> None:
        if path == "/api/me":
            return self._json(200, {"user": USER, "name": AGENT, "role": "technician"})
        if path == "/api/tickets":
            return self._json(200, self.st.list_tickets(q))
        m = re.fullmatch(r"/api/tickets/(\d+)", path)
        if m:
            t = self.st.ticket(int(m.group(1)))
            return self._json(200, t) if t else self._json(404, {"error": f"no ticket {m.group(1)}"})
        if path == "/api/clients":
            return self._json(200, {"clients": list(self.st.clients.values())})
        return self._json(404, {"error": "unknown API path"})

    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._route()
        if path == "/login":
            f = self._form()
            if f.get("username") == USER and secrets.compare_digest(f.get("password", ""), PASSWORD):
                mfa_id = self.st.new_code()
                return self._redirect("/login/verify", [("Set-Cookie", f"acme_mfa={mfa_id}; Path=/; HttpOnly; SameSite=Lax")])
            return self._html(200, login_page("Wrong user name or password."))
        if path == "/login/verify":
            if self.st.check_code(self._cookie("acme_mfa"), self._form().get("code", "")):
                sid = self.st.start()
                return self._redirect("/", [
                    ("Set-Cookie", f"acme_session={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_SECONDS}"),
                    ("Set-Cookie", "acme_mfa=; Path=/; Max-Age=0")])
            return self._html(200, verify_page("That code is wrong or expired. Sign in again for a new one."))
        m = re.fullmatch(r"/api/tickets/(\d+)/notes", path)
        if m:
            return self._write(lambda body: self.st.add_note(int(m.group(1)), body))
        return self._json(404, {"error": "unknown API path"})

    def do_PATCH(self) -> None:  # noqa: N802
        path, _ = self._route()
        m = re.fullmatch(r"/api/tickets/(\d+)", path)
        if m:
            return self._write(lambda body: self.st.set_status(int(m.group(1)), body))
        return self._json(404, {"error": "unknown API path"})

    def _write(self, action) -> None:
        if not self.st.signed_in(self._cookie("acme_session")):
            return self._json(401, {"error": "not signed in", "sign_in": "/login"})
        # JSON only: a cross-site form cannot send it, which is this demo's protection against CSRF.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._json(415, {"error": "send JSON (Content-Type: application/json)"})
        try:
            body = json.loads(self._read() or b"{}")
        except ValueError:
            return self._json(400, {"error": "the body is not valid JSON"})
        if not isinstance(body, dict):
            return self._json(400, {"error": "the body must be a JSON object"})
        status, out = action(body)
        return self._json(status, out)


def make_server(port: int = DEFAULT_PORT, quiet: bool = False) -> ThreadingHTTPServer:
    """The demo portal on 127.0.0.1:<port> (0 = any free port), not started yet."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    srv.state = State(quiet=quiet)  # type: ignore[attr-defined]
    return srv


def run(port: int = DEFAULT_PORT) -> int:
    try:
        srv = make_server(port)
    except OSError as e:
        print(f"Port {port} is busy ({e.strerror}). Try: portal-mcp demo --port 8766")
        return 1
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    print(f"""Acme Helpdesk, a demo portal with made-up data, is running at {url}
Sign in with {USER} / {PASSWORD}; the one-time code will appear here.

To use it with portal-mcp, add this under `sites:` in your sites.yaml (portal-mcp check shows where it is):

  helpdesk:
    url: {url}
    description: Acme Helpdesk demo (fake data)
    allow_writes: true

Press Ctrl+C to stop. Nothing is saved: every restart starts from the same tickets.
""", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        srv.server_close()
    return 0
