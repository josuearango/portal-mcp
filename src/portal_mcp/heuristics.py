"""Heuristics: does a page look like a sign-in page, and what might a write do?

Both are best-effort hints for the agent and the user, not guarantees.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

# A path segment that means "sign in": /login, /sso, /saml/..., /oauth2/authorize, ...
LOGIN_PATH = re.compile(
    r"(?i)(^|/)(login|logon|log-in|signin|sign-in|sign_in|sso|saml2?|oauth2?|authorize|authenticate|"
    r"adfs|cas|idp)(/|$|\.)"
)

# Words that sign-in pages show. Only used on short pages (or pages with a password field).
LOGIN_WORDS = re.compile(
    r"(?i)\b(sign\s?in|log\s?in|sign on|single sign-on|sso|session (has )?expired|"
    r"iniciar sesi[oó]n|inicia sesi[oó]n|acceder|anmelden|se connecter|connexion|entrar)\b"
)

SHORT_PAGE = 600  # characters of visible text: a shorter page with a password field or sign-in words is a sign-in page

# JavaScript run in the page: is there a visible password field, and what does the page say?
PAGE_PROBE_JS = r"""() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const pw = [...document.querySelectorAll('input[type=password]')].some(vis);
  const t = (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim();
  return {pw, len: t.length, head: t.slice(0, 1500)};
}"""


def login_url(url: str) -> bool:
    try:
        return bool(LOGIN_PATH.search(urlparse(url).path))
    except Exception:
        return False


def login_page(head: str, length: int, has_password: bool, login_text: list[str] | None = None) -> str:
    """Return why the page looks like a sign-in page ('' when it does not)."""
    low = (head or "").lower()
    for t in login_text or []:
        if t and t.lower() in low:
            return f"page shows {t!r}"
    words = LOGIN_WORDS.search(head or "")
    if has_password and (length < SHORT_PAGE or words):
        return "page has a password field"
    if words and length < SHORT_PAGE:
        return f"short page asking to {words.group(0).strip().lower()}"
    return ""


def login_html(html: str) -> bool:
    """An API call that answered with an HTML sign-in page instead of data."""
    h = (html or "")[:20000].lower()
    if 'type="password"' in h or "type='password'" in h or "type=password" in h:
        return True
    return "<form" in h and bool(LOGIN_WORDS.search(h)) and len(h) < 20000


# ------------------------------------------------------------------ what a write might do
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
NOTIFY_KEY = re.compile(r"(?i)(e-?mail|mail|notify|notification|send|sms|recipient|\bto\b|^cc$|^bcc$|alert)")
ACTION_WORD = re.compile(
    r"(?i)\b(delete|remove|purge|wipe|reset|reboot|restart|shutdown|isolate|quarantine|disable|enable|unlock|lock|"
    r"approve|reject|deny|assign|close|resolve|merge|run|execute|script|install|uninstall|deploy|send|notify|"
    r"invite|revoke|transfer|refund|charge|pay)\b"
)
HIGH_RISK = {"delete", "remove", "purge", "wipe", "reset", "reboot", "restart", "shutdown", "isolate", "uninstall",
             "revoke", "transfer", "refund", "charge", "pay", "run", "execute", "script", "deploy", "disable"}


def _walk(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for v in obj[:200]:
            yield from _walk(v, prefix)
    else:
        yield prefix, obj


def side_effects(method: str, url: str, body: Any) -> list[str]:
    """Plain-language hints about what a write may cause. Heuristic: always read the body too."""
    out: list[str] = []
    m = (method or "").upper()
    path = urlparse(url or "").path
    if m == "DELETE":
        out.append(f"deletes {path or url}")
    words = sorted({w.lower() for w in ACTION_WORD.findall(path.replace("/", " ").replace("-", " ").replace("_", " "))})
    if words:
        risky = [w for w in words if w in HIGH_RISK]
        out.append("action in the URL: " + ", ".join(words) + (" (high impact)" if risky else ""))
    emails: list[str] = []
    flags: list[str] = []
    fields: list[str] = []
    if isinstance(body, (dict, list)):
        for key, val in _walk(body):
            leaf = key.rsplit(".", 1)[-1]
            if isinstance(val, str):
                emails += EMAIL.findall(val)
            if NOTIFY_KEY.search(leaf) and val not in (None, False, "", 0, "false", "0"):
                flags.append(f"{key}={val!s:.60}")
        if isinstance(body, dict):
            fields = [str(k) for k in body][:20]
    elif isinstance(body, str):
        emails = EMAIL.findall(body)
    emails = list(dict.fromkeys(emails))[:10]
    if emails:
        out.append("mentions email addresses (may notify them): " + ", ".join(emails))
    if flags:
        out.append("notification/sending fields set: " + "; ".join(flags[:8]))
    if fields:
        out.append("sets fields: " + ", ".join(fields))
    return out
