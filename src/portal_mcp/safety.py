"""Safety rules: what portal-mcp refuses to fetch, what it drops, and what it redacts.

The design goal is simple: the browser holds the session, the agent gets the data, and no
credential (token, cookie, password, API key, one-time code) ever reaches the agent.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

REDACTED = "[REDACTED]"

# Requests whose URL path looks like authentication. Their responses are never captured, and
# portal_get / portal_write refuse to call them.
SENSITIVE_PATH = re.compile(
    r"(token|oauth|/auth\b|/authorize|/login|/logon|/logout|signin|sign-in|/connect/|/session|"
    r"credential|password|passwd|secret|saml|/sso\b|negotiate|\.well-known|/mfa\b|/otp\b|/2fa\b|apikey|api-key)",
    re.I,
)

# Hosts that only serve sign-in. portal-mcp never types into pages on these hosts.
IDENTITY_HOSTS = re.compile(
    r"(login\.microsoftonline\.com|login\.microsoft\.com|login\.live\.com|login\.windows\.net|"
    r"accounts\.google\.com|appleid\.apple\.com|github\.com/login|"
    r"\.okta\.com$|\.oktapreview\.com$|\.auth0\.com$|\.onelogin\.com$|\.duosecurity\.com$|"
    r"\.pingone\.com$|\.pingidentity\.com$|\.jumpcloud\.com$|login\.salesforce\.com)",
    re.I,
)

# Third-party noise (analytics, telemetry, chat widgets, identity providers). Not captured.
NOISE_HOSTS = re.compile(
    r"(sentry|google-analytics|googletagmanager|doubleclick|gstatic|intercom|pendo|launchdarkly|segment\.(io|com)|"
    r"hotjar|datadog|newrelic|nr-data|mixpanel|fullstory|clarity\.ms|zendesk|hubspot|cloudflareinsights|appcues|"
    r"heapanalytics|beamer|walkme|applicationinsights|visualstudio\.com|msauth|msftauth|microsoftonline|live\.com|"
    r"amplitude|bugsnag|rollbar|logrocket|statsig|optimizely|onetrust|cookielaw|recaptcha|hcaptcha)",
    re.I,
)

# Keys whose values are secrets. Matched against JSON keys, form fields and query parameters.
SECRET_KEY = re.compile(
    r"(token|secret|password|passwd|pwd|passcode|passphrase|apikey|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|otp|totp|mfa[_-]?code|bearer|cookie|authorization|private[_-]?key|"
    r"csrf|xsrf|session[_-]?id|jsessionid|signature|^sig$|credential|recovery[_-]?(key|code|password)|"
    r"^code$|^assertion$|samlresponse)",
    re.I,
)

# Keys that contain a secret word but hold no secret (pagination cursors, flags, dates). Kept.
KEEP_KEY = re.compile(
    r"((next|prev|previous|page|continuation|cursor|resume|sync|delta|skip)[_-]?token|"
    r"token[_-]?(type|count|expir\w*|lifetime)|"
    r"^(has|is|uses?|requires?)[_-]?\w*password\w*$|"
    r"password[_-]?(last[_-]?(set|changed)|expir\w*|age|policy|never[_-]?expires|required|changed\w*|reset[_-]?required))",
    re.I,
)

# Secret-looking values, whatever key they sit under.
SECRET_VALUE = [
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),           # JWT
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),                        # auth header
    re.compile(r"\b(ghp|gho|ghs|ghu|ghr|github_pat)_[A-Za-z0-9_]{20,}"),                   # GitHub
    re.compile(r"\bsk-(live|test|proj|ant)?[A-Za-z0-9_-]{20,}"),                           # common sk- keys
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),                                       # Slack
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                                  # AWS access key id
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b\d{6}(?:-\d{6}){7}\b"),                                               # BitLocker recovery key
]

# Value patterns added by the user's config (extra_secret_patterns). Set once at startup.
EXTRA_VALUE: list[re.Pattern] = []


def set_extra_value_patterns(patterns: list[re.Pattern] | None) -> None:
    EXTRA_VALUE[:] = list(patterns or [])

# "password=hunter2", "api_key: abc", '"token": "x"' inside free text: keep the name, hide the value.
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|secret|client[_-]?secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?id)(\\?[\"']?\s*[:=]\s*\\?[\"']?)([^\s\"'\\&,;}]{3,})"
)

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def is_secret_key(key: Any, extra: re.Pattern | None = None) -> bool:
    k = str(key)
    if KEEP_KEY.search(k):
        return False
    return bool(SECRET_KEY.search(k) or (extra is not None and extra.search(k)))


def redact_text(s: str) -> str:
    """Replace secret-looking substrings (JWTs, bearer headers, known key formats, name=value pairs)."""
    for rx in (*SECRET_VALUE, *EXTRA_VALUE):
        s = rx.sub(REDACTED, s)
    return SECRET_ASSIGNMENT.sub(lambda m: m.group(1) + m.group(2) + REDACTED, s)


def _embedded_json(s: str, extra: re.Pattern | None) -> str | None:
    """A string that is itself JSON (APIs that echo a raw body, settings blobs): redact inside it."""
    t = s.strip()
    if len(t) < 2 or len(t) > 2_000_000 or not ((t[0] == "{" and t[-1] == "}") or (t[0] == "[" and t[-1] == "]")):
        return None
    try:
        inner = json.loads(t)
    except Exception:
        return None
    if not isinstance(inner, (dict, list)):
        return None
    return json.dumps(redact(inner, extra), ensure_ascii=False)


def redact(obj: Any, extra: re.Pattern | None = None) -> Any:
    """Return a copy of a JSON value with secret fields and secret-looking strings replaced."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_secret_key(k, extra) and _has_value(v):
                out[k] = REDACTED
            else:
                out[k] = redact(v, extra)
        return out
    if isinstance(obj, list):
        return [redact(x, extra) for x in obj]
    if isinstance(obj, str):
        inner = _embedded_json(obj, extra)
        return inner if inner is not None else redact_text(obj)
    return obj


def _has_value(v: Any) -> bool:
    if v is None or isinstance(v, bool):
        return False
    if isinstance(v, (str, list, dict)):
        return len(v) > 0
    return True


def redact_url(url: str, extra: re.Pattern | None = None) -> str:
    """Hide secret query parameters (and any token-looking text) in a URL before showing it."""
    try:
        u = urlparse(url)
        if u.query:
            q = [(k, REDACTED if is_secret_key(k, extra) and v else v) for k, v in parse_qsl(u.query, keep_blank_values=True)]
            url = urlunparse(u._replace(query=urlencode(q, safe="[]/:,")))
        if u.fragment and ("token" in u.fragment.lower() or "code=" in u.fragment.lower()):
            url = urlunparse(urlparse(url)._replace(fragment=REDACTED))
    except Exception:
        pass
    return redact_text(url)


def redact_body(body: str | None, extra: re.Pattern | None = None, max_chars: int = 20000) -> Any:
    """Redact a request body: JSON, form-encoded, or plain text."""
    if not body:
        return body
    try:
        return redact(json.loads(body), extra)
    except Exception:
        pass
    if "=" in body and "\n" not in body and len(body) < 200_000:
        try:
            pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
            return {k: (REDACTED if is_secret_key(k, extra) and v else redact_text(v)) for k, v in pairs}
        except Exception:
            pass
    return redact_text(body[:max_chars])


def is_sensitive_url(url: str) -> bool:
    try:
        u = urlparse(url)
    except Exception:
        return True
    return bool(SENSITIVE_PATH.search(u.path)) or bool(IDENTITY_HOSTS.search(u.netloc + u.path))


def is_noise_host(host: str, extra: re.Pattern | None = None) -> bool:
    return bool(NOISE_HOSTS.search(host) or (extra is not None and extra.search(host)))


# JavaScript run on a form field. True means "this is a secret field": portal_type refuses to type in it and
# portal_tree hides its value. A password shown with the page's "show password" button is type=text, so the
# field's name, id, autocomplete, labels and placeholder count too.
SECRET_FIELD_JS = r"""e => {
  const a = n => (e.getAttribute(n) || '').toLowerCase();
  const type = (e.type || a('type')).toLowerCase();
  const ac = a('autocomplete');
  const labels = Array.from(e.labels || []).map(l => (l.textContent || '').toLowerCase());
  const words = [a('name'), a('id'), a('aria-label'), a('placeholder'), a('data-testid'), a('title'), ...labels].join(' ');
  return type === 'password'
      || /current-password|new-password|one-time-code|cc-number|cc-csc|cc-exp/.test(ac)
      || (window.__portalMcpPw !== undefined && window.__portalMcpPw.has(e))
      || /passw|passcode|passphrase|(^|[^a-z])(pass|pwd|pw)([^a-z]|$)|\botp\b|one.?time|\bmfa\b|\b2fa\b|totp|verification.?code|security.?code|\bcvv\b|\bcvc\b|\bpin\b|contrase|passwort|kennwort|mot de passe|senha|wachtwoord|hasło|haslo|lösenord|salasana|adgangskode|şifre|пароль|パスワード|密码|密碼|비밀번호/.test(words);
}"""

# Run in every frame of a portal tab: remembers which inputs were password fields, so a password shown with the
# page's "show password" button (now type=text) still counts as one. Keeps element references only, never values.
PASSWORD_MEMORY_JS = r"""() => {
  if (window.__portalMcpPw !== undefined) return;
  const seen = new WeakSet();
  Object.defineProperty(window, '__portalMcpPw', {value: seen, enumerable: false});
  const note = n => { if (n && n.tagName === 'INPUT' && String(n.type).toLowerCase() === 'password') seen.add(n); };
  const scan = r => { if (r && r.querySelectorAll) r.querySelectorAll('input').forEach(note); };
  const start = () => {
    scan(document);
    new MutationObserver(ms => { for (const m of ms) {
      if (m.type === 'attributes') {
        if (String(m.oldValue).toLowerCase() === 'password') seen.add(m.target);
        note(m.target);
      } else m.addedNodes.forEach(n => { note(n); scan(n); });
    } }).observe(document, {subtree: true, childList: true, attributes: true, attributeFilter: ['type'], attributeOldValue: true});
  };
  if (document.documentElement) start(); else document.addEventListener('DOMContentLoaded', start);
}"""

# The same idea as a CSS selector, for screenshots (Playwright masks what it matches).
SECRET_FIELD_CSS = ", ".join(
    ['input[type="password" i]', 'input[name="pass" i]', 'input[id="pass" i]']
    + [f'input[autocomplete*="{w}" i]' for w in ("password", "one-time-code", "cc-number", "cc-csc", "cc-exp")]
    + [f'input[{attr}*="{w}" i]' for attr in ("name", "id", "aria-label", "placeholder")
       for w in ("passw", "pwd", "passcode", "passphrase", "otp", "one-time", "totp", "mfa", "2fa", "cvv", "cvc")]
)

# Accessibility-tree lines that can end with a field's value: `- textbox "Name" [attrs]: value`.
FIELD_LINE = re.compile(
    r'^(?P<head>\s*- (?P<role>textbox|searchbox|combobox|spinbutton)(?: "(?P<name>(?:[^"\\]|\\.)*)")?'
    r'(?: \[[^\]\n]*\])*): (?P<value>.*\S.*)$'
)

# Field names (accessible names) that say "secret" whatever the page does with the field.
SECRET_FIELD_NAME = re.compile(
    r"(passw|passcode|passphrase|\bpin\b|one.?time|\botp\b|\bmfa\b|\b2fa\b|totp|verification.?code|security.?code|"
    r"sign.?in.?code|auth\w*.?code|\bcvv\b|\bcvc\b|card.?number|secret|api.?key|recovery.?(key|code)|"
    r"contrase|passwort|kennwort|mot de passe|senha|wachtwoord|hasło|haslo|lösenord|salasana|adgangskode|şifre|пароль|パスワード|密码|密碼|비밀번호)",
    re.I,
)


def snapshot_fields(snapshot: str) -> set[tuple[str, str | None]]:
    """The (role, name) of every field that shows a value in an accessibility snapshot. The name is ''
    for a field without one and None when it could not be read (such a field is treated as secret)."""
    out: set[tuple[str, str | None]] = set()
    for line in snapshot.splitlines():
        m = FIELD_LINE.match(line)
        if m:
            out.add((m["role"], _snapshot_name(m["name"])))
    return out


def _snapshot_name(raw: str | None) -> str | None:
    if raw is None:
        return ""
    try:
        return json.loads(f'"{raw}"')
    except Exception:
        return None


def mask_field_values(snapshot: str, secret: set[tuple[str, str | None]]) -> str:
    """Replace the value of each field whose (role, name) is in `secret`, or whose name says it is secret."""
    lines = snapshot.splitlines()
    for i, line in enumerate(lines):
        m = FIELD_LINE.match(line)
        if not m:
            continue
        name = _snapshot_name(m["name"])
        if (m["role"], name) in secret or name is None or SECRET_FIELD_NAME.search(name):
            lines[i] = f"{m['head']}: {REDACTED}"
    return "\n".join(lines)
