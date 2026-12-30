"""User configuration: which sites portal-mcp may use, and how.

The config is a YAML or JSON file. Lookup order:
  1. the --config argument
  2. the PORTAL_MCP_CONFIG environment variable
  3. ~/.portal-mcp/sites.yaml (or sites.yml / sites.json)
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .heuristics import login_url

HOME = Path(os.environ.get("PORTAL_MCP_HOME") or (Path.home() / ".portal-mcp"))
DEFAULT_CDP_URL = "http://127.0.0.1:9222"
DEFAULT_PROFILE = HOME / "chrome-profile"
DEFAULT_LOGIN_MARKERS = [
    "/login", "/logon", "/signin", "/sign-in", "/sign_in", "/auth/", "/oauth", "/sso/", "/saml",
    "login.microsoftonline.com", "login.live.com", "accounts.google.com", "okta.com", "auth0.com",
    "onelogin.com", "duosecurity.com",
]
AUTH_MODES = ("cookies", "app")


class ConfigError(ValueError):
    pass


@dataclass
class AppRequest:
    """For portals whose API needs a header the web app adds itself (for example a bearer token).

    portal-mcp waits for the app to send one of its own requests that matches `pattern`, then
    reuses that request (Playwright route.fetch) to call your URL. The app's own auth header goes
    along; portal-mcp never reads it.
    """
    pattern: str                 # glob of a GET the app sends with its auth, e.g. "**/api/**"
    trigger: str = "reload"      # how to make the app send it: reload | none | /some/path | click:Some text
    write_pattern: str = ""      # glob of a POST/PUT/PATCH the app sends (needed for portal_write)
    write_trigger: str = ""      # defaults to `trigger`
    timeout_seconds: float = 45
    reuse_seconds: float = 240   # reuse the last request the portal accepted for this long (0 = always a fresh one)


@dataclass
class Site:
    name: str
    url: str
    description: str = ""
    aliases: list[str] = field(default_factory=list)
    api_hosts: list[str] = field(default_factory=list)
    auth: str = "cookies"
    app_request: AppRequest | None = None
    allow_writes: bool = False
    start_path: str = "/"
    login_markers: list[str] = field(default_factory=lambda: list(DEFAULT_LOGIN_MARKERS))
    custom_login_markers: bool = False
    login_text: list[str] = field(default_factory=list)   # page text that means "signed out"
    sso_button: str = ""          # text of the portal's own "Sign in with SSO" button: clicked to renew the session
    adhoc: bool = False

    @property
    def host(self) -> str:
        return urlparse(self.url).netloc.lower()

    @property
    def hosts(self) -> set[str]:
        return {self.host, *[h.lower() for h in self.api_hosts]}

    def absolute(self, path_or_url: str) -> str:
        """Turn '/api/x' into 'https://site/api/x'; accept full URLs only on this site's hosts."""
        p = (path_or_url or "/").strip()
        if "://" in p:
            host = urlparse(p).netloc.lower()
            if host not in self.hosts:
                raise ConfigError(
                    f"{host!r} is not a host of site {self.name!r} (allowed: {', '.join(sorted(self.hosts))}). "
                    "Add it to the site's api_hosts in your config if it belongs to this portal."
                )
            return p
        return self.url.rstrip("/") + ("" if p.startswith("/") else "/") + p

    def login_required(self, url: str) -> bool:
        """The URL alone says "signed out": a configured marker, or (with the default markers) a sign-in
        path segment such as /login, /sso or /saml (so /sso?redirect_to=... counts too)."""
        u = (url or "").lower()
        if any(m.lower() in u for m in self.login_markers):
            return True
        return not self.custom_login_markers and login_url(url)


@dataclass
class Config:
    path: Path | None = None
    cdp_url: str = DEFAULT_CDP_URL
    profile_dir: Path = DEFAULT_PROFILE
    output_dir: Path = HOME / "output"
    sites: dict[str, Site] = field(default_factory=dict)
    allow_unlisted_sites: bool = False
    reuse_tabs: bool = True
    max_captures_per_site: int = 80
    max_body_bytes: int = 5_000_000
    request_timeout_seconds: float = 60
    check_for_updates: bool = True
    extra_secret_keys: re.Pattern | None = None
    extra_secret_patterns: list[re.Pattern] = field(default_factory=list)
    extra_noise_hosts: re.Pattern | None = None
    state_dir: Path = HOME / "state"
    audit_log: Path | None = None   # default: <output_dir>/audit.jsonl

    @property
    def audit_path(self) -> Path:
        return self.audit_log or (self.output_dir / "audit.jsonl")

    def resolve(self, name_or_url: str) -> Site:
        s = (name_or_url or "").strip()
        if not s:
            raise ConfigError("Missing site. " + self.sites_hint())
        low = s.lower()
        for site in self.sites.values():
            if low == site.name.lower() or low in (a.lower() for a in site.aliases):
                return site
        host = urlparse(s if "://" in s else "https://" + s).netloc.lower() if "." in s else ""
        if host:
            for site in self.sites.values():
                if host in site.hosts:
                    return site
            if self.allow_unlisted_sites:
                site = Site(name=host, url="https://" + host, adhoc=True)
                self.sites[host] = site
                return site
        raise ConfigError(f"Unknown site {s!r}. " + self.sites_hint())

    def sites_hint(self) -> str:
        if not self.sites:
            where = self.path or (HOME / "sites.yaml")
            return f"No sites configured yet: run `portal-mcp init` and edit {where}."
        names = ", ".join(sorted(self.sites))
        extra = "" if self.allow_unlisted_sites else " Unlisted sites are disabled (allow_unlisted_sites: false)."
        return f"Configured sites: {names}.{extra}"


def find_config(explicit: str | os.PathLike | None = None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("PORTAL_MCP_CONFIG")
    if env:
        return Path(env).expanduser()
    for name in ("sites.yaml", "sites.yml", "sites.json"):
        p = HOME / name
        if p.exists():
            return p
    return None


def _read(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml
        except ImportError as e:  # pragma: no cover
            raise ConfigError("PyYAML is not installed; use a .json config or `pip install pyyaml`.") from e
        data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be a mapping.")
    return data


def _path(v, default: Path, base: Path | None) -> Path:
    if not v:
        return default
    p = Path(os.path.expandvars(str(v))).expanduser()
    if not p.is_absolute() and base is not None:
        p = base / p
    return p


def _pattern(words) -> re.Pattern | None:
    words = [w for w in (words or []) if str(w).strip()]
    return re.compile("|".join(re.escape(str(w)) for w in words), re.I) if words else None


def _regexes(items) -> list[re.Pattern]:
    out = []
    for x in items or []:
        try:
            out.append(re.compile(str(x)))
        except re.error as e:
            raise ConfigError(f"extra_secret_patterns: {x!r} is not a valid regular expression ({e}).") from None
    return out


def _site(name: str, raw: dict) -> Site:
    if not isinstance(raw, dict):
        raise ConfigError(f"site {name!r}: expected a mapping with at least `url`.")
    url = str(raw.get("url") or "").strip().rstrip("/")
    u = urlparse(url)
    if u.scheme not in ("https", "http") or not u.netloc:
        raise ConfigError(f"site {name!r}: `url` must look like https://portal.example.com")
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ConfigError(f"site {name!r}: use https (plain http is only allowed for localhost).")
    url = f"{u.scheme}://{u.netloc}"
    auth = str(raw.get("auth") or "cookies").lower()
    if auth not in AUTH_MODES:
        raise ConfigError(f"site {name!r}: auth must be one of {AUTH_MODES}.")
    app = None
    ar = raw.get("app_request")
    if ar:
        if not isinstance(ar, dict) or not ar.get("pattern"):
            raise ConfigError(f"site {name!r}: app_request needs a `pattern` (glob of a request the app sends).")
        app = AppRequest(
            pattern=str(ar["pattern"]),
            trigger=str(ar.get("trigger") or "reload"),
            write_pattern=str(ar.get("write_pattern") or ""),
            write_trigger=str(ar.get("write_trigger") or ""),
            timeout_seconds=float(ar.get("timeout_seconds") or 45),
            reuse_seconds=max(0.0, float(ar["reuse_seconds"] if ar.get("reuse_seconds") is not None else 240)),
        )
    if auth == "app" and app is None:
        raise ConfigError(f"site {name!r}: auth: app needs an app_request section.")
    markers = raw.get("login_markers")
    return Site(
        name=name,
        url=url,
        description=str(raw.get("description") or ""),
        aliases=[str(a) for a in (raw.get("aliases") or [])],
        api_hosts=[str(h).lower().strip() for h in (raw.get("api_hosts") or [])],
        auth=auth,
        app_request=app,
        allow_writes=bool(raw.get("allow_writes", False)),
        start_path=str(raw.get("start_path") or "/"),
        login_markers=[str(m) for m in markers] if markers else list(DEFAULT_LOGIN_MARKERS),
        custom_login_markers=bool(markers),
        login_text=[str(t) for t in (raw.get("login_text") or [])],
        sso_button=str(raw.get("sso_button") or "").strip(),
    )


def load_config(explicit: str | os.PathLike | None = None) -> Config:
    path = find_config(explicit)
    if path is None:
        return Config()
    if not path.exists():
        raise ConfigError(f"Config file not found: {path}")
    data = _read(path)
    base = path.parent
    sites_raw = data.get("sites") or {}
    if not isinstance(sites_raw, dict):
        raise ConfigError("`sites` must be a mapping of name -> settings.")
    sites = {str(k): _site(str(k), v) for k, v in sites_raw.items()}
    cdp = str(data.get("cdp_url") or DEFAULT_CDP_URL).rstrip("/")
    ch = urlparse(cdp).hostname
    if ch not in ("127.0.0.1", "localhost", "::1"):
        raise ConfigError("cdp_url must point to this machine (127.0.0.1): never expose the debugging port.")
    return Config(
        path=path,
        cdp_url=cdp,
        profile_dir=_path(data.get("profile_dir"), DEFAULT_PROFILE, base),
        output_dir=_path(data.get("output_dir"), HOME / "output", base),
        sites=sites,
        allow_unlisted_sites=bool(data.get("allow_unlisted_sites", False)),
        reuse_tabs=bool(data.get("reuse_tabs", True)),
        max_captures_per_site=int(data.get("max_captures_per_site") or 80),
        max_body_bytes=int(data.get("max_body_bytes") or 5_000_000),
        request_timeout_seconds=float(data.get("request_timeout_seconds") or 60),
        check_for_updates=bool(data.get("check_for_updates", True)),
        extra_secret_keys=_pattern(data.get("extra_secret_keys")),
        extra_secret_patterns=_regexes(data.get("extra_secret_patterns")),
        extra_noise_hosts=_pattern(data.get("extra_noise_hosts")),
        state_dir=_path(data.get("state_dir"), HOME / "state", base),
        audit_log=_path(data.get("audit_log"), None, base) if data.get("audit_log") else None,
    )


def cdp_port(cfg: Config) -> int:
    return urlparse(cfg.cdp_url).port or 9222
