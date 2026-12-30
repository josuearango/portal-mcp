import json

import pytest

from portal_mcp.config import ConfigError, load_config


def write(tmp_path, data, name="sites.json"):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_example_config_loads():
    from importlib import resources

    with resources.as_file(resources.files("portal_mcp").joinpath("sites.example.yaml")) as f:
        cfg = load_config(f)
    assert set(cfg.sites) == {"tickets", "rmm", "security"}
    assert cfg.sites["rmm"].auth == "app"
    assert cfg.sites["rmm"].app_request.pattern == "**/api/v1/**"
    assert cfg.sites["security"].hosts == {"console.example.com", "api.console.example.com"}
    assert not any(s.allow_writes for s in cfg.sites.values())


def test_resolve_by_name_alias_and_url(tmp_path):
    cfg = load_config(write(tmp_path, {"sites": {"tickets": {"url": "https://t.example.com/", "aliases": ["helpdesk"]}}}))
    assert cfg.resolve("tickets").name == "tickets"
    assert cfg.resolve("HelpDesk").name == "tickets"
    assert cfg.resolve("https://t.example.com/some/page").name == "tickets"
    with pytest.raises(ConfigError):
        cfg.resolve("https://other.example.org")


def test_unlisted_sites_opt_in(tmp_path):
    cfg = load_config(write(tmp_path, {"allow_unlisted_sites": True, "sites": {}}))
    s = cfg.resolve("https://other.example.org/x")
    assert s.adhoc and s.host == "other.example.org" and not s.allow_writes


def test_absolute_rejects_foreign_hosts(tmp_path):
    cfg = load_config(write(tmp_path, {"sites": {"a": {"url": "https://a.example.com", "api_hosts": ["api.a.example.com"]}}}))
    s = cfg.sites["a"]
    assert s.absolute("/api/x") == "https://a.example.com/api/x"
    assert s.absolute("https://api.a.example.com/v1") == "https://api.a.example.com/v1"
    with pytest.raises(ConfigError):
        s.absolute("https://evil.example.net/steal")


def test_validation(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {"sites": {"a": {"url": "http://a.example.com"}}}))
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {"sites": {"a": {"url": "https://a.example.com", "auth": "app"}}}))
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {"cdp_url": "http://10.0.0.5:9222", "sites": {}}))
    cfg = load_config(write(tmp_path, {"sites": {"dev": {"url": "http://localhost:8080"}}}))
    assert cfg.sites["dev"].url == "http://localhost:8080"


def test_new_settings(tmp_path):
    cfg = load_config(write(tmp_path, {
        "request_timeout_seconds": 120, "extra_secret_patterns": [r"CUST-\d{4}"], "audit_log": "logs/audit.jsonl",
        "sites": {"a": {"url": "https://a.example.com", "sso_button": "Sign in with SSO", "login_text": ["Session ended"]}},
    }))
    assert cfg.request_timeout_seconds == 120
    assert cfg.extra_secret_patterns[0].search("CUST-1234")
    assert cfg.audit_path == tmp_path / "logs" / "audit.jsonl"
    a = cfg.sites["a"]
    assert a.sso_button == "Sign in with SSO" and a.login_text == ["Session ended"]
    assert a.login_required("https://a.example.com/sso?redirect_to=%2F")
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {"extra_secret_patterns": ["(unclosed"], "sites": {}}))
    default = load_config(write(tmp_path, {"sites": {}}))
    assert default.audit_path == default.output_dir / "audit.jsonl"


def test_app_request_reuse_seconds(tmp_path):
    base = {"url": "https://app.example.com", "auth": "app"}
    cfg = load_config(write(tmp_path, {"sites": {
        "a": {**base, "app_request": {"pattern": "**/api/**"}},
        "b": {**base, "app_request": {"pattern": "**/api/**", "reuse_seconds": 0}},
        "c": {**base, "app_request": {"pattern": "**/api/**", "reuse_seconds": 60}},
    }}))
    assert [cfg.sites[n].app_request.reuse_seconds for n in "abc"] == [240, 0, 60]
