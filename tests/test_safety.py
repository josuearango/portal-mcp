from portal_mcp.safety import (
    REDACTED,
    is_secret_key,
    is_sensitive_url,
    redact,
    redact_body,
    redact_text,
    redact_url,
)

# Fake secrets, assembled at runtime so secret scanners do not flag this file.
JWT = ".".join(["eyJ" + "a" * 20, "eyJ" + "b" * 20, "c" * 30])
FAKE_AWS_ID = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_secret_keys_are_redacted():
    data = {
        "access_token": "abc123",
        "refreshToken": "xyz",
        "Password": "hunter2",
        "client_secret": "s",
        "Cookie": "a=b; c=d",
        "Authorization": "Bearer something",
        "csrfToken": "q",
        "api_key": 12345,
        "name": "Printer 3",
        "count": 4,
    }
    out = redact(data)
    for k in ("access_token", "refreshToken", "Password", "client_secret", "Cookie", "Authorization", "csrfToken", "api_key"):
        assert out[k] == REDACTED, k
    assert out["name"] == "Printer 3"
    assert out["count"] == 4


def test_nested_secret_containers_are_redacted_whole():
    out = redact({"cookies": {"sid": "1", "pref": "dark"}, "items": [{"token": "t", "id": 7}]})
    assert out["cookies"] == REDACTED
    assert out["items"] == [{"token": REDACTED, "id": 7}]


def test_useful_keys_are_kept():
    data = {
        "nextPageToken": "CURSOR1",
        "continuation_token": "c2",
        "token_type": "Bearer",
        "passwordLastSet": "2026-01-01",
        "passwordNeverExpires": True,
        "hasPassword": True,
        "tokenExpiry": "2026-01-01",
    }
    assert redact(data) == data


def test_booleans_and_empty_values_are_not_redacted():
    assert redact({"password": None, "token": "", "mfa_code": False}) == {"password": None, "token": "", "mfa_code": False}


def test_secret_values_anywhere():
    s = f"header Bearer {JWT} and ghp_{'a' * 30} and {FAKE_AWS_ID}"
    out = redact_text(s)
    assert JWT not in out and "ghp_" not in out and "AKIA" not in out
    assert redact({"note": f"token is {JWT}"})["note"] == f"token is {REDACTED}"


def test_redact_url_query():
    u = redact_url("https://x.example.com/api/items?search=abc&access_token=SECRET&sig=S1&page=2")
    assert "SECRET" not in u and "S1" not in u
    assert "search=abc" in u and "page=2" in u


def test_sensitive_urls():
    for u in (
        "https://x.example.com/oauth/token",
        "https://x.example.com/api/auth/refresh",
        "https://x.example.com/login",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://x.example.com/api/session",
        "https://x.example.com/.well-known/openid-configuration",
    ):
        assert is_sensitive_url(u), u
    for u in ("https://x.example.com/api/tickets?id=1", "https://x.example.com/api/v1/computers/paged"):
        assert not is_sensitive_url(u), u


def test_redact_body_json_and_form():
    assert redact_body('{"user": "a", "password": "p"}') == {"user": "a", "password": REDACTED}
    assert redact_body("user=a&password=p&_csrf=zz") == {"user": "a", "password": REDACTED, "_csrf": REDACTED}


def test_is_secret_key_extra():
    import re

    extra = re.compile("license", re.I)
    assert is_secret_key("licenseKey", extra)
    assert not is_secret_key("licenseKey")


def test_embedded_json_strings_are_redacted():
    out = redact({"data": '{"title": "hello", "password": "p4ss"}', "json": {"password": "p4ss"}})
    assert "p4ss" not in str(out)
    assert '"title": "hello"' in out["data"]


def test_name_value_pairs_in_text():
    t = redact_text("login with password=hunter22 and api_key: abc123 then search=fine")
    assert "hunter22" not in t and "abc123" not in t and "search=fine" in t


def test_bitlocker_keys_and_configured_value_patterns():
    import re

    from portal_mcp.safety import redact, redact_text, set_extra_value_patterns

    key = "-".join(["123456"] * 8)
    assert key not in redact_text(f"Recovery key: {key}")
    assert redact({"info": f"key {key}"})["info"] == "key [REDACTED]"
    try:
        set_extra_value_patterns([re.compile(r"CUST-\d{4}")])
        assert redact_text("ref CUST-1234 ok") == "ref [REDACTED] ok"
    finally:
        set_extra_value_patterns([])
    assert redact_text("ref CUST-1234 ok") == "ref CUST-1234 ok"


# --------------------------------------------------------------------------- field values in the accessibility tree
from portal_mcp.safety import SECRET_FIELD_CSS, mask_field_values, snapshot_fields  # noqa: E402

SNAP = "\n".join([
    '- heading "Sign in" [level=2]',
    '- textbox "User name" [required]: demo',
    '- textbox "Password" [required]: made-up-pw-1',
    '- textbox "Note \\"draft\\"": hello there',
    "- textbox: unnamed value",
    '- searchbox "Search": password reset',
    '- textbox "Empty"',
    '- button "Sign in"',
])


def test_snapshot_fields_lists_fields_with_a_value():
    assert snapshot_fields(SNAP) == {("textbox", "User name"), ("textbox", "Password"), ("textbox", 'Note "draft"'),
                                     ("textbox", ""), ("searchbox", "Search")}


def test_mask_field_values_hides_secret_fields_only():
    out = mask_field_values(SNAP, {("textbox", "")})
    assert "made-up-pw-1" not in out                      # its name says it is a password
    assert "unnamed value" not in out                     # the browser said it is secret
    assert '- textbox "Password" [required]: ' + REDACTED in out
    for kept in ("demo", "hello there", "password reset", '- textbox "Empty"', '- button "Sign in"'):
        assert kept in out
    assert len(out.splitlines()) == len(SNAP.splitlines())


def test_secret_names_in_other_languages_and_codes():
    snap = "\n".join(['- textbox "Contraseña": a1', '- textbox "Mot de passe": a2', '- textbox "PIN": a3',
                      '- textbox "One-time code": a4', '- textbox "Verification code": a5', '- textbox "Title": keep'])
    out = mask_field_values(snap, set())
    assert [x for x in ("a1", "a2", "a3", "a4", "a5") if x in out] == []
    assert "keep" in out


def test_unreadable_names_are_masked():
    out = mask_field_values('- textbox "broken \\q": value-x', set())
    assert "value-x" not in out


def test_secret_field_css_values_are_quoted():
    # unquoted values that start with a digit ("2fa") make the whole selector invalid
    for part in SECRET_FIELD_CSS.split(", "):
        assert part.startswith("input[") and part.count('"') == 2, part
