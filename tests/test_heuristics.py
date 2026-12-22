import pytest

from portal_mcp.config import Site
from portal_mcp.heuristics import login_html, login_page, login_url, side_effects


@pytest.mark.parametrize("url, expected", [
    ("https://p.example.com/sso?redirect_to=%2Fdashboard", True),
    ("https://p.example.com/login", True),
    ("https://p.example.com/auth/saml2/start", True),
    ("https://p.example.com/oauth2/authorize?x=1", True),
    ("https://p.example.com/tickets?view=ssoish", False),
    ("https://p.example.com/reports/logins-by-day", False),
    ("https://p.example.com/api/v1/devices", False),
])
def test_login_url(url, expected):
    assert login_url(url) is expected


def test_site_login_required_uses_path_check_only_with_default_markers():
    default = Site(name="a", url="https://a.example.com")
    assert default.login_required("https://a.example.com/sso?redirect_to=/x")
    custom = Site(name="b", url="https://b.example.com", login_markers=["/signed-out"], custom_login_markers=True)
    assert not custom.login_required("https://b.example.com/sso?redirect_to=/x")
    assert custom.login_required("https://b.example.com/signed-out")


def test_login_page_content():
    assert login_page("Sign in with SSO", 16, False)
    assert login_page("Welcome back. Log in to continue", 32, False)
    assert login_page("Iniciar sesión", 14, False)
    assert login_page("Email Password Remember me", 26, True)
    assert login_page("Your session ended. Please authenticate.", 40, False, ["session ended"])
    long_page = "Dashboard " * 100 + "Log in history"
    assert not login_page(long_page, len(long_page), False)
    assert not login_page("Tickets: 12 open, 3 pending", 27, False)
    medium = "Create user. Name, role, groups and notes for the new account. " * 20
    assert not login_page(medium, len(medium), True)  # 1300 characters, a password field, no sign-in words
    settings = "Account settings " * 200
    assert not login_page(settings, len(settings), True)  # a long page with a password field (e.g. change password)


def test_login_html():
    assert login_html('<html><form><input type="password" name="p"></form></html>')
    assert login_html("<html><body><form action='/x'><button>Sign in with SSO</button></form></body></html>")
    assert not login_html("<html><body>Report ready</body></html>")


def test_side_effects():
    fx = side_effects("POST", "https://t.example.com/api/tickets/5/notes",
                      {"note": "Done", "sendemail": True, "emailto": "user@client.example", "hidden": False})
    joined = " | ".join(fx)
    assert "user@client.example" in joined and "sendemail=True" in joined and "sets fields: note" in joined
    assert "hidden" not in joined.split("notification")[1].split("|")[0]
    fx = side_effects("DELETE", "https://t.example.com/api/devices/7", None)
    assert fx[0].startswith("deletes /api/devices/7")
    fx = side_effects("POST", "https://r.example.com/api/devices/7/reboot", {})
    assert any("reboot" in x and "high impact" in x for x in fx)
    assert side_effects("PUT", "https://t.example.com/api/x", {"note": "hi"}) == ["sets fields: note"]
