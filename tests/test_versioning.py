"""The version has one source, the changelog covers it, update checks work offline, and releases are cut right."""
import importlib.util
import io
import json
import re
from pathlib import Path

import pytest

import portal_mcp
from portal_mcp import updates

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release", ROOT / "scripts" / "release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
VERSION = re.search(r'(?m)^version = "([^"]+)"$', PYPROJECT).group(1)


def test_one_version_source():
    assert portal_mcp.__version__ == VERSION  # read from the installed package, never typed twice
    assert f'"{VERSION}"' not in (ROOT / "src" / "portal_mcp" / "__init__.py").read_text(encoding="utf-8")


def test_server_json_matches_the_version():
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["name"] == "io.github.josuearango/portal-mcp"
    assert len(server["description"]) <= 100  # the registry's limit
    assert {server["version"], *(p["version"] for p in server["packages"])} == {VERSION}
    assert server["packages"][0]["identifier"] == "portal-mcp"
    # the registry checks PyPI ownership with this marker in the README (the PyPI description)
    assert f"<!-- mcp-name: {server['name']} -->" in (ROOT / "README.md").read_text(encoding="utf-8")
    bumped = json.loads(release.bump_server_json(json.dumps(server), "9.9.9"))
    assert bumped["version"] == "9.9.9" and bumped["packages"][0]["version"] == "9.9.9"
    assert bumped["name"] == server["name"]


def test_changelog_covers_the_current_version():
    assert re.search(rf"(?m)^## \[{re.escape(VERSION)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", CHANGELOG)
    assert re.search(r"(?m)^## \[Unreleased\]$", CHANGELOG)
    assert release.notes(CHANGELOG, VERSION).strip()


@pytest.mark.parametrize("latest, current, expected", [
    ("0.2.0", "0.1.0", True),
    ("0.1.10", "0.1.9", True),
    ("1.0.0", "0.9.9", True),
    ("0.1.0", "0.1.0", False),
    ("0.1.0", "0.2.0", False),
    ("0.2.0rc1", "0.1.0", False),   # pre-releases are not offered
    ("0.2.0.dev3", "0.1.0", False),
    ("0.1.1", "0+unknown", True),
])
def test_newer(latest, current, expected):
    assert updates.newer(latest, current) is expected


def test_update_info_without_network(monkeypatch):
    def fake_urlopen(req, timeout):
        assert req.full_url == "https://pypi.org/pypi/portal-mcp/json" and timeout == 3.0
        assert "portal-mcp/" in req.get_header("User-agent")  # a generic client name, nothing personal
        return io.BytesIO(json.dumps({"info": {"version": "9.9.9"}}).encode())

    monkeypatch.setattr(updates.urllib.request, "urlopen", fake_urlopen)
    info = updates.update_info("0.1.0")
    assert info["latest"] == "9.9.9" and info["current"] == "0.1.0" and "uv tool upgrade" in info["how"]
    assert updates.update_info("9.9.9") is None

    def offline(req, timeout):
        raise OSError("no network")

    monkeypatch.setattr(updates.urllib.request, "urlopen", offline)
    assert updates.latest_version() is None and updates.update_info("0.1.0") is None


SAMPLE = """# Changelog

## [Unreleased]

### Fixed

- Something.

## [0.1.0] - 2026-12-22

First release.

[Unreleased]: https://github.com/josuearango/portal-mcp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/josuearango/portal-mcp/releases/tag/v0.1.0
"""


def test_release_changelog_and_notes():
    out = release.release_changelog(SAMPLE, "0.1.0", "0.1.1", "2027-01-05")
    assert "## [Unreleased]\n\n## [0.1.1] - 2027-01-05\n\n### Fixed\n\n- Something." in out
    assert "[Unreleased]: https://github.com/josuearango/portal-mcp/compare/v0.1.1...HEAD" in out
    assert "[0.1.1]: https://github.com/josuearango/portal-mcp/compare/v0.1.0...v0.1.1" in out
    assert release.notes(out, "0.1.1").startswith("### Fixed\n\n- Something.")
    assert "First release." not in release.notes(out, "0.1.1")
    assert release.notes(out, "0.1.0").startswith("First release.")
    assert release.unreleased_body(out) == ""
    assert release.bump_pyproject('name = "x"\nversion = "0.1.0"\n', "0.1.1") == 'name = "x"\nversion = "0.1.1"\n'


def test_release_refuses_mistakes():
    empty = SAMPLE.replace("### Fixed\n\n- Something.\n\n", "### Fixed\n\n")
    with pytest.raises(release.ReleaseError, match="empty"):
        release.release_changelog(empty, "0.1.0", "0.1.1", "2027-01-05")
    with pytest.raises(release.ReleaseError, match="already has a section"):
        release.release_changelog(SAMPLE, "0.0.9", "0.1.0", "2027-01-05")
    with pytest.raises(release.ReleaseError, match="no section"):
        release.notes(SAMPLE, "0.9.0")
    with pytest.raises(release.ReleaseError, match="not a version"):
        release.release("v1", dry_run=True)
    with pytest.raises(release.ReleaseError, match="not above"):
        release.release(VERSION, dry_run=True)
