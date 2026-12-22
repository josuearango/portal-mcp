"""Cut a release: bump the version, date the changelog, test, and make a signed commit and tag.

    uv run python scripts/release.py 0.2.0            # prepare release 0.2.0
    uv run python scripts/release.py 0.2.0 --dry-run  # show what would change, change nothing
    uv run python scripts/release.py notes 0.2.0      # print the changelog section of a version

It never pushes. After it finishes, push the commit and the tag yourself:

    git push origin main v0.2.0

The release workflow then checks the signed tag, tests, builds, attests, creates the GitHub release with the
notes from CHANGELOG.md, waits for your approval before uploading to PyPI, and then updates the MCP Registry
entry (server.json).
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/josuearango/portal-mcp"
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
PYPROJECT_VERSION = re.compile(r'(?m)^version = "([^"]+)"$')


class ReleaseError(RuntimeError):
    pass


def current_version(pyproject: str) -> str:
    m = PYPROJECT_VERSION.search(pyproject)
    if not m:
        raise ReleaseError('pyproject.toml has no `version = "..."` line.')
    return m.group(1)


def as_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def bump_pyproject(pyproject: str, new: str) -> str:
    return PYPROJECT_VERSION.sub(f'version = "{new}"', pyproject, count=1)


def bump_server_json(text: str, new: str) -> str:
    """Set the version of server.json (the MCP Registry entry) and of each of its packages."""
    server = json.loads(text)
    server["version"] = new
    for package in server.get("packages", []):
        package["version"] = new
    return json.dumps(server, indent=2, ensure_ascii=False) + "\n"


def unreleased_body(changelog: str) -> str:
    m = re.search(r"(?ms)^## \[Unreleased\]\s*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)", changelog)
    if not m:
        raise ReleaseError("CHANGELOG.md has no '## [Unreleased]' section.")
    return m.group(1).strip()


def release_changelog(changelog: str, old: str, new: str, date: str) -> str:
    """Turn the Unreleased section into the section of `new`, and add a fresh Unreleased section."""
    if not re.sub(r"(?m)^#+ .*$", "", unreleased_body(changelog)).strip():
        raise ReleaseError("The Unreleased section of CHANGELOG.md is empty: write down what changed first.")
    if re.search(rf"(?m)^## \[{re.escape(new)}\]", changelog):
        raise ReleaseError(f"CHANGELOG.md already has a section for {new}.")
    out = re.sub(r"(?m)^## \[Unreleased\][ \t]*$", f"## [Unreleased]\n\n## [{new}] - {date}", changelog, count=1)
    link = re.compile(r"(?m)^\[Unreleased\]: .*$")
    if not link.search(out):
        raise ReleaseError("CHANGELOG.md has no '[Unreleased]: ...' link at the bottom.")
    return link.sub(f"[Unreleased]: {REPO}/compare/v{new}...HEAD\n[{new}]: {REPO}/compare/v{old}...v{new}", out, count=1)


def notes(changelog: str, version: str) -> str:
    """The changelog section of one version, for the GitHub release."""
    m = re.search(rf"(?ms)^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)", changelog)
    if not m:
        raise ReleaseError(f"CHANGELOG.md has no section for {version}.")
    return m.group(1).strip() + f"\n\nFull changelog: {REPO}/blob/main/CHANGELOG.md\n"


def run(*cmd: str, capture: bool = False) -> str:
    r = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=capture)
    if r.returncode != 0:
        raise ReleaseError(f"`{' '.join(cmd)}` failed" + (f":\n{r.stderr or r.stdout}" if capture else "."))
    return (r.stdout or "").strip() if capture else ""


def release(new: str, dry_run: bool) -> None:
    if not VERSION.match(new):
        raise ReleaseError(f"{new!r} is not a version like 1.2.3.")
    pyproject_path, changelog_path, server_path = ROOT / "pyproject.toml", ROOT / "CHANGELOG.md", ROOT / "server.json"
    pyproject = pyproject_path.read_text(encoding="utf-8")
    changelog = changelog_path.read_text(encoding="utf-8")
    old = current_version(pyproject)
    if as_tuple(new) <= as_tuple(old):
        raise ReleaseError(f"{new} is not above the current version {old}.")
    new_changelog = release_changelog(changelog, old, new, datetime.date.today().isoformat())

    branch = run("git", "rev-parse", "--abbrev-ref", "HEAD", capture=True)
    if branch != "main":
        raise ReleaseError(f"Releases are cut from main; this is {branch!r}.")
    if run("git", "status", "--porcelain", capture=True):
        raise ReleaseError("There are uncommitted changes: commit or drop them first.")
    if run("git", "tag", "-l", f"v{new}", capture=True):
        raise ReleaseError(f"Tag v{new} already exists.")

    print(f"Release {old} -> {new}\n\nRelease notes:\n")
    print(notes(new_changelog, new))
    if dry_run:
        print("Dry run: nothing changed.")
        return

    pyproject_path.write_text(bump_pyproject(pyproject, new), encoding="utf-8", newline="\n")
    server_path.write_text(bump_server_json(server_path.read_text(encoding="utf-8"), new), encoding="utf-8", newline="\n")
    changelog_path.write_text(new_changelog, encoding="utf-8", newline="\n")
    run("uv", "lock", "-q")
    run("uv", "sync", "-q", "--locked", "--extra", "dev")
    print("Running the tests ...")
    run("uv", "run", "--locked", "--extra", "dev", "pytest", "-q")
    run("git", "add", "pyproject.toml", "uv.lock", "CHANGELOG.md", "server.json")
    run("git", "commit", "-S", "-q", "-m", f"Release {new}")
    run("git", "tag", "-s", f"v{new}", "-m", f"portal-mcp {new}")
    print(f"\nCommitted and tagged v{new} (both signed). To publish it:\n\n    git push origin main v{new}\n\n"
          "Then approve the PyPI upload in the release run (GitHub > Actions > release).")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version", help="the new version (e.g. 0.2.0), or 'notes'")
    ap.add_argument("notes_version", nargs="?", help="with 'notes': the version whose notes to print")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.version == "notes":
            if not a.notes_version:
                raise ReleaseError("usage: release.py notes 1.2.3")
            sys.stdout.write(notes((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), a.notes_version))
        else:
            release(a.version, a.dry_run)
        return 0
    except ReleaseError as e:
        print(f"release: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
