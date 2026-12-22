"""Is a newer portal-mcp on PyPI?

One small GET to pypi.org's public JSON page for this package. Nothing about you, your config or your
portals is sent. Turn it off with `check_for_updates: false` in the config.
"""
from __future__ import annotations

import json
import re
import urllib.request

from . import __version__

PYPI_URL = "https://pypi.org/pypi/portal-mcp/json"
HOW_TO_UPDATE = ("uv tool upgrade portal-mcp (or: pipx upgrade portal-mcp), then restart your MCP client. "
                 "What changed: https://github.com/josuearango/portal-mcp/blob/main/CHANGELOG.md")


def parse(version: str) -> tuple[tuple[int, ...], bool]:
    """('1.2.3' -> ((1, 2, 3), True)); the flag is False for pre-releases and dev builds."""
    v = (version or "").strip().lower()
    nums = tuple(int(x) for x in re.findall(r"\d+", v.split("+")[0])[:3])
    final = bool(re.fullmatch(r"v?\d+(\.\d+){0,2}", v))
    return nums + (0,) * (3 - len(nums)), final


def newer(latest: str, current: str) -> bool:
    """True when `latest` is a final release above `current`."""
    (l_nums, l_final), (c_nums, _) = parse(latest), parse(current)
    return l_final and l_nums > c_nums


def latest_version(timeout: float = 3.0) -> str | None:
    """The newest version on PyPI, or None if PyPI cannot be reached."""
    req = urllib.request.Request(PYPI_URL, headers={"User-Agent": f"portal-mcp/{__version__}",
                                                    "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URL)
            return str(json.load(r)["info"]["version"])
    except Exception:
        return None


def update_info(current: str = __version__, timeout: float = 3.0) -> dict | None:
    """{'current', 'latest', 'how'} when a newer version exists, else None."""
    latest = latest_version(timeout)
    if latest and newer(latest, current):
        return {"current": current, "latest": latest, "how": HOW_TO_UPDATE}
    return None
