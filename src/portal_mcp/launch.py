"""Start the dedicated browser: Chrome (or another Chromium browser) with its own profile and a local
remote-debugging port. The user signs in to their portals in that window; portal-mcp connects to it.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import quote


def find_chrome(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("PORTAL_MCP_CHROME")
    if env:
        return env
    system = platform.system()
    candidates: list[str] = []
    if system == "Windows":
        roots = [os.environ.get(k) for k in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
        for r in filter(None, roots):
            candidates += [
                rf"{r}\Google\Chrome\Application\chrome.exe",
                rf"{r}\Microsoft\Edge\Application\msedge.exe",
                rf"{r}\BraveSoftware\Brave-Browser\Application\brave.exe",
                rf"{r}\Chromium\Application\chrome.exe",
            ]
    elif system == "Darwin":
        for base in ("/Applications", str(Path.home() / "Applications")):
            candidates += [
                f"{base}/Google Chrome.app/Contents/MacOS/Google Chrome",
                f"{base}/Chromium.app/Contents/MacOS/Chromium",
                f"{base}/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                f"{base}/Brave Browser.app/Contents/MacOS/Brave Browser",
            ]
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
                     "microsoft-edge", "microsoft-edge-stable", "brave-browser"):
            w = shutil.which(name)
            if w:
                candidates.append(w)
    for c in candidates:
        if Path(c).exists():
            return c
    raise FileNotFoundError(
        "Could not find Chrome, Edge, Brave or Chromium. Pass --chrome /path/to/browser or set PORTAL_MCP_CHROME."
    )


def cdp_alive(port: int, timeout: float = 1.5) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def open_tab(port: int, url: str) -> None:
    """Open a tab in a running browser through its local DevTools endpoint."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?{quote(url, safe=':/?&=#%')}", method="PUT")
    with urllib.request.urlopen(req, timeout=5):
        pass


def launch_browser(port: int, profile: Path, chrome: str | None = None, headless: bool = False,
                   urls: list[str] | None = None, wait: float = 30) -> subprocess.Popen | None:
    """Launch the browser detached. Returns the process, or None if the port was already serving CDP."""
    urls = list(urls or [])
    if cdp_alive(port):
        for u in urls:
            open_tab(port, u)
        return None
    exe = find_chrome(chrome)
    profile = Path(profile).expanduser()
    profile.mkdir(parents=True, exist_ok=True)
    args = [
        exe,
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if headless:
        args.append("--headless=new")
    # Headless Chrome accepts a single start URL; the others are opened over CDP once it is up.
    first, rest = (urls[:1], urls[1:]) if headless else (urls, [])
    args += first
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform == "win32":
        kw["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(args, **kw)
    deadline = time.time() + wait
    while time.time() < deadline:
        if cdp_alive(port):
            for u in rest:
                open_tab(port, u)
            return proc
        code = proc.poll()
        if code is not None:
            raise RuntimeError(
                f"The browser exited right away (code {code}). If this profile is already open in a window "
                "started without the debugging port, close that window and run this again."
            )
        time.sleep(0.4)
    raise RuntimeError(f"The browser started but port {port} is not answering after {wait:.0f} s.")
