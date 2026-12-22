"""Command line: `portal-mcp [serve|browser|check|init]`."""
from __future__ import annotations

import argparse
import asyncio
import shutil
import sys
from importlib import resources
from pathlib import Path

from . import __version__
from .config import HOME, ConfigError, cdp_port, find_config, load_config


def _cmd_serve(a) -> int:
    from .server import serve

    serve(load_config(a.config))
    return 0


def _cmd_browser(a) -> int:
    from .launch import cdp_alive, launch_browser

    cfg = load_config(a.config)
    port = a.port or cdp_port(cfg)
    profile = Path(a.profile).expanduser() if a.profile else cfg.profile_dir
    urls = [s.absolute(s.start_path) for s in cfg.sites.values()] if a.open_sites else []
    proc = launch_browser(port, profile, chrome=a.chrome, headless=a.headless, urls=urls)
    info = cdp_alive(port) or {}
    if proc is None:
        print(f"Already running on 127.0.0.1:{port} ({info.get('Browser', 'unknown browser')}).")
    else:
        print(f"Started {info.get('Browser', 'browser')} on 127.0.0.1:{port} with profile {profile}.")
        print("Sign in to your portals in that window, then leave it open (minimized is fine).")
    if cfg.cdp_url.rstrip("/") != f"http://127.0.0.1:{port}":
        print(f"Note: your config points at {cfg.cdp_url}; set cdp_url: http://127.0.0.1:{port} to match.")
    return 0


def _cmd_check(a) -> int:
    from .browser import Browser, BrowserError

    try:
        cfg = load_config(a.config)
    except ConfigError as e:
        print(f"Config error: {e}")
        return 2
    print(f"portal-mcp {__version__}")
    if cfg.check_for_updates:
        from .updates import HOW_TO_UPDATE, latest_version, newer

        latest = latest_version()
        if latest is None:
            print("update:  could not reach PyPI to check")
        elif newer(latest, __version__):
            print(f"update:  {latest} is available. {HOW_TO_UPDATE}")
        else:
            print("update:  up to date")
    print(f"config:  {cfg.path or '(none found: run `portal-mcp init`)'}")
    print(f"browser: {cfg.cdp_url}")
    print(f"output:  {cfg.output_dir}")
    print(f"audit:   {cfg.audit_path}")

    async def run() -> int:
        br = Browser(cfg)
        try:
            ctx = await br.context()
            print(f"browser: running, {len(ctx.pages)} tab(s) open")
            for s in cfg.sites.values():
                tabs = br.open_tabs(ctx, s)
                if tabs:
                    state, why = await br.check_session(s, tabs[0])
                    state += f" ({why})" if why else ""
                else:
                    state = "no tab (opened on first use)"
                flags = f"auth={s.auth}" + (", writes allowed" if s.allow_writes else "")
                print(f"  - {s.name:<16} {s.url:<40} {flags:<26} {state}")
            return 0
        except BrowserError as e:
            print(f"browser: not running. {e}")
            return 1
        finally:
            await br.close()

    if not cfg.sites:
        print("No sites configured yet.")
    return asyncio.run(run())


def _cmd_init(a) -> int:
    target = Path(a.path).expanduser() if a.path else (find_config() or HOME / "sites.yaml")
    if target.exists() and not a.force:
        print(f"{target} already exists (use --force to overwrite).")
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    src = resources.files("portal_mcp").joinpath("sites.example.yaml")
    with resources.as_file(src) as f:
        shutil.copyfile(f, target)
    print(f"Wrote {target}. Edit it: add your portals under `sites:`.")
    return 0


def _cmd_demo(a) -> int:
    from .demo_portal import run

    return run(a.port)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="portal-mcp", description="Use web portals as APIs through your own browser session.")
    ap.add_argument("--version", action="version", version=f"portal-mcp {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("serve", help="run the MCP server over stdio (default)")
    p.add_argument("--config", help="path to sites.yaml / sites.json")
    p.set_defaults(fn=_cmd_serve)

    p = sub.add_parser("browser", help="start the dedicated browser with a debugging port")
    p.add_argument("--config")
    p.add_argument("--port", type=int, help="CDP port (default: from cdp_url, else 9222)")
    p.add_argument("--profile", help="browser profile folder (default: ~/.portal-mcp/chrome-profile)")
    p.add_argument("--chrome", help="path to Chrome/Edge/Brave/Chromium")
    p.add_argument("--headless", action="store_true", help="no window (for tests; you cannot sign in)")
    p.add_argument("--open-sites", action="store_true", help="open every configured site in a tab")
    p.set_defaults(fn=_cmd_browser)

    p = sub.add_parser("check", help="validate the config and show which sites are signed in")
    p.add_argument("--config")
    p.set_defaults(fn=_cmd_check)

    p = sub.add_parser("init", help="write an example config to ~/.portal-mcp/sites.yaml")
    p.add_argument("--path", help="where to write it")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=_cmd_init)

    p = sub.add_parser("demo", help="run Acme Helpdesk, a fake portal to try portal-mcp safely")
    p.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765)")
    p.set_defaults(fn=_cmd_demo)

    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0].startswith("--config"):
        argv = ["serve", *argv]
    a = ap.parse_args(argv)
    try:
        sys.exit(a.fn(a))
    except (ConfigError, FileNotFoundError, RuntimeError) as e:
        print(f"portal-mcp: {e}", file=sys.stderr)
        sys.exit(2)
