# Changelog

Every release of portal-mcp is listed here; the GitHub release notes are taken from this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). While the version starts with 0, a minor release (0.x.0) can change
tools or settings, and a patch release (0.x.y) only fixes things. Changes you have to act on are marked
**Breaking**.

To update: `uv tool upgrade portal-mcp` (or `pipx upgrade portal-mcp`), then restart your MCP client.

## [Unreleased]

## [0.3.0] - 2026-12-30

### Security

- `portal_tree` could return what was typed in a password or one-time-code field, including a password the
  browser filled in by itself or one shown with the page's "show password" button: the accessibility tree
  includes field values. Those values now show as `[REDACTED]`. A field counts as secret from its type,
  attributes and labels (in several languages) or from having been a password field earlier in the tab, never
  from its value; a field that cannot be checked is hidden too. Update soon if you use `portal_tree`.
- `portal_screenshot` covers password, one-time-code and payment fields.
- Error messages from Playwright lose their "Call log" before they are returned.

### Added

- `portal_batch_get(batch={"site_a": [...], "site_b": [...]})` reads several portals in one call, in parallel.
  A slow, signed-out or unreachable portal only gets an `error` on its own entries.
- `auth: app` portals reuse the last app request the portal accepted (`app_request.reuse_seconds`, 240 by
  default, 0 to turn it off), so later reads and writes skip the reload or click and do not wait for the tab.
- Write results say `outcome: "unknown"` when the portal did not answer, and `retried_after_401` when a reused
  app request was rejected with 401 and the write went out once more with a fresh one (the only resend).

### Changed

- Writes to one site go one at a time, in the order they were asked for.
- API reads with a reused app request no longer wait for a page that is loading in the same site's tab.
- The connection to the browser is checked with a real call, so portal-mcp reconnects by itself when
  Playwright's helper process has stopped (before, every call failed until the server was restarted).

### Fixed

- README: on Windows, install and upgrade from your own terminal, not through Claude in the Claude desktop app,
  whose app container keeps a private copy of `AppData`; Troubleshooting says how to repair such an install.

## [0.2.0] - 2026-12-22

### Added

- `portal-mcp demo` runs Acme Helpdesk, a fake portal with a one-time-code sign-in, a JSON API and writes, to
  try portal-mcp safely or record a demo.
- Listed in the official MCP Registry as `io.github.josuearango/portal-mcp` (`server.json`); each release
  updates the entry after the PyPI upload.

## [0.1.1] - 2026-12-22

### Added

- Update notices: `portal-mcp check` and the `portal_status` tool say when a newer version is on PyPI.
  `check_for_updates: false` turns this off.
- This changelog, release notes taken from it, and `scripts/release.py` to cut a release in one command.

### Changed

- The version is defined in one place, `pyproject.toml`.
- The README carries the marker the official MCP Registry needs to list portal-mcp.

## [0.1.0] - 2026-12-22

First release.

- Use web portals as APIs through your own signed-in browser window (SSO, MFA, cookies), without portal-mcp
  ever reading your tokens or cookies.
- 15 tools: read pages and the JSON calls they make, call a portal's API directly (`portal_get`,
  `portal_batch_get`), interact with pages, and write with a mandatory preview and confirm token.
- Header-auth portals (`auth: app`), APIs on other hosts, and replays of a call the app made (`like_call`).
- `fields` and `where` to return only what you ask for; per-call timeouts with clear errors.
- Expired-session detection by URL and page content, with optional SSO renewal (`sso_button`).
- Redaction of secrets in every output (keys, value patterns, BitLocker keys, your own patterns), an audit log
  of every write, one lock per site and tab claims between servers sharing a browser.

[Unreleased]: https://github.com/josuearango/portal-mcp/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/josuearango/portal-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/josuearango/portal-mcp/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/josuearango/portal-mcp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/josuearango/portal-mcp/releases/tag/v0.1.0
