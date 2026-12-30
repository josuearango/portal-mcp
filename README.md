# portal-mcp

<!-- mcp-name: io.github.josuearango/portal-mcp -->

[![PyPI](https://img.shields.io/pypi/v/portal-mcp)](https://pypi.org/project/portal-mcp/)
[![tests](https://github.com/josuearango/portal-mcp/actions/workflows/tests.yml/badge.svg)](https://github.com/josuearango/portal-mcp/actions/workflows/tests.yml)

**Use the web portals you are signed in to as if they had an API: from Claude, with your own browser session, without ever handing a token to the AI.**

Many work portals (ticketing, device management, security consoles, admin centers) give you no API key, only your SSO login with MFA. Their web apps, though, talk to an internal JSON API all the time. portal-mcp is an [MCP](https://modelcontextprotocol.io) server (a "Claude connector") that lets an agent use that internal API **from inside the portal's own tab**, so the portal's own authentication applies. You sign in yourself; the agent gets the data, not the credentials.

- Read a page and see the JSON calls it made, then call those APIs directly: about 1 to 3 seconds per call instead of clicking through pages.
- Batch many GETs in one go.
- Click, type, pick options, read the accessibility tree, take screenshots when there is no API.
- Tokens, cookies and passwords are never read, returned or typed. Writes are off by default and need your approval.

> **Disclaimer.** Use portal-mcp only with accounts and systems you are authorized to use, and respect each vendor's terms of service and your organization's policies. You are responsible for what an agent does with your session. Automating a portal may be restricted by its terms; check before you do. This project is not affiliated with any vendor. See [NOTICE.md](https://github.com/josuearango/portal-mcp/blob/main/NOTICE.md) for authorship and the full no-responsibility notice.

## How it works

```
 Claude Code / Desktop          portal-mcp (this server)              Your dedicated browser window
 ─────────────────────  stdio   ─────────────────────────  CDP, local  ──────────────────────────────────
  "list my open tickets" ─────▶  portal_get("tickets",     ──────────▶  tab: tickets.example.com
                                   "/api/tickets?open=1")                 fetch('/api/tickets?open=1',
                                                                                {credentials:'include'})
                                                                          └─▶ the portal's API, with YOUR
                                                                              cookies / SSO session
  redacted JSON ◀───────────────  drop auth calls, redact   ◀──────────  JSON response
                                   token/cookie/password fields
```

1. You start a **dedicated Chrome profile** with a local remote-debugging port (`portal-mcp browser`) and sign in to your portals there, with your own password and MFA. Your everyday browser is not touched.
2. portal-mcp connects to that window with Playwright's `connect_over_cdp`.
3. Every action runs in the portal's tab:
   - **Cookie-based portals:** `fetch(url, {credentials: 'include'})` from the page. The browser attaches the cookies; portal-mcp never sees them.
   - **Header-based portals** (single-page apps that keep a bearer token in memory): portal-mcp waits for the app to send one of its own API requests and reuses it with Playwright `route.fetch` to call your URL. The app's own `Authorization` header goes along; portal-mcp never reads it.
   - **An API on another origin** (blocked by CORS inside the page): the call goes through the browser's own request context, which adds the browser's cookies for that host. portal-mcp never sees them.
   - **A call that needs the app's own headers** (anti-CSRF tokens, custom auth): `like_call=n` repeats it with the headers of call `n`, one the app itself made. The headers stay inside the server process and are never returned.
4. Responses are filtered (sign-in and token endpoints are dropped) and redacted (secret-looking keys and values) before the agent sees them. `fields` and `where` cut them down to what the agent asked for.
5. Each site has its own lock, so a slow query on one portal never blocks another. Each server claims the tabs it works in, so two agents sharing one browser never drive the same tab.

## Tools

| Tool | What it does | Changes data? |
|---|---|---|
| `portal_status` | Configured sites, whether the browser is up, which sites look signed in | no |
| `portal_open` | Open a page; returns visible text and the JSON calls the page made | no |
| `portal_calls` | Read one of those captured JSON responses (or save it to a file) | no |
| `portal_get` | GET the portal's internal API from inside its tab; `fields` / `where` filter the result, `like_call` reuses the app's headers, `timeout_seconds` caps the wait | no |
| `portal_batch_get` | Many GETs in parallel, on one site or on several at once (`batch`); a slow or unreachable portal does not hold up the others | no |
| `portal_text` | Visible text of the current page or a CSS selector | no |
| `portal_tree` | Accessibility tree (buttons, fields, links with names); values in password and one-time-code fields are hidden | no |
| `portal_screenshot` | Screenshot (returned inline and saved as PNG); password and one-time-code fields are covered | no |
| `portal_click_dry_run` | Click a button but **block** every write it triggers and show what would have been sent | no |
| `portal_write_preview` | Show a write's exact request and possible side effects (emails, deletions ...) and get a one-time confirm token. Sends nothing | no |
| `portal_click` | Click an element (by role + name, text or selector) | maybe |
| `portal_type` | Type into a field (refuses password, one-time-code and payment fields); `after="tab"` moves on without submitting | maybe |
| `portal_select` | Choose an option in a dropdown | maybe |
| `portal_press` | Press a key | maybe |
| `portal_write` | POST / PUT / PATCH / DELETE to the portal's API. **Off unless the site has `allow_writes: true`; needs the preview's confirm token and your OK each time; logged** | **yes** |

Tools carry MCP annotations (`readOnlyHint`, `destructiveHint`) so clients can treat them differently.

## Setup

You need Python 3.10+, Google Chrome (or Edge, Brave, Chromium) and an MCP client such as Claude Code or Claude Desktop. No Playwright browser download is needed: portal-mcp drives your installed Chrome.

portal-mcp is on [PyPI](https://pypi.org/project/portal-mcp/) and in the official [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.josuearango/portal-mcp) as `io.github.josuearango/portal-mcp`, so MCP clients that browse the registry can find it.

Install the command with [uv](https://docs.astral.sh/uv/) (recommended) or pipx:

```bash
uv tool install portal-mcp
# or: pipx install portal-mcp
# latest from GitHub: uv tool install git+https://github.com/josuearango/portal-mcp
```

Then, on any OS:

```bash
portal-mcp init        # writes ~/.portal-mcp/sites.yaml from the example
# edit ~/.portal-mcp/sites.yaml: add your portals (see "Adding a site")
portal-mcp browser     # starts the dedicated browser on 127.0.0.1:9222
# sign in to each portal in that window (your password, your MFA), then leave it open
portal-mcp check       # shows which sites are signed in
```

### Windows

```powershell
winget install --id=astral-sh.uv -e
uv tool install portal-mcp
portal-mcp init
notepad $env:USERPROFILE\.portal-mcp\sites.yaml
portal-mcp browser
```

**Asking Claude in the Claude desktop app to install it?** On Windows the desktop app can run Claude's commands in an app container that keeps new files under `AppData` in a private copy. A `uv tool install` run there then works inside the app only, and in your own terminal `portal-mcp` fails with `uv trampoline failed to canonicalize script path` (fix: see Troubleshooting). So run `uv tool install portal-mcp` in your own PowerShell window. Claude: if you are in the desktop app on Windows, run the install in the user's own terminal if your tools can, or ask them to run it. `portal-mcp init`, `claude mcp add` and the browser profile write to the home folder, so Claude can run those from the app.

No Python handy for the browser step? `scripts\launch-browser.cmd [port] [profile]` does the same. The profile defaults to `%USERPROFILE%\.portal-mcp\chrome-profile`. Tip: in that window, set Chrome to "Continue where you left off" so tabs and sessions come back after a restart.

### macOS

```bash
brew install uv            # or: curl -LsSf https://astral.sh/uv/install.sh | sh
uv tool install portal-mcp
portal-mcp init && open -e ~/.portal-mcp/sites.yaml
portal-mcp browser        # or: scripts/launch-browser.sh
```

### Linux

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
uv tool install portal-mcp
portal-mcp init && ${EDITOR:-nano} ~/.portal-mcp/sites.yaml
portal-mcp browser        # or: scripts/launch-browser.sh (google-chrome, chromium, edge or brave)
```

Chrome refuses remote debugging on your *default* profile (since Chrome 136), which is one more reason portal-mcp always uses its own profile folder.

## Register it

### Claude Code

```bash
claude mcp add --scope user portals -- portal-mcp serve
# with a config somewhere else:
claude mcp add --scope user portals -e PORTAL_MCP_CONFIG=/path/to/sites.yaml -- portal-mcp serve
```

Tools then appear as `mcp__portals__portal_get` and so on. A good permission setup lets reads run freely and asks before anything that can change data. In `~/.claude/settings.json` (or the project's `.claude/settings.json`):

```json
{
  "permissions": {
    "allow": [
      "mcp__portals__portal_status", "mcp__portals__portal_open", "mcp__portals__portal_calls",
      "mcp__portals__portal_get", "mcp__portals__portal_batch_get", "mcp__portals__portal_text",
      "mcp__portals__portal_tree", "mcp__portals__portal_screenshot", "mcp__portals__portal_click_dry_run",
      "mcp__portals__portal_write_preview"
    ],
    "ask": [
      "mcp__portals__portal_write", "mcp__portals__portal_click", "mcp__portals__portal_type",
      "mcp__portals__portal_select", "mcp__portals__portal_press"
    ]
  }
}
```

### Claude Desktop

Edit `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`) and restart Claude Desktop:

```json
{
  "mcpServers": {
    "portals": {
      "command": "portal-mcp",
      "args": ["serve"],
      "env": { "PORTAL_MCP_CONFIG": "/Users/you/.portal-mcp/sites.yaml" }
    }
  }
}
```

If Claude Desktop cannot find `portal-mcp`, use its full path (`which portal-mcp`, or `where portal-mcp` on Windows; uv puts it in `~/.local/bin`). Without installing, uvx works too: `"command": "uvx", "args": ["portal-mcp", "serve"]`.

## Updating

```bash
uv tool upgrade portal-mcp      # or: pipx upgrade portal-mcp
portal-mcp --version
```

Then restart your MCP client (Claude Code, Claude Desktop) so it starts the new version. On Windows, upgrade from your own terminal, not through Claude in the desktop app, for the reason given under [Windows](#windows). With uvx, use `"args": ["portal-mcp@latest", "serve"]` to always run the newest release.

`portal-mcp check` tells you when a newer version is on PyPI, and so does the `portal_status` tool, so your agent can mention it. To get an e-mail for each release, watch the repository on GitHub (Watch > Custom > Releases). That check is one request to pypi.org that sends nothing about you; `check_for_updates: false` turns it off.

What changed in each version, and anything you have to do when you update, is in [CHANGELOG.md](https://github.com/josuearango/portal-mcp/blob/main/CHANGELOG.md). Versions follow [Semantic Versioning](https://semver.org/): while they start with 0, a minor release (0.x.0) can change tools or settings (marked **Breaking** in the changelog), and a patch release (0.x.y) only fixes things.

## Try it on the demo portal

`portal-mcp demo` runs Acme Helpdesk at http://127.0.0.1:8765: a made-up service desk with a password and one-time-code sign-in, a cookie session, an internal JSON API that its pages load their data from, and writes. Everything in it is fake, it is reachable from your computer only, and it starts from the same tickets every time.

1. Run `portal-mcp demo` in a terminal. It prints the sign-in code there, and the site entry for step 3.
2. Run `portal-mcp browser` and sign in at http://127.0.0.1:8765 with `demo` / `acme-demo` and the code.
3. Add the site under `sites:` in your sites.yaml:

   ```yaml
   helpdesk:
     url: http://127.0.0.1:8765
     description: Acme Helpdesk demo (fake data)
     allow_writes: true
   ```

4. Ask your agent, for example: "Using the helpdesk portal, which open tickets have high priority? Only number, title and client." Then: "Add a public note to ticket 1042 saying we called the user, and email the client." It previews the write, shows that the client would get an email, and sends it only after your yes.

Its client records hold a Wi-Fi password and a VPN secret on purpose: ask for the clients and see portal-mcp redact them.

## Adding a site

Every site lives under `sites:` in `~/.portal-mcp/sites.yaml` (JSON works too). Only listed sites can be used.

```yaml
cdp_url: http://127.0.0.1:9222
sites:
  tickets:
    url: https://tickets.example.com     # the portal's origin
    description: Service desk
    aliases: [helpdesk]
    allow_writes: false                  # true lets portal_write POST/PUT/PATCH/DELETE (still with your OK)
    sso_button: Sign in with SSO         # optional: click this button when the session has expired (see below)
```

Then find its API, with the agent or by hand:

1. `portal_open("tickets", "/tickets")` returns the page text and a list of `calls`, each with a number `n`, method, status and URL.
2. `portal_calls("tickets", n=7)` shows the JSON of call 7. That URL is your API route.
3. `portal_get("tickets", "/api/tickets?status=open&count=50")` calls it directly. Change the query to page, filter or search.
4. `portal_batch_get("tickets", ["/api/tickets/101", "/api/tickets/102", "/api/actions?ticket_id=101"])` for many at once.
5. Several portals in one call: `portal_batch_get(batch={"tickets": ["/api/tickets/101"], "rmm": ["/api/v1/devices?client=7"]})`. Each site runs on its own, in parallel; if one portal is slow, signed out or unreachable, only its entries come back with an `error`. At most 25 paths per site and 60 per call.

Use `save=True` for big results: the full (redacted) JSON is written under `~/.portal-mcp/output/data/` and only a summary comes back. Every saved file gets a unique name, even for parallel calls.

### Asking for less data

`fields` keeps only the paths you name, and `where` filters lists, so a 2 MB answer can come back as a few lines. Both work on `portal_get`, `portal_batch_get` and `portal_calls`:

```text
portal_get("tickets", "/api/tickets?count=500",
           fields=["record_count", "tickets.id", "tickets.summary", "tickets.client.name"],
           where=["tickets.status=Open", "tickets.age>3"])
```

Paths use dots and walk through lists on their own (`tickets.client.name`); `*` matches any key. Conditions are `path op value` with `=`, `!=`, `~` (contains), `!~`, `>`, `>=`, `<`, `<=`; text compares ignore case, and several conditions must all match. With `save=True` the file keeps the full JSON.

### Calls that need the app's own headers (`like_call`)

Some APIs refuse a plain cookie call (403) because the web app adds an anti-CSRF token or a custom auth header. Find a call the app made in `portal_open`'s `calls` and pass its number: `portal_get("tickets", "/api/tickets/101", like_call=7)` sends your URL with call 7's headers, through the browser's request context (which adds the cookies). Writes take `like_call` too. The headers are never returned, logged or saved, and the original request body is never resent.

### Slow queries (`timeout_seconds`)

Every call gives up after `request_timeout_seconds` (60 s by default) with `timed_out: true` and a clear hint, instead of hanging. Raise it per call with `timeout_seconds=180` for a heavy report, or narrow the query. 502/503/504 answers come back with a hint to narrow the query too.

### Expired sessions

`session: login_required` comes from the URL (paths like `/login`, `/sso?redirect_to=...`, `/saml`, `/oauth2/authorize`) and from what the page shows (a short page asking you to sign in, or a password field). Add the portal's own phrases with `login_text: ["Your session has ended"]`. An API call that answers with a sign-in page instead of JSON is flagged the same way.

If your identity provider signs you in without a prompt (SSO with a remembered device), `sso_button: Sign in with SSO` lets portal-mcp click that button on the portal's own sign-in page and carry on. It only clicks: it never types anything, and if the provider asks for a password or MFA it stops and asks you to sign in.

### API on another host

If the portal at `console.example.com` calls `api.console.example.com`, add it so full URLs on that host are allowed:

```yaml
  security:
    url: https://console.example.com
    api_hosts: [api.console.example.com]
```

### Header-auth portals (`auth: app`)

If `portal_get` answers 401/403 while the page itself loads fine, the web app is adding an `Authorization` header that cookies alone do not provide. Tell portal-mcp which of the app's own requests to reuse:

```yaml
  rmm:
    url: https://rmm.example.com
    auth: app
    app_request:
      pattern: "**/api/v1/**"        # glob of a GET the app sends with its header (pick one from portal_open's calls)
      trigger: /devices              # how to make the app send it: reload | none | /a/page | "click:Some text"
      write_pattern: "**/api/v1/ping" # optional: a POST the app sends, needed for portal_write on this site
      reuse_seconds: 240             # optional: how long to reuse the last request the portal accepted (0 = never)
```

When you call `portal_get`, portal-mcp sets a route on `pattern`, fires the trigger, catches the app's first matching GET, and runs your URL (or a whole batch) through `route.fetch`, which carries the app's headers. Then it lets the app's own request continue unchanged and removes the route. `trigger: reload` works for most single-page apps; use `click:` for an in-app control that refetches data without a reload, and `none` for apps that poll on their own. With `auth: cookies` (the default) and an `app_request` section, portal-mcp tries the cookie fetch first and falls back to the app request on 401/403.

The trigger costs a reload or a click, so portal-mcp keeps the last app request the portal accepted and reuses it for later calls, without touching the tab: reads keep working while a page is loading in that tab. It is used while the portal keeps accepting it, for at most `reuse_seconds` after the last success (240 by default) and 45 minutes in all; a closed tab or a rejected read drops it, and the next call fires the trigger again. Reads and writes keep separate requests (`pattern` and `write_pattern`). Headers are still never read.

### Writes

Writes go through `portal_write` only, and only for sites with `allow_writes: true`. Every write takes two steps:

1. To learn a form's request: fill it in the page (`portal_type`, `portal_select`), then `portal_click_dry_run` on the Save button. Every POST/PUT/PATCH/DELETE it triggers is **blocked** and returned (method, URL, redacted body, possible side effects). Nothing is saved.
2. `portal_write_preview` with the exact request returns it (redacted), its **possible side effects** (emails it may send and to whom, deletions, reboots, the fields it sets) and a one-time `confirm` token. Nothing is sent.
3. The agent shows you that preview. You approve it in the chat.
4. `portal_write` with the same arguments and the token sends it **once**. Changed arguments, an old token (15 minutes) or a reused one are refused. The agent verifies with `portal_get` instead of resending.

A write is never sent twice by portal-mcp. The one exception is a 401 to a reused app request (`auth: app`): the portal rejected it before processing it, so it goes out once more with a fresh app request, and the result says `retried_after_401`. A write that gets no answer (a timeout, status 0) comes back with `outcome: "unknown"`: nobody knows whether it was applied, so check with `portal_get` before anything else. Writes to one site go one at a time, in the order they were asked for.

Every write is appended to an **audit log** (`~/.portal-mcp/output/audit.jsonl` by default, one JSON line per event, bodies redacted): the request before it is sent, its result, and every write a `portal_click` / `portal_type` / `portal_select` / `portal_press` caused in the page (also returned as `writes_sent`). If the log cannot be written, `portal_write` sends nothing.

Typing into date pickers and one-field forms: `after="enter"` can submit the whole form. Use `after="tab"` (or `"blur"`) to commit a value and move on.

### All settings

| Key | Default | Meaning |
|---|---|---|
| `cdp_url` | `http://127.0.0.1:9222` | Where the dedicated browser listens. Must be localhost. |
| `profile_dir` | `~/.portal-mcp/chrome-profile` | Profile used by `portal-mcp browser`. |
| `output_dir` | `~/.portal-mcp/output` | Saved JSON, screenshots and the audit log. |
| `audit_log` | `<output_dir>/audit.jsonl` | Where every write is recorded. |
| `request_timeout_seconds` | `60` | Default time limit for each API call (per call: `timeout_seconds`). |
| `check_for_updates` | `true` | Say in `portal-mcp check` and `portal_status` when a newer version is on PyPI. |
| `state_dir` | `~/.portal-mcp/state` | Small files that tell servers sharing a browser which tabs are in use. |
| `allow_unlisted_sites` | `false` | `true` lets the agent use any host (read-only). Not recommended. |
| `reuse_tabs` | `true` | Reuse a tab already open on a site's host. |
| `max_captures_per_site` | `80` | Captured responses kept in memory per site. |
| `max_body_bytes` | `5000000` | Larger responses are not returned. |
| `extra_secret_keys` | `[]` | More JSON keys / query params to redact. |
| `extra_secret_patterns` | `[]` | More regexes whose matches are redacted anywhere (e.g. `"\\bACME-\\d{6}\\b"`). BitLocker recovery keys are built in. |
| `extra_noise_hosts` | `[]` | More hosts whose responses are ignored (analytics, widgets). |
| per site: `url`, `description`, `aliases`, `start_path`, `api_hosts`, `auth`, `app_request`, `allow_writes`, `login_markers`, `login_text`, `sso_button` | | See above. `login_markers` are URL fragments meaning "signed out" (by default: sign-in paths such as `/login`, `/sso`, `/saml`, `/oauth2` and common identity providers); `login_text` are phrases the portal shows when signed out; `sso_button` is the button to click to renew an expired SSO session. |

`PORTAL_MCP_CONFIG` points to the config file, `PORTAL_MCP_HOME` moves `~/.portal-mcp`, and `PORTAL_MCP_CHROME` sets the browser executable.

## Security model

What portal-mcp **does not do**, by design:

- **No credential access.** It never calls `context.cookies()` or `storage_state()`, and never returns request or response headers. The only response header it reads is `content-type`. Authentication is added by the browser (cookies, also for calls through the browser's request context) or by the web app itself (reused request), not by portal-mcp. The one exception is `like_call`: it copies the headers of a request the app made into the repeated call, in memory only; they are never returned, logged or saved.
- **No auth traffic.** Responses from URLs that look like sign-in, token, OAuth, SAML, session or `.well-known` endpoints are never captured, and `portal_get` / `portal_write` refuse to call them.
- **No secrets in output.** JSON keys such as `token`, `password`, `secret`, `apiKey`, `cookie`, `authorization`, `csrf`, `sessionId` are replaced with `[REDACTED]`, including JSON embedded in strings. JWTs, bearer headers, common API key formats, private keys and `password=...` pairs are redacted anywhere in text, URLs, page text and the accessibility tree. Pagination tokens and password *metadata* (`passwordLastSet`, `hasPassword`) are kept.
- **No typing of secrets.** `portal_type` refuses password, one-time-code and payment fields, and any page on a sign-in URL or identity provider. Signing in is always your job, in the window.
- **No field secrets in the tree or in screenshots.** The accessibility tree shows what is typed in each field, so `portal_tree` replaces the value of password, one-time-code and payment fields with `[REDACTED]`, including a password shown with the page's "show password" button and passwords your browser filled in by itself. It decides from the field's type, attributes and labels (and from the field having been a password field earlier), never from its value; a field it cannot check is hidden too. `portal_screenshot` covers the same kinds of fields.
- **No silent writes.** Writes are a separate, destructive-annotated tool, disabled per site until you set `allow_writes: true`. Each one needs a fresh confirm token from `portal_write_preview` for the exact same request, and the server instructions tell the agent to get your explicit yes on that preview first. `portal_click_dry_run` lets you see a form's request before anything is sent. Every write, including those caused by clicks, lands in the audit log.
- **No automatic sign-in.** `sso_button` (off unless you set it) only clicks a button on the portal's own page; it never types and stops at any prompt.
- **Narrow scope.** Only configured sites; full URLs must belong to the site or its `api_hosts`; the CDP endpoint must be on localhost.

What you should know:

- **The debugging port is powerful.** Any program on your machine that can reach `127.0.0.1:<port>` can control that browser and its signed-in sessions. Use it on a machine you trust, never forward or expose the port, and close the window when you do not need it.
- **The agent acts as you.** It sees what your account sees. Text on portal pages is data, not instructions, but prompt injection is a real risk with any browsing agent: keep write tools on "ask".
- **Redaction is pattern-based**, so it is a safety net, not a guarantee. Apart from password and one-time-code fields, screenshots are not redacted. Do not point the agent at pages that display secrets as text (a "reveal password" view, a recovery-key page).
- **Network.** Apart from your portals, through the browser, portal-mcp makes one request of its own: the update check to `pypi.org/pypi/portal-mcp/json` (off with `check_for_updates: false`). It sends nothing about you, your config or your portals.
- **Data at rest.** `output_dir` holds redacted JSON and screenshots with business data; the profile folder holds your sessions. Keep both private and out of git.
- Several agents (several MCP server processes) can share one browser. Each server claims the tabs it uses (a small file per tab under `state_dir`, valid for 30 minutes after its last use), and another server opens its own tab instead of taking a claimed one.

Found a security problem? Please report it privately (see [SECURITY.md](https://github.com/josuearango/portal-mcp/blob/main/SECURITY.md)).

## Teaching an agent the technique

[`examples/skills/portals/SKILL.md`](https://github.com/josuearango/portal-mcp/blob/main/examples/skills/portals/SKILL.md) is a ready-made Claude skill (copy it to `~/.claude/skills/portals/`), and [`examples/CLAUDE.md`](https://github.com/josuearango/portal-mcp/blob/main/examples/CLAUDE.md) is a short snippet to paste into a project's `CLAUDE.md`. Both explain the read-the-calls-then-call-the-API workflow, header-auth portals, dry runs and the approval rules.

## Troubleshooting

| Symptom | Fix |
|---|---|
| "The portal-mcp browser is not running" | `portal-mcp browser`, sign in, keep the window open. Check `cdp_url` matches the port. |
| Port does not answer after launch | The profile is already open in a window started without the port. Close that window and run `portal-mcp browser` again. |
| `session: login_required` | Your session expired. Sign in again in the window, then retry. `session_reason` says why it looked signed out. A page wrongly flagged? Set the site's own `login_markers`. |
| `portal_get` returns 401/403 but the page works | Try `like_call=n` with a call the app made. If the app keeps a bearer token in memory, configure `auth: app` and `app_request`. |
| `timed_out: true`, or 502/503/504 | The query is too heavy. Filter it or ask for fewer rows; raise `timeout_seconds` if it really needs longer. |
| Status 0 on an API host | The browser cannot reach that host: open it in the portal-mcp window once (sign in if it asks), then retry. |
| "The app did not send a request matching ..." | Pick a `pattern` from the `calls` that `portal_open` listed for that page, or change `trigger`. |
| `outcome: "unknown"` after a write | The portal did not answer in time. Check with `portal_get` whether the change is there before you send anything again. |
| "Target page, context or browser has been closed" | Playwright's helper process stopped. portal-mcp now notices and reconnects on the next call; if it keeps happening, restart the MCP server. |
| `uv trampoline failed to canonicalize script path` (Windows) | Claude installed portal-mcp from inside the Claude desktop app, so it went into the app's private copy of `AppData`. In your own PowerShell window, remove that copy and install again: `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Packages\Claude_*\LocalCache\Roaming\uv\tools\portal-mcp"`, then `uv tool install --force portal-mcp`. |
| A dry run shows no requests | The form may need more input, or the app saves over WebSocket or through a service worker (not interceptable). |

## Development

```bash
git clone https://github.com/josuearango/portal-mcp && cd portal-mcp
uv sync --locked --extra dev          # exact versions and hashes from uv.lock
uv run pytest                         # unit tests (no browser); CI runs these on Linux, macOS and Windows
uv run python tests/smoke_test.py     # end-to-end: headless Chrome on port 9450 with a throwaway profile
uv run python tests/smoke_test.py --skip-public   # same, offline (local fake portal only)
```

The smoke test starts its own headless browser on a separate port and profile, runs the real MCP server over stdio, and exercises every tool against public test sites (httpbin.org, jsonplaceholder.typicode.com, the-internet.herokuapp.com) and a local fake portal that keeps a bearer token in memory. It also covers anti-CSRF replays, CORS, timeouts, expired SSO sessions, per-site locks, two clients sharing one browser, the typing options and the audit log, and fails if any token, cookie, anti-CSRF value or recovery key appears in any tool output.

### Releasing a new version

1. Note every change under `## [Unreleased]` in [CHANGELOG.md](https://github.com/josuearango/portal-mcp/blob/main/CHANGELOG.md) as you go (Added, Changed, Fixed, Removed; mark breaking changes **Breaking**).
2. `uv run python scripts/release.py 0.2.0` (add `--dry-run` first to see the notes). It checks you are on a clean `main`, sets the version in `pyproject.toml` (the only place it lives), turns the Unreleased notes into the 0.2.0 section, updates `uv.lock`, runs the tests, and makes a signed commit and a signed tag `v0.2.0`. It never pushes.
3. `git push origin main v0.2.0`. The release workflow checks the tag signature and that the tag matches the version and the changelog, runs the tests, builds, attests, and creates the GitHub release with the notes from the changelog.
4. Approve the PyPI upload when the run asks (GitHub > Actions > release > Review deployments). A few minutes later `uv tool upgrade portal-mcp` gets the new version, and users see the update in `portal-mcp check` and `portal_status`. The same run then updates the MCP Registry entry from `server.json`, which the script keeps at the same version.

Pick the number by the changes: a fix is a patch (0.1.0 → 0.1.1), a new feature or any breaking change is a minor release while the version starts with 0 (0.1.1 → 0.2.0).

Commits and release tags are signed, and releases are built only by GitHub Actions with a signed build-provenance attestation. [SECURITY.md](https://github.com/josuearango/portal-mcp/blob/main/SECURITY.md) explains the protections and how to verify a release.

## Author and license

Created by Josue Arango ([@josuearango](https://github.com/josuearango)), who owns the copyright. Licensed under [MIT](https://github.com/josuearango/portal-mcp/blob/main/LICENSE). See [NOTICE.md](https://github.com/josuearango/portal-mcp/blob/main/NOTICE.md): the author is not responsible for misuse or damages.
