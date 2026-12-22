# Security policy

portal-mcp sits between an AI agent and browser sessions that can reach sensitive systems, so security reports are
very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting on this repository
("Security" tab, "Report a vulnerability"). Include what you found, how to reproduce it, and its impact. You should
get an answer within a week.

Especially interesting:

- any way for a tool result to contain a cookie, token, password or API key;
- any way for the agent to call a sign-in or token endpoint, a host outside the configured sites, or a write method
  on a site without `allow_writes: true`;
- any way for page content to make the server do something the agent did not ask for;
- any way to send a write without a matching, unused confirm token from `portal_write_preview`, or without it
  being recorded in the audit log;
- any way for the headers reused by `like_call` to reach a tool result, a saved file or the audit log.

## How the code and releases are protected

The goal is that nobody can slip code into this project or into a release without it being visible, even with a
stolen GitHub password or token.

- **Signed commits and tags.** Every commit and release tag is signed with the maintainer's SSH key and shows as
  "Verified" on GitHub. The public key is in [`.github/allowed_signers`](.github/allowed_signers).
- **Protected `main` and tags.** `main` accepts only signed commits and cannot be force-pushed or deleted. Release
  tags (`v*`) cannot be moved or deleted.
- **Releases are built only by GitHub Actions** ([`release.yml`](.github/workflows/release.yml)), never on a
  laptop. The workflow refuses any tag not signed by the key above, runs the tests, builds the package from the
  locked dependencies, and creates a signed build-provenance attestation (Sigstore) for each file.
- **Pinned dependencies.** `uv.lock` pins every Python dependency by version and hash, and CI fails if it drifts.
  Every GitHub Action is pinned to a full commit SHA. Dependabot proposes updates only after a new version has been
  public for 7 days.
- **Scanning.** GitHub secret scanning with push protection, Dependabot alerts and CodeQL code scanning are on.
- **PyPI:** uploaded only by the release workflow through trusted publishing (no API token
  exists to steal), after the maintainer approves the upload, with PEP 740 attestations.

### Verifying a release

Download the files from the GitHub release (or `pip download portal-mcp==<version> --no-deps`: PyPI gets the
same files) and check that GitHub Actions built them from this repository. Replace 0.1.0 with the version you
downloaded:

```bash
VERSION=0.1.0
gh attestation verify "portal_mcp-$VERSION-py3-none-any.whl" --repo josuearango/portal-mcp
sha256sum --check SHA256SUMS
```

To check the signature on a tag in a clone:

```bash
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag "v$VERSION"
```

## Scope and known limits

- Redaction is pattern-based (keys and value formats). Secrets in unusual formats can slip through; screenshots are
  never redacted. See "Security model" in the README.
- Anything that can reach the browser's debugging port on 127.0.0.1 can control that browser. That is a property
  of Chrome's remote debugging, not something portal-mcp can prevent.
- The side effects that `portal_write_preview` lists are a heuristic from the URL and body (e-mail addresses,
  notification flags, action words); a write can do more than it shows.
- The audit log records the writes the server sends and the HTTP writes it sees the page send. Writes sent over a
  WebSocket or by a service worker may be missing.
- Tab claims keep portal-mcp servers out of each other's tabs; they do not stop you, or another program, from
  using those tabs.
