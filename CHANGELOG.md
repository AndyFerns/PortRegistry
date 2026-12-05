# Changelog

All notable changes to PortRegistry are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-05

### Security

- Clients no longer send the local API token to whatever answers on the daemon's
  port. Previously, while the daemon was stopped, any local program (including one
  run by another user) could listen on that port and collect the token from the
  next CLI, TUI or tray request. Clients now send a random challenge to the new
  `POST /api/v1/auth/proof/` endpoint and send the token only if the answer proves
  the server already knows it. The check repeats every 10 seconds, after any
  connection error and whenever a live-update stream ends.
- `portregistry daemon stop` makes the same check before asking the daemon to shut
  down. If the check fails it refuses; with `--force` it skips the API and stops only
  the daemon process recorded in the state file.

### Added

- `POST /api/v1/auth/proof/`: unauthenticated endpoint that answers a client
  challenge with an HMAC keyed by the API token, without revealing the token.

### Changed

- `ApiClient` and `AsyncApiClient` take a `verify_daemon` option. It is on for
  `from_environment()`, which the CLI, TUI and tray use. A failed check raises
  `DaemonIdentityError`.
- The README links to the contributing guide, code of conduct, security policy and
  licence now use full GitHub URLs, so they work on PyPI.
- The TUI screenshot no longer shows the machine's hostname.

### Upgrade note

A daemon still running 0.2.0 has no proof endpoint, so a 0.2.1 client refuses to send
it the token. Restart the daemon once after upgrading:

```bash
portregistry daemon stop --force
portregistry daemon start
```

## [0.2.0] - 2026-11-11

First release on PyPI.

### Added

- Everyday tools: `who`, `free`, `adopt`, `timeline`, `ports --watch` and grouping.
- Noise reduction: ephemeral UDP and flapping endpoints marked as noise, and ignore
  rules for known endpoints.
- Manifests (`portregistry.toml`): `init`, `apply` (with `--dry-run` and `--prune`)
  and `export`.
- Alerts: opt-in webhooks with HMAC signatures, browser notifications and
  `conflicts --fail-on` for CI.
- Start at login (`daemon install`), a system tray icon, `doctor` and token rotation.
- Opt-in, guarded process stopping from the GUI, CLI and TUI, with a two-step
  confirmation and an audit trail.
- PyInstaller bundles for Windows, Linux and macOS.

[0.2.1]: https://github.com/AndyFerns/PortRegistry/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/AndyFerns/PortRegistry/releases/tag/v0.2.0
