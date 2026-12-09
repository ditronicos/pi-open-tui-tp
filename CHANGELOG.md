# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version number is the one in
`package.json`, which is also what pi reads to show this file after an update.

## 0.1.2 — 2026-12-08

### Changed

- `LICENSE` holder and the package `author` field are the account name `ditronicos`.

## 0.1.1 — 2026-12-08

### Changed

- Docs and metadata no longer carry the author's name, host, or counts observed on it; the
  examples are labelled illustrative, and `LICENSE` keeps a holder line that tooling can read.

### Security

- The config-file reads that power the MCP-credential and managed-token providers are now
  opt-in **by path** (`read_configs`), empty by default — see `SECURITY.md`. Only files named
  in the list are ever opened, and only structure and variable names are taken from them.
- `test/selftest.mjs` gained `PI_DEPS_ROOT`, so the suite also runs against the shipped
  defaults with an empty `HOME`.

## 0.1.0 — 2026-12-08

First public release.

### Added

- `trust_plane` tool and `/tp` command: enumerate the remote-permission principals installed
  on this host — SSH keys, `ssh-agent` identities, API tokens, OCI API signing keys, the
  GitHub CLI login, the git credential store, MCP servers that carry their own credential,
  NetBird profiles and service-user tokens, browser sessions.
- Footer status line `🔑 TP (24 · ~2)` (counts illustrative): principal count, then findings —
  `!N` errors, `~N` warnings — coloured by the worst one. One status slot, released on
  `session_shutdown`.
- Findings from file modes: `world-accessible`, `dir-open`, `group-accessible`,
  `world-writable`, each with the `chmod` that fixes it.
- Findings from cross-referencing: `duplicate-material` (two on-disk keys, one fingerprint),
  `agent-wide` (more than eight identities in one agent), `auth-failed` (live probe says the
  stored login no longer authenticates).
- Live probes, on by default and per-provider switchable: `ssh-add -l`, `ssh-keygen -lf`,
  `gh auth status`, `netbird status`. All run through `execFileSync` argv; skipped when the
  binary is missing.
- `~/.pi/agent/trust-plane.json` to enable providers, disable probes, and set `max_age_days`.
- `read_configs` (empty by default): an allow-list of config files the tool may open — `true`
  for the two it would want, or name them explicitly. Nothing outside the list is ever opened,
  so no well-known path is read on the tool's own initiative; with the shipped default the
  credential-config providers are simply absent from the inventory.
- `test/selftest.mjs`, including the assertion that no secret value appears in any rendered
  output (NetBird PATs, PEM private-key bodies, GitHub/AWS tokens, JWTs, `user:pass@` URLs).

### Design notes

- Private key files are never opened: identity comes from file names, `stat` metadata, and
  fingerprints of the `.pub` counterparts. Credential stores and browser profiles are named,
  never read.
- The agent is not treated as duplicating a file key — the agent *holding* a key is that same
  key, so it annotates it (`loaded-in-agent`) rather than flagging it.
- Deduplication applies only to kinds where a file *is* the credential; one MCP config file
  legitimately holds several.

### Known limitations

- The count is presence, not validity: only `ssh-add`, `gh`, and `netbird` are actually probed.
- SSH keys and API signing keys carry no expiry, so staleness is reported as age, never as dead.
- Local permission bits are legibility, not containment: a process running as you already
  reads what this lists.
