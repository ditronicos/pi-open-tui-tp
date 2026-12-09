# pi-open-tui-tp

**tp = trust plane.** Every remote-permission principal installed on the machine pi runs
on — SSH keys and what your agent has loaded, API tokens, cloud signing keys, OAuth
logins, MCP servers that ship with their own credential, browser sessions — named,
checked, and shown in one footer line.

The question it answers, before you or an agent points a command at a credential:
*what am I holding, and how much of it breaks at once?*

```
🔑 TP (24 · ~2)          illustrative: 24 principals · 2 with a warning finding
```

Colour follows the worst finding: muted → warning → error. `/tp` for the table.

## Why

An agent that can run `ssh` or `curl` can use every credential on the host. The usual
state is nobody knowing that: keys from retired machines, the same key fingerprint in three
places, a dozen identities in one agent, a world-readable signing key. Each is
invisible until it is the reason something bad happened. Naming them is most of the fix.

## What is listed

| provider | what becomes a principal | live probe |
| --- | --- | --- |
| `ssh` | private keys in `~/.ssh`, plus a `~/keys` directory when one exists (fingerprints come from the `.pub` counterparts, which are public) | `ssh-keygen -lf` |
| `agent` | every identity the running agent will sign with, plus one row for the pool | `ssh-add -l` |
| `pikeys` | `~/.config/pi/keys` — keys and token files pi work uses | — |
| `oci` | `~/.oci` config + API signing keys | — |
| `github` | `~/.config/gh` OAuth login | `gh auth status` |
| `gitcreds` | `~/.git-credentials` presence and mode | — |
| `mcp` | MCP servers whose own config carries a credential — **opt-in by path** (`read_configs`), `env:` name only | — |
| `netbird` | tunnel profiles; plus, when `read_configs` is on, service-user tokens managed by a companion extension | `netbird status` |
| `browser` | one row per browser profile holding signed-in sessions | — |

## What it never does

- **Never prints or returns a secret value.** Private key files are never opened: identity
  comes from file names, `stat` metadata, and fingerprints read from `.pub` files. The
  self-test asserts this by scanning all rendered output for NetBird PATs, PEM private-key
  bodies, GitHub/AWS tokens, JWTs, and `user:pass@` URLs.
- **Never reads credential stores** (`~/.git-credentials`, keyrings, browser profiles).
  Presence, mode and age are the finding; contents would only add risk.
- **Never writes.** It reports; `/tp why <name>` prints the command that fixes it.
- **Never shells out.** Probes run through `execFileSync` with argv, so nothing here is
  injectable, and each probe is skipped if the binary is missing.

## Findings

| code | sev | meaning |
| --- | --- | --- |
| `world-accessible` | error | a credential is readable by any local account — `chmod 600` |
| `dir-open` | error | a key directory is listable/readable by others — `chmod 700` |
| `group-accessible` | warning | group members can read the credential |
| `world-writable` | warning | a public key can be silently swapped |
| `duplicate-material` | warning | two on-disk keys share one fingerprint — same material, several places |
| `agent-wide` | warning | many identities in one agent: one process signs as all of them |
| `auth-failed` | error | the stored login no longer authenticates (revoked/expired) |
| `no-public-counterpart` | info | no `.pub` — fingerprint and duplicates cannot be checked |
| `loaded-in-agent` | info | this key is loaded in the running agent right now |
| `shared-config` | info | credential lives in a config file every extension can read |
| `long-lived-sessions` | info | signed-in browser sessions are remote permissions too |
| `stale` | info | unchanged for over `max_age_days` — still valid? still needed? |

## Commands

```
/tp                    the table (all providers)
/tp ssh                one provider: ssh | agent | pikeys | oci | github | gitcreds | mcp | netbird | browser
/tp why <name>         every finding on that principal, with the fix
/tp refresh            rescan now (otherwise cached for 5 minutes)
```

`trust_plane` is the model-callable tool (`provider`, `refresh`, `findings_only`), so an
agent must inventory the host before it "helpfully" uses a credential it did not create.

## Configuration

Optional — `~/.pi/agent/trust-plane.json`. With no file, every provider is on, probes are
live, and **no other file on your machine is read**.

```json
{
  "max_age_days": 365,
  "read_configs": false,
  "providers": {
    "ssh":     { "enabled": true, "probe": true },
    "agent":   { "enabled": true, "probe": true },
    "github":  { "enabled": true, "probe": true },
    "netbird": { "enabled": true, "probe": false },
    "mcp":     { "enabled": true, "probe": false },
    "browser": { "enabled": false }
  }
}
```

`read_configs` is the only way to make the tool open anything besides its own config, and it
works **by path**: `true` for the two files it would want, or list them yourself —
`"read_configs": ["~/.pi/agent/mcp.json"]`. Those providers name MCP servers that carry their
own credential, and service-user tokens a companion extension manages; they list servers and
the *names* of credential variables, never values. Off by default — see
[SECURITY.md](SECURITY.md).

## Install

```bash
pi install git:github.com/<you>/pi-open-tui-tp
```

or drop `pi-open-tui-tp.ts` into `~/.pi/agent/extensions/`. Requires Node ≥ 22 for
standalone runs; inside pi, extensions load through jiti with no build step.

```bash
npm install && npm run typecheck   # types come from pi's own packages
npm run selftest                   # real scan of this host + the no-leak assertion
```

## Limits, honestly

- **Local modes are not a sandbox.** A hostile process running as you can already read
  what this lists. The point is legibility and drift, not containment.
- **Expiry is rarely knowable.** SSH keys and API signing keys carry none; only sources
  that actually report it (an OAuth probe, or a panel API check made by a companion
  extension) are shown. Everything else reads `age`, not "valid until".
- **MCP credentials in config files are visible to every extension**, and an MCP server
  configured with its own credential acts outside any per-command guard.
- **The inventory is the current user's home.** A credential installed as another user, in
  a container, or in the system store is out of scope.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md) — and please do not paste tokens or key material into an
issue. [CHANGELOG.md](CHANGELOG.md) tracks releases; pi shows it after an update.

## License

MIT — `LICENSE` is the license text, unmodified, so tooling can identify it.

This package is independent work: it consumes pi's public extension API and is not derived
from pi sources. [pi](https://github.com/earendil-works/pi) is MIT licensed,
Copyright (c) 2026 Earendil Inc. — thanks for the extension points this rides on
(`ctx.ui.setStatus`, `tool_call`, `registerTool`).
