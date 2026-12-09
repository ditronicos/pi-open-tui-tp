/**
 * pi-open-tui-tp — the trust plane, named and displayed.
 *
 * "tp" = trust plane: every remote-permission principal installed on the machine pi is
 * running on. SSH keys and what the agent is holding, API tokens, cloud signing keys,
 * OAuth logins, MCP servers that carry their own credential, browser sessions. Each one
 * gets a name, a kind, and the checks that matter (mode, age, duplicate key material,
 * whether a live probe still accepts it).
 *
 * The point is that an agent — or you, at a glance — can see the blast radius before
 * pointing a command at it. One footer line, then `/tp` for the table.
 *
 * What this extension never does
 *   - It never prints or returns a secret value. Private key files are never opened:
 *     identity comes from file names, stat metadata, and fingerprints read from `.pub`
 *     files, which are public by definition.
 *   - It never reads the contents of credential stores (`~/.git-credentials`, keychains,
 *     browser profiles). Presence, mode and age are the finding; contents would only add
 *     risk. Where a value is already in your own config as a name (MCP `env:` keys), only
 *     the variable NAME is shown — never what it is set to.
 *   - It never changes anything. It reports; the fix is yours (`/tp why <id>` tells you
 *     the command to run).
 *
 * Live probes are on by default and are cheap, read-only, local-or-panel commands:
 *   ssh-add -l        what the agent will sign with right now
 *   ssh-keygen -lf    fingerprint of a public key (duplicate detection)
 *   gh auth status    which GitHub account, and whether it still authenticates
 *   netbird status    whether the tunnel is up (if the CLI is installed)
 * Per-provider `probe: false` turns any of them off; `NETBIRD`/`gh`/`ssh-add` are only
 * invoked when the binary exists.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import type { Stats } from "node:fs";
import os from "node:os";
import path from "node:path";

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { StringEnum } from "@earendil-works/pi-ai";
import { Type } from "typebox";

// ------------------------------------------------------------ configuration ----

type ProviderCfg = { enabled: boolean; probe: boolean };
type Config = {
	home: string;
	providers: Record<string, ProviderCfg>;
	max_age_days: number;
	/** Config files this extension is allowed to open. Empty unless you say otherwise: it
	 *  never opens a well-known path on its own initiative, even when the name is harmless. */
	read_configs: string[];
	source: string;
};

/** What `"read_configs": true` means — convenience for the two files the providers want. */
const SUGGESTED_CONFIG_FILES = [".pi/agent/mcp.json", ".pi/agent/netbird.json"];

const DEFAULTS: Record<string, ProviderCfg> = {
	ssh: { enabled: true, probe: true },
	agent: { enabled: true, probe: true },
	pikeys: { enabled: true, probe: true },
	oci: { enabled: true, probe: false },
	github: { enabled: true, probe: true },
	gitcreds: { enabled: true, probe: false },
	mcp: { enabled: true, probe: false },
	netbird: { enabled: true, probe: true },
	browser: { enabled: true, probe: false },
};

let cfg: Config | undefined;

function loadConfig(): Config {
	if (cfg) return cfg;
	const home = process.env.HOME ?? os.homedir();
	const source = path.join(home, ".pi/agent/trust-plane.json");
	const ex = (p: string): string => (p.startsWith("~/") ? path.join(home, p.slice(2)) : p);
	const providers: Record<string, ProviderCfg> = { ...DEFAULTS };
	let max_age_days = 365;
	let read_configs: string[] = [];
	if (existsSync(source)) {
		try {
			const raw = JSON.parse(readFileSync(source, "utf8")) as { providers?: Record<string, Partial<ProviderCfg>>; max_age_days?: number; read_configs?: boolean | string[] };
			for (const [k, v] of Object.entries(raw.providers ?? {})) providers[k] = { ...(providers[k] ?? { enabled: true, probe: true }), ...v };
			if (typeof raw.max_age_days === "number") max_age_days = raw.max_age_days;
			// Reading your own config files is opt-in *by path*: they can contain credential
			// values, and this extension's contract is that it never needs them.
			if (raw.read_configs === true) read_configs = SUGGESTED_CONFIG_FILES.map((p) => path.join(home, p));
			else if (Array.isArray(raw.read_configs)) read_configs = raw.read_configs.filter((p) => typeof p === "string").map(ex);
		} catch {
			// A broken config must not hide the inventory: fall back to defaults.
		}
	}
	cfg = { home, providers, max_age_days, read_configs, source };
	return cfg;
}

/** Paths from the read_configs allow-list whose file name fits this provider. */
function allowedFiles(match: (base: string) => boolean): string[] {
	return loadConfig().read_configs.filter((p) => match(path.basename(p)) && existsSync(p));
}

const P = (name: string): ProviderCfg => loadConfig().providers[name] ?? { enabled: false, probe: false };
const expand = (p: string): string => (p.startsWith("~/") ? path.join(loadConfig().home, p.slice(2)) : p);

// ------------------------------------------------------------------ model ----

type Severity = "error" | "warning" | "info";
type Flag = { code: string; severity: Severity; why: string; fix?: string };

/** How a finding is marked in the table and the footer. */
const MARK: Record<Severity, string> = { error: "!", warning: "~", info: "." };

type Principal = {
	provider: string;
	id: string;
	name: string;
	kind: string;
	path?: string;
	mode?: number;
	age_days?: number;
	identity?: string;
	fingerprint?: string;
	probe?: "ok" | "fail" | "skipped" | "error" | "unavailable";
	detail?: string;
	flags: Flag[];
};

const STATUS_ID = "pi-open-tui-tp";
const TTL_MS = 300_000;
let inventory: Principal[] = [];
let scannedAt = 0;

function flag(code: string, severity: Severity, why: string, fix?: string): Flag {
	return { code, severity, why, fix };
}

function modeFlags(target: string, st: Stats, secret: boolean): Flag[] {
	const mode = st.mode & 0o777;
	const out: Flag[] = [];
	const isDir = st.isDirectory();
	const worldRead = mode & 0o004;
	const worldWrite = mode & 0o002;
	const groupRead = mode & 0o040;
	if (secret && worldRead) out.push(flag("world-accessible", "error", `${target} is mode ${mode.toString(8)} — any local account can read this credential`, `chmod 600 "${target}"`));
	if (secret && !worldRead && groupRead) out.push(flag("group-accessible", "warning", `${target} is mode ${mode.toString(8)} — group members can read this credential`, `chmod 600 "${target}"`));
	if (!secret && !isDir && worldWrite) out.push(flag("world-writable", "warning", `${target} is world-writable — a public key can be swapped`, `chmod 644 "${target}"`));
	if (isDir && mode & 0o077) out.push(flag("dir-open", "error", `${target} is mode ${mode.toString(8)} — its contents are listable/readable by others`, `chmod 700 "${target}"`));
	return out;
}

function ageFlag(p: Principal, st: Stats): Flag[] {
	const days = (Date.now() - st.mtimeMs) / 86400000;
	p.age_days = Math.round(days);
	if (days > loadConfig().max_age_days) return [flag("stale", "info", `unchanged for ${Math.round(days)} days — still valid? still needed?`, undefined)];
	return [];
}

/** Run a probe without a shell: argv only, so nothing here can be injected. */
function probe(bin: string, args: string[], timeoutMs = 8000): { ok: boolean; out: string; missing: boolean } {
	try {
		const out = execFileSync(bin, args, { encoding: "utf8", timeout: timeoutMs, stdio: ["ignore", "pipe", "pipe"] });
		return { ok: true, out: String(out), missing: false };
	} catch (err) {
		const e = err as { code?: string; stderr?: string; status?: number };
		if (e.code === "ENOENT") return { ok: false, out: "", missing: true };
		return { ok: false, out: String(e.stderr ?? e.code ?? `exit ${e.status ?? "?"}`), missing: false };
	}
}

function which(bin: string): boolean {
	return probe(bin, ["--version"], 4000).missing === false;
}

// --------------------------------------------------------------- providers ----

const NAME_PREFIX = /^(id_[a-z0-9]+?)(?:_(.+))?$/;

function keyName(fileName: string): string {
	const m = NAME_PREFIX.exec(fileName);
	if (!m) return fileName;
	return m[2] ? `${m[1].replace("id_", "ssh/")}:${m[2]}` : m[1].replace("id_", "ssh/");
}

function isPrivateKeyName(name: string): boolean {
	if (name.endsWith(".pub") || name.endsWith(".part") || name.endsWith(".incoming")) return false;
	if (name.startsWith("known_hosts") || name === "authorized_keys" || name === "config" || name.endsWith(".sock") || name.endsWith(".pid")) return false;
	if (name.startsWith(".")) return false;
	return true;
}

function scanKeyDir(dir: string, provider: string): Principal[] {
	const out: Principal[] = [];
	if (!existsSync(dir)) return out;
	let names: string[];
	try {
		names = readdirSync(dir);
	} catch {
		return out;
	}
	for (const name of names.sort()) {
		const full = path.join(dir, name);
		let st: Stats;
		try {
			st = statSync(full);
		} catch {
			continue;
		}
		if (st.isDirectory()) continue;
		const isPub = name.endsWith(".pub") || name.endsWith(".pub.part");
		const isToken = name.endsWith(".token") || name.endsWith(".token.part");
		if (isPub) continue; // a public key is an attribute of a key, not a permission of its own
		if (!isToken && !isPrivateKeyName(name)) continue;

		const p: Principal = {
			provider,
			id: `${provider}:${name}`,
			name: isToken ? `TOKEN:${name.replace(/\.token(\.part)?$/, "")}` : keyName(name),
			kind: isToken ? "api-token" : "ssh-key",
			path: full,
			flags: [],
		};
		if (isToken) {
			// The file is a value we must not open: metadata is the whole finding.
				p.mode = st.mode & 0o777;
			p.flags.push(...modeFlags(full, st, true));
			p.flags.push(...ageFlag(p, st));
			p.detail = `${st.size}B on disk (value never read)`;
		} else {
			p.mode = st.mode & 0o777;
			p.flags.push(...modeFlags(full, st, true));
			p.flags.push(...ageFlag(p, st));
			const pub = path.join(dir, `${name}.pub`);
			if (existsSync(pub)) {
				const fp = fingerprint(pub);
				p.fingerprint = fp;
				p.probe = fp ? "ok" : "error";
				if (!fp) p.flags.push(flag("pub-unparsable", "warning", `${name}.pub exists but ssh-keygen cannot read it`, undefined));
			} else {
				p.probe = "skipped";
				p.flags.push(flag("no-public-counterpart", "info", "no .pub next to it — fingerprint, and therefore duplicates, cannot be checked", `ssh-keygen -y -f "${full}" > "${full}.pub"`));
			}
		}
		out.push(p);
	}
	return out;
}

const fpCache = new Map<string, string | undefined>();
function fingerprint(pubPath: string): string | undefined {
	const key = `${pubPath}:${statSync(pubPath).mtimeMs}`;
	if (fpCache.has(key)) return fpCache.get(key);
	const r = probe("ssh-keygen", ["-lf", pubPath], 6000);
	const fp = r.ok ? (r.out.trim().split(/\s+/)[1] ?? undefined) : undefined;
	fpCache.set(key, fp);
	return fp;
}

function sshDir(): string {
	return path.join(loadConfig().home, ".ssh");
}

function agentPrincipals(): Principal[] {
	if (!P("agent").enabled) return [];
	const r = probe("ssh-add", ["-l"]);
	if (r.missing) return [{ provider: "agent", id: "agent:cli", name: "SSH-AGENT:cli-missing", kind: "ssh-agent", flags: [flag("no-agent-cli", "info", "ssh-add not installed — cannot enumerate loaded keys")] }];
	const lines = r.out.split("\n").map((l) => l.trim()).filter((l) => l && !/could not open a connection|The agent has no identities/i.test(l));
	if (!lines.length) {
		return [{ provider: "agent", id: "agent:sock", name: "SSH-AGENT:not-running", kind: "ssh-agent", probe: "fail", detail: r.out.slice(0, 80), flags: [flag("agent-down", "info", "no running agent — keys need passphrases per use")] }];
	}
	const out: Principal[] = [];
	lines.forEach((line, i) => {
		// `ssh-add -l` prints: <bits> <fingerprint> <comment> (<type>)
		const bits = line.split(/\s+/);
		const fp = bits.find((b) => /^(SHA256:|MD5:)/.test(b)) ?? bits[1] ?? "";
		const rest = line.slice(line.indexOf(fp) + fp.length).trim();
		const comment = rest.replace(/\((ED25519|RSA|ECDSA|SK)\)\s*$/, "").trim();
		out.push({
			provider: "agent",
			id: `agent:${i}:${fp.slice(-8) || i}`,
			name: `AGENT:${comment ? comment.replace(/^.*[\\/]/, "") : fp.slice(-6)}`,
			kind: "ssh-agent-key",
			fingerprint: fp,
			identity: comment || undefined,
			probe: "ok",
			detail: `loaded in agent (${bits[0]} bit)`,
			flags: [],
		});
	});
	out.push({
		provider: "agent",
		id: "agent:pool",
		name: `SSH-AGENT:${lines.length} keys loaded`,
		kind: "ssh-agent",
		probe: "ok",
		detail: `${lines.length} identities the agent will sign with`,
		flags: lines.length > 8 ? [flag("agent-wide", "warning", `${lines.length} keys in one agent — anything running as you signs as all of them at once`, "ssh-add -D, then ssh-add only what the next job needs")] : [],
	});
	return out;
}

function ociPrincipals(): Principal[] {
	if (!P("oci").enabled) return [];
	const dir = path.join(loadConfig().home, ".oci");
	if (!existsSync(dir)) return [];
	const out: Principal[] = [];
	for (const name of readdirSync(dir).sort()) {
		const full = path.join(dir, name);
		const st = statSync(full);
		if (st.isDirectory()) {
			if (st.mode & 0o077) out.push({ provider: "oci", id: `oci:dir:${name}`, name: `OCI-DIR:${name}`, kind: "cloud", path: full, flags: modeFlags(full, st, true) });
			continue;
		}
		if (name === "config") {
			const p: Principal = { provider: "oci", id: "oci:config", name: "OCI:config", kind: "cloud-config", path: full, flags: modeFlags(full, st, true), detail: "tenancy/user/key_file references" };
			p.flags.push(...ageFlag(p, st));
			out.push(p);
			continue;
		}
		if (name.endsWith(".pem")) {
			const p: Principal = { provider: "oci", id: `oci:key:${name}`, name: `OCI:${name.replace(/\.pem$/, "")}`, kind: "cloud-signing-key", path: full, flags: modeFlags(full, st, true) };
			p.flags.push(...ageFlag(p, st));
			p.detail = "API signing key (value never read)";
			out.push(p);
		}
	}
	return out;
}

function githubPrincipal(): Principal[] {
	if (!P("github").enabled) return [];
	const hosts = path.join(loadConfig().home, ".config/gh/hosts.yml");
	if (!existsSync(hosts) && !existsSync(path.join(loadConfig().home, ".config/gh"))) return [];
	const st = statSync(hosts);
	const p: Principal = {
		provider: "github",
		id: "github:oauth",
		name: "GITHUB:oauth",
		kind: "oauth",
		path: hosts,
		flags: modeFlags(hosts, st, true),
	};
	p.flags.push(...ageFlag(p, st));
	if (P("github").probe && which("gh")) {
		const r = probe("gh", ["auth", "status"]);
		p.probe = r.ok ? "ok" : "fail";
		const acct = /account:\s*(\S+)/.exec(r.out)?.[1] ?? /Logged in to \S+ as (\S+)/.exec(r.out)?.[1];
		p.identity = acct;
		if (!r.ok) p.flags.push(flag("auth-failed", "error", "gh auth status fails — the stored token is revoked or expired", "gh auth login"));
	} else {
		p.probe = "skipped";
		p.identity = "see gh auth status";
	}
	return [p];
}

function gitCredsPrincipal(): Principal[] {
	if (!P("gitcreds").enabled) return [];
	const f = path.join(loadConfig().home, ".git-credentials");
	if (!existsSync(f)) return [];
	const st = statSync(f);
	const p: Principal = {
		provider: "gitcreds",
		id: "gitcreds:store",
		name: "GIT:credential-store",
		kind: "credential-store",
		path: f,
		flags: modeFlags(f, st, true),
		detail: "one user:pass per line — contents never read",
	};
	p.flags.push(...ageFlag(p, st));
	return [p];
}

/** MCP servers that ship with their own credential. Only files named in read_configs are
 *  opened, and only the variable NAME is shown — the value is dropped where it is parsed. */
function mcpPrincipals(): Principal[] {
	if (!P("mcp").enabled) return [];
	const files = allowedFiles((base) => base === "mcp.json" || base === ".mcp.json");
	const out: Principal[] = [];
	for (const file of files) {
		let st;
		try {
			st = statSync(file);
		} catch {
			continue;
		}
		let servers: Record<string, { env?: Record<string, string>; headers?: Record<string, string>; url?: string }> = {};
		try {
			const doc = JSON.parse(readFileSync(file, "utf8")) as { mcpServers?: Record<string, { env?: Record<string, string>; headers?: Record<string, string> }>; servers?: Record<string, { env?: Record<string, string> }> };
			servers = (doc.mcpServers ?? doc.servers ?? {}) as typeof servers;
		} catch {
			out.push({ provider: "mcp", id: `mcp:${file}:parse`, name: `MCP-CONFIG:unparsable`, kind: "config", path: file, flags: [flag("unparsable", "warning", `${file} is not valid JSON`, undefined)] });
			continue;
		}
		for (const [name, body] of Object.entries(servers)) {
			const keys = Object.keys(body?.env ?? {}).filter((k) => /(KEY|TOKEN|SECRET|PASSWORD|PASS|CRED)/i.test(k));
			const headers = Object.keys(body?.headers ?? {}).filter((k) => /(auth|token|key)/i.test(k));
			if (!keys.length && !headers.length && !(body?.url ?? "").match(/[?&](key|token|apikey)=/)) continue;
			const p: Principal = {
				provider: "mcp",
				id: `mcp:${path.basename(path.dirname(file))}:${name}`,
				name: `MCP:${name}`,
				kind: "mcp-credential",
				path: file,
				identity: [...keys, ...headers.map((h) => `header:${h}`)].join(","),
				probe: "skipped",
				detail: "credential lives in this config file (values never read)",
				flags: [],
			};
			p.flags.push(...modeFlags(file, st, true));
			p.flags.push(flag("shared-config", "info", "the credential is visible to every extension and to anything reading this config", undefined));
			out.push(p);
		}
	}
	return out;
}

function netbirdPrincipals(): Principal[] {
	if (!P("netbird").enabled) return [];
	const out: Principal[] = [];
	const nbDir = path.join(loadConfig().home, ".config/netbird");
	if (existsSync(nbDir)) {
		let st;
		try {
			st = statSync(nbDir);
		} catch {
			st = undefined;
		}
		if (st && st.mode & 0o077) out.push({ provider: "netbird", id: "netbird:dir", name: "NETBIRD:state-dir", kind: "vpn-identity", path: nbDir, flags: modeFlags(nbDir, st, true) });
		for (const name of readdirSync(nbDir)) {
			if (!name.endsWith(".state.json")) continue;
			const full = path.join(nbDir, name);
			const fst = statSync(full);
			const p: Principal = {
				provider: "netbird",
				id: `netbird:profile:${name.replace(".state.json", "")}`,
				name: `NETBIRD:${name.replace(".state.json", "")}`,
				kind: "vpn-profile",
				path: full,
				flags: modeFlags(full, fst, true),
				detail: "tunnel profile (contents never read)",
			};
			p.flags.push(...ageFlag(p, fst));
			out.push(p);
		}
	}
	// Service-user tokens managed by a companion extension are principals too, when you opt
	// in to reading configs; their expiry and write tier belong to that extension, so they
	// are named and mode-checked here.
	const nbCfgs = allowedFiles((base) => base === "netbird.json");
	for (const nbCfg of nbCfgs) {
		let keyDir = path.join(loadConfig().home, ".config/pi/keys");
		let roles: Array<{ file: string }> = [];
		try {
			const doc = JSON.parse(readFileSync(nbCfg, "utf8")) as { key_dir?: string; roles?: Record<string, { file: string }> };
			if (doc.key_dir) keyDir = expand(doc.key_dir);
			roles = Object.values(doc.roles ?? {});
		} catch {
			roles = [];
		}
		for (const role of roles) {
			const full = path.join(keyDir, role.file);
			if (!existsSync(full)) continue;
			const st = statSync(full);
			const p: Principal = {
				provider: "netbird",
				id: `netbird:token:${role.file}`,
				name: `NETBIRD-TOKEN:${role.file.replace(/\.token$/, "")}`,
				kind: "api-token",
				path: full,
				probe: "skipped",
				detail: "expiry and write tier are reported by the extension that manages them",
				flags: modeFlags(full, st, true),
			};
			p.flags.push(...ageFlag(p, st));
			out.push(p);
		}
	}
	if (P("netbird").probe && which("netbird")) {
		const r = probe("netbird", ["status"]);
		out.push({ provider: "netbird", id: "netbird:session", name: "NETBIRD:session", kind: "vpn-session", probe: r.ok ? "ok" : "fail", detail: r.ok ? "tunnel up" : "tunnel down", flags: r.ok ? [] : [flag("tunnel-down", "warning", "netbird reports the tunnel is not up", "netbird up")]});
	}
	return out;
}

function browserPrincipals(): Principal[] {
	if (!P("browser").enabled) return [];
	const out: Principal[] = [];
	for (const [dir, label] of [[path.join(loadConfig().home, ".config/BraveSoftware"), "brave"] as const, [path.join(loadConfig().home, ".config/microsoft-edge"), "edge"] as const]) {
		if (!existsSync(dir)) continue;
		let profiles = 0;
		try {
			profiles = readdirSync(dir, { recursive: true }).filter((f): f is string => typeof f === "string" && /^Cookies$/i.test(f)).length;
		} catch {
			profiles = -1;
		}
		out.push({
			provider: "browser",
			id: `browser:${label}`,
			name: `BROWSER:${label}`,
			kind: "browser-session",
			path: dir,
			identity: profiles >= 0 ? `${profiles} cookie store(s)` : undefined,
			probe: "skipped",
			detail: "sessions are never read",
			flags: [flag("long-lived-sessions", "info", "signed-in browser sessions are remote permissions too — an agent that can drive the browser acts as you", undefined)],
		});
	}
	return out;
}

/** Two on-disk keys with one fingerprint = the same material trusted twice. The agent
 *  holding a file key is the same key, not a duplicate, so agent rows are excluded —
 *  they instead annotate the file key they correspond to. */
function markDuplicates(items: Principal[]): void {
	const agentFps = new Set(items.filter((p) => p.kind === "ssh-agent-key" && p.fingerprint).map((p) => p.fingerprint as string));
	const byFp = new Map<string, Principal[]>();
	for (const p of items) {
		if (p.kind === "ssh-agent-key" || !p.fingerprint) continue;
		const list = byFp.get(p.fingerprint) ?? [];
		list.push(p);
		byFp.set(p.fingerprint, list);
		if (agentFps.has(p.fingerprint)) p.flags.push(flag("loaded-in-agent", "info", "this key is also loaded in the running agent right now", undefined));
	}
	for (const [fp, list] of byFp) {
		if (list.length < 2) continue;
		for (const p of list) {
			const others = list.map((x) => x.name).filter((n) => n !== p.name).join(", ");
			p.flags.push(flag("duplicate-material", "warning", `fingerprint ${fp.slice(0, 18)}… is also held by ${others} — the same key material, in several places`, "confirm with ssh-keygen -lf before deleting a copy"));
		}
	}
}

// ------------------------------------------------------------------ scan ----

export async function scan(_signal?: AbortSignal): Promise<Principal[]> {
	fpCache.clear();
	const items: Principal[] = [];
	if (P("ssh").enabled) {
		items.push(...scanKeyDir(sshDir(), "ssh"));
		const loose = path.join(loadConfig().home, "keys");
		if (existsSync(loose)) items.push(...scanKeyDir(loose, "ssh"));
	}
	if (P("pikeys").enabled) items.push(...scanKeyDir(path.join(loadConfig().home, ".config/pi/keys"), "pikeys"));
	items.push(...agentPrincipals(), ...ociPrincipals(), ...githubPrincipal(), ...gitCredsPrincipal(), ...mcpPrincipals(), ...netbirdPrincipals(), ...browserPrincipals());
	// One file, one principal — but only for kinds where a file *is* the credential.
	// A config file (MCP) legitimately holds several, and collapsing them would hide
	// credentials rather than deduplicate them. The more specific provider name wins.
	const ownFile = new Set(["ssh-key", "api-token", "cloud-signing-key", "vpn-profile", "credential-store", "oauth", "cloud-config"]);
	const rank = (p: Principal): number => (p.provider === "netbird" ? 2 : 1);
	const byPath = new Map<string, Principal>();
	for (const p of items) {
		const key = p.path && ownFile.has(p.kind) ? p.path : p.id;
		const existing = byPath.get(key);
		if (!existing || rank(p) > rank(existing)) byPath.set(key, p);
	}
	inventory = [...byPath.values()];
	for (const p of inventory) {
		if (p.mode === undefined && p.path) {
			try {
				p.mode = statSync(p.path).mode & 0o777;
			} catch {
				/* the path may have vanished mid-scan */
			}
		}
	}
	markDuplicates(inventory);
	scannedAt = Date.now();
	return inventory;
}

/** `TP (24 · !3)` — principals, then flags; `!` is errors, `~` warnings. */
export function compactLine(items: Principal[]): string {
	const errors = items.filter((p) => p.flags.some((f) => f.severity === "error")).length;
	const warnings = items.filter((p) => p.flags.some((f) => f.severity === "warning")).length;
	const marks = [errors ? `!${errors}` : "", warnings ? `~${warnings}` : ""].filter(Boolean).join("");
	return `TP (${items.length}${marks ? ` · ${marks}` : ""})`;
}

export function worstSeverity(items: Principal[]): "error" | "warning" | "muted" {
	if (items.some((p) => p.flags.some((f) => f.severity === "error"))) return "error";
	if (items.some((p) => p.flags.some((f) => f.severity === "warning"))) return "warning";
	return "muted";
}

export function table(items: Principal[]): string {
	if (!items.length) return "trust plane: nothing found (no providers enabled?)";
	const nameWidth = Math.min(30, Math.max(...items.map((p) => p.name.length), 4));
	const clip = (s: string, w: number): string => (s.length > w ? `${s.slice(0, w - 1)}…` : s.padEnd(w));
	const head = ["NAME".padEnd(nameWidth), "KIND".padEnd(20), "WHERE".padEnd(42), "MODE", "AGE", "PROBE", "FLAGS"].join("  ");
	const rows = items.map((p) =>
		[
			clip(p.name, nameWidth),
			p.kind.padEnd(20),
			clip((p.path ?? p.identity ?? "-").replace(loadConfig().home, "~"), 42),
			p.mode !== undefined ? p.mode.toString(8).padEnd(4) : "-    ",
			p.age_days !== undefined ? `${p.age_days}d`.padEnd(5) : "-   ",
			(p.probe ?? "-").padEnd(11),
			Array.from(new Set(p.flags.map((f) => `${MARK[f.severity]}${f.code}`))).join(" ") || "-",
		].join("  "),
	);
	const flagged = items.filter((p) => p.flags.some((f) => f.severity !== "info"));
	return [compactLine(items), head, "-".repeat(head.length), ...rows].join("\n") + (flagged.length ? `\n\n${flagged.length} principal(s) carry a finding — /tp why <name>` : "");
}

export function explain(items: Principal[], id: string): string {
	const hits = items.filter((p) => p.id.includes(id) || p.name.toLowerCase().includes(id.toLowerCase()));
	if (!hits.length) return `no principal matching "${id}"`;
	return hits
		.map((p) => [`${p.name}  (${p.kind})`, ...(p.flags.length ? p.flags.map((f) => `  [${f.severity}] ${f.code}: ${f.why}${f.fix ? `\n           fix: ${f.fix}` : ""}`) : ["  no findings"]), ...(p.detail ? [`  ${p.detail}`] : [])].join("\n"))
		.join("\n\n");
}

// ------------------------------------------------------------------ status ----

let requestRender: (() => void) | undefined;

async function paintStatus(ctx: ExtensionContext, opts: { force?: boolean; signal?: AbortSignal } = {}): Promise<void> {
	if (!ctx.hasUI) return;
	if (Date.now() - scannedAt >= TTL_MS || opts.force || !inventory.length) await scan(opts.signal);
	const text = compactLine(inventory);
	if (typeof ctx.ui.setStatus !== "function") return;
	const sev = worstSeverity(inventory);
	try {
		const painted = ctx.ui.theme?.fg ? ctx.ui.theme.fg(sev, `🔑 ${text}`) : `🔑 ${text}`;
		ctx.ui.setStatus(STATUS_ID, painted);
	} catch {
		try { ctx.ui.setStatus(STATUS_ID, `🔑 ${text}`); } catch { /* footer unavailable */ }
	}
	requestRender?.();
}

function clearStatus(ctx: ExtensionContext): void {
	try {
		if (typeof ctx.ui.setStatus === "function") ctx.ui.setStatus(STATUS_ID, undefined);
		if (typeof ctx.ui.setWidget === "function") ctx.ui.setWidget(STATUS_ID, undefined);
	} catch { /* footer gone */ }
	inventory = [];
	scannedAt = 0;
	requestRender = undefined;
}

export { paintStatus, clearStatus, loadConfig, scanKeyDir };

// ------------------------------------------------------------------ wiring ----

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (_event, ctx) => {
		void paintStatus(ctx).catch(() => { /* first paint may be slow; agent_end retries */ });
	});

	pi.on("session_shutdown", async (_event, ctx) => {
		clearStatus(ctx);
	});

	pi.on("agent_end", async (_event, ctx) => {
		void paintStatus(ctx).catch(() => { /* keep the last known inventory */ });
	});

	pi.registerTool({
		name: "trust_plane",
		label: "Trust plane",
		description: "List remote-permission principals installed on this machine (SSH keys, agent keys, API tokens, cloud keys, MCP credentials, browser sessions) with findings. Never prints secret values.",
		promptSnippet: "Enumerate which remote credentials exist on this host before using one",
		promptGuidelines: [
			"Call trust_plane before using a credential you did not create: it names what exists, its mode/age, and findings such as world-readable key material or duplicate fingerprints.",
			"Never print or copy a credential value; trust_plane reports names, modes and fingerprints only. A finding with severity error means stop and tell the operator.",
		],
		parameters: Type.Object({
			provider: Type.Optional(StringEnum(["ssh", "agent", "pikeys", "oci", "github", "gitcreds", "mcp", "netbird", "browser", "all"] as const, { description: "restrict to one provider (default all)" })),
			refresh: Type.Optional(Type.Boolean({ description: "re-scan instead of using the cached inventory" })),
			findings_only: Type.Optional(Type.Boolean({ description: "only principals carrying a finding" })),
		}),
		async execute(_id, params, signal, _onUpdate, _ctx) {
			if (params.refresh || !inventory.length) await scan(signal);
			const want = String(params.provider ?? "all");
			let items = inventory;
			if (want !== "all") items = items.filter((p) => p.provider === want);
			if (params.findings_only) items = items.filter((p) => p.flags.some((f) => f.severity !== "info"));
			return { content: [{ type: "text" as const, text: table(items) }], details: { principals: items.length, scanned_at: scannedAt } };
		},
	});

	pi.registerCommand("tp", {
		description: "Trust plane: /tp [all|provider] | why <name> | refresh",
		getArgumentCompletions: (prefix: string) => {
			const items = ["all", "ssh", "agent", "pikeys", "oci", "github", "gitcreds", "mcp", "netbird", "browser", "refresh"].map((v) => ({ value: v, label: v }));
			const hit = items.filter((i) => i.value.startsWith(prefix));
			return hit.length ? hit : null;
		},
		handler: async (args, ctx) => {
			const [sub, rest] = (args ?? "").trim().split(/\s+/);
			if (sub === "refresh" || !inventory.length) await scan(ctx.signal);
			if (sub === "why") {
				ctx.ui.notify(`trust-plane: ${explain(inventory, rest ?? "")}`, "info");
				return;
			}
			const items = !sub || sub === "all" ? inventory : inventory.filter((p) => p.provider === sub);
			ctx.ui.notify(`trust-plane:\n${table(items)}`, "info");
			void paintStatus(ctx, { force: true }).catch(() => { /* no UI */ });
		},
	});
}
