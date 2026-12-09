#!/usr/bin/env node
/**
 * Self-test for pi-open-tui-tp. Resolves pi's own packages the way pi does at load
 * time (a copy placed next to a node_modules that contains them), then scans this
 * machine for real and checks the one property that matters most:
 *
 *   nothing secret may appear in anything this extension prints.
 */
import { cpSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, "..", "pi-open-tui-tp.ts");

function dependencyRoot() {
  // Where to find pi's own packages. PI_DEPS_ROOT exists so the test can run with a
  // different HOME (exercising the shipped defaults) without hardcoding anyone's paths.
  const releases = path.join(os.homedir(), ".pi/agent/install/releases");
  const fromInstall = existsSync(releases)
    ? readdirSync(releases)
      .sort()
      .reverse()
      .map((v) => path.join(releases, v, "node_modules", "@earendil-works", "pi-coding-agent"))
      .filter((p) => existsSync(p))
      .map((p) => path.resolve(p, "..", "..", ".."))
    : [];
  const candidates = [
    process.env.PI_DEPS_ROOT,
    path.resolve(HERE, ".."),
    path.join(os.homedir(), ".pi/agent/extensions"),
    ...fromInstall,
  ].filter(Boolean);
  for (const dir of candidates) {
    for (const probe of [path.join(dir, "node_modules"), dir]) {
      if (existsSync(path.join(probe, "@earendil-works", "pi-ai")) && existsSync(path.join(probe, "typebox"))) return dir;
    }
  }
  return undefined;
}

const root = dependencyRoot();
if (!root) {
  console.error("selftest: cannot resolve pi-ai + typebox. Run `npm install` here, or install pi.");
  process.exit(2);
}

const tmp = mkdtempSync(path.join(root, ".tp-self-"));
const target = path.join(tmp, "pi-open-tui-tp.ts");
cpSync(SRC, target);

let failed = 0;
const check = (label, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failed += 1;
};

// Any value-shaped secret that could leak through a name, path, detail or flag string.
const SECRET_SHAPES = [
  [/\bnbp_[A-Za-z0-9+/=]{20,}/, "NetBird PAT"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "PEM private key body"],
  [/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/, "GitHub token"],
  [/github_pat_[A-Za-z0-9_]{20,}/, "GitHub fine-grained token"],
  [/\bAKIA[0-9A-Z]{16}\b/, "AWS access key id"],
  [/\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\./, "JWT"],
  [/:\S{40,}@/, "user:password in a URL"],
];

try {
  const m = await import(target);
  check("module loads", true, `${Object.keys(m).length} exports`);

  const items = await m.scan();
  check("scan finds principals", items.length > 0, `${items.length} on this host`);

  const out = m.table(items);
  const leaked = SECRET_SHAPES.filter(([re]) => re.test(out));
  check("no secret value in rendered output", leaked.length === 0, leaked.map(([, n]) => n).join(", ") || `${out.length} chars checked`);
  check("no secret value in explain output", !SECRET_SHAPES.some(([re]) => re.test(m.explain(items, ":"))));

  const again = await m.scan();
  check("rescan is stable", again.length === items.length, `${items.length} == ${again.length}`);

  const flagged = items.filter((p) => p.flags.some((f) => f.severity !== "info"));
  console.log(`INFO  findings on this host: ${flagged.length}`);
  for (const p of flagged.slice(0, 6)) console.log(`      ${p.name}: ${p.flags.filter((f) => f.severity !== "info").map((f) => f.code).join(",")}`);

  const compact = m.compactLine(items);
  check("compact line is one row", /^TP \(\d+( · [!~0-9]+)?\)$/.test(compact), compact);

  const cap = { h: {}, on: (e, hh) => ((cap.h[e] ??= []).push(hh), () => {}), registerTool: (t) => (cap.tool = t), registerCommand: (n) => (cap.cmd = n), registerShortcut: () => {}, registerFlag: () => {} };
  m.default(cap);
  check("registers tool + command", cap.tool?.name === "trust_plane" && cap.cmd === "tp", `events: ${Object.keys(cap.h).join(",")}`);

  // Degraded UI: a future pi without the footer API must not throw out of an event.
  const bare = { hasUI: true, signal: undefined, ui: { notify() {} } };
  let threw = "";
  try { await cap.h.session_start[0]({}, bare); await m.paintStatus(bare, { force: true }); } catch (e) { threw = String(e?.message ?? e); }
  check("survives a footer-less UI", threw === "", threw);

  const slots = new Map();
  const nice = { hasUI: true, signal: undefined, ui: { theme: { fg: (c, t) => `${c}:${t}` }, setStatus: (id, t) => (t === undefined ? slots.delete(id) : slots.set(id, t)), setWidget() {} } };
  await m.paintStatus(nice, { force: true });
  check("paints exactly one status slot", slots.size === 1, [...slots.keys()].join(","));
  await cap.h.session_shutdown[0]({}, nice);
  check("shutdown releases the slot", slots.size === 0);
} catch (err) {
  check("unexpected error", false, `${err?.message ?? err}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(failed === 0 ? "\nall checks passed" : `\n${failed} check(s) failed`);
process.exit(failed === 0 ? 0 : 1);
