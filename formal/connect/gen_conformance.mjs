#!/usr/bin/env node
// Deterministic zero-network conformance trace generator for Hogman Connect a Machine
// multi-pen lifecycle state machine (core/join/internal/hostd/lifecycle.go).
//
// Executes the SHA-pinned Quint model (formal/connect/connect.qnt) using the
// offline TypeScript backend for both:
//   1. Targeted multi-pen journey unit tests (`quint test --backend typescript --seed 1`)
//   2. Fixed-seed 30-step random walks (`quint run --backend typescript --seed <S> --invariant=allInvariants`)
//
// Projects the resulting ITF traces into a canonical, byte-for-byte deterministic
// JSON fixture file for Go replay in core/join/internal/hostd/conformance_test.go.
//
// Usage:
//   node formal/connect/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PENLOCK_DIR = path.resolve(SCRIPT_DIR, "../penlock");
const PIN_PATH = path.join(PENLOCK_DIR, "quint-pin.json");
const DEFAULT_SPEC_PATH = path.join(SCRIPT_DIR, "connect.qnt");
const DEFAULT_PINNED_QUINT = path.join(PENLOCK_DIR, "node_modules/.bin/quint");

const RANDOM_WALK_SEEDS = ["101", "102", "103", "104"];
const RANDOM_WALK_STEPS = "30";

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseArgs(argv) {
  const defaultQuint =
    process.env.QUINT_BIN ||
    (fs.existsSync(DEFAULT_PINNED_QUINT) ? DEFAULT_PINNED_QUINT : "quint");
  const opts = {
    quintBin: defaultQuint,
    specPath: DEFAULT_SPEC_PATH,
    outPath: "",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--quint" && i + 1 < argv.length) {
      opts.quintBin = argv[++i];
    } else if (arg === "--spec" && i + 1 < argv.length) {
      opts.specPath = argv[++i];
    } else if (arg === "--out" && i + 1 < argv.length) {
      opts.outPath = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      console.error(
        "Usage: node formal/connect/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]"
      );
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function canonicalJSON(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map(canonicalJSON).join(",") + "]";
  }
  const keys = Object.keys(val).sort(cmpStr);
  return (
    "{" +
    keys.map((k) => JSON.stringify(k) + ":" + canonicalJSON(val[k])).join(",") +
    "}"
  );
}

// Recursively decode Informal Trace Format (ITF) JSON values into plain,
// deterministically sorted JavaScript values.
function decodeITF(val) {
  if (val === null || typeof val !== "object") {
    return val;
  }
  if (Array.isArray(val)) {
    return val.map(decodeITF);
  }
  if ("#bigint" in val) {
    const n = Number(val["#bigint"]);
    if (!Number.isSafeInteger(n)) {
      throw new Error(`non-safe integer in ITF trace: ${val["#bigint"]}`);
    }
    return n;
  }
  if ("#set" in val) {
    const items = val["#set"].map(decodeITF);
    items.sort((a, b) => cmpStr(canonicalJSON(a), canonicalJSON(b)));
    return items;
  }
  if ("#map" in val) {
    const entries = val["#map"].map(([k, v]) => [String(decodeITF(k)), decodeITF(v)]);
    entries.sort((a, b) => cmpStr(a[0], b[0]));
    const obj = {};
    for (const [k, v] of entries) {
      obj[k] = v;
    }
    return obj;
  }
  const obj = {};
  for (const k of Object.keys(val).sort(cmpStr)) {
    obj[k] = decodeITF(val[k]);
  }
  return obj;
}

function projectPens(pensMap) {
  const out = {};
  for (const zone of Object.keys(pensMap).sort(cmpStr)) {
    const p = pensMap[zone];
    out[zone] = {
      zone: p.zone,
      primary: p.primary,
      pen_locked: p.penLocked,
      owner_member_uid: p.ownerMemberUID,
      console_fqdn: p.consoleFQDN,
      console_enabled: p.consoleEnabled,
      shares: [...p.shares].sort(cmpStr),
    };
  }
  return out;
}

function projectTraceStates(rawStates) {
  const decoded = rawStates.map(decodeITF);
  return decoded.map((st, idx) => {
    const inp = st.lastInput;
    return {
      index: idx,
      input: {
        op: inp.op,
        zone: inp.zone,
        pen_locked: inp.penLocked,
        owner_member_uid: inp.ownerMemberUID,
        console_fqdn: inp.consoleFQDN,
        no_console: inp.noConsole,
        fqdn: inp.fqdn,
        remote: inp.remote,
      },
      expected: {
        action: st.lastAction,
        result: st.lastResult,
        err: st.lastErr,
        primary_pen: st.primaryPen,
        pens: projectPens(st.pens),
      },
    };
  });
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pin = JSON.parse(fs.readFileSync(PIN_PATH, "utf8"));

  // Cross-check formal/penlock/package-lock.json against quint-pin.json (fail closed if missing or drifted).
  const lockPath = path.join(PENLOCK_DIR, "package-lock.json");
  if (!fs.existsSync(lockPath)) {
    throw new Error(
      `missing required SHA-512 lockfile: ${lockPath} (cannot verify @informalsystems/quint pin)`
    );
  }
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  const pkg = lock?.packages?.["node_modules/@informalsystems/quint"];
  if (
    !pkg ||
    pkg.version !== pin.version ||
    pkg.integrity !== pin.integrity ||
    pkg.resolved !== pin.tarball
  ) {
    throw new Error(
      "formal/penlock/package-lock.json @informalsystems/quint pin mismatch vs quint-pin.json"
    );
  }

  // Enforce exact pinned Quint version (fail closed on toolchain drift).
  const actualVersion = execFileSync(opts.quintBin, ["--version"], {
    encoding: "utf8",
  }).trim();
  if (actualVersion !== pin.version) {
    throw new Error(
      `Quint version mismatch: got ${actualVersion}, pinned ${pin.version} (see formal/penlock/quint-pin.json)`
    );
  }

  const specBytes = fs.readFileSync(opts.specPath);
  const modelSha256 = createHash("sha256").update(specBytes).digest("hex");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "connect-quint-itf-"));
  try {
    const traces = [];

    // 1. Targeted multi-pen journey unit tests.
    const testItfPattern = path.join(tmpDir, "scenario_{test}_{seq}.itf.json");
    execFileSync(
      opts.quintBin,
      [
        "test",
        "--backend",
        pin.backend,
        "--seed",
        "1",
        "--out-itf",
        testItfPattern,
        opts.specPath,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    const scenarioFiles = fs
      .readdirSync(tmpDir)
      .filter((f) => /^scenario_.+_\d+\.itf\.json$/.test(f))
      .sort(cmpStr);

    if (scenarioFiles.length === 0) {
      throw new Error("no ITF scenario traces were emitted by quint test");
    }

    const seenTestNames = new Set();
    for (const file of scenarioFiles) {
      const m = /^scenario_(.+)_(\d+)\.itf\.json$/.exec(file);
      if (!m) {
        continue;
      }
      const testName = m[1];
      if (seenTestNames.has(testName)) {
        throw new Error(`duplicate scenario trace emitted for Quint test ${testName}`);
      }
      seenTestNames.add(testName);
      const raw = JSON.parse(fs.readFileSync(path.join(tmpDir, file), "utf8"));
      if (raw["#meta"]?.status !== "passed") {
        throw new Error(`Quint test ${testName} did not pass`);
      }
      if (!Array.isArray(raw.states) || raw.states.length < 2) {
        throw new Error(
          `Quint test ${testName} emitted truncated trace (states=${Array.isArray(raw.states) ? raw.states.length : "non-array"}, want >= 2)`
        );
      }
      traces.push({
        name: testName,
        kind: "scenario",
        seed: "1",
        steps: projectTraceStates(raw.states),
      });
    }

    // 2. Deterministic fixed-seed random walks checking allInvariants on every step.
    const expectedWalkStates = Number(RANDOM_WALK_STEPS) + 1;
    for (const seed of RANDOM_WALK_SEEDS) {
      const walkPath = path.join(tmpDir, `walk_${seed}.itf.json`);
      execFileSync(
        opts.quintBin,
        [
          "run",
          "--backend",
          pin.backend,
          "--seed",
          seed,
          "--max-samples=1",
          "--max-steps",
          RANDOM_WALK_STEPS,
          "--invariant=allInvariants",
          "--out-itf",
          walkPath,
          opts.specPath,
        ],
        { stdio: ["ignore", "pipe", "pipe"] }
      );
      if (!fs.existsSync(walkPath)) {
        throw new Error(`quint run did not emit ITF trace for seed ${seed}`);
      }
      const raw = JSON.parse(fs.readFileSync(walkPath, "utf8"));
      if (raw["#meta"]?.status !== "ok") {
        throw new Error(`Quint random walk seed ${seed} did not succeed (status=${raw["#meta"]?.status})`);
      }
      if (!Array.isArray(raw.states) || raw.states.length !== expectedWalkStates) {
        throw new Error(
          `Quint random walk seed ${seed} emitted ${Array.isArray(raw.states) ? raw.states.length : "non-array"} states, want ${expectedWalkStates} (deadlock or truncation)`
        );
      }
      traces.push({
        name: `randomWalk_seed${seed}`,
        kind: "random_walk",
        seed,
        steps: projectTraceStates(raw.states),
      });
    }

    traces.sort((a, b) => cmpStr(a.kind, b.kind) || cmpStr(a.name, b.name));

    const output = {
      schema_version: 1,
      quint_version: pin.version,
      model_file: "formal/connect/connect.qnt",
      model_sha256: modelSha256,
      traces,
    };

    const json = JSON.stringify(output, null, 2) + "\n";
    if (opts.outPath) {
      fs.mkdirSync(path.dirname(path.resolve(opts.outPath)), { recursive: true });
      fs.writeFileSync(opts.outPath, json, "utf8");
    } else {
      process.stdout.write(json);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
