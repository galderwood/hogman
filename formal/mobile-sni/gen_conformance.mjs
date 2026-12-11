#!/usr/bin/env node
// Deterministic zero-network conformance trace generator for Hogman Mobile
// Outbound SNI Filter (core/join/mobile/sni_filter.go).
//
// Executes the SHA-pinned Quint model (formal/mobile-sni/sni_filter.qnt) using
// the offline TypeScript backend for both:
//   1. Targeted security & TOCTOU unit scenarios (`quint test --backend typescript --seed 1`)
//   2. Fixed-seed 30-step random walks (`quint run --backend typescript --seed <S> --invariant=allInvariants`)
//
// Projects the resulting ITF traces into a canonical, byte-for-byte deterministic
// JSON fixture file for Go replay in core/join/mobile/conformance_test.go.
//
// Usage:
//   node formal/mobile-sni/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PENLOCK_DIR = path.resolve(SCRIPT_DIR, "../penlock");
const PIN_PATH = path.join(PENLOCK_DIR, "quint-pin.json");
const DEFAULT_SPEC_PATH = path.join(SCRIPT_DIR, "sni_filter.qnt");
const DEFAULT_PINNED_QUINT = path.join(PENLOCK_DIR, "node_modules/.bin/quint");

const RANDOM_WALK_SEEDS = ["201", "202", "203", "204"];
const RANDOM_WALK_STEPS = "30";
const MIN_SCENARIO_TRACES = 11;

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseArgs(argv) {
  const opts = {
    quintBin: process.env.QUINT_BIN || DEFAULT_PINNED_QUINT,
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
        "Usage: node formal/mobile-sni/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]"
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

function projectFlows(flowsMap) {
  const out = {};
  for (const fid of Object.keys(flowsMap).sort(cmpStr)) {
    const f = flowsMap[fid];
    out[fid] = {
      state: f.state,
      target_pub: f.targetPub,
      has_part1: f.hasPart1,
      pending_sni: f.pendingSNI,
      verified_pub: f.verifiedPub,
      sni: f.sni,
      verified_gen: f.verifiedGen,
      verified_at: f.verifiedAt,
      fin_seen: f.finSeen,
      blocked_at: f.blockedAt,
      need_rst: f.needRST,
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
        delta: inp.delta,
        locked: inp.locked,
        gate_pending: inp.gatePending,
        pin_violated: inp.pinViolated,
        mgr_changed: inp.mgrChanged,
        zone: inp.zone,
        ip1_pub: inp.ip1Pub,
        ip2_pub: inp.ip2Pub,
        target_kind: inp.targetKind,
        target: inp.target,
        dst_ip: inp.dstIP,
        target_pub: inp.targetPub,
        proto_kind: inp.protoKind,
        flow: inp.flow,
        with_tfo_payload: inp.withTFOPayload,
        sni: inp.sni,
        with_fin: inp.withFin,
        bad_seq: inp.badSeq,
        bare_ack: inp.bareAck,
      },
      expected: {
        action: st.lastAction,
        result: st.lastResult,
        injected_outbound: st.lastInjectedOutbound,
        injected_rst: st.lastInjectedRST,
        now: st.now,
        zone: st.zone,
        locked: st.locked,
        gate_pending: st.gatePending,
        pin_violated: st.pinViolated,
        mgr_id: st.mgrId,
        state_gen: st.stateGen,
        flush_gen: st.flushGen,
        flush_queue_active: st.flushQueue.active,
        flows: projectFlows(st.flows),
      },
    };
  });
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pin = JSON.parse(fs.readFileSync(PIN_PATH, "utf8"));
  if (
    typeof pin?.version !== "string" ||
    pin.version.length === 0 ||
    typeof pin?.tarball !== "string" ||
    pin.tarball.length === 0 ||
    typeof pin?.integrity !== "string" ||
    !pin.integrity.startsWith("sha512-") ||
    typeof pin?.backend !== "string" ||
    pin.backend.length === 0
  ) {
    throw new Error(
      `invalid or truncated quint-pin.json at ${PIN_PATH} (expected non-empty version, tarball, backend, and sha512- integrity)`
    );
  }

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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mobile-sni-quint-itf-"));
  try {
    const traces = [];

    // 1. Targeted mobile SNI filter unit scenarios.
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

    if (scenarioFiles.length < MIN_SCENARIO_TRACES) {
      throw new Error(
        `expected at least ${MIN_SCENARIO_TRACES} ITF scenario traces from quint test, got ${scenarioFiles.length}`
      );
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
      model_file: "formal/mobile-sni/sni_filter.qnt",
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
