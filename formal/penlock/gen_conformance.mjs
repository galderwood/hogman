#!/usr/bin/env node
// Deterministic zero-network conformance trace generator for Hogman Pen Lock.
//
// Executes the SHA-pinned Quint model (formal/penlock/penlock.qnt) using the
// offline TypeScript backend (`quint test --backend typescript --seed 1 --out-itf ...`)
// and projects the resulting ITF traces into a canonical, byte-for-byte
// deterministic JSON fixture file for Go replay in core/join/internal/penlock/verify.
//
// Usage:
//   node formal/penlock/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PIN_PATH = path.join(SCRIPT_DIR, "quint-pin.json");
const DEFAULT_SPEC_PATH = path.join(SCRIPT_DIR, "penlock.qnt");

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseArgs(argv) {
  const opts = {
    quintBin: process.env.QUINT_BIN || "quint",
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
        "Usage: node formal/penlock/gen_conformance.mjs [--quint <bin>] [--spec <file>] [--out <file>]"
      );
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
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

function projectAUM(a) {
  return {
    hash: a.hash,
    parent: a.parent,
    kind: a.kind,
    added_keys: a.addedKeys,
    removed_keys: a.removedKeys,
    weight: a.weight,
    signer: a.signer,
    disablement_ok: a.disablementOk,
    sig_valid: a.sigValid,
  };
}

function projectRevTarget(t) {
  return {
    target_type: t.targetType,
    member_id: t.memberId,
    pubkey: t.pubkey,
    fqdn: t.fqdn,
    min_role_epoch: t.minRoleEpoch,
    min_site_seq: t.minSiteSeq,
  };
}

function projectRevEntry(e) {
  const targets = e.targets.map(projectRevTarget);
  targets.sort((a, b) => cmpStr(canonicalJSON(a), canonicalJSON(b)));
  return {
    entry_hash: e.entryHash,
    pen_zone: e.penZone,
    tka_state_id: e.tkaStateId,
    signer_key_id: e.signerKeyId,
    seq: e.seq,
    prev_hash: e.prevHash,
    key_added_aum: e.keyAddedAum,
    issued_at: e.issuedAt,
    targets,
    sig_valid: e.sigValid,
  };
}

function projectDelegation(d) {
  return {
    id: d.id,
    pen_zone: d.penZone,
    tka_state_id: d.tkaStateId,
    member_id: d.memberId,
    handle: d.handle,
    member_pubkey: d.memberPubkey,
    allowed_kinds: d.allowedKinds,
    tka_head: d.tkaHead,
    issued_at: d.issuedAt,
    expires_at: d.expiresAt,
    signer_key_id: d.signerKeyId,
    sig_valid: d.sigValid,
  };
}

function projectDeviceAtt(a) {
  return {
    id: a.id,
    pen_zone: a.penZone,
    tka_state_id: a.tkaStateId,
    node_pubkey: a.nodePubkey,
    member_id: a.memberId,
    handle: a.handle,
    kind: a.kind,
    has_role: a.hasRole,
    role: a.role,
    role_epoch: a.roleEpoch,
    tka_head: a.tkaHead,
    issued_at: a.issuedAt,
    expires_at: a.expiresAt,
    signer_key_id: a.signerKeyId,
    is_delegated: a.isDelegated,
    delegation_id: a.delegationId,
    sig_valid: a.sigValid,
    auto_resign_source_id: a.autoResignSourceId,
  };
}

function projectSiteAtt(s) {
  return {
    id: s.id,
    pen_zone: s.penZone,
    tka_state_id: s.tkaStateId,
    fqdn: s.fqdn,
    node_pubkey: s.nodePubkey,
    member_id: s.memberId,
    site_seq: s.siteSeq,
    owner_override: s.ownerOverride,
    tka_head: s.tkaHead,
    issued_at: s.issuedAt,
    expires_at: s.expiresAt,
    signer_key_id: s.signerKeyId,
    is_delegated: s.isDelegated,
    delegation_id: s.delegationId,
    sig_valid: s.sigValid,
  };
}

function projectHostState(h) {
  const revlogSigners = {};
  for (const signer of Object.keys(h.revLog).sort(cmpStr)) {
    const st = h.revLog[signer];
    revlogSigners[signer] = {
      max_seq: st.maxSeq,
      last_hash: st.lastHash,
      has_gap: st.hasGap,
      equivocated: st.equivocated,
      seen_entry_hashes: st.seenEntries.map((e) => e.entryHash).sort(cmpStr),
    };
  }

  const siteBindings = {};
  for (const fqdn of Object.keys(h.siteBindings).sort(cmpStr)) {
    const b = h.siteBindings[fqdn];
    siteBindings[fqdn] = {
      site_id: b.siteId,
      fqdn: b.fqdn,
      node_pubkey: b.nodePubkey,
      member_id: b.memberId,
      site_seq: b.siteSeq,
      owner_override: b.ownerOverride,
      is_tombstone: b.isTombstone,
      signer_key_id: b.signerKeyId,
      is_delegated: b.isDelegated,
      delegation_id: b.delegationId,
    };
  }

  const persistedRevs = h.persistedRevocations.map(projectRevTarget);
  persistedRevs.sort((a, b) => cmpStr(canonicalJSON(a), canonicalJSON(b)));

  return {
    pinned: h.pinned,
    pinned_genesis_hash: h.pinnedGenesisHash,
    b_tka_initialized: h.bTkaInitialized,
    tka_enabled: h.tkaEnabled,
    closed: h.closed,
    head_hash: h.headHash,
    root_aum_hash: h.rootAumHash,
    canonical_chain: [...h.canonicalChain].sort(cmpStr),
    active_keys: [...h.activeKeys].sort(cmpStr),
    permanently_removed_keys: [...h.permanentlyRemovedKeys].sort(cmpStr),
    now: h.now,
    owner_watermark: h.ownerWatermark,
    revlog_signers: revlogSigners,
    persisted_revocations: persistedRevs,
    site_bindings: siteBindings,
    max_site_seq: h.maxSiteSeq,
    owner_override_seq: h.ownerOverrideSeq,
  };
}

function projectGenesisState(g) {
  return {
    stage: g.stage,
    pinned: g.pinned,
    pinned_genesis_hash: g.pinnedGenesisHash,
    b_tka_initialized: g.bTkaInitialized,
    tka_enabled: g.tkaEnabled,
    closed: g.closed,
    active_keys: [...g.activeKeys].sort(cmpStr),
    permanently_removed_keys: [...g.permanentlyRemovedKeys].sort(cmpStr),
    injected_need_sigs: [...g.injectedNeedSigs].sort(cmpStr),
    attack_seen: g.attackSeen,
  };
}

function projectJoinerState(j) {
  return {
    stage: j.stage,
    expected_genesis_hash: j.expectedGenesisHash,
    pinned: j.pinned,
    pinned_genesis_hash: j.pinnedGenesisHash,
    b_tka_initialized: j.bTkaInitialized,
    tka_enabled: j.tkaEnabled,
    closed: j.closed,
    root_aum_hash: j.rootAumHash,
    attack_seen: j.attackSeen,
  };
}

function classifyTarget(testName) {
  if (testName.startsWith("conformance_Site")) {
    return "site_attestation";
  }
  if (
    testName.startsWith("conformance_Genesis") ||
    testName.startsWith("conformance_NonFirstJoin") ||
    testName.startsWith("conformance_FailOpen")
  ) {
    return "genesis_lockpin";
  }
  return "revlog_aum_clock";
}

function mapObjectSorted(obj, fn) {
  const out = {};
  for (const k of Object.keys(obj).sort(cmpStr)) {
    out[k] = fn(obj[k]);
  }
  return out;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pin = JSON.parse(fs.readFileSync(PIN_PATH, "utf8"));

  // Cross-check package-lock.json against quint-pin.json when present (fail closed on pin drift).
  const lockPath = path.join(SCRIPT_DIR, "package-lock.json");
  if (fs.existsSync(lockPath)) {
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    const pkg = lock?.packages?.["node_modules/@informalsystems/quint"];
    if (
      !pkg ||
      pkg.version !== pin.version ||
      pkg.integrity !== pin.integrity ||
      pkg.resolved !== pin.tarball
    ) {
      throw new Error(
        `formal/penlock/package-lock.json @informalsystems/quint pin mismatch vs quint-pin.json`
      );
    }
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "penlock-quint-itf-"));
  try {
    const itfPattern = path.join(tmpDir, "trace_{test}_{seq}.itf.json");
    // Run strictly offline using the pinned TypeScript evaluator with fixed seed.
    execFileSync(
      opts.quintBin,
      [
        "test",
        "--backend",
        pin.backend,
        "--seed",
        "1",
        "--match",
        "^conformance_.*Test$",
        "--out-itf",
        itfPattern,
        opts.specPath,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    const files = fs
      .readdirSync(tmpDir)
      .filter((f) => f.endsWith(".itf.json"))
      .sort(cmpStr);

    if (files.length === 0) {
      throw new Error("no ITF traces were emitted by quint test");
    }

    let initialFixtures = null;
    const scenarios = [];

    for (const file of files) {
      const m = /^trace_(conformance_.+Test)_(\d+)\.itf\.json$/.exec(file);
      if (!m) {
        continue;
      }
      const testName = m[1];
      const raw = JSON.parse(fs.readFileSync(path.join(tmpDir, file), "utf8"));
      if (raw["#meta"]?.status !== "passed") {
        throw new Error(`Quint test ${testName} did not pass`);
      }

      const decodedStates = raw.states.map(decodeITF);
      if (initialFixtures === null && decodedStates.length > 0) {
        const s0 = decodedStates[0];
        initialFixtures = {
          aums: mapObjectSorted(s0.ctrl.aums, projectAUM),
          delegations: mapObjectSorted(s0.ctrl.delegs, projectDelegation),
          device_attestations: mapObjectSorted(s0.ctrl.deviceAtts, projectDeviceAtt),
          site_attestations: mapObjectSorted(s0.ctrl.siteAtts, projectSiteAtt),
        };
      }

      const steps = decodedStates.map((st, idx) => {
        const ls = st.lastStep;
        const actor = ls.actor;
        const hostState =
          actor in st.hosts ? projectHostState(st.hosts[actor]) : null;
        const genesisState =
          actor === "firstOwner" ? projectGenesisState(st.firstOwner) : null;
        const joinerState =
          actor === "nonFirstJoiner" ? projectJoinerState(st.nonFirstJoiner) : null;

        return {
          index: idx,
          op: ls.op,
          actor,
          input: {
            artifact_id: ls.artifactId,
            clock_now: ls.clockNow,
            detail: ls.detail,
            fqdn: ls.fqdn,
            sni: ls.sni,
            target_node: ls.targetNode,
            aum: ls.aum.length > 0 ? projectAUM(ls.aum[0]) : null,
            rev_entry: ls.revEntry.length > 0 ? projectRevEntry(ls.revEntry[0]) : null,
            delegation:
              ls.delegation.length > 0 ? projectDelegation(ls.delegation[0]) : null,
            device_attestation:
              ls.deviceAtt.length > 0 ? projectDeviceAtt(ls.deviceAtt[0]) : null,
            site_attestation:
              ls.siteAtt.length > 0 ? projectSiteAtt(ls.siteAtt[0]) : null,
          },
          expected: {
            allow: ls.expectedAllow,
            reason: ls.expectedReason,
            host_state: hostState,
            genesis_state: genesisState,
            joiner_state: joinerState,
          },
        };
      });

      scenarios.push({
        name: testName,
        target: classifyTarget(testName),
        steps,
      });
    }

    scenarios.sort((a, b) => cmpStr(a.name, b.name));

    const output = {
      schema_version: 1,
      quint_version: pin.version,
      model_file: "formal/penlock/penlock.qnt",
      model_sha256: modelSha256,
      constants: {
        pen_zone: "example.pen",
        state_id: "state-id-gen-1",
        skew_window_sec: 300,
        max_ttl_sec: 15552000,
        b2_rpo_sec: 86400,
        start_time_unix: 1700000000,
      },
      initial_fixtures: initialFixtures,
      scenarios,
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
