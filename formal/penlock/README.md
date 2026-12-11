# Pen Lock Formal Verification (Quint)

This directory contains the Quint protocol model and deterministic conformance trace generator for Hogman Pen Lock (`docs/security/pen-lock.md`, Section 8).

## Files

- `penlock.qnt` — Quint state-machine model of Pen Lock Layer 1/Layer 2 admission, revocation, site binding, and genesis ceremonies under a Byzantine control-plane adversary.
- `quint-pin.json` — Exact pinned `@informalsystems/quint` npm version, tarball URL, SHA-256 digest, SRI integrity hash, and offline backend setting.
- `gen_conformance.mjs` — Zero-network Node script that runs the conformance witness tests in `penlock.qnt` via pinned Quint (`--backend typescript --seed 1 --out-itf`) and projects them into canonical, byte-for-byte deterministic JSON traces for Go replay in `core/join/internal/penlock/verify`.

## Pinned Toolchain

Do not install a floating Quint version in CI or run the default `--backend rust` evaluator (which downloads a separate binary from GitHub Releases at runtime). Always install the exact pinned npm version and pass `--backend typescript` so verification and fixture generation run completely offline:

- **Package:** `@informalsystems/quint`
- **Version:** `0.35.0`
- **Tarball URL:** `https://registry.npmjs.org/@informalsystems/quint/-/quint-0.35.0.tgz`
- **SHA-256 (tarball):** `138ca6a9447bf485675e986c44388d1ba0bf06d9b7791023214faf4d63ceed7e`
- **SRI Integrity:** `sha512-IMCoGVKZCmbTLvvaZnAdpYj8xIIde+8TEOhpVV/lsljWPl9+OdsRoZv8PpvV7KYXyvDlUGfVEf9TPQ8GDzjmeA==`
- **Shasum (SHA-1):** `9771bf9f99ad3186b71623acd8b25d7b399c9690`
- **Backend:** `typescript` (Node.js `>= 18`, zero runtime network calls)

### Local / CI Installation (Outside the Repo Tree)

Install Quint into a scratch directory outside the repository so `node_modules/` never enters the working tree:

```sh
TOOL_DIR="$(mktemp -d)"
cd "$TOOL_DIR"
curl -fsSL https://registry.npmjs.org/@informalsystems/quint/-/quint-0.35.0.tgz -o quint-0.35.0.tgz
printf '%s  %s\n' \
  '138ca6a9447bf485675e986c44388d1ba0bf06d9b7791023214faf4d63ceed7e' \
  'quint-0.35.0.tgz' | shasum -a 256 -c -
npm init -y >/dev/null
npm install --ignore-scripts --no-audit --no-fund ./quint-0.35.0.tgz
QUINT="$TOOL_DIR/node_modules/.bin/quint"
```

## Verification Commands

Run all commands from the repository root with `QUINT` pointing at the pinned binary:

```sh
# 1. Type and effect check
"$QUINT" typecheck formal/penlock/penlock.qnt

# 2. Deterministic adversarial witness & conformance tests (20 scenarios)
"$QUINT" test --backend typescript --seed 1 formal/penlock/penlock.qnt

# 3. Bounded randomized simulation over all 11 safety invariants
"$QUINT" run --backend typescript --max-samples=2000 --max-steps=30 \
  --invariant=allInvariants formal/penlock/penlock.qnt

# 4. Regenerate deterministic Go conformance traces
node formal/penlock/gen_conformance.mjs --quint "$QUINT" \
  --out core/join/internal/penlock/verify/testdata/conformance.json
```

In CI, regenerate the JSON traces into a temporary file and fail the job on any diff against the checked-in fixture file before running `go test -race ./join/internal/penlock/verify/...`.

## Modeled Targets & Safety Invariants

The adversary in `penlock.qnt` can selectively withhold, reorder, duplicate, or replay AUMs, `RevocationEntry` items, `MemberDelegation`s, and `SiteAttestation`s; collude with a non-owner member (`mallory`) or a stolen-then-removed co-owner key (`K2`); skew host clocks within `±5m`, jump local clocks forward, or run pre-NTP backward clocks; roll back the control plane to a 24h-stale B2 snapshot; inject `NeedSignatures` or swap `GenesisAUM`; and return HTTP `500` on `/machine/tka/bootstrap` to trigger `b.tka == nil`.

1. **AUM + `RevocationLog` + `RemoveKey` + `autoResign` + B2 Restore + Clock Watermark**
   - `monotonicLocalRevocations`: Hosts never drop previously accepted revocations (across `RemoveKey`, B2 rollback, or forks) and never re-admit a previously revoked member, node, or delegated key.
   - `postRemoveKeyRejected`: After processing `RemoveKey(K_old)`, newly seen `RevocationEntry` items or grants signed by `K_old` are rejected unconditionally, even if a later AUM attempts `AddKey(K_old)`.
   - `demotionMonotonic`: A demoted admin (`min_role_epoch`) is never resurrected by a stale co-owner's `autoResign` or `±5m` clock skew; `autoResign` always copies `role_epoch` verbatim, skips delegated attestations, and skips cross-signer renewal of elevated roles.
   - `gapSafeRevocation`: Out-of-order `seq` gaps immediately apply and persist the higher-`seq` revocations, flag `has_gap` without advancing `max_seq`, and fail closed until contiguous entries with valid `prev_hash` links arrive.
   - `equivocationUnion`: Two distinct valid entries from the same active signer at the same `seq` apply the union of both branches and raise the `equivocated` key-compromise flag.
   - `watermarkSafe`: `last_seen_verified_unix` (`owner_watermark`) is updated only as `max(watermark, min(issued_at, now))` over direct Owner-signed artifacts with `issued_at <= now + 5m`, never from member-delegated artifacts, local wall-clock jumps, or future `issued_at > now + 5m`; when `now < owner_watermark - 5m`, admission fails closed (`clock_unsynced`).

2. **`SiteAttestation` Namespace, Transfer, I-111 & Tombstone**
   - `namespaceIsolation`: Colluding non-owner members can never claim top-level (`<app>.<pen>`), reserved (`home.<pen>`, `api.<pen>`, `api.<handle>.<pen>`), or another handle's (`<app>.<other>.<pen>`) FQDN; `core` (`100.64.0.1`) never satisfies any non-`home.<pen>` site; mismatched TLS SNI is always rejected.
   - `noSiteReplay`: Lower `site_seq` replays, unshared tombstones (`node_pubkey == ""`), and revoked sites are always rejected; Owner bindings with `owner_override: true` cannot be overridden by delegated member attestations, while I-111 Owner re-signs (`owner_override: false`) allow `member_pubkey_new` with a higher `site_seq` to converge cleanly.

3. **Genesis `K_boot` Ceremony, Non-First Pin & Fail-Open Lock-Pin**
   - `genesisPinSafe`: First-owner joins facing pre-sent `TKAInfo` or a swapped `GenesisAUM`, and non-first joins facing `TKAEnabled: false` or a mismatched `GenesisAUM`, always close and fail closed.
   - `kbootBurnSafe`: `RemoveKey(K_boot)` leaves `K_boot` permanently removed and invalidates all adversary-injected `NeedSignatures` before `firstOwner` enters `ready`.
   - `noFailOpenAdmission`: Any pinned host with `b.tka == nil` (`b_tka_initialized == false`), `tka_enabled == false`, mismatched root hash, or `closed == true` admits zero Layer 1 peers, zero Layer 2 callers, and zero sites.

## Conformance JSON Schema (`schema_version: 1`)

`gen_conformance.mjs` emits a single canonical JSON document:

```json
{
  "schema_version": 1,
  "quint_version": "0.35.0",
  "model_file": "formal/penlock/penlock.qnt",
  "model_sha256": "<sha256 hex of penlock.qnt>",
  "constants": {
    "pen_zone": "example.pen",
    "state_id": "state-id-gen-1",
    "skew_window_sec": 300,
    "max_ttl_sec": 15552000,
    "b2_rpo_sec": 86400,
    "start_time_unix": 1700000000
  },
  "initial_fixtures": {
    "aums": { "<hash>": { "...": "..." } },
    "delegations": { "<id>": { "...": "..." } },
    "device_attestations": { "<id>": { "...": "..." } },
    "site_attestations": { "<id>": { "...": "..." } }
  },
  "scenarios": [
    {
      "name": "conformance_...",
      "target": "revlog_aum_clock | site_attestation | genesis_lockpin",
      "steps": [
        {
          "index": 0,
          "op": "<opcode>",
          "actor": "<H1 | H2 | Caller | Owner2 | firstOwner | nonFirstJoiner | control | system | K1 | K2 | ...>",
          "input": {
            "artifact_id": "",
            "clock_now": 1700000000,
            "detail": "",
            "fqdn": "",
            "sni": "",
            "target_node": "",
            "aum": null,
            "rev_entry": null,
            "delegation": null,
            "device_attestation": null,
            "site_attestation": null
          },
          "expected": {
            "allow": true,
            "reason": "ok",
            "host_state": null,
            "genesis_state": null,
            "joiner_state": null
          }
        }
      ]
    }
  ]
}
```

### Step Opcodes (`step.op`)

| `op` | Role | Primary Inputs | Asserted State |
|---|---|---|---|
| `init` | Initialize hosts & fixtures | `constants`, `initial_fixtures` | Initial state |
| `publish_aum` | Add AUM to control pool | `input.aum` | — |
| `deliver_aum` | Apply AUM on `actor` | `input.aum` | `expected.host_state` |
| `publish_revlog` | Add `RevEntry` to control pool | `input.rev_entry` | — |
| `deliver_revlog` | Ingest `RevEntry` on `actor` | `input.rev_entry`, `input.detail` (channel) | `expected.host_state` |
| `gossip_revlog` | Pull revlog from `input.target_node` into `actor` | `input.target_node` | `expected.host_state` |
| `publish_delegation` | Publish `MemberDelegation` | `input.delegation` | — |
| `publish_device_attestation` | Publish `DeviceAttestation` | `input.device_attestation` | — |
| `check_caller` | Run Layer 2 share caller admission on `actor` | `input.device_attestation` | `expected.host_state` |
| `auto_resign` | Run guarded co-owner `autoResign` on `Owner2` | `input.device_attestation`, `input.detail` (source id) | `expected.host_state` |
| `publish_site_attestation` | Publish `SiteAttestation` | `input.site_attestation` | — |
| `deliver_site` | Ingest `SiteAttestation` on `Caller` | `input.site_attestation` | `expected.host_state` |
| `resolve_site` | Verify live `(fqdn, target_node, sni)` on `Caller` | `input.fqdn`, `input.target_node`, `input.sni` | `expected.host_state` |
| `b2_rollback` | Reset control pool to 24h snapshot | `input.detail` | — |
| `anti_entropy_heal` | Upload `actor`'s local AUMs/revlog to control | `actor` | `expected.host_state` |
| `set_clock` | Set `actor`'s local wall clock `now` | `input.clock_now` | `expected.host_state` |
| `bootstrap_500_fault` | Inject `b.tka == nil` on pinned `actor` | `input.detail` | `expected.host_state` |
| `check_l1_peer` | Check Layer 1 peer admission on `actor` | `input.target_node` | `expected.host_state` |
| `genesis_up` | First-owner `Up()` (`detail == "pre_sent_tka_info"` vs `"clean_up"`) | `input.detail` | `expected.genesis_state` |
| `genesis_init` | First-owner `TailnetLockInit(K_boot, K1)` | `input.aum`, `input.detail`, `input.target_node` | `expected.genesis_state` |
| `genesis_verify_and_burn` | Verify root AUM and burn `K_boot` | `input.aum` | `expected.genesis_state` |
| `check_genesis_l1_peer` | Check Layer 1 peer admission on `firstOwner` | `input.target_node` | `expected.genesis_state` |
| `non_first_join` | Verify non-first join (`detail == "tka_disabled"` vs `"fake_genesis"` vs `"pin_verified"`) | `input.aum`, `input.detail` | `expected.joiner_state` |
