# Spec: Pen Lock (2-Layer Cryptographic Peer & Identity Verification)

**Status:** Spec Ready for Implementation (Updated After `tsnet` / `tka` Spike)  
**Scope:** Control-plane zero-trust across the unified Hogman control engine (`deploy/control`) and `core/join` (desktop + mobile).  
**Companion Design Doc:** [Connect a Machine & Management Console](../connect-a-machine.md).  
**Dependency:** Unified Hogman control engine (`deploy/control`, all tiers) and `tailscale.com/tka` (`v1.106.3`).

---

## 1. Problem & Threat Model

In any centrally coordinated WireGuard mesh (Hogman, Tailscale, Headscale), the **data plane** is end-to-end encrypted — the coordination server cannot decrypt traffic between devices — **but the control plane distributes the peer list, DNS/ACME DNS-01 records, and `WhoIs` identity map**.

If a pen's control server is compromised (or a control-plane operator acts maliciously), it can mount three attacks without breaking WireGuard encryption:
1. **Rogue peer injection:** Add an attacker-controlled WireGuard public key to the pen's netmap so the attacker can reach any shared site without its own login (e.g., cameras, media servers, static folders).
2. **`WhoIs` identity relabeling:** Take an *already legitimate* WireGuard key (a colluding member's laptop, or a compromised `tag:server` node) and edit its netmap `UserProfile` / `Tags` to impersonate the pen owner — bypassing `--identity-headers` and any owner-gated endpoint.
3. **DNS + ACME DNS-01 phishing across signed peers:** Because the control plane controls DNS and `POST /api/acme/txt` (DNS-01), it can mint a browser-trusted Let's Encrypt certificate for `appA.<pen>` and point `appA.<pen>`'s DNS record to another legitimately signed peer (a colluding member's laptop/server or a compromised `tag:server` node) to phish user credentials.

### Adversary Model
- **Adversary:** Full root compromise of the control plane / registrar (able to read and tamper with control state, edit netmaps, manipulate DNS and ACME DNS-01 records, replay old messages, withhold updates, and modify HTML/JS served by `https://home.<pen>/`), optionally colluding with a non-owner member or a compromised `tag:server` host.
- **Trusted base:** The owner's uncompromised signing device(s) running the signed native `hogman` binary/app, plus the receiving host's OS/binary integrity.

### What Pen Lock Guarantees vs. Explicit Non-Goals

| Guarantee | Covered by Pen Lock? | Details |
|---|---|---|
| **Prevent rogue WireGuard peer injection** | **Yes (Layer 1)** | Unsigned `NodePublic` keys are dropped by `tsnet`/`ipnlocal` before WireGuard handshake/decryption. |
| **Prevent `WhoIs` / `--identity-headers` relabeling** | **Yes (Layer 2)** | `PeerResolver` verifies a domain-separated canonical CBOR `DeviceAttestation` binding `(pen_zone, node_pubkey, member_id, handle, kind[, role])` against trusted `tka.Authority` keys. |
| **Prevent DNS + DNS-01 phishing to another signed peer** | **Yes (Layer 2 `SiteAttestation`)** | Caller `core/join` verifies the serving WireGuard `node_pubkey` holds a valid signed `SiteAttestation` for the requested hostname at the local DNS/dial boundary (plus HTTP proxy defense-in-depth) before connecting or sending HTTP bytes. |
| **Prevent silent server-triggered signing via portal JS** | **Yes (Native UX)** | Lock-sensitive actions require confirmation in the signed local binary/mobile app, never server-served `home.<pen>` JS. |
| **Per-node revocation at Layer 1 WireGuard** | **No (Layer 2 enforced)** | Upstream `tka` has **no per-node revocation** (`NodeKeySignature` stays valid until its signing authority key is removed). Against a breached server, a kicked node can still complete raw Layer 1 WireGuard handshakes until its certifying key rotates, while **Layer 2 (`RevocationLog` + TTL)** immediately rejects all requests (`403`). |
| **Multi-owner quorum / protection against rogue co-owner** | **No (Upstream `tka` limit)** | Upstream `tka` has no quorum: any active `tka` authority key can `RemoveKey` another owner key. Require native confirmation plus immediate alert to all owners on any authority-key removal. |
| **Availability / DoS resistance** | **No (Non-goal)** | A compromised or offline control plane can still disrupt DNS/DERP/new route discovery. |
| **Public gate / browser-only portal paths** | **No (Non-goal)** | Public front-door traffic and browser-only HTML served by `home.<pen>` sit outside the WireGuard lock boundary. |
| **Real-time freeze prevention on a breached server** | **Bounded by TTL** | A breached server can withhold a new `RevocationLog` entry up to the attestation TTL (`30d`). Clients persist highest seen heads/sequences, refuse rollback, and warn `"Pen Lock state stale"` after N hours. |
| **Cryptographic enforcement of device-count caps** | **No (Server-enforced)** | Device/name quotas remain server-enforced availability controls; never advertised as cryptographic. |

**Rollout & opt-in honesty:** All Hogman tiers run on the unified `hogman-control` engine (`deploy/control`). Pens created before Pen Lock launches remain unlocked until explicitly enabled by an owner (and locked pens enforce a minimum client version before advertising Pen Lock as active).

---

## 2. Architecture Overview

Pen Lock uses two layers sharing one Owner root-of-trust (`tka.Authority`), without forking upstream `tailscale.com/tka` or `tailscale.com/tsnet`:

```mermaid
flowchart TD
    Owner["Owner Native Client (Ed25519 Signing Key)"]
    Control["Hogman Control Engine (Untrusted Relay for AUMs, Attestations, RevLogs)"]
    Host["Receiving Host / Share Server (core/join)"]
    Caller["Calling Client DNS/Dial + Local Proxy (core/join)"]

    Owner -->|"1. Sign AUMs + NodeKeySignatures (Layer 1 /machine/tka/*)"| Control
    Owner -->|"2. Sign CBOR DeviceAttestation + MemberDelegation + RevocationLog (Layer 2)"| Control
    Control -->|"Netmap + /machine/tka/* (Noise) + HTTPS /api/pen-lock/state"| Host
    Control -->|"Netmap + /machine/tka/* (Noise) + HTTPS /api/pen-lock/state"| Caller

    subgraph VerifyHost["Fail-Closed Verification on Host"]
        L1["Layer 1: tsnet/ipnlocal + tka.Authority drops unsigned NodePublic keys"]
        L2["Layer 2: PeerResolver verifies CBOR DeviceAttestation + per-signer RevocationLog vs WhoIs"]
        L1 --> L2
    end

    subgraph VerifyClient["Fail-Closed Verification on Caller (Desktop + Mobile)"]
        Site["DNS/dial boundary (+ HTTP proxy) verifies serving NodePublic holds valid CBOR SiteAttestation for hostname"]
    end

    Host --> VerifyHost
    Caller --> VerifyClient
```

### Licensing & Naming
- `tailscale.com/tka` (`v1.106.3`, already in `core/go.mod`) is licensed under **BSD-3-Clause**, compatible with Hogman's AGPLv3 and commercial hosting.
- Retain Tailscale's copyright notice and BSD-3 disclaimer in distributed third-party notices.
- Use **Pen Lock** exclusively in UI, CLI, docs, and public materials (never Tailscale trademarks).

---

## 3. Layer 1: Peer Admission (`tailscale.com/tka`)

### Build tags, key sharing & persistence (`core/join` desktop + mobile, verified by spike)
- **Build tags (zero transitive feature expansion):** `tailnetlock` in `tailscale.com/feature/featuretags` has **zero** transitive feature dependencies. Add `tailnetlock` to `core/build-tags-allowlist.txt`, `core/mobile-build-tags-allowlist.txt`, and `deploy/control/build-tags.txt` (removing only `ts_omit_tailnetlock`), without re-enabling `peerapiserver`, `peerapiclient`, `logtail`, `ssh`, or `webclient`.
- **Single Owner Ed25519 key shared cleanly across Layer 1 and Layer 2 (Pattern A default — zero Tailscale fork, zero `unsafe`):**
  - Upstream `ipnlocal` owns `Persist.NetworkLockKey` (`key.TLPrivate`), which is a standard 64-byte `ed25519.PrivateKey` whose public `MarshalText()`/`UnmarshalText()` format is `"nlpriv:<128 hex>"`. Its `KeyID()`, `Public().Verifier()`, `tka.Key{Kind: tka.Key25519}.ID()`, and `TailnetLockStatus().TrustedKeys[i].Key.Verifier()` are all byte-for-byte identical to the raw 32-byte `ed25519.PublicKey`.
  - **Pattern A (default):** Let `tsnet` / `ipnlocal` generate and persist `Persist.NetworkLockKey` in `ipn.StateStore` (`_current-profile`, or `_server-mode` on Windows → `profile-<id>` JSON). `core/join` reads that exact `key.TLPrivate` from `ipn.StateStore` (wrapping `store.New` on desktop; reading directly from `EncryptedStateStore` on mobile) and extracts the `ed25519.PrivateKey` via `MarshalText()` for Layer 2 canonical CBOR signing — while passing the same `key.TLPrivate` to `LocalClient.TailnetLockWrapPreauthKey()` when issuing wrapped pre-auth credentials.
  - *(Note: **Pattern B** — pre-seeding an externally generated `ed25519.PrivateKey` into `ipn.StateStore` under `_profiles` + `profile-<id>` + `_current-profile` before first `tsnet.Server.Start()` — is also spike-verified and preserves 1 profile across `Up()`, `TailnetLockInit`, and restarts, if OS Keychain-first generation or pre-join recovery ceremonies ever need pre-seeding in Phase 2.)*
- **On-disk TKA Chonk persistence:** Both desktop (`tsnet.Server` calling `lb.SetVarRoot(s.rootPath)`) and mobile (`ipnlocal.LocalBackend` calling `lb.SetVarRoot(dir)`) automatically persist TKA AUM state on disk at `<dir>/tka-profiles/<profileID>` via `tka.ChonkDir`.
- **Bootstrap readiness invariant:** During initial `LocalClient.TailnetLockInit`, `TailnetLockStatus().Enabled` flips `true` immediately after `tkaBootstrapFromGenesisLocked` — slightly before `setNetMapLocked` commits `SelfNode.KeySignature`. Client readiness checks after `TailnetLockInit` MUST wait for `Enabled && Head != nil && NodeKeySigned` (not just `Enabled`).
- **Genesis pre-initialization guard:** When an owner enrolls their very first device (`#o=` / `is_first_owner`), the native client runs `TailnetLockInit` locally using its own Ed25519 key — **failing closed with a loud tamper alert if the server reports any pre-existing AUM chain** (blocks a breached control plane from pre-initializing `tka.Authority` with an attacker key before device #1 joins).
- **Signing key at rest:** Stored inside `0600` local `ipn.StateStore` on desktop and AES-256-GCM `EncryptedStateStore` on mobile for v1, moving desktop key custody to OS Keychain / Secure Enclave in Phase 2.
- **Co-owner & 2nd-device backup:** Immediately prompt the owner to add a second signing device (phone/second computer) or trusted co-owner via `AddKey` AUM — matching Hogman's existing no-account-recovery model.
- **No quorum in upstream `tka`:** Any active `tka` key can `RemoveKey` any other key. Every `RemoveKey` requires explicit native confirmation and immediately triggers an alert/notice to all owners.
- **Disablement secrets strictly owner-held:** `/machine/tka/disable` requires a disablement secret whose hash (`tka.DisablementKDF`) is committed at `tka.Create()`. The control server must **never** generate, receive, store, or derive disablement secrets. Disabling Pen Lock requires an owner-held secret and explicit confirmation in the native client.

### Server RPCs & hardening in `deploy/control`
Implement the upstream `/ts2021` Noise RPC endpoints consumed by `tailscale.com/ipn/ipnlocal/tailnet-lock.go` (note: upstream sends HTTP **`GET`** with a JSON request body):
- `/machine/tka/init/begin`, `/machine/tka/init/finish`
- `/machine/tka/bootstrap`
- `/machine/tka/sync/offer`, `/machine/tka/sync/send`
- `/machine/tka/sign`
- `/machine/tka/affected-sigs`
- `/machine/tka/disable`

**Required control-plane capability & netmap wiring (`deploy/control`):**
- Advertise `nodecap.TailnetLock` (`"https://tailscale.com/cap/tailnet-lock"`) in `SelfNode.CapMap` and `SelfNode.Capabilities` for lock-capable/locked pens (without this capability, `ipnlocal` silently skips `tkaSyncIfNeeded` and rejects `TailnetLockInit` with HTTP 403).
- Populate `MapResponse.TKAInfo` (`Head`) and attach each node's `NodeKeySignature` (`tailcfg.Node.KeySignature`) in the netmap builder, pushing a netmap update immediately after `/machine/tka/init/finish`, `/machine/tka/sign`, `/machine/tka/sync/send`, and `/machine/tka/disable`.
- Treat every `/machine/tka/*` RPC payload as untrusted input: enforce strict maximum message sizes and AUM-chain bounds; **reject oversize payloads (`400`/`413`) with zero silent truncation**.
- Rate-limit `/machine/tka/*` RPCs per node.
- Persist the pen's full AUM chain in an append-only store (never compacting AUMs younger than `2 × max_attestation_ttl`) with automated backups so database loss cannot be abused to force re-initialization and newly joined hosts can verify all unexpired attestations.

### Admission modes (Option B — Seamless Member Self-Service + Group Owner Approval)
1. **1-person invites (`Invite <handle>`) & Member self-service (2-hop delegation across L1 + L2):**
   - When an owner invites a specific member (`member_id`, `handle`) from their native client, the client generates an ephemeral member delegation keypair `(member_priv, member_pubkey)` and signs **both**:
     - **Layer 1:** a `tka.SigCredential` certifying `WrappingPubkey = member_pubkey` (zero AUM voting power), and
     - **Layer 2:** a `MemberDelegation` scoping `member_pubkey` strictly to `(pen_zone, member_id, handle, allowed_kinds=["personal","server"], tka_head, expires_at)`.
   - `member_priv` is carried strictly in the invite link URL `#fragment` (never sent to the control server). Because the `#fragment` carries the member's delegation credential until expiry or revocation (and single-use is enforced by the server), user-facing invite copy MUST warn clearly: **"Treat this link like a password — anyone with it can join as `<handle>` until it expires or is revoked."**
   - The invited member's **first device** joins immediately — even while the owner is offline — signing its own Layer 1 `SigRotation` (nested in `SigCredential`) and Layer 2 delegated `DeviceAttestation`.
   - Later, when that member clicks **Add another device** (phone/tablet) or **Connect a machine** (Raspberry Pi / server), **their own device** signs the new device's Layer 1 `SigRotation` + Layer 2 delegated `DeviceAttestation` immediately, with zero waiting on an owner.
   - **0-device member re-link (I-111 under Pen Lock):** If a regular member loses their only device (and therefore `member_priv`), an owner's native client issues a fresh `(member_priv_new, member_pubkey_new)` via a new `MemberDelegation` + `SigCredential` (carried in the re-link `#fragment`) and emits a `RevocationEntry` revoking the lost `member_pubkey` and the lost device's `node_pubkey` so the lost device cannot authenticate or mint replacement devices.
   - **Honest Layer 1 vs. Layer 2 revocation split:** Upstream `tka` has no per-node revocation; a `SigCredential` can cryptographically sign multiple Layer 1 keys until its certifying owner key rotates. Against an honest server, Kick deletes the member immediately. Against a **breached** server colluding with a kicked member, **Layer 2 (`RevocationLog` + `PeerResolver`) immediately rejects (`403`) every existing and newly minted device of that member** before reaching any app, while raw Layer 1 WireGuard handshakes on that `SigCredential` persist until the owner rotates their signing key.
2. **Shared multi-person group invite links (Owner Approval default):**
   - Because a shared group link is not bound to a single `member_id`, it does **not** carry a reusable `SigCredential`. Devices joining via a group code start in `pending_lock_approval` (*"Waiting for an owner device to approve"*) until an owner confirms in their native client, which issues a direct `SigDirect` + direct `DeviceAttestation` (and optionally a `MemberDelegation` once assigned a `member_id`).

---

## 4. Layer 2: Identity & Site Attestations + Per-Signer RevocationLog

Upstream `tka.NodeKeySignature` signs only `WireGuard_NodePublic` (`key.NodePublic`) — never `member_id`, `handle`, `kind`, `role`, or hosted `hostname` — and `tka.Key` rejects `Votes == 0`. Layer 2 closes `WhoIs` relabeling, DNS-01 hostname phishing, and per-member/per-device revocation **without forking `tailscale.com/tka` or `tailscale.com/tsnet`**.

### Wire transport (standard HTTPS — no `tsnet` fork)
`tsnet.Server` (`tailscale.com@v1.106.3`) does not export `LocalBackend` or `DoNoiseRequest()`, so custom `/ts2021` Noise RPC paths would require forking Tailscale. Instead, Layer 2 artifacts (`DeviceAttestation`, `MemberDelegation`, `SiteAttestation`, and per-signer `RevocationLog` entries) are fetched and submitted over normal HTTPS on the pen's portal/control endpoint (**`GET`/`POST https://home.<pen>/api/pen-lock/state`** over WireGuard, with a size-capped gate/control fallback when bootstrapping a joining device).
- Every endpoint enforces strict maximum payload sizes and per-node rate limits, rejecting oversize payloads (`400`/`413`) with **zero silent truncation**.
- Because every Layer 2 artifact is self-authenticating canonical CBOR signed by `tka.Authority` keys, the control plane remains an untrusted relay regardless of HTTPS transport.

### Domain separation & exact canonical CBOR signature input (mandatory)
Because Layer 2 uses the same Owner Ed25519 keys trusted in `tka.Authority`, **strict domain separation** prevents cross-protocol signature confusion with `tka` AUMs (`SignAUM` signs a 32-byte BLAKE2s `AUMSigHash`) and `NodeKeySignature` payloads (`SignNKS` signs a 32-byte BLAKE2s `NKSSigHash`):
- Every Layer 2 structure is encoded with **RFC 8949 Section 4.2 deterministic CBOR** (`cbor.CoreDetEncOptions()`, canonical integer map keys — **never raw JSON**), with an explicit integer `version` field (`1`).
- **Exact signing input:** Sign over `domain_prefix || canonical_cbor(map without key 23)`.
- **Exact verification rule:** Verifiers decode the received CBOR map, rebuild the map **excluding key `23` (`sig`)**, re-encode it with RFC 8949 deterministic CBOR, **require byte-for-byte equality** with the received unsigned map encoding (rejecting non-canonical encodings or trailing bytes), and verify Ed25519 over `domain_prefix || reencoded_bytes`.
- Fixed NUL-terminated ASCII domain prefixes (always > 32 bytes total signed message, disjoint from TKA's 32-byte BLAKE2s hashes):
  - `hogman-pen-lock/attest/v1\x00` — `DeviceAttestation`
  - `hogman-pen-lock/delegate/v1\x00` — `MemberDelegation`
  - `hogman-pen-lock/revlog/v1\x00` — `RevocationEntry`
  - `hogman-pen-lock/site/v1\x00` — `SiteAttestation`

### `member_id` immutability vs. handle uniqueness (`deploy/control` SQLite contract)
- `member_id` is **strictly monotonic and never reused** (`AUTOINCREMENT` or UUIDv7). All `RevocationLog` member revocations key on `member_id` (never solely on `handle`).
- `handle` is immutable for a given `member_id` and unique among **active** members of a pen. To allow an owner to recover a wrongly kicked member (e.g., after a pre-removal forged kick from a stolen owner key) or re-invite a returning member cleanly under a brand-new `member_id`, migrate `deploy/control/internal/store/store.go`'s `members` table from `UNIQUE (pen_id, handle)` across all rows to a partial unique index `UNIQUE (pen_id, handle) WHERE status != 'removed'`. Old `DeviceAttestation`s and `MemberDelegation`s bound to the retired `member_id` stay permanently revoked and can never replay against the new `member_id`.

### `tka_head` ancestry & AUM compaction resilience
Upstream `ipnlocal/tailnet-lock.go` runs `authority.Compact(storage, tka.CompactionDefaults)` on every TKA sync, and `LocalClient.TailnetLockLog(maxEntries)` only returns a bounded tail. Relying solely on `TailnetLockLog` would break valid unexpired attestations after compaction. Instead:
1. Clients read the on-disk TKA Chonk (`tka.ChonkDir("<dir>/tka-profiles/<profileID>")`) **and** maintain a local append-only verified-ancestor hash set (`verified_aum_ancestors`, persisted `0600`) updated on every verified TKA head advance, so local compaction never invalidates already-verified historical heads within the active attestation window.
2. `deploy/control` retains uncompacted AUMs for at least `2 × max_attestation_ttl` (60 days) so newly joined hosts can verify every unexpired attestation during bootstrap.
3. Background `autoResign` always stamps the current verified `tka.Authority.Head()` so refreshed attestations roll forward past older checkpoints.

### Schemas (`v1`, deterministic CBOR)

#### 1. `DeviceAttestation` (direct owner-signed OR 2-hop member-delegated)
| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical lowercase pen zone (prevents cross-pen replay) |
| `3` | `node_pubkey` | `[]byte` | Exact 32-byte WireGuard `key.NodePublic` |
| `4` | `member_id` | `string`/`int64` | Strictly monotonic, never-reused registrar member ID (`AUTOINCREMENT` or UUIDv7) |
| `5` | `handle` | `string` | Normalized member handle (immutable per `member_id`; unique among active members) |
| `6` | `kind` | `string` | Strictly `"personal"` or `"server"` |
| `7` | `role` | `string` (opt) | Present **only** on direct owner-signed attestations (`"member"`, `"admin"`, `"owner"`). **Delegated attestations MUST omit key `7`** — hosts reject any delegated attestation carrying `role` and always treat delegated callers as `"member"`. |
| `8` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` — verifier requires `tka_head` to be an **ancestor of or equal to** the current verified `tka.Authority` head (via Chonk + local `verified_aum_ancestors`; never strict equality, which would break all attestations on every new AUM). |
| `9` | `issued_at` | `int64` | Unix seconds |
| `10` | `expires_at` | `int64` | Unix seconds; bounded TTL: **30 days** for both `"personal"` and `"server"` devices (immediate revocation via `RevocationLog`). |
| `11` | `signer_key_id` | `[]byte` | `tkatype.KeyID` (direct owner sig) or `member_pubkey` (2-hop delegation) |
| `12` | `delegation` | `[]byte` (opt) | Raw canonical CBOR `MemberDelegation` when signed by a member's delegated key |
| `23` | `sig` | `[]byte` | 64-byte Ed25519 signature over `hogman-pen-lock/attest/v1\x00 || canonical_cbor(keys 1..12)` |

#### 2. `MemberDelegation` (strictly scoped 2-hop delegation for regular members)
| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical pen zone |
| `3` | `member_id` | `string`/`int64` | Immutable, never-reused member ID |
| `4` | `handle` | `string` | Member handle |
| `5` | `member_pubkey` | `[]byte` | 32-byte Ed25519 public key (matches Layer 1 `SigCredential.WrappingPubkey`) |
| `6` | `allowed_kinds` | `[]string` | Subset of `["personal", "server"]` — **never** `"owner"` or `"admin"` |
| `7` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` (must be ancestor of or equal to current verified head) |
| `8` | `issued_at` | `int64` | Unix seconds |
| `9` | `expires_at` | `int64` | Bounded expiry: **30 days** (auto-refreshed by any online owner client) |
| `10` | `signer_key_id` | `[]byte` | Active Owner `tkatype.KeyID` in `tka.Authority` |
| `23` | `sig` | `[]byte` | 64-byte Ed25519 signature over `hogman-pen-lock/delegate/v1\x00 || canonical_cbor(keys 1..10)` |

#### 3. Standalone Per-Signer `RevocationLog` (CRDT Union — Zero `tka` Fork, Zero Multi-Owner Fork Deadlock)
Upstream `tka.AUM` supports only `AddKey`, `RemoveKey`, `UpdateKey`, `NoOp`, and `Checkpoint` — it cannot carry custom revocation hashes without forking `tka`. A single global linear `(seq, prev_hash)` log also deadlocks if two co-owners kick different members concurrently or offline.

Instead, each Owner `tka` signing key maintains its own hash-chained, monotonically sequence-numbered **`RevocationEntry`** stream, and each host computes the **UNION** of (a) valid `RevocationEntry` items signed by **currently active** keys in `tka.Authority` and (b) revocations the host **already verified and persisted locally while the signer was active** (a monotonic grow-only CRDT set):

| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical pen zone |
| `3` | `signer_key_id` | `[]byte` | Active Owner `tkatype.KeyID` in `tka.Authority` at the time the host verifies the entry |
| `4` | `seq` | `uint64` | Strictly monotonic per `signer_key_id` (`1, 2, 3...`) |
| `5` | `prev_hash` | `[]byte` | SHA-256 of previous entry for this `signer_key_id` (32 zero bytes for `seq == 1`) |
| `6` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` at issuance (must be at or after the key's latest `AddKey` AUM and an ancestor of or equal to current head) |
| `7` | `issued_at` | `int64` | Unix seconds |
| `8` | `revocations` | `[]RevocationTarget` | List of `{target_type: "member"|"member_pubkey"|"node_pubkey", target_id, min_issued_at}` |
| `23` | `sig` | `[]byte` | 64-byte Ed25519 signature over `hogman-pen-lock/revlog/v1\x00 || canonical_cbor(keys 1..8)` |

**Revocation, key-removal, & demotion rules:**
- **Local-first retention + active-key-only admission + `RemoveKey` carry-forward (closes BOTH backdated-`tka_head` forgery AND server-withheld un-revocation):**
  - **Why historical removed keys are NOT accepted for newly seen entries:** Accepting a newly received `RevocationEntry` from a removed key `K` whenever `entry.tka_head` precedes `RemoveKey(K)` is unsafe against a stolen key, because `tka_head` is chosen by the signer — an attacker holding stolen key `K` after `RemoveKey(K)` could keep stamping an old pre-removal `tka_head` hash onto brand-new forged `RevocationEntry` items indefinitely.
  - **Rule 1 — Active-key-only for newly seen entries:** Both granting artifacts (`DeviceAttestation`, `MemberDelegation`, `SiteAttestation`) and any **newly received** `RevocationEntry` strictly require a **currently active** signing key in `tka.Authority`. Once a host has processed `tka.RemoveKey(K)`, it rejects every newly seen `RevocationEntry` signed by `K` — even if stamped with a backdated pre-removal `tka_head`.
  - **Rule 2 — Local-first monotonic retention (never un-revokes on `RemoveKey`):** Whenever a host verifies and accepts a `RevocationEntry` while its signer was active, it persists the accepted revocations permanently on disk (`0600`). Processing `tka.RemoveKey(K_old)` **never** deletes or invalidates revocations that the host previously verified and persisted while `K_old` was active. Therefore, a breached control server delivering `tka.RemoveKey(K_old)` while withholding `K_surv`'s carried-forward entries can **never** cause any host that already saw a kick to re-admit the kicked member.
  - **Rule 3 — Native carry-forward on `RemoveKey(K_old)` (for new or previously offline hosts):** Before emitting `tka.RemoveKey(K_old)`, the surviving Owner's native client reads all active revocations signed by `K_old` from its **locally persisted `RevocationLog`** and queues them for carry-forward alongside the surviving active member roster. Any server-supplied entries claiming to be from `K_old` that the surviving Owner's client has **not** previously verified locally MUST default to **excluded (unchecked, opt-in per entry)** with an explicit warning (*"Not previously seen on this device — if this key was stolen, a breached server may feed forged kicks to trick you into re-signing them as an active Owner"*). The client re-emits confirmed revocations onto the surviving Owner's own `RevocationLog` *before* submitting `tka.RemoveKey(K_old)`.
  - **Honest trade-off & residual bound:**
    - *Pre-removal poisoned kicks fail closed (DoS, not unauthorized access):* If a thief stole `K_old` and pushed a forged kick to a host *before* `tka.RemoveKey(K_old)` reached that host, the host retains that persisted revocation rather than risking un-revocation. Because `RevocationLog` cannot revoke active `tka.Authority` Owner keys, the surviving Owner removes `K_old` via `tka.RemoveKey` and recovers any wrongly kicked regular member by re-inviting them under a fresh monotonic `member_id` (or issuing a fresh attestation if only a `min_issued_at > 0` demotion entry was forged). Prefer fail-closed DoS over unauthorized re-admission.
    - *Offline/new-host residual:* Only a brand-new or previously offline host that **never** received `K_old`'s original `RevocationEntry` before `tka.RemoveKey(K_old)` relies on `K_surv`'s carried-forward entry (and if a breached server withholds `K_surv`'s carry-forward entry from that host, access remains bounded by the `30d` TTL). Every host that previously accepted the kick never re-admits that member regardless of server withholding.
- **Layer 1 / Layer 2 authority separation:** `RevocationLog` targets regular members, admins, delegations, personal devices, and servers — it **cannot** revoke an active `tka.Authority` signing key (Owner key removal happens strictly via Layer 1 `tka.RemoveKey`). Clients must always generate a fresh Ed25519 keypair rather than re-adding a removed `tkatype.KeyID`; if a key is ever re-added via a later `AddKey` AUM, newly seen `RevocationEntry` items must have `entry.tka_head` at or after that key's latest `AddKey` AUM so pre-removal entries cannot re-activate.
- **Clients persist `max_seq[signer_key_id]`, `last_hash[signer_key_id]`, and accepted revocations on disk (`0600`)** for each observed `tka` key, rejecting rollback (`seq < max_seq`) or conflicting forks from the same `signer_key_id`.
- **Member kick / suspend:** Emits a `RevocationEntry` targeting `member_id` (and `member_pubkey` if delegated). Never a control-DB-only delete.
- **Role demotion (Owner/Admin → Member):** Emits a `RevocationEntry` targeting `member_id` with `min_issued_at = now` and re-issues a fresh attestation carrying the new role so old admin/owner attestations cannot be replayed.
- **Owner device kick (CRITICAL distinction):** Kicking a lost/stolen **Owner signing device** MUST run the native `RemoveKey` carry-forward flow (with unseen server-only entries defaulting to excluded), emit `tka.RemoveKey` (immediately preventing any host that has processed `RemoveKey` from accepting newly seen granting artifacts or `RevocationEntry` items from that key, even with backdated `tka_head`), and emit a `RevocationEntry` under the surviving Owner key for the removed device's `node_pubkey`.

#### 4. `SiteAttestation` (Closing DNS + ACME DNS-01 Phishing — Zero Signing Keys on Headless Servers)
Binds a shared hostname (`app.<pen>`) to the specific `node_pubkey` authorized to serve it (whether hosted on a headless `tag:server` machine or shared directly from a member's laptop).

**Who signs `SiteAttestation` (explicit design choice — zero signing keys on `tag:server`):**
- **Headless `tag:server` hosts NEVER hold `member_priv`, an owner `tka` key, or a wildcard site-signing delegation.** Compromising a headless app server therefore cannot mint `personal` devices, cannot mint `server` devices, and cannot forge a `SiteAttestation` for any hostname.
- **Native-client signing flow:**
  - When sharing from a **local laptop** (`hogman ui` on `127.0.0.1`, where the hosting device has `DeviceAttestation.kind == "personal"`), the local native client signs `SiteAttestation` immediately in the same click.
  - When clicking **Share** on a **headless server** (`DeviceAttestation.kind == "server"`) on a Pen Lock-enabled pen, the server creates the share in `pending_site_attestation` state and prompts a 1-click confirmation in the owning member's **native client** (laptop/phone), which signs `SiteAttestation(fqdn -> server_node_pubkey)` directly using their Owner `tka` key (for owners) or their `member_pubkey` + `MemberDelegation` (for regular members — zero waiting on an owner).
  - *(Trade-off documented explicitly: on Pen Lock pens, adding a brand-new hostname on a headless server requires a 1-click native confirmation rather than pure browser-only auto-signing, in exchange for keeping zero signing keys on headless servers.)*

| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical pen zone |
| `3` | `fqdn` | `string` | Canonical lowercase hostname (e.g., `homeassistant.example.pens.hogman.network`; excludes reserved names) |
| `4` | `node_pubkey` | `[]byte` | Exact 32-byte WireGuard `key.NodePublic` of the hosting device (`"server"` or `"personal"`) |
| `5` | `member_id` | `string`/`int64` | Owning member ID of the hosting device |
| `6` | `tka_head` | `[]byte` | Ancestor-or-equal `tka.AUMHash` |
| `7` | `issued_at` | `int64` | Unix seconds |
| `8` | `expires_at` | `int64` | Bounded TTL (**30 days**, auto-refreshed by owning member/owner native clients) |
| `9` | `signer_key_id` | `[]byte` | Active Owner `tkatype.KeyID` or the owning member's valid `member_pubkey` (with `delegation` in key `10`) |
| `10` | `delegation` | `[]byte` (opt) | Parent `MemberDelegation` when signed by a regular member for their own device |
| `23` | `sig` | `[]byte` | 64-byte Ed25519 signature over `hogman-pen-lock/site/v1\x00 || canonical_cbor(keys 1..10)` |

- **Uniform caller enforcement (DNS / dial boundary + HTTP proxy defense-in-depth):**
  - Enforcing `SiteAttestation` only in the desktop HTTP proxy would leave mobile (`NEPacketTunnelProvider` / `VpnService` via `SplitDNSStub`) and non-proxy TCP/CLI clients unprotected.
  - Therefore, `core/join` enforces `SiteAttestation` at the **local DNS / dial boundary** on both desktop and mobile (refusing to resolve or dial `<fqdn>` unless the target WireGuard peer passes verification), with the desktop HTTP proxy checking the same invariant before forwarding any HTTP bytes:
    1. The WireGuard peer IP returned for `<fqdn>` belongs to a `node_pubkey` carrying both a valid, non-revoked, non-expired `DeviceAttestation` (`kind == "server"` or `kind == "personal"`) and a valid, non-revoked, non-expired `SiteAttestation` for that exact `fqdn`, with `SiteAttestation.member_id == DeviceAttestation.member_id` and `SiteAttestation.node_pubkey == peer.NodePublic`.
    2. If the client has previously verified a `SiteAttestation` binding `fqdn` to `member_id_A`, it refuses a conflicting `SiteAttestation` for `fqdn` from a different `member_id_B` unless `member_id_A`'s binding was revoked in `RevocationLog` (with Owner-signed attestations taking precedence over Member-signed ones). If a breached control plane redirects `homeassistant.<pen>` DNS to another signed peer with a forged DNS-01 cert, the caller refuses to connect before sending a single byte.

### TTLs, Background Auto-Refresh & Liveness
- **Uniform bounded TTL:** **30 days** for personal devices, unattended servers, `MemberDelegation`s, and `SiteAttestation`s. Immediate kicks and role demotions propagate via `RevocationLog`; the 30-day TTL is the hard upper bound on a control-plane freeze/withholding attack while avoiding locking out a solo owner on a two-week trip before mobile becomes a full signing device.
- **Silent multi-owner background auto-re-sign:** Whenever **any** online Owner native client is active, it silently re-signs approaching-expiry attestations (e.g., when < 50% TTL remains) — stamping the current verified `tka.Authority.Head()` — under **two strict guards**:
  1. **Local revocation check only:** The owner client checks every candidate tuple strictly against its **own locally persisted `RevocationLog`** (never the server's view), so a breached server cannot hide a kick and trick the owner into re-signing a kicked member.
  2. **Pre-existing valid tuple only:** The owner client only auto-re-signs tuples that **already** carry a valid, non-revoked Layer 2 attestation signed by **any active `tka.Authority` key** (never auto-signing unknown, modified, or escalated tuples — while allowing Owner Device B / a co-owner to refresh tuples originally signed by Owner Device A so traveling with one device never deadlocks the pen).
- **Advance warning & offline liveness:** Hosts surface a **"Pen Lock renewal due"** banner **7 days before expiry**. If *every* owner device remains completely offline past the 30-day TTL, expired devices fail closed until any owner comes online.

### Fail-Closed Host Verification (`core/join` `PeerResolver`)
On every request arriving at a share host or machine console on a locked pen:
1. **Clock & lock-state check:**
   - Because `tka.AUM` carries no timestamp field, hosts detect unsynced clocks (e.g., an RTC-less Raspberry Pi booting before NTP sync) using a persisted local monotonic clock watermark (`last_seen_verified_unix`, updated whenever the host verifies a valid signed Layer 2 artifact) plus incoming `issued_at`: if `now < last_seen_verified_unix - 5m` or `now < issued_at - 5m`, fail closed and surface **`"clock unsynced"`** explicitly (not a generic `403`).
   - If `tka.Authority` or `RevocationLog` is unknown, unsynced, or rejected due to rollback → **fail closed (`503`/`403`)**. Never fall back to trusting unverified `WhoIs`.
2. **Fetch peer key:** Obtain caller's `who.Node.Key` (`key.NodePublic`) from `tsnet.WhoIs(remoteAddr)`.
3. **Verify Layer 2 `DeviceAttestation`:**
   - Rebuild unsigned canonical CBOR map (without key `23`), verify byte equality, check `version == 1`, exact `pen_zone`, exact `node_pubkey == who.Node.Key`, and `tka_head` is an ancestor of or equal to `tka.Authority.Head()` (checked against the on-disk Chonk + persisted `verified_aum_ancestors`).
   - Verify `issued_at - 5m <= now < expires_at`.
   - If direct: verify `signer_key_id` is currently active in `tka.Authority` and verify `sig` with prefix `hogman-pen-lock/attest/v1\x00`.
   - If delegated: **reject immediately if key `7` (`role`) is present**; verify parent `MemberDelegation` (`hogman-pen-lock/delegate/v1\x00`) against an active `tka.Authority` key, verify non-expired, verify `tka_head` ancestry, verify `pen_zone`, `member_id`, and `handle` match identically, verify `kind` ∈ `delegation.allowed_kinds`, then verify `attestation.sig` against `delegation.member_pubkey`; treat effective role strictly as `"member"`.
   - Check the **UNION** of (a) all valid `RevocationLog` entries signed by **currently active `tka.Authority` keys** (requiring newly seen `entry.tka_head` at or after the signer key's latest `AddKey` AUM and ancestor-or-equal to current head) and (b) all revocations **previously verified and persisted locally while their signer was active** (never dropped on `RemoveKey`): reject if `member_id`, `member_pubkey`, or `node_pubkey` is revoked (with `revocation.min_issued_at == 0 || attestation.issued_at < revocation.min_issued_at`). `RevocationLog` never revokes active `tka.Authority` signing keys (Layer 1 `tka.RemoveKey` governs Owner key removal).
4. **Cross-check against `WhoIs`:**
   - If `kind == "personal"`: `who.Node.Tags` must be empty and `WhoIs` handle must match attested `handle` (`PeerResolver` emits the attested identity and fails closed on any discrepancy).
   - If `kind == "server"`: caller is treated strictly as `tag:server` (never receives `X-Hogman-Handle`, never allowed into machine console).
   - Any failure at any step → **fail closed `403`**.

---

## 5. Rollout, Minimum Versions, Freeze Detection & Native Signing UX

1. **Minimum client version & fail-closed hosts:** Because netmap filtering and Layer 2 verification execute on the client, the weakest host sets the pen's security bar. Locked pens enforce a minimum client version on the control plane, and hosts refuse to serve whenever Pen Lock state is unknown or unsynced.
2. **Rollback & freeze detection:** Every client persists its highest verified `tka` AUM head, `verified_aum_ancestors`, `last_seen_verified_unix`, and per-signer `max_seq`/`last_hash` on disk (`0600`). Clients refuse any lower or forked state from the control plane and display a **"Pen Lock state stale"** warning if no fresh signed head or peer sync is seen for N hours (e.g., 24h), plus **"Pen Lock renewal due"** 7 days before attestation expiry.
3. **Native-only signing boundary:** Because a breached cloud server controls `home.<pen>` HTML/JS, **no lock-sensitive action** (init, disable, approve, invite-sign, kick/revoke, delegate, `RemoveKey`) may execute from portal JS alone. All signing prompts render inside the signed local binary (`hogman ui` on `127.0.0.1`, CLI, or mobile app) showing the exact target handle, device name, and kind.
4. **Interim v1 bridge (before Pen Lock lands):** As documented in [`docs/connect-a-machine.md`](../connect-a-machine.md), `Connect a machine` ships first with **out-of-band WireGuard `--allow-node` pinning** (~30 lines of Go, zero WebAuthn plumbing, zero remote cookies), then swaps the pin for Layer 2 attestation verification when Pen Lock lands.

---

## 6. Deviations from Upstream Tailscale Tailnet Lock

| Area | Upstream Tailscale Tailnet Lock | Hogman Pen Lock | Reason |
|---|---|---|---|
| **Branding & UX** | "Tailnet Lock", CLI-heavy, opt-in Enterprise feature | **Pen Lock**, integrated native UX across all Hogman control-engine tiers (no Tailscale trademarks; BSD-3 notices retained) | Fits Hogman's existing no-account-recovery model |
| **`WhoIs` / identity binding** | Signs `NodeKey` only; control plane still asserts `UserProfile` / `Tags` | Adds **Layer 2** domain-separated canonical CBOR `DeviceAttestation` binding `(pen_zone, node_pubkey, member_id, handle, kind[, role])` | Closes `WhoIs` relabeling by a compromised control plane |
| **Hostname / DNS-01 anti-phishing** | DNS and HTTPS certs are trusted from control plane | Adds signed **`SiteAttestation` (`fqdn → node_pubkey`)** enforced at the local DNS/dial boundary (desktop + mobile) and local HTTP proxy | Stops a breached control plane from redirecting `app.<pen>` DNS + DNS-01 cert to another signed peer across both desktop and mobile |
| **Regular member self-service** | All `tka.Key` entries have `Votes > 0` (authority voters) | Ties Layer 1 `SigCredential` (`WrappingPubkey`, zero votes) to strictly scoped Layer 2 `MemberDelegation` (`allowed_kinds=[personal,server]`, omits `role`) | Lets Members add their own phones/servers immediately without waiting on an owner or gaining pen-authority votes |
| **Kick / demotion / revocation** | No per-node revocation; authority key rotation only | Adds standalone local-first per-signer CRDT **`RevocationLog`** (active-key-only for newly seen entries, monotonic local retention on `RemoveKey`) + uniform `30d` TTL + guarded multi-owner background auto-refresh; Owner device kick mandates native carry-forward (unseen server entries excluded by default) + `tka.RemoveKey` | Stops replayed/kicked nodes, demoted admins, server-withheld `RemoveKey` un-revocation, and post-`RemoveKey` backdated-`tka_head` forgery at Layer 2 with zero `tka` fork and zero multi-owner fork deadlocks |
| **Genesis tamper guard** | Trusts initial server lock state on join | First-owner join (`#o=`) fails closed if server reports any pre-existing AUM chain | Stops a pre-breached server from pre-initializing lock under an attacker key |
| **Signing UI boundary** | CLI (`tailscale lock`) | Native local binary (`hogman ui` / CLI / mobile app) with explicit human confirmation — never portal JS | Portal HTML/JS is served by the untrusted control plane |
| **Control plane** | Tailscale SaaS control plane | Unified Hogman control engine (`deploy/control`, all tiers) serving `/machine/tka/*` + `nodecap.TailnetLock` + HTTPS `/api/pen-lock/state` | Single hosted control plane with zero `tsnet`/`tka` fork |

---

## 7. Red-Team Verification & Acceptance Test Matrix

Before Pen Lock ships to any tier, automated `-race` unit and adversarial-control-server integration tests must pass for every case below:

1. **Rogue peer injection (L1):** Simulated malicious control server injects an unsigned `NodePublic` into the netmap → `tsnet`/`ipnlocal` drops the peer (`FilteredPeers`) before any traffic reaches a share handler.
2. **Kicked node replayed at L1 → blocked at L2:** Malicious control server replays a kicked member's previously signed `NodeKeySignature` → admitted by L1 WireGuard, **rejected `403` by L2 `PeerResolver` (`RevocationLog`)**.
3. **Genesis pre-initialization attack:** Malicious control server pre-initializes `tka.Authority` with an attacker key before first-owner join (`#o=`) → owner client refuses to join and surfaces tamper alert.
4. **`WhoIs` relabeling (member → owner):** Malicious control server relabels a legitimately signed member's `NodePublic` with the owner's `handle` and `member_id` → Layer 2 `PeerResolver` rejects with `403`.
5. **`WhoIs` relabeling (`tag:server` → `personal`):** Malicious control server strips `tag:server` from a signed server node and attaches an owner handle → Layer 2 `kind == "server"` mismatch rejects with `403`.
6. **DNS + DNS-01 phishing, laptop shares & zero signing keys on headless servers:**
   - Malicious control server points `homeassistant.<pen>` DNS to a different legitimately signed peer (`peer-box`) with a valid Let's Encrypt cert → caller's DNS/dial boundary (both desktop and mobile) and HTTP proxy detect missing/mismatched `SiteAttestation` and refuse connection before sending bytes.
   - Sharing from a laptop (`DeviceAttestation.kind == "personal"`) with a valid `SiteAttestation` succeeds across both desktop and mobile callers.
   - Headless `tag:server` host stores zero signing keys (`member_priv` / owner `tka` key absent from disk) and cannot self-mint a `SiteAttestation` or `DeviceAttestation`.
7. **Cross-protocol signature confusion:** Passing a valid `tka` signature, `MemberDelegation`, `SiteAttestation`, or `RevocationEntry` bytes into `DeviceAttestation` verification (or omitting the exact domain prefix) → rejected.
8. **Non-canonical CBOR:** Non-deterministic CBOR key ordering, non-minimal integers, or trailing bytes → rejected by byte-equality re-encoding check.
9. **Delegated role escalation, admin demotion replay & 0-device re-link (I-111):**
   - Delegated attestation carrying `role: "admin"` or `role: "owner"` → rejected.
   - Demoted admin replaying a pre-demotion `role: "admin"` attestation after `RevocationEntry(min_issued_at)` → rejected `403`.
   - Member's `member_pubkey` attempting to sign for a different `member_id`, `handle`, or `pen_zone` → rejected.
   - 0-device member re-link revokes the lost `member_pubkey` + `node_pubkey` while authorizing the fresh `member_pubkey_new` cleanly.
10. **Multi-owner concurrent kicks, local-first retention, `RemoveKey` carry-forward & rollback:**
    - Two co-owners concurrently emit `RevocationEntry` items for different members → every host computes the union with zero fork deadlock; server attempting rollback (`seq < max_seq[signer_key_id]`) or conflicting same-signer hash is rejected.
    - **Server-withheld carry-forward cannot un-revoke already-synced hosts:** Owner key A kicks member M and Host H verifies/persists that entry while key A is active; surviving Owner key B runs `RemoveKey(A)`; a breached server delivers `tka.RemoveKey(A)` to Host H while **withholding** B's carried-forward entry → Host H retains its locally persisted revocation and **still rejects M (`403`)**.
    - **Carry-forward covers brand-new / offline hosts, with unseen server-only entries excluded by default:** A fresh Host H2 that never saw key A's original kick rejects key A's post-removal entry and enforces B's carried-forward entry; during B's `RemoveKey(A)` prompt, any unseen server-supplied entry claiming to be from key A defaults to **excluded (opt-in per entry)**.
    - **Zero post-removal forgery (including backdated `tka_head`):** After a host processes `tka.RemoveKey(A)`, attacker holding stolen key A attempts to inject a newly seen `RevocationEntry` stamping an **old pre-removal `tka_head`** → rejected because key A is no longer active in `tka.Authority`.
    - **Wrongly kicked member recovery:** Re-inviting a revoked handle under a fresh monotonic `member_id` (partial unique index on active members) succeeds while old attestations bound to the retired `member_id` stay rejected `403`.
11. **Auto-re-sign safety, AUM compaction resilience & stolen owner key:**
    - Breached server hides a local kick and requests auto-re-sign → owner client checks local `RevocationLog` and refuses to re-sign.
    - Owner Device B (co-owner/phone) refreshes a valid non-revoked attestation originally signed by Owner Device A → succeeds and stamps the current `tka.Authority.Head()`.
    - Local `tka.Authority.Compact()` does not break verification of unexpired attestations whose `tka_head` is recorded in `verified_aum_ancestors`.
    - Stolen owner device removed via `tka.RemoveKey` attempts to sign a newly seen `RevocationEntry` (with current or backdated `tka_head`), `DeviceAttestation`, `MemberDelegation`, or `SiteAttestation` → rejected because `signer_key_id` is no longer active in `tka.Authority`; `RevocationEntry` targeting an active `tka.Authority` key cannot bypass `tka.RemoveKey`.
12. **Clock unsynced & unknown lock state:** RTC-less Pi with pre-NTP clock (`now < last_seen_verified_unix - 5m` or `now < issued_at - 5m`) fails closed with explicit `"clock unsynced"` error (not generic `403`); host with unsynced lock state on a locked pen refuses to serve (`503`/`403`).
13. **Untrusted `/machine/tka/*` & `/api/pen-lock/state` caps + disablement secret isolation:** Oversize AUM chain or state payload → rejected cleanly (`400`/`413`) with zero truncation; per-node rate limits enforced; automated test asserts control state and server logs contain only the disablement hash, never the raw disablement secret.

---

## 8. Formal Verification Strategy (Quint + Pure Go Conformance & Fuzzing)

Pen Lock's Layer 2 rules sit at the intersection of cryptographic identity, multi-owner concurrency, and a Byzantine control plane — exactly where manual review misses multi-step interleaving bugs (such as both the backdated-`tka_head` forgery flaw and the server-withheld carry-forward un-revocation attack tightened in Section 4). We use a compact **Quint** protocol model paired with a zero-I/O pure Go verification kernel (`penlock/verify`) driven by conformance traces and Go fuzzing, rather than maintaining a second pinned proof-assistant toolchain (Lean 4) and parallel oracle binary.

### 1. Quint protocol model (`formal/penlock/penlock.qnt` — before Go Phase 4)
Model the distributed protocol in **Quint** with an explicit **Byzantine control-plane adversary** (able to selectively withhold, reorder, or replay AUMs, `RevocationLog` entries, `MemberDelegation`s, and `SiteAttestation`s, plus collude with a stolen key or non-owner member) and exhaustively check bounded traces for unexpected attack interleavings:

| Model Target | Interleavings & Adversary Moves to Check | Safety Invariants |
|---|---|---|
| **AUM + `RevocationLog` + `RemoveKey` + `autoResign`** | Two co-owners, a kicked/demoted member, a stolen-then-removed owner key, **per-host adversary move: deliver `RemoveKey(K_old)` while withholding `K_surv`'s carry-forward entries**, control plane hiding Owner A's kick from Owner B while Owner B's `autoResign` runs, key re-add across epochs, re-inviting a handle under a fresh `member_id`, and skewed peer clocks. | **A host never re-admits a member whose revocation it previously accepted and persisted**; post-`RemoveKey` stolen key causes zero newly accepted revocations or grants on any host that has processed `RemoveKey` (even with backdated `tka_head`); carried-forward kicks are never resurrected by a co-owner's `autoResign`; demoted admin cannot replay old `role:"admin"` after `min_issued_at`; same-signer fork/rollback is rejected. |
| **`SiteAttestation` transfer & sticky conflict** | Owner revokes Member A and reassigns `fqdn` to Member B while offline/partitioned clients retain cached A bindings and a breached server redirects DNS + DNS-01 to a third signed peer (server or personal). | DNS + DNS-01 hijack to an unattested peer is always blocked at the DNS/dial boundary before bytes are sent; legitimate post-revocation handoff converges cleanly once the client observes the revocation and new attestation. |
| **Genesis anti-hijack & lock-state sync** | First-owner join (`#o=`) racing against a pre-breached control plane serving synthetic or partial AUM chains; hosts booting with unsynced clocks or empty lock state. | First-owner join fails closed on any non-empty pre-existing AUM chain; unsynced hosts never fall back to unverified `WhoIs`. |

### 2. Pure Go verification kernel + Quint trace conformance & fuzzing in CI
Keep the Layer 2 decision logic isolated in a small, pure, zero-I/O Go package (`core/join/internal/penlock/verify`, ~300 LOC) with explicit inputs `(authorityKeys, verifiedAncestors, localRevocations, now, watermark, artifact)` and deterministic verdicts:
- **Quint trace conformance tests:** Export adversarial Quint execution traces (covering every invariant above) as JSON fixtures checked into `core/join/internal/penlock/verify/testdata/` and replay them directly against the production Go verifier in `go test -race` so the Go code cannot drift from the model.
- **Property & fuzz testing (`go test -fuzz`):** Fuzz the RFC 8949 canonical CBOR decoder (`fxamacker/cbor` Core Deterministic Encoding), domain-prefix checking, `RevocationLog` CRDT union/fork/rollback rules, `MemberDelegation` privilege ceiling, `SiteAttestation` sticky conflicts, and `autoResign` guards alongside the nightly fuzz suite.

### 3. What we deliberately do NOT formally verify
- **No parallel Lean 4 / `penlock-oracle` mirror:** Maintaining a pinned Lean 4 toolchain, a second implementation of a ~300-line verifier, and SBOM exclusion plumbing in CI carries high ongoing maintenance for little bug-finding gain over Quint + trace replay + Go fuzzing.
- **No tautological single-branch proofs:** Every Quint invariant and conformance test must cover a cross-component or adversarial-composition property (avoiding trivial restatements of an `if` branch or raw signature unforgeability).
- **No full-stack verification of transport/storage:** Networking, `tsnet`, SQLite persistence, `/machine/tka/*` Noise transport, HTTPS `/api/pen-lock/state`, and upstream `tailscale.com/tka` internals stay covered by native Go `-race` tests, Go fuzzing, and the adversarial control-server integration harness in Section 7.
