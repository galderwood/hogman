# Spec: Pen Lock (2-Layer Cryptographic Peer & Identity Verification)

**Status:** Spec Ready for Implementation (Hardened After `tsnet` / `tka` Spike & 4-Angle Red Team)  
**Scope:** Control-plane zero-trust across the unified Hogman control engine (`deploy/control`) and `core/join` (desktop + mobile).  
**Companion Design Doc:** [Connect a Machine & Management Console](../connect-a-machine.md).  
**Dependency:** Unified Hogman control engine (`deploy/control`, all tiers) and `tailscale.com/tka` (`v1.106.3`).

---

## 1. Problem & Threat Model

In any centrally coordinated WireGuard mesh (Hogman, Tailscale, Headscale), the **data plane** is end-to-end encrypted — the coordination server cannot decrypt traffic between devices — **but the control plane distributes the peer list, DNS/ACME DNS-01 records, and `WhoIs` identity map**.

If a pen's control server is compromised (or a control-plane operator acts maliciously), it can mount three attacks without breaking WireGuard encryption:
1. **Rogue peer injection:** Add an attacker-controlled WireGuard public key to the pen's netmap so the attacker can reach any shared site without its own login (e.g., cameras, media servers, static folders).
2. **`WhoIs` identity relabeling:** Take an *already legitimate* WireGuard key (a colluding member's laptop, a compromised `tag:server` node, or the shared `core` `100.64.0.1` node) and edit its netmap `UserProfile`, `Tags`, or `Addresses` to impersonate the pen owner — bypassing `--identity-headers` and any owner-gated endpoint.
3. **DNS + ACME DNS-01 phishing across signed peers:** Because the control plane controls DNS and `POST /api/acme/txt` (DNS-01), it can mint a browser-trusted Let's Encrypt certificate for `appA.<pen>` and point `appA.<pen>`'s DNS record to another legitimately signed peer (a colluding member's server or compromised `tag:server` node) to phish user credentials.

### Adversary Model
- **Adversary:** Full root compromise of the control plane / registrar (able to read and tamper with control state, edit netmaps / `PacketFilters` / `Addresses` / `AllowedIPs`, manipulate DNS and ACME DNS-01 records, replay old messages, withhold updates, dial peers from the shared `core` `100.64.0.1` WireGuard key, and modify HTML/JS served by `https://home.<pen>/` and `*.gate.*`), optionally colluding with a non-owner member, a kicked member, or a compromised `tag:server` host.
- **Trusted base:** The owner's uncompromised signing device(s) running the installed native `hogman` binary/app, plus the receiving host's OS/binary integrity.
- **First-install installer trust model (`curl | sh` TOFU boundary):** First-time installation via `curl -fsS https://hogman.network/start | sh` places the installer script outside the pen's lock — a compromised static site/CDN compromises new first-time installs. To minimize that surface:
  1. The installer script is served with strict HSTS from static distribution infrastructure **separate from `hogman-control`**.
  2. The script embeds our pinned offline **`releasesig` public key** and verifies BOTH the downloaded binary's cryptographic `releasesig` signature AND SHA-256 checksum **before** installing or executing anything (failing closed on mismatch).
  3. Documentation provides a **"download, inspect/verify, then run"** alternative alongside the one-liner.
  4. Once `hogman` is installed, self-updates verify offline `releasesig` signatures (never trusting `hogman-control`), and Pen Lock protects every subsequent pen join, invite secret, and mesh session.

### What Pen Lock Guarantees vs. Explicit Non-Goals

| Guarantee | Covered by Pen Lock? | Details |
|---|---|---|
| **First-time `curl \| sh` binary install** | **No (TOFU residual)** | First-time installation trusts the separate HSTS-protected static site/CDN once (mitigated by pinned `releasesig` verification inside the script and a download-verify-run option). Already-installed binaries verify offline `releasesig` signatures independently of `hogman-control`. |
| **Prevent rogue WireGuard peer injection** | **Yes (Layer 1)** | Unsigned `NodePublic` keys are dropped by `tsnet`/`ipnlocal` before WireGuard handshake/decryption; local lock-pin closes upstream `ipnlocal` fail-open paths (`b.tka == nil`). |
| **Prevent `WhoIs` / `--identity-headers` relabeling** | **Yes (Layer 2)** | `PeerResolver` runs **unconditionally on ALL share handlers** (folders, HTTP, Unix sockets — not just `--identity-headers`), enforces unique `/32` `TailscaleIPs == AllowedIPs` + pre-TLS `NodePublic` pinning, and verifies a domain-separated canonical CBOR `DeviceAttestation` binding `(pen_zone, tka_state_id, node_pubkey, member_id, handle, kind[, role])` against trusted `tka.Authority` keys. |
| **Prevent DNS + DNS-01 phishing to another signed peer** | **Yes (Layer 2 `SiteAttestation`)** | Member-delegated `SiteAttestation`s are namespace-scoped to `<app>.<handle>.<pen>` while top-level `<app>.<pen>` requires a direct Owner signature. Callers enforce `SiteAttestation` on live `NodePublic` **and** TLS `ClientHello` SNI on both desktop (`CONNECT` peek) and mobile (`tstun` outbound filter + clamped DNS TTL). |
| **Prevent silent server-triggered signing or invite theft via web JS** | **Yes (Native UX & Non-URL Tokens)** | Lock-sensitive actions require confirmation in the signed local binary/app with out-of-band SAS verification; locked-pen invites are never `https://*.gate.*/join#...` browser links, and seed-bearing tokens are never placed in CLI `argv` or custom-scheme URLs (TTY/stdin, local `hogman ui`, or in-app QR/paste only). |
| **Per-node revocation at Layer 1 WireGuard** | **No (Layer 2 enforced; no L1 expiry)** | Upstream `tka` has **no per-node revocation**, and Pen Lock disables WireGuard `KeyExpiry` (`KeyExpiry = 0`) so `SigCredential` nodes do not lock out on rotation — meaning a kicked `SigCredential` node has **no Layer 1 time bound** and can still complete raw Layer 1 WireGuard handshakes against a breached server until its certifying owner key rotates, while **Layer 2 (`RevocationLog` + direct WireGuard push + server-peer gossip)** immediately rejects all requests (`403`). |
| **Multi-owner quorum / protection against rogue co-owner** | **No (Upstream `tka` limit)** | Upstream `tka` has no quorum: any active `tka` key can `RemoveKey`, overwrite `DisablementValues` via `AUMCheckpoint`, or escalate `Votes` via `UpdateKey`. Require native confirmation plus immediate alerts to all owners on any effective `State.Keys`, `Votes`, or `DisablementValues` diff. |
| **Availability / DoS resistance** | **No (Non-goal)** | A compromised or offline control plane can still disrupt DNS/DERP/new route discovery (and on iOS, upstream `tkaMaxResponseBodySize = 512 MiB` can OOM-kill the 50 MiB NE if a malicious control server floods `/machine/tka/*`). |
| **Public gate / browser-only portal paths** | **No (Non-goal)** | Public front-door traffic and browser-only HTML served by `home.<pen>` sit outside the WireGuard lock boundary. |
| **Live vs. offline freeze prevention on a breached server** | **Live: direct WG push + server gossip; offline: 180d hygiene TTL** | On Kick, the owner client pushes full signed `RevocationLog` chains directly over end-to-end encrypted WireGuard (by verified netmap IP on a dedicated internal WG-only port) to reachable `tag:server` share hosts. Because `policy.go` blocks `personal ↔ personal`, callers and co-owners rely on pull-gossip from reachable `server` peers — so a pen with **zero online servers** has no live-kick bypass channel for callers if control withholds revlogs. For offline/partitioned hosts (or zero-server pens under control withholding), a uniform **180-day** hygiene TTL (matching Tailscale's key expiry) bounds stale credentials. Clients warn `"Pen Lock state stale"` after 24h. |
| **Cryptographic enforcement of device-count caps** | **No (Server-enforced)** | Device/name quotas remain server-enforced availability controls; never advertised as cryptographic. |

**Rollout & opt-in honesty:** All Hogman tiers run on the unified `hogman-control` engine (`deploy/control`). Pens created before Pen Lock launches remain unlocked until explicitly enabled by an owner. Migrating an existing unlocked pen to locked requires owner-side verification (WireGuard challenge/attestation confirming every live host bootstrapped the exact `genesis_aum_hash`) before treating migration as complete; server-side minimum-client-version checks are convenience hygiene only, never a security boundary against a compromised control plane. During the transitional Phase 0 -> Phase 1 window before client lock-pin enforcement ships, clients compile in dormant upstream `tka` support (required to import `tailscale.com/tka`); a hostile control server could advertise `nodecap.TailnetLock` + an attacker `TKAInfo` to drop peers on unlocked pens, which is DoS-only (already within a hostile control plane's capabilities) and closed once the client lock-pin guard ships in Phase 1.

---

## 2. Architecture Overview

Pen Lock uses two layers sharing one Owner root-of-trust (`tka.Authority`), without forking upstream `tailscale.com/tka` or `tailscale.com/tsnet`:

```mermaid
flowchart TD
    Owner["Owner Native Client (Ed25519 Signing Key)"]
    Control["Hogman Control Engine (Untrusted Relay for AUMs, Attestations, RevLogs)"]
    Host["Receiving Share Host (core/join tag:server)"]
    Caller["Calling Client Desktop Proxy / Mobile TUN (core/join)"]

    Owner -->|"1. Sign AUMs + NodeKeySignatures (Layer 1 /machine/tka/*)"| Control
    Owner -->|"2. Sign CBOR Attestations + Delegations + RevLogs (Layer 2)"| Control
    Owner -.->|"3. Direct WG push/gossip of RevocationLog chains (netmap IP, WG-only port)"| Host
    Caller -.->|"4. Pull RevocationLog gossip from reachable servers"| Host
    Control -->|"Netmap + /machine/tka/* (Noise) + WG-authed /api/pen-lock/state"| Host
    Control -->|"Netmap + /machine/tka/* (Noise) + WG-authed /api/pen-lock/state"| Caller

    subgraph VerifyHost["Fail-Closed Verification on Share Host (ALL Shares)"]
        L1["Layer 1: tsnet/ipnlocal + local lock-pin drops unsigned NodePublic keys"]
        L2["Layer 2: Unique /32 AllowedIPs + pre-TLS NodePublic pin + CBOR DeviceAttestation + RevLog (reject core & server callers)"]
        L1 --> L2
    end

    subgraph VerifyClient["Fail-Closed Verification on Caller (Desktop + Mobile)"]
        Site["DNS + TLS ClientHello SNI verifies live NodePublic holds valid CBOR SiteAttestation (<app>.<handle>.<pen> or owner <app>.<pen>)"]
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
  - Upstream `ipnlocal` owns `Persist.NetworkLockKey` (`key.TLPrivate`), a standard 64-byte `ed25519.PrivateKey` serialized as `"nlpriv:<128 hex>"` via public `MarshalText()`/`UnmarshalText()`. Its `KeyID()`, `Public().Verifier()`, `tka.Key{Kind: tka.Key25519}.ID()`, and `TailnetLockStatus().TrustedKeys[i].Key.Verifier()` are all byte-for-byte identical to the raw 32-byte `ed25519.PublicKey`.
  - **Pattern A (default):** Let `tsnet` / `ipnlocal` generate and persist `Persist.NetworkLockKey` in `ipn.StateStore`. Because `tsnet` sets `controlclient.LocalBackendStartKeyOSNeutral`, `profileManager` writes `ipn.CurrentProfileStateKey` (`"_current-profile"`) across all OSes (with `ipn.ServerModeStartKey` = `"server-mode-start-key"` as fallback only for non-OSNeutral stores). `core/join` MUST read through the **single wrapped `ipn.StateStore` instance** passed to `tsnet.Server.Store` (never opening a second `store.New`, because `FileStore` caches the JSON map in memory) and only after login persists `profile-<id>`. Extract `ed25519.PrivateKey` via `MarshalText()` for Layer 2 CBOR signing, and sign Layer 1 `SigCredential` directly via `tlPriv.SignNKS` (do not use `LocalClient.TailnetLockWrapPreauthKey()`, which generates its own random keypair internally).
  - **Strictly isolated per-pen state directories & owner logout guard:** Every pen uses its own isolated state directory (`tailscaled.state` + `tka-profiles/`) so a malicious control server cannot trigger cross-pen profile switching (`b.tka = nil`). Because `LocalBackend.Logout()` deletes `profile-<id>` and permanently destroys `Persist.NetworkLockKey`, `hogman leave` / logout on an Owner device MUST warn loudly and block destructive logout without explicit confirmation (especially if this device holds the last active `tka` key).
  - *(Note: **Pattern B** — pre-seeding an externally generated `ed25519.PrivateKey` into `ipn.StateStore` before `tsnet.Server.Start()` — is also spike-verified and used internally during the `K_boot` genesis ceremony below and for future Phase 2 OS Keychain custody.)*
- **On-disk TKA Chonk & local lock-pin file (closing upstream `ipnlocal` fail-open):**
  - Both desktop (`tsnet.Server` → `lb.SetVarRoot(s.rootPath)`) and mobile (`ipnlocal.LocalBackend` → `lb.SetVarRoot(dir)`) automatically persist TKA AUM state at `<dir>/tka-profiles/<profileID>`.
  - **Closing upstream `ipnlocal` fail-open (`local.go:2096-2138`, `tailnet-lock.go:194-197`):** Upstream `ipnlocal` swallows `initTKALocked` and `tkaSyncIfNeeded` errors (e.g., HTTP `500` on `/machine/tka/bootstrap` or missing/corrupt `tka-profiles/`), leaving `b.tka == nil` and programming **all unsigned peers into WireGuard**. Therefore, `core/join` MUST persist a separate local **lock-pin file** (`0600` on desktop; AEAD-encrypted inside `EncryptedStateStore` on mobile, AAD-bound to `zone`) storing `{pen_zone, locked: true, genesis_aum_hash, state_id1, state_id2}` upon first lock activation (clearable ONLY after local `tka.Authority.ValidDisablement(secret)`). Whenever locked (by join token pin OR local lock-pin), `core/join` MUST gate all listeners/dials on `TailnetLockStatus().Enabled && Head != nil && root_aum_hash == pinned_genesis_aum_hash`; if TKA fails to initialize or mismatches, immediately call `s.Close()` (tearing down WireGuard so Layer 1 cannot fail open) and refuse all requests (`503`).
- **Hardened genesis ceremony (`is_first_owner` — closes `TailnetLockInit` genesis swap & blind `NeedSignatures`):**
  - Upstream `LocalBackend.TailnetLockInit` (`tailnet-lock.go:729-767`) builds `genesisAUM` in an in-memory throwaway chonk, **blindly signs every entry control returns in `NeedSignatures`**, and returns with `b.tka == nil` and `genesisAUM` discarded (allowing control to swap in an attacker `GenesisAUM` on `/machine/tka/bootstrap`).
  - To defeat all three genesis attacks without forking Tailscale:
    1. Immediately after `tsnet.Server.Up()` on first-owner join (before starting any listeners or dials), check `TailnetLockStatus().Enabled`. If `true` (control pre-sent `TKAInfo` during `Up()`), immediately `s.Close()`, delete `<dir>/tka-profiles/` and `tailscaled.state`, and fail closed with a loud tamper alert.
    2. Run `TailnetLockInit` using a **disposable bootstrap key `K_boot`** alongside the owner's real key `K_owner` (`keys = [K_boot, K_owner]`, `disablementValues = [DisablementKDF(freshCSPRNGSecret)]`, `supportDisablement = nil`, with `K_boot` pre-seeded as `Persist.NetworkLockKey`).
    3. Wait for `Enabled && Head != nil && NodeKeySigned`, then read the persisted chain via `LocalClient.TailnetLockLog(ctx, 2000)` and **cryptographically verify** the root AUM: `len(log) == 1`, `MessageKind == AUMCheckpoint`, `PrevAUMHash == nil`, exact set equality of `State.Keys` (including `Votes`) and `State.DisablementValues`, and `len(Signatures) == 1` verified under `K_boot`. On any mismatch, `s.Close()`, wipe state, and alert.
    4. Immediately emit `TailnetLockModify(remove=[K_boot])` — instantly invalidating every signature `TailnetLockInit` blindly produced from `NeedSignatures` — switch `Persist.NetworkLockKey` to `K_owner`, sign **only** `selfNodeKey` (and the verified `core` `100.64.0.1` node key) via `LocalClient.TailnetLockSign`, and write the local lock-pin file (`genesis_aum_hash`, `tka_state_id = BigEndian(state_id1) || BigEndian(state_id2)`).
  - **Hogman client required:** Locked pens are supported **strictly** via Hogman's native `K_boot` genesis ceremony (`hogman lock init`). Running a stock `tailscale lock init` client against an unlocked pen bypasses `K_boot` invalidation and is unsupported outside Pen Lock's security guarantees.
- **Out-of-band genesis pinning on ALL non-first joins:** Every enrollment token for a locked pen (1-person invite, group invite, 2nd owner device, headless server connect, I-111 re-link) MUST carry the 32-byte `genesis_aum_hash`. On first sync, the joining client MUST verify `TailnetLockStatus().Enabled == true`, `root.PrevAUMHash == nil`, and `root.Hash() == pinned_genesis_aum_hash` — failing closed (`s.Close()`, wipe state, alert) if `TKAEnabled == false`, `nodecap.TailnetLock` is omitted, or the root hash mismatches.
- **Signing key at rest & mobile isolation:** Stored inside `0600` plaintext local `ipn.StateStore` on desktop (readable by any process running as the same OS user, matching the existing `tailscaled.state` threat posture) and AES-256-GCM `EncryptedStateStore` on mobile for v1, moving desktop key custody to OS Keychain / Secure Enclave in Phase 2. On mobile: delete `tka-profiles/` and Pen Lock cache files on re-enrollment (`mobile/enroll.go`), encrypt the lock-pin/ancestors/revlog state via `EncryptedStateStore` (AAD-bound to `zone`), route all iOS Pen Lock ops from `HogmanApp` to `PacketTunnelProvider` via `sendProviderMessage` IPC (never opening `EncryptedStateStore` concurrently in both processes), run Layer 2 sync outside `watchTunnel`'s 6s teardown timeout, and cap `/api/pen-lock/state` at `1–2 MiB` to stay below iOS's 50 MiB Jetsam ceiling.
- **Co-owner & 2nd-device backup:** Immediately prompt the owner to add a second signing device (phone/second computer) or trusted co-owner via `AddKey` AUM — matching Hogman's existing no-account-recovery model.
- **Effective AUM state diff monitoring (no quorum in upstream `tka`):** Because any single active `tka` key can `RemoveKey`, overwrite `DisablementValues` via `AUMCheckpoint` (`tka/state.go:173-181`), or escalate `Votes` to `4096` via `AUMUpdateKey`, `core/join` MUST audit effective diffs across every synced AUM (`State.Keys`, `Votes`, and `DisablementValues`) and immediately alert all owners on any change — not only `AUMRemoveKey`. Every owner-initiated authority mutation requires explicit typed native confirmation.
- **Disablement secrets (`supportDisablement = nil` & upstream propagation honesty):**
  - **While Pen Lock is active**, `deploy/control` MUST never generate, receive, store, or derive disablement secrets (`TailnetLockInit` MUST pass `supportDisablement = nil`).
  - When an owner explicitly disables Pen Lock via `TailnetLockDisable(secret)`, upstream `ipnlocal` transmits the raw `DisablementSecret` to `/machine/tka/disable`, and `deploy/control` stores it (strictly unlogged) **only** to propagate disablement to offline/other peers via `/machine/tka/bootstrap` (`TKABootstrapResponse.DisablementSecret`). Upon any subsequent re-enablement, `deploy/control` purges the disclosed secret and clients MUST generate fresh CSPRNG `DisablementValues` and `StateID1`/`StateID2`.

### Shared embedded `core` node (`100.64.0.1`, `CoreNodeID=1`, `tag:infra`) handling
Every pen's netmap injects the single shared control-hosted `core` peer (`100.64.0.1`, `tag:infra`, serving `:53` split DNS and `:443` `https://home.<pen>`). Because `tkaFilterNetmapLocked` drops any unsigned peer (and `UnsignedPeerAPIOnly` invalidates packet filters referencing it in `local.go:3636`), `core` MUST be L1-signed per pen while remaining **strictly untrusted at Layer 2**:
1. **Per-pen signature storage (`deploy/control`):** Store `core`'s per-pen `NodeKeySignature` in a dedicated `pen_core_tka_sigs(pen_id, core_node_key, signature)` table (never overwriting the shared `nodes.id=1` row). Allow owners to re-sign a rotated `core` `NodeKey` over `/ts2021` Noise `/machine/tka/sign` even if `100.64.0.1` WireGuard is temporarily unreachable.
2. **Never enable TKA on `core` itself:** `BuildCoreMapResponse` (`engine/policy.go`) MUST NEVER advertise `nodecap.TailnetLock` or `TKAInfo` to `core` (`streamPenID == 0`).
3. **Local client containment (never trust server `PacketFilters`):**
   - Share hosts MUST drop inbound traffic from `100.64.0.1` / `tag:infra` locally and run Layer 2 `PeerResolver` unconditionally on **all** shares (folders, HTTP, Unix sockets) — so even a compromised control host holding `core`'s L1-signed key cannot reach any share.
   - Callers MUST exempt **only exact `home.<pen>`** (mapped strictly to `100.64.0.1` / `tag:infra`) from `SiteAttestation` and **forbid `core`'s `NodeKey` from ever satisfying `SiteAttestation` for any other FQDN**.

### Server RPCs, netmap plumbing & hardening in `deploy/control`
Implement the upstream `/ts2021` Noise RPC endpoints consumed by `tailscale.com/ipn/ipnlocal/tailnet-lock.go` (upstream sends HTTP **`GET`** with a JSON request body over the Noise HTTP/2 tunnel; `hogman-edge`/Caddy splice `/ts2021` raw bytes so `GET` bodies stay intact):
- `/machine/tka/init/begin`, `/machine/tka/init/finish`
- `/machine/tka/bootstrap`
- `/machine/tka/sync/offer`, `/machine/tka/sync/send`
- `/machine/tka/sign`
- `/machine/tka/affected-sigs`
- `/machine/tka/disable`

**Required `deploy/control` plumbing & multi-tenant guards:**
- **Advertise capability & disable WireGuard key expiry:** Advertise `nodecap.TailnetLock` (`"https://tailscale.com/cap/tailnet-lock"`) in `SelfNode.CapMap` and `SelfNode.Capabilities` for lock-capable/locked pens. Disable automatic WireGuard `NodeKey` expiry (`KeyExpiry` zero) on Pen Lock pens so `SigCredential`-joined nodes never hit upstream `tka.ResignNKS` / 15-rotation trim lockouts (relying on Layer 2's 180-day hygiene TTL + `RevocationLog` instead; any manual re-key emits a Layer 2 `RevocationEntry` for `old_node_pubkey` to neutralize `tkaFilterDeltaMutsLocked` omitting `rotationTracker`).
- **Register & netmap delta wiring:** Persist `nl_key` and `node_key_signature` on `nodes`; validate `RegisterRequest.NodeKeySignature` against `tka.Authority` and `req.NodeKey` in `handleRegister` and return `RegisterResponse.NodeKeySignature`. Extend `mapStream` + `buildScopedDeltaMap` (`engine.go`) to track/diff `sentSelfFP` (`delta.Node`) and `sentTKAInfoFP` (`delta.TKAInfo`), pushing netmap updates immediately after `/machine/tka/init/finish`, `/machine/tka/sign`, `/machine/tka/sync/send`, `/machine/tka/disable`, and `/api/pen-lock/nks`.
- **Multi-tenant `noiseMux` isolation (`scope.go`):** Extend `EnforcePenScope` to forbid `TKAInfo`/`nodecap.TailnetLock` on `core` (`streamPenID == 0`) and verify `TKAInfo.Head` belongs to `streamPenID`. Every `/machine/tka/*` handler MUST reject `info.isCore`, assert `info.penID > 0`, authenticate `(info.penID, info.machineKey, req.NodeKey)` against a live node in `info.penID`, verify every target `NodeID` belongs to `info.penID`, and call `info.conn.MarkAuthed()` (avoiding the 5s `preAuthTimeout` on non-map Noise streams).
- **Untrusted-input caps & rate limits:** Wrap `r.Body` with per-RPC `http.MaxBytesReader` **before** reading/decoding (e.g., `256 KiB` for sync/init, `32 KiB` for sign/bootstrap/disable), enforce strict AUM count/depth bounds (staying within upstream `tka`'s `maxSyncHeadIntersectionIter = 1000` / `maxScanIterations = 2000` ceiling), reject oversize payloads (`400`/`413`) with zero silent truncation, and apply dedicated per-node rate limiters.
- **Persistence & B2 DR restore anti-entropy:** Persist the pen's full uncompacted AUM chain in an append-only table and replicate TKA genesis/mutations off-host promptly. To survive nightly B2 restore (up to 24h RPO) without permanent rollback deadlock: `/machine/tka/sync/send` and `/api/pen-lock/state` MUST support **anti-entropy self-healing** (synced clients retain their strictly higher local state, surface `"Pen Lock state reconciling"`, and upload missing signed AUMs, `RevocationEntry` chains, and valid attestations back to a stale restored server, which verifies signatures and chain continuity before storing; if a restored DB lost TKA init entirely, provide an explicit owner-signed recovery re-seed flow).

### Enrollment & Admission Modes (Non-URL Join Tokens — Zero Browser-URL, `argv`, or Custom-Scheme Secrets)
Never give users an `https://<pen>.gate.../join#...` browser URL for a locked pen (browser JS served by a compromised gate host can read `window.location.hash` and steal `member_seed`). Users install `hogman` once via `curl -fsS https://hogman.network/start | sh` (HSTS static infra separate from `hogman-control`, verifying embedded `releasesig` + SHA-256 before installing/executing, with a documented download-verify-run alternative), then join using the token rules below:
- **Seed-bearing tokens (1-person invites & I-111 re-links carrying `member_seed`) MUST NEVER appear in CLI `argv` or custom-scheme (`hogman://`) URLs:** Passing `member_seed` in `argv` leaks it into `ps`, shell history, scrollback, and audit logs; custom URL schemes on iOS/Android can be claimed by any hostile app and logged in OS intent/activity logs. Instead:
  - **Desktop CLI:** User runs `hogman join` (no secret argument), which reads the pasted token from a masked TTY prompt or stdin (matching Hogman's existing `s=...` device-key rule).
  - **Desktop UI / Mobile app:** Entered strictly via **in-app paste** (local `hogman ui` "Join a pen" or mobile app input) or **in-app QR scan**.
- **Seed-less tokens (group invites carrying only `<code>` + `genesis_aum_hash`):** May be passed in `argv` (`hogman join <pen>/<code>.<pin>`) or via a `hogman://` custom-scheme link because they contain no delegation private key.

1. **1-person invites (`Invite <handle>`) & Member self-service (2-hop delegation across L1 + L2):**
   - **Pre-reserved invite identity (`deploy/control`):** Add `members.status = 'pending_invite'` reserving `(member_uid, handle)` at invite-mint time so the owner's native client has the immutable UUIDv7 `member_id` and `handle` when signing `MemberDelegation`. Unused `pending_invite` handles are reclaimed cleanly on invite expiry/cancel, while `active` and `removed` handles remain permanently retired.
   - When an owner invites `<handle>` from their native client, the client generates a 32-byte Ed25519 seed `member_seed` (deriving `(member_priv, member_pubkey)`) and signs **both**:
     - **Layer 1:** a `tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: tlPriv.KeyID(), WrappingPubkey: member_pubkey}` (signed directly via `tlPriv.SignNKS`, zero AUM voting power), and
     - **Layer 2:** a `MemberDelegation` scoping `member_pubkey` strictly to `(pen_zone, tka_state_id, member_id, handle, allowed_kinds=["personal","server"], tka_head, expires_at)`.
   - The owner's client uploads the public Owner-signed `SigCredential` + `MemberDelegation` to the server, and outputs **one copy-pasteable non-URL secret token** (`<pen>/<code>.<encoded(genesis_aum_hash || member_seed)>`, ~110 chars, plus in-app mobile QR) with instructions to run `hogman join` and paste at the prompt (or paste/scan inside the app — never `argv`, never a browser URL, never `hogman://`). User-facing invite copy MUST warn clearly: **"Treat this invite token like a password — anyone with it can join as `<handle>` until it expires or is revoked."**
   - The invited member's **first device** verifies `genesis_aum_hash`, verifies the server-relayed `SigCredential` + `MemberDelegation` against `tka.Authority`, and signs its own Layer 1 `SigRotation{Pubkey: nodeKey, WrappingPubkey: nodeNLPub, Nested: SigCredential}` + Layer 2 delegated `DeviceAttestation` immediately (even while the owner is offline).
   - Later, when that member clicks **Add another device** or **Connect a machine** (headless Raspberry Pi / server), their personal device verifies an **out-of-band SAS fingerprint** (6-digit / 4-word hash of `pen_zone || tka_state_id || node_pubkey || kind`) displayed on the new machine's terminal/screen, signs Layer 1 `SigRotation` + Layer 2 delegated `DeviceAttestation`, and uploads the Layer 1 `SigRotation` via WireGuard-authenticated **`POST https://home.<pen>/api/pen-lock/nks`** (so headless servers NEVER receive `member_priv`). Online Owners may asynchronously upgrade `SigCredential` nodes to `SigDirect`.
   - **0-device member re-link (I-111 under Pen Lock — zero server outage):** If a regular member loses their only personal device (and therefore `member_priv`) — including members with live `tag:server` machines — the owner's native re-link ceremony MUST:
     1. Display each surviving `kind == "server"` node's `device_label` + `node_pubkey` SAS fingerprint and hosted `SiteAttestation`s for confirmation, and **re-sign their Layer 1 `SigDirect`, Layer 2 `DeviceAttestation`, and Layer 2 `SiteAttestation` (`owner_override: false`, incrementing `site_seq`)** under the owner's active `tka` key first (zero server downtime; `owner_override: false` ensures the member's `member_pubkey_new` with a higher `site_seq` can still manage their own sites later).
     2. Issue a fresh `(member_seed_new, member_pubkey_new)` via a new `MemberDelegation` + `SigCredential` and non-URL re-link token carrying `(genesis_aum_hash || member_seed_new)`.
     3. Atomically emit (and push directly over WireGuard) a `RevocationEntry` revoking the lost `member_pubkey` and the lost personal device's `node_pubkey`.
   - **Admin role & Paid `promote-owner` honesty:** On locked pens, `admin` members hold no `tka.Authority` key, so Admin-minted invites/re-links enter `pending_lock_approval` for an Owner's native client (or are hidden on locked pens). On Paid pens, `POST /v1/pens/{pen}/promote-owner` during billing recovery cannot transfer cryptographic `tka.Authority` keys — warn Paid owners at Pen Lock opt-in to add trusted billing admins as co-owner `tka` keys if they want billing continuity.
2. **Shared multi-person group invites (Owner Approval with SAS):**
   - Outputs a non-URL token carrying `genesis_aum_hash` (no `member_seed`): `hogman join <pen>/<code>.<encoded(genesis_aum_hash)>` (~65 chars).
   - Devices joining via a group token verify `genesis_aum_hash` and wait in `pending_lock_approval`, displaying a **6-digit / 4-word SAS fingerprint** of `(pen_zone, tka_state_id, node_pubkey, kind)`. The approving Owner's native client MUST require matching that SAS out-of-band before issuing `SigDirect` + direct `DeviceAttestation` (and optional `MemberDelegation`).

---

## 4. Layer 2: Identity & Site Attestations + Per-Signer RevocationLog

Upstream `tka.NodeKeySignature` signs only `WireGuard_NodePublic` (`key.NodePublic`) — never `member_id`, `handle`, `kind`, `role`, or hosted `hostname` — and `tka.Key` rejects `Votes == 0`. Layer 2 closes `WhoIs` relabeling, DNS-01 hostname phishing, and per-member/per-device revocation **without forking `tailscale.com/tka` or `tailscale.com/tsnet`**.

### Wire transport (WireGuard-authenticated HTTPS + dedicated WG-only revocation gossip)
`tsnet.Server` (`tailscale.com@v1.106.3`) does not export `LocalBackend` or `DoNoiseRequest()`, so custom `/ts2021` Noise RPC paths would require forking Tailscale. Instead:
- **Normal state sync (authenticated over WireGuard, no redirects):** Layer 2 artifacts (`DeviceAttestation`, `MemberDelegation`, `SiteAttestation`, per-signer `RevocationLog` chains) and member-signed Layer 1 `SigRotation` submissions use WireGuard-authenticated HTTPS on the pen portal (**`GET`/`POST https://home.<pen>/api/pen-lock/state`** and **`POST https://home.<pen>/api/pen-lock/nks`**, authenticated via WireGuard `WhoIs` peer identity — **never** an anonymous public roster). All mesh HTTP clients in `core/join` MUST install a fail-closed `CheckRedirect` returning `http.ErrUseLastResponse`. Every endpoint enforces `http.MaxBytesReader` before decoding and per-node rate limits, rejecting oversize payloads (`400`/`413`) with zero silent truncation.
- **Pre-mesh bootstrap (strictly authenticated, minimal scope):** Joining devices complete Layer 1 `/machine/tka/bootstrap` + `/machine/tka/sync/offer` over Noise first and fetch `/api/pen-lock/state` over WireGuard. Any pre-mesh call required before WireGuard comes up MUST authenticate with the joiner's single-use join credential and return strictly the minimum data required by that joiner (e.g., their own `SigCredential` + `MemberDelegation`) — never a pen member/site roster.
- **Direct WireGuard push & server-peer gossip of `RevocationLog` (dedicated WG-only port — zero DNS, zero ACME cert, zero app collision):**
  - Because `deploy/control/internal/engine/policy.go` allows `personal ↔ server` (and blocks `personal ↔ personal`), every `tag:server` share host exposes **`POST`/`GET /_hogman/pen-lock/revlog`** on a **dedicated internal WireGuard-only port** (plain HTTP inside the end-to-end encrypted WireGuard tunnel — never sharing the proxied app origin, never needing DNS or an ACME cert, and intercepted strictly inside `core/join` before any app/folder handler or clock-unsynced rejection). Rate-limit strictly per `WhoIs`-verified `node_pubkey` and wrap bodies with `http.MaxBytesReader`.
  - **On Kick / Demotion:** The owner's native client posts the new `RevocationEntry` to `home.<pen>/api/pen-lock/state` **and** dials every reachable `tag:server` peer directly by its **verified WireGuard IP from `lc.Status(ctx).Peer`** (bypassing pen DNS completely), pushing the **full contiguous `RevocationLog` chains** (or negotiating `{have_seq}` delta) so any entries withheld by a compromised control server are healed atomically.
  - **Caller & Co-Owner gossip:** Because calling laptops/phones and co-owner devices cannot dial each other directly under `policy.go`, callers and co-owner clients pull `GET /_hogman/pen-lock/revlog` from reachable `server` peers (periodically, on dial/reconnect, and before any `autoResign`) — closing the 180-day kicked-server caller blind spot and co-owner withholding attack even when the control server is hostile.
- Because every Layer 2 artifact is self-authenticating canonical CBOR signed by `tka.Authority` keys, the control plane remains an untrusted relay regardless of HTTPS transport.

### Domain separation & exact canonical CBOR signature input (mandatory)
Because Layer 2 shares Owner Ed25519 keys with `tka.Authority`, **strict domain separation** prevents cross-protocol signature confusion with `tka` AUMs (`SignAUM` signs a 32-byte BLAKE2s `AUMSigHash`) and `NodeKeySignature`s (`SignNKS` signs a 32-byte BLAKE2s `NKSSigHash`):
- **Exact `fxamacker/cbor/v2` options (mandatory):**
  - **Encoder:** `opts := cbor.CoreDetEncOptions(); opts.TagsMd = cbor.TagsForbidden` (RFC 8949 Section 4.2 deterministic integer-keyed CBOR, zero tags).
  - **Decoder:** `cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 32, UTF8: cbor.UTF8RejectInvalid, NaN: cbor.NaNDecodeForbidden, Inf: cbor.InfDecodeForbidden}`.
- **Exact verification algorithm (closes key-`23` / `prev_hash` malleability):**
  1. Decode `rawBytes` into the typed Go struct `msg` using the strict `DecMode` (rejects trailing bytes, unknown fields, duplicate keys, tags, indefinite lengths, NaN/Inf).
  2. Re-encode the **full** `msg` (**including** key `23` `sig`) with `EncMode` and **require `bytes.Equal(rawBytes, fullCanonicalBytes)`** (rejects non-minimal ints, bad key ordering, `{7: null}`, empty-vs-nil ambiguity, and any malleability on key `23`).
  3. Compute `unsigned := msg; unsigned.Sig = nil`, encode `unsigned` with `EncMode`, and verify Ed25519 over `domain_prefix || unsignedCanonicalBytes`.
- **Exact `prev_hash` definition:** `RevocationEntry.prev_hash` is `SHA-256(fullCanonicalBytes_of_prev_entry)` (including key `23`).
- **Fixed NUL-terminated ASCII domain prefixes** (always > 32 bytes total signed message, disjoint from TKA's 32-byte BLAKE2s hashes):
  - `hogman-pen-lock/attest/v1\x00` — `DeviceAttestation`
  - `hogman-pen-lock/delegate/v1\x00` — `MemberDelegation`
  - `hogman-pen-lock/revlog/v1\x00` — `RevocationEntry`
  - `hogman-pen-lock/site/v1\x00` — `SiteAttestation`

### `member_id` (UUIDv7) and `handle` immutability
- **Immutable UUIDv7 `member_id`:** Add `members.uid TEXT NOT NULL UNIQUE` (canonical lowercase RFC 9562 UUIDv7 string) in `deploy/control/internal/store/store.go` and use it exclusively as `member_id` across ALL four Layer 2 CBOR schemas and revocations — never SQLite integer `AUTOINCREMENT` (which rolls back with `sqlite_sequence` on B2 restore).
- **Permanent handle retirement (`--identity-headers` protection):** Keep `UNIQUE (pen_id, handle)` across all `active` and `removed` rows (reclaiming only unused `pending_invite` rows on expiry/cancel). Because shared apps behind `--identity-headers` (`X-Hogman-Handle`) authorize by handle string, permanently retiring removed handles guarantees a different person can never silently inherit an old member's app-level ACLs. Recovering a wrongly kicked member re-invites them under a fresh `(member_id, handle)` while old attestations bound to the retired `member_id` stay rejected `403`.

### `tka_head` ancestry, legitimate TKA forks & AUM compaction resilience
Upstream `ipnlocal` runs `authority.Compact(storage, tka.CompactionDefaults)` on sync, `tka.FS` caches indexes assuming exclusive ownership, and legitimate co-owner concurrent AUMs or `MakeRetroactiveRevocation` can switch `tka.Authority.Head()` to a higher-weight fork (`tka/tka.go:134-168, 655-664`). Therefore:
1. **Never open a second `tka.ChonkDir` handle concurrently with `ipnlocal`.** Read the active chain safely via `LocalClient.TailnetLockLog(ctx, 2000)` (or `at.lb` on mobile) whenever `TailnetLockStatus().Head` advances, maintaining a persisted parent-linked chain map `hash -> {parent_hash, height, kind, added_keys, removed_keys}` (`0600` desktop / `EncryptedStateStore` mobile).
2. **Fork-aware canonical ancestry:** Always compute `tka_head` ancestry strictly along the current `Head() -> ... -> Genesis` chain — permitting legitimate upstream `tka.Authority` higher-weight fork switches while automatically pruning orphaned/retroactively-revoked branch hashes and still refusing rollback to strict ancestors of `Head()`.
3. **Permanent Layer 2 key-removal denylist:** Persist `permanently_removed_key_ids` (`0600` / `EncryptedStateStore`) for every `tkatype.KeyID` ever observed in a verified `RemoveKey` AUM (or dropped by `AUMCheckpoint`). Layer 2 NEVER re-accepts a removed `KeyID` even if later re-added via `AddKey` — clients always generate fresh Ed25519 keypairs.
4. **Control-plane AUM retention:** `deploy/control` retains the full uncompacted AUM chain (within upstream `maxSyncHeadIntersectionIter = 1000` / `maxScanIterations = 2000`) so newly joined hosts verify every unexpired attestation at bootstrap.

### Schemas (`v1`, deterministic CBOR)

#### 1. `DeviceAttestation` (direct owner-signed OR 2-hop member-delegated)
| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical lowercase ASCII pen zone without trailing dot |
| `3` | `tka_state_id` | `[]byte` | Exact 16-byte `StateID1 \|\| StateID2` (blocks cross-generation replay) |
| `4` | `node_pubkey` | `[]byte` | Exact 32-byte WireGuard `key.NodePublic` |
| `5` | `member_id` | `string` | Canonical lowercase UUIDv7 (`members.uid`, never reused) |
| `6` | `handle` | `string` | Normalized member handle (never reused after active/removed retirement) |
| `7` | `kind` | `string` | Strictly `"personal"` or `"server"` |
| `8` | `role` | `string` (opt) | **Strict mutual exclusion:** REQUIRED ∈ `{"member","admin","owner"}` on direct owner-signed `kind == "personal"`; **FORBIDDEN** on `kind == "server"` and on ALL delegated attestations (verifiers reject if present and treat delegated personal callers strictly as `"member"`). |
| `9` | `role_epoch` | `uint64` | Strictly monotonic per `member_id` (starts at `1`). Set **only** on explicit human grant/promotion; **copied verbatim** by `autoResign` (never bumped). Clock-free demotion barrier. |
| `10` | `device_label` | `string` (opt) | Optional sanitized display name bound to the device (prevents unattested server label spoofing in prompts / `X-Hogman-Node`) |
| `11` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` — must lie on the current canonical `Head() -> ... -> Genesis` chain |
| `12` | `issued_at` | `int64` | Unix seconds |
| `13` | `expires_at` | `int64` | Unix seconds; MUST satisfy `0 < expires_at - issued_at <= 180d` (and `<= delegation.expires_at` when delegated) |
| `14` | `signer_key_id` | `[]byte` | Exact 32-byte active Owner `tkatype.KeyID` (direct, key `15` absent) OR `delegation.member_pubkey` (delegated, key `15` present) |
| `15` | `delegation` | `[]byte` (opt) | Raw canonical CBOR `MemberDelegation` when signed by a member's delegated key |
| `23` | `sig` | `[]byte` | Exact 64-byte Ed25519 signature over `hogman-pen-lock/attest/v1\x00 \|\| canonical_cbor(keys 1..15)` |

#### 2. `MemberDelegation` (strictly scoped 2-hop delegation for regular members)
| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical lowercase pen zone |
| `3` | `tka_state_id` | `[]byte` | Exact 16-byte `StateID1 \|\| StateID2` |
| `4` | `member_id` | `string` | Canonical lowercase UUIDv7 (never reused) |
| `5` | `handle` | `string` | Member handle (never reused; also defines `<app>.<handle>.<pen>` site namespace) |
| `6` | `member_pubkey` | `[]byte` | Exact 32-byte Ed25519 public key (matches Layer 1 `SigCredential.WrappingPubkey`) |
| `7` | `allowed_kinds` | `[]string` | Non-empty subset of `["personal", "server"]` — **never** `"owner"` or `"admin"` |
| `8` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` on the current canonical chain |
| `9` | `issued_at` | `int64` | Unix seconds |
| `10` | `expires_at` | `int64` | Unix seconds; MUST satisfy `0 < expires_at - issued_at <= 180d` (auto-refreshed by any online owner client) |
| `11` | `signer_key_id` | `[]byte` | Exact 32-byte active Owner `tkatype.KeyID` in `tka.Authority` |
| `23` | `sig` | `[]byte` | Exact 64-byte Ed25519 signature over `hogman-pen-lock/delegate/v1\x00 \|\| canonical_cbor(keys 1..11)` |

#### 3. Standalone Per-Signer `RevocationLog` (CRDT Union — Fork-Resilient, Gap-Safe, Zero `tka` Fork)
Each Owner `tka` signing key maintains its own hash-chained, monotonically sequence-numbered **`RevocationEntry`** stream, and each host computes the **UNION** of (a) valid `RevocationEntry` items signed by **currently active** keys in `tka.Authority` and (b) revocations the host **already verified and persisted locally while the signer was active**:

| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical lowercase pen zone |
| `3` | `tka_state_id` | `[]byte` | Exact 16-byte `StateID1 \|\| StateID2` |
| `4` | `signer_key_id` | `[]byte` | Exact 32-byte active Owner `tkatype.KeyID` in `tka.Authority` at verification time |
| `5` | `seq` | `uint64` | Strictly monotonic per `signer_key_id` (`1, 2, 3...`) |
| `6` | `prev_hash` | `[]byte` | Exact 32-byte `SHA-256(fullCanonicalBytes_of_prev_entry)` (32 zero bytes for `seq == 1`) |
| `7` | `key_added_aum` | `[]byte` | Exact 32-byte `tka.AUMHash` of the genesis `AUMCheckpoint` or `AUMAddKey` that introduced `signer_key_id` (guaranteed to stay on the active chain across concurrent later TKA forks so forks never brick `RevocationLog`) |
| `8` | `issued_at` | `int64` | Unix seconds |
| `9` | `revocations` | `[]RevocationTarget` | Non-empty (`len >= 1`) list of integer-keyed `RevocationTarget` maps |
| `23` | `sig` | `[]byte` | Exact 64-byte Ed25519 signature over `hogman-pen-lock/revlog/v1\x00 \|\| canonical_cbor(keys 1..9)` |

**`RevocationTarget` (integer-keyed CBOR map — exact field matching `target_type` required):**
| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `target_type` | `string` | Strictly `"member"`, `"member_pubkey"`, `"node_pubkey"`, or `"site"` |
| `2` | `member_id` | `string` (opt) | Required ONLY when `target_type == "member"` (canonical lowercase UUIDv7) |
| `3` | `pubkey` | `[]byte` (opt) | Required ONLY when `target_type == "member_pubkey"` or `"node_pubkey"` (exact 32 bytes) |
| `4` | `fqdn` | `string` (opt) | Required ONLY when `target_type == "site"` (canonical lowercase FQDN) |
| `5` | `min_role_epoch` | `uint64` (opt) | Allowed ONLY when `target_type == "member"`: `0` (omitted) = permanent member kick; `> 0` = clock-free demotion rejecting any attestation with `role_epoch < min_role_epoch` |
| `6` | `min_site_seq` | `uint64` (opt) | Allowed ONLY when `target_type == "site"`: `0` (omitted) = revoke all current bindings for `fqdn`; `> 0` = reject any `SiteAttestation` with `site_seq < min_site_seq` |

**Revocation, gap, equivocation, key-removal, & demotion rules:**
- **Gap handling (no silent kick drop & no direct-push deadlock):** Never advance `max_seq`/`last_hash` across a missing sequence number. If a valid signed `RevocationEntry` from an active key arrives with `seq > max_seq + 1`: **immediately apply and persist its revocations** (`0600`), buffer the entry, and flag `"revlog gap"` for that signer until contiguous `[max_seq+1 .. seq-1]` verifying `prev_hash` arrive (via server sync or full-chain WG push/gossip).
- **Same-`seq` equivocation fork handling:** If two different valid signed entries from the same active `signer_key_id` share the same `seq`, apply the **union** of revocations from both branches and raise a critical key-compromise alert to all owners.
- **Local-first retention + active-key-only admission + `RemoveKey` carry-forward:**
  - **Rule 1 — Active-key-only for newly seen entries:** Granting artifacts and newly received `RevocationEntry` items require a currently active `tka.Authority` key (never in `permanently_removed_key_ids`). Once a host processes `tka.RemoveKey(K)`, newly seen entries signed by `K` are rejected unconditionally.
  - **Rule 2 — Local-first monotonic retention:** Accepted revocations are persisted permanently on disk (`0600` / `EncryptedStateStore`). Processing `tka.RemoveKey(K_old)` **never** deletes previously persisted revocations.
  - **Rule 3 — Explicit `RemoveKey(K_old)` carry-forward UI (blocks background-sync cache poisoning):** Because normal background sync may already have cached a stolen key's forged kicks locally seconds before the owner runs `RemoveKey(K_old)`, the native `RemoveKey` prompt MUST NEVER silently pre-check `K_old`'s entries based on local cache presence. Instead, display every `K_old` revocation with its `issued_at` and first-seen timestamp in two explicit modes: **"Stolen / compromised key"** (all recent entries after compromise time unchecked by default) vs. **"Routine device rotation"** (reviewed checklist). Re-emit confirmed revocations onto `K_surv`'s `RevocationLog` *before* submitting `tka.RemoveKey(K_old)`.
  - **Layer 1 / Layer 2 authority separation:** `RevocationLog` cannot revoke an active `tka.Authority` key (Owner key removal happens strictly via Layer 1 `tka.RemoveKey`).
- **Member kick / suspend:** Emits `RevocationTarget{target_type: "member", member_id}` (and `target_type: "member_pubkey"` if delegated), posting to `/api/pen-lock/state` and pushing full chains directly over WireGuard to reachable share hosts.
- **Role demotion (Owner/Admin → Member):** Emits `RevocationTarget{target_type: "member", member_id, min_role_epoch: prev_epoch + 1}` and issues a fresh attestation with `role: "member"` and `role_epoch: prev_epoch + 1` (completely immune to `±5m` clock skew and same-second boundaries).
- **Owner device kick:** Runs the explicit `RemoveKey` carry-forward UI, emits `tka.RemoveKey(K_old)`, and emits (plus direct-pushes over WireGuard) `RevocationTarget{target_type: "node_pubkey", pubkey: removed_node_key}` under `K_surv`.

#### 4. `SiteAttestation` (Closing DNS + ACME DNS-01 Phishing — Handle-Scoped Member Sites & Zero Keys on Headless Servers)
Binds a shared hostname to the specific `tag:server` `node_pubkey` authorized to serve it. *(Per Hogman's actual `policy.go` and `share/runtime.go`, even laptop shares run as a separate `tag:server` `tsnet` node with `DeviceAttestation.kind == "server"`, while the laptop's local native `hogman` session signs its `SiteAttestation` immediately in the same click.)*

**Namespace-scoped signing rules (closes colluding-member phishing of Owner sites):**
- **Headless `tag:server` hosts NEVER hold `member_priv`, an owner `tka` key, or any site-signing key.**
- **Top-level pen hostnames (`<app>.<pen>`):** MUST be signed directly by an active **Owner `tka.Authority` key** (never a `MemberDelegation`).
- **Regular member hostnames (`<app>.<handle>.<pen>`):** May be signed immediately by the owning member's `member_pubkey` + `MemberDelegation` — verifiers MUST enforce that `fqdn` strictly matches `<label>.<delegation.handle>.<pen_zone>` (no wildcard, no cross-handle spoofing, `<label>` not in frozen reserved labels `home`, `ns`, `control`, `derp`, `api`, etc.). This gives zero-owner-wait member sharing *and* makes it obvious to users who runs each server!
- **Private machine consoles (`connect-a-machine.md`):** Placed under `<random>.<handle>.<pen>` (or for Owner consoles, callers opening their own console assert `SiteAttestation.member_id == self.member_id`).
- **Headless server Share confirmation (with SAS):** Clicking Share on a headless `tag:server` creates `pending_site_attestation` and prompts the owning member's native client displaying the SAS fingerprint of `(pen_zone, tka_state_id, server_node_pubkey, fqdn)` before signing.

| CBOR Key | Field | Type | Constraints |
|---|---|---|---|
| `1` | `version` | `uint` | Must equal `1` |
| `2` | `pen_zone` | `string` | Canonical lowercase pen zone |
| `3` | `tka_state_id` | `[]byte` | Exact 16-byte `StateID1 \|\| StateID2` |
| `4` | `fqdn` | `string` | Canonical lowercase hostname (`<app>.<pen>` if Owner-signed; strictly `<app>.<handle>.<pen>` if Member-delegated; excludes frozen reserved labels) |
| `5` | `node_pubkey` | `[]byte` | Exact 32-byte WireGuard `key.NodePublic` of the hosting `tag:server` node — OR **empty (`len == 0`)** for a signed **unshare tombstone** |
| `6` | `member_id` | `string` | Canonical lowercase UUIDv7 owning member ID of the hosting server |
| `7` | `site_seq` | `uint64` | Strictly monotonic per `(pen_zone, fqdn)` (`1, 2, 3...`); callers reject lower `site_seq` (stops 180-day replay of old/unshared hosts) |
| `8` | `owner_override` | `bool` | `true` for normal Owner-signed bindings; `false` when an Owner re-signs a member's site during I-111 re-link so the member's `member_pubkey_new` with a higher `site_seq` cleanly supersedes it |
| `9` | `tka_head` | `[]byte` | 32-byte `tka.AUMHash` on the current canonical chain |
| `10` | `issued_at` | `int64` | Unix seconds |
| `11` | `expires_at` | `int64` | Unix seconds; MUST satisfy `0 < expires_at - issued_at <= 180d` (and `<= delegation.expires_at` when delegated) |
| `12` | `signer_key_id` | `[]byte` | Active Owner `tkatype.KeyID` (key `13` absent) OR `delegation.member_pubkey` (key `13` present) |
| `13` | `delegation` | `[]byte` (opt) | Raw canonical CBOR `MemberDelegation` when signed by a regular member for `<app>.<handle>.<pen>` |
| `23` | `sig` | `[]byte` | Exact 64-byte Ed25519 signature over `hogman-pen-lock/site/v1\x00 \|\| canonical_cbor(keys 1..13)` |

- **Uniform caller enforcement (DNS + live `NodePublic` + TLS `ClientHello` SNI on desktop AND mobile):**
  - **Exemption:** ONLY exact `home.<pen>` is exempt from `SiteAttestation`, pinned strictly to `100.64.0.1` (`core` / `tag:infra`). `core`'s `NodeKey` is **forbidden** from ever satisfying `SiteAttestation` for any other FQDN.
  - **Desktop (`core/join/internal/agent/proxy.go`):**
    1. Reject raw IP literals (`100.64.x.y`) and disable the `*.nodes.<zone>` untrusted-`p.DNSName` fallback on locked pens.
    2. Resolve `(fqdn -> highest-site_seq valid non-revoked SiteAttestation -> expected NodePublic -> unique /32 IP from lc.Status(ctx).Peer)` verifying 1:1 `TailscaleIPs == AllowedIPs`, `SiteAttestation.member_id == DeviceAttestation.member_id`, `DeviceAttestation.kind == "server"`, and non-tombstone `len(node_pubkey) == 32`.
    3. Peek the first TLS `ClientHello` record on the hijacked `CONNECT` socket before dialing/forwarding and require **`clientHello.ServerName == connectHost`** (failing closed on non-TLS or mismatch); re-verify `NodePublic` owns the dialed IP immediately after `DialMesh`.
  - **Mobile (`core/join/mobile/dns_stub.go` + `tstun`):**
    1. Replace `peers map[netip.Addr]bool` with verified `map[netip.Addr]key.NodePublic` (requiring 1:1 unique `/32` `TailscaleIPs == AllowedIPs`), and clamp upstream DNS `a.Hdr.Ttl` in `filterPenAOnly` to `1–5s`.
    2. Inspect outbound TCP `:443` TLS `ClientHello` SNI inside the existing `tstun` outbound filter (`PreFilterPacketOutboundToWireGuardEngineIntercept`), verifying `SiteAttestation(SNI -> live_peer(dst_ip).NodePublic)` on every new connection — blocking DNS-TTL IP-swap TOCTOU, raw IP bypass, and HTTP/2 `ORIGIN` coalescing.
  - **Ownership transfer & sticky conflict:** Transferring a top-level `<app>.<pen>` between members requires either `RevocationTarget{target_type: "site", fqdn, min_site_seq}` or a higher-`site_seq` Owner-signed `SiteAttestation` (`owner_override: true`). Stopping a share publishes a signed tombstone (`node_pubkey = ∅`, `site_seq = k+1`).

### Hygiene TTL (180d) & Guarded Multi-Owner `autoResign`
- **Uniform 180-day hygiene TTL (matching Tailscale's key expiry):** All Layer 2 artifacts carry a uniform **180-day** ceiling. Live kicks propagate via `RevocationLog` + direct WireGuard push + server-peer gossip; 180d TTL is honest long-term credential hygiene.
- **Guarded background `autoResign` (closes co-owner demotion & kick resurrection):**
  1. **Gossip first:** Before running `autoResign`, an Owner client pulls `GET /_hogman/pen-lock/revlog` from reachable `server` peers (in addition to `/api/pen-lock/state`) so a breached control server cannot hide another owner device's kick or demotion.
  2. **Local revocation check only:** Check every candidate strictly against the owner's own locally persisted `RevocationLog`.
  3. **Strict scope & immutable `role_epoch`:** Silent background `autoResign` runs at `< 50% TTL` (90 days remaining) ONLY for **non-expired** regular `member` / `server` / `MemberDelegation` / owner-signed `SiteAttestation` tuples whose prior attestation is cryptographically valid under an active `tka.Authority` key. It MUST **copy `role_epoch` verbatim** (never bumping it), stamp the current verified `tka.Authority.Head()`, and NEVER directly re-sign delegated member artifacts under an Owner key (refresh `MemberDelegation` instead and let member devices refresh their own delegated artifacts).
  4. **Explicit native confirmation for elevated roles & >180d expired pens:** Silent background `autoResign` MUST NOT auto-renew `role: "admin"|"owner"` attestations across a different signer or renew a pen whose attestations have already expired past 180 days. If a solo owner leaves every signing device offline >180 days, opening an owner device displays **one explicit native confirmation prompt** showing the active member roster (and `role_epoch` / roles) to revive the entire pen cleanly in one click.
- **Advance warning:** Hosts surface a **"Pen Lock renewal due"** banner **14 days before expiry** (and warn mobile Owners when inactive enrolled pens approach expiry).

### Fail-Closed Host Verification (`core/join` `PeerResolver` — Unconditional on ALL Shares)
On **every** request arriving at **any** share host (folder shares, HTTP reverse proxies with or without `--identity-headers`, Unix sockets, and machine consoles) on a locked pen:
1. **Unique `/32` `AllowedIPs` & pre-TLS `NodePublic` pinning (closes `wireguard-go` vs `WhoIs` split):**
   - On every netmap update and inside `PeerResolver`, inspect `lc.Status(ctx)` and **fail closed (`403`)** if any peer has `AllowedIPs` differing from its exact single `/32` IPv4 `TailscaleIPs`, if any broader CIDR or IPv6 mismatch appears, or if any two peers (or `Self`) overlap in `TailscaleIPs` or `AllowedIPs`.
   - Pin the caller's `NodePublic` in `http.Server.ConnContext` **before** TLS handshake completes (no 0-RTT), re-verify after TLS handshake and on **every** HTTP request, and reject (`403` + close conn) if `who.Node.Key != connPinnedNodeKey`.
   - Reject `who.Node.Key == selfNodeKey`, reject `who.Node.UnsignedPeerAPIOnly`, require IPv4 in `100.64.0.0/10`, reject `100.64.0.1` / `tag:infra`, and inspect raw `who.Node.IsTagged() || len(who.Node.Tags) > 0` before any header sanitization.
2. **Clock & lock-state check (signed owner watermark only):**
   - Persist `last_seen_verified_unix` defined strictly as **`max(last_seen_verified_unix, min(issued_at, now))` over direct Owner-signed (`tka.Authority`) artifacts whose `issued_at <= now + 5m`** — NEVER updated from raw local wall-clock `now`, NEVER from member-delegated artifacts, and NEVER from artifacts with `issued_at > now + 5m` (though valid Owner `RevocationEntry` items with `issued_at > now + 5m` still apply their revocations without advancing the watermark).
   - If `now < last_seen_verified_unix - 5m` or `now < issued_at - 5m`, fail closed (`503`) and surface **`"clock unsynced"`** explicitly. Provide a native-only operator escape hatch (`hogman lock reset-clock-watermark` with typed confirmation) in case an owner accidentally signed with a far-future clock.
   - If `tka.Authority`, local lock-pin, or `RevocationLog` is unknown, unsynced, or in `"revlog gap"` / rollback error → **fail closed (`503`/`403`)**. Never fall back to trusting unverified `WhoIs`.
3. **Verify Layer 2 `DeviceAttestation`:**
   - Run the exact strict CBOR decode + full re-encode byte-equality check + unsigned Ed25519 verification above.
   - Verify `version == 1`, exact `pen_zone`, exact `tka_state_id`, exact `node_pubkey == connPinnedNodeKey`, `tka_head` on current canonical chain, `0 < expires_at - issued_at <= 180d`, and `issued_at - 5m <= now < expires_at`.
   - If direct (`delegation` absent): verify `signer_key_id` is currently active in `tka.Authority` (and not in `permanently_removed_key_ids`), verify `role` presence/absence matches `kind`, verify `sig` with `hogman-pen-lock/attest/v1\x00`.
   - If delegated (`delegation` present): **reject immediately if key `8` (`role`) is present**; verify parent `MemberDelegation` (`hogman-pen-lock/delegate/v1\x00`) under an active non-removed `tka.Authority` key, verify `0 < delegation.expires_at - delegation.issued_at <= 180d`, `delegation.issued_at - 5m <= now < delegation.expires_at`, `attestation.expires_at <= delegation.expires_at`, canonical `tka_head`, exact `(pen_zone, tka_state_id, member_id, handle)` match, `kind` ∈ `delegation.allowed_kinds`, and `attestation.signer_key_id == delegation.member_pubkey`; treat effective role strictly as `"member"`.
   - Check the **UNION** of (a) valid `RevocationLog` entries signed by currently active non-removed `tka.Authority` keys (verifying `key_added_aum` is on the canonical chain) and (b) locally persisted revocations accepted while their signer was active (plus any buffered out-of-order entries and equivocation-fork unions): reject (`403`) if `member_id` is permanently revoked (`min_role_epoch == 0`), demoted (`attestation.role_epoch < revocation.min_role_epoch`), or `member_pubkey` / `node_pubkey` is revoked.
4. **Cross-check against `WhoIs` & enforce server isolation:**
   - If `kind == "server"`: **reject with `403`** by default on all share hosts (matching Hogman's ACL invariant that `tag:server` never initiates connections to other share servers).
   - If `kind == "personal"`: raw `who.Node.Tags` must be empty and `WhoIs` handle must match attested `handle` (`PeerResolver` emits attested `X-Hogman-Handle`, and uses attested `device_label` — or omits unattested `X-Hogman-Node` — failing closed `403` on any discrepancy).

---

## 5. Rollout, Hardened Native Signing UX & Interim Bridge

1. **Fail-closed hosts & lock-pin:** Locked pens rely on client-side lock-pins (`genesis_aum_hash`), not server-enforced version gates. Any host whose lock state is missing, unsynced, or mismatched tears down serving (`503`/`403`).
2. **Rollback & freeze detection:** Every client persists its local lock-pin (`genesis_aum_hash`, `state_id1`, `state_id2`), canonical parent-linked TKA chain map, `permanently_removed_key_ids`, `last_seen_verified_unix`, and per-signer `max_seq`/`last_hash`/accepted revocations (`0600` desktop / `EncryptedStateStore` mobile). Clients display **"Pen Lock state stale"** if no fresh signed head or peer sync is seen for 24h, and **"Pen Lock renewal due"** 14 days before expiry.
3. **Local signing boundary (`https://my.<handle>.<pen>` & `hogman ui`):**
   - Because a breached cloud server controls `home.<pen>` HTML/JS, **no lock-sensitive action** (init, disable, approve, invite-sign, kick/revoke, delegate, `RemoveKey`, `reset-clock-watermark`, expired-pen revival) may execute from `home.<pen>` portal JS or accept signing payloads via URL parameters / `window.open` from `home.<pen>`. Never add `externally_connectable`, content scripts, or signing operations to `hogman-native-host`.
   - The TKA signing key **never leaves the local `hogman agent` process**; all Pen Lock signing RPCs execute inside the local agent over its authenticated IPC boundary (`penlock.sock` + `status.token`).
   - **Always-on local HTTPS dashboard (`https://my.<handle>.<pen>`):** Each personal device's `hogman agent` mints a per-device ACME certificate strictly scoped to its verified `my.<handle>.<pen>` hostname (`"my"` is reserved across registrar and Pen Lock schema; public CT log visibility of `my.<handle>.<pen>` and Let's Encrypt's 5/week duplicate-identifier cap are explicitly accepted tradeoffs) and terminates `CONNECT my.<handle>.<pen>:443` **strictly locally in-process** (never binding a WireGuard listener, so no other pen member can reach it).
     - Before hijacking or terminating TLS on the loopback proxy, `agent` enforces **OS-native same-user loopback TCP peer verification** (macOS `lsof` directed 4-tuple, Linux `/proc/net/tcp{,6}`, Windows `GetExtendedTcpTable` + PID-reuse guard + `TokenUser` SID equality, failing closed on 0 or multiple matches). This isolates **other OS users** on shared machines.
     - Inside TLS (`ModeEmbeddedHTTPS`), the dashboard enforces strict `Host` matching, `Sec-Fetch-Site: same-origin`, exact `Origin`, `Origin-Agent-Cluster: ?1`, `Strict-Transport-Security: max-age=31536000` (without `includeSubDomains`), strict CSP (`frame-ancestors 'none'`), zero `Set-Cookie`, zero `innerHTML`, and per-tab same-origin `POST /api/auth {}` → `Authorization: Bearer` + `X-Hogman-CSRF` (while `hogman ui` continues to support ephemeral loopback `127.0.0.1:<port>` with single-use `#t=` launch tokens).
     - **Explicit trust boundary (D-80):** `Approve`, `Invite`, and `Kick` are 1-click buttons in the local dashboard with no OS confirmation dialog (the `Approve` card displays the 6-digit SAS code for visual verification). Same-user processes, same-user relays (e.g., Docker Desktop `host.docker.internal`, `ssh -L`/`-R` forwards), and `<all_urls>` browser extensions installed in the user's browser are **inside the local user trust boundary by design** (matching the local CLI's same-user trust boundary and standard web admin consoles).
     - **1-click remote machine sharing:** Creating a new share from the local dashboard on an already-approved connected machine auto-signs `SiteAttestation` strictly when the requested and returned names contain no `xn--` punycode labels, the returned `fqdn` matches the requested name, the attestation binds to `PinState`'s cryptographically verified server `NodePubKey` (never remote JSON), there is no cross-server rebinding or private-share collision (`409 Conflict`), and conflicts resolve deterministically in `verify.ResolveSite`.
   - CLI approval prompts (`hogman approve`, `hogman approve-site`, group join, `hogman connect`, I-111 re-link) display sanitized cryptographic fields (`pen_zone`, `node_pubkey` SAS fingerprint, `member_id`, `handle`, `kind`, `role`, `fqdn`) and require interactive SAS confirmation.
4. **Pen Lock on by default:** `hogman join` automatically initializes Pen Lock (`POST /pen-lock/init` + `init/ack`) when a pen owner joins their first device onto a brand-new pen.

---

## 6. Deviations from Upstream Tailscale Tailnet Lock

| Area | Upstream Tailscale Tailnet Lock | Hogman Pen Lock | Reason |
|---|---|---|---|
| **Branding & UX** | "Tailnet Lock", CLI-heavy, opt-in Enterprise feature | **Pen Lock**, integrated native UX across all Hogman control-engine tiers (no Tailscale trademarks; BSD-3 notices retained) | Fits Hogman's existing no-account-recovery model |
| **`WhoIs` / identity binding** | Signs `NodeKey` only; control plane asserts `UserProfile`, `Tags`, `Addresses`, `AllowedIPs` | Adds **Layer 2** strict canonical CBOR `DeviceAttestation` + unique `/32` `AllowedIPs` check + pre-TLS `ConnContext` `NodePublic` pinning on **all** shares | Closes `WhoIs` relabeling, `wireguard-go` `AllowedIPs` mid-connection impersonation, and `core` `100.64.0.1` bypasses |
| **Hostname / DNS-01 anti-phishing** | DNS and HTTPS certs are trusted from control plane | Adds signed **`SiteAttestation` (`<app>.<handle>.<pen>` for members, `<app>.<pen>` owner-only)** with `site_seq` + unshare tombstones, enforced on live `NodePublic` + TLS `ClientHello` SNI on desktop & mobile | Stops a breached control plane (even colluding with a regular member) from phishing `app.<pen>` across desktop and mobile |
| **Regular member self-service** | All `tka.Key` entries have `Votes > 0` | Ties Layer 1 `SigCredential` (signed via `tlPriv.SignNKS`, zero votes) + `/api/pen-lock/nks` to `MemberDelegation` (disabling WG `KeyExpiry` so `SigCredential` nodes never lock out on rotation) | Lets Members add their own phones/servers immediately without waiting on an owner, leaking `member_priv` to servers, or gaining pen-authority votes |
| **Kick / demotion / revocation** | No per-node revocation; authority key rotation only | Adds fork-resilient per-signer CRDT **`RevocationLog`** (`key_added_aum`, gap buffering, equivocation union, clock-free `role_epoch`, `"site"` target) + **dedicated WG-only revlog push & server-peer gossip** + Tailscale-aligned `180d` hygiene TTL | Stops replayed/kicked nodes (including against a compromised server hiding kicks from hosts, callers, or co-owners), demoted admins, and `RemoveKey` un-revocation with zero `tka` fork |
| **Genesis & fail-open guard** | Trusts `/machine/tka/bootstrap`, blindly signs `NeedSignatures`, swallows bootstrap errors (`b.tka == nil`) | Disposable `K_boot` burn on first-owner init, out-of-band `genesis_aum_hash` in non-URL join tokens (`hogman join ...`), and persistent local lock-pin that closes `tsnet.Server` if `b.tka` fails | Closes pre-init hijacks, blind rogue `NeedSignatures`, unlocked downgrade, and upstream `ipnlocal` fail-open |
| **Signing UI boundary** | CLI (`tailscale lock`) | Hardened local `hogman ui` (`sessionStorage` Bearer, zero cookies) / CLI / mobile app with out-of-band SAS — never portal JS or gate URL `#fragment` | Portal/gate HTML/JS is served by the untrusted control plane |
| **Control plane** | Tailscale SaaS control plane | Unified Hogman control engine (`deploy/control`, all tiers) serving `/machine/tka/*` + `nodecap.TailnetLock` + anti-entropy WG-authenticated `/api/pen-lock/{state,nks}` + per-pen `core` signatures | Single hosted control plane with zero `tsnet`/`tka` fork and B2 DR restore resilience |

---

## 7. Red-Team Verification & Acceptance Test Matrix

Before Pen Lock ships to any tier, automated `-race` unit and adversarial-control-server integration tests must pass for every case below:

1. **Rogue peer injection & `ipnlocal` fail-open closure (L1):**
   - Malicious control server injects an unsigned `NodePublic` into the netmap → `tsnet`/`ipnlocal` drops it (`FilteredPeers`) before WireGuard handshakes.
   - Malicious control server returns HTTP `500` on `/machine/tka/bootstrap`, omits `nodecap.TailnetLock` / `TKAInfo`, or deletes `tka-profiles/` on a locked pen → local lock-pin detects `b.tka == nil` / root mismatch and immediately closes `tsnet.Server` (`503`, zero unsigned peers programmed into WireGuard).
2. **`core` (`100.64.0.1`) containment, `AllowedIPs` vs `WhoIs` split, & unconditional share enforcement:**
   - Compromised `core` (`100.64.0.1`, L1-signed) or a kicked member dials a static **folder share** or non-`--identity-headers` reverse proxy → unconditionally rejected `403` by outer Pen Lock middleware.
   - Mid-connection `Addresses` / `AllowedIPs` split (`wireguard-go` keeps `100.64.0.5` on kicked peer $M$ while netmap shifts `Addresses: [100.64.0.5/32]` to Owner $O$) → rejected `403` + connection closed by unique `/32` `AllowedIPs` check and pre-TLS `ConnContext` `NodePublic` pin.
   - `kind == "server"` caller dialing another share host under compromised ACLs → rejected `403`.
3. **Hardened genesis ceremony & non-first genesis pinning:**
   - Pre-breached server sends `TKAInfo` during first-owner `Up()`, swaps `GenesisAUM` on `/machine/tka/bootstrap`, or injects rogue peers into `NeedSignatures` → `K_boot` burn + `TailnetLockLog` root verification detects swap/tamper (wiping state and alerting) and `RemoveKey(K_boot)` invalidates every injected `NeedSignatures` signature.
   - Compromised server serves a fake `GenesisAUM` or `TKAEnabled: false` to a 1-person invitee, 2nd owner device, group joiner, or headless server → client rejects against the out-of-band pinned `genesis_aum_hash` and closes `tsnet.Server`.
   - Non-URL invite tokens never emit an `https://*.gate.*/join#...` browser URL or `hogman://` custom-scheme URL carrying `member_seed`, and `hogman join` rejects seed-bearing tokens passed in CLI `argv` (reading them strictly from a masked TTY prompt, stdin, local `hogman ui`, or in-app QR/paste).
   - Installer script `start.sh` embeds the pinned `releasesig` public key and fails closed if either signature or SHA-256 verification fails before installing or executing the binary.
4. **`WhoIs` relabeling & `X-Hogman-*` hygiene:**
   - Malicious control relabels a signed member's `NodePublic` with the owner's `handle` and `member_id`, strips `tag:server`, sets `SelfNode` / `UnsignedPeerAPIOnly`, or spoofs `ComputedName` → rejected `403`; attested `X-Hogman-Handle` (and `device_label` if set) emitted, never unattested `WhoIs` strings.
5. **DNS + DNS-01 phishing, colluding member namespace isolation, desktop/mobile SNI enforcement, & zero signing keys on headless servers:**
   - Colluding regular member Mallory signs `SiteAttestation` for top-level `homeassistant.<pen>` or `app.alice.<pen>` → rejected by callers (only `<app>.mallory.<pen>` is permitted under `MemberDelegation`).
   - Malicious control points `homeassistant.<pen>` DNS to a different signed peer (or swaps peer IP mid-DNS-TTL / sends raw IP `100.64.x.y` / sends mismatched TLS `ClientHello` SNI on desktop `CONNECT` or mobile `tstun` / points `homeassistant.<pen>` at `core` `100.64.0.1`) → blocked before application bytes leave the caller.
   - Unsharing (`node_pubkey = ∅`, `site_seq = k+1`) or revoking (`target_type: "site"`) blocks 180-day replay of the old host; `home.<pen>` resolves strictly to `100.64.0.1`.
   - Headless `tag:server` host stores zero signing keys (`member_priv` / owner `tka` key absent from disk) and cannot self-mint `SiteAttestation` or `DeviceAttestation`.
6. **Direct WireGuard push, server-peer gossip, `seq` gaps, & equivocation forks:**
   - Malicious control withholds `RevocationEntry` on `/api/pen-lock/state` and poisons host DNS → owner pushes full `RevocationLog` chain directly by verified netmap IP on the dedicated WG-only port (intercepted before app/clock handlers) → online share hosts immediately reject kicked member `403`, and callers/co-owners pull gossip from reachable `server` peers to block kicked servers and prevent stale `autoResign`.
   - Withholding `seq=2` while delivering `seq=3` immediately applies `seq=3`'s revocations, flags `"revlog gap"`, and heals cleanly when `seq=2` arrives; same-`seq` equivocation fork applies the union of both branches and raises a compromise alert.
7. **Strict canonical CBOR, cross-protocol isolation, & schema enforcement:**
   - Passing a valid `tka` signature or wrong Layer 2 artifact type (or wrong `tka_state_id` / `pen_zone`) → rejected.
   - Non-canonical CBOR, unknown/duplicate map keys, tags, indefinite lengths, `{8: null}`, key-`23` encoding mutations breaking `prev_hash`, `expires_at - issued_at > 180d`, `child.expires_at > delegation.expires_at`, or `role` on `server`/delegated attestations → rejected.
8. **Clock-free `role_epoch` demotions, I-111 zero-outage re-link, & SAS approval:**
   - Demoted admin (`min_role_epoch = 2`) replaying `role: "admin"` (`role_epoch = 1`) — even under `±5m` clock skew, same-second issuance, or after a co-owner refresh — rejected `403`.
   - I-111 re-link for a member owning a live `tag:server` + `SiteAttestation`: owner re-signs Layer 1 `SigDirect`, Layer 2 `DeviceAttestation`, and `SiteAttestation(owner_override: false, site_seq+1)` before revoking old `member_pubkey` + lost device `node_pubkey` → server stays online with zero downtime, lost key rejected `403`, and member's `member_pubkey_new` can later publish `site_seq+2` cleanly.
   - Group join / `hogman connect` / headless Share prompts reject server-swapped `node_pubkey` via out-of-band SAS mismatch.
9. **Multi-owner `RemoveKey`, TKA forks, AUM compaction, & handle non-reuse:**
   - Server-withheld carry-forward cannot un-revoke already-synced hosts; `RemoveKey` UI exposes explicit Stolen-key vs Routine-rotation modes (never blindly adopting cached forged kicks); post-`RemoveKey` entries from `K_old` rejected unconditionally (and `K_old` stays in `permanently_removed_key_ids`).
   - Concurrent TKA forks do NOT brick `RevocationLog` (`key_added_aum` stays on canonical chain); parent-linked `TailnetLockLog` map prunes orphaned forks and survives `tka.Authority.Compact()`.
   - `AUMCheckpoint` modifying `DisablementValues` or `State.Keys` and `AUMUpdateKey` escalating `Votes` trigger immediate owner alerts.
   - Retired handles cannot be reused (`UNIQUE (pen_id, handle)`); unused `pending_invite` handles are reclaimed on expiry.
10. **Guarded `autoResign`, clock watermark safety, & B2 DR restore anti-entropy:**
    - `autoResign` gossips revlogs from reachable `server` peers, copies `role_epoch` verbatim, skips `admin`/`owner` cross-signer renewal and >180d expired pens (requiring one native roster confirmation modal), and never re-signs locally revoked or modified tuples.
    - Transient future local wall clock, member-delegated `issued_at`, and Owner `RevocationEntry` with `issued_at > now + 5m` NEVER advance `last_seen_verified_unix` (`max(min(issued_at, now))` over direct Owner artifacts with `issued_at <= now + 5m`); pre-NTP Pi fails closed with `"clock unsynced"`, recoverable via native `reset-clock-watermark`.
    - Restoring a 24h-stale `control.db` does NOT reuse UUIDv7 `members.uid`, and synced clients self-heal the restored server via anti-entropy upload without rollback deadlock.
11. **Auth, caps, redirect refusal, & disablement isolation:**
    - Unauthenticated `/api/pen-lock/state` and `/api/pen-lock/nks` return `401`/`403` (zero roster leak); mesh HTTP clients refuse all redirects (`ErrUseLastResponse`); `deploy/control` enforces per-RPC `MaxBytesReader` before decode, `MarkAuthed()` after node auth, cross-pen `EnforcePenScope`, and `buildScopedDeltaMap` pushes `TKAInfo`/`SelfNode.KeySignature`.
    - Active Pen Lock pens never store disablement secrets (`supportDisablement = nil`); after `TailnetLockDisable`, the stored propagation secret is asserted **never to appear in server logs** (covering both active and post-disable paths) and is **purged immediately upon re-enablement**.

---

## 8. Formal Verification Strategy (SHA-Pinned Quint + Pure Go Conformance & Fuzzing)

Pen Lock's Layer 2 rules sit at the intersection of cryptographic identity, multi-owner concurrency, and a Byzantine control plane — exactly where manual review misses multi-step interleaving bugs. We use a compact **Quint** protocol model enforced in CI paired with a zero-I/O pure Go verification kernel (`penlock/verify`) and Go fuzzing, rather than maintaining a second pinned proof-assistant toolchain (Lean 4) and parallel oracle binary.

### 1. Quint protocol model (`formal/penlock/penlock.qnt` — before Go Phase 4)
Model the distributed protocol in **Quint** with an explicit **Byzantine control-plane adversary** (able to selectively withhold, reorder, or replay AUMs, `RevocationLog` entries, `MemberDelegation`s, and `SiteAttestation`s, plus collude with a stolen key or non-owner member) and exhaustively check bounded traces for unexpected attack interleavings:

| Model Target | Interleavings & Adversary Moves to Check | Safety Invariants |
|---|---|---|
| **AUM + `RevocationLog` + `RemoveKey` + `autoResign` + B2 Restore** | Two co-owners, a kicked/demoted member (`role_epoch`), a stolen-then-removed owner key, **per-host adversary move: deliver `RemoveKey(K_old)` while withholding `K_surv`'s carry-forward entries**, `seq` gaps & same-`seq` equivocation forks, direct WG push + server-peer revlog gossip racing with server withholding, concurrent TKA forks (`key_added_aum`), I-111 server re-sign (`owner_override: false`) + `member_pubkey` revocation, 24h B2 rollback + anti-entropy heal, and skewed peer clocks (`±5m` + future jumps). | **A host never re-admits a member whose revocation it previously accepted and persisted**; post-`RemoveKey` stolen key causes zero newly accepted revocations or grants on any host that has processed `RemoveKey`; demoted admin (`role_epoch`) is never resurrected by a stale co-owner's `autoResign` or `±5m` clock skew; `seq` gaps never drop kicks; equivocation forks take the union; `last_seen_verified_unix` is never poisoned by members or future clocks. |
| **`SiteAttestation` namespace, transfer & tombstone** | Colluding member signing top-level `<app>.<pen>` or another handle's `<app>.<other>.<pen>`, unshare tombstone (`node_pubkey = ∅`, `site_seq+1`), I-111 owner re-sign (`owner_override: false`) followed by `member_pubkey_new` update, and owner transfer while breached server replays old `site_seq`. | Colluding member can never claim top-level or another handle's FQDN; old `site_seq` / unshared hosts are always rejected; legitimate I-111 & post-revocation updates converge cleanly. |
| **Genesis `K_boot` ceremony, non-first pin & fail-open lock-pin** | First-owner join racing against pre-sent `TKAInfo`, swapped `GenesisAUM`, or injected `NeedSignatures`; non-first joins facing fake `GenesisAUM` or `TKAEnabled: false`; bootstrap HTTP `500` errors leaving `b.tka == nil`. | Swapped genesis or mismatched pin always fails closed; `RemoveKey(K_boot)` invalidates all injected `NeedSignatures`; `b.tka == nil` on a pinned pen never admits unsigned peers. |

### 2. Pure Go verification kernel + CI-enforced Quint conformance & fuzzing
Keep the Layer 2 decision logic isolated in a small, pure, zero-I/O Go package (`core/join/internal/penlock/verify`, ~350 LOC) with explicit inputs `(authorityKeys, canonicalChain, permanentlyRemovedKeys, localRevocations, now, ownerWatermark, artifact)` and deterministic verdicts:
- **CI-enforced Quint↔Go conformance (no silent drift):**
  1. Pin the Quint toolchain in CI by **exact version and SHA-256 hash** (never a floating install/tag).
  2. Run `quint verify` / `quint run` **offline** over all safety invariants in `formal/penlock/penlock.qnt`.
  3. **Regenerate** the JSON conformance trace fixtures from `formal/penlock/penlock.qnt` during CI and **fail the job on any diff against `core/join/internal/penlock/verify/testdata/`**.
  4. Replay every regenerated trace directly against the production Go `penlock/verify` package under `go test -race`.
- **Property & fuzz testing (`go test -fuzz`):** Fuzz the strict RFC 8949 canonical CBOR decoder (`fxamacker/cbor` with `TagsForbidden`, `DupMapKeyEnforcedAPF`, `ExtraDecErrorUnknownField`), full-packet byte equality, `RevocationLog` CRDT union/gap/equivocation rules, `MemberDelegation` privilege & namespace ceiling, `SiteAttestation` `site_seq`/tombstones, and `autoResign` guards alongside the nightly fuzz suite.

### 3. What we deliberately do NOT formally verify
- **No parallel Lean 4 / `penlock-oracle` mirror:** Maintaining a pinned Lean 4 toolchain, a second implementation of a ~350-line verifier, and SBOM exclusion plumbing in CI carries high ongoing maintenance for little bug-finding gain over SHA-pinned Quint + CI-regenerated trace replay + Go fuzzing.
- **No tautological single-branch proofs:** Every Quint invariant and conformance test must cover a cross-component or adversarial-composition property.
- **No full-stack verification of transport/storage:** Networking, `tsnet`, SQLite persistence, `/machine/tka/*` Noise transport, WireGuard-authenticated `/api/pen-lock/{state,nks}`, dedicated WG-only `/_hogman/pen-lock/revlog` push/gossip, and upstream `tailscale.com/tka` internals stay covered by native Go `-race` tests, Go fuzzing, and the adversarial control-server integration harness in Section 7.
