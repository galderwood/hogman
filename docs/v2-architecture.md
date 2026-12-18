# Hogman V2 Architecture Blueprint (Lean Edition)

> [!IMPORTANT]
> **Status: Architecture Locked (Implementation Starting).** This is the canonical V2 design synthesized from empirical `iroh 1.7.0` benchmarks, three rounds of adversarial security review, and a final simplification pass removing edge-case bloat.

---

## 1. Why Move to V2 (and What We Gain)

V1 proved that the Hogman product model works: Pens, Sub-Pens, zero-internet Docker sidecars, Direct-Only game port sharing, automatic single-SAN HTTPS certs, and browser-native access without a VPN client. It got there quickly by building on top of Tailscale's `tsnet` + `tka` + Go `netstack` (gVisor) + DERP stack.

The core issue is that V1 bends a VPN stack into a private web-and-game sharing tool. Every time we push V1 toward mobile, games, corporate networks, or larger scale, we fight the VPN assumptions underneath. V2 rebuilds the protocol layer from first principles in Rust so the implementation matches what Hogman actually does.

### Concrete Gains Over V1
1. **7x lower mobile memory footprint:** Go + `tsnet` + gVisor struggles to stay under Apple's 50 MiB iOS limit with more than one pen. In Gate 1, **2 concurrent active V2 `iroh` pens ran in `6.84 MiB` (`7.28 MiB` peak)** on iOS.
2. **Faster, smoother gaming and lossy-network transfers:** Head-to-head benchmarks (Gates 2 & 4) against production-tuned V1 (`hogman-derper q=512` + tuned gVisor) showed V2 delivering **0 Minecraft TCP stutters** (vs. 10-14 on V1), **4.8 ms vs. 12.8 ms** Valheim/Bedrock UDP jitter with zero oversized-packet drops, higher throughput with **0 stalls >1 s** at 2% packet loss (vs. 16 stalls on V1), and out-of-the-box relay fallback behind SSL-inspecting corporate proxies (`mitmproxy`/Zscaler/Netskope).
3. **One clean zero-trust authority (and zero cloud kill-switch):** Instead of splitting membership and trust across Tailscale Control and TKA, V2 uses one linear signed hash-chain per pen. The backend (`hogman-registry`) is **provably payload-blind** (opaque keys and encrypted blobs only — never user handles, pen names, Sub-Pen names, or app names), and local LAN servers keep working through ISP or cloud outages.
4. **Real post-quantum encryption everywhere:** Hybrid `X25519 + ML-KEM-768` protects both live QUIC/TLS connections and at-rest pen metadata (`GMK`), closing Harvest-Now-Decrypt-Later today with only a **1.15 KB** wrap fetch per device (verified locally against a signed hash).
5. **Simpler scaling without userspace VPN bottlenecks:** No `100.64.0.1` embedded core box holding every peer in gVisor, no TUN device for web or game sharing, a `GroupID`-partitioned registry schema, and per-`GroupID` isolated relays.
6. **Purpose-built systems architecture:** One clean Rust workspace on direct-first QUIC, a linear signed authority log backed by a short **Quint** formal proof, `FROM scratch` sealed containers, dedicated pen-domain + Public Suffix List isolation, single-SAN certs with triple-lock SNI/`Host` verification, reproducible benchmarks, and zero academic bloat (no custom LKH trees, no multi-writer DAGs, no voucher ledgers).

---

## 2. System Overview

```mermaid
flowchart LR
    subgraph ClientV2["Client Device (1 Rust Binary — Lazy Per-Active-Pen iroh Endpoints)"]
        BV2["Browser + Ext (Read-Only Native Host / PAC) + Direct 127.0.0.1 Admin Tab\nMobile V2.0: VPN-Free Per-(Pen,SubPen) WKWebView / Android WebView"] -->|"Per-pen 127.0.0.1 port\n16 KiB PQ CONNECT SNI"| HogV2["hogman (Rust + iroh 1.x + tls-aws-lc-rs)\n1 Lazy iroh::Endpoint per Active Pen (HKDF key)\nLinear Auth Log + Dedicated ALPN_GAME Conn + 6B Framer\nAuthed Loopback CONNECT-Only Proxy Forwarder"]
    end

    subgraph BackendV2["Key-Aware, Payload-Blind Backend (Rust Registry + Relay; Go Ops/Billing/ns1)"]
        REGV2["hogman-registry (Rust, Single Instance, GroupID-Partitioned Schema)\nLinear Layer-0 Log + 1.15 KB GMK Wraps + 30d Retention + V2 Billing Proofs"]
        RelV2["hogman-relay (Rust RelayedStream Router + Standalone noq QAD)\nPer-GroupID DashMap + V3 EndpointId Auth + 1 WS/Peer + Rolling Byte Caps"]
        NS1V2["ns1.hogman.network (Go)\npen_slug->GroupID + Revocable CertGrant + GTS EAB -> mTLS -> Registry"]
        OPSV2["signup-web / ops CLI (Go)\nEd25519 V2 GroupID Proofs -> Pinned mTLS -> hogman-registry"]
    end

    subgraph HostV2["Host Server (Rust hostd + hogman-acme + 3-Container Sealed Sidecar)"]
        HDV2["hostd (Per-Hosted-Pen iroh Endpoint)\nTriple-Lock + RFC 9113 + Set-Cookie Guard + Per-Scope Cancel\nLocal-Only Upstreams + cap-std + Direct-Only ALPN_GAME Barrier"] --> AppsV2["Web Apps / Folders / LAN IoT / Games"]
    end

    HogV2 <-->|"Direct PQ QUIC mTLS (Ed25519 + X25519MLKEM768)\nWeb Streams + Dedicated ALPN_GAME Conn (Same Endpoint)"| HDV2
    HogV2 -.->|"Authed pubkey + log + 1.15 KB wrap"| REGV2
    HDV2 -.->|"Authed pubkey + log watch stream"| REGV2
    REGV2 -.->|"Sequenced ArcSwap ACL push"| RelV2
    HogV2 -.->|"Fallback ciphertext (V3 EndpointId auth)"| RelV2
    RelV2 -.->|"Fallback ciphertext (V3 EndpointId auth)"| HDV2
    HDV2 -.->|"Scoped CertGrant + PoP + EAB"| NS1V2
    NS1V2 -.->|"Role-scoped pinned mTLS HTTP JSON"| REGV2
    OPSV2 -.->|"Role-scoped pinned mTLS HTTP JSON"| REGV2
```

### Repo & Language Boundary
- **No new repos:** V1 is preserved cleanly via branch `v1` and tag `v1-final` in `galderwood/hogman`.
- **One Rust workspace (`galderwood/hogman`):** Everything that speaks the V2 protocol lives in Rust (`hogman-dag`, `hogman-net`, `hogman-acme`, `hogman-cli`, `hogman-hostd`, `hogman-mobile`, `hogman-registry`, `hogman-relay`).
- **Hosted Go ops services:** `signup-web`/Stripe, ops CLI, `ns1` DNS-01, and ops scans stay in Go and talk to `hogman-registry` over **role-scoped pinned mTLS internal HTTP JSON** (`verify-acme-grant`, `set-plan-tier`). Zero CBOR in Go, zero cross-language canonicalization drift.

---

## 3. Rust Workspace Layout (`galderwood/hogman`)

| Crate | Responsibility |
|---|---|
| `hogman-dag` | Canonical RFC 8949 CBOR codec, linear Layer-0 signed auth log, 1 Primary Owner + 24-word offline recovery + `RotateOwner` rollback + co-signed `RotateRecoveryKey`, single pen key `GMK` hybrid `X25519 + ML-KEM-768` wrapping, domain-separated 2-step invites, atomic `relink`, and `RevokeGrant`. |
| `hogman-net` | Internal traits isolating `iroh`/`noq`, lazy per-active-pen `iroh::Endpoint` manager (`tls-aws-lc-rs`, V3 relay pinning), authenticated `CONNECT`-only loopback corporate proxy forwarder, authoritative `allowed_relay_urls` sync, and dedicated `ALPN_GAME` `Connection` + 6-byte UDP framer. |
| `hogman-acme` | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`): LE -> lazy GTS failover via `ns1` `POST /v1/eab`, directory-checked ARI `replaces`, atomic storage + NFS lockfile fallback, deleted-share cert GC, single-SAN certs only. |
| `hogman-cli` | Desktop client daemon (`hogman`), blind `CONNECT` PQ SNI-pinning proxy, direct `http://127.0.0.1:<ephemeral>/` pairing-code Admin UI (with pre-`hyper` `Cookie:` discard filter), minimal read-only Native Messaging host for Chrome/Firefox port discovery, `hogman doctor`, game client, CLI. |
| `hogman-hostd` | Host daemon (`hogman-hostd`) + zero-internet `FROM scratch` `musl` 3-container sealed sidecar (`hogman-sidecar` + `hogman-bridge`), RFC 9113 triple-lock + `Set-Cookie` guard, local-only upstream SSRF defenses, instant per-`(peer, scope)` cancellation, `cap-std` confined static folders, server-side Direct-Only game barrier. |
| `hogman-mobile` | Single C-ABI static/dynamic library (`libhogman.a` for iOS 17.0+, `libhogman.so` 16 KiB-aligned for Android) powering V2.0 VPN-free per-`(pen_id, subpen_id)` `WKWebView` & Android `WebView`. |
| `hogman-registry` | Single-instance Rust authority & encrypted blob store with a `GroupID`-partitioned schema (zero cross-pen joins): linear log serializer (`seq == current + 1`), 30-day retention, `1.15 KB` wrap blob store, out-of-line Checkpoint blobs, overwritten `RevocationAck` rows, sequenced ACL pushes to relays, pinned mTLS internal API (`verify-acme-grant`, V2 `GroupID` billing proofs). |
| `hogman-relay` | Zero-fork relay built directly on `pub RelayedStream<S>` + `pub handshake::serverside_url_bound` + `pub PingTracker` (per-`GroupID` routing map, V3-only `EndpointId` auth via `ArcSwap`, atomic 1 WS/peer, per-device token bucket + per-pen rolling byte cap) plus a standalone ~100-line `noq` QAD `:7842` listener. |

---

## 4. Core Architecture & Hardened Contracts

### 4.1 Authority Log, `GMK` Encryption & Recovery (`hogman-dag`)
1. **Linear Hash-Chained Layer-0 Auth Log (Zero Multi-Writer DAGs):**
   - Each pen has one strict linear hash chain (`seq = 1, 2, 3...`, each entry hashing `prev_hash`) serialized by `hogman-registry` (`seq == current + 1`; rare millisecond collision returns `409 Conflict`, client refreshes 1 entry and retries).
   - **Layer-0 cleartext auth spine contains zero human names:** only `GroupID`, `owner_epoch`, `recovery_epoch`, `pk_owner`, `pk_recovery`, `ek_recovery`, `enc_dk_recovery`, active/revoked per-pen HKDF `device_pubkeys` + unique PoP-verified `ek_x25519` (small-order rejected) & FIPS 203-validated `ek_mlkem`, `host_pubkeys`, Sub-Pen membership lists (by opaque `device_pubkey` — enforced cryptographically by `hostd`), Owner-delegated `SubPenAdmin` grants + salted `dns_scope_commit`s, `RotateOwner`, `RotateRecoveryKey`, `RevokeGrant(grant_id)`, Checkpoints, and `GMK` rotation headers.
   - **Encoding & Agility:** Canonical RFC 8949 CBOR (unsigned body hash, small integer keys, no floats/indefinite lengths/tags/duplicates, decode-time canonical round-trip check), Ed25519 `verify_strict`, and monotonic `min_sig_alg` / `min_wrap_alg` floors + per-key `key_alg` (ready for future hybrid `Ed25519 + ML-DSA` without downgrade risk).
   - **Sub-Pen Admins:** May add/remove existing pen members in their delegated Sub-Pen and manage Sub-Pen shares on the linear chain; **cannot kick other Layer-0 `SubPenAdmin`s** (only the Primary Owner revokes `SubPenAdmin` grants).
2. **Single Pen Key (`GMK`) & `1.15 KB` Per-Device Wraps:**
   - One pen metadata key **`GMK`** encrypts member handles, pen/device display names, Sub-Pen names, and share definitions using **`XChaCha20-Poly1305`** (random 192-bit nonce, full AAD covering `group_id`, `owner_epoch`, `gmk_epoch`, `seq`, `author_pubkey`).
   - On every kick, `relink`, `RotateOwner`, or `RotateRecoveryKey`, the writer emits a fresh `RotateGMK` containing a **complete re-encrypted pen directory snapshot**, **`key_commit = BLAKE3("hogman-v2-key-commit" || group_id || owner_epoch || gmk_epoch || GMK)`**, and an explicit mandatory **`recovery_wrap`** to `ek_recovery`.
   - Each active device's `~1.15 KB` hybrid **`X25519 + ML-KEM-768`** envelope (full-transcript bound X-Wing-style KEM combiner + AEAD AAD, backed by `aws-lc-rs::kem::ML_KEM_768` and `aws-lc-rs::agreement::X25519`) is stored out-of-line on `hogman-registry` keyed by `(group_id, gmk_epoch, device_pubkey)`. On `AddDevice`, the Owner wraps the current `GMK` for the new device right in the same linear op. Every device downloads **only its own `1.15 KB` envelope** and fails closed unless `BLAKE3(... || unwrapped_GMK) == key_commit`.
3. **Ownership, 24-Word Recovery & Theft Rollback:**
   - `sk_owner` is local, non-syncable OS Keychain material (`kSecAttrSynchronizable = false` / `ThisDeviceOnly` on Apple; non-roaming local DPAPI on Windows), strictly separate from hot per-pen HKDF `sk_transport`. Before POSTing an op, the client persists the exact signed bytes locally so retries are identical; an Owner's second device joins as a normal device or Sub-Pen Admin (never cloning `sk_owner`).
   - A standard **24-word offline recovery phrase** (stored anywhere by the user — zero vendor tie) derives `sk_recovery` and `KEK_recovery`, AEAD-encrypting a hybrid `dk_recovery` stored in Genesis.
   - **`RotateOwner(epoch+1, pk_owner_new, rollback_to_seq, revoked_device_pubkeys)`:** Signed by `pk_recovery` (accepted directly by `hogman-registry` + out-of-band bundle import). Discards all old-epoch entries at `seq > rollback_to_seq` (including any thief Checkpoints), atomically revokes the stolen device key, and forces `RotateGMK`. `hogman-registry` retains superseded log entries and wrap blobs for **30 days** so rollback always has pre-theft history. On `RevokeDevice(self)`, clients and `hostd` immediately disconnect, zero `GMK`, and purge WebView caches into a **Quarantined** state **without deleting their pen identity keypair or `pk_recovery` pin** until explicit user removal — allowing seamless recovery after `RotateOwner`.
   - **`RotateRecoveryKey`:** Requires **both `pk_owner` and `pk_recovery` co-signatures**, stores `(recovery_epoch+1, pk_recovery_2, ek_recovery_2, enc_dk_recovery_2)`, and atomically forces `RotateGMK`.
   - **Equivocation & Checkpoints:** Equivocation checks scope strictly to the active `owner_epoch` (two valid entries at the same `seq` freeze the pen until `RotateOwner`; retired owner keys cannot freeze `epoch+1`). Checkpoints point to an out-of-line blob (`checkpoint_blob_hash`) holding the active roster, monotonic `revoked_pubkeys`, `revoked_grants`, and active recovery params (~200 B log entry); compaction never prunes Genesis, `RotateOwner`, or `RotateRecoveryKey` entries.
   - **Recovery Epoch Attestations & High-Water Marks (Documented Residual Exposure):** `Genesis`, `RotateOwner`, and `RotateRecoveryKey` each embed a mandatory recovery-signed `FreshnessAttestation` (carried forward into `CheckpointBlob` and `AcmeGrantProofBundle`) proving recovery-key authorization of every `(group_id, owner_epoch, recovery_epoch)` transition and parent/Genesis anchor. `hogman-cli`, `hogman-hostd`, `hogman-mobile`, and `ns1` enforce strict `(owner_epoch, recovery_epoch)` equality and persisted monotonic `(max_attestation_owner_epoch, max_attestation_recovery_epoch)` high-water marks; these pinned freshness checks **ignore wall-clock time** (never rejecting on `now >= attestation.expires_at_unix` or clock skew) so steady-state syncs and ACME certificate renewals keep working past Day 90 without bringing the 24-word offline recovery phrase online. **Residual truncation exposure:** a compromised registry that withholds `RotateOwner(N+1)` and serves a retired epoch-`N` checkpoint or rotation chain can still present epoch `N`'s original embedded attestation to (1) an already-enrolled client or `hostd` that was offline across the owner rotation, (2) **`ns1` (`challenge-dns`)** for any never-seen group or any group between `RotateOwner(N+1)` and its first post-rotation verified `ns1` request (matching `challenge-dns/README.md`), or (3) a first-pin verifier whose initial pin `min_owner_epoch` is below the current epoch (for `hogman-mobile`, the first pin comes from the host-supplied `PenGenesisPin`). New joiners are protected **only** when enrolling via an owner-signed `InviteBundle` minted at the current `owner_epoch` by a non-compromised owner (which carries the current `owner_epoch`, `active_pk_owner`, and `owner_dir_seq` as the initial pin enforced immediately by `hogman join`; unsigned invites cap `min_owner_epoch` to `1`).
4. **Invites, Relink & Local-First Revocation (Zero Cloud Kill-Switch):**
   - 2-step invites split `invite_secret` into `submit_token = BLAKE3("hogman-v2-invite-submit" || invite_secret)` (Owner registers `BLAKE3(submit_token)` + TTL on `hogman-registry` for Step-2 POST auth) and `bind_key = BLAKE3("hogman-v2-invite-bind" || invite_secret)` (never sent to registry; MACs `(group_id, invite_id, pk_device, ek_x25519, ek_mlkem)` + invitee PoP; deleted on countersign).
   - `relink` is strictly Owner-signed, appends `pk_old` to `revoked_pubkeys`, and rotates `GMK`.
   - `RevocationAck` lives outside the log as a single overwritten signed receipt row per `(group_id, host_pubkey)`.
   - **Zero cloud kill-switch:** Online `hostd` receives kicks in `<1s` over its persistent watch stream to `hogman-registry`; offline/LAN `hostd` accepts direct Owner->`hostd` kick pushes (`<1s`) and automatic peer gossip of self-verifying signed Layer-0 log entries. No fail-closed offline timeout.

### 4.2 Transport, Gaming, Relay & Corporate Proxy (`hogman-net`, `hogman-relay`)
1. **`iroh 1.7+` Base Configuration:**
   - Depend on `iroh` with `default-features = false` + `tls-aws-lc-rs` (default non-FIPS `aws-lc-rs` build — do not claim `"FIPS-validated"` unless built with `fips`) + `platform-verifier`.
   - Build with `Endpoint::builder(presets::Minimal)` + `.clear_address_lookup()` + `RelayMode::Custom(allowed_relays)` (zero public `n0` leakage) + `.min_relay_protocol_version(RelayProtocolVersion::V3)` + `.ca_tls_config(CaTlsConfig::system().with_extra_roots(ssl_cert_file_certs))` (desktop/server; Android uses OS cert store) + `.net_report_config(NetReportConfig { https_probes: true, captive_portal_check: false })`. Isolate `iroh`/`noq` behind internal traits in `hogman-net`.
2. **Direct-Only Gaming (`ALPN_GAME`) & 6-Byte UDP Framer:**
   - Open a dedicated **`ALPN_GAME` `Connection` on the SAME per-pen `Endpoint`** via `Endpoint::connect_with_opts(addr, ALPN_GAME, ConnectOptions::new().with_transport_config(game_cfg))` (never spawn a second `Endpoint`, which would self-evict on the relay): **`5s` idle / `1s` keepalive**, clamped **`send_window` & `stream_receive_window` `128-256 KiB`**, **`datagram_send_buffer_size <= 32 KiB`**. `hostd` enforces `ALPN_GAME` rules post-`incoming.await` (since `Incoming::decrypt().alpns()` is `None` on multi-packet PQ ClientHellos).
   - Enforce an authoritative **5 s Direct-Path Barrier** on both client and `hostd` (1 retry at 2.5 s; Symmetric-to-Symmetric NAT fails closed with **0 game bytes relayed**). Watch `conn.path_events()` on both sides: on direct-path `PathEvent::Closed` or `PathEvent::Selected(relay)`, immediately `conn.close()` (bounding transient spillover strictly to `<= 256 KiB`) and open a fresh `ALPN_GAME` `Connection` (immediately invoking `trigger_holepunching()`, bounded by 5 s `HOLEPUNCH_ATTEMPTS_INTERVAL`).
   - App-level UDP fragmentation over `send_datagram()` uses a **6-byte header `[u32 msg_id][u8 idx][u8 total]`**, `total <= 16` (`<= 18 KiB`), 64-slot / 256 KiB O(1) ring, 250 ms expiry, and `chunk_cap = min(mds - 6, 1140)`.
3. **Zero-Fork `hogman-relay` & Standalone `noq` QAD:**
   - Do not use stock `iroh-relay` `Clients::register`. Mount a ~300-line per-`GroupID` routing loop (`DashMap<GroupID, DashMap<EndpointId, PeerHandle>>`) directly on **`pub RelayedStream<S>`** + **`pub handshake::serverside_url_bound`** + **`pub PingTracker`** (replicating `WsBytesFramed`'s `tokio_websockets` pong-flood workaround).
   - Reject `< ProtocolVersion::V3` (prevents SSL-MITM downgrade to v2 while preserving MITM-safe `SignedChallenge`).
   - Authenticate via `iroh`'s Ed25519 `EndpointId` handshake against an `ArcSwap` `(device_pubkey -> GroupID, tier, active)` table fed by one `seq`-ordered push stream from `hogman-registry` (synchronous ~500 ms push on `AddDevice`, 60 s reconciliation; gate `:443` `sd_notify("READY=1")` on initial snapshot load with signed on-disk fallback). On `home_relay_status().auth_denied_reason()`, clients verify DAG revocation and shut down the revoked pen's `Endpoint` (no 16 s forever-retry storm).
   - Enforce atomic **1 active WS per `EndpointId`** (dropping/aborting prior task immediately), outer `hyper` per-IP accept caps, `Ping` rate cap, `Status::RateLimited` emission, uninterrupted `Pong` reads while shaping/dropping over-cap datagrams, simple **per-device token bucket + per-pen rolling byte cap** (all WS payload bytes counted), Free-pool cap reserving `>= 30%` for Paid, exact empty-`GroupID` reaping, and **1 pinned `relay_id` per Free pen** (`hogman-registry` returns authoritative `allowed_relay_urls` on sync; `hogman-net` reconciles `RelayMap` strictly).
   - Run a ~100-line standalone `noq::Endpoint::server` QAD `:7842` listener (`ALPN_QUIC_ADDR_DISC`, `send_observed_address_reports(true)`, classical X25519, `incoming.retry()`, `max_incoming(1024)`, per-IP cap=2, **60 s idle / 5 min max + 4,096 conn cap** preserving instant NAT-rebind push while staying DoS-hardened).
4. **Authenticated `CONNECT`-Only Loopback Corporate Proxy Forwarder:**
   - Never call `iroh`'s `.proxy_from_env()`. Bind `.proxy_url("http://hogman:<hex64>@127.0.0.1:<ephemeral>")`, constant-time verifying and stripping `Proxy-Authorization` before upstream.
   - Because `captive_portal_check` is `false`, the forwarder accepts **ONLY `CONNECT <configured_relay>:443`** and rejects **all** plain HTTP, IP literals, loopback, RFC 1918, and IMDS (`<= 64` sockets). Run preflight `/ping` diagnostics on connect failure, and never log raw `Endpoint`/`Proxy` `Debug` or error strings.

### 4.3 Domain Isolation, `ns1`, Billing, `hostd`, Admin UI & Mobile
1. **Dedicated Pen Apex (`p.hogpen.network`), Pre-Launch LE Gate & Flattened URLs:**
   - Host all user pens on dedicated pen apex **`p.hogpen.network`** (on dedicated domain `hogpen.network`, delegated via `NS p.hogpen.network -> ns1.hogman.network`; apex `CAA`: `0 issue "letsencrypt.org; validationmethods=dns-01"`, `0 issue "pki.goog; validationmethods=dns-01"`, `0 issuewild ";"`) with **zero** Hogman billing, signup, auth, or docs pages (`signup.hogman.network` keeps `__Host-` cookies + `Sec-Fetch-Site: same-origin`; never set HSTS `includeSubDomains`/preload on `hogpen.network` or `p.hogpen.network`).
   - **Pre-Launch Ops Gate:** Secure Let's Encrypt per-registered-domain rate-limit override approval for `hogpen.network` + sized GCP/GTS fallback quota (preserving V1 `CDNS_PSL_TXT`, `CDNS_LE_WEEKLY_ALLOWANCE`, `CDNS_PAID_WEEKLY_RESERVE_FLOOR`) *before* public launch, since PSL `PRIVATE` declines brand-new domains; publish `_psl.p.hogpen.network` and submit `p.hogpen.network` to PSL once eligible.
   - **URL Grammar:** `<share>--<pen>.p.hogpen.network` and `<share>--<subpen>--<pen>.p.hogpen.network` matching `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`, **no `--` inside any slug**, **`len(share) >= 3`**, **`len(pen) >= 3`**, `len(subpen) >= 1`, total label `<= 63` (`share <= 20`, `subpen <= 19`, `pen <= 20`), reserved share slugs blocked (`home`, `admin`, `console`, `ns*`, `_psl`, `_dmarc`). Mathematically guarantees positions 3-4 are never `--` (zero RFC 5890/5891 `errInvalidRLDH` or `xn--` Punycode collisions).
   - **Routing & Privacy Honesty:** Static 1-line PAC rule per pen (`host.endsWith("--" + pen + "." + apex)`, rejecting any `.` before `.p.hogpen.network`) works identically across Safari, Chrome, Firefox, Snap, and Flatpak. Warn before enabling >1 pen per browser profile pre-PSL. Document plainly that readable share names appear in CT logs and public DNS/link unfurlers; `ns1` serves strict `NXDOMAIN` (zero `A`/`AAAA`/`HTTPS`/`SVCB`, 60 s SOA `MINIMUM`, zero share-label query logging).
2. **`ns1` DNS-01, GTS EAB & V2 `GroupID` Billing:**
   - Run a **single `hogman-registry` instance** in V2.0 with a `GroupID`-partitioned schema (zero cross-pen joins, trivially shardable later if needed) exposing role-scoped pinned mTLS endpoints (`ns1` vs. `billing`).
   - `ns1` enforces strict single-label between `_acme-challenge.` and `.p.hogpen.network`, permanently binds `pen_slug -> GroupID`, verifies salted Layer-0 `dns_scope_commit` (for Sub-Pen Admins) + long-lived Layer-0-revocable `grant_id` (`RevokeGrant`) live with `hogman-registry` (zero positive caching), verifies strict action/value/nonce-bound `host_pubkey` PoP (`+/-60 s`, single-use nonce), separates **DNS wire `answerTTL = 5s` / `negTTL = 5s`** from **in-memory crash-orphan retention `90-120s`** (+ immediate `DELETE` on completion + live `revoke-host` purge), and ports V1 `POST /v1/eab` (PoP-authed, per-`GroupID` hourly/weekly caps, `mailto:`) + ACME quotas keyed by `GroupID`.
   - `hogman-registry` `set-plan-tier` verifies V2 domain-separated Ed25519 **`hogman-payment-proof-v2`** / **`hogman-cancel-confirmed/v2`** proofs binding **`group_id`** (storing `metadata.group_id` on Stripe — stops leaking pen slugs to Stripe) + monotonic seq/nonce + V1 `AppliedEvents`/`ReplacedSubs` idempotency. Paid->Free downgrades grandfather existing members (blocking new admissions until `<=` Free cap, enforcing Free relay-pin & ACME caps immediately).
3. **Blind `CONNECT` Proxy, `hostd`, 3-Container Sidecar & `hogman-acme`:**
   - **Blind `CONNECT` proxy:** Accept ONLY `CONNECT <single-label>:443`, tee raw bytes (`<= 16 KiB` / `<= 16` records / 5 s) through `rustls::server::Acceptor`, enforce exact `CONNECT host == ClientHello SNI`, and flush the entire raw buffer verbatim to the `iroh` bi-stream (preserving trailing / TLS 1.3 0-RTT bytes).
   - **`hostd`:** Enforce RFC 9113 `:authority == Host == SNI == stream_target` (`421` on mismatch), strip/reject upstream `Set-Cookie` headers whose `Domain=` is wider than the exact share FQDN, keep upstream targets strictly local config (never settable from remote log) + V1 IMDS/link-local/public-IP SSRF & DNS-rebinding dial check + unconditional `X-Hogman-*`/`X_Hogman_*` ingress strip, register pre-ACL per-`(peer, scope)` `CancellationToken` wired to `iroh` `send.reset()`/`recv.stop()`, upgraded `wss://` copy tasks, and upstream `AbortHandle`s (+ full `conn.close()` on Root-Pen kick), per-peer conn/stream caps + 5 s TLS / 10 s header timeouts, `Origin-Agent-Cluster: ?1`.
   - **Static folders (`cap-std >= 3.4.6 / 4.0.3`):** Pre-reject `:`, `\`, NUL, trailing `/`; Unix `O_NONBLOCK` + `file_type().is_file()`; port V1 `Content-Disposition: attachment`, sandbox CSP, `nosniff`, `X-Frame-Options: DENY`, `Set-Cookie` strip, `noDotfiles` symlink-safe walk, and single-range-only `Range:` cap.
   - **Zero-internet Docker sidecar:** Preserve V1's default **3-container `hogman-sidecar` + `hogman-bridge`** (`FROM scratch` `musl`, `cap_drop: ALL`, `read_only`, `0700`/`0600`, exact UID `65532` `SO_PEERCRED`, `O_NOFOLLOW`; optional `0750`/`0660` shared-GID for direct Unix sockets). Honor runtime `SSL_CERT_FILE` / optional `:ro` host CA bind-mount ahead of baked Mozilla CAs + `webpki-roots`, warning if baked CAs are >12 months old.
   - **`hogman-acme`:** 1 LE + 1 lazy GTS account per `hostd`/pen, failover strictly on 429/5xx/outage, ARI `replaces` gated on CA directory `renewalInfo` + matching `(CA, account)` with 1-shot fallback on `400`/`403`/`409`, atomic temp+fsync+rename, warn on `tmpfs`/ephemeral `/var/lib/hogman`, stale-timed (5 min) `O_CREAT | O_EXCL` lockfile fallback on NFS/SMB `flock` `ENOLCK`/`EOPNOTSUPP`, deleted-share cert GC.
4. **Local Admin UI, Browser Extension & V2.0 VPN-Free Mobile:**
   - **Admin UI:** Open `http://127.0.0.1:<ephemeral>/` directly (zero secrets in URL/`argv`/temp files; never invoked from public web pages) behind a ~40-line **pre-`hyper` streaming `AsyncRead` filter** discarding `Cookie:` lines in O(1) RAM (2 MiB discard cap; non-Cookie headers `<= 16 KiB`, `<= 32` conns, 5 s timeout). Pin `Host == 127.0.0.1:<port>`, emit `X-Frame-Options: DENY`, strict `CSP: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; connect-src 'self' ws://127.0.0.1:<port>`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Authenticate with a pairing code (`>= 64` bits, or single-use 120 s TTL / max 5 global attempts -> invalidate & regenerate) over genuine `Sec-Fetch-Site: same-origin` `POST /api/login` -> `sessionStorage` 256-bit Bearer + WS `Origin`/`Sec-Fetch-Site: same-origin` + first-frame auth. Use Windows `SO_EXCLUSIVEADDRUSE` and CLI/tray confirmation for high-privilege Owner mutations.
   - **Browser extension:** Retain V1's minimal **read-only Native Messaging host (`network.hogman.browser`)** strictly for pushing active pens' ephemeral loopback ports to Chrome/Firefox (verified via `0600` local Unix socket / named pipe), keeping OS PAC as Safari/Snap/Flatpak fallback (`hogman doctor` checks Safari iCloud Private Relay).
   - **Mobile (V2.0 strictly VPN-free):**
     - **iOS (17.0+ min):** `WKWebsiteDataStore(forIdentifier:)` isolated per **`(pen_id, subpen_id)`**, disable `RTCPeerConnection` & `window.WebTransport` via `WKUserScript` (noting Web Worker caveat), same-port foreground resume re-bind + `network_change()` + `webViewWebContentProcessDidTerminate` recovery, Quarantined remote-kick teardown + store purge, codified `Info.plist` ATS config.
     - **Android:** Gate VPN-free mode on **both** `WebViewFeature.MULTI_PROFILE` **and** `WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS`; serialize pen switches (`destroy Pen A WebViews -> close Pen A port -> await setProxyOverride(Pen B) -> create Pen B WebView`); 16 KiB ELF-aligned `.so` (`-Wl,-z,max-page-size=16384`).
   - **Supply chain & V1->V2 cutover:** Enforce `cargo deny` + daily advisory checks, and domain-separate V2 release (`hogman-client-release-v2`) and promotion (`hogman-client-promote-v2`) dual Ed25519 + ML-DSA-87 signatures. Legacy V1 clients fail closed on V2 release signatures after cutover and must reinstall V2 cleanly.

---

## 5. V2.0 Scope vs. Clean V2.1 Deferrals

| In V2.0 | Deferred Cleanly to V2.1 (Zero Protocol Breakage) |
|---|---|
| Pens + 1-level Sub-Pens (Sub-Pen access control enforced cryptographically by `hostd`) | Private `SMK` Sub-Pen metadata encryption + `--private-name` (`x<26-base32>`) opaque URLs |
| Linear Layer-0 hash-chained log + 1 pen key (`GMK`) + hybrid `X25519 + ML-KEM-768` + 24-word recovery + `RotateOwner` rollback + co-signed `RotateRecoveryKey` | Multi-shard `hogman-registry` deployment (only if passing ~100k pens; schema is already `GroupID`-partitioned) |
| Single `hogman-registry` instance + zero-fork `RelayedStream` per-`GroupID` `hogman-relay` + standalone `noq` QAD | Optional split-tunnel mobile VPN (`NEPacketTunnelProvider` / `VpnService` + `198.18.0.0/15` fake-IP split-DNS + clamped `smoltcp` + physical-iPhone 50 MiB stress gate) |
| Dedicated `p.hogpen.network` (`NS -> ns1.hogman.network`) + readable `<share>--<pen>` / `<share>--<subpen>--<pen>` + `hogman-acme` + `ns1` | Full corporate OS PAC/WPAD + WinHTTP/SSPI / GSSAPI `407` Negotiate/NTLM + SOCKS5 (drops into V2.0 loopback forwarder) |
| Direct-Only Game Port Shares (`ALPN_GAME` conn + 6B UDP framer) + 3-container sealed sidecar + direct `127.0.0.1` Admin UI + read-only Native Messaging port discovery + VPN-free mobile | LKH / OpenMLS wrap upgrade (only if 500-device PQ kicks ever matter) & hybrid `Ed25519 + ML-DSA` signatures (monotonic `min_sig_alg` ready) |

---

## 6. Pre-Build Gate Status & Gate 5 Quint Invariants

| Gate | Status | Key Outcome / Remaining Verification |
|---|---|---|
| **Gate 1: Mobile iOS (`phys_footprint`, cross-compile, `WKWebView`)** | **PASS (Sim + `aarch64-apple-ios`)** | `6.84 MiB` (`7.28 MiB` peak) for 2 active pens; `tls-aws-lc-rs` iOS build clean; `WKWebView` isolation/`wss://`/download/`<video>` PASS on iOS Sim. *Physical tethered iPhone sign-off (HLS `.m3u8`, PiP, `RTCPeerConnection`/`WebTransport`, foreground re-bind, Wi-Fi AP DNS `tcpdump`) required once Apple Developer signing is active.* |
| **Gate 2: Direct-P2P Gaming + UDP Framer + NAT Rebind + Symmetric Barrier** | **PASS** | Beat V1 on Minecraft TCP (`0` stutters vs `10-14`) and saturated 1300 B Valheim/Bedrock UDP (`4.8` vs `12.8 ms` jitter, `0` `TooLarge`); Symmetric NAT failed closed (`0 B`); Cone-NAT UDP flush recovered in `81 ms`. |
| **Gate 4: Lossy Relay + Corporate Proxy Gauntlet** | **PASS** | Beat V1 prod DERP (`q=512`) at 2% RT loss (`2.37` vs `1.98 Mbps`, `0` vs `16` stalls >1 s) and 5% RT loss (`1.23` vs `1.11 Mbps`, `6` vs `23` stalls >1 s); `mitmproxy` SSL inspection PASS out-of-the-box (`iroh-relay-v3` `SignedChallenge`); loopback `Proxy-Authorization` verified end-to-end. |
| **Gate 3: Pure-Rust `hogman-acme` + PQ `ClientHello` Proxy + Triple-Lock `hostd`** | **Pending** | Validate `instant-acme` + directory-checked ARI + LE/GTS EAB (`POST /v1/eab`) + fragmented PQ `ClientHello` raw-byte tee (`CONNECT host == SNI`) + RFC 9113 `421` + `Set-Cookie` strip + pre-ACL `wss://` teardown + pre-`hyper` `Cookie:` discard filter. |
| **Gate 5: Formal Quint Model of V2 Authority & Recovery** | **Pending** | Prove the **5 crisp invariants** below (~200-line Quint spec) before writing production `hogman-dag` code. |
| **Gate 6: 6-Target + Mobile `tls-aws-lc-rs` Cross-Build & CI-Minute Benchmark** | **Pending** | Measure cold/cached builds and CI budget across `darwin-{arm64,amd64}`, `linux-musl-{arm64,amd64}`, `windows-{amd64,arm64}`, `FROM scratch` sidecar, iOS XCFramework, Android 16 KiB `.so`, and `cargo deny`. |
| **Pre-Launch Ops Gate: `p.hogpen.network` LE Rate-Limit Override + GTS Quota** | **In Progress (`hogpen.network` registered)** | Dedicated domain `hogpen.network` registered (`NS p.hogpen.network -> ns1.hogman.network`; apex `CAA`: `0 issue "letsencrypt.org; validationmethods=dns-01"`, `0 issue "pki.goog; validationmethods=dns-01"`, `0 issuewild ";"`). Remaining before public launch: secure Let's Encrypt per-domain rate-limit override + sized GCP/GTS fallback quota; publish `_psl.p.hogpen.network` and submit `p.hogpen.network` to PSL once eligible. |

### Gate 5 (Quint) Mandatory Invariants (5)
1. `InvLinearChainAndEquivocation` — Strict linear `seq = prev + 1` hash chain; two valid conflicting entries at the same `seq` in the active `owner_epoch` freeze the pen until `RotateOwner` (retired-epoch forks ignored).
2. `InvRecoveryCompleteness` — Lost primary laptop -> `KEK_recovery` + `pk_recovery` restores `GMK` via mandatory `recovery_wrap`; co-signed `RotateRecoveryKey` rotates `GMK` and is never compacted away.
3. `InvTheftRollbackSafety` — `RotateOwner(epoch+1, pk_owner_new, rollback_to_seq, revoked_device_pubkeys)` discards all old-epoch entries `> rollback_to_seq` (including thief Checkpoints), atomically revokes the stolen device key, rotates `GMK`, and succeeds within the 30-day retention window.
4. `InvCheckpointAndRevocationSafety` — Out-of-line Checkpoints preserve monotonic `revoked_pubkeys` + `revoked_grants` + active recovery params; compaction never prunes Genesis, `RotateOwner`, or `RotateRecoveryKey` entries and never resurrects revoked keys outside a valid `RotateOwner` rollback; Sub-Pen Admins cannot kick other Sub-Pen Admins.
5. `InvAlgFloorAndDnsScope` — Monotonic `min_sig_alg`/`min_wrap_alg` + per-key `key_alg` prevent downgrade; salted Layer-0 `dns_scope_commit` + Layer-0 `RevokeGrant(grant_id)` + `--`-free `<share>--<subpen>--<pen>` (`len(share) >= 3`, `len(pen) >= 3`) prevent cross-pen, cross-Sub-Pen, and deleted-share ACME hijacks.
