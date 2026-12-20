# Hogman Architecture

Hogman lets a private group ("pen") share HTTPS web apps, static folders, and direct peer-to-peer game servers over direct-first post-quantum QUIC (`iroh` + `aws-lc-rs`). Devices open shared web apps in normal browsers using real single-SAN HTTPS certificates under `*.p.hogpen.network`, without installing an OS-wide VPN client, while the hosted registry and relay services remain payload-blind.

---

## 1. System Overview

```mermaid
flowchart LR
    subgraph Client["Client Device (hogman)"]
        Browser["Browser + MV3 Extension (Read-Only Native Host / PAC)\nPen Home Tab\nMobile: VPN-Free Per-(Pen,SubPen) WebView"]
        Cli["hogman\nLazy Per-Active-Pen iroh::Endpoint\nBlind CONNECT PQ SNI Proxy\nhogman vt100 Terminal Console\nLinear Authority Log + ALPN_GAME Client"]
        Browser -->|"Per-pen 127.0.0.1 port\n16 KiB PQ CONNECT SNI"| Cli
    end

    subgraph Hosted["Payload-Blind Hosted Services (Separate Infrastructure)"]
        Reg["hogman-registry\nLinear Layer-0 Log + Encrypted GMK Wraps\n30-Day Rollback History"]
        Rel["hogman-relay\nEndpointId-Authed Ciphertext Relay\nPer-GroupID Routing + QAD"]
        Ns1["ns1 DNS-01 Verifier\npen_slug -> GroupID + CertGrant PoP\nLet's Encrypt / GTS EAB"]
    end

    subgraph Host["Host Server (hogman-hostd)"]
        Hostd["hogman-hostd\nPer-Hosted-Pen iroh::Endpoint\nSingle-SAN TLS + RFC 9113 Triple-Lock\nConfined Folders + ALPN_GAME Barrier + Sealed Sidecar"]
        Apps["Local Web Apps / Folders / Games"]
        Hostd --> Apps
    end

    Cli <-->|"Direct PQ QUIC mTLS (Ed25519 + X25519MLKEM768)\nALPN_WEB + Dedicated ALPN_GAME"| Hostd
    Cli -.->|"Signed log + ~1.2 KB wrap"| Reg
    Hostd -.->|"Signed log watch stream"| Reg
    Cli -.->|"Fallback ciphertext"| Rel
    Rel -.->|"Fallback ciphertext"| Hostd
    Hostd -.->|"Scoped CertGrant + PoP"| Ns1
    Ns1 -.->|"Grant verification"| Reg
```

### Open-Source Boundary

All software that runs on users' machines, servers, browsers, and mobile devices is open source in this repository (`galderwood/hogman`). The hosted payload-blind registry, relay nodes, DNS-01 verifier, and signup service run separately.

| Crate | Type | Responsibility |
|---|---|---|
| `crates/hogman-dag` | Library | Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log, 24-word BIP-39 offline recovery + `RotateOwner` rollback + co-signed `RotateRecoveryKey`, hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wraps, 1-key `hoginv_` invites, `SignedDirectorySnapshot` & `SignedHostShares`, zero-CBOR UTF-8 `ns1` attestations, and strict single-label URL grammar. |
| `crates/hogman-net` | Library | Internal transport traits over `iroh` and `noq`, lazy per-active-pen `iroh::Endpoint` manager (`tls-aws-lc-rs`, `platform-verifier`), authenticated `CONNECT`-only loopback corporate proxy forwarder, authoritative relay-URL sync, and dedicated `ALPN_GAME` direct-only barrier + 6-byte UDP framer. |
| `crates/hogman-acme` | Library | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs` + `rcgen`): single-SAN certs only, Let's Encrypt primary with lazy Google Trust Services (GTS) EAB failover, directory-checked ARI (RFC 9773) `replaces`, immediate TXT cleanup, atomic storage with NFS/SMB lockfile fallback, and deleted-share cert GC. |
| `crates/hogman-cli` | Lib + `hogman` | Desktop client CLI and background daemon (`hogman daemon`), per-pen blind `CONNECT` PQ SNI-pinning proxy, per-user service manager (`launchd` / `systemd --user` / Windows Scheduled Task), live `hogman vt100` terminal console, read-only Native Messaging host, Direct-Only game client, `hogman doctor`, and dual-signed (`Ed25519` + `ML-DSA-87`) self-updater. |
| `crates/hogman-hostd` | Lib + `hogman-hostd` | Host daemon (`serve`), zero-internet `FROM scratch` sealed sidecar (`sidecar` + `bridge`), single-SAN TLS 1.3 reverse proxy with RFC 9113 triple-lock + `Set-Cookie` guard + SSRF dial checks, `cap-std` confined static folder server, Direct-Only `ALPN_GAME` host barrier, and local-first revocation enforcement. |
| `crates/hogman-mobile` | `staticlib` / `cdylib` / `rlib` | Single C-ABI library (`libhogman.a` for iOS 17.0+, 16 KiB-aligned `libhogman.so` for Android) powering VPN-free per-`(pen_id, subpen_id)` `WKWebView` and Android `WebView` isolation over scoped loopback blind `CONNECT` proxies. |

---

## 2. Threat Model & Trust Boundaries

**Trusted components:**
- Each enrolled device's local private keys and the owner's offline 24-word recovery phrase.
- Local host configuration (`hostd.json` and `shares.json`), which solely defines what local ports or folders `hogman-hostd` exposes.
- The local OS and browser profile running the client.

**Untrusted / payload-blind components:**
- **`hogman-registry`:** Sees only opaque `GroupID`s, public keys, sequence numbers, and encrypted blobs. It never sees member handles, pen display names, Sub-Pen names, or share names, and cannot forge membership changes or read directory contents.
- **`hogman-relay`:** Authenticates peers by Ed25519 `EndpointId` and routes end-to-end encrypted QUIC ciphertext within each `GroupID` when direct UDP hole-punching is unavailable. It cannot decrypt web payloads and never carries game traffic.
- **Intermediate networks and corporate proxies:** All peer-to-peer traffic is mutually authenticated post-quantum QUIC/TLS 1.3 (`Ed25519` + `X25519MLKEM768`), and relay connections require `RelayProtocolVersion::V3` with a MITM-safe `SignedChallenge`.

**Explicit boundaries and known limitations:**
- **Certificate Transparency and link unfurlers:** Because Hogman issues real publicly trusted single-SAN HTTPS certificates, readable `<share>--<pen>.p.hogpen.network` and `<share>--<subpen>--<pen>.p.hogpen.network` hostnames appear in public Certificate Transparency (CT) logs and can be seen if pasted into third-party chat link unfurlers. Authoritative DNS (`ns1`) returns `NXDOMAIN` for share hostnames (`A`/`AAAA`/`HTTPS`/`SVCB`) and does not log share-label queries.
- **Multi-pen browser isolation prior to Public Suffix List listing:** Until `p.hogpen.network` is listed in the Public Suffix List (PSL), browsers treat subdomains under `p.hogpen.network` as same-site. Hogman adds defenses including `hostd`'s `Set-Cookie` wider-domain guard, `Origin-Agent-Cluster: ?1`, per-profile extension allowlists (a fresh browser profile auto-enables a sole active pen on first sync, while multi-pen profiles and any subsequently added pens remain opt-in and blocked by default), and a popup warning whenever more than one pen is enabled in a single browser profile. These are mitigations, not isolation: the `Set-Cookie` guard covers HTTP headers only, so script in a proxied web app or a `--trusted-site` folder can still set apex-wide cookies (`Domain=p.hogpen.network`), and shares remain same-site for SameSite purposes until the PSL listing. Default static-folder sites run in an opaque-origin sandbox and are not affected.
- **Residual truncation window across owner rotation:** Documented in Section 3.4 below.
- **Member-initiated `hogman device add` timing metadata:** When an enrolled member runs `hogman device add`, `hogman-registry` observes that authenticated device `X` uploaded a device-add request at time `T`. The uploaded envelope is opaque ciphertext sealed to `owner_ek` and reveals no member handles, device names, or invite secrets.
- **Already-issued certificates after `hogman server disable`:** When an owner revokes hosting permission on a device (`SetDeviceHost(..., is_host = false)`), an honest `hogman-hostd` clears its cached certificates and stops serving as soon as the signed Layer-0 entry reaches `hostd` and peers (via registry watch or client gossip; a withholding registry can delay delivery — see the zero-cloud kill-switch notes in Section 3.5), and `ns1` refuses renewal once it observes the Layer-0 update because all active `CertGrant`s for the device are atomically revoked. A compromised or offline host can still retain an already-issued Let's Encrypt (or GTS) certificate on disk until its expiry (up to 90 days), but peers and clients reject its `SignedHostShares` and connections based on Layer-0 `is_host == false` as soon as the signed Layer-0 entry reaches them.
- **Static release freeze exposure:** `hogman update` rejects rollbacks, version downgrades, and unpromoted prereleases fail-closed, but static signed GitHub Releases do not carry short-lived online timestamps, so an active network adversary can still withhold newer releases.
- **Backup retention after pen deletion:** Deleting a pen purges live state after the 72-hour grace window, but immutable Backblaze B2 Object Lock backups retain prior encrypted snapshots for 28 days before expiring. See Section 3.6.

---

## 3. Authority Log, Encryption & Recovery (`hogman-dag`)

### 3.1 Pen, Member, Device Model & Linear Layer-0 Authority Log

Hogman organizes access around three concepts:

- **Pen:** A private group identified by a deterministic `GroupId` with a single linear Layer-0 authority log and one pen-wide `GMK`.
- **Member:** A person in the pen identified by a human-readable handle in the encrypted Layer-1 directory. A member can have multiple enrolled devices.
- **Device:** An individual machine or phone with its own per-pen Ed25519 identity and hybrid `X25519 + ML-KEM-768` keypair. Each device carries an owner-toggleable `is_host` flag controlling whether it is permitted to run `hogman-hostd` and publish shares (`SetDeviceHost`).

Each pen has a single linear signed hash chain (`seq = 1, 2, 3, ...`, where each entry commits to `prev_hash`) serialized by `hogman-registry` (`seq == current + 1`; concurrent writes return `409 Conflict`, and the client refreshes and retries).

- **Deterministic pen identity:** `group_id` is derived deterministically from Genesis root authority keys (`pk_owner`, `pk_recovery`) via domain-separated BLAKE3, preventing a malicious registry from substituting a forged Genesis under an unpinned ID.
- **Zero human names in the auth spine:** Cleartext Layer-0 entries carry only `group_id`, `owner_epoch`, `recovery_epoch`, `pk_owner`, `owner_ek_hash`, `pk_recovery`, `ek_recovery`, `enc_dk_recovery`, active/revoked per-pen HKDF `device_pubkeys` with Proof-of-Possession-verified `ek_x25519` (small-order points rejected) and FIPS 203-validated `ek_mlkem`, per-device `is_host` state (`SetDeviceHost`), Sub-Pen membership sets (opaque `device_pubkey` values), owner-delegated `SubPenAdmin` grants with salted `dns_scope_commit` values, `IssueCertGrant` / `RevokeGrant`, `CommitOwnerEk`, `RotateOwner`, `RotateRecoveryKey`, `EmitCheckpoint`, `RaiseAlgFloor`, `DeletePen`, `CancelDelete`, `SelfRevokeDevice`, and `GMK` rotation headers.
- **Toggleable server permission (`SetDeviceHost`) and batch revocation:** The pen owner can enable or disable `is_host` on any active device without rotating `GMK`. Setting `is_host = false` (`hogman server disable`) atomically revokes every active Root-Pen and Sub-Pen `CertGrant` for that device in Layer-0; as soon as the signed Layer-0 entry reaches `hostd` and peers (via registry watch or client gossip; a withholding registry can delay delivery — see the zero-cloud kill-switch notes in Section 3.5), `hostd` tears itself down (cancelling active sessions and connections, clearing cached TLS certificates, and stopping listeners) and peers/clients reject its `SignedHostShares`. Enabling `is_host = true` grants hosting permission only and never grants Sub-Pen membership, `SubPenAdmin` rights, or `CertGrant`s. Removing a multi-device member can atomically revoke all of their devices in one `RevokeDevice` operation (`device_pubkey` plus up to 64 `additional_device_pubkeys`) with a single `GMK` rotation.
- **Encoding and algorithm agility:** All log entries use canonical RFC 8949 CBOR (unsigned body hash, small integer map keys, no floats, indefinite lengths, tags, or duplicate keys, with canonical round-trip checks on decode), strict Ed25519 verification (`verify_strict`), and monotonic `min_sig_alg` / `min_wrap_alg` floors plus per-key `key_alg` fields to prevent algorithm downgrade.
- **Sub-Pen Admins:** An owner can delegate a `SubPenAdmin` for a specific Sub-Pen. Sub-Pen Admins may add or remove existing pen members in their delegated Sub-Pen and issue Sub-Pen `CertGrant`s, but **cannot revoke other `SubPenAdmin` grants** — only the Primary Owner can revoke `SubPenAdmin` authority. Removing a server device via `SubPenRemoveMember` atomically revokes that device's `CertGrant`s for that Sub-Pen without requiring a separate `RevokeGrant`.

### 3.2 Pen Metadata Encryption (`GMK`) & Hybrid Post-Quantum Wraps

- **Layer-1 metadata encryption:** A single 32-byte Group Metadata Key (`GMK`) encrypts human-readable pen state — member handles, device and pen display names, Sub-Pen profiles, share catalogs (`DirectorySnapshot`, plus per-host `SignedHostShares`), and owner-signed relay allowlists — using `XChaCha20-Poly1305` (random 192-bit nonce, domain-separated AAD bound to `group_id`, `owner_epoch`, `gmk_epoch`, `seq`, and `author_pubkey`).
- **Key rotation on membership or authority changes:** Every `Genesis`, `RevokeDevice`, `Relink`, `RotateOwner`, and `RotateRecoveryKey` rotates `GMK`, embeds a freshly encrypted directory snapshot, commits to `key_commit` (a domain-separated BLAKE3 hash of `group_id || owner_epoch || gmk_epoch || GMK`), and includes a mandatory `recovery_wrap` encrypted to `ek_recovery`.
- **Hybrid `X25519 + ML-KEM-768` per-device wraps:** Each active device receives a `~1.2 KB` `WrappedGmk` envelope (X-Wing-style hybrid KEM combiner over `aws-lc-rs::agreement::X25519` and `aws-lc-rs::kem::ML_KEM_768`, authenticated with `XChaCha20-Poly1305` AAD), stored out-of-line on `hogman-registry` keyed by `(group_id, gmk_epoch, device_pubkey)`. On `AddDevice`, the owner wraps the current `GMK` inline. Devices fetch only their own envelope and fail closed unless the unwrapped `GMK` matches the signed `key_commit`.

### 3.3 Ownership, 24-Word Recovery & Theft Rollback

- **Single-device owner model & device-local keys:** `sk_owner` and the owner's device-add hybrid KEM decapsulation key (`owner_dk`) live strictly on the owner's device in non-syncable local storage (`0600` files inside the `0700` local key store under the `ThisDeviceOnlyNonSynchronizable` policy) and never leave that device through the registry. `sk_owner` is separated from per-pen HKDF transport keys (`sk_transport`). Before posting a signed Layer-0 operation, the client persists the exact canonical CBOR bytes locally so retries are byte-identical. An owner's second device enrolls as a normal device (or `SubPenAdmin`), never by cloning `sk_owner` or `owner_dk`.
- **Offline 24-word recovery phrase:** `hogman init` generates a standard 24-word BIP-39 phrase that derives `sk_recovery` and `KEK_recovery`. `KEK_recovery` AEAD-encrypts the hybrid `dk_recovery` decapsulation key stored in Genesis, allowing full authority and `GMK` recovery without relying on any cloud backup service.
- **Theft rollback (`RotateOwner`) & `owner_ek` commitment:** Signed by `pk_recovery` (`hogman recover --pen <pen> --rollback-to-seq <seq>`), `RotateOwner(epoch+1, pk_owner_new, rollback_to_seq, revoked_device_pubkeys)` atomically rotates both `pk_owner` and the owner's device-add KEM public key (`owner_ek`), committing `H(owner_ek)` (`owner_ek_hash`) in Layer-0 alongside `pk_owner_new` (and publishing `owner_ek` inside the encrypted directory). Legacy pens created without `owner_ek_hash` in `Genesis` upgrade via a one-shot owner-signed `CommitOwnerEk` entry for the current `owner_epoch`. `RotateOwner` discards all old-epoch entries at `seq > rollback_to_seq` (including any checkpoints emitted by a stolen device), atomically revokes the compromised device key(s), and forces a `GMK` rotation. `hogman-registry` retains superseded log entries and wrap blobs for **30 days** so rollback always has pre-theft history.
- **Quarantine on self-revocation:** When a client or `hostd` sees `RevokeDevice(self)`, it immediately disconnects, zeroes `GMK`, purges cached directory and WebView state, and enters a **Quarantined** state **without deleting its pen identity keypair or `pk_recovery` pin** until explicit user removal — allowing clean recovery after `RotateOwner`.
- **Co-signed recovery rotation (`RotateRecoveryKey`):** Requires signatures from **both** `pk_owner` and `pk_recovery`, advances `recovery_epoch`, stores the new recovery keys, and rotates `GMK`.
- **Equivocation and checkpoints:** Equivocation detection is scoped strictly to the active `owner_epoch`: two valid conflicting entries at the same `seq` freeze the pen until `RotateOwner`, while retired owner keys cannot freeze a newer epoch. Checkpoints reference an out-of-line `CheckpointBlob` holding active roster state, monotonic `revoked_pubkeys`, `revoked_grants`, and active recovery parameters; compaction never prunes `Genesis`, `RotateOwner`, or `RotateRecoveryKey`.

### 3.4 Recovery Epoch Attestations & Residual Truncation Exposure

`Genesis`, `RotateOwner`, and `RotateRecoveryKey` each embed a mandatory recovery-signed `FreshnessAttestation` (carried forward into `CheckpointBlob` and `AcmeGrantProofBundle`) proving recovery-key authorization of every `(group_id, owner_epoch, recovery_epoch)` transition and Genesis anchor. `hogman-cli`, `hogman-hostd`, `hogman-mobile`, and `ns1` enforce strict `(owner_epoch, recovery_epoch)` equality and persisted monotonic `(max_attestation_owner_epoch, max_attestation_recovery_epoch)` high-water marks. Pinned freshness checks **ignore wall-clock expiry** so steady-state syncs and ACME certificate renewals keep working past 90 days without bringing the offline 24-word recovery phrase online.

**Documented residual truncation exposure:** A compromised registry that withholds `RotateOwner(N+1)` and serves a retired epoch-`N` checkpoint or rotation chain can still present epoch `N`'s original embedded attestation to:
1. An already-enrolled client or `hostd` that was offline across the owner rotation;
2. `ns1` for any never-seen group, or any group between `RotateOwner(N+1)` and its first post-rotation verified `ns1` request; or
3. A first-pin verifier whose initial pin `min_owner_epoch` is below the current epoch (for `hogman-mobile`, the first pin comes from the host-supplied `PenGenesisPin`).

New joiners are protected when enrolling via an owner-signed `InviteBundle` minted at the current `owner_epoch` by a non-compromised owner (which pins `owner_epoch`, `active_pk_owner`, and `owner_dir_seq` immediately during `hogman join`; unsigned invites cap `min_owner_epoch` to `1`).

### 3.5 1-Key Invites, `Relink` & Local-First Revocation

- **1-key 2-step invites (`hoginv_`):** `hogman invite` generates a single 32-byte random `InviteSecret` (encoded as `hoginv_<base64url>`), from which domain-separated BLAKE3 KDFs derive:
  - `invite_id`, `fetch_token`, and `submit_token` (only hashes of the fetch and submit tokens are stored on `hogman-registry`, with a TTL up to 7 days);
  - `bind_key` (never sent to the registry; computes a keyed BLAKE3 `bind_mac` over the invitee's keys and derives an out-of-band 6-digit SAS verification code);
  - `invite_meta_key` (never sent to the registry; encrypts `InviteBundle` and `InviteSubmissionMeta` — handle, device name, and server-role request — with fixed-bucket padding under `XChaCha20-Poly1305`).
  The invitee runs `hogman join` (prompting without echo or reading `--stdin`), submits their Proof-of-Possession-signed public keys, and reads back the 6-digit verify code. The owner runs `hogman approve`, enters the 6-digit code out-of-band (confirming explicitly if `--server` hosting rights were requested), and countersigns `AddDevice`.
- **Member-initiated device addition (`hogman device add`):** An active member device can initiate enrolling another personal device by verifying the directory's `owner_ek` against Layer-0 `owner_ek_hash` and uploading a signed hybrid KEM envelope (`SealedDeviceAddEnvelope` v1) containing only `(bind_key, invite_meta_key)` sealed to `owner_ek`. `InviteSecret` and `submit_token` never touch the registry, and the owner still verifies and countersigns `AddDevice` using `sk_owner` and `owner_dk` on the owner's device. As noted in Section 2, the registry observes that authenticated device `X` uploaded a device-add request at time `T`, without learning handles or device names.
- **Foreground Timed Doors (`hogman open` / `hogman join <code>`):** The primary interactive onboarding flow opens a foreground lease with a fresh 8-character CSPRNG join code (routing only, never authentication; unknown, closed, expired, and rate-limited codes return a uniform `404`). Signed monotonic heartbeats keep a rolling lease of at most 60 seconds, Ctrl-C or expiry sends an explicit signed close, opener revocation or `owner_epoch` change closes the door automatically, and a lifetime cap (10 total knocks) bounds attempts. Pairing uses a commit-then-reveal 6-digit SAS where commitment `C` binds `pk_joiner`, `len_u32_be(kem_cbor) || kem_cbor`, `n_j`, and `len_u32_be(sealed_meta_cbor) || sealed_meta_cbor`, and the SAS transcript binds `genesis_hash`, `pk_owner`, `owner_epoch`, `owner_ek_hash`, `window_id`, `pk_opener_device`, `pk_joiner`, `joiner_kem_pub`, `n_opener`, `n_j`, and `meta_hash` (`BLAKE3("hogman-door-knock-meta/v1" || meta_cbor)` over canonical validated `DoorKnockMeta`). Owner doors accept new members or the owner's own handle (with an explicit warning and `is_host=false`, never copying owner keys) and reject collisions against other members' handles. Member doors reuse `SealedDeviceAddEnvelope` v2 (`DoorDeviceAddPayload` including `device_pop`) through the same `device add` registry endpoint and caps, followed by owner `hogman approve`.
- **Default `hogman init` hosting & `/cli` hand-off:** Interactive online `hogman init` uses an RFC 8252 loopback `POST /callback` hand-off (`127.0.0.1:0`, single-use constant-time `state`, exact `Host` check, 4 KiB cap, static done HTML, immediate manual `PIG-XXXX-XXXX` paste over SSH/`--no-browser-open`/failed launch, and desktop callback-vs-stdin race via `tokio::select!`), adopts an 8-character CSPRNG base32 slug assigned by the signup service on Free pens (existing `name-xxxx` pens remain valid; Paid pens use vanity names), enables hosting by default (no `sudo`; warns and skips `hogman-hostd` service install if `hostd.json` initialization fails; pass `--client-only` for cold-owner devices), and prints the 24-word recovery phrase once right after local persistence and before `create_pen` with no typed confirmation prompt (and to stderr if `create_pen` fails under `--json`; transient seq=2 grant failures warn with `hogman server enable`). Accepted trade-offs on default installs: compromising `hogman-hostd` compromises the co-located owner key, skipping the recovery phrase loses owner recovery, approving a door knock without comparing the 6-digit SAS out-of-band admits a stranger, and a thief holding a member's unlocked device can request device adds (owner approval and new-device notices are the controls).
- **Relink:** Strictly owner-signed, appends the previous key to `revoked_pubkeys`, and rotates `GMK`.
- **Revocation receipts:** `RevocationAck` lives outside the log as a single overwritten signed receipt per `(group_id, host_pubkey)`.
- **Zero cloud kill-switch & registry watch liveness alerting:** Online `hostd` instances receive revocations over their persistent SSE watch stream to `hogman-registry`, and offline or LAN-only `hostd` instances accept automatic peer/client gossip of self-verifying signed Layer-0 log entries. `hogman-hostd` also exposes an `ALPN_REVOCATION_PUSH` listener reserved for future direct owner-to-`hostd` revocation pushes, though the current CLI delivers revocations via registry watch and client gossip only (no direct push sender is wired yet). There is no fail-closed offline timeout, so local LAN shares continue working during ISP or cloud outages; `hostd` tracks **registry watch liveness** (time since the last successful sync or SSE keepalive) and emits a rate-limited warning if the watch stream disconnects or stalls for more than 30 seconds. This warning measures watch stream liveness only — it does **not** bound revocation latency against a withholding registry that continues sending keepalives while omitting Layer-0 entries.

### 3.6 Pen Deletion, Member Self-Revocation & Backup Retention

- **`DeletePen` (Layer-0 tag 17):** Owner-signed entry that puts a pen into a 72-hour freeze-then-purge window (`pending_delete`). Pens with an active Stripe subscription cannot be deleted until the subscription is cancelled first. As soon as `DeletePen` is accepted, live serving stops immediately: clients and `hostd` drop shares and block routing, open Timed Doors close, pending invites and sealed device-add envelopes are purged, relay ACLs are revoked, and `ns1` executes `revoke-host`. After 72 hours without cancellation, registry state for the pen is purged and a permanent slug tombstone remains so the deleted pen slug cannot be re-registered by another group.
- **`CancelDelete` (Layer-0 tag 18):** Signed by either `pk_owner` or `pk_recovery` within the 72-hour grace window before final purge. Cancelling restores the pen to active state.
- **`SelfRevokeDevice` (Layer-0 tag 19):** Device-signed self-revocation used when a member leaves a pen (`hogman leave`). Unlike owner-initiated `RevokeDevice`, `SelfRevokeDevice` bypasses the last-device guard so a member can remove their final enrolled device; owner devices are refused and must use `DeletePen` instead. After the entry is posted, the device performs a secure local wipe of its pen keys and cached state. If the device is offline and cannot post `SelfRevokeDevice`, the CLI directs the member to ask the pen owner to kick the device instead. `SelfRevokeDevice` intentionally does **not** rotate `GMK` because the leaving device does not hold `sk_owner`: live transport and control-plane access (`hostd`, relay ACLs, and registry API reads) are revoked immediately, but if a leaver retained a copy of the current `GMK` before wiping and later obtains future `DirectorySnapshot` or `SignedHostShares` ciphertexts (for example via a compromised registry or leaked backup), they can decrypt metadata updates until the next `GMK`-rotating operation (`RevokeDevice`, `Relink`, `RotateOwner`, or `RotateRecoveryKey`). Owners needing immediate metadata forward secrecy can kick a remaining device (`hogman kick`) or rotate ownership via `hogman recover --pen <slug> --rollback-to-seq <seq>` (requires the 24-word recovery phrase and replaces the owner key); owner clients surface a notice in `hogman status`, `hogman sync`, and `hogman vt100` whenever a `SelfRevokeDevice` has occurred since the last `GMK` rotation.
- **28-day backup retention disclosure:** Immutable Backblaze B2 Object Lock backups retain historical encrypted database snapshots for **28 days**. After `DeletePen` completes its 72-hour freeze window and live state is purged, encrypted ciphertext from the deleted pen can persist in those immutable backups for up to 28 days until the backup objects expire and are deleted by retention policy.

---

## 4. Direct-First QUIC Transport, Relays & Corporate Proxies (`hogman-net`)

- **Transport stack:** Built on `iroh 1.7` and `noq 1.7` with `default-features = false`, `tls-aws-lc-rs` (default non-FIPS `aws-lc-rs` build — do not claim FIPS validation unless compiled with the `fips` feature), and `platform-verifier`. `iroh` and `noq` are isolated behind internal traits in `hogman-net`.
- **Endpoint hardening:** Every pen endpoint is constructed via `Endpoint::builder(presets::Minimal)` with public address lookup cleared, `RelayMode::Custom(allowed_relays)` (zero public default relay leakage), `RelayProtocolVersion::V3` minimum (preserving MITM-safe `SignedChallenge` behind SSL-inspecting corporate proxies), `NetReportConfig { https_probes: true, captive_portal_check: false }`, UPnP/NAT-PMP disabled by default, and system CA trust plus optional `SSL_CERT_FILE` roots.
- **Lazy per-active-pen lifecycle:** `PenEndpointManager` allocates an `iroh::Endpoint` (with its per-pen derived Ed25519 transport key) only for active pens; inactive pens hold zero sockets or runtime memory.
- **Authenticated blind relays:** Relays authenticate peers via Ed25519 `EndpointId` handshakes against per-`GroupID` routing tables and forward encrypted ciphertext only. When a home relay reports an authentication denial, clients verify Layer-0 revocation before shutting down the pen endpoint.
- **Explicit local proxy configuration (`~/.hogman/config.json`) & `hogman-hostd` direct egress:** Ambient proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are ignored across all components. For the `hogman` CLI and `hogman daemon` (registry, signup, `hogman update`, and daemon SSE), configure an explicit `"proxy"` field in `~/.hogman/config.json` (`http://` and `https://` only; `socks5` is unsupported; loopback targets always bypass the proxy). `hogman-hostd` (registry watch, bootstrap, ACME, and `ns1`) does not read `~/.hogman/config.json`, ignores ambient proxy environment variables, and requires direct outbound egress.
- **Authenticated `CONNECT`-only corporate proxy forwarder:** `hogman-net` never calls `iroh`'s `.proxy_from_env()`. Instead, it exposes a local loopback proxy (`http://hogman:<hex64>@127.0.0.1:<ephemeral>`) backed by a 256-bit in-memory secret checked in constant time and stripped before forwarding upstream. It accepts **only** `CONNECT <configured_relay>:443`, rejects plain HTTP, IP literals, loopback, RFC 1918, and link-local/IMDS targets (`<= 64` concurrent sockets), masks credentials in `Debug`/logs, and backs `hogman doctor` `/ping` preflight diagnostics.

---

## 5. Domain Isolation, URL Grammar, Sub-Pens & ACME (`hogman-acme`)

### 5.1 Dedicated Pen Apex & Single-Label URL Grammar

All hosted pens live under the dedicated apex `p.hogpen.network`, which serves no Hogman billing, signup, auth, or documentation pages. Apex CAA records restrict issuance to `dns-01` via Let's Encrypt and Google Trust Services with wildcards forbidden (`0 issuewild ";"`).

Every share URL uses a flattened single DNS label directly beneath the pen apex:

- Root-pen share: `https://<share>--<pen>.p.hogpen.network/`
- Sub-Pen share: `https://<share>--<subpen>--<pen>.p.hogpen.network/`

All slugs match `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` with **no `--` inside any slug**:
- `3 <= len(share) <= 20` (reserved share slugs blocked: `home`, `admin`, `console`, `ns*`, `_psl`, `_dmarc`)
- `1 <= len(subpen) <= 19` (when present)
- `3 <= len(pen) <= 20`
- Total label `<= 63` octets, total FQDN `<= 253` octets

Because `len(share) >= 3` and `share` contains no `--`, 1-based positions 3–4 of the label are never `--`, mathematically ruling out RFC 5890/5891 R-LDH / `xn--` Punycode collisions.

### 5.2 Sub-Pens, Authorization Boundary & Zero-CBOR `ns1` Authorization

- **Authorization vs. encryption boundary:** All pen members share one pen-wide `GMK` that encrypts the directory snapshot and share metadata (`DirectorySnapshot` and `SignedHostShares`). Sub-Pens (`<pen>/<subpen>`, 1 level deep) are **not** separate per-Sub-Pen encryption boundaries — every active pen member can decrypt the pen's directory metadata. Sub-Pen isolation is enforced by `hogman-hostd` ACLs (`subpen_members` checks on every web and game connection plus live session teardown as soon as the signed `SubPenRemoveMember` entry reaches `hostd` via registry watch or client gossip; a withholding registry can delay delivery — see Section 3.5) and scoped `CertGrantScope::SubPen` certificates (which are automatically invalidated when a server is removed from a Sub-Pen or disabled via `SetDeviceHost`). When groups of users need separate directory or metadata encryption boundaries, create a separate pen instead of a Sub-Pen.
- **Cryptographic ACME grants:** `ns1` permanently binds `pen_slug -> GroupID` and verifies zero-CBOR canonical UTF-8 `\n`-terminated Ed25519 attestations directly against the pen's Genesis-anchored key chain (owner and recovery rotation proofs, revocable `CertGrant`s via `RevokeGrant`, `SetDeviceHost(..., false)`, or `SubPenRemoveMember`, salted Layer-0 `dns_scope_commit` for Sub-Pen grants, and action/value/nonce-bound `host_pubkey` Proof-of-Possession).

### 5.3 Pure-Rust Single-SAN ACME Client

`hogman-acme` (`instant-acme` + `rustls` + `aws-lc-rs` + `rcgen`) runs inside `hogman-hostd`:
- **Single-SAN only:** Validates both outgoing CSRs and issued leaf certificates to carry strictly one validated share FQDN (zero wildcards, zero multi-SAN certificates).
- **CA accounts and failover:** Maintains one Let's Encrypt account and one lazily registered Google Trust Services account per `hostd`/pen (registered via `ns1` `POST /v1/eab` only when needed). Fails over from Let's Encrypt to GTS strictly on HTTP `429` (excluding duplicate-certificate and failed-authorization limits), `5xx`, or CA transport outages — never on malformed identifiers or authorization failures.
- **Directory-checked ARI (RFC 9773):** Checks that the CA directory advertises `renewalInfo` before querying ARI or sending `replaces`, sends `replaces` only when `(CA, account)` matches prior certificate metadata, and performs a 1-shot fallback without `replaces` on `400`/`403`/`409`.
- **Storage and cleanup:** Deletes `_acme-challenge` TXT records immediately on both success and failure, persists certificates via atomic temp-file + `fsync` + rename, falls back to a stale-timed `O_CREAT | O_EXCL` lockfile when `flock` returns `ENOLCK`/`EOPNOTSUPP` on NFS/SMB, warns on ephemeral `tmpfs` storage, and garbage-collects certificates for removed shares.

---

## 6. Client Proxy, Browser Extension & Live Pen Console (`hogman-cli`, `browser-ext`)

### 6.1 Blind Per-Pen `CONNECT` Proxy

For each active pen, `hogman daemon` binds an ephemeral loopback listener (`127.0.0.1:<port>`, with `SO_EXCLUSIVEADDRUSE` on Windows and loopback TCP peer-UID verification):
- Accepts only `CONNECT <single-label>:443` matching that pen's `<pen>` and `<apex>` (rejecting plain HTTP, non-443 ports, wildcards, IP literals, and labels containing `.` before `.<apex>`).
- Reads raw client TLS bytes into a bounded tee buffer (`<= 16 KiB`, `<= 16` TLS handshake records, `5 s` timeout) and parses them with `rustls::server::Acceptor` to handle fragmented post-quantum `ClientHello`s (~2.4 KiB).
- Enforces exact case-insensitive `CONNECT host == ClientHello SNI`, then dials the authorized host over `iroh` (`ALPN_WEB`) and flushes the raw buffered bytes verbatim before starting bidirectional forwarding.

### 6.2 Browser Extension, Pen Home & Background Services

- **Read-only Native Messaging host:** `hogman init` / `hogman join` (or `hogman browser-setup`) registers a per-user Native Messaging host (`hogman-native-host`, `network.hogman.browser`) without `sudo` or UAC. `hogman-native-host` verifies the calling browser extension's origin against the compiled-in official Chrome Web Store and Firefox AMO allowlist before reading snapshots from `daemon.sock` (`0600` owner-verified Unix socket or Windows named pipe).
- **Minimal MV3 extension (`browser-ext/`):** Receives read-only pen snapshots (`pen`, `apex`, ephemeral loopback port, liveness, and verified HTTP(S) shares), validates every slug, port, and share URL locally, and generates fail-closed routing rules in memory (routing disabled, paused, or unknown `*.p.hogpen.network` names to `127.0.0.1:1`, never `DIRECT`). On first sync, a fresh browser profile auto-enables a sole active pen while multi-pen profiles remain opt-in (`enabledZones: {}`, blocked by default) and any pens joined later stay blocked until explicitly enabled; proxy conflicts are detected without overwriting corporate or VPN proxies, and the UI surfaces clickable inline share links in the popup plus a bundled searchable **Pen Home** tab (`home.html`) grouped by pen and Sub-Pen — all with zero additional permissions.
- **PAC fallback and services:** `hogman share pac` generates a static 1-line PAC script for Safari or sandboxed browsers (`hogman doctor` also checks Safari iCloud Private Relay). `hogman service` manages per-user background services (`hogman-daemon` and `hogman-hostd`) without `sudo` or UAC via macOS `launchd` LaunchAgents, Linux `systemd --user`, or Windows Scheduled Tasks.

### 6.3 Live Pen Console (`hogman vt100`)

`hogman vt100` provides the terminal-first interactive console for monitoring and administering joined pens (replacing the retired local `127.0.0.1` web Admin UI):
- **Layout and navigation:** Displays a two-line header with pen tabs (`Tab`/`Shift+Tab`, `Alt+1`..`Alt+9`, bare `1`..`9` when idle, or `/pen <slug>`), a slim `Messages`/`Running` rail, and clickable post-draw OSC 8 HTTPS links for validated share URLs.
- **Administration overlay and confirmations:** `Ctrl-A` or `/admin` opens the administration overlay with safe selection; mouse capture is disabled during confirmation prompts so text selection and copy/paste work normally. High-privilege owner mutations require explicit terminal confirmation (`y`/`KICK` for revocations, `SERVER` for server approvals, and out-of-band 6-digit SAS verification for Timed Door knocks).
- **Display hardening:** All untrusted labels and messages pass through ANSI/BiDi control sanitization (`sanitize_single_line` / `sanitize_multiline`), with `NO_COLOR` monochrome fallback.

---

## 7. Host Daemon, Confined Folders, Games & Sealed Sidecar (`hogman-hostd`)

### 7.1 Reverse Proxy & Revocation Enforcement

- **Single-SAN TLS & RFC 9113 triple-lock:** Terminates single-SAN TLS 1.3 (`rustls` + `aws-lc-rs`, rejecting missing or unknown SNI during `ClientHello`) and requires `stream_target == SNI == Host == :authority` (`421 Misdirected Request` on mismatch; `400` on missing/duplicate `Host`).
- **Response and cookie hardening:** Strips `Set-Cookie2`, strips or rejects upstream `Set-Cookie` headers whose `Domain=` is wider than the exact share FQDN, emits `Origin-Agent-Cluster: ?1`, strips `includeSubDomains`/`preload` from upstream HSTS headers, and enforces per-peer/per-share concurrency limits plus `5 s` TLS and `10 s` HTTP header timeouts.
- **Local-only upstreams and SSRF protection:** Upstream targets are read exclusively from local `0600` config (`hostd.json` / `shares.json`, dynamically reloadable via `SIGHUP`) and are never accepted from remote authority logs. Only loopback (`127.0.0.1` / `::1`) upstreams are permitted by default (LAN and public targets require explicit local opt-in); cloud metadata services (IMDS) and link-local addresses are unconditionally blocked; hostnames are resolved and every returned IP is validated immediately prior to dialing the validated `SocketAddr` directly (anti-DNS-rebinding); and all caller-supplied `X-Hogman-*` / `X_Hogman_*` and trusted-proxy headers (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`, `X-Remote-User`, `X-WEBAUTH-*`) are stripped unconditionally on ingress before opt-in verified peer identity header injection.
- **Per-`(peer, scope)` live session teardown:** Every stream registers a `CancellationToken` scoped to `(peer, scope)` before ACL approval. As soon as a signed `SubPenRemoveMember` or `RevokeDevice` entry reaches `hostd` (via registry watch or client gossip — `hostd` also listens on `ALPN_REVOCATION_PUSH` for future direct push, though the current CLI does not wire a direct push sender yet; a withholding registry can delay delivery — see Section 3.5), `hostd` cancels in-flight HTTP requests, active upgraded `wss://` copy tasks, and upstream handles, firing `iroh` `send.reset()`/`recv.stop()` (and full `conn.close()` on Root-Pen kick).

### 7.2 Confined Static Folder Shares

Static folder shares (`hogman share <name> <dir>`) are served through `cap-std 4.0.3` (`cap_std::fs::Dir`):
- Pre-rejects `:`, `\`, NUL, `..`, and trailing `/` on regular files before touching the filesystem.
- Rejects dot-prefixed path components (`.git`, `.env`, etc.) across both request paths and intra-folder symlink targets, and blocks symlinks escaping the root directory as well as sensitive root paths (`$HOME`, system directories).
- Opens regular files on Unix with `O_NONBLOCK | O_NOFOLLOW` and checks `file_type().is_file()` before reading (preventing FIFO deadlocks and TOCTOU symlink swaps), streaming in bounded `64 KiB` chunks with single-range `Range:` (`206`) support and multi-range rejection (`416`).
- Supports three explicit serving modes:
  - **Default sandboxed static-site mode:** Serves `index.html` directly for directory requests (`/` or `/subdir/`), falling back to a directory listing when absent. Applies opaque-origin `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-downloads` (deliberately omitting `allow-same-origin` so folder HTML/JS cannot access cookies or same-site origins) to active web responses and directory listings, along with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Origin-Agent-Cluster: ?1`, `Referrer-Policy: same-origin`, and zero `Set-Cookie`.
  - **Strict download mode (`--download-only`):** Never auto-serves `index.html`, forces `Content-Disposition: attachment` on active web types (`.html`, `.htm`, `.xhtml`, `.svg`, `.xml`, `.js`, `.mjs`), and applies `Content-Security-Policy: sandbox allow-downloads; default-src 'none'; style-src 'unsafe-inline'`.
  - **Trusted static-site mode (`--trusted-site`):** Serves inline without the sandbox CSP while keeping `nosniff`, `X-Frame-Options: DENY`, `Origin-Agent-Cluster: ?1`, `Referrer-Policy: same-origin`, and zero `Set-Cookie`.

### 7.3 Direct-Only Game Port Sharing (`ALPN_GAME`)

Game shares (`hogman share <name> <host:port> --game <tcp|udp|tcp_udp>`, connected via `hogman game connect --pen <pen> <name>`) run on a dedicated `ALPN_GAME` QUIC connection over the **same** per-pen `iroh::Endpoint`:
- **Clamped low-latency transport bounds:** `5 s` idle timeout, `1 s` keepalive, `256 KiB` send/receive windows, `32 KiB` datagram send buffer.
- **Authoritative Direct-Path Barrier (0 game bytes relayed):** Both client and `hostd` enforce a `5 s` Direct-Path Barrier (with 1 retry at `2.5 s`). If peers cannot punch a direct UDP path (such as symmetric-to-symmetric NAT), the connection fails closed with zero game bytes sent through any relay. Both sides also watch `path_events()` and immediately close the connection if the direct path closes or falls back to a relay, opening a fresh connection to re-establish a direct path.
- **6-byte app-level UDP framer:** Fragments oversized game UDP datagrams over QUIC datagrams with a 6-byte header `[u32 msg_id (BE)][u8 idx][u8 total]`, supporting up to `16` fragments (`<= 18 KiB` total payload, `chunk_cap = min(mds - 6, 1140)`) with a 64-slot / `256 KiB` O(1) reassembler ring and `250 ms` expiry.
- **Loopback-only client binding:** `hogman game connect` binds strictly to loopback (`127.0.0.1` / `::1`) and monitors live host authorization in the Layer-0 log.

### 7.4 Zero-Internet Sealed Docker Sidecar

For hosting unmodified Dockerized web applications with zero outbound internet or LAN access (`network_mode: none`), `hogman-hostd` ships as a multi-arch `FROM scratch` static musl container image (`65532:65532`, no shell, baked Mozilla CA bundle with runtime `SSL_CERT_FILE` override). In the default 3-container topology, `hogman-bridge` shares the app container's `network_mode: none` namespace and bridges `127.0.0.1:8080` over a `0700`/`0600` Unix socket (`SO_PEERCRED` UID `65532`) to `hogman-sidecar` (`O_NOFOLLOW` + `SO_PEERCRED`); an optional 2-container `SharedGid` (`0750`/`0660`) topology supports apps that natively speak HTTP over a Unix socket. See [docs/sealed-server.md](sealed-server.md) for deployment details.

---

## 8. Mobile Core (`hogman-mobile`)

`crates/hogman-mobile` compiles into a single C-ABI library (`libhogman.a` for iOS 17.0+, 16 KiB ELF-aligned `libhogman.so` for Android) with all `unsafe` code strictly confined to the FFI boundary. It provides VPN-free isolation for mobile apps by running per-`(pen_id, subpen_id)` scoped loopback blind `CONNECT` proxies paired with isolated `WKWebView` data stores (iOS) and `WebView` multi-profile proxy overrides (Android), along with foreground/background re-binding, pen switching, and quarantined remote-kick teardown.

---

## 9. Signed Releases & Self-Updater (`install.sh`, `install.ps1`, `hogman update`)

- **Installers (`deploy/install.sh`, `deploy/install.ps1`):** Install both `hogman` and `hogman-hostd` into user-writable locations with zero `sudo` or UAC. Before installing, they verify the domain-separated Ed25519 release signature on `hogman-SHA256SUMS`, the dedicated Ed25519 promotion signature on `hogman-PROMOTION` (for `latest` installs), and each binary's SHA-256 digest. The installer script itself is delivered by `hogman.network`, or from the GitHub release when fetched directly, and its pinned keys can only be as trustworthy as that delivery. For independent assurance verify it first (`gh attestation verify install.sh -R galderwood/hogman`, or check its SHA-256 against the signed `hogman-SHA256SUMS`). The installers check Ed25519 only; `hogman update` enforces Ed25519 + ML-DSA-87.
- **Self-updater (`hogman update`):** Enforces strict-AND dual signatures (`Ed25519` + FIPS 204 `ML-DSA-87`) against compiled-in release and promotion keyrings, restricts HTTPS redirects strictly to official GitHub release hosts, verifies streaming SHA-256 digests, atomically replaces both `hogman` and sibling `hogman-hostd`, and prevents rollback or version downgrade via a `0600` monotonic release serial watermark (`<state_dir>/update_serial`) plus strict SemVer 2.0 comparison.

---

## 10. Formal Verification (`formal/`)

The core authority log, `GMK` wrapping, 24-word recovery, theft rollback, checkpoint compaction, algorithm-floor, and DNS-scope rules are modeled in Quint at [`formal/hogman_v2.qnt`](../formal/hogman_v2.qnt) and cross-checked by Rust scenario tests in [`crates/hogman-dag/tests/quint_scenarios_tests.rs`](../crates/hogman-dag/tests/quint_scenarios_tests.rs). The specification checks five safety invariants across adversarial actors (stolen device, equivocating writer, malicious `SubPenAdmin`, and downgrade attacker):

1. **`InvLinearChainAndEquivocation`:** Strict linear `seq = prev + 1` hash chain; two valid conflicting entries at the same `seq` in the active `owner_epoch` freeze the pen until `RotateOwner`, while retired-epoch forks cannot freeze a newer epoch.
2. **`InvRecoveryCompleteness`:** Losing the primary owner device still allows `KEK_recovery` + `pk_recovery` to restore `GMK` via the mandatory `recovery_wrap`; co-signed `RotateRecoveryKey` rotates `GMK` and is never pruned by compaction.
3. **`InvTheftRollbackSafety`:** `RotateOwner(epoch+1, pk_owner_new, rollback_to_seq, revoked_device_pubkeys)` discards all old-epoch entries at `seq > rollback_to_seq` (including thief checkpoints), atomically revokes the stolen device key, rotates `GMK`, and succeeds within the 30-day retention window.
4. **`InvCheckpointAndRevocationSafety`:** Out-of-line checkpoints preserve monotonic `revoked_pubkeys`, `revoked_grants`, and active recovery parameters; compaction never prunes `Genesis`, `RotateOwner`, or `RotateRecoveryKey` and never resurrects revoked keys outside a valid `RotateOwner` rollback; `SubPenAdmin`s cannot revoke other `SubPenAdmin`s.
5. **`InvAlgFloorAndDnsScope`:** Monotonic `min_sig_alg` / `min_wrap_alg` floors and per-key `key_alg` prevent downgrade; salted Layer-0 `dns_scope_commit`, Layer-0 `RevokeGrant`, and the `--`-free `<share>--<subpen>--<pen>` grammar (`len(share) >= 3`, `len(pen) >= 3`) prevent cross-pen, cross-Sub-Pen, and deleted-share ACME hijacks.
