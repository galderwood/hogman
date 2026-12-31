# Hogman

Private HTTPS web apps, static folders, direct-only game sharing, and direct-only peer-to-peer file transfers over direct-first post-quantum QUIC (`iroh` + `aws-lc-rs`), with real single-SAN browser certificates, no VPN client, and a payload-blind registry.

See [docs/architecture.md](docs/architecture.md) for the architecture specification, threat model, and formal verification invariants. For zero-network private services on Linux, see [docs/zero-network-systemd.md](docs/zero-network-systemd.md) (native systemd + Unix socket).

## Install

Install the signed `hogman` binary without `sudo` or UAC:

**macOS / Linux:**

```sh
curl -fsSL https://hogman.network/install.sh | sh
```

**Windows (PowerShell — CLI preview):**

```powershell
irm https://hogman.network/install.ps1 | iex
```

Windows support is currently a CLI preview (macOS and Linux support the full unified daemon, browser extension proxy, and hosting stack).

The installer checks the release's Ed25519 signature (plus the dedicated promotion signature on `latest`) and the binary's SHA-256 before installing. When the installer script is fetched from the GitHub release itself, verify it independently first (`gh attestation verify install.sh -R galderwood/hogman`, or compare its SHA-256 against the signed `hogman-SHA256SUMS`). After install, `hogman update` enforces dual Ed25519 + ML-DSA-87 signatures, promotion attestations, and anti-rollback serials.

## Quickstart

```sh
# 1. Create a pen on your host machine (opens the browser sign-up hand-off;
#    free pens get an automatic 8-char name assigned by the signup service;
#    hosting is enabled by default)
hogman init --handle alice

#    For a cold-owner laptop that should NOT host shares, pass --client-only:
#    hogman init --client-only --handle alice

# 2. Share a local web app, static folder, or game server
hogman share notes http://127.0.0.1:8080
#    Add --direct-only for high-bandwidth web/folder shares that should refuse relay fallback:
#    hogman share movies http://127.0.0.1:8096 --direct-only
#    For persistent multi-resource config and advanced options, export and apply hogman.toml:
#    hogman export -o hogman.toml && hogman apply hogman.toml

# 3. Open a PO Box door to invite a new member (owner-only) or pair another device of your own
hogman open                        # owner-only: prints an hgd1.<id>.<pin>.<secret> door key to invite someone
hogman open --own-device           # owner or member: prints a single-use own-device key (no handle needed on knock)
hogman knock hgd1.<...>            # on the joining device (or `hogman knock --stdin`); compare the 6-digit code out-of-band
hogman approve                     # confirm the 6-digit code (owners admit directly; members forward to pen owner)
hogman close                       # optional: close an open door early

# 4. Send encrypted messages, app envelopes, and pen shouts via the PO Box
hogman msg @bob "hello"            # direct message (or --peer @bob/laptop --app <ns> for typed app envelopes, <= 44 KiB)
hogman shout "dinner at 6"         # GMK-encrypted #pen shout (--pin for pen owners; <= 16 KiB)
hogman inbox                       # sync and display messages (`hogman inbox read --sender <peer> <id>` for app envelopes)

# 5. Send a file or folder directly peer-to-peer (macOS / Linux; direct-only UDP, zero relay bytes)
hogman receive                     # on the recipient (one-shot foreground listener; or `hogman receive enable` for always-on / vt100)
hogman send @bob report.pdf        # on the sender (or @bob/laptop, or a folder path)
hogman receive list                # inspect pending offers and resumable partials (decline <id> / clean / disable)
```

**Choosing between `hogman send`, `hogman share`, and `hogman msg`:**
- `hogman send <target> <file-or-folder>`: ad-hoc, direct-only P2P file or folder transfer between two online pen devices. Requires no hosting role or ACME certificate, verifies every `256 KiB` chunk with BLAKE3, resumes interrupted transfers safely, stamps macOS `com.apple.quarantine` before commit, and never falls back to a relay. Receiving is strictly opt-in: background receiving stays off by default until you run one-shot `hogman receive` or enable persistent receiving with `hogman receive enable` (or `accept_incoming_sends = true` in `hogman.toml`, which prompts an explicit warning and confirmation on devices holding an `HGO1` owner vault). Always-on desktop recipients can also accept or decline live `[SND]` offers from `hogman vt100` (`[4] Doors & Requests`). Windows currently fails closed until `I-156` (named-pipe daemon IPC, native reparse-point confinement, and Mark-of-the-Web `Zone.Identifier` stamping) lands.
- `hogman share <name> <target>`: always-on hosted HTTPS web app, static folder, or game server served by a host device (`is_host=true`).
- `hogman msg <@handle>` / `hogman shout`: offline, store-and-forward E2E encrypted PO Box envelopes (`<= 44 KiB` direct, `<= 16 KiB` shouts). PO Box envelopes are **not** for raw secrets: decrypted payloads appear in `hogman inbox` and `/v1/pens/{pen}/messages`. Use `hogman send` for sensitive file transfers (direct-only, pull-only P2P), or encrypt secrets at the app layer before sending over `hogman msg --app`.

Default `hogman init` requires no `sudo` and prints your 24-word recovery phrase once with no typed confirmation prompt. Note that `hogman init --json` emits `recovery_phrase` on stdout, so avoid piping it to logs or shared terminals. On default installs, the owner key and embedded hosting share one machine and user (so compromising the local daemon compromises the owner key); for separate cold-owner setups, use `hogman init --client-only`, a dedicated server running `hogman hostd`, and `hogman open` (or `hogman open --own-device`) / `hogman knock` / `hogman approve`. Always compare the 6-digit verification code over a channel outside Hogman (in person, phone call, or chat).

Install the Hogman browser extension ([browser-ext/README.md](browser-ext/README.md)) to open `https://notes--myfarm.p.hogpen.network/` in Chrome or Firefox alongside any OS VPN, and run `hogman vt100` whenever you want the live pen console.

## Configuration

- **Local defaults (`~/.hogman/config.json`):** Optional `0600` settings supporting `default_pen` (also manageable via `hogman pen use`), `device_name`, and `proxy` (`http://` or `https://` only; loopback targets bypass the proxy). Ambient `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` environment variables are ignored.
- **Declarative host & tunnel manifest (`hogman.toml`):** Use `hogman export -o hogman.toml` to materialize a machine's existing shares, persistent `ALPN_STREAM` listeners, persistent dials, and per-pen `accept_incoming_sends` opt-in into a `version = 1` manifest, and `hogman apply [FILE] [--pen <slug>] [--dry-run] [--prune]` to reconcile changes in a single publish and daemon reload. `hogman.toml` is the sole path for persistent listeners/dials and advanced host policies (`allow_sensitive_port`, `allow_relay`, `http_identity`, `identity_headers`, `download_only`, `trusted_site`, `forwarded_headers`, and stream limits). `hogman.toml` never stores keys or secrets, though it does name LAN IPs, filesystem paths, and peer handles — review or scrub before committing to a public repository.
- **Direct-only transport privacy note (`hogman send`, `--direct-only` / `direct_only = true`):** Direct paths reveal each side's public IP and UDP port. Direct-only mode exists strictly to keep bulk file and share bytes off the relay, not to hide peer IP addresses: `hogman send` requires a direct peer-to-peer UDP path and fails closed if NAT or firewalls prevent one, while `hogman share --direct-only` refuses relay fallback on that share.
- **Upstream HTTPS root trust (`hogman-hostd`):** Embedded `hogman-hostd` upstream HTTPS proxies verify certificates strictly against Mozilla WebPKI roots (`webpki_roots`), dropping the Linux OS CA bundle and ignoring `SSL_CERT_FILE`. Private-CA or self-signed HTTPS upstreams fail closed; configure `tls_pin` (leaf SPKI SHA-256 hex digest) on the share in `hogman.toml` and apply with `hogman apply` (see `hogman share --help`).

## Workspace Layout

| Crate | Type | Role |
|---|---|---|
| `crates/hogman-dag` | Library | Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log, 24-word recovery + `RotateOwner` rollback, hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wraps |
| `crates/hogman-net` | Library | Internal transport traits over `iroh` / `noq`, lazy per-active-pen `Endpoint` manager (`tls-aws-lc-rs`), authenticated loopback proxy forwarder, `ALPN_GAME` direct-only barrier & 6-byte UDP framer, and `ALPN_SEND` direct-only P2P transfer framing & path validator |
| `crates/hogman-acme` | Library | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`), Let's Encrypt -> lazy GTS EAB failover, directory-checked ARI, atomic cert store |
| `crates/hogman-cli` | Lib + `hogman` | Desktop client daemon, blind `CONNECT` PQ SNI-pinning proxy, live `hogman vt100` terminal console, read-only Native Messaging host, `hogman doctor`, game client, dual-signed updater |
| `crates/hogman-hostd` | Library | Embedded host daemon & sealed `hogman hostd` library: RFC 9113 triple-lock + `Set-Cookie` guard, `cap-std` confined static folders, Direct-Only game barrier, `FROM scratch` sidecar |

All client and host code that runs on users' machines is open source in this repository. The hosted payload-blind registry and relay services are maintained separately in private operations infrastructure.

## Building & Checking

```bash
cargo check --workspace --all-targets
cargo test --workspace
```

## License

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and vulnerability reporting policies.
