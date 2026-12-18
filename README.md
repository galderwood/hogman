# Hogman (V2 Rust Workspace)

Private HTTPS web and direct-only game sharing over direct-first post-quantum QUIC (`iroh` + `aws-lc-rs`), with real single-SAN browser certificates, zero VPN client, and a payload-blind registry.

> **Branch note:** Hogman V1 (the Go/`tsnet`/`tka` implementation) is archived on branch `v1` and tag `v1-final`. Active V2 development takes place in this Rust workspace.

See [docs/v2-architecture.md](docs/v2-architecture.md) for the locked V2 architecture specification, threat model, and verification gates.

## Install

Install the signed V2 client binary without `sudo` or UAC:

**macOS / Linux:**

```sh
curl -fsSL https://hogman.network/install.sh | sh
```

**macOS / Linux (always-on sharing server — installs both `hogman` and `hogman-hostd`):**

```sh
curl -fsSL https://hogman.network/install.sh | sh -s -- --server
```

**Windows (PowerShell):**

```powershell
irm https://hogman.network/install.ps1 | iex
```

The installer checks the release's Ed25519 signature (plus the dedicated promotion signature on `latest`) and each binary's SHA-256 before installing. When the installer script is fetched from the GitHub release itself, verify it independently first (`gh attestation verify install.sh -R galderwood/hogman`, or compare its SHA-256 against the signed `hogman-SHA256SUMS`). After install, `hogman update` enforces dual Ed25519 + ML-DSA-87 signatures, promotion attestations, and anti-rollback serials.

## Workspace Layout

| Crate | Type | Role |
|---|---|---|
| `crates/hogman-dag` | Library | Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log, 24-word recovery + `RotateOwner` rollback, hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wraps |
| `crates/hogman-net` | Library | Internal transport traits over `iroh` / `noq`, lazy per-active-pen `Endpoint` manager (`tls-aws-lc-rs`), authenticated loopback proxy forwarder, `ALPN_GAME` direct-only barrier & 6-byte UDP framer |
| `crates/hogman-acme` | Library | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`), Let's Encrypt -> lazy GTS EAB failover, directory-checked ARI, atomic cert store |
| `crates/hogman-cli` | Lib + `hogman` | Desktop client daemon, blind `CONNECT` PQ SNI-pinning proxy, local `127.0.0.1` Admin UI, read-only Native Messaging host, `hogman doctor`, game client |
| `crates/hogman-hostd` | Lib + `hogman-hostd` | Host daemon, RFC 9113 triple-lock + `Set-Cookie` guard, `cap-std` confined static folders, Direct-Only game barrier, sealed `FROM scratch` sidecar |
| `crates/hogman-mobile` | `staticlib` / `cdylib` / `rlib` | Single C-ABI library for iOS 17.0+ (`libhogman.a`) and Android (`libhogman.so`) VPN-free WebView isolation |

All client and host code that runs on users' machines is open source in this repository. The hosted payload-blind registry and relay services are maintained separately in private operations infrastructure.

## Building & Checking

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo check -p hogman-mobile --target aarch64-apple-ios
```

## License

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and vulnerability reporting policies.
