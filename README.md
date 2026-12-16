# Hogman (V2 Rust Workspace)

Private HTTPS web and direct-only game sharing over direct-first post-quantum QUIC (`iroh` + `aws-lc-rs`), with real single-SAN browser certificates, zero VPN client, and a payload-blind registry.

> **Branch note:** Hogman V1 (the Go/`tsnet`/`tka` implementation) is archived on branch `v1` and tag `v1-final`. Active V2 development takes place in this Rust workspace.

See [docs/v2-architecture.md](docs/v2-architecture.md) for the locked V2 architecture specification, threat model, and verification gates.

## Workspace Layout

| Crate | Type | Role |
|---|---|---|
| `crates/hogman-dag` | Library | Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log, 24-word recovery + `RotateOwner` rollback, hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wraps |
| `crates/hogman-net` | Library | Internal transport traits over `iroh` / `noq`, lazy per-active-pen `Endpoint` manager (`tls-aws-lc-rs`), authenticated loopback proxy forwarder, `ALPN_GAME` direct-only barrier & 6-byte UDP framer |
| `crates/hogman-acme` | Library | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`), Let's Encrypt -> lazy GTS EAB failover, directory-checked ARI, atomic cert store |
| `crates/hogman-cli` | Lib + `hogman` | Desktop client daemon, blind `CONNECT` PQ SNI-pinning proxy, local `127.0.0.1` Admin UI, read-only Native Messaging host, `hogman doctor`, game client |
| `crates/hogman-hostd` | Lib + `hogman-hostd` | Host daemon, RFC 9113 triple-lock + `Set-Cookie` guard, `cap-std` confined static folders, Direct-Only game barrier, sealed `FROM scratch` sidecar |
| `crates/hogman-mobile` | `staticlib` / `cdylib` / `rlib` | Single C-ABI library for iOS 17.0+ (`libhogman.a`) and Android (`libhogman.so`) VPN-free WebView isolation |
| `crates/hogman-registry` | Lib + `hogman-registry` | Payload-blind `GroupID`-partitioned SQLite authority log, wrap store, ACL push stream, role-scoped pinned mTLS internal API |
| `crates/hogman-relay` | Lib + `hogman-relay` | Zero-fork per-`GroupID` relay on `iroh-relay` `RelayedStream` + V3 URL-bound handshake + standalone `noq` QAD `:7842` listener |

## Building & Checking

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo check -p hogman-mobile --target aarch64-apple-ios
```

## License

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and vulnerability reporting policies.
