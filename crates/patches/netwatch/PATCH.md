# Local Path Patch: `netwatch 0.20.3` (`PERF-001`)

Upstream source: crates.io `netwatch` `0.20.3` (`https://github.com/n0-computer/net-tools`).
Remove this `[patch.crates-io]` entry once upstream `netwatch` enables macOS `apple_fast_path` and eliminates per-packet `Box::pin` in `UdpSender::poll_send`.

## Exact Delta vs. Upstream `netwatch 0.20.3`
1. `Cargo.toml`: enable `noq-udp/fast-apple-datapath` strictly under `[target.'cfg(target_os = "macos")'.dependencies.noq-udp]` (never on iOS).
2. `src/udp.rs`:
   - In `SocketState::bind`, call `unsafe { socket_state.set_apple_fast_path(); }` under `#[cfg(target_os = "macos")]` so `noq-udp` enables `sendmsg_x` / `recvmsg_x` batching (`max_gso_segments = 32` instead of `1`), with automatic runtime `dlsym` fallback to `sendmsg`/`recvmsg`.
   - In `UdpSender::poll_send`, delegate directly to `self.socket.poll_send_noq(cx, transmit)` instead of heap-allocating `Box::pin(async move { ... })` and acquiring a nested `RwLock::try_read()` on every packet send.

## Verification
Compare against the unmodified crates.io source:
```bash
diff -ru --exclude=PATCH.md --exclude=.cargo-ok --exclude=.cargo_vcs_info.json --exclude=Cargo.lock --exclude=Cargo.toml.orig \
  ~/.cargo/registry/src/*/netwatch-0.20.3 crates/patches/netwatch
```
