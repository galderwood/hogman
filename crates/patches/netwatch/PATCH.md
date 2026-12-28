# Local Path Patch: `netwatch 0.20.3` (`PERF-001`)

Upstream source: crates.io `netwatch` `0.20.3` (`https://github.com/n0-computer/net-tools`, crates.io `.crate` SHA-256 `e3e277344dc7e07c1e91ed254bf5cbc944feb2ab523caa9a7067de21ac6a0c18`).
Remove this `[patch.crates-io]` entry once upstream `netwatch` enables macOS `apple_fast_path` and eliminates per-packet `Box::pin` in `UdpSender::poll_send`.

## Exact Delta vs. Upstream `netwatch 0.20.3`
1. `Cargo.toml`: enable `noq-udp/fast-apple-datapath` strictly under `[target.'cfg(target_os = "macos")'.dependencies.noq-udp]` (never on iOS).
2. `src/udp.rs`:
   - In `SocketState::bind`, call `unsafe { socket_state.set_apple_fast_path(); }` under `#[cfg(target_os = "macos")]` so `noq-udp` enables `sendmsg_x` / `recvmsg_x` batching (`max_gso_segments = 32` instead of `1`), with automatic runtime `dlsym` fallback to `sendmsg`/`recvmsg`.
   - In `UdpSender::poll_send`, delegate directly to `self.socket.poll_send_noq(cx, transmit)` instead of heap-allocating `Box::pin(async move { ... })` and acquiring a nested `RwLock::try_read()` on every packet send.

## Platform & Release Caveats (`#5927`)
- **Mac App Store (`D-13`):** `sendmsg_x` (and `recvmsg_x`) are private Apple APIs. They are fine for GitHub-distributed macOS builds (and are strictly gated to `target_os = "macos"`, never iOS), but this patch and `noq-udp/fast-apple-datapath` **must be revisited before any Mac App Store build** (`D-13`).
- **Manual RustSec advisory check on each release:** Because `[patch.crates-io]` replaces the crates.io registry source with a local path dependency, `cargo deny check` no longer scans `netwatch` against the RustSec advisory database. Check RustSec advisories for `netwatch` manually as part of every release until this `[patch.crates-io]` override is removed.

## Verification
Automated integrity verification runs in `deploy/check-diff-guards.py` (`deploy/run-tests.sh pr --suite diff-guards`):
- **Offline:** verifies the exact pinned SHA-256 manifest of every file under `crates/patches/netwatch` (any unreviewed hunk, accidental edit, extra file, or symlink fails immediately).
- **With cached crates.io `.crate`:** when `$CARGO_HOME/registry/cache/*/netwatch-0.20.3.crate` is present, verifies its SHA-256 matches upstream `netwatch 0.20.3` and asserts that **only** `Cargo.toml` and `src/udp.rs` differ from upstream.

Manual diff against the unmodified crates.io source:
```bash
diff -ru --exclude=PATCH.md --exclude=.cargo-ok --exclude=.cargo_vcs_info.json --exclude=Cargo.lock --exclude=Cargo.toml.orig \
  ~/.cargo/registry/src/*/netwatch-0.20.3 crates/patches/netwatch
```
