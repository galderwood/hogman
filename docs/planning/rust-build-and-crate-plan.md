# Rust Build, Crate Architecture & Crate-Scoped Test Plan (with Red-Team Review)

**Date:** 2026-12-29  
**Scope:** `galderwood/hogman` (primary) and `galderwood/hogman-ops/v2` (secondary)  
**Status:** Recorded, red-teamed (RT-1..RT-15), approved and merged to `dev` (Phase 1 right after `v0.2.15` unified listen/connect PR merges; Phases 2–4 right after Phase 1 + live dev-build verification, before `v0.2.16`)

---

## 1. Measured Baseline & Root Causes

A direct inspection of `galderwood/hogman` (`dev @ 38158a9`) and `galderwood/hogman-ops/v2` shows three structural bottlenecks behind slow local rebuilds and CI runs:

1. **`hogman-cli` is a 238k-LOC monolith (~70% of the repo) with internal circular dependencies.**
   - Existing lower crates are already cleanly layered: `hogman-dag` (18.6k), `hogman-darwin-proc` (1.4k), `hogman-win-proc` (5.2k), `hogman-net` (15.7k), `hogman-acme` (9.4k), `hogman-hostd` (39.4k), `hogman-mobile` (7.9k).
   - Inside `crates/hogman-cli/src/`, an import scan shows circular back-edges where lower layers import `crate::cli` and `crate::tui`:
     - `state` → `cli`, `ops`, `service`
     - `ops` → `cli`, `daemon`, `tui`, `state`
     - `config` → `cli`, `doctor`, `ops`, `state`
     - `registry_client` → `cli`, `config`, `state`
     - `send` → `cli`, `daemon`, `state`
   - Any 1-line edit in `tui/`, `doctor/`, `manifest/`, `update/`, `send/`, `daemon/`, `ops/`, or `cli/` recompiles all 238k LOC as one compilation unit.
   - Crate-scoped testing cannot deliver major savings while 70% of the codebase lives in `hogman-cli`.

2. **36 separate integration test binaries in `hogman` (and 33 in `hogman-ops/v2`).**
   - `hogman-cli/tests/`: **14** binaries; `hogman-dag/tests/`: **14**; `hogman-hostd/tests/`: **5**; `hogman-mobile/tests/`: **2**; `hogman-acme/tests/`: **1**.
   - `hogman-ops/v2`: `hogman-registry` (13), `hogman-e2e` (6), `hogman-signup` (5), `hogman-challenge-dns` (4), `hogman-relay` (4), `hogman-ops-web` (1).
   - Every top-level `tests/*.rs` file compiles and links as a standalone executable linking `iroh`, `aws-lc-rs`, `tokio`, `axum`, `reqwest`, and `ratatui`. Editing `hogman-cli` triggers **15 separate full link steps**.

3. **Zero dev/test profile or linker tuning.**
   - Workspace `Cargo.toml` defines `[profile.release]` only. In `dev`/`test`, Cargo emits full DWARF debug info (`debug = 2`) for every third-party dependency, inflating `target/`, link times, and CI cache upload/download times.
   - Linux CI (`ubuntu-24.04`) links with default GNU `ld` instead of `lld`, and runs `cargo test --workspace` without `cargo-nextest`.

---

## 2. Target Architecture (4 Pillars)

### Pillar 1: Workspace Strategy
- **Keep one Cargo workspace per repository.** Do not split `galderwood/hogman` into multiple workspaces: multiple workspaces duplicate `target/`, recompile `iroh`/`aws-lc-rs`/`tokio`/`rustls` independently, and invite `Cargo.lock` drift.
- `hogman-ops/v2` is already a clean 6-crate workspace with zero inter-crate dependencies (`deps=[]` across all 6 crates).

### Pillar 2: Break Up `hogman-cli` into a Clean Acyclic Crate DAG
Invert the `lower-layer -> cli` back-edges (replacing upward calls with small traits/types in core) and decompose `hogman-cli` into **5 cohesive crates** (right-sized per Red-Team #6 to avoid crate bloat while getting real incremental & test isolation):

```text
Layer 0 (existing):
  hogman-dag (18.6k)    hogman-darwin-proc (1.4k)    hogman-win-proc (5.2k)

Layer 1 (existing — S1 boundary preserved & expanded):
  hogman-net (15.7k)    hogman-acme (9.4k)    hogman-hostd (39.4k)    hogman-mobile (7.9k)

Layer 2 (NEW — core client libraries, zero clap / zero ratatui, `#![forbid(unsafe_code)]`):
  hogman-client-core (~32k)   state/, config/, registry_client/, peer_uid, net_bind, pac,
                              dev_guard, plus pure IPC client/wire types, lock_log, connects_file
  hogman-client-ops  (~49k)   ops/, update/
                              (deps: dag, net, hostd, client-core — zero dep on hogman-daemon!)
  hogman-daemon      (~58k)   daemon/, blind_proxy, game_client, stream_forward,
                              send/, service/, native_host/, browser_setup/
                              (deps: dag, net, hostd, client-core, client-ops)

Layer 3 (NEW — independent UI leaf crate, `#![forbid(unsafe_code)]`):
  hogman-tui         (~30k)   tui/  (ratatui + crossterm live ONLY here)
                              (deps: client-core, client-ops, daemon)

Layer 4 (thin binary shell + cross-cutting orchestrators):
  hogman-cli         (~60k)   main.rs, clap subcommand dispatch, manifest/, doctor/,
                              black-box CLI E2E (deps: client-core, client-ops, daemon, tui)
```

*(If `manifest/`, `update/`, or `doctor/` later become hot independent edit surfaces, they can be peeled off Layer 2 cleanly as tiny leaf crates without touching `hogman-client-core` or `hogman-daemon`.)*

### Pillar 3: Incremental Compilation & Link-Time Engineering
1. **Consolidate integration test binaries (36 → ~6 in `hogman`, 33 → 6 in `hogman-ops/v2`).**
   - Group `crates/<pkg>/tests/*.rs` into `crates/<pkg>/tests/integration/main.rs` (`mod ...;`).
   - Keep a separate binary only where required by distinct features (e.g., `dev_client_guards.rs` for `--features dev-client`) or heavy black-box E2E separation.
2. **Cross-platform `[profile.dev]` tuning in workspace `Cargo.toml`:**
   ```toml
   [profile.dev]
   debug = "line-tables-only"

   [profile.dev.package."*"]
   debug = false
   ```
   - Keeps file:line backtraces for Hogman crates while stripping gigabytes of third-party DWARF debug info.
   - Optionally `opt-level = 2` on `argon2` if KDF unit tests are slow in debug mode.
3. **Fast linker on Linux CI (`lld`), scoped strictly to CI env:**
   - Install `lld` + `clang` in Linux CI and pass `RUSTFLAGS="-C link-arg=-fuse-ld=lld"` (never hard-coded in checked-in `.cargo/config.toml` where it would break vanilla Linux dev machines). macOS already uses Apple's fast `ld-prime`.
4. **Adopt `cargo-nextest` (local + CI, with `cargo test` fallback in `deploy/run-tests.sh`):**
   - Process-per-test parallelism across cores (big win for loopback/socket tests), per-test timeouts, and slow-test reporting. Keep a fast `cargo test --doc` check if doctests exist.

### Pillar 4: Crate-Scoped Test Execution (`deploy/affected-crates.py`)
Drive test selection directly from `cargo metadata --no-deps --format-version=1` instead of brittle hand-maintained path lists:
1. Compute `git diff --name-only <base>...HEAD` (three-dot merge-base).
2. **Fail-closed global triggers:** if any changed file is `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `crates/patches/**`, `.github/workflows/ci.yml`, or any non-docs file outside `crates/<member>/`, select **all workspace crates**.
3. Otherwise map changed files under `crates/<member>/` to touched crates and walk the **transitive reverse dependency graph** across **`normal` + `build` + `dev`** edges.
4. Wire into both `deploy/run-tests.sh pr --changed` (local & `dev` PRs) and `ci.yml` (feature PRs), while **always running full `--workspace`** on `dev -> main` release PRs, nightly schedules, `workflow_dispatch`, and global-trigger PRs.

---

## 3. Red-Team Review (Adversarial Findings & Mitigations)

| # | Red-Team Attack / Failure Mode | Verified Evidence in Repo | Mitigation Built into Plan |
|---|---|---|---|
| **RT-1** | **`env!("CARGO_BIN_EXE_hogman")` breaks if black-box E2E tests move out of `hogman-cli`.** | 10 of 14 files in `crates/hogman-cli/tests/` spawn `env!("CARGO_BIN_EXE_hogman")` directly (`milestone1_live_daemon_e2e`, `cli_live_registry_e2e`, `d100_pen_delete_leave_tests`, `step1_alpn_stream_tests`, `step2_developer_api_tests`, `unified_daemon_hosting_tests`, `compute_substrate_pr2_tests`, `v0_2_2_member_device_model_e2e`, `dev_client_guards`, etc.). | Keep black-box `CARGO_BIN_EXE_hogman` E2E tests in `hogman-cli/tests/` (consolidated into 1 E2E binary + 1 `dev-client` binary); move *in-process* unit/integration tests into their owning extracted crates. |
| **RT-2** | **`#[cfg(feature = "dev-client")]` (`D-117`) split-brain risk across crates.** | `feature = "dev-client"` is checked across `dev_guard.rs`, `state/hgo1.rs`, `cli/update.rs`, `cli/service.rs`, `cli/mod.rs`, `cli/status.rs`, `cli/admission.rs`. If a crate forgets to forward `dev-client`, a `hogman-dev` binary could accidentally touch prod `~/.hogman`. | Single source of truth in `hogman-client-core` (`pub const IS_DEV_CLIENT: bool`), explicit Cargo feature forwarding down the crate chain, plus a `dev_client_guards` test asserting every crate's `IS_DEV_CLIENT` matches. |
| **RT-3** | **Consolidated integration test binaries can break relative `include_str!` paths or hit shared-process collisions; `nextest` skips doctests.** | `crates/hogman-dag/tests/pobox_tests.rs` uses `include_str!("fixtures/wrapped_gmk_v2_vector.json")`; `api_server.rs` uses `include_str!` for static code-hygiene tests. (Zero `set_var`/`set_current_dir` found in `crates/*/tests/`, which is clean.) | Use `CARGO_MANIFEST_DIR` for test fixture paths; pair consolidation with `cargo-nextest` (process-per-test isolation!) and test plain `cargo test` fallback too; keep `cargo test --doc` if doctests exist. |
| **RT-4** | **`split-debuginfo = "unpacked"` & `lld` break cross-platform builds if set globally.** | `ci.yml` runs `windows-smoke` (`windows-latest` MSVC), `ios-check` (`macos-latest`), and `rust` (`ubuntu-24.04`). `split-debuginfo = "unpacked"` is unsupported on Windows MSVC; checked-in `.cargo/config.toml` `lld` breaks Linux machines without `clang`/`lld`. | Put only cross-platform-safe `debug = "line-tables-only"` and `[profile.dev.package."*"] debug = false` in `Cargo.toml`. Leave macOS on its unpacked default; enable `lld` strictly in Linux CI env vars. |
| **RT-5** | **`affected-crates.py` false negatives AND `hogman-cli` E2E fan-in trap.** | (a) Ignoring `dev-dependencies` in reverse-dep walks misses broken tests in downstream crates. (b) Two-dot `origin/dev..HEAD` diffs pull in unrelated upstream commits. (c) Because `hogman-cli` sits at the top of all extracted crates, editing `hogman-tui` still marks `hogman-cli` as a reverse dep — re-running all 10 heavy daemon E2E tests unless separated! | (a) Walk `normal` + `build` + `dev` edges. (b) Always use three-dot merge-base `BASE...HEAD`, fail-closed to `--workspace` on errors or non-crate edits. (c) Split `hogman-cli`'s thin CLI unit/smoke tests from its heavy black-box daemon E2E binary so leaf edits (`hogman-tui`) run `hogman-tui` + thin `hogman-cli` smoke, while heavy daemon E2E runs when `daemon`/`ops`/`core`/`hostd`/`net`/`dag` change (and always on `dev -> main`). |
| **RT-6** | **Over-fragmentation & merge-conflict blast radius with active `v0.2.15` PRs.** | Active in-flight `v0.2.15` feature PRs (Unified `listen`/`connect` + 11-field `hogman.toml` + Windows `I-156` fixes) editing `ops/host_shares.rs`, `cli/send.rs`, etc. Moving `src/` files now would cause severe rebase churn. Also, `s1_crate_boundary` currently only checks `hogman-cli`. | Reduce split from 8 crates to 5 cohesive crates (`client-core`, `client-ops`, `daemon`, `tui`, `cli`); update `s1_crate_boundary` to forbid `hogman-hostd` depending on *any* client crate; **sequence Phase 1 (zero `src/` moves) independently of Phases 2–4**, and coordinate the exact window for Phases 2–4 between feature blocks. |
| **RT-7** | **Shared `CARGO_TARGET_DIR` lock contention & `sccache` vs `CARGO_INCREMENTAL`.** | Multiple agents working in parallel git worktrees block on Cargo's target-dir lock if sharing `CARGO_TARGET_DIR`; `sccache` requires `CARGO_INCREMENTAL=0`, which helps fresh worktrees/CI but hurts tight single-worktree edit loops. | Keep per-worktree `target/` directories; use `sccache` only in CI or fresh worktrees, and keep `CARGO_INCREMENTAL=1` for active local edit-compile loops. |
| **RT-8** | **`hogman-client-ops` ↔ `hogman-daemon` cycle in Layer 2 (Phase 4).** | `manifest/{apply,export}.rs`, `doctor/checks.rs`, `ops/pobox.rs`, and `ops/host_shares.rs` call `daemon::ipc::*`, `daemon::connects::*`, `daemon::lock_log::*`, and `daemon::autorenew::*`. Putting `manifest`/`doctor` inside `hogman-client-ops` while `hogman-daemon` depends on `hogman-client-ops` forms a cycle. | Lift pure IPC client/wire types + `lock_log` + `connects_file` down into `hogman-client-core`, and keep `manifest/` and `doctor/` *above* `hogman-daemon` (in `hogman-cli` or a thin orchestrator) rather than inside `hogman-client-ops`. |
| **RT-9** | **`#5608` compile-time `sk_owner` isolation & static `include_str!` guard tests.** | `daemon/api_server.rs` relies on compile-time exclusion of `KeychainStore` and static source-scanning tests (`include_str!("api_server.rs")`, `api_pobox.rs`, `api_dial.rs`, etc.). | Preserve zero `KeychainStore` handle reachability in `api_server` when extracting `hogman-daemon`, and anchor all static `include_str!` hygiene tests via `CARGO_MANIFEST_DIR`. |
| **RT-10** | **`#![forbid(unsafe_code)]` & platform-proc crate confinement.** | `hogman-win-proc` and `hogman-darwin-proc` encapsulate OS FFI; new client crates should never drift into `unsafe` or leak platform-proc deps across OS targets. | Mandate `#![forbid(unsafe_code)]` at crate root on all 4 new crates (`client-core`, `client-ops`, `daemon`, `tui`), keep `hogman-win-proc`/`hogman-darwin-proc` strictly under `cfg(windows)`/`cfg(target_os = "macos")` in core/daemon only, and add all 4 new client crate names to `s1_crate_boundary`'s denylist alongside its strict allowlist. |
| **RT-11** | **`check-diff-guards.py` test-count gate & hardcoded `--test <name>` filters in `tests.json`/`ci.yml`.** | `deploy/check-s1-boundary.sh` and `ci.yml` invoke `cargo test -p hogman-hostd --test embedded_hostd_tests --locked s1_crate_boundary`; consolidating `tests/*.rs` into `tests/integration/main.rs` breaks hardcoded `--test` binary names and must keep net `#[test]`/`#[tokio::test]` count = 0 deleted under `check-diff-guards.py`. | Audit all `--test <name>` references across `deploy/` and `.github/workflows/` before consolidating; update them in lockstep (or preserve `embedded_hostd_tests` if cleaner), verify `deploy/check-diff-guards.py`, and compare **test names** (allowing only a module-path prefix change), not just counts, so a move cannot hide a deleted test behind an added one. |
| **RT-12** | **`dev-client` feature unification can leak into the shipped prod binary (`D-117`).** | After the split, Cargo unifies features across the whole dep graph of `-p hogman-cli`: if *any* workspace crate enables `hogman-client-core/dev-client` unconditionally in `[dependencies]`, the shipped prod `hogman` binary silently becomes a dev client. The RT-2 test alone cannot catch this. | (a) Add a `cargo metadata` guard verifying **only** `hogman-cli`'s own `dev-client` feature may enable `dev-client` on other workspace crates (zero unconditional `[dependencies]` enables); (b) `release.yml` asserts the built binary reports non-dev (`dev_client=false`) before signing; (c) keep release builds strictly package-scoped (`-p hogman-cli --bin hogman`), never `--workspace`. |
| **RT-13** | **Affected-crate selection false negatives, skipped-as-pass CI checks, and `nextest` retries hiding flakes.** | (a) Loose "docs" matching could skip Rust on `deploy/**`, `deny.toml`, `.cargo/**`, or `affected-crates.py` edits; (b) GitHub treats `if:`-skipped required checks as passing; (c) automatic `nextest` retries mask intermittent flakes (`I-168`/`I-169`). | (a) Explicit docs allowlist (`docs/**`, `*.md` outside `crates/`, `changelog.d/**`) — everything else outside `crates/<member>/` or any diff/metadata error fails closed to `--workspace`; (b) required CI jobs keep stable names, never `if:`-skip as pass, and print the selector decision before exiting 0; (c) `nextest` `retries = 0` in CI and treat 0 tests run for a selected crate as failure. |
| **RT-14** | **Unpinned build/test tooling weakens SLSA supply-chain posture.** | Floating `latest` installers or `curl \| sh` for `cargo-nextest`/`sccache` in CI violate pinned-toolchain discipline. | Install `cargo-nextest` (and `sccache` if used) strictly pinned (`cargo install --locked --version =X.Y.Z` or SHA-pinned action with checksum-verified binary); `lld`/`clang` from the runner distro packages are fine. |
| **RT-15** | **`#5608` `sk_owner` isolation should be a hard crate boundary, not only a source scan.** | Relying solely on `include_str!` scans to keep `KeychainStore`/owner-key loading out of `daemon/api_server` is weaker than enforcing it at the Cargo dependency boundary. | Put `KeychainStore` / owner-key loading in a crate `api_server` cannot depend on (e.g. a small `hogman-client-keys` crate excluded from `hogman-daemon`, or in `client-ops` with an `s1`-style `cargo metadata` assertion that the API-serving crate's dep graph excludes it), keeping existing `include_str!` scans as defense-in-depth. *(Note: no `include_str!` in `crates/` currently uses `../`, so RT-3's `CARGO_MANIFEST_DIR` update is only needed for moved test fixtures.)* |

---

## 4. Phased Rollout, Ownership & Schedule

| Phase | Owner | Scope | Touching `src/`? | Scheduled Window |
|---|---|---|---|---|
| **Phase 1** | Ops/CI | Consolidate 36 test binaries → ~6 (`hogman`) + 33 → 6 (`hogman-ops/v2`); `[profile.dev]` tuning; Linux CI `lld`; `cargo-nextest` + fallback; `deploy/affected-crates.py` in `run-tests.sh` & `ci.yml`; wire `hogman-win-proc`, `hogman-hostd --lib`, and `hogman-net --lib` into `windows-smoke` in `ci.yml` | **No** (only `tests/`, `Cargo.toml`, `deploy/`, `.github/workflows/ci.yml`) | **Immediately after `feat/v0-2-15-unified-listen-connect-and-slim-toml` merges to `dev`** (last `v0.2.15` feature block) |
| **Phase 2** | Core/CLI | Invert `lower -> cli` back-edges; extract `hogman-client-core` (`state`, `config`, `registry_client`, `peer_uid`, `net_bind`, `pac`, `dev_guard`, pure IPC wire/client, `lock_log`, `connects_file`) + `D-117` feature-parity guard + `#![forbid(unsafe_code)]` + expanded `S1` boundary check | Yes | **Right after Phase 1 + live dev-build verification wrap up** (before `v0.2.16` SSE presence / async PO-Box `send`) |
| **Phase 3** | Core/CLI | Extract `hogman-tui` (`ratatui`/`crossterm` isolated, `#![forbid(unsafe_code)]`) | Yes | Immediately after Phase 2 |
| **Phase 4** | Core/CLI | Extract `hogman-client-ops` (`ops/`, `update/`) and `hogman-daemon` (preserving `#5608` `sk_owner` isolation), keeping `manifest/` + `doctor/` above `hogman-daemon` in `hogman-cli` + separate thin CLI smoke vs black-box E2E test binaries | Yes | Immediately after Phase 3 |
