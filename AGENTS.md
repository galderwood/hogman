# AGENTS.md

Agent operating map for `galderwood/hogman` (Hogman V2 client, host daemon, extension).

## Repo map

- `crates/hogman-dag`: canonical RFC 8949 CBOR codec, Layer-0 authority log, PQ `GMK` wraps, PO Box.
- `crates/hogman-net`, `crates/hogman-acme`: `iroh`/`noq` QUIC transport, `ALPN_GAME` barrier, DNS-01 ACME client.
- `crates/hogman-hostd`: embedded host daemon library (RFC 9113 triple-lock, `cap-std` folders, `ALPN_GAME` barrier).
- `crates/hogman-cli` (+ `hogman-darwin-proc`, `browser-ext/`): `hogman` CLI/daemon, `api.sock`, `vt100`, MV3 extension.
- `formal/hogman_v2.qnt` & `deploy/`: Gate 5 Quint model; release, workflow, diff-guard, and test harness scripts (`deploy/tests.json`).

## Local tests

- **Routine `dev` PRs (targeted local checks):** Run fast invariant suites (`deploy/run-tests.sh pr --suite diff-guards --suite changelog-check --suite s1-crate-boundary --suite rust-clippy`) plus targeted `cargo test -p <changed-crates> --locked` for the crates you touched (and native Windows tests when touching Windows code). Avoid burning 8+ minutes re-running the entire workspace test suite on single-block `dev` PRs unless the change is workspace-wide.
- **`dev -> main` release PRs (full gate):** Run the full `deploy/run-tests.sh pr` (`--list` to inspect suites, `--verbose` for full logs) before cutting a release PR; CI runs full checks on `dev -> main`.
- Run `deploy/run-tests.sh full` for extended checks (`quint`, `cargo-deny`), or `deploy/run-tests.sh formal` for Quint only.
  - Prereqs for `full`/`formal`: `(cd formal && npm ci --ignore-scripts --no-audit --no-fund)`, `cargo-deny`.

## Permanent invariants

- **S1 crate boundary:** `hogman-hostd` must never depend on `hogman-cli` or client keystore/keychain code.
- **`D-56` reject-don't-truncate:** reject oversized or malformed inputs; never silently truncate.
- **`api.sock` isolation:** compile-time `sk_owner` exclusion and fail-closed `allowed_pens`.
- **Header stripping:** strip inbound `X-Hogman-*` headers at proxy and host boundaries.
- **Pure-move test consolidation:** moving or refactoring tests must preserve total test count (record before/after counts); deleting or `#[ignore]`-ing any test requires a stated reason and `@swinherd` sign-off (enforced by `deploy/check-diff-guards.py`).
- **Repository privacy:** zero personal names/usernames, local home paths, private overlay domains/IPs, or internal workspace names in tracked files, commits, or PR text; use generic examples only.

## Architecture & Surface-Area Discipline

- **Pre-Code Surface-Delta Review (Rule 2):** Any PR that modifies the Surface-Area Lockfile (`surface_area_lockfile` tests in `hogman-dag`, `hogman-daemon`, and `hogman-cli`) — adding **or** removing an `ALPN_*` constant, `MailBody` / `HostShareKind` / `StreamProto` / `DaemonIpcRequest` variant, persistent or secret-bearing state file or keychain slot, daemon inbound listener, outbound HTTP client builder, top-level `hogman.toml` schema field, or `test-support` / `dev-client` Cargo feature — MUST include a **1-page Pre-Code Surface-Delta Review** (2–3 competing shapes, exact added/removed surface budget, and cross-cutting seam check) independently reviewed by `@swinherd` / owner before implementation.
- **Pure Decision Cores + Direct RAII Shells (Rule 3):** Keep snapshot, decision, and validation logic (`hogman-dag`, `share_resolve`, manifest/path validation) pure and zero-I/O. Keep async streaming and OS boundary shells (`cap_std::Dir`, `OwnedSemaphorePermit`, `ZeroizeOnDrop`, `DiskReservationGuard`) using direct RAII ownership — do not force `Vec<Effect>` or mini-VM indirection onto streaming or OS boundary shells.
- **Reuse-Before-Writing:** Before adding private-file I/O, CBOR codecs, HTTP/1.1 parsers, QUIC stream pools, or test fixtures, reuse the canonical shared primitive (`fs_security`, `hyper`, Wave 2A `test_support` builders) instead of copy-pasting a second copy.
- **Removal Discipline:** Before removing any public crate export, CLI subcommand, or persisted file, grep `hogman-ops` (`v2/` and `deploy/`) for callers and verify leftover on-disk secret files have a safe zero-wipe path.

## `@hogman` -> `@farmer` integration handoff

- **Cohesive block PRs:** Land one cohesive PR per self-contained feature block instead of slicing a single feature into 3–4 serial micro-PRs. Split out a separate PR only when a `CODEOWNERS` path (`/.github/`, `/deploy/`, `/deny.toml`, `/formal/`, `/SECURITY.md`) requires isolated approval.
- **Continuous `dev` merges, releases on demand:** Merge finished blocks continuously to `dev` and build dev binaries for testing against the dev server as needed. Hold formal `dev -> main` binary releases until explicitly requested by the maintainer.
- **`@hogman` owns:** design -> build -> targeted local green -> open cohesive PR into `dev` with the handoff contract below, then stop.
- **`@farmer` owns:** read contract -> CI -> rebase -> gate verification -> merge to `dev` (and cut `dev -> main` releases only when requested).
- **2-round stall / bounce exit:** if CI or fix rounds fail twice without shrinking the error count, stop editing code and escalate with the exact failure output instead of spinning.
- **Subagent fan-out:** pre-declare join mode (`ALL` for builds/tests, `SETTLED` for research/audits) and disjoint file ownership before spawning parallel workers.

```yaml
goal: "<1-line behavior or invariant change>"
files_to_change:
  - "<path>"
done_when:
  - "<verifiable condition>"
rejected:
  - "<explicitly out-of-scope alternative or non-goal>"
gates:
  - "targeted cargo test + clippy + s1-crate-boundary + diff-guards (full deploy/run-tests.sh pr on release PRs)"
evidence:
  - "<command>: PASS (<summary>)"
```

## Deeper docs

- Architecture & threat model: [docs/architecture.md](docs/architecture.md)
- Developer API, tunnels, PO Box & `api.sock`: [docs/developer-api.md](docs/developer-api.md)
- Zero-network Linux hosting: [docs/zero-network-systemd.md](docs/zero-network-systemd.md)
- Formal model & tooling: [formal/hogman_v2.qnt](formal/hogman_v2.qnt), [deploy/README.md](deploy/README.md), [changelog.d/README.md](changelog.d/README.md)
- Policy: [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)
