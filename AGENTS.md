# AGENTS.md

Agent operating map for `galderwood/hogman` (Hogman V2 client, host daemon, extension, mobile).

## Repo map

- `crates/hogman-dag`: canonical RFC 8949 CBOR codec, Layer-0 authority log, PQ `GMK` wraps, PO Box.
- `crates/hogman-net`, `crates/hogman-acme`: `iroh`/`noq` QUIC transport, `ALPN_GAME` barrier, DNS-01 ACME client.
- `crates/hogman-hostd`: embedded/sealed host daemon library (RFC 9113 triple-lock, `cap-std` folders, sidecar).
- `crates/hogman-cli` (+ `hogman-mobile`, `hogman-darwin-proc`, `browser-ext/`): `hogman` CLI/daemon, `api.sock`, `vt100`, MV3 extension.
- `formal/hogman_v2.qnt` & `deploy/`: Gate 5 Quint model; release, workflow, diff-guard, and test harness scripts (`deploy/tests.json`).

## Local tests

- Run `deploy/run-tests.sh pr` before opening any PR into `dev` (`--list` to inspect suites, `--suite <name>` to filter, `--verbose` for full logs).
- CI runs on `dev -> main` release PRs (not PRs into `dev`), so local `deploy/run-tests.sh pr` is mandatory.
- Run `deploy/run-tests.sh full` for extended checks (`quint`, `cargo-deny`, `ios-check`, `sidecar-check`), or `deploy/run-tests.sh formal` for Quint only.
  - Prereqs for `full`/`formal`: `(cd formal && npm ci --ignore-scripts --no-audit --no-fund)`, `cargo-deny`, Docker buildx, `rustup target add aarch64-apple-ios`.

## Permanent invariants

- **S1 crate boundary:** `hogman-hostd` must never depend on `hogman-cli` or client keystore/keychain code.
- **`D-56` reject-don't-truncate:** reject oversized or malformed inputs; never silently truncate.
- **`api.sock` isolation:** compile-time `sk_owner` exclusion and fail-closed `allowed_pens`.
- **Header stripping:** strip inbound `X-Hogman-*` headers at proxy and host boundaries.
- **Pure-move test consolidation:** moving or refactoring tests must preserve total test count (record before/after counts); deleting or `#[ignore]`-ing any test requires a stated reason and `@swinherd` sign-off (enforced by `deploy/check-diff-guards.py`).
- **Repository privacy:** zero personal names/usernames, local home paths, private overlay domains/IPs, or internal workspace names in tracked files, commits, or PR text; use generic examples only.

## `@hogman` -> `@farmer` integration handoff

- **`@hogman` owns:** design -> build -> local green (`deploy/run-tests.sh pr`) -> open PR into `dev` with the handoff contract below, then stop.
- **`@farmer` owns:** read contract -> CI -> rebase -> gate verification -> merge -> release.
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
  - "deploy/run-tests.sh pr"
evidence:
  - "<command>: PASS (<summary>)"
```

## Deeper docs

- Architecture & threat model: [docs/architecture.md](docs/architecture.md)
- Developer API, tunnels, PO Box & `api.sock`: [docs/developer-api.md](docs/developer-api.md)
- Zero-network / sealed hosting: [docs/zero-network-systemd.md](docs/zero-network-systemd.md), [docs/sealed-server.md](docs/sealed-server.md)
- Formal model & tooling: [formal/hogman_v2.qnt](formal/hogman_v2.qnt), [deploy/README.md](deploy/README.md), [changelog.d/README.md](changelog.d/README.md)
- Policy: [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)
