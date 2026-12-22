# `deploy/`

Build, release, workflow-check, and changelog tooling for `galderwood/hogman`:

- `build-bins.sh` — compiles the `hogman` client (6 platforms) and `registrar` (Linux amd64/arm64) inside a digest-pinned Go container using the allowlist-generated `core/{join,registrar}/build-tags.txt` (`-trimpath`) with `HOGMAN_VERIFY_BUILD_TAGS=1`.
- `release.sh` — pure-V2 preflight and dispatch helper for `.github/workflows/release.yml` (validates V2 semver tag ancestry on `origin/main`, `Cargo.toml` workspace version equality, changelog fragments, and workflow syntax; never compiles or signs releases on a workstation). `.github/workflows/release.yml` builds all 10 V2 binaries (`hogman-*`, `hogman-hostd-*`) and the multi-arch `ghcr.io/galderwood/hogman-sidecar` `FROM scratch` image, dual-signs `hogman-SHA256SUMS` (domain-separated Ed25519 + FIPS 204 ML-DSA-87 with context `hogman-client-release-v2`), attaches SLSA attestations, and publishes strictly as a GitHub **prerelease**. Production promotion to `/releases/latest` and GHCR `:latest` happens exclusively via `.github/workflows/promote.yml` with explicit `decision_ref`, `staging_signoff_ref`, and `cutover_decision_ref` governance gates.
- `check-workflows.py` — validates GitHub Actions workflow YAML, `bash -n` shell steps, embedded Python ASTs, and release-gate invariants across `.github/workflows/*.yml`.
- `test-release-ci-gate.sh` — offline stubbed-`gh` unit tests for `.github/workflows/release.yml`'s `ci (v2 gate)` check (direct green commit, matched merged-PR `^2` head, mismatched PR, and skipped-only refusal).
- `changelog-fold.sh` & `test-changelog-fold.sh` — validates `changelog.d/` fragments, renders GitHub Release notes, and folds fragments into `CHANGELOG.md`.
