# `deploy/`

Release, workflow-check, and changelog tooling for `galderwood/hogman`:

- `release.sh` — pure-V2 preflight and dispatch helper for `.github/workflows/release.yml` (validates V2 semver tag ancestry on `origin/main`, `Cargo.toml` workspace version equality, changelog fragments, and workflow syntax; never compiles or signs releases on a workstation). `.github/workflows/release.yml` builds all 5 single-binary V2 assets (`hogman-*`) and the multi-arch `ghcr.io/galderwood/hogman-sidecar` `FROM scratch` image, dual-signs `hogman-SHA256SUMS` (domain-separated Ed25519 + FIPS 204 ML-DSA-87 with context `hogman-client-release-v2`), attaches SLSA attestations, and publishes strictly as a GitHub **prerelease**. Production promotion to `/releases/latest` and GHCR `:latest` happens exclusively via `.github/workflows/promote.yml` with explicit `decision_ref`, `staging_signoff_ref`, and `cutover_decision_ref` governance gates.
- `check-workflows.py` — validates GitHub Actions workflow YAML, `bash -n` shell steps, embedded Python ASTs, and release-gate invariants across `.github/workflows/*.yml`.
- `test-release-ci-gate.sh` — offline stubbed-`gh` unit tests for `.github/workflows/release.yml`'s `ci (v2 gate)` check (direct green commit, matched merged-PR `^2` head, mismatched PR, skipped-only refusal, and non-`github-actions` / missing `app.slug` / wrong-name refusal).
- `changelog-fold.sh` & `test-changelog-fold.sh` — validates `changelog.d/` fragments, renders GitHub Release notes, and folds fragments into `CHANGELOG.md`.
- `tests.json` & `run-tests.sh` — single manifest and summary-first tier runner (`pr`, `formal`, `full`) executing suite argv arrays directly via `python3 -I` (`shell=False`).
- `check-diff-guards.py` & `test_check_diff_guards.py` — fast diff guard for Rust test integrity (pure-move consolidation + `#[ignore]` guard), repository privacy/anonymity, and hard-coded secrets.
- `check-s1-boundary.sh`, `check-quint.sh`, `check-sidecar.sh` — thin wrappers invoked by `deploy/tests.json` matching `.github/workflows/ci.yml`.
