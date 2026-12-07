# `deploy/`

Build, release, workflow-check, and changelog tooling for `galderwood/hogman`:

- `build-bins.sh` — compiles the `hogman` client (6 platforms) and `registrar` (Linux amd64/arm64) inside a digest-pinned Go container using the allowlist-generated `core/{join,registrar}/build-tags.txt` (`-trimpath`) with `HOGMAN_VERIFY_BUILD_TAGS=1`.
- `release.sh` — verifies GitHub build provenance from `.github/workflows/build.yml`, dual-signs client `SHA256SUMS` (Ed25519 + FIPS 204 ML-DSA-87) and self-verifies against pinned keys, packages source and binary tarballs owned by `0:0`, and publishes an immutable GitHub **prerelease** alongside `.github/workflows/release.yml` (which pushes the multi-arch `ghcr.io/galderwood/hogman-sidecar` scratch image by digest, attests and verifies it, and tags `:v<ver>` only). After staging verification passes, `.github/workflows/promote.yml` re-verifies all digests, signatures, and SLSA provenance and promotes the verified tag to `latest` (both the GitHub Release and GHCR `:latest`). If tagging fails after publish, recover using the digest recorded in the GitHub Release notes: `docker buildx imagetools create -t ghcr.io/galderwood/hogman-sidecar:v<ver> ghcr.io/galderwood/hogman-sidecar@sha256:<digest>`.
- `check-workflows.py` — validates GitHub Actions workflow YAML, `bash -n` shell steps, embedded Python ASTs, and release-gate invariants across `.github/workflows/*.yml`.
- `changelog-fold.sh` & `test-changelog-fold.sh` — validates `changelog.d/` fragments, renders GitHub Release notes, and folds fragments into `CHANGELOG.md`.
