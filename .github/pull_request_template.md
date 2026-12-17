## What and why

<!-- One or two sentences explaining what changed and why. Link any related issue. -->

## Checklist

- [ ] **Docs:** `README.md` and relevant docs (`docs/v2-architecture.md`, `browser-ext/README.md`, `mobile/*/README.md`) say what this changes, **or** it isn't user-facing because: ___
- [ ] **Changelog:** added a fragment in `changelog.d/` (or `CHANGELOG.md` under Unreleased).
- [ ] **Security-relevant?** Then it names the standard it follows (OWASP, TUF, SLSA, CIS, RFC…) and has a dedicated security review.
- [ ] Tests cover the change, and local Rust/extension checks pass (`cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`).

The reviewer checks the Docs box as well as the code: a change that changes what users or keepers see isn't done until the docs say so.
