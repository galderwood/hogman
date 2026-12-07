## What and why

<!-- One or two sentences explaining what changed and why. Link any related issue. -->

## Checklist

- [ ] **Docs:** `README.md` and relevant module docs (`core/README.md`, `docs/`, `browser-ext/README.md`, `mobile/*/README.md`) say what this changes, **or** it isn't user-facing because: ___
- [ ] **Changelog:** added a fragment in `changelog.d/` (or `CHANGELOG.md` under Unreleased).
- [ ] **Security-relevant?** Then it names the standard it follows (OWASP, TUF, SLSA, CIS, RFC…) and has a dedicated security review.
- [ ] Tests cover the change, and local `go vet` / `go test` pass for the packages touched (`cd core && GOFLAGS="-tags=$(cat join/build-tags.txt)" go test ./...`).

The reviewer checks the Docs box as well as the code: a change that changes what users or keepers see isn't done until the docs say so.
