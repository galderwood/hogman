## What and why

<!-- One or two sentences explaining what changed and why. Link any related issue. -->

## Integration Handoff Contract (`@hogman` -> `@farmer`)

```yaml
goal: ""
files_to_change:
  - ""
done_when:
  - ""
rejected:
  - ""
gates:
  - "deploy/run-tests.sh pr"
evidence:
  - ""
```

## Checklist

- [ ] **Docs:** `README.md` and relevant docs (`docs/architecture.md`, `browser-ext/README.md`, `mobile/*/README.md`) say what this changes, **or** it isn't user-facing because: ___
- [ ] **Changelog:** added a fragment in `changelog.d/` (or `CHANGELOG.md` under Unreleased), or not user-facing.
- [ ] **Security-relevant?** Then it names the standard it follows (OWASP, TUF, SLSA, CIS, RFC…) and has a dedicated security review.
- [ ] Local PR gate passes (`deploy/run-tests.sh pr`), and any test consolidation is a pure move (before/after counts recorded; `@swinherd` sign-off for any deleted/ignored test).

The reviewer checks the Docs box as well as the code: a change that changes what users or keepers see isn't done until the docs say so.
