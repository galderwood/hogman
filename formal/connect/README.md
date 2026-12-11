# Connect a Machine — Multi-Pen Lifecycle Formal Model (Quint)

This directory contains the Quint state-machine model and deterministic conformance trace generator for the multi-pen host daemon lifecycle (`core/join/internal/hostd/lifecycle.go`).

## Files

- `connect.qnt` — Quint model of `hostd.LifecycleState`: pen attachment (`connectPen`), removal/kick (`disconnectPen` / `RemoveOrKickPen`), local primary promotion/demotion (`setPrimaryPenLocal`), and per-pen share routes (`addShare`, `stopShare`), including both accepted and fail-closed rejected transitions.
- `gen_conformance.mjs` — Offline Node generator that runs the targeted multi-pen journey tests (`quint test`) and fixed-seed 30-step random walks (`quint run`) against the SHA-512-pinned Quint binary in `formal/penlock/node_modules/.bin/quint` and writes deterministic JSON traces to `core/join/internal/hostd/testdata/connect_conformance.json`.

## Modeled Safety Invariants (`allInvariants`)

Every reachable state in `connect.qnt` must satisfy all six invariants:

1. `invPrimaryIntegrity` — Whenever `primaryPen != ""`, that pen is connected with `primary == true`, `consoleEnabled == true`, `penLocked == true`, a non-empty valid subdomain `consoleFQDN` under its zone, and a non-empty `ownerMemberUID`.
2. `invSingleConsole` — Every connected pen has a valid canonical zone key, and every non-primary connected pen has `primary == false`, `consoleEnabled == false`, and `consoleFQDN == ""`.
3. `invOptionAPenLock` — No unlocked pen (`penLocked == false`) ever has `primary == true`, `consoleEnabled == true`, or a non-empty `consoleFQDN`.
4. `invDisjointConsoleAndShares` — For every connected pen, `consoleFQDN` never appears in `shares`, and every share FQDN is a strict subdomain of that pen's zone.
5. `invNoSecondaryAutoPromotion` — Any `disconnect_pen` targeting the active primary pen clears `primaryPen` to `""` without auto-promoting any remaining connected pen (even if Pen-Locked), and transitioning `primaryPen` from `""` to non-empty is only possible via explicit `set_primary_local` or `connect_pen` with `noConsole == false`.
6. `invSelfLockoutProtected` — Any `stop_share` (local or remote) targeting the active primary pen's `consoleFQDN` fails closed with `console_self_lockout` (`hostd.ErrCannotStopConsoleRoute`) and leaves `primaryPen`, `consoleEnabled`, and `consoleFQDN` unchanged.

## Verification & Fixture Regeneration

Install the SHA-512-pinned Quint toolchain from `formal/penlock` (reused without duplicating `node_modules`) and run all checks from the repository root:

```sh
(cd formal/penlock && npm ci --ignore-scripts --no-audit --no-fund --prefer-offline)
QUINT=formal/penlock/node_modules/.bin/quint

# 1. Type and effect check
"$QUINT" typecheck formal/connect/connect.qnt

# 2. Deterministic multi-pen journey unit tests (8 scenarios)
"$QUINT" test --backend typescript --seed 1 formal/connect/connect.qnt

# 3. Bounded randomized simulation over all six invariants
"$QUINT" run --backend typescript --max-samples=500 --max-steps=30 \
  --invariant=allInvariants formal/connect/connect.qnt

# 4. Regenerate deterministic Go conformance traces
node formal/connect/gen_conformance.mjs \
  --quint "$QUINT" \
  --spec formal/connect/connect.qnt \
  --out core/join/internal/hostd/testdata/connect_conformance.json

# 5. Replay all traces against hostd.LifecycleState in Go
(cd core && go test -tags "$(tr -d '\r\n' < join/build-tags.txt)" -race -count=1 \
  -run TestQuintConnectConformanceReplay ./join/internal/hostd)
```

CI regenerates `connect_conformance.json` into `$RUNNER_TEMP` and fails the `unit` job on any byte diff against the checked-in fixture before running Go tests.
