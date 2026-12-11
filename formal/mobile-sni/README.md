# Mobile Outbound SNI Filter — Formal Model (Quint)

This directory contains the Quint state-machine model and deterministic conformance trace generator for the mobile Pen Lock outbound SNI filter (`core/join/mobile/sni_filter.go`).

## Files

- `sni_filter.qnt` — Quint model of `mobile.OutboundSNIFilter` covering lock/gate/pin-violation enforcement, non-443/UDP/ICMP blocking, ref-counted `:41645` revlog gossip leases, TFO SYN-with-payload rejection, multi-segment TLS ClientHello SNI reassembly, `ClientHello+FIN` non-caching, 5s half-close FIN grace, 30s re-verification TTL expiry, `UpdatePen` peer IP swaps and zone changes, `SetLockState` manager swaps, live revocations, `PurgeInvalidVerifiedFlows`, one-shot blocked-flow `RST|ACK`, and the async `flushCh` worker queue.
- `gen_conformance.mjs` — Offline Node generator that runs the 11 targeted security scenarios (`quint test`) and 4 fixed-seed 30-step random walks (`quint run`) against the SHA-512-pinned Quint binary in `formal/penlock/node_modules/.bin/quint` and writes canonical deterministic JSON traces to `core/join/mobile/testdata/sni_conformance.json`.

## Modeled Safety Invariants (`allInvariants`)

Every reachable state in `sni_filter.qnt` must satisfy all seven invariants:

1. `invNoUnauthorizedFlushAfterSwap` — `runAsyncFlush` never injects queued multi-segment ClientHello packets after a `flushGen` bump, peer IP swap or removal, `LockPinViolation`, `gatePending`, manager swap, revocation, or attestation expiry; `flushCh` overflow fails closed (blocks + `RST|ACK`, never caches `verified`); and `UpdatePen` on zone/peer change plus `SetLockState` on manager swap strictly increment `flushGen`.
2. `invNoDataPlaneLeakWhenGated` — While `pinViolated` is true, zero outbound packets pass or flush; while `gatePending` is true, zero non-revlog data plane packets leave outbound.
3. `invNon443BlockedWhenLocked` — While `locked || gatePending`, TCP non-443, UDP (including QUIC `:443`), and ICMP packets never pass, and TCP `:41645` passes only when matching an active revlog lease to a live non-revoked non-core peer.
4. `invTFOSynPayloadBlocked` — TCP Fast Open `SYN` packets carrying payload never pass when `locked || gatePending`.
5. `invClientHelloFINNotCached` — Verified `ClientHello+FIN` packets (single-segment or multi-segment) never insert a `verified` flow entry.
6. `invBlockedOneShotRST` — Active `blocked` flows inject at most one inbound `RST|ACK`; once `needRST` is cleared, subsequent packets drop silently with zero RSTs.
7. `invLivePeerFlowBinding` — While `locked || gatePending`, no `pending` or `verified` flow ever remains bound to a removed or remapped peer IP.

## Verification & Fixture Regeneration

Install the SHA-512-pinned Quint toolchain from `formal/penlock` (reused without duplicating `node_modules`) and run all checks from the repository root:

```sh
(cd formal/penlock && npm ci --ignore-scripts --no-audit --no-fund --prefer-offline)
QUINT=formal/penlock/node_modules/.bin/quint

# 1. Type and effect check
"$QUINT" typecheck formal/mobile-sni/sni_filter.qnt

# 2. Deterministic security & TOCTOU unit scenarios (11 scenarios)
"$QUINT" test --backend typescript --seed 1 formal/mobile-sni/sni_filter.qnt

# 3. Bounded randomized simulation over all seven invariants
"$QUINT" run --backend typescript --max-samples=500 --max-steps=30 \
  --invariant=allInvariants formal/mobile-sni/sni_filter.qnt

# 4. Regenerate deterministic Go conformance traces
node formal/mobile-sni/gen_conformance.mjs \
  --quint "$QUINT" \
  --spec formal/mobile-sni/sni_filter.qnt \
  --out core/join/mobile/testdata/sni_conformance.json

# 5. Replay all traces against mobile.OutboundSNIFilter in Go
(cd core && go test -tags "$(tr -d '\r\n' < join/mobile/build-tags.txt)" -race -count=1 \
  -run TestQuintMobileSNIFilterConformanceReplay ./join/mobile)
```
