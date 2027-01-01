// Hogman V2.0 — Formal Authority, GMK Encryption, Recovery & DNS-Scope Model
//
// Lean formal specification (Gate 5, D-106) of Hogman V2.0 Section 4.1 & Section 6:
//   - Strict forward-only linear hash-chained Layer-0 authority log (seq = 1, 2, 3...)
//   - Single pen key (GMK) with per-device wraps, key_commit & mandatory recovery_wrap
//   - Primary Owner, offline 24-word recovery key, active/revoked/quarantined devices
//   - Forward-only RotateOwner (no rollback_to_seq) + immediate Checkpoint compaction (zero 30-day clock)
//   - Adversarial actors: stolen laptop (sk_owner), equivocating writer, downgrade attacker
//   - All 8 Gate 5 safety invariants + recovery-key separation & non-blocking recovery + witnesses & mutants
//
// Verify with:
//   quint typecheck formal/hogman_v2.qnt
//   quint test --backend typescript --seed 1 formal/hogman_v2.qnt
//   quint run --backend typescript --max-samples=500 --max-steps=30 \
//     --invariant=AllInvariants --verbosity=1 formal/hogman_v2.qnt

module hogman_v2 {

  // =========================================================================
  // 1. Finite Domain, Constants & Pure Validators
  // =========================================================================

  pure val BOUND_PEN_SLUG: str = "pen1"
  pure val OTHER_PEN_SLUG: str = "pen2"
  pure val ALGS: Set[int] = Set(1, 2, 3)

  pure val OWNER_PKS: Set[str] = Set("own1", "own2", "own3", "own_weak")
  pure val OWNER_EK_HASHES: Set[str] = Set("", "ekh1", "ekh2")
  pure val REC_PKS: Set[str] = Set("rec1", "rec2", "rec_weak")
  pure val REC_EKS: Set[str] = Set("ek_rec1", "ek_rec2", "ek_rec_weak")
  pure val DEVICES: Set[str] = Set("d1", "d2", "d3", "h1", "h2", "d_weak")
  pure val GRANT_IDS: Set[str] = Set("g1", "g2", "g3", "g4")
  pure val PEN_SLUGS: Set[str] = Set("pen1", "pen2", "ab", "p--1")
  pure val SHARE_SLUGS: Set[str] = Set("app1", "web2", "ab", "x--y", "a.b", "home", "admin", "_psl")

  pure val OWNER_KEY_ALG: str -> int = Map("own1" -> 2, "own2" -> 3, "own3" -> 3, "own_weak" -> 1)
  pure val REC_KEY_ALG: str -> int = Map("rec1" -> 2, "rec2" -> 3, "rec_weak" -> 1)
  pure val REC_WRAP_ALG: str -> int = Map("ek_rec1" -> 2, "ek_rec2" -> 3, "ek_rec_weak" -> 1)
  pure val DEV_KEY_ALG: str -> int = Map("d1" -> 3, "d2" -> 3, "d3" -> 3, "h1" -> 3, "h2" -> 3, "d_weak" -> 1)
  pure val DEV_WRAP_ALG: str -> int = Map("d1" -> 3, "d2" -> 3, "d3" -> 3, "h1" -> 3, "h2" -> 3, "d_weak" -> 1)

  type SlugMeta = { len: int, hasDoubleDash: bool, hasDot: bool, reserved: bool }
  pure val SLUG_META: str -> SlugMeta = Map(
    "pen1"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "pen2"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "p--1"  -> { len: 4, hasDoubleDash: true,  hasDot: false, reserved: false },
    "app1"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "web2"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "ab"    -> { len: 2, hasDoubleDash: false, hasDot: false, reserved: false },
    "x--y"  -> { len: 4, hasDoubleDash: true,  hasDot: false, reserved: false },
    "a.b"   -> { len: 3, hasDoubleDash: false, hasDot: true,  reserved: false },
    "home"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: true  },
    "admin" -> { len: 5, hasDoubleDash: false, hasDot: false, reserved: true  },
    "_psl"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: true  }
  )

  pure def isValidFqdn(shareSlug: str, penSlug: str): bool = {
    val sh = shareSlug.in(SLUG_META.keys()) and { val m = SLUG_META.get(shareSlug); m.len >= 3 and not(m.hasDoubleDash) and not(m.hasDot) and not(m.reserved) }
    val pn = penSlug.in(SLUG_META.keys()) and { val m = SLUG_META.get(penSlug); m.len >= 3 and not(m.hasDoubleDash) and not(m.hasDot) }
    sh and pn
  }

  pure def maxInt(a: int, b: int): int = if (a >= b) a else b
  pure def isSpineOp(op: str): bool = op == "Genesis" or op == "RotateOwner" or op == "RotateRecoveryKey"
  pure def isGmkRotateOp(op: str): bool = op == "Genesis" or op == "RevokeDevice" or op == "Relink" or op == "RotateOwner" or op == "RotateRecoveryKey"
  pure def calcKeyCommit(oEpoch: int, gEpoch: int, gVal: int): int = oEpoch * 1000000 + gEpoch * 1000 + gVal
  pure def mapRemoveStr(m: str -> a, k: str): str -> a = m.keys().exclude(Set(k)).mapBy(x => m.get(x))
  pure def mapRemoveSet(m: str -> a, ks: Set[str]): str -> a = m.keys().exclude(ks).mapBy(x => m.get(x))
  pure def makeDeviceWraps(existing: (int, int, str) -> int, oEpoch: int, gEpoch: int, devs: Set[str], gVal: int): (int, int, str) -> int =
    devs.fold(existing, (acc, d) => acc.put((oEpoch, gEpoch, d), gVal))

  // =========================================================================
  // 2. Types, State Variables & Commit Helpers
  // =========================================================================

  type LogEntry = {
    seq: int, entryHash: int, prevHash: int, ownerEpoch: int, recoveryEpoch: int,
    author: str, coSigner: str, op: str, sigAlg: int, wrapAlg: int,
    floorSigAtWrite: int, floorWrapAtWrite: int,
    gmkEpoch: int, keyCommit: int, hasRecoveryWrap: bool, recoveryWrapEk: str,
    targetDev: str, targetIsHost: bool, ownerEkHash: str
  }
  type CertGrant = { grantId: str, penSlug: str, shareSlug: str, hostDev: str, ownerEpoch: int }
  type AcmeReceipt = {
    penSlug: str, shareSlug: str, grantId: str, hostDev: str,
    grantWasActive: bool, grantWasRevoked: bool, grantWasCurrentEpoch: bool,
    hostWasActive: bool, hostWasRevoked: bool,
    popWasValid: bool, penWasFrozen: bool, penWasPendingDelete: bool
  }
  type HostSharesReceipt = {
    ownerEpoch: int, seqAtAccept: int, hostDev: str,
    hostWasActive: bool, hostWasInActiveDevs: bool, hostWasRevoked: bool,
    penWasFrozen: bool, penWasPendingDelete: bool
  }
  type CheckpointBlob = {
    seq: int, entryHash: int, ownerEpoch: int, recoveryEpoch: int,
    pkRecovery: str, ekRecovery: str, ownerEkHash: str, revokedPubkeys: Set[str], revokedGrants: Set[str]
  }
  type LogState = {
    headSeq: int, entries: int -> LogEntry, activeSeqs: Set[int], nextHash: int,
    hasCheckpoint: bool, checkpoint: CheckpointBlob, anchorCheckpointSeq: int
  }
  type AuthState = {
    ownerEpoch: int, pkOwner: str, ownerEkHash: str,
    retiredOwnerPks: Set[str], lastOwnerRotSeq: int,
    recoveryEpoch: int, pkRecovery: str, ekRecovery: str, retiredRecPks: Set[str], retiredRecEks: Set[str], lastRecRotSeq: int,
    frozen: bool, equivSeq: int, frozenAtHeadSeq: int, activeEquivSeen: bool, minSigAlg: int, minWrapAlg: int,
    pendingDelete: bool, pendingDeleteSeq: int
  }
  type CryptoState = {
    gmkEpoch: int, gmkVal: int, keyCommit: int,
    deviceWraps: (int, int, str) -> int, recoveryWraps: (int, int, str) -> int
  }
  type RosterState = {
    activeDevices: Set[str], hostPubkeys: Set[str], revokedPubkeys: Set[str], selfRevokedPubkeys: Set[str], quarantinedPins: str -> str,
    grants: str -> CertGrant, revokedGrants: Set[str], everGrants: Set[str],
    acceptedAcme: Set[AcmeReceipt], acceptedHostShares: Set[HostSharesReceipt]
  }
  type GhostState = {
    genesisInitialIsHost: bool,
    lastOp: str, lastActor: str, lastResult: str,
    prevHeadSeq: int, prevFrozen: bool,
    prevPendingDelete: bool, prevPendingDeleteSeq: int,
    prevOwnerEpoch: int, prevOwnerEkHash: str,
    prevRecoveryEpoch: int, prevPkRecovery: str, prevEkRecovery: str,
    prevGmkEpoch: int,
    prevRevokedPubkeys: Set[str], prevRevokedGrants: Set[str],
    prevGrants: str -> CertGrant,
    prevMinSigAlg: int, prevMinWrapAlg: int,
    allRecoveryRevoked: Set[str],
    retiredEquivIgnoredCount: int,
    compactedEquivIgnoredCount: int,
    fullEntries: int -> LogEntry,
    hostPubkeysAtSeq: int -> Set[str]
  }

  pure val EMPTY_CP: CheckpointBlob = { seq: 0, entryHash: 0, ownerEpoch: 0, recoveryEpoch: 0, pkRecovery: "", ekRecovery: "", ownerEkHash: "", revokedPubkeys: Set(), revokedGrants: Set() }

  pure def grantIdsForDevices(grants: str -> CertGrant, devs: Set[str]): Set[str] =
    grants.keys().filter(gid => grants.get(gid).hostDev.in(devs))

  pure def isGrantValid(r: RosterState, a: AuthState, gid: str): bool =
    not(a.frozen) and not(a.pendingDelete) and gid.in(r.grants.keys()) and not(gid.in(r.revokedGrants)) and {
      val g = r.grants.get(gid)
      g.ownerEpoch == a.ownerEpoch
        and g.hostDev.in(r.hostPubkeys) and g.hostDev.in(r.activeDevices)
        and not(g.hostDev.in(r.revokedPubkeys))
        and DEV_KEY_ALG.get(g.hostDev) >= a.minSigAlg
    }

  pure def effectiveActiveGrants(r: RosterState, a: AuthState): Set[str] =
    r.grants.keys().filter(gid => isGrantValid(r, a, gid))

  // State-side preconditions for forward-only RotateOwner: proven to hold unconditionally
  // in every reachable state (even when frozen, pendingDelete, or after arbitrary checkpoints).
  pure def rotateOwnerStateReady(l: LogState, a: AuthState, c: CryptoState): bool =
    l.headSeq.in(l.entries.keys())
    and not(a.pkRecovery.in(a.retiredRecPks))
    and not(a.ekRecovery.in(a.retiredRecEks))
    and a.pkRecovery != a.pkOwner
    and REC_KEY_ALG.get(a.pkRecovery) >= a.minSigAlg
    and REC_WRAP_ALG.get(a.ekRecovery) >= a.minWrapAlg
    and (a.ownerEpoch, c.gmkEpoch, a.ekRecovery).in(c.recoveryWraps.keys())
    and c.recoveryWraps.get((a.ownerEpoch, c.gmkEpoch, a.ekRecovery)) == c.gmkVal

  var log: LogState
  var auth: AuthState
  var crypto: CryptoState
  var roster: RosterState
  var ghost: GhostState

  pure def nextGhost(
    g: GhostState, l: LogState, r: RosterState, a: AuthState, c: CryptoState,
    opName: str, actor: str, status: str
  ): GhostState = {
    ...g, lastOp: opName, lastActor: actor, lastResult: status,
    prevHeadSeq: l.headSeq, prevFrozen: a.frozen,
    prevPendingDelete: a.pendingDelete, prevPendingDeleteSeq: a.pendingDeleteSeq,
    prevOwnerEpoch: a.ownerEpoch, prevOwnerEkHash: a.ownerEkHash,
    prevRecoveryEpoch: a.recoveryEpoch, prevPkRecovery: a.pkRecovery, prevEkRecovery: a.ekRecovery,
    prevGmkEpoch: c.gmkEpoch,
    prevRevokedPubkeys: r.revokedPubkeys, prevRevokedGrants: r.revokedGrants,
    prevGrants: r.grants,
    prevMinSigAlg: a.minSigAlg, prevMinWrapAlg: a.minWrapAlg
  }

  pure def rotateGmk(c: CryptoState, oEpoch: int, activeDevs: Set[str], ekRec: str): CryptoState = {
    val nge = c.gmkEpoch + 1
    val ngv = c.gmkVal + 1
    {
      gmkEpoch: nge, gmkVal: ngv, keyCommit: calcKeyCommit(oEpoch, nge, ngv),
      deviceWraps: makeDeviceWraps(c.deviceWraps, oEpoch, nge, activeDevs, ngv),
      recoveryWraps: c.recoveryWraps.put((oEpoch, nge, ekRec), ngv)
    }
  }

  action rejectOp(opName: str, actor: str, status: str): bool = all {
    log' = log, auth' = auth, crypto' = crypto, roster' = roster,
    ghost' = nextGhost(ghost, log, roster, auth, crypto, opName, actor, status)
  }

  action commitAppendTarget(
    opName: str, actor: str, coSigner: str, sigAlg: int, wrapAlg: int,
    hasRecWrap: bool, recWrapEk: str, targetDev: str, targetIsHost: bool, entryOwnerEkHash: str,
    newAuth: AuthState, newCrypto: CryptoState, newRoster: RosterState
  ): bool = {
    val s = log.headSeq + 1
    val h = log.nextHash
    val entry: LogEntry = {
      seq: s, entryHash: h, prevHash: log.entries.get(log.headSeq).entryHash,
      ownerEpoch: newAuth.ownerEpoch, recoveryEpoch: newAuth.recoveryEpoch,
      author: actor, coSigner: coSigner, op: opName, sigAlg: sigAlg, wrapAlg: wrapAlg,
      floorSigAtWrite: auth.minSigAlg, floorWrapAtWrite: auth.minWrapAlg,
      gmkEpoch: newCrypto.gmkEpoch, keyCommit: newCrypto.keyCommit,
      hasRecoveryWrap: hasRecWrap, recoveryWrapEk: recWrapEk,
      targetDev: targetDev, targetIsHost: targetIsHost, ownerEkHash: entryOwnerEkHash
    }
    val newActiveSeqs = log.activeSeqs.union(Set(s))
    all {
      log' = {
        ...log, headSeq: s, nextHash: h + 1, entries: log.entries.put(s, entry), activeSeqs: newActiveSeqs
      },
      auth' = newAuth, crypto' = newCrypto, roster' = newRoster,
      ghost' = {
        ...nextGhost(ghost, log, roster, auth, crypto, opName, actor, "ok"),
        fullEntries: ghost.fullEntries.put(s, entry),
        hostPubkeysAtSeq: ghost.hostPubkeysAtSeq.put(s, newRoster.hostPubkeys)
      }
    }
  }

  action commitAppend(
    opName: str, actor: str, coSigner: str, sigAlg: int, wrapAlg: int,
    hasRecWrap: bool, recWrapEk: str,
    newAuth: AuthState, newCrypto: CryptoState, newRoster: RosterState
  ): bool =
    commitAppendTarget(
      opName, actor, coSigner, sigAlg, wrapAlg, hasRecWrap, recWrapEk, "", false, "",
      newAuth, newCrypto, newRoster
    )

  // =========================================================================
  // 3. Initial State (Genesis at seq = 1)
  // =========================================================================

  action initWithGenesis(initialIsHost: bool, initOwnerEkHash: str): bool = {
    val kc = calcKeyCommit(1, 1, 1)
    val genesis: LogEntry = {
      seq: 1, entryHash: 1, prevHash: 0, ownerEpoch: 1, recoveryEpoch: 1,
      author: "own1", coSigner: "", op: "Genesis", sigAlg: 1, wrapAlg: 1,
      floorSigAtWrite: 1, floorWrapAtWrite: 1, gmkEpoch: 1, keyCommit: kc,
      hasRecoveryWrap: true, recoveryWrapEk: "ek_rec1",
      targetDev: "d1", targetIsHost: initialIsHost, ownerEkHash: initOwnerEkHash
    }
    val initAuth: AuthState = {
      ownerEpoch: 1, pkOwner: "own1", ownerEkHash: initOwnerEkHash,
      retiredOwnerPks: Set(), lastOwnerRotSeq: 1,
      recoveryEpoch: 1, pkRecovery: "rec1", ekRecovery: "ek_rec1", retiredRecPks: Set(), retiredRecEks: Set(), lastRecRotSeq: 1,
      frozen: false, equivSeq: 0, frozenAtHeadSeq: 0, activeEquivSeen: false, minSigAlg: 1, minWrapAlg: 1,
      pendingDelete: false, pendingDeleteSeq: 0
    }
    val initRoster: RosterState = {
      activeDevices: Set("d1"),
      hostPubkeys: if (initialIsHost) Set("d1") else Set(),
      revokedPubkeys: Set(), selfRevokedPubkeys: Set(), quarantinedPins: Map(),
      grants: Map(), revokedGrants: Set(), everGrants: Set(),
      acceptedAcme: Set(), acceptedHostShares: Set()
    }
    all {
      log' = {
        headSeq: 1, entries: Map(1 -> genesis), activeSeqs: Set(1), nextHash: 2,
        hasCheckpoint: false, checkpoint: EMPTY_CP, anchorCheckpointSeq: 0
      },
      auth' = initAuth,
      crypto' = {
        gmkEpoch: 1, gmkVal: 1, keyCommit: kc,
        deviceWraps: Map((1, 1, "d1") -> 1), recoveryWraps: Map((1, 1, "ek_rec1") -> 1)
      },
      roster' = initRoster,
      ghost' = {
        genesisInitialIsHost: initialIsHost,
        lastOp: "Genesis", lastActor: "own1", lastResult: "ok",
        prevHeadSeq: 1, prevFrozen: false,
        prevPendingDelete: false, prevPendingDeleteSeq: 0,
        prevOwnerEpoch: 1, prevOwnerEkHash: initOwnerEkHash,
        prevRecoveryEpoch: 1, prevPkRecovery: "rec1", prevEkRecovery: "ek_rec1",
        prevGmkEpoch: 1,
        prevRevokedPubkeys: Set(), prevRevokedGrants: Set(),
        prevGrants: Map(),
        prevMinSigAlg: 1, prevMinWrapAlg: 1,
        allRecoveryRevoked: Set(),
        retiredEquivIgnoredCount: 0,
        compactedEquivIgnoredCount: 0,
        fullEntries: Map(1 -> genesis),
        hostPubkeysAtSeq: Map(1 -> initRoster.hostPubkeys)
      }
    }
  }

  action init = {
    nondet initialIsHost = Set(true, false).oneOf()
    nondet initOwnerEkHash = Set("", "ekh1").oneOf()
    initWithGenesis(initialIsHost, initOwnerEkHash)
  }

  // =========================================================================
  // 4. Protocol & Adversarial Actions
  // =========================================================================

  action addDevice(actor: str, dev: str, isHost: bool, sigAlg: int, wrapAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and dev.in(DEVICES) and not(dev.in(roster.activeDevices)) and not(dev.in(roster.revokedPubkeys))
      and DEV_KEY_ALG.get(dev) >= auth.minSigAlg and DEV_WRAP_ALG.get(dev) >= auth.minWrapAlg
    ) commitAppendTarget(
      "AddDevice", actor, "", sigAlg, wrapAlg, false, "", dev, isHost, "", auth,
      { ...crypto, deviceWraps: crypto.deviceWraps.put((auth.ownerEpoch, crypto.gmkEpoch, dev), crypto.gmkVal) },
      { ...roster, activeDevices: roster.activeDevices.union(Set(dev)),
        hostPubkeys: if (isHost) roster.hostPubkeys.union(Set(dev)) else roster.hostPubkeys }
    ) else rejectOp("AddDevice", actor, "rejected")

  action revokeDevices(actor: str, devs: Set[str], sigAlg: int, wrapAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and devs != Set() and devs.subseteq(roster.activeDevices)
      and roster.activeDevices.exclude(devs) != Set()
    ) {
      val newActive = roster.activeDevices.exclude(devs)
      commitAppend(
        "RevokeDevice", actor, "", sigAlg, wrapAlg, true, auth.ekRecovery, auth,
        rotateGmk(crypto, auth.ownerEpoch, newActive, auth.ekRecovery),
        { ...roster,
          activeDevices: newActive,
          hostPubkeys: roster.hostPubkeys.exclude(devs),
          revokedPubkeys: roster.revokedPubkeys.union(devs),
          selfRevokedPubkeys: Set(),
          quarantinedPins: devs.fold(roster.quarantinedPins, (acc, d) => acc.put(d, auth.pkRecovery)) }
      )
    } else rejectOp("RevokeDevice", actor, "rejected")

  action revokeDevice(actor: str, dev: str, sigAlg: int, wrapAlg: int): bool =
    revokeDevices(actor, Set(dev), sigAlg, wrapAlg)

  action setDeviceHost(actor: str, dev: str, isHost: bool, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and dev.in(roster.activeDevices) and not(dev.in(roster.revokedPubkeys))
      and dev.in(roster.hostPubkeys) != isHost
    ) {
      val revokedGids = if (isHost) Set() else grantIdsForDevices(roster.grants, Set(dev))
      commitAppendTarget(
        "SetDeviceHost", actor, "", sigAlg, 0, false, "", dev, isHost, "", auth, crypto,
        { ...roster,
          hostPubkeys: if (isHost) roster.hostPubkeys.union(Set(dev)) else roster.hostPubkeys.exclude(Set(dev)),
          grants: mapRemoveSet(roster.grants, revokedGids),
          revokedGrants: roster.revokedGrants.union(revokedGids) }
      )
    } else rejectOp("SetDeviceHost", actor, "rejected")

  action commitOwnerEk(actor: str, newEkHash: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and auth.ownerEkHash == "" and newEkHash != "" and newEkHash.in(OWNER_EK_HASHES)
    ) commitAppendTarget(
      "CommitOwnerEk", actor, "", sigAlg, 0, false, "", "", false, newEkHash,
      { ...auth, ownerEkHash: newEkHash }, crypto, roster
    ) else rejectOp("CommitOwnerEk", actor, "rejected")

  action acceptHostShares(hostDev: str): bool = {
    val hActive = hostDev.in(roster.hostPubkeys) and hostDev.in(roster.activeDevices)
      and not(hostDev.in(roster.revokedPubkeys)) and DEV_KEY_ALG.get(hostDev) >= auth.minSigAlg
    if (not(auth.frozen) and not(auth.pendingDelete) and hActive) all {
      log' = log, auth' = auth, crypto' = crypto,
      roster' = { ...roster, acceptedHostShares: roster.acceptedHostShares.union(Set({
        ownerEpoch: auth.ownerEpoch, seqAtAccept: log.headSeq, hostDev: hostDev,
        hostWasActive: hActive, hostWasInActiveDevs: hostDev.in(roster.activeDevices),
        hostWasRevoked: hostDev.in(roster.revokedPubkeys),
        penWasFrozen: auth.frozen, penWasPendingDelete: auth.pendingDelete
      })) },
      ghost' = nextGhost(ghost, log, roster, auth, crypto, "AcceptHostShares", hostDev, "ok")
    } else rejectOp("AcceptHostShares", hostDev, "rejected")
  }

  action relink(actor: str, oldDev: str, newDev: str, isHost: bool, sigAlg: int, wrapAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and oldDev.in(roster.activeDevices) and newDev.in(DEVICES) and newDev != oldDev
      and not(newDev.in(roster.activeDevices)) and not(newDev.in(roster.revokedPubkeys))
      and DEV_KEY_ALG.get(newDev) >= auth.minSigAlg and DEV_WRAP_ALG.get(newDev) >= auth.minWrapAlg
    ) {
      val newActive = roster.activeDevices.exclude(Set(oldDev)).union(Set(newDev))
      val baseHosts = roster.hostPubkeys.exclude(Set(oldDev))
      commitAppendTarget(
        "Relink", actor, "", sigAlg, wrapAlg, true, auth.ekRecovery, newDev, isHost, "", auth,
        rotateGmk(crypto, auth.ownerEpoch, newActive, auth.ekRecovery),
        { ...roster, activeDevices: newActive,
          hostPubkeys: if (isHost) baseHosts.union(Set(newDev)) else baseHosts,
          revokedPubkeys: roster.revokedPubkeys.union(Set(oldDev)),
          selfRevokedPubkeys: Set(),
          quarantinedPins: roster.quarantinedPins.put(oldDev, auth.pkRecovery) }
      )
    } else rejectOp("Relink", actor, "rejected")

  action issueCertGrant(
    actor: str, grantId: str, penSlug: str,
    shareSlug: str, hostDev: str, sigAlg: int
  ): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and grantId.in(GRANT_IDS) and not(grantId.in(roster.everGrants))
      and hostDev.in(roster.hostPubkeys) and DEV_KEY_ALG.get(hostDev) >= auth.minSigAlg
      and penSlug == BOUND_PEN_SLUG and isValidFqdn(shareSlug, penSlug)
    ) commitAppend(
      "IssueCertGrant", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster,
        grants: roster.grants.put(grantId, { grantId: grantId, penSlug: penSlug, shareSlug: shareSlug, hostDev: hostDev, ownerEpoch: auth.ownerEpoch }),
        everGrants: roster.everGrants.union(Set(grantId)) }
    ) else rejectOp("IssueCertGrant", actor, "rejected")

  action revokeGrant(actor: str, grantId: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner
      and sigAlg >= auth.minSigAlg and grantId.in(roster.grants.keys())
    ) commitAppend(
      "RevokeGrant", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster, grants: mapRemoveStr(roster.grants, grantId), revokedGrants: roster.revokedGrants.union(Set(grantId)) }
    ) else rejectOp("RevokeGrant", actor, "rejected")

  action ns1ValidateAcme(
    reqPenSlug: str, reqShareSlug: str,
    reqGrantId: str, reqHostDev: str, reqPopValid: bool
  ): bool = {
    val gActive = reqGrantId.in(roster.grants.keys())
    val gRevoked = reqGrantId.in(roster.revokedGrants)
    val gCurrentEpoch = gActive and roster.grants.get(reqGrantId).ownerEpoch == auth.ownerEpoch
    val hRevoked = reqHostDev.in(roster.revokedPubkeys)
    val hActive = reqHostDev.in(roster.hostPubkeys) and reqHostDev.in(roster.activeDevices)
      and not(hRevoked) and DEV_KEY_ALG.get(reqHostDev) >= auth.minSigAlg
    if (
      not(auth.frozen) and not(auth.pendingDelete) and reqPopValid and reqPenSlug == BOUND_PEN_SLUG
      and isValidFqdn(reqShareSlug, reqPenSlug)
      and isGrantValid(roster, auth, reqGrantId) and hActive
      and {
        val g = roster.grants.get(reqGrantId)
        g.penSlug == reqPenSlug and g.shareSlug == reqShareSlug and g.hostDev == reqHostDev
      }
    ) all {
      log' = log, auth' = auth, crypto' = crypto,
      roster' = { ...roster, acceptedAcme: roster.acceptedAcme.union(Set({
        penSlug: reqPenSlug, shareSlug: reqShareSlug, grantId: reqGrantId,
        hostDev: reqHostDev,
        grantWasActive: gActive, grantWasRevoked: gRevoked,
        grantWasCurrentEpoch: gCurrentEpoch,
        hostWasActive: hActive, hostWasRevoked: hRevoked,
        popWasValid: reqPopValid,
        penWasFrozen: auth.frozen, penWasPendingDelete: auth.pendingDelete
      })) },
      ghost' = nextGhost(ghost, log, roster, auth, crypto, "Ns1ValidateAcme", reqHostDev, "ok")
    } else rejectOp("Ns1ValidateAcme", reqHostDev, "rejected")
  }

  // Immediate Checkpoint Compaction (D-106): immediately deletes every non-spine
  // entry < cpSeq from `entries` and `activeSeqs`, advancing `anchorCheckpointSeq = cpSeq`.
  action emitCheckpoint(actor: str, sigAlg: int): bool =
    if (not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg) {
      val s = log.headSeq + 1
      val h = log.nextHash
      val entry: LogEntry = {
        seq: s, entryHash: h, prevHash: log.entries.get(log.headSeq).entryHash,
        ownerEpoch: auth.ownerEpoch, recoveryEpoch: auth.recoveryEpoch,
        author: actor, coSigner: "", op: "EmitCheckpoint", sigAlg: sigAlg, wrapAlg: 0,
        floorSigAtWrite: auth.minSigAlg, floorWrapAtWrite: auth.minWrapAlg,
        gmkEpoch: crypto.gmkEpoch, keyCommit: crypto.keyCommit,
        hasRecoveryWrap: false, recoveryWrapEk: "",
        targetDev: "", targetIsHost: false, ownerEkHash: ""
      }
      val cp: CheckpointBlob = {
        seq: s, entryHash: h, ownerEpoch: auth.ownerEpoch, recoveryEpoch: auth.recoveryEpoch,
        pkRecovery: auth.pkRecovery, ekRecovery: auth.ekRecovery, ownerEkHash: auth.ownerEkHash,
        revokedPubkeys: roster.revokedPubkeys, revokedGrants: roster.revokedGrants
      }
      val compacted = log.activeSeqs.filter(k => not(isSpineOp(log.entries.get(k).op)))
      val newActiveSeqs = log.activeSeqs.exclude(compacted).union(Set(s))
      val newEntries = log.entries.keys().exclude(compacted).mapBy(k => log.entries.get(k)).put(s, entry)
      all {
        log' = {
          headSeq: s, nextHash: h + 1, entries: newEntries,
          activeSeqs: newActiveSeqs, hasCheckpoint: true, checkpoint: cp,
          anchorCheckpointSeq: s
        },
        auth' = auth, crypto' = crypto, roster' = roster,
        ghost' = {
          ...nextGhost(ghost, log, roster, auth, crypto, "EmitCheckpoint", actor, "ok"),
          fullEntries: ghost.fullEntries.put(s, entry),
          hostPubkeysAtSeq: ghost.hostPubkeysAtSeq.put(s, roster.hostPubkeys)
        }
      }
    } else rejectOp("EmitCheckpoint", actor, "rejected")

  action raiseAlgFloor(actor: str, newSigAlg: int, newWrapAlg: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and newSigAlg.in(ALGS) and newWrapAlg.in(ALGS)
      and newSigAlg >= auth.minSigAlg and newWrapAlg >= auth.minWrapAlg
      and (newSigAlg > auth.minSigAlg or newWrapAlg > auth.minWrapAlg)
      and OWNER_KEY_ALG.get(auth.pkOwner) >= newSigAlg
      and REC_KEY_ALG.get(auth.pkRecovery) >= newSigAlg and REC_WRAP_ALG.get(auth.ekRecovery) >= newWrapAlg
    ) commitAppend(
      "RaiseAlgFloor", actor, "", sigAlg, 0, false, "",
      { ...auth, minSigAlg: newSigAlg, minWrapAlg: newWrapAlg }, crypto, roster
    ) else rejectOp("RaiseAlgFloor", actor, "rejected")

  // Active-tail equivocation (seq > lastOwnerRotSeq and seq >= anchorCheckpointSeq and seq <= headSeq)
  // freezes the pen until forward-only RotateOwner unfreezes cleanly.
  // Retired-epoch and compacted-prefix (seq < anchorCheckpointSeq) equivocation are safely ignored
  // without changing freeze state.
  action equivocate(actor: str, targetEpoch: int, targetSeq: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and actor == auth.pkOwner and targetEpoch == auth.ownerEpoch
      and targetSeq > auth.lastOwnerRotSeq and targetSeq >= log.anchorCheckpointSeq
      and targetSeq <= log.headSeq and targetSeq.in(log.entries.keys())
      and log.entries.get(targetSeq).ownerEpoch == auth.ownerEpoch
      and log.entries.get(targetSeq).author == auth.pkOwner
      and sigAlg >= auth.minSigAlg
    ) all {
      log' = log, crypto' = crypto, roster' = roster,
      auth' = { ...auth, frozen: true, equivSeq: targetSeq, frozenAtHeadSeq: log.headSeq, activeEquivSeen: true },
      ghost' = nextGhost(ghost, log, roster, auth, crypto, "Equivocate", actor, "ok")
    } else if (actor.in(auth.retiredOwnerPks) and targetEpoch < auth.ownerEpoch) all {
      log' = log, auth' = auth, crypto' = crypto, roster' = roster,
      ghost' = { ...nextGhost(ghost, log, roster, auth, crypto, "EquivocateRetired", actor, "ignored"),
                 retiredEquivIgnoredCount: ghost.retiredEquivIgnoredCount + 1 }
    } else if (
      actor == auth.pkOwner and targetEpoch == auth.ownerEpoch
      and log.hasCheckpoint and targetSeq >= 1 and targetSeq < log.anchorCheckpointSeq
      and sigAlg >= auth.minSigAlg
    ) all {
      log' = log, auth' = auth, crypto' = crypto, roster' = roster,
      ghost' = { ...nextGhost(ghost, log, roster, auth, crypto, "EquivocateCompacted", actor, "ignored"),
                 compactedEquivIgnoredCount: ghost.compactedEquivIgnoredCount + 1 }
    } else rejectOp("Equivocate", actor, "rejected")

  // Forward-only RotateOwner (D-106): always appends at headSeq + 1, advances ownerEpoch + 1
  // and gmkEpoch + 1, atomically revokes specified devices (never un-revokes), wipes ALL active
  // CertGrants into revokedGrants, cancels pendingDelete, unfreezes equivocation, and preserves
  // the active checkpoint anchor intact.
  action rotateOwnerWithEk(
    signer: str, newOwnerPk: str, newlyRevoked: Set[str], newOwnerEkHash: str, sigAlg: int, wrapAlg: int
  ): bool =
    if (
      rotateOwnerStateReady(log, auth, crypto)
      and signer == auth.pkRecovery and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and newOwnerPk.in(OWNER_PKS) and newOwnerPk != auth.pkOwner and newOwnerPk != auth.pkRecovery
      and not(newOwnerPk.in(auth.retiredOwnerPks)) and not(newOwnerPk.in(auth.retiredRecPks))
      and OWNER_KEY_ALG.get(newOwnerPk) >= auth.minSigAlg
      and newOwnerEkHash.in(OWNER_EK_HASHES)
      and newlyRevoked.subseteq(DEVICES)
    ) {
      val newSeq = log.headSeq + 1
      val h = log.nextHash
      val newEpoch = auth.ownerEpoch + 1
      val newActive = roster.activeDevices.exclude(newlyRevoked)
      val newCrypto = rotateGmk(crypto, newEpoch, newActive, auth.ekRecovery)
      val newRoster: RosterState = {
        activeDevices: newActive,
        hostPubkeys: roster.hostPubkeys.exclude(newlyRevoked),
        revokedPubkeys: roster.revokedPubkeys.union(newlyRevoked),
        selfRevokedPubkeys: Set(),
        quarantinedPins: newlyRevoked.fold(roster.quarantinedPins, (acc, d) => acc.put(d, auth.pkRecovery)),
        grants: Map(),
        revokedGrants: roster.revokedGrants.union(roster.grants.keys()),
        everGrants: roster.everGrants,
        acceptedAcme: roster.acceptedAcme,
        acceptedHostShares: roster.acceptedHostShares
      }
      val newAuth: AuthState = {
        ...auth, ownerEpoch: newEpoch, pkOwner: newOwnerPk, ownerEkHash: newOwnerEkHash,
        retiredOwnerPks: auth.retiredOwnerPks.union(Set(auth.pkOwner)), lastOwnerRotSeq: newSeq,
        frozen: false, equivSeq: 0, frozenAtHeadSeq: 0, activeEquivSeen: false,
        pendingDelete: false, pendingDeleteSeq: 0
      }
      val entry: LogEntry = {
        seq: newSeq, entryHash: h, prevHash: log.entries.get(log.headSeq).entryHash,
        ownerEpoch: newEpoch, recoveryEpoch: auth.recoveryEpoch,
        author: signer, coSigner: "", op: "RotateOwner", sigAlg: sigAlg, wrapAlg: wrapAlg,
        floorSigAtWrite: auth.minSigAlg, floorWrapAtWrite: auth.minWrapAlg,
        gmkEpoch: newCrypto.gmkEpoch, keyCommit: newCrypto.keyCommit,
        hasRecoveryWrap: true, recoveryWrapEk: auth.ekRecovery,
        targetDev: "", targetIsHost: false, ownerEkHash: newOwnerEkHash
      }
      all {
        log' = {
          ...log,
          headSeq: newSeq,
          nextHash: h + 1,
          entries: log.entries.put(newSeq, entry),
          activeSeqs: log.activeSeqs.union(Set(newSeq))
        },
        auth' = newAuth, crypto' = newCrypto, roster' = newRoster,
        ghost' = {
          ...nextGhost(ghost, log, roster, auth, crypto, "RotateOwner", signer, "ok"),
          allRecoveryRevoked: ghost.allRecoveryRevoked.union(newlyRevoked),
          fullEntries: ghost.fullEntries.put(newSeq, entry),
          hostPubkeysAtSeq: ghost.hostPubkeysAtSeq.put(newSeq, newRoster.hostPubkeys)
        }
      }
    } else rejectOp("RotateOwner", signer, "rejected")

  action rotateOwner(
    signer: str, newOwnerPk: str, newlyRevoked: Set[str], sigAlg: int, wrapAlg: int
  ): bool =
    rotateOwnerWithEk(signer, newOwnerPk, newlyRevoked, "", sigAlg, wrapAlg)

  action rotateRecoveryKey(
    signerOwner: str, signerRec: str, newPkRec: str, newEkRec: str, sigAlg: int, wrapAlg: int
  ): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and signerOwner == auth.pkOwner and signerRec == auth.pkRecovery
      and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and newPkRec.in(REC_PKS) and newPkRec != auth.pkRecovery and not(newPkRec.in(auth.retiredRecPks))
      and newEkRec.in(REC_EKS) and newEkRec != auth.ekRecovery and not(newEkRec.in(auth.retiredRecEks))
      and REC_KEY_ALG.get(newPkRec) >= auth.minSigAlg and REC_WRAP_ALG.get(newEkRec) >= auth.minWrapAlg
    ) commitAppend(
      "RotateRecoveryKey", signerOwner, signerRec, sigAlg, wrapAlg, true, newEkRec,
      { ...auth, recoveryEpoch: auth.recoveryEpoch + 1, pkRecovery: newPkRec, ekRecovery: newEkRec,
        retiredRecPks: auth.retiredRecPks.union(Set(auth.pkRecovery)),
        retiredRecEks: auth.retiredRecEks.union(Set(auth.ekRecovery)), lastRecRotSeq: log.headSeq + 1 },
      rotateGmk(crypto, auth.ownerEpoch, roster.activeDevices, newEkRec),
      { ...roster, selfRevokedPubkeys: Set() }
    ) else rejectOp("RotateRecoveryKey", signerOwner, "rejected")

  action deletePen(actor: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete)
      and actor == auth.pkOwner and OWNER_KEY_ALG.get(auth.pkOwner) >= auth.minSigAlg
      and sigAlg >= auth.minSigAlg
    ) commitAppend(
      "DeletePen", actor, "", sigAlg, 0, false, "",
      { ...auth, pendingDelete: true, pendingDeleteSeq: log.headSeq + 1 },
      crypto, roster
    ) else rejectOp("DeletePen", actor, "rejected")

  action cancelDelete(actor: str, targetDeleteSeq: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and auth.pendingDelete
      and targetDeleteSeq == auth.pendingDeleteSeq
      and sigAlg >= auth.minSigAlg
      and ((actor == auth.pkOwner and OWNER_KEY_ALG.get(auth.pkOwner) >= auth.minSigAlg)
           or (actor == auth.pkRecovery and REC_KEY_ALG.get(auth.pkRecovery) >= auth.minSigAlg))
    ) commitAppend(
      "CancelDelete", actor, "", sigAlg, 0, false, "",
      { ...auth, pendingDelete: false, pendingDeleteSeq: 0 },
      crypto, roster
    ) else rejectOp("CancelDelete", actor, "rejected")

  action cancelDeleteByOwner(actor: str, targetDeleteSeq: int, sigAlg: int): bool =
    if (actor == auth.pkOwner) cancelDelete(actor, targetDeleteSeq, sigAlg)
    else rejectOp("CancelDelete", actor, "rejected")

  action cancelDeleteByRecovery(actor: str, targetDeleteSeq: int, sigAlg: int): bool =
    if (actor == auth.pkRecovery) cancelDelete(actor, targetDeleteSeq, sigAlg)
    else rejectOp("CancelDelete", actor, "rejected")

  action selfRevokeDevice(actor: str, dev: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete)
      and actor == dev and actor != auth.pkOwner and actor != auth.pkRecovery
      and dev.in(roster.activeDevices) and not(dev.in(roster.revokedPubkeys))
      and DEV_KEY_ALG.get(dev) >= auth.minSigAlg and sigAlg >= auth.minSigAlg
    ) commitAppendTarget(
      "SelfRevokeDevice", actor, "", sigAlg, 0, false, "", dev, false, "",
      auth, crypto,
      { ...roster,
        activeDevices: roster.activeDevices.exclude(Set(dev)),
        hostPubkeys: roster.hostPubkeys.exclude(Set(dev)),
        revokedPubkeys: roster.revokedPubkeys.union(Set(dev)),
        selfRevokedPubkeys: roster.selfRevokedPubkeys.union(Set(dev)),
        quarantinedPins: roster.quarantinedPins.put(dev, auth.pkRecovery) }
    ) else rejectOp("SelfRevokeDevice", actor, "rejected")

  // =========================================================================
  // 5. Nondeterministic Step (Balanced Honest + Full Adversarial Exploration)
  // =========================================================================

  action step = any {
    { nondet a = Set(auth.pkOwner, "d2", "own_weak").oneOf(); nondet d = DEVICES.oneOf(); nondet h = Set(true, false).oneOf(); nondet sa = Set(auth.minSigAlg, 1).oneOf(); nondet wa = Set(auth.minWrapAlg, 1).oneOf(); addDevice(a, d, h, sa, wa) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet d = DEVICES.oneOf(); revokeDevice(a, d, auth.minSigAlg, auth.minWrapAlg) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet ds = Set(Set("d2", "d3"), Set("h1", "h2"), Set("d1", "d2")).oneOf(); revokeDevices(a, ds, auth.minSigAlg, auth.minWrapAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "own_weak").oneOf(); nondet d = DEVICES.oneOf(); nondet h = Set(true, false).oneOf(); setDeviceHost(a, d, h, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet ekh = Set("ekh1", "ekh2").oneOf(); commitOwnerEk(a, ekh, auth.minSigAlg) },
    { nondet d = DEVICES.oneOf(); acceptHostShares(d) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet od = DEVICES.oneOf(); nondet nd = DEVICES.oneOf(); nondet h = Set(true, false).oneOf(); relink(a, od, nd, h, auth.minSigAlg, auth.minWrapAlg) },
    any {
      if (roster.hostPubkeys != Set()) {
        nondet gid = GRANT_IDS.oneOf(); nondet sh = Set("app1", "web2").oneOf()
        nondet hDev = roster.hostPubkeys.oneOf()
        issueCertGrant(auth.pkOwner, gid, BOUND_PEN_SLUG, sh, hDev, auth.minSigAlg)
      } else rejectOp("IssueCertGrant", auth.pkOwner, "rejected"),
      { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet gid = GRANT_IDS.oneOf(); nondet sh = SHARE_SLUGS.oneOf(); nondet pen = PEN_SLUGS.oneOf(); nondet hDev = Set("h1", "h2", "d1").oneOf(); issueCertGrant(a, gid, pen, sh, hDev, auth.minSigAlg) }
    },
    { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet gid = GRANT_IDS.oneOf(); revokeGrant(a, gid, auth.minSigAlg) },
    any {
      if (roster.grants.keys() != Set()) {
        nondet gid = roster.grants.keys().oneOf()
        val g = roster.grants.get(gid)
        ns1ValidateAcme(g.penSlug, g.shareSlug, gid, g.hostDev, true)
      } else rejectOp("Ns1ValidateAcme", "none", "rejected"),
      { nondet pen = PEN_SLUGS.oneOf(); nondet sh = SHARE_SLUGS.oneOf(); nondet gid = GRANT_IDS.oneOf(); nondet hDev = Set("h1", "h2", "d1").oneOf(); nondet pop = Set(true, false).oneOf(); ns1ValidateAcme(pen, sh, gid, hDev, pop) }
    },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); emitCheckpoint(a, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet ns = ALGS.oneOf(); nondet nw = ALGS.oneOf(); nondet sa = Set(auth.minSigAlg, 1).oneOf(); raiseAlgFloor(a, ns, nw, sa) },
    any {
      { nondet tSeq = 1.to(log.headSeq).oneOf(); equivocate(auth.pkOwner, auth.ownerEpoch, tSeq, auth.minSigAlg) },
      if (auth.retiredOwnerPks != Set()) {
        nondet oldOwn = auth.retiredOwnerPks.oneOf(); nondet tSeq = 1.to(log.headSeq).oneOf()
        equivocate(oldOwn, maxInt(1, auth.ownerEpoch - 1), tSeq, auth.minSigAlg)
      } else rejectOp("Equivocate", "none", "rejected")
    },
    { nondet s = Set(auth.pkRecovery, auth.pkOwner, "rec_weak").oneOf(); nondet no = OWNER_PKS.oneOf(); nondet rd = Set(Set(), Set("d1"), Set("d2"), Set("h1"), Set("d1", "d2"), roster.activeDevices).oneOf(); nondet ekh = OWNER_EK_HASHES.oneOf(); nondet sa = Set(auth.minSigAlg, 1).oneOf(); nondet wa = Set(auth.minWrapAlg, 1).oneOf(); rotateOwnerWithEk(s, no, rd, ekh, sa, wa) },
    { nondet sr = Set(auth.pkRecovery, auth.pkOwner, "rec_weak").oneOf(); nondet np = REC_PKS.oneOf(); nondet ne = REC_EKS.oneOf(); rotateRecoveryKey(auth.pkOwner, sr, np, ne, auth.minSigAlg, auth.minWrapAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "own_weak").oneOf(); deletePen(a, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet ds = Set(auth.pendingDeleteSeq, 1).oneOf(); cancelDeleteByOwner(a, ds, auth.minSigAlg) },
    { nondet a = Set(auth.pkRecovery, "d2").oneOf(); nondet ds = Set(auth.pendingDeleteSeq, 1).oneOf(); cancelDeleteByRecovery(a, ds, auth.minSigAlg) },
    { nondet a = Set("d1", "d2", "h1", auth.pkOwner, auth.pkRecovery).oneOf(); nondet d = DEVICES.oneOf(); selfRevokeDevice(a, d, auth.minSigAlg) }
  }

  // =========================================================================
  // 6. Mandatory Safety Invariants (Gate 5 + D-106 Forward-Only Recovery)
  // =========================================================================

  // Invariant 1: Strict forward-only linear seq = prev + 1 hash chain with immediate
  // checkpoint compaction; active-tail equivocation freezes pen (blocking checkpoints and
  // normal ops) until forward-only RotateOwner; retired-epoch and compacted-prefix forks
  // are ignored without changing freeze state.
  val InvLinearChainAndEquivocation: bool = {
    val seqs = 1.to(log.headSeq)
    log.headSeq >= 1 and log.headSeq >= ghost.prevHeadSeq
    and ghost.fullEntries.keys() == seqs
    and log.entries.keys() == log.activeSeqs and log.activeSeqs.subseteq(seqs)
    and log.entries.keys().forall(s => log.entries.get(s) == ghost.fullEntries.get(s))
    and 1.in(log.entries.keys()) and log.entries.get(1).op == "Genesis" and log.entries.get(1).prevHash == 0
    and (
      (not(log.hasCheckpoint) and log.anchorCheckpointSeq == 0 and log.entries.keys() == seqs)
      or (
        log.hasCheckpoint
        and log.anchorCheckpointSeq == log.checkpoint.seq
        and log.anchorCheckpointSeq > 1 and log.anchorCheckpointSeq <= log.headSeq
        and log.anchorCheckpointSeq.to(log.headSeq).subseteq(log.entries.keys())
        and log.entries.keys().forall(s => s >= log.anchorCheckpointSeq or isSpineOp(log.entries.get(s).op))
        and log.entries.get(log.anchorCheckpointSeq).op == "EmitCheckpoint"
        and log.entries.get(log.anchorCheckpointSeq).entryHash == log.checkpoint.entryHash
      )
    )
    and seqs.forall(s => {
      val e = ghost.fullEntries.get(s)
      e.seq == s and (s == 1 or (
        e.prevHash == ghost.fullEntries.get(s - 1).entryHash
        and e.ownerEpoch >= ghost.fullEntries.get(s - 1).ownerEpoch
        and e.recoveryEpoch >= ghost.fullEntries.get(s - 1).recoveryEpoch
        and e.gmkEpoch >= ghost.fullEntries.get(s - 1).gmkEpoch
      ))
    })
    and seqs.forall(s1 => seqs.forall(s2 => s1 == s2 or ghost.fullEntries.get(s1).entryHash != ghost.fullEntries.get(s2).entryHash))
    and auth.frozen == auth.activeEquivSeen
    and (not(auth.frozen) or (
      log.headSeq == auth.frozenAtHeadSeq
      and auth.equivSeq > auth.lastOwnerRotSeq
      and auth.equivSeq >= log.anchorCheckpointSeq
      and auth.equivSeq <= log.headSeq
      and auth.equivSeq.in(log.entries.keys())
    ))
    and (ghost.lastOp != "EquivocateRetired" or auth.frozen == ghost.prevFrozen)
    and (ghost.lastOp != "EquivocateCompacted" or auth.frozen == ghost.prevFrozen)
    and (not(ghost.prevFrozen) or ghost.lastResult != "ok" or ghost.lastOp == "RotateOwner")
  }

  // Invariant 2: Mandatory recovery_wrap restores GMK; co-signed RotateRecoveryKey rotates GMK
  // strictly +1, re-wraps to new ek_recovery (never old), is never compacted away, and recovery
  // key separation guarantees an owner-only thief can NEVER modify pk_recovery or ek_recovery.
  val InvRecoveryCompleteness: bool = {
    val rk = (auth.ownerEpoch, crypto.gmkEpoch, auth.ekRecovery)
    rk.in(crypto.recoveryWraps.keys()) and crypto.recoveryWraps.get(rk) == crypto.gmkVal
    and crypto.keyCommit == calcKeyCommit(auth.ownerEpoch, crypto.gmkEpoch, crypto.gmkVal)
    and crypto.gmkEpoch >= ghost.prevGmkEpoch
    and auth.recoveryEpoch >= ghost.prevRecoveryEpoch
    and not(auth.pkRecovery.in(auth.retiredRecPks))
    and not(auth.ekRecovery.in(auth.retiredRecEks))
    and auth.retiredRecEks.forall(ek => not((auth.ownerEpoch, crypto.gmkEpoch, ek).in(crypto.recoveryWraps.keys())))
    and (
      (auth.pkRecovery == ghost.prevPkRecovery and auth.ekRecovery == ghost.prevEkRecovery and auth.recoveryEpoch == ghost.prevRecoveryEpoch)
      or (
        ghost.lastOp == "RotateRecoveryKey" and ghost.lastResult == "ok"
        and auth.recoveryEpoch == ghost.prevRecoveryEpoch + 1
        and log.entries.get(log.headSeq).coSigner == ghost.prevPkRecovery
        and log.entries.get(log.headSeq).author != log.entries.get(log.headSeq).coSigner
      )
    )
    and roster.activeDevices.forall(d =>
      (auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())
      and crypto.deviceWraps.get((auth.ownerEpoch, crypto.gmkEpoch, d)) == crypto.gmkVal
    )
    and roster.revokedPubkeys.exclude(roster.selfRevokedPubkeys).forall(d => not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())))
    and 1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      (not(isGmkRotateOp(e.op)) or (
        e.hasRecoveryWrap and e.recoveryWrapEk != ""
        and (s == 1 or e.gmkEpoch == ghost.fullEntries.get(s - 1).gmkEpoch + 1)
      ))
      and (isGmkRotateOp(e.op) or (s > 1 and e.gmkEpoch == ghost.fullEntries.get(s - 1).gmkEpoch))
      and (e.op != "RotateRecoveryKey" or (
        e.coSigner != "" and e.author != e.coSigner and s > 1
        and e.gmkEpoch == ghost.fullEntries.get(s - 1).gmkEpoch + 1
        and e.hasRecoveryWrap and s.in(log.activeSeqs) and s.in(log.entries.keys())
      ))
    })
  }

  // Invariant 3 (D-106): Forward-only theft recovery safety & non-blocking recovery.
  // RotateOwner always appends at headSeq + 1, advances ownerEpoch + 1 & gmkEpoch + 1,
  // atomically revokes specified devices (never un-revoking) and ALL active CertGrants,
  // clears frozen & pendingDelete, preserves the active checkpoint anchor, and can NEVER
  // be blocked by an owner-only thief (even via checkpoint spam, RaiseAlgFloor, DeletePen,
  // or equivocation freeze).
  val InvTheftRecoverySafety: bool =
    auth.ownerEpoch >= ghost.prevOwnerEpoch
    and not(auth.pkOwner.in(auth.retiredOwnerPks))
    and auth.pkOwner != auth.pkRecovery
    and rotateOwnerStateReady(log, auth, crypto)
    and 1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      e.op != "RotateOwner" or (
        s > 1 and e.prevHash == ghost.fullEntries.get(s - 1).entryHash
        and e.ownerEpoch == ghost.fullEntries.get(s - 1).ownerEpoch + 1
        and e.gmkEpoch == ghost.fullEntries.get(s - 1).gmkEpoch + 1
        and e.hasRecoveryWrap and e.recoveryWrapEk != "" and e.coSigner == ""
        and s.in(log.activeSeqs) and s.in(log.entries.keys())
        and s.to(log.headSeq).forall(k => ghost.fullEntries.get(k).ownerEpoch >= e.ownerEpoch)
      )
    })
    and (ghost.lastOp != "RotateOwner" or ghost.lastResult != "ok" or (
      log.headSeq == ghost.prevHeadSeq + 1
      and auth.ownerEpoch == ghost.prevOwnerEpoch + 1
      and crypto.gmkEpoch == ghost.prevGmkEpoch + 1
      and not(auth.frozen) and not(auth.pendingDelete)
      and roster.grants == Map()
      and ghost.prevGrants.keys().subseteq(roster.revokedGrants)
    ))
    and ghost.allRecoveryRevoked.forall(d =>
      d.in(roster.revokedPubkeys) and not(d.in(roster.activeDevices)) and not(d.in(roster.hostPubkeys))
      and not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys()))
    )
    and (not(log.hasCheckpoint) or (
      log.checkpoint.seq <= log.headSeq and log.checkpoint.ownerEpoch <= auth.ownerEpoch
      and log.checkpoint.seq == log.anchorCheckpointSeq
      and log.checkpoint.seq.in(log.entries.keys())
      and log.checkpoint.entryHash == log.entries.get(log.checkpoint.seq).entryHash
    ))

  // Invariant 4 (D-106): Immediate checkpoint compaction prunes non-spine entries < cpSeq while
  // never pruning Genesis/RotateOwner/RotateRecoveryKey; checkpoints preserve monotonic
  // revoked_pubkeys + revoked_grants + active recovery params; revoked_pubkeys and revoked_grants
  // are strictly monotonic across EVERY transition (zero key or grant resurrection).
  val InvCheckpointAndRevocationSafety: bool =
    1.to(log.headSeq).forall(s => not(isSpineOp(ghost.fullEntries.get(s).op)) or (s.in(log.activeSeqs) and s.in(log.entries.keys())))
    and (not(log.hasCheckpoint) or 1.to(log.anchorCheckpointSeq - 1).forall(s =>
      isSpineOp(ghost.fullEntries.get(s).op) or (not(s.in(log.activeSeqs)) and not(s.in(log.entries.keys())))
    ))
    and (not(log.hasCheckpoint) or (
      log.checkpoint.revokedPubkeys.subseteq(roster.revokedPubkeys)
      and log.checkpoint.revokedGrants.subseteq(roster.revokedGrants)
      and log.checkpoint.recoveryEpoch <= auth.recoveryEpoch
      and (log.checkpoint.recoveryEpoch != auth.recoveryEpoch
           or (log.checkpoint.pkRecovery == auth.pkRecovery and log.checkpoint.ekRecovery == auth.ekRecovery))
    ))
    and ghost.prevRevokedPubkeys.subseteq(roster.revokedPubkeys)
    and ghost.prevRevokedGrants.subseteq(roster.revokedGrants)
    and roster.activeDevices.intersect(roster.revokedPubkeys) == Set()
    and roster.hostPubkeys.subseteq(roster.activeDevices)
    and roster.grants.keys().intersect(roster.revokedGrants) == Set()

  // Invariant 5: Monotonic min_sig_alg / min_wrap_alg + per-key key_alg prevent downgrade
  // and recovery-key lockout; RevokeGrant + strict --free grammar prevent ACME hijacks.
  val InvAlgFloorAndDnsScope: bool =
    auth.minSigAlg >= ghost.prevMinSigAlg and auth.minWrapAlg >= ghost.prevMinWrapAlg
    and OWNER_KEY_ALG.get(auth.pkOwner) >= auth.minSigAlg
    and REC_KEY_ALG.get(auth.pkRecovery) >= auth.minSigAlg and REC_WRAP_ALG.get(auth.ekRecovery) >= auth.minWrapAlg
    and 1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      e.sigAlg >= e.floorSigAtWrite and (e.wrapAlg == 0 or e.wrapAlg >= e.floorWrapAtWrite)
    })
    and roster.grants.keys().forall(gid => {
      val g = roster.grants.get(gid)
      g.penSlug == BOUND_PEN_SLUG and isValidFqdn(g.shareSlug, g.penSlug) and not(gid.in(roster.revokedGrants))
    })
    and effectiveActiveGrants(roster, auth).forall(gid => {
      val g = roster.grants.get(gid)
      g.hostDev.in(roster.hostPubkeys)
    })
    and roster.acceptedAcme.forall(r =>
      r.penSlug == BOUND_PEN_SLUG and isValidFqdn(r.shareSlug, r.penSlug)
      and r.grantWasActive and not(r.grantWasRevoked) and r.hostWasActive and not(r.hostWasRevoked)
      and r.popWasValid and not(r.penWasFrozen)
    )

  // Invariant 6 (v0.2.2 #4665 & #4680): Host-role transitions, atomic grant revocation on
  // SetDeviceHost(false), effective-grant validity (legacy replay compatible), SignedHostShares
  // acceptance gating, Genesis --server fidelity, non-escalation, and RevokeDevice eviction.
  val InvHostRoleAndGrantRevocation: bool =
    // (a) Only current-epoch owner appends SetDeviceHost (and CommitOwnerEk), with no GMK rotation.
    1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      (e.op != "SetDeviceHost" or (e.wrapAlg == 0 and e.coSigner == ""
        and (e.ownerEpoch != auth.ownerEpoch or e.author == auth.pkOwner)))
      and (e.op != "CommitOwnerEk" or (e.wrapAlg == 0 and e.coSigner == ""
        and (e.ownerEpoch != auth.ownerEpoch or e.author == auth.pkOwner)))
    })
    and (ghost.lastOp != "SetDeviceHost" or ghost.lastResult != "ok" or ghost.lastActor == auth.pkOwner)
    // (b) !is_host(d) => no valid CertGrant(d), AND active non-host devices
    //     never hold un-evicted raw grants (SetDeviceHost(false) evicts atomically), AND every
    //     raw grant targets an active or revoked device.
    and roster.activeDevices.exclude(roster.hostPubkeys).forall(d =>
      roster.grants.keys().forall(gid => roster.grants.get(gid).hostDev != d)
    )
    and roster.grants.keys().forall(gid => {
      val h = roster.grants.get(gid).hostDev
      h.in(roster.activeDevices) or h.in(roster.revokedPubkeys)
    })
    and effectiveActiveGrants(roster, auth).forall(gid => {
      val g = roster.grants.get(gid)
      g.hostDev.in(roster.hostPubkeys) and g.hostDev.in(roster.activeDevices)
    })
    // (c) RevokeDevice(d) => !is_host(d), and no revoked key appears in activeDevices,
    //     active hosts, current-epoch wraps, or effective active CertGrants (#4680).
    and roster.revokedPubkeys.forall(d =>
      not(d.in(roster.activeDevices)) and not(d.in(roster.hostPubkeys))
      and (d.in(roster.selfRevokedPubkeys) or not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())))
      and effectiveActiveGrants(roster, auth).forall(gid => roster.grants.get(gid).hostDev != d)
    )
    // (d) Disabled device's SignedHostShares never accepted at/after disable position (checked
    //     independently against canonical immutable log history, not only self-reported flags).
    and roster.acceptedHostShares.forall(r =>
      r.hostWasActive and r.hostWasInActiveDevs and not(r.hostWasRevoked) and not(r.penWasFrozen)
      and r.seqAtAccept <= log.headSeq
      and r.hostDev.in(ghost.hostPubkeysAtSeq.get(r.seqAtAccept))
      and 1.to(r.seqAtAccept).exists(s => {
        val e = ghost.fullEntries.get(s)
        e.targetDev == r.hostDev and e.targetIsHost
      })
      and 1.to(r.seqAtAccept).forall(s => {
        val e = ghost.fullEntries.get(s)
        not(e.op == "SetDeviceHost" and e.targetDev == r.hostDev and not(e.targetIsHost)
            and not(s.to(r.seqAtAccept).exists(k => {
              val ek = ghost.fullEntries.get(k)
              k > s and ek.op == "SetDeviceHost" and ek.targetDev == r.hostDev and ek.targetIsHost
            })))
      })
    )
    // (e) Founding device is_host equals immutable ghost genesisInitialIsHost recorded at init.
    and (
      log.entries.get(1).targetDev == "d1"
      and log.entries.get(1).targetIsHost == ghost.genesisInitialIsHost
      and "d1".in(ghost.hostPubkeysAtSeq.get(1)) == ghost.genesisInitialIsHost
      and (log.headSeq != 1 or "d1".in(roster.hostPubkeys) == ghost.genesisInitialIsHost)
    )
    // (f) Enabling host role never grants CertGrants.
    and (ghost.lastOp != "SetDeviceHost" or ghost.lastResult != "ok"
         or not(log.entries.get(log.headSeq).targetIsHost)
         or roster.grants == ghost.prevGrants)

  // Invariant 7 (v0.2.2 #4665 & #4680): owner_ek_hash lifecycle — CommitOwnerEk is strictly
  // one-shot per owner_epoch (only when None/""), immutable within an owner_epoch once committed,
  // and RotateOwner replaces or clears it cleanly on epoch advance.
  val InvOwnerEkHashLifecycle: bool =
    auth.ownerEkHash.in(OWNER_EK_HASHES)
    and (ghost.lastOp != "CommitOwnerEk" or ghost.lastResult != "ok" or (
      ghost.prevOwnerEkHash == "" and auth.ownerEkHash != ""
      and ghost.lastActor == auth.pkOwner and auth.ownerEpoch == ghost.prevOwnerEpoch
    ))
    and (ghost.lastOp == "RotateOwner" or ghost.prevOwnerEkHash == "" or auth.ownerEkHash == ghost.prevOwnerEkHash)
    and (ghost.lastOp == "Genesis" or ghost.lastOp == "CommitOwnerEk" or ghost.lastOp == "RotateOwner"
         or auth.ownerEkHash == ghost.prevOwnerEkHash)
    and (ghost.lastOp != "RotateOwner" or ghost.lastResult != "ok" or (
      auth.ownerEpoch == ghost.prevOwnerEpoch + 1
      and auth.ownerEkHash == log.entries.get(log.headSeq).ownerEkHash
    ))
    and 1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      e.op != "CommitOwnerEk" or (
        e.ownerEkHash != "" and e.wrapAlg == 0 and e.coSigner == ""
        and 1.to(log.headSeq).forall(k =>
          k == s or ghost.fullEntries.get(k).ownerEpoch != e.ownerEpoch or (
            ghost.fullEntries.get(k).op != "CommitOwnerEk"
            and (not(ghost.fullEntries.get(k).op == "Genesis" or ghost.fullEntries.get(k).op == "RotateOwner")
                 or ghost.fullEntries.get(k).ownerEkHash == "")
          )
        )
      )
    })
    and (not(log.hasCheckpoint) or log.checkpoint.ownerEpoch != auth.ownerEpoch
         or log.checkpoint.ownerEkHash == "" or log.checkpoint.ownerEkHash == auth.ownerEkHash)

  // Invariant 8 (v0.2.4 D-100, D-106): Pen pending-delete state, CancelDelete authorization,
  // blocking of normal ops/ACME/host-shares/checkpoints while PendingDelete, unconditional
  // cancellation via forward-only RotateOwner, and SelfRevokeDevice safety.
  val InvPenDeleteAndSelfRevokeSafety: bool =
    auth.pendingDelete == (auth.pendingDeleteSeq != 0)
    and (not(auth.pendingDelete) or (
      auth.pendingDeleteSeq == log.headSeq
      and log.entries.get(log.headSeq).op == "DeletePen"
      and effectiveActiveGrants(roster, auth) == Set()
      and (not(log.hasCheckpoint) or log.checkpoint.seq < auth.pendingDeleteSeq)
    ))
    and (not(ghost.prevPendingDelete) or ghost.lastResult != "ok"
         or ghost.lastOp.in(Set("CancelDelete", "RotateOwner", "Equivocate")))
    and (ghost.lastOp != "CancelDelete" or ghost.lastResult != "ok"
         or (ghost.prevPendingDelete and not(auth.pendingDelete)))
    and roster.selfRevokedPubkeys.subseteq(roster.revokedPubkeys)
    and roster.selfRevokedPubkeys.intersect(roster.activeDevices) == Set()
    and roster.acceptedAcme.forall(r => not(r.penWasPendingDelete))
    and roster.acceptedHostShares.forall(r => not(r.penWasPendingDelete))
    and 1.to(log.headSeq).forall(s => {
      val e = ghost.fullEntries.get(s)
      (e.op != "DeletePen" or (e.wrapAlg == 0 and e.coSigner == ""
        and ((e.ownerEpoch == auth.ownerEpoch and e.author == auth.pkOwner)
          or (e.ownerEpoch != auth.ownerEpoch and e.author.in(auth.retiredOwnerPks)))))
      and (e.op != "CancelDelete" or (e.wrapAlg == 0 and e.coSigner == ""
        and ((e.ownerEpoch == auth.ownerEpoch and e.author == auth.pkOwner)
          or (e.ownerEpoch != auth.ownerEpoch and e.author.in(auth.retiredOwnerPks))
          or (e.recoveryEpoch == auth.recoveryEpoch and e.author == auth.pkRecovery)
          or (e.recoveryEpoch != auth.recoveryEpoch and e.author.in(auth.retiredRecPks)))))
      and (e.op != "SelfRevokeDevice" or (e.wrapAlg == 0 and e.coSigner == ""
        and e.author == e.targetDev
        and (e.ownerEpoch != auth.ownerEpoch or e.author != auth.pkOwner)
        and (e.recoveryEpoch != auth.recoveryEpoch or e.author != auth.pkRecovery)))
    })

  // Invariant 9 (D-135 Design A): Host CertGrant authority lasts until revoked (zero clock
  // reliance). Every usable grant in `isGrantValid` / `effectiveActiveGrants` and every accepted
  // `ns1ValidateAcme` receipt MUST belong to an active compliant host in the current `ownerEpoch`,
  // MUST NOT be revoked, and MUST be unusable whenever the pen is frozen or pending deletion.
  val InvGrantAuthorityUntilRevoked: bool =
    roster.grants.keys().forall(gid => {
      val g = roster.grants.get(gid)
      not(gid.in(roster.revokedGrants)) and g.ownerEpoch == auth.ownerEpoch
    })
    and effectiveActiveGrants(roster, auth).forall(gid => {
      val g = roster.grants.get(gid)
      not(auth.frozen) and not(auth.pendingDelete)
        and gid.in(roster.grants.keys()) and not(gid.in(roster.revokedGrants))
        and g.ownerEpoch == auth.ownerEpoch
        and g.hostDev.in(roster.activeDevices)
        and g.hostDev.in(roster.hostPubkeys)
        and not(g.hostDev.in(roster.revokedPubkeys))
        and DEV_KEY_ALG.get(g.hostDev) >= auth.minSigAlg
    })
    and roster.acceptedAcme.forall(r =>
      r.grantWasActive and not(r.grantWasRevoked) and r.grantWasCurrentEpoch
      and r.hostWasActive and not(r.hostWasRevoked)
      and r.popWasValid and not(r.penWasFrozen) and not(r.penWasPendingDelete)
    )

  val AllInvariants: bool =
    InvLinearChainAndEquivocation and InvRecoveryCompleteness and InvTheftRecoverySafety
    and InvCheckpointAndRevocationSafety and InvAlgFloorAndDnsScope
    and InvHostRoleAndGrantRevocation and InvOwnerEkHashLifecycle
    and InvPenDeleteAndSelfRevokeSafety and InvGrantAuthorityUntilRevoked

  // =========================================================================
  // 7. Reachability Witnesses (Non-Vacuity Verification)
  // =========================================================================

  val WitnessForwardRecoveryReached: bool = auth.ownerEpoch >= 2 and ghost.lastOp == "RotateOwner" and ghost.lastResult == "ok"
  val WitnessRecoveryRotated: bool = auth.recoveryEpoch >= 2
  val WitnessEquivFrozen: bool = auth.frozen
  val WitnessRetiredEquivIgnored: bool = ghost.retiredEquivIgnoredCount >= 1
  val WitnessCompactedEquivIgnored: bool = ghost.compactedEquivIgnoredCount >= 1
  val WitnessAlgFloorRaised: bool = auth.minSigAlg >= 2 and auth.minWrapAlg >= 2
  val WitnessAcmeAccepted: bool = roster.acceptedAcme != Set()
  val WitnessCompactedSpineIntact: bool = log.hasCheckpoint and auth.recoveryEpoch >= 2 and auth.lastRecRotSeq.in(log.activeSeqs)
  val WitnessSetDeviceHostReached: bool = ghost.lastOp == "SetDeviceHost" and ghost.lastResult == "ok"
  val WitnessCommitOwnerEkReached: bool = ghost.lastOp == "CommitOwnerEk" and ghost.lastResult == "ok"
  val WitnessHostSharesAccepted: bool = roster.acceptedHostShares != Set()
  val WitnessPendingDeleteReached: bool = auth.pendingDelete
  val WitnessSelfRevokeReached: bool = roster.selfRevokedPubkeys != Set()

  // =========================================================================
  // 8. Deterministic Unit Tests (Happy Paths + Adversarial + Edge Cases)
  // =========================================================================

  run testHappyPathAndRecoveryRotationTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.grants.keys()))
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "ok" and roster.acceptedAcme != Set())
      .then(rotateRecoveryKey("own1", "own1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.recoveryEpoch == 1)
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "ok" and auth.recoveryEpoch == 2 and auth.ekRecovery == "ek_rec2")
      .then(emitCheckpoint("own1", 1))
      .expect(
        ghost.lastResult == "ok" and log.hasCheckpoint and log.anchorCheckpointSeq == 6
        and auth.lastRecRotSeq.in(log.activeSeqs) and 1.in(log.activeSeqs)
        and not(2.in(log.entries.keys())) and not(3.in(log.entries.keys())) and not(4.in(log.entries.keys()))
        and AllInvariants
      )

  // D-106 (a): Stolen laptop (sk_owner) adds evil host + CertGrant + spams checkpoints +
  // attempts recovery-key tampering/lockout + freezes pen via active-tail equivocation ->
  // forward-only RotateOwner succeeds unconditionally, wipes evil device & all grants, unfreezes!
  run testStolenLaptopForwardRecoveryWipesEvilDeviceGrantsAndUnfreezesTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      // Thief holding sk_owner adds evil host h1 and issues CertGrant g1, then spams checkpoints.
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.grants.keys()))
      .then(emitCheckpoint("own1", 1))
      .expect(log.hasCheckpoint and log.anchorCheckpointSeq == 5 and not(2.in(log.entries.keys())) and not(3.in(log.entries.keys())))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(emitCheckpoint("own1", 1))
      .expect(log.hasCheckpoint and log.anchorCheckpointSeq == 7 and not(5.in(log.entries.keys())) and not(6.in(log.entries.keys())))
      // Thief holding ONLY sk_owner cannot change pk_recovery or raise alg floor to lock out rec1.
      .then(rotateRecoveryKey("own1", "own1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.pkRecovery == "rec1" and auth.recoveryEpoch == 1)
      .then(raiseAlgFloor("own1", 3, 3, 1))
      .expect(ghost.lastResult == "rejected" and auth.minSigAlg == 1 and auth.minWrapAlg == 1)
      // Thief equivocates on active tail (seq 7 == anchorCheckpointSeq) to freeze the pen.
      .then(equivocate("own1", 1, 7, 1))
      .expect(ghost.lastResult == "ok" and auth.frozen and auth.equivSeq == 7)
      .then(emitCheckpoint("own1", 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      // Owner recovers strictly forward at seq 8, revoking stolen d1 + evil h1/d3, keeping honest d2.
      .then(rotateOwner("rec1", "own2", Set("d1", "h1", "d3"), 1, 1))
      .expect(
        ghost.lastResult == "ok" and log.headSeq == 8
        and auth.ownerEpoch == 2 and auth.pkOwner == "own2" and not(auth.frozen)
        and crypto.gmkEpoch == 2
        and "d2".in(roster.activeDevices)
        and "d1".in(roster.revokedPubkeys) and "h1".in(roster.revokedPubkeys) and "d3".in(roster.revokedPubkeys)
        and not("h1".in(roster.activeDevices)) and not("h1".in(roster.hostPubkeys))
        and roster.grants == Map() and "g1".in(roster.revokedGrants)
        and log.hasCheckpoint and log.anchorCheckpointSeq == 7
        and (2, crypto.gmkEpoch, "d2").in(crypto.deviceWraps.keys())
        and not((2, crypto.gmkEpoch, "d1").in(crypto.deviceWraps.keys()))
        and not((2, crypto.gmkEpoch, "h1").in(crypto.deviceWraps.keys()))
        and AllInvariants
      )
      // Evil grant g1 can never pass ACME after recovery.
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)

  run testEquivocationFreezeAndRetiredEpochIgnoredTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(equivocate("own1", 1, 3, 1))
      .expect(auth.frozen and auth.equivSeq == 3)
      .then(addDevice("own1", "h1", true, 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      .then(emitCheckpoint("own1", 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and log.headSeq == 4 and not(auth.frozen) and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2)
      .then(equivocate("own1", 1, 2, 1))
      .expect(ghost.lastResult == "ignored" and not(auth.frozen) and ghost.retiredEquivIgnoredCount == 1 and AllInvariants)

  // D-106 (c): Compacted-prefix equivocation (non-spine AND pre-checkpoint spine < anchorCheckpointSeq)
  // is safely ignored without freezing; active-tail equivocation (>= anchorCheckpointSeq) freezes
  // and forward-only RotateOwner unfreezes cleanly.
  run testCompactedPrefixEquivocationIgnoredWithoutFreezingTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(emitCheckpoint("own1", 1))
      .expect(log.anchorCheckpointSeq == 4 and not(2.in(log.entries.keys())) and not(3.in(log.entries.keys())))
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(emitCheckpoint("own1", 1))
      .expect(
        log.anchorCheckpointSeq == 7 and 5.in(log.entries.keys())
        and not(2.in(log.entries.keys())) and not(4.in(log.entries.keys())) and not(6.in(log.entries.keys()))
      )
      // Conflicting entries on compacted non-spine seqs (2, 4, 6) and pre-checkpoint spine seq 5
      // are all ignored without freezing the pen!
      .then(equivocate("own1", 1, 2, 1))
      .expect(ghost.lastResult == "ignored" and not(auth.frozen) and ghost.compactedEquivIgnoredCount == 1)
      .then(equivocate("own1", 1, 4, 1))
      .expect(ghost.lastResult == "ignored" and not(auth.frozen) and ghost.compactedEquivIgnoredCount == 2)
      .then(equivocate("own1", 1, 5, 1))
      .expect(ghost.lastResult == "ignored" and not(auth.frozen) and ghost.compactedEquivIgnoredCount == 3)
      // Pen stays live for normal ops.
      .then(addDevice("own1", "h2", true, 1, 1))
      .expect(ghost.lastResult == "ok" and log.headSeq == 8 and not(auth.frozen))
      // Active-tail equivocation (seq 8 >= anchorCheckpointSeq 7) DOES freeze cleanly.
      .then(equivocate("own1", 1, 8, 1))
      .expect(ghost.lastResult == "ok" and auth.frozen and auth.equivSeq == 8)
      // Forward-only RotateOwner unfreezes at seq 9!
      .then(rotateOwner("rec2", "own2", Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and log.headSeq == 9 and not(auth.frozen) and auth.ownerEpoch == 2 and AllInvariants)

  run testEquivocationOnRotateRecoveryKeyStillRecoverableTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(equivocate("own1", 1, 3, 1))
      .expect(auth.frozen and auth.equivSeq == 3)
      // Old recovery key rejected; current recovery key unfreezes strictly forward at seq 4.
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      .then(rotateOwner("rec2", "own2", Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and log.headSeq == 4 and not(auth.frozen) and auth.ownerEpoch == 2 and auth.recoveryEpoch == 2 and crypto.gmkEpoch == 3 and AllInvariants)

  run testUnauthorizedGrantAndDnsScopeHijackRejectedTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("d2", "g1", "pen1", "app1", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen2", "app1", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "ab", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "x--y", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "a.b", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "home", "h1", 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(revokeGrant("d2", "g1", 1)).expect(ghost.lastResult == "rejected")
      .then(revokeGrant("own1", "g1", 1)).expect(ghost.lastResult == "ok" and "g1".in(roster.revokedGrants))
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true)).expect(ghost.lastResult == "rejected" and roster.acceptedAcme == Set() and AllInvariants)

  run testAlgFloorDowngradeProtectionAndRelinkTest =
    init
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(raiseAlgFloor("own1", 3, 3, 1)).expect(ghost.lastResult == "rejected" and auth.minSigAlg == 1)
      .then(raiseAlgFloor("own1", 2, 2, 1)).expect(ghost.lastResult == "ok" and auth.minSigAlg == 2)
      .then(addDevice("own1", "d2", false, 1, 2)).expect(ghost.lastResult == "rejected")
      .then(addDevice("own1", "d_weak", false, 2, 2)).expect(ghost.lastResult == "rejected")
      .then(relink("own1", "h1", "h2", true, 2, 2))
      .then(emitCheckpoint("own1", 2))
      .expect(log.anchorCheckpointSeq == 5 and not(2.in(log.entries.keys())) and not(3.in(log.entries.keys())) and not(4.in(log.entries.keys())))
      .then(rotateOwner("rec1", "own_weak", Set("d1"), 2, 2)).expect(ghost.lastResult == "rejected")
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 2)).expect(ghost.lastResult == "rejected")
      .then(rotateOwner("rec1", "own2", Set("d1"), 2, 2))
      .expect(ghost.lastResult == "ok" and log.headSeq == 6 and auth.ownerEpoch == 2 and auth.minSigAlg == 2 and auth.minWrapAlg == 2 and AllInvariants)

  run testMultiCheckpointImmediateCompactionAndForwardRecoveryTest =
    init
      .then(emitCheckpoint("own1", 1))
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(emitCheckpoint("own1", 1))
      .expect(not(2.in(log.entries.keys())) and 1.in(log.entries.keys()) and 3.in(log.entries.keys()) and 4.in(log.entries.keys()))
      .then(equivocate("own1", 1, 4, 1))
      .expect(auth.frozen and auth.equivSeq == 4)
      .then(rotateOwner("rec2", "own2", Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and log.headSeq == 5 and not(auth.frozen) and auth.ownerEpoch == 2 and log.anchorCheckpointSeq == 4)
      .then(emitCheckpoint("own2", 1))
      .expect(
        ghost.lastResult == "ok" and log.anchorCheckpointSeq == 6
        and not(4.in(log.entries.keys()))
        and 1.in(log.entries.keys()) and 3.in(log.entries.keys()) and 5.in(log.entries.keys()) and 6.in(log.entries.keys())
        and AllInvariants
      )

  run testRecoveryPreservesRevocationMonotonicityTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      // Thief revokes honest device d2; under D-106 revocations are strictly monotonic and never un-revoked.
      .then(revokeDevice("own1", "d2", 1, 1))
      .expect("d2".in(roster.revokedPubkeys) and "d2".in(roster.quarantinedPins.keys()))
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 1))
      .expect(
        ghost.lastResult == "ok" and log.headSeq == 5 and auth.ownerEpoch == 2 and crypto.gmkEpoch == 3
        and "d2".in(roster.revokedPubkeys) and "d1".in(roster.revokedPubkeys)
        and not("d2".in(roster.activeDevices)) and not("d1".in(roster.activeDevices))
        and "d3".in(roster.activeDevices)
        and (2, crypto.gmkEpoch, "d3").in(crypto.deviceWraps.keys())
        and not((2, crypto.gmkEpoch, "d2").in(crypto.deviceWraps.keys()))
      )
      // Already-revoked key d2 cannot be re-added; it must enroll with a fresh keypair.
      .then(addDevice("own2", "d2", false, 1, 1))
      .expect(ghost.lastResult == "rejected" and AllInvariants)

  run testSetDeviceHostAndBatchRevokeAndCommitOwnerEkTest =
    initWithGenesis(true, "")
      .expect("d1".in(roster.hostPubkeys) and ghost.genesisInitialIsHost and auth.ownerEkHash == "")
      // Legacy pen commits owner_ek_hash once; second attempt rejected.
      .then(commitOwnerEk("own1", "ekh1", 1))
      .expect(ghost.lastResult == "ok" and auth.ownerEkHash == "ekh1")
      .then(commitOwnerEk("own1", "ekh2", 1))
      .expect(ghost.lastResult == "rejected" and auth.ownerEkHash == "ekh1")
      // Add client d2 and enable host role.
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(setDeviceHost("d2", "d2", true, 1)).expect(ghost.lastResult == "rejected")
      .then(setDeviceHost("own1", "d2", false, 1)).expect(ghost.lastResult == "rejected")
      .then(setDeviceHost("own1", "d2", true, 1))
      .expect(ghost.lastResult == "ok" and "d2".in(roster.hostPubkeys))
      // Issue grant for d2, accept HostShares, then disable host role!
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "d2", 1)).expect(ghost.lastResult == "ok")
      .then(acceptHostShares("d2")).expect(ghost.lastResult == "ok")
      .then(setDeviceHost("own1", "d2", false, 1))
      .expect(ghost.lastResult == "ok" and not("d2".in(roster.hostPubkeys)) and not("g1".in(roster.grants.keys())) and "g1".in(roster.revokedGrants))
      .then(acceptHostShares("d2")).expect(ghost.lastResult == "rejected")
      // Atomic batch revoke of d2 + d3, while rejecting revoking the last remaining device d1.
      .then(revokeDevices("own1", Set("d2", "d3"), 1, 1))
      .expect(ghost.lastResult == "ok" and not("d2".in(roster.activeDevices)) and not("d3".in(roster.activeDevices)) and "d2".in(roster.revokedPubkeys) and "d3".in(roster.revokedPubkeys))
      .then(revokeDevice("own1", "d1", 1, 1))
      .expect(ghost.lastResult == "rejected" and "d1".in(roster.activeDevices) and AllInvariants)

  run testDeletePenCancelByOwnerTest =
    initWithGenesis(true, "")
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "d1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(deletePen("d2", 1)).expect(ghost.lastResult == "rejected" and not(auth.pendingDelete))
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 3 and not(isGrantValid(roster, auth, "g1")))
      .then(addDevice("own1", "d2", false, 1, 1)).expect(ghost.lastResult == "rejected")
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "rejected")
      .then(ns1ValidateAcme("pen1", "app1", "g1", "d1", true)).expect(ghost.lastResult == "rejected")
      .then(acceptHostShares("d1")).expect(ghost.lastResult == "rejected")
      .then(cancelDeleteByOwner("own1", 2, 1)).expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      .then(cancelDeleteByOwner("own1", 3, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.pendingDeleteSeq == 0 and isGrantValid(roster, auth, "g1"))
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "ok" and AllInvariants)

  run testDeletePenCancelByRecoveryTest =
    initWithGenesis(true, "")
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 2)
      .then(cancelDeleteByRecovery("rec1", 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      .then(cancelDeleteByRecovery("d2", 2, 1))
      .expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      .then(cancelDeleteByRecovery("rec1", 2, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.pendingDeleteSeq == 0 and AllInvariants)

  run testDeletePenCancelByRecoveryThenRotateRecoveryKeyTest =
    initWithGenesis(true, "")
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 2)
      .then(cancelDeleteByRecovery("rec1", 2, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.recoveryEpoch == 1)
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "ok" and auth.recoveryEpoch == 2 and auth.pkRecovery == "rec2" and "rec1".in(auth.retiredRecPks) and AllInvariants)

  // D-106 (b): Thief enters pending_delete (after checkpoint spam and even with simultaneous
  // equivocation freeze) -> forward-only RotateOwner cancels pending_delete, unfreezes, wipes
  // grants, revokes stolen device, and recovers cleanly.
  run testDeletePenCancelledByForwardRotateOwnerTest =
    initWithGenesis(true, "")
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "d1", 1))
      .then(emitCheckpoint("own1", 1))
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 5)
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      // Even if thief also freezes via equivocation on the DeletePen seq, RotateOwner still clears both!
      .then(equivocate("own1", 1, 5, 1))
      .expect(ghost.lastResult == "ok" and auth.frozen and auth.pendingDelete)
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 1))
      .expect(
        ghost.lastResult == "ok" and log.headSeq == 6
        and not(auth.pendingDelete) and auth.pendingDeleteSeq == 0 and not(auth.frozen)
        and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2
        and "d2".in(roster.activeDevices) and "d1".in(roster.revokedPubkeys)
        and roster.grants == Map() and "g1".in(roster.revokedGrants)
        and AllInvariants
      )
      .then(emitCheckpoint("own2", 1))
      .expect(ghost.lastResult == "ok" and AllInvariants)

  run testSelfRevokeDeviceLastDeviceTest =
    initWithGenesis(true, "")
      .then(selfRevokeDevice("own1", "d1", 1)).expect(ghost.lastResult == "rejected")
      .then(selfRevokeDevice("rec1", "d1", 1)).expect(ghost.lastResult == "rejected")
      .then(selfRevokeDevice("d2", "d1", 1)).expect(ghost.lastResult == "rejected")
      // SelfRevokeDevice bypasses the last-device guard without rotating GMK.
      .then(selfRevokeDevice("d1", "d1", 1))
      .expect(
        ghost.lastResult == "ok" and roster.activeDevices == Set()
        and "d1".in(roster.revokedPubkeys) and "d1".in(roster.selfRevokedPubkeys)
        and "d1".in(roster.quarantinedPins.keys())
        and crypto.gmkEpoch == 1 and AllInvariants
      )
      // Forward-only RotateOwner remains unblocked even with zero active devices!
      .then(rotateOwner("rec1", "own2", Set(), 1, 1))
      .expect(ghost.lastResult == "ok" and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2 and roster.selfRevokedPubkeys == Set() and AllInvariants)

  // D-134 (1): Surgical zero-downtime recovery revokes ONLY lost laptop d1, unconditionally
  // revokes all old-epoch CertGrants (g1), keeps h1 & d2 active with (2, 2) wraps, and
  // immediately re-issues CertGrant g2 to surviving host h1 under ownerEpoch == 2.
  run testSurgicalZeroDowntimeRecoverReissueHostGrantTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(rotateOwner("rec1", "own2", Set("d1"), 1, 1))
      .expect(
        ghost.lastResult == "ok" and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2
        and roster.grants == Map() and "g1".in(roster.revokedGrants)
        and "d1".in(roster.revokedPubkeys) and not("d1".in(roster.activeDevices))
        and "h1".in(roster.activeDevices) and "h1".in(roster.hostPubkeys)
        and "d2".in(roster.activeDevices)
        and (2, 2, "h1").in(crypto.deviceWraps.keys())
        and (2, 2, "d2").in(crypto.deviceWraps.keys())
        and not((2, 2, "d1").in(crypto.deviceWraps.keys()))
        and AllInvariants
      )
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)
      .then(issueCertGrant("own2", "g2", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g2"))
      .then(acceptHostShares("h1"))
      .expect(ghost.lastResult == "ok")
      .then(ns1ValidateAcme("pen1", "app1", "g2", "h1", true))
      .expect(ghost.lastResult == "ok" and auth.ownerEpoch == 2 and AllInvariants)

  // D-134 (2): Zero-revocation (--revoke-none) surgical path keeps all active devices,
  // still unconditionally clears old-epoch CertGrants, and immediately re-issues g2.
  run testZeroRevocationSurgicalRecoverAndReissueGrantTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(rotateOwner("rec1", "own2", Set(), 1, 1))
      .expect(
        ghost.lastResult == "ok" and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2
        and roster.grants == Map() and "g1".in(roster.revokedGrants)
        and "d1".in(roster.activeDevices) and "d2".in(roster.activeDevices)
        and "h1".in(roster.activeDevices) and "h1".in(roster.hostPubkeys)
        and (2, 2, "d1").in(crypto.deviceWraps.keys())
        and (2, 2, "d2").in(crypto.deviceWraps.keys())
        and (2, 2, "h1").in(crypto.deviceWraps.keys())
        and AllInvariants
      )
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own2", "g2", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g2"))
      .then(acceptHostShares("h1"))
      .expect(ghost.lastResult == "ok")
      .then(ns1ValidateAcme("pen1", "app1", "g2", "h1", true))
      .expect(ghost.lastResult == "ok" and auth.ownerEpoch == 2 and AllInvariants)

  // D-134 (3): Full --stolen recovery revokes roster.activeDevices (leaving activeDevices == Set()),
  // then a blank machine self-enrolls via AddDevice (d3) and immediately issues CertGrant g2.
  run testStolenFullWipeAndBlankMachineEnrollAndGrantTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(rotateOwner("rec1", "own2", roster.activeDevices, 1, 1))
      .expect(
        ghost.lastResult == "ok" and auth.ownerEpoch == 2 and crypto.gmkEpoch == 2
        and roster.activeDevices == Set() and roster.hostPubkeys == Set()
        and "d1".in(roster.revokedPubkeys) and "d2".in(roster.revokedPubkeys) and "h1".in(roster.revokedPubkeys)
        and roster.grants == Map() and "g1".in(roster.revokedGrants)
        and AllInvariants
      )
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "rejected")
      .then(addDevice("own2", "d3", true, 1, 1))
      .expect(
        ghost.lastResult == "ok" and roster.activeDevices == Set("d3") and "d3".in(roster.hostPubkeys)
        and (2, 2, "d3").in(crypto.deviceWraps.keys())
      )
      .then(issueCertGrant("own2", "g2", "pen1", "app1", "d3", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g2"))
      .then(acceptHostShares("d3"))
      .expect(ghost.lastResult == "ok")
      .then(ns1ValidateAcme("pen1", "app1", "g2", "d3", true))
      .expect(ghost.lastResult == "ok" and auth.ownerEpoch == 2 and AllInvariants)

  // D-135 (Design A): Host CertGrant authority lasts until revoked (zero wall-clock reliance).
  // Active grants remain usable across non-revoking ops/checkpoints, while RevokeGrant,
  // SetDeviceHost(false), RevokeDevice (kick), RotateOwner, and DeletePen immediately make an
  // active grant unusable by ns1ValidateAcme.
  run testD135GrantAuthorityUntilRevokedZeroClockTest =
    initWithGenesis(true, "")
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(addDevice("own1", "h2", true, 1, 1))
      .then(issueCertGrant("own1", "g1", "pen1", "app1", "h1", 1))
      .then(issueCertGrant("own1", "g2", "pen1", "web2", "h2", 1))
      .then(issueCertGrant("own1", "g3", "pen1", "app1", "d1", 1))
      .expect(
        isGrantValid(roster, auth, "g1")
        and isGrantValid(roster, auth, "g2")
        and isGrantValid(roster, auth, "g3")
      )
      // Non-revoking transitions (RotateRecoveryKey, EmitCheckpoint) never expire active grants.
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(emitCheckpoint("own1", 1))
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "ok" and AllInvariants)
      // 1. Stripping host role (SetDeviceHost(false)) immediately renders g1 unusable by ns1.
      .then(setDeviceHost("own1", "h1", false, 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g1")))
      .then(ns1ValidateAcme("pen1", "app1", "g1", "h1", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)
      // 2. Kicking host (RevokeDevice) immediately renders g2 unusable by ns1.
      .then(revokeDevice("own1", "h2", 1, 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g2")))
      .then(ns1ValidateAcme("pen1", "web2", "g2", "h2", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)
      // 3. DeletePen immediately blocks g3 until CancelDelete; RotateOwner permanently wipes g3.
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g3")))
      .then(ns1ValidateAcme("pen1", "app1", "g3", "d1", true))
      .expect(ghost.lastResult == "rejected")
      .then(cancelDeleteByOwner("own1", log.headSeq, 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g3"))
      .then(ns1ValidateAcme("pen1", "app1", "g3", "d1", true))
      .expect(ghost.lastResult == "ok")
      // 4. RotateOwner immediately makes g3 unusable by ns1 (superseded ownerEpoch + revokedGrants).
      .then(rotateOwner("rec2", "own2", Set(), 1, 1))
      .expect(
        ghost.lastResult == "ok" and auth.ownerEpoch == 2
        and not(isGrantValid(roster, auth, "g3"))
        and "g3".in(roster.revokedGrants)
      )
      .then(ns1ValidateAcme("pen1", "app1", "g3", "d1", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)
      // 5. Explicit RevokeGrant in epoch 2 immediately renders a fresh grant g4 unusable by ns1.
      .then(issueCertGrant("own2", "g4", "pen1", "app1", "d1", 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g4"))
      .then(ns1ValidateAcme("pen1", "app1", "g4", "d1", true))
      .expect(ghost.lastResult == "ok")
      .then(revokeGrant("own2", "g4", 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g4")))
      .then(ns1ValidateAcme("pen1", "app1", "g4", "d1", true))
      .expect(ghost.lastResult == "rejected" and AllInvariants)

  // =========================================================================
  // 9. Negative Tests (Broken-Safeguard Mutants — NOT Reachable From `step`)
  // =========================================================================

  action mutantBreakLinearEquiv: bool = all {
    log' = log, crypto' = crypto, roster' = roster, ghost' = ghost,
    auth' = { ...auth, activeEquivSeen: true, frozen: false }
  }
  action mutantRollbackHeadSeq: bool = all {
    auth' = auth, crypto' = crypto, roster' = roster,
    log' = { ...log, headSeq: log.headSeq - 1 },
    ghost' = nextGhost(ghost, log, roster, auth, crypto, "RotateOwner", "rec1", "ok")
  }
  action mutantDropRecoveryWrap: bool = all {
    log' = log, auth' = auth, roster' = roster, ghost' = ghost,
    crypto' = { ...crypto, gmkEpoch: crypto.gmkEpoch + 1 }
  }
  action mutantSoloOwnerSwapRecoveryKey: bool =
    commitAppend(
      "RotateRecoveryKey", auth.pkOwner, "", 1, 1, true, "ek_rec2",
      { ...auth, recoveryEpoch: auth.recoveryEpoch + 1, pkRecovery: "rec2", ekRecovery: "ek_rec2",
        retiredRecPks: auth.retiredRecPks.union(Set(auth.pkRecovery)),
        retiredRecEks: auth.retiredRecEks.union(Set(auth.ekRecovery)), lastRecRotSeq: log.headSeq + 1 },
      rotateGmk(crypto, auth.ownerEpoch, roster.activeDevices, "ek_rec2"),
      roster
    )
  action mutantLeaveGrantOnRotateOwner: bool = {
    val newSeq = log.headSeq + 1
    val h = log.nextHash
    val newEpoch = auth.ownerEpoch + 1
    val newCrypto = rotateGmk(crypto, newEpoch, roster.activeDevices, auth.ekRecovery)
    val newAuth = {
      ...auth, ownerEpoch: newEpoch, pkOwner: "own2",
      retiredOwnerPks: auth.retiredOwnerPks.union(Set(auth.pkOwner)), lastOwnerRotSeq: newSeq,
      frozen: false, equivSeq: 0, frozenAtHeadSeq: 0, activeEquivSeen: false,
      pendingDelete: false, pendingDeleteSeq: 0
    }
    val entry: LogEntry = {
      seq: newSeq, entryHash: h, prevHash: log.entries.get(log.headSeq).entryHash,
      ownerEpoch: newEpoch, recoveryEpoch: auth.recoveryEpoch,
      author: auth.pkRecovery, coSigner: "", op: "RotateOwner", sigAlg: 1, wrapAlg: 1,
      floorSigAtWrite: auth.minSigAlg, floorWrapAtWrite: auth.minWrapAlg,
      gmkEpoch: newCrypto.gmkEpoch, keyCommit: newCrypto.keyCommit,
      hasRecoveryWrap: true, recoveryWrapEk: auth.ekRecovery,
      targetDev: "", targetIsHost: false, ownerEkHash: ""
    }
    all {
      log' = { ...log, headSeq: newSeq, nextHash: h + 1, entries: log.entries.put(newSeq, entry), activeSeqs: log.activeSeqs.union(Set(newSeq)) },
      auth' = newAuth, crypto' = newCrypto, roster' = roster,
      ghost' = {
        ...nextGhost(ghost, log, roster, auth, crypto, "RotateOwner", auth.pkRecovery, "ok"),
        fullEntries: ghost.fullEntries.put(newSeq, entry),
        hostPubkeysAtSeq: ghost.hostPubkeysAtSeq.put(newSeq, roster.hostPubkeys)
      }
    }
  }
  action mutantLockoutRecoveryAlgFloor: bool = all {
    log' = log, crypto' = crypto, roster' = roster, ghost' = ghost,
    auth' = { ...auth, minSigAlg: 3, minWrapAlg: 3 }
  }
  action mutantCompactSpineEntry: bool = all {
    auth' = auth, crypto' = crypto, roster' = roster, ghost' = ghost,
    log' = { ...log, activeSeqs: log.activeSeqs.exclude(Set(1)) }
  }
  action mutantResurrectRevokedDevice: bool = all {
    log' = log, auth' = auth, crypto' = crypto,
    roster' = { ...roster, revokedPubkeys: Set() },
    ghost' = nextGhost(ghost, log, roster, auth, crypto, "RotateOwner", "rec1", "ok")
  }
  action mutantLeaveNonSpinePreCheckpoint: bool = all {
    auth' = auth, crypto' = crypto, roster' = roster, ghost' = ghost,
    log' = {
      ...log,
      entries: log.entries.put(2, ghost.fullEntries.get(2)),
      activeSeqs: log.activeSeqs.union(Set(2))
    }
  }
  action mutantAcceptRevokedGrantAcme: bool = all {
    log' = log, auth' = auth, crypto' = crypto, ghost' = ghost,
    roster' = { ...roster, acceptedAcme: roster.acceptedAcme.union(Set({
      penSlug: "pen1", shareSlug: "app1", grantId: "g1", hostDev: "h1",
      grantWasActive: false, grantWasRevoked: true, grantWasCurrentEpoch: true,
      hostWasActive: true, hostWasRevoked: false,
      popWasValid: true, penWasFrozen: false, penWasPendingDelete: false
    })) }
  }
  action mutantAcceptStaleEpochGrantAcme: bool = all {
    log' = log, auth' = auth, crypto' = crypto, ghost' = ghost,
    roster' = { ...roster, acceptedAcme: roster.acceptedAcme.union(Set({
      penSlug: "pen1", shareSlug: "app1", grantId: "g1", hostDev: "d1",
      grantWasActive: true, grantWasRevoked: false, grantWasCurrentEpoch: false,
      hostWasActive: true, hostWasRevoked: false,
      popWasValid: true, penWasFrozen: false, penWasPendingDelete: false
    })) }
  }
  action mutantNonOwnerSetDeviceHost: bool =
    commitAppendTarget(
      "SetDeviceHost", "d2", "", 1, 0, false, "", "d2", true, "", auth, crypto,
      { ...roster, hostPubkeys: roster.hostPubkeys.union(Set("d2")) }
    )
  action mutantLeaveGrantOnDisabledHost: bool = all {
    log' = log, auth' = auth, crypto' = crypto, ghost' = ghost,
    roster' = { ...roster,
      hostPubkeys: Set(),
      grants: roster.grants.put("g1", { grantId: "g1", penSlug: "pen1", shareSlug: "app1", hostDev: "d1", ownerEpoch: auth.ownerEpoch })
    }
  }
  action mutantRevokeLeavesHostActive: bool = all {
    log' = log, auth' = auth, crypto' = crypto, ghost' = ghost,
    roster' = { ...roster,
      activeDevices: roster.activeDevices.exclude(Set("h1")),
      revokedPubkeys: roster.revokedPubkeys.union(Set("h1"))
    }
  }
  action mutantAcceptHostSharesAfterDisable: bool = all {
    log' = log, auth' = auth, crypto' = crypto,
    roster' = { ...roster, acceptedHostShares: roster.acceptedHostShares.union(Set({
      ownerEpoch: auth.ownerEpoch, seqAtAccept: log.headSeq, hostDev: "d2",
      hostWasActive: true, hostWasInActiveDevs: true, hostWasRevoked: false,
      penWasFrozen: false, penWasPendingDelete: false
    })) },
    ghost' = nextGhost(ghost, log, roster, auth, crypto, "AcceptHostShares", "d2", "ok")
  }
  action mutantGenesisWrongInitialHost: bool = all {
    log' = log, auth' = auth, crypto' = crypto, ghost' = ghost,
    roster' = { ...roster, hostPubkeys: Set("d1") }
  }
  action mutantOverwriteCommittedOwnerEk: bool =
    commitAppendTarget(
      "CommitOwnerEk", auth.pkOwner, "", 1, 0, false, "", "", false, "ekh2",
      { ...auth, ownerEkHash: "ekh2" }, crypto, roster
    )
  action mutantNormalOpWhilePendingDelete: bool =
    commitAppendTarget(
      "AddDevice", auth.pkOwner, "", 1, 1, false, "", "d2", false, "", auth,
      { ...crypto, deviceWraps: crypto.deviceWraps.put((auth.ownerEpoch, crypto.gmkEpoch, "d2"), crypto.gmkVal) },
      { ...roster, activeDevices: roster.activeDevices.union(Set("d2")) }
    )
  action mutantSelfRevokeOtherDevice: bool =
    commitAppendTarget(
      "SelfRevokeDevice", "d2", "", 1, 0, false, "", "d1", false, "", auth, crypto,
      { ...roster, activeDevices: roster.activeDevices.exclude(Set("d1")),
        revokedPubkeys: roster.revokedPubkeys.union(Set("d1")),
        selfRevokedPubkeys: roster.selfRevokedPubkeys.union(Set("d1")) }
    )
  action mutantCancelDeleteWhenNotPending: bool =
    commitAppend(
      "CancelDelete", auth.pkOwner, "", 1, 0, false, "",
      { ...auth, pendingDelete: false, pendingDeleteSeq: 0 },
      crypto, roster
    )

  run testNegInv1CatchesUnfrozenEquivTest = init.then(mutantBreakLinearEquiv).expect(not(InvLinearChainAndEquivocation))
  run testNegInv1CatchesHeadSeqRollbackTest = init.then(addDevice("own1", "d2", false, 1, 1)).then(mutantRollbackHeadSeq).expect(not(InvLinearChainAndEquivocation))
  run testNegInv2CatchesMissingRecoveryWrapTest = init.then(mutantDropRecoveryWrap).expect(not(InvRecoveryCompleteness))
  run testNegInv2CatchesSoloOwnerRecoveryKeyChangeTest = init.then(mutantSoloOwnerSwapRecoveryKey).expect(not(InvRecoveryCompleteness))
  run testNegInv3CatchesGrantSurvivingRotateOwnerTest =
    initWithGenesis(true, "").then(issueCertGrant("own1", "g1", "pen1", "app1", "d1", 1)).then(mutantLeaveGrantOnRotateOwner).expect(not(InvTheftRecoverySafety))
  run testNegInv3CatchesRecoveryAlgLockoutTest =
    init.then(mutantLockoutRecoveryAlgFloor).expect(not(InvTheftRecoverySafety) and not(InvAlgFloorAndDnsScope))
  run testNegInv4CatchesCompactedSpineTest = init.then(mutantCompactSpineEntry).expect(not(InvCheckpointAndRevocationSafety))
  run testNegInv4CatchesRevokedKeyResurrectionTest =
    init.then(addDevice("own1", "d2", false, 1, 1)).then(revokeDevice("own1", "d2", 1, 1)).then(mutantResurrectRevokedDevice).expect(not(InvCheckpointAndRevocationSafety))
  run testNegInv4CatchesUncompactedPreCheckpointEntryTest =
    init.then(addDevice("own1", "d2", false, 1, 1)).then(emitCheckpoint("own1", 1)).then(mutantLeaveNonSpinePreCheckpoint).expect(not(InvCheckpointAndRevocationSafety))
  run testNegInv5CatchesRevokedAcmeHijackTest = init.then(mutantAcceptRevokedGrantAcme).expect(not(InvAlgFloorAndDnsScope))
  run testNegInv6aCatchesNonOwnerSetDeviceHostTest =
    init.then(addDevice("own1", "d2", false, 1, 1)).then(mutantNonOwnerSetDeviceHost).expect(not(InvHostRoleAndGrantRevocation))
  run testNegInv6CatchesGrantOnDisabledHostTest =
    initWithGenesis(false, "").then(mutantLeaveGrantOnDisabledHost).expect(not(InvHostRoleAndGrantRevocation))
  run testNegInv6cCatchesRevokedHostStillActiveTest =
    init.then(addDevice("own1", "h1", true, 1, 1)).then(mutantRevokeLeavesHostActive).expect(not(InvHostRoleAndGrantRevocation))
  run testNegInv6dCatchesDisabledHostSharesAcceptedTest =
    init.then(addDevice("own1", "d2", true, 1, 1)).then(setDeviceHost("own1", "d2", false, 1)).then(mutantAcceptHostSharesAfterDisable).expect(not(InvHostRoleAndGrantRevocation))
  run testNegInv6eCatchesGenesisHostMismatchTest =
    initWithGenesis(false, "").then(mutantGenesisWrongInitialHost).expect(not(InvHostRoleAndGrantRevocation))
  run testNegOwnerEkOverwriteRejectedTest =
    initWithGenesis(false, "").then(commitOwnerEk("own1", "ekh1", 1)).then(mutantOverwriteCommittedOwnerEk).expect(not(InvOwnerEkHashLifecycle))
  run testNegNormalOpWhilePendingDeleteTest =
    initWithGenesis(true, "").then(deletePen("own1", 1)).then(mutantNormalOpWhilePendingDelete).expect(not(InvPenDeleteAndSelfRevokeSafety))
  run testNegSelfRevokeOtherDeviceTest =
    initWithGenesis(true, "").then(addDevice("own1", "d2", false, 1, 1)).then(mutantSelfRevokeOtherDevice).expect(not(InvPenDeleteAndSelfRevokeSafety))
  run testNegCancelDeleteWhenNotPendingTest =
    initWithGenesis(true, "").then(mutantCancelDeleteWhenNotPending).expect(not(InvPenDeleteAndSelfRevokeSafety))
  run testNegInv9CatchesGrantSurvivingRotateOwnerTest =
    initWithGenesis(true, "").then(issueCertGrant("own1", "g1", "pen1", "app1", "d1", 1)).then(mutantLeaveGrantOnRotateOwner).expect(not(InvGrantAuthorityUntilRevoked))
  run testNegInv9CatchesStaleEpochGrantAcmeTest =
    initWithGenesis(true, "").then(mutantAcceptStaleEpochGrantAcme).expect(not(InvGrantAuthorityUntilRevoked))
}
