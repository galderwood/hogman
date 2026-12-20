// Hogman V2.0 — Formal Authority, GMK Encryption, Recovery & DNS-Scope Model
//
// Lean formal specification (Gate 5) of Hogman V2.0 Section 4.1 & Section 6:
//   - Linear hash-chained Layer-0 authority log (seq = 1, 2, 3...)
//   - Single pen key (GMK) with per-device wraps, key_commit & mandatory recovery_wrap
//   - Primary Owner, offline 24-word recovery key, Sub-Pen Admins, active/revoked/quarantined devices
//   - Adversarial actors: stolen laptop, equivocating writer, malicious Sub-Pen Admin, downgrade attacker
//   - All 5 mandatory Gate 5 safety invariants + reachability witnesses + unit & negative tests
//
// Verify with:
//   quint typecheck hogman_v2.qnt
//   quint test --backend typescript hogman_v2.qnt
//   quint run hogman_v2.qnt --backend rust --max-samples=20000 --max-steps=30 \
//     --invariants InvLinearChainAndEquivocation InvRecoveryCompleteness \
//     InvTheftRollbackSafety InvCheckpointAndRevocationSafety InvAlgFloorAndDnsScope \
//     InvHostRoleAndGrantRevocation InvOwnerEkHashLifecycle InvPenDeleteAndSelfRevokeSafety

module hogman_v2 {

  // =========================================================================
  // 1. Finite Domain, Constants & Pure Validators
  // =========================================================================

  pure val BOUND_PEN_SLUG: str = "pen1"
  pure val OTHER_PEN_SLUG: str = "pen2"
  pure val VALID_SUBPENS: Set[str] = Set("sub1", "sub2")
  pure val ALL_SUBPENS: Set[str] = Set("", "sub1", "sub2")
  pure val SALTS: Set[int] = Set(10, 20)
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
    "sub1"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "sub2"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "app1"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "web2"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: false },
    "ab"    -> { len: 2, hasDoubleDash: false, hasDot: false, reserved: false },
    "x--y"  -> { len: 4, hasDoubleDash: true,  hasDot: false, reserved: false },
    "a.b"   -> { len: 3, hasDoubleDash: false, hasDot: true,  reserved: false },
    "home"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: true  },
    "admin" -> { len: 5, hasDoubleDash: false, hasDot: false, reserved: true  },
    "_psl"  -> { len: 4, hasDoubleDash: false, hasDot: false, reserved: true  }
  )

  pure def isValidFqdn(shareSlug: str, subPen: str, penSlug: str): bool = {
    val sh = shareSlug.in(SLUG_META.keys()) and { val m = SLUG_META.get(shareSlug); m.len >= 3 and not(m.hasDoubleDash) and not(m.hasDot) and not(m.reserved) }
    val pn = penSlug.in(SLUG_META.keys()) and { val m = SLUG_META.get(penSlug); m.len >= 3 and not(m.hasDoubleDash) and not(m.hasDot) }
    val sp = subPen == "" or (subPen.in(SLUG_META.keys()) and { val m = SLUG_META.get(subPen); m.len >= 1 and not(m.hasDoubleDash) and not(m.hasDot) })
    sh and pn and sp
  }

  pure def maxInt(a: int, b: int): int = if (a >= b) a else b
  pure def isSpineOp(op: str): bool = op == "Genesis" or op == "RotateOwner" or op == "RotateRecoveryKey"
  pure def isGmkRotateOp(op: str): bool = op == "Genesis" or op == "RevokeDevice" or op == "Relink" or op == "RotateOwner" or op == "RotateRecoveryKey"
  pure def calcKeyCommit(oEpoch: int, gEpoch: int, gVal: int): int = oEpoch * 1000000 + gEpoch * 1000 + gVal
  pure def calcScopeCommit(penSlug: str, subPen: str, salt: int): int =
    (if (penSlug == "pen1") 1 else 2) * 1000 + (if (subPen == "sub1") 1 else if (subPen == "sub2") 2 else 9) * 100 + salt
  pure def mapRemoveStr(m: str -> a, k: str): str -> a = m.keys().exclude(Set(k)).mapBy(x => m.get(x))
  pure def mapRemoveSet(m: str -> a, ks: Set[str]): str -> a = m.keys().exclude(ks).mapBy(x => m.get(x))
  pure def removeFromAllSubPens(spMap: str -> Set[str], dev: str): str -> Set[str] =
    spMap.keys().mapBy(sp => spMap.get(sp).exclude(Set(dev)))
  pure def makeDeviceWraps(existing: (int, int, str) -> int, oEpoch: int, gEpoch: int, devs: Set[str], gVal: int): (int, int, str) -> int =
    devs.fold(existing, (acc, d) => acc.put((oEpoch, gEpoch, d), gVal))

  // =========================================================================
  // 2. Types, State Variables & Commit Helpers
  // =========================================================================

  type LogEntry = {
    seq: int, entryHash: int, prevHash: int, ownerEpoch: int, recoveryEpoch: int,
    author: str, coSigner: str, op: str, sigAlg: int, wrapAlg: int,
    floorSigAtWrite: int, floorWrapAtWrite: int,
    gmkEpoch: int, keyCommit: int, hasRecoveryWrap: bool, recoveryWrapEk: str, rollbackToSeq: int,
    targetDev: str, targetIsHost: bool, ownerEkHash: str
  }
  type CertGrant = { grantId: str, penSlug: str, subPen: str, shareSlug: str, hostDev: str, scopeCommit: int }
  type AcmeReceipt = {
    penSlug: str, subPen: str, shareSlug: str, grantId: str, hostDev: str, scopeCommit: int,
    grantWasActive: bool, grantWasRevoked: bool, hostWasActive: bool, hostWasRevoked: bool,
    hostWasInSubPen: bool, popWasValid: bool, penWasFrozen: bool, penWasPendingDelete: bool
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
  type SupersededRec = { seq: int, entryHash: int, supersededDay: int }
  type SnapState = {
    activeDevices: Set[str], hostPubkeys: Set[str], revokedPubkeys: Set[str],
    subPenMembers: str -> Set[str], subPenAdmins: str -> Set[str], subPenCommit: str -> int, subPenSalt: str -> int,
    grants: str -> CertGrant, revokedGrants: Set[str], minSigAlg: int, minWrapAlg: int, ownerEkHash: str,
    activeSeqs: Set[int], hasCheckpoint: bool, checkpoint: CheckpointBlob,
    pendingDelete: bool, pendingDeleteSeq: int, pendingDeleteAtDay: int
  }
  type LogState = {
    headSeq: int, entries: int -> LogEntry, activeSeqs: Set[int], nextHash: int,
    hasCheckpoint: bool, checkpoint: CheckpointBlob,
    snapshots: int -> SnapState, archivedAtDay: int -> int, supersededRetained: Set[SupersededRec]
  }
  type AuthState = {
    ownerEpoch: int, pkOwner: str, ownerEkHash: str,
    retiredOwnerPks: Set[str], lastOwnerRotSeq: int,
    recoveryEpoch: int, pkRecovery: str, ekRecovery: str, retiredRecPks: Set[str], retiredRecEks: Set[str], lastRecRotSeq: int,
    frozen: bool, equivSeq: int, frozenAtHeadSeq: int, activeEquivSeen: bool, minSigAlg: int, minWrapAlg: int,
    pendingDelete: bool, pendingDeleteSeq: int, pendingDeleteAtDay: int
  }
  type CryptoState = {
    gmkEpoch: int, maxGmkEpoch: int, gmkVal: int, keyCommit: int,
    deviceWraps: (int, int, str) -> int, recoveryWraps: (int, int, str) -> int
  }
  type RosterState = {
    activeDevices: Set[str], hostPubkeys: Set[str], revokedPubkeys: Set[str], selfRevokedPubkeys: Set[str], quarantinedPins: str -> str,
    subPenMembers: str -> Set[str], subPenAdmins: str -> Set[str], subPenCommit: str -> int, subPenSalt: str -> int,
    grants: str -> CertGrant, revokedGrants: Set[str], everGrants: Set[str],
    acceptedAcme: Set[AcmeReceipt], acceptedHostShares: Set[HostSharesReceipt]
  }
  type GhostState = {
    genesisInitialIsHost: bool,
    lastOp: str, lastActor: str, lastResult: str, prevFrozen: bool,
    prevPendingDelete: bool, prevPendingDeleteSeq: int,
    prevOwnerEpoch: int, prevOwnerEkHash: str,
    prevRevokedPubkeys: Set[str], prevRevokedGrants: Set[str],
    prevSubPenMembers: str -> Set[str], prevSubPenAdmins: str -> Set[str], prevGrants: str -> CertGrant,
    prevMinSigAlg: int, prevMinWrapAlg: int, allRollbackRevoked: Set[str], retiredEquivIgnoredCount: int
  }

  pure val EMPTY_CP: CheckpointBlob = { seq: 0, entryHash: 0, ownerEpoch: 0, recoveryEpoch: 0, pkRecovery: "", ekRecovery: "", ownerEkHash: "", revokedPubkeys: Set(), revokedGrants: Set() }
  pure val EMPTY_SP_MAP: str -> Set[str] = Map("sub1" -> Set(), "sub2" -> Set())
  pure val ZERO_SP_INT: str -> int = Map("sub1" -> 0, "sub2" -> 0)

  pure def grantIdsForDevices(grants: str -> CertGrant, devs: Set[str]): Set[str] =
    grants.keys().filter(gid => grants.get(gid).hostDev.in(devs))

  pure def isGrantValid(r: RosterState, a: AuthState, gid: str): bool =
    not(a.frozen) and not(a.pendingDelete) and gid.in(r.grants.keys()) and not(gid.in(r.revokedGrants)) and {
      val g = r.grants.get(gid)
      g.hostDev.in(r.hostPubkeys) and g.hostDev.in(r.activeDevices)
        and not(g.hostDev.in(r.revokedPubkeys))
        and DEV_KEY_ALG.get(g.hostDev) >= a.minSigAlg
        and (g.subPen == "" or g.hostDev.in(r.subPenMembers.get(g.subPen)))
    }

  pure def effectiveActiveGrants(r: RosterState, a: AuthState): Set[str] =
    r.grants.keys().filter(gid => isGrantValid(r, a, gid))

  var log: LogState
  var auth: AuthState
  var crypto: CryptoState
  var roster: RosterState
  var clockDay: int
  var ghost: GhostState

  pure def takeSnap(r: RosterState, a: AuthState, activeS: Set[int], hasCp: bool, cp: CheckpointBlob): SnapState = {
    activeDevices: r.activeDevices, hostPubkeys: r.hostPubkeys, revokedPubkeys: r.revokedPubkeys,
    subPenMembers: r.subPenMembers, subPenAdmins: r.subPenAdmins, subPenCommit: r.subPenCommit, subPenSalt: r.subPenSalt,
    grants: r.grants, revokedGrants: r.revokedGrants, minSigAlg: a.minSigAlg, minWrapAlg: a.minWrapAlg,
    ownerEkHash: a.ownerEkHash, activeSeqs: activeS, hasCheckpoint: hasCp, checkpoint: cp,
    pendingDelete: a.pendingDelete, pendingDeleteSeq: a.pendingDeleteSeq, pendingDeleteAtDay: a.pendingDeleteAtDay
  }

  pure def nextGhost(g: GhostState, r: RosterState, a: AuthState, opName: str, actor: str, status: str): GhostState = {
    ...g, lastOp: opName, lastActor: actor, lastResult: status, prevFrozen: a.frozen,
    prevPendingDelete: a.pendingDelete, prevPendingDeleteSeq: a.pendingDeleteSeq,
    prevOwnerEpoch: a.ownerEpoch, prevOwnerEkHash: a.ownerEkHash,
    prevRevokedPubkeys: r.revokedPubkeys, prevRevokedGrants: r.revokedGrants,
    prevSubPenMembers: r.subPenMembers, prevSubPenAdmins: r.subPenAdmins, prevGrants: r.grants,
    prevMinSigAlg: a.minSigAlg, prevMinWrapAlg: a.minWrapAlg
  }

  pure def isSubPenAdminActive(r: RosterState, a: AuthState, actor: str, sp: str): bool =
    sp.in(VALID_SUBPENS) and actor.in(r.subPenAdmins.get(sp))
      and actor.in(r.activeDevices) and DEV_KEY_ALG.get(actor) >= a.minSigAlg

  pure def rotateGmk(c: CryptoState, oEpoch: int, activeDevs: Set[str], ekRec: str): CryptoState = {
    val nge = c.maxGmkEpoch + 1
    val ngv = c.gmkVal + 1
    {
      gmkEpoch: nge, maxGmkEpoch: nge, gmkVal: ngv, keyCommit: calcKeyCommit(oEpoch, nge, ngv),
      deviceWraps: makeDeviceWraps(c.deviceWraps, oEpoch, nge, activeDevs, ngv),
      recoveryWraps: c.recoveryWraps.put((oEpoch, nge, ekRec), ngv)
    }
  }

  action rejectOp(opName: str, actor: str, status: str): bool = all {
    log' = log, auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay,
    ghost' = nextGhost(ghost, roster, auth, opName, actor, status)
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
      hasRecoveryWrap: hasRecWrap, recoveryWrapEk: recWrapEk, rollbackToSeq: 0,
      targetDev: targetDev, targetIsHost: targetIsHost, ownerEkHash: entryOwnerEkHash
    }
    val newActiveSeqs = log.activeSeqs.union(Set(s))
    all {
      log' = {
        ...log, headSeq: s, nextHash: h + 1, entries: log.entries.put(s, entry), activeSeqs: newActiveSeqs,
        snapshots: log.snapshots.put(s, takeSnap(newRoster, newAuth, newActiveSeqs, log.hasCheckpoint, log.checkpoint))
      },
      auth' = newAuth, crypto' = newCrypto, roster' = newRoster, clockDay' = clockDay,
      ghost' = nextGhost(ghost, roster, auth, opName, actor, "ok")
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
      hasRecoveryWrap: true, recoveryWrapEk: "ek_rec1", rollbackToSeq: 0,
      targetDev: "d1", targetIsHost: initialIsHost, ownerEkHash: initOwnerEkHash
    }
    val initAuth: AuthState = {
      ownerEpoch: 1, pkOwner: "own1", ownerEkHash: initOwnerEkHash,
      retiredOwnerPks: Set(), lastOwnerRotSeq: 1,
      recoveryEpoch: 1, pkRecovery: "rec1", ekRecovery: "ek_rec1", retiredRecPks: Set(), retiredRecEks: Set(), lastRecRotSeq: 1,
      frozen: false, equivSeq: 0, frozenAtHeadSeq: 0, activeEquivSeen: false, minSigAlg: 1, minWrapAlg: 1,
      pendingDelete: false, pendingDeleteSeq: 0, pendingDeleteAtDay: 0
    }
    val initRoster: RosterState = {
      activeDevices: Set("d1"),
      hostPubkeys: if (initialIsHost) Set("d1") else Set(),
      revokedPubkeys: Set(), selfRevokedPubkeys: Set(), quarantinedPins: Map(),
      subPenMembers: EMPTY_SP_MAP, subPenAdmins: EMPTY_SP_MAP, subPenCommit: ZERO_SP_INT, subPenSalt: ZERO_SP_INT,
      grants: Map(), revokedGrants: Set(), everGrants: Set(),
      acceptedAcme: Set(), acceptedHostShares: Set()
    }
    all {
      log' = {
        headSeq: 1, entries: Map(1 -> genesis), activeSeqs: Set(1), nextHash: 2,
        hasCheckpoint: false, checkpoint: EMPTY_CP,
        snapshots: Map(1 -> takeSnap(initRoster, initAuth, Set(1), false, EMPTY_CP)),
        archivedAtDay: Map(), supersededRetained: Set()
      },
      auth' = initAuth,
      crypto' = {
        gmkEpoch: 1, maxGmkEpoch: 1, gmkVal: 1, keyCommit: kc,
        deviceWraps: Map((1, 1, "d1") -> 1), recoveryWraps: Map((1, 1, "ek_rec1") -> 1)
      },
      roster' = initRoster, clockDay' = 0,
      ghost' = {
        genesisInitialIsHost: initialIsHost,
        lastOp: "Genesis", lastActor: "own1", lastResult: "ok", prevFrozen: false,
        prevPendingDelete: false, prevPendingDeleteSeq: 0,
        prevOwnerEpoch: 1, prevOwnerEkHash: initOwnerEkHash,
        prevRevokedPubkeys: Set(), prevRevokedGrants: Set(),
        prevSubPenMembers: EMPTY_SP_MAP, prevSubPenAdmins: EMPTY_SP_MAP, prevGrants: Map(),
        prevMinSigAlg: 1, prevMinWrapAlg: 1, allRollbackRevoked: Set(), retiredEquivIgnoredCount: 0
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
          quarantinedPins: devs.fold(roster.quarantinedPins, (acc, d) => acc.put(d, auth.pkRecovery)),
          subPenMembers: devs.fold(roster.subPenMembers, (acc, d) => removeFromAllSubPens(acc, d)),
          subPenAdmins: devs.fold(roster.subPenAdmins, (acc, d) => removeFromAllSubPens(acc, d)) }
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
      log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay,
      roster' = { ...roster, acceptedHostShares: roster.acceptedHostShares.union(Set({
        ownerEpoch: auth.ownerEpoch, seqAtAccept: log.headSeq, hostDev: hostDev,
        hostWasActive: hActive, hostWasInActiveDevs: hostDev.in(roster.activeDevices),
        hostWasRevoked: hostDev.in(roster.revokedPubkeys),
        penWasFrozen: auth.frozen, penWasPendingDelete: auth.pendingDelete
      })) },
      ghost' = nextGhost(ghost, roster, auth, "AcceptHostShares", hostDev, "ok")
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
          quarantinedPins: roster.quarantinedPins.put(oldDev, auth.pkRecovery),
          subPenMembers: removeFromAllSubPens(roster.subPenMembers, oldDev),
          subPenAdmins: removeFromAllSubPens(roster.subPenAdmins, oldDev) }
      )
    } else rejectOp("Relink", actor, "rejected")

  action grantSubPenAdmin(actor: str, subPen: str, dev: str, salt: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and subPen.in(VALID_SUBPENS) and salt.in(SALTS) and dev.in(roster.activeDevices)
    ) {
      val chosenSalt = if (roster.subPenSalt.get(subPen) != 0) roster.subPenSalt.get(subPen) else salt
      commitAppend(
        "GrantSubPenAdmin", actor, "", sigAlg, 0, false, "", auth, crypto,
        { ...roster,
          subPenMembers: roster.subPenMembers.put(subPen, roster.subPenMembers.get(subPen).union(Set(dev))),
          subPenAdmins: roster.subPenAdmins.put(subPen, roster.subPenAdmins.get(subPen).union(Set(dev))),
          subPenCommit: roster.subPenCommit.put(subPen, calcScopeCommit(BOUND_PEN_SLUG, subPen, chosenSalt)),
          subPenSalt: roster.subPenSalt.put(subPen, chosenSalt) }
      )
    } else rejectOp("GrantSubPenAdmin", actor, "rejected")

  action revokeSubPenAdmin(actor: str, subPen: str, targetDev: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and actor == auth.pkOwner and sigAlg >= auth.minSigAlg
      and subPen.in(VALID_SUBPENS) and targetDev.in(roster.subPenAdmins.get(subPen))
    ) commitAppend(
      "RevokeSubPenAdmin", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster, subPenAdmins: roster.subPenAdmins.put(subPen, roster.subPenAdmins.get(subPen).exclude(Set(targetDev))) }
    ) else rejectOp("RevokeSubPenAdmin", actor, "rejected")

  action subPenAddMember(actor: str, subPen: str, targetDev: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and sigAlg >= auth.minSigAlg and subPen.in(VALID_SUBPENS)
      and targetDev.in(roster.activeDevices)
      and (actor == auth.pkOwner or isSubPenAdminActive(roster, auth, actor, subPen))
    ) commitAppend(
      "SubPenAddMember", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster, subPenMembers: roster.subPenMembers.put(subPen, roster.subPenMembers.get(subPen).union(Set(targetDev))) }
    ) else rejectOp("SubPenAddMember", actor, "rejected")

  action subPenRemoveMember(actor: str, subPen: str, targetDev: str, sigAlg: int): bool =
    if (
      not(auth.frozen) and not(auth.pendingDelete) and sigAlg >= auth.minSigAlg and subPen.in(VALID_SUBPENS)
      and targetDev.in(roster.subPenMembers.get(subPen))
      and not(targetDev.in(roster.subPenAdmins.get(subPen)))
      and (actor == auth.pkOwner or isSubPenAdminActive(roster, auth, actor, subPen))
    ) commitAppend(
      "SubPenRemoveMember", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster,
        subPenMembers: roster.subPenMembers.put(subPen, roster.subPenMembers.get(subPen).exclude(Set(targetDev))) }
    ) else rejectOp("SubPenRemoveMember", actor, "rejected")

  action issueCertGrant(
    actor: str, grantId: str, penSlug: str, subPen: str,
    shareSlug: str, hostDev: str, presentedCommit: int, sigAlg: int
  ): bool = {
    val scopeOk =
      if (subPen == "") actor == auth.pkOwner and presentedCommit == 0
      else (
        subPen.in(VALID_SUBPENS) and roster.subPenCommit.get(subPen) != 0
        and presentedCommit == roster.subPenCommit.get(subPen)
        and (actor == auth.pkOwner or isSubPenAdminActive(roster, auth, actor, subPen))
      )
    if (
      not(auth.frozen) and not(auth.pendingDelete) and sigAlg >= auth.minSigAlg
      and grantId.in(GRANT_IDS) and not(grantId.in(roster.everGrants))
      and hostDev.in(roster.hostPubkeys) and DEV_KEY_ALG.get(hostDev) >= auth.minSigAlg
      and penSlug == BOUND_PEN_SLUG and isValidFqdn(shareSlug, subPen, penSlug) and scopeOk
    ) commitAppend(
      "IssueCertGrant", actor, "", sigAlg, 0, false, "", auth, crypto,
      { ...roster,
        grants: roster.grants.put(grantId, { grantId: grantId, penSlug: penSlug, subPen: subPen, shareSlug: shareSlug, hostDev: hostDev, scopeCommit: presentedCommit }),
        everGrants: roster.everGrants.union(Set(grantId)) }
    ) else rejectOp("IssueCertGrant", actor, "rejected")
  }

  action revokeGrant(actor: str, grantId: str, sigAlg: int): bool =
    if (not(auth.frozen) and not(auth.pendingDelete) and sigAlg >= auth.minSigAlg and grantId.in(roster.grants.keys())) {
      val g = roster.grants.get(grantId)
      if (actor == auth.pkOwner or (g.subPen != "" and isSubPenAdminActive(roster, auth, actor, g.subPen)))
        commitAppend(
          "RevokeGrant", actor, "", sigAlg, 0, false, "", auth, crypto,
          { ...roster, grants: mapRemoveStr(roster.grants, grantId), revokedGrants: roster.revokedGrants.union(Set(grantId)) }
        )
      else rejectOp("RevokeGrant", actor, "rejected")
    } else rejectOp("RevokeGrant", actor, "rejected")

  action ns1ValidateAcme(
    reqPenSlug: str, reqSubPen: str, reqShareSlug: str,
    reqGrantId: str, reqHostDev: str, reqPopValid: bool, reqSalt: int
  ): bool = {
    val gActive = reqGrantId.in(roster.grants.keys())
    val gRevoked = reqGrantId.in(roster.revokedGrants)
    val hRevoked = reqHostDev.in(roster.revokedPubkeys)
    val hActive = reqHostDev.in(roster.hostPubkeys) and reqHostDev.in(roster.activeDevices)
      and not(hRevoked) and DEV_KEY_ALG.get(reqHostDev) >= auth.minSigAlg
    val hInSubPen = reqSubPen == "" or (reqSubPen.in(VALID_SUBPENS) and reqHostDev.in(roster.subPenMembers.get(reqSubPen)))
    if (
      not(auth.frozen) and not(auth.pendingDelete) and reqPopValid and reqPenSlug == BOUND_PEN_SLUG
      and isValidFqdn(reqShareSlug, reqSubPen, reqPenSlug)
      and isGrantValid(roster, auth, reqGrantId) and hActive and hInSubPen
      and {
        val g = roster.grants.get(reqGrantId)
        val scopeMatch =
          if (reqSubPen == "") g.scopeCommit == 0
          else (reqSubPen.in(VALID_SUBPENS) and roster.subPenCommit.get(reqSubPen) != 0
                and calcScopeCommit(reqPenSlug, reqSubPen, reqSalt) == g.scopeCommit
                and g.scopeCommit == roster.subPenCommit.get(reqSubPen))
        g.penSlug == reqPenSlug and g.subPen == reqSubPen
          and g.shareSlug == reqShareSlug and g.hostDev == reqHostDev and scopeMatch
      }
    ) all {
      log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay,
      roster' = { ...roster, acceptedAcme: roster.acceptedAcme.union(Set({
        penSlug: reqPenSlug, subPen: reqSubPen, shareSlug: reqShareSlug, grantId: reqGrantId,
        hostDev: reqHostDev, scopeCommit: roster.grants.get(reqGrantId).scopeCommit,
        grantWasActive: gActive, grantWasRevoked: gRevoked,
        hostWasActive: hActive, hostWasRevoked: hRevoked,
        hostWasInSubPen: hInSubPen, popWasValid: reqPopValid,
        penWasFrozen: auth.frozen, penWasPendingDelete: auth.pendingDelete
      })) },
      ghost' = nextGhost(ghost, roster, auth, "Ns1ValidateAcme", reqHostDev, "ok")
    } else rejectOp("Ns1ValidateAcme", reqHostDev, "rejected")
  }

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
        hasRecoveryWrap: false, recoveryWrapEk: "", rollbackToSeq: 0,
        targetDev: "", targetIsHost: false, ownerEkHash: ""
      }
      val cp: CheckpointBlob = {
        seq: s, entryHash: h, ownerEpoch: auth.ownerEpoch, recoveryEpoch: auth.recoveryEpoch,
        pkRecovery: auth.pkRecovery, ekRecovery: auth.ekRecovery, ownerEkHash: auth.ownerEkHash,
        revokedPubkeys: roster.revokedPubkeys, revokedGrants: roster.revokedGrants
      }
      val compacted = log.activeSeqs.filter(k => not(isSpineOp(log.entries.get(k).op)))
      val newActiveSeqs = log.activeSeqs.exclude(compacted).union(Set(s))
      all {
        log' = {
          ...log, headSeq: s, nextHash: h + 1, entries: log.entries.put(s, entry),
          activeSeqs: newActiveSeqs, hasCheckpoint: true, checkpoint: cp,
          archivedAtDay: compacted.fold(log.archivedAtDay, (acc, k) => acc.put(k, clockDay)),
          snapshots: log.snapshots.put(s, takeSnap(roster, auth, newActiveSeqs, true, cp))
        },
        auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay,
        ghost' = nextGhost(ghost, roster, auth, "EmitCheckpoint", actor, "ok")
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

  action equivocate(actor: str, targetEpoch: int, targetSeq: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and actor == auth.pkOwner and targetEpoch == auth.ownerEpoch
      and targetSeq > auth.lastOwnerRotSeq and targetSeq <= log.headSeq
      and log.entries.get(targetSeq).ownerEpoch == auth.ownerEpoch and sigAlg >= auth.minSigAlg
    ) all {
      log' = log, crypto' = crypto, roster' = roster, clockDay' = clockDay,
      auth' = { ...auth, frozen: true, equivSeq: targetSeq, frozenAtHeadSeq: log.headSeq, activeEquivSeen: true },
      ghost' = nextGhost(ghost, roster, auth, "Equivocate", actor, "ok")
    } else if (actor.in(auth.retiredOwnerPks) and targetEpoch < auth.ownerEpoch) all {
      log' = log, auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay,
      ghost' = { ...nextGhost(ghost, roster, auth, "EquivocateRetired", actor, "ignored"),
                 retiredEquivIgnoredCount: ghost.retiredEquivIgnoredCount + 1 }
    } else rejectOp("Equivocate", actor, "rejected")

  action rotateOwnerWithEk(
    signer: str, newOwnerPk: str, rbSeq: int, newlyRevoked: Set[str], newOwnerEkHash: str, sigAlg: int, wrapAlg: int
  ): bool = {
    val retainedOk = rbSeq.in(log.snapshots.keys()) and {
      val s = log.snapshots.get(rbSeq)
      val baseRetained = rbSeq.in(log.activeSeqs)
        or (rbSeq.in(log.archivedAtDay.keys()) and clockDay - log.archivedAtDay.get(rbSeq) <= 30)
      // Reconstructibility guard: never resurrect an already-GC'd Checkpoint or compacted log entry
      val depsRetained = s.activeSeqs.subseteq(log.snapshots.keys())
        and (not(s.hasCheckpoint) or s.checkpoint.seq.in(log.snapshots.keys()))
      baseRetained and depsRetained
    }
    // On equivocation, RotateOwner may roll back before equivSeq (discarding thief entry)
    // or anchor directly at equivSeq via prev_hash pinning (preserving finalized Checkpoint / RotateRecoveryKey)
    val equivRollbackOk = if (auth.frozen) rbSeq <= auth.equivSeq else true
    val targetNotPendingDelete = rbSeq.in(log.snapshots.keys()) and not(log.snapshots.get(rbSeq).pendingDelete)
    if (
      signer == auth.pkRecovery and sigAlg >= auth.minSigAlg and wrapAlg >= auth.minWrapAlg
      and newOwnerPk.in(OWNER_PKS) and newOwnerPk != auth.pkOwner and not(newOwnerPk.in(auth.retiredOwnerPks))
      and OWNER_KEY_ALG.get(newOwnerPk) >= auth.minSigAlg
      and newOwnerEkHash.in(OWNER_EK_HASHES)
      and rbSeq >= auth.lastOwnerRotSeq and rbSeq >= auth.lastRecRotSeq and rbSeq <= log.headSeq
      and retainedOk and equivRollbackOk and targetNotPendingDelete and newlyRevoked.subseteq(DEVICES)
    ) {
      val snap = log.snapshots.get(rbSeq)
      val newSeq = rbSeq + 1
      val h = log.nextHash
      val newEpoch = auth.ownerEpoch + 1
      val restoredActive = snap.activeDevices.exclude(newlyRevoked)
      val newCrypto = rotateGmk(crypto, newEpoch, restoredActive, auth.ekRecovery)
      val unquarantined = roster.quarantinedPins.keys().exclude(restoredActive).mapBy(d => roster.quarantinedPins.get(d))
      val newRoster: RosterState = {
        activeDevices: restoredActive, hostPubkeys: snap.hostPubkeys.exclude(newlyRevoked),
        revokedPubkeys: snap.revokedPubkeys.union(newlyRevoked),
        selfRevokedPubkeys: Set(),
        quarantinedPins: newlyRevoked.fold(unquarantined, (acc, d) => acc.put(d, auth.pkRecovery)),
        subPenMembers: newlyRevoked.fold(snap.subPenMembers, (acc, d) => removeFromAllSubPens(acc, d)),
        subPenAdmins: newlyRevoked.fold(snap.subPenAdmins, (acc, d) => removeFromAllSubPens(acc, d)),
        subPenCommit: snap.subPenCommit, subPenSalt: snap.subPenSalt,
        grants: snap.grants,
        revokedGrants: snap.revokedGrants,
        everGrants: roster.everGrants, acceptedAcme: roster.acceptedAcme,
        acceptedHostShares: roster.acceptedHostShares
      }
      val newAuth: AuthState = {
        ...auth, ownerEpoch: newEpoch, pkOwner: newOwnerPk, ownerEkHash: newOwnerEkHash,
        retiredOwnerPks: auth.retiredOwnerPks.union(Set(auth.pkOwner)), lastOwnerRotSeq: newSeq,
        frozen: false, equivSeq: 0, frozenAtHeadSeq: 0, activeEquivSeen: false,
        pendingDelete: false, pendingDeleteSeq: 0, pendingDeleteAtDay: 0,
        minSigAlg: maxInt(snap.minSigAlg, auth.minSigAlg), minWrapAlg: maxInt(snap.minWrapAlg, auth.minWrapAlg)
      }
      val entry: LogEntry = {
        seq: newSeq, entryHash: h, prevHash: log.entries.get(rbSeq).entryHash,
        ownerEpoch: newEpoch, recoveryEpoch: auth.recoveryEpoch,
        author: signer, coSigner: "", op: "RotateOwner", sigAlg: sigAlg, wrapAlg: wrapAlg,
        floorSigAtWrite: auth.minSigAlg, floorWrapAtWrite: auth.minWrapAlg,
        gmkEpoch: newCrypto.gmkEpoch, keyCommit: newCrypto.keyCommit,
        hasRecoveryWrap: true, recoveryWrapEk: auth.ekRecovery, rollbackToSeq: rbSeq,
        targetDev: "", targetIsHost: false, ownerEkHash: newOwnerEkHash
      }
      val newActiveSeqs = snap.activeSeqs.union(Set(newSeq))
      val newSuperseded = log.entries.keys().filter(k => k > rbSeq).fold(
        log.supersededRetained,
        (acc, k) => acc.union(Set({ seq: k, entryHash: log.entries.get(k).entryHash, supersededDay: clockDay }))
      )
      all {
        log' = {
          headSeq: newSeq, entries: 1.to(rbSeq).mapBy(k => log.entries.get(k)).put(newSeq, entry),
          activeSeqs: newActiveSeqs, nextHash: h + 1, hasCheckpoint: snap.hasCheckpoint, checkpoint: snap.checkpoint,
          archivedAtDay: log.archivedAtDay.keys().filter(k => k <= rbSeq and not(k.in(newActiveSeqs))).mapBy(k => log.archivedAtDay.get(k)),
          snapshots: log.snapshots.keys().filter(k => k <= rbSeq).mapBy(k => log.snapshots.get(k))
            .put(newSeq, takeSnap(newRoster, newAuth, newActiveSeqs, snap.hasCheckpoint, snap.checkpoint)),
          supersededRetained: newSuperseded
        },
        auth' = newAuth, crypto' = newCrypto, roster' = newRoster, clockDay' = clockDay,
        ghost' = { ...nextGhost(ghost, roster, auth, "RotateOwner", signer, "ok"),
                   allRollbackRevoked: ghost.allRollbackRevoked.union(newlyRevoked) }
      }
    } else rejectOp("RotateOwner", signer, "rejected")
  }

  action rotateOwner(
    signer: str, newOwnerPk: str, rbSeq: int, newlyRevoked: Set[str], sigAlg: int, wrapAlg: int
  ): bool =
    rotateOwnerWithEk(signer, newOwnerPk, rbSeq, newlyRevoked, "", sigAlg, wrapAlg)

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
      { ...auth, pendingDelete: true, pendingDeleteSeq: log.headSeq + 1, pendingDeleteAtDay: clockDay },
      crypto, roster
    ) else rejectOp("DeletePen", actor, "rejected")

  action cancelDelete(actor: str, targetDeleteSeq: int, sigAlg: int): bool =
    if (
      not(auth.frozen) and auth.pendingDelete
      and targetDeleteSeq == auth.pendingDeleteSeq
      and clockDay - auth.pendingDeleteAtDay <= 3
      and sigAlg >= auth.minSigAlg
      and ((actor == auth.pkOwner and OWNER_KEY_ALG.get(auth.pkOwner) >= auth.minSigAlg)
           or (actor == auth.pkRecovery and REC_KEY_ALG.get(auth.pkRecovery) >= auth.minSigAlg))
    ) commitAppend(
      "CancelDelete", actor, "", sigAlg, 0, false, "",
      { ...auth, pendingDelete: false, pendingDeleteSeq: 0, pendingDeleteAtDay: 0 },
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
        quarantinedPins: roster.quarantinedPins.put(dev, auth.pkRecovery),
        subPenMembers: removeFromAllSubPens(roster.subPenMembers, dev),
        subPenAdmins: removeFromAllSubPens(roster.subPenAdmins, dev) }
    ) else rejectOp("SelfRevokeDevice", actor, "rejected")

  action advanceDay(delta: int): bool = all {
    delta > 0, log' = log, auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay + delta,
    ghost' = nextGhost(ghost, roster, auth, "AdvanceDay", "clock", "ok")
  }

  action gcExpiredArchive: bool = {
    val expired = log.archivedAtDay.keys().filter(k => not(k.in(log.activeSeqs)) and clockDay - log.archivedAtDay.get(k) > 30)
    all {
      log' = {
        ...log,
        archivedAtDay: log.archivedAtDay.keys().exclude(expired).mapBy(k => log.archivedAtDay.get(k)),
        snapshots: log.snapshots.keys().exclude(expired).mapBy(k => log.snapshots.get(k)),
        supersededRetained: log.supersededRetained.filter(r => clockDay - r.supersededDay <= 30)
      },
      auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay,
      ghost' = nextGhost(ghost, roster, auth, "GcExpiredArchive", "registry", "ok")
    }
  }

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
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet sp = VALID_SUBPENS.oneOf(); nondet d = DEVICES.oneOf(); nondet s = SALTS.oneOf(); grantSubPenAdmin(a, sp, d, s, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet sp = VALID_SUBPENS.oneOf(); nondet d = DEVICES.oneOf(); revokeSubPenAdmin(a, sp, d, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet sp = VALID_SUBPENS.oneOf(); nondet d = DEVICES.oneOf(); subPenAddMember(a, sp, d, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet sp = VALID_SUBPENS.oneOf(); nondet d = DEVICES.oneOf(); subPenRemoveMember(a, sp, d, auth.minSigAlg) },
    any {
      if (roster.hostPubkeys != Set()) {
        nondet gid = GRANT_IDS.oneOf(); nondet sp = ALL_SUBPENS.oneOf(); nondet sh = Set("app1", "web2").oneOf()
        val eligibleHosts = if (sp == "") roster.hostPubkeys else roster.hostPubkeys.intersect(roster.subPenMembers.get(sp))
        if (eligibleHosts != Set()) {
          nondet hDev = eligibleHosts.oneOf()
          val commit = if (sp == "") 0 else roster.subPenCommit.get(sp)
          val actors = if (sp == "") Set(auth.pkOwner) else Set(auth.pkOwner).union(roster.subPenAdmins.get(sp))
          nondet a = actors.oneOf()
          issueCertGrant(a, gid, BOUND_PEN_SLUG, sp, sh, hDev, commit, auth.minSigAlg)
        } else rejectOp("IssueCertGrant", auth.pkOwner, "rejected")
      } else rejectOp("IssueCertGrant", auth.pkOwner, "rejected"),
      { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet gid = GRANT_IDS.oneOf(); nondet sp = ALL_SUBPENS.oneOf(); nondet sh = SHARE_SLUGS.oneOf(); nondet pen = PEN_SLUGS.oneOf(); nondet hDev = Set("h1", "h2", "d1").oneOf(); nondet c = Set(0, calcScopeCommit(BOUND_PEN_SLUG, "sub1", 10), calcScopeCommit(OTHER_PEN_SLUG, "sub1", 10)).oneOf(); issueCertGrant(a, gid, pen, sp, sh, hDev, c, auth.minSigAlg) }
    },
    { nondet a = Set(auth.pkOwner, "d2", "d3").oneOf(); nondet gid = GRANT_IDS.oneOf(); revokeGrant(a, gid, auth.minSigAlg) },
    any {
      if (roster.grants.keys() != Set()) {
        nondet gid = roster.grants.keys().oneOf()
        val g = roster.grants.get(gid)
        val salt = if (g.subPen == "") 0 else roster.subPenSalt.get(g.subPen)
        ns1ValidateAcme(g.penSlug, g.subPen, g.shareSlug, gid, g.hostDev, true, salt)
      } else rejectOp("Ns1ValidateAcme", "none", "rejected"),
      { nondet pen = PEN_SLUGS.oneOf(); nondet sp = ALL_SUBPENS.oneOf(); nondet sh = SHARE_SLUGS.oneOf(); nondet gid = GRANT_IDS.oneOf(); nondet hDev = Set("h1", "h2", "d1").oneOf(); nondet pop = Set(true, false).oneOf(); nondet salt = SALTS.oneOf(); ns1ValidateAcme(pen, sp, sh, gid, hDev, pop, salt) }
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
    { nondet s = Set(auth.pkRecovery, auth.pkOwner, "rec_weak").oneOf(); nondet no = OWNER_PKS.oneOf(); nondet rb = 1.to(log.headSeq).oneOf(); nondet rd = Set(Set(), Set("d1"), Set("d2"), Set("h1")).oneOf(); nondet ekh = OWNER_EK_HASHES.oneOf(); nondet sa = Set(auth.minSigAlg, 1).oneOf(); nondet wa = Set(auth.minWrapAlg, 1).oneOf(); rotateOwnerWithEk(s, no, rb, rd, ekh, sa, wa) },
    { nondet sr = Set(auth.pkRecovery, auth.pkOwner).oneOf(); nondet np = REC_PKS.oneOf(); nondet ne = REC_EKS.oneOf(); rotateRecoveryKey(auth.pkOwner, sr, np, ne, auth.minSigAlg, auth.minWrapAlg) },
    { nondet a = Set(auth.pkOwner, "d2", "own_weak").oneOf(); deletePen(a, auth.minSigAlg) },
    { nondet a = Set(auth.pkOwner, "d2").oneOf(); nondet ds = Set(auth.pendingDeleteSeq, 1).oneOf(); cancelDeleteByOwner(a, ds, auth.minSigAlg) },
    { nondet a = Set(auth.pkRecovery, "d2").oneOf(); nondet ds = Set(auth.pendingDeleteSeq, 1).oneOf(); cancelDeleteByRecovery(a, ds, auth.minSigAlg) },
    { nondet a = Set("d1", "d2", "h1", auth.pkOwner, auth.pkRecovery).oneOf(); nondet d = DEVICES.oneOf(); selfRevokeDevice(a, d, auth.minSigAlg) },
    { nondet d = Set(1, 3, 10, 31).oneOf(); advanceDay(d) },
    gcExpiredArchive
  }

  // =========================================================================
  // 6. Mandatory Safety Invariants (Gate 5 + v0.2.2 Host Role & Grant Revocation)
  // =========================================================================

  // Invariant 1: Strict linear seq = prev + 1 hash chain; active-epoch equivocation freezes pen
  // until RotateOwner; retired-epoch forks are ignored and never change freeze state.
  val InvLinearChainAndEquivocation: bool = {
    val seqs = 1.to(log.headSeq)
    log.headSeq >= 1 and log.entries.keys() == seqs and log.activeSeqs.subseteq(seqs)
    and log.entries.get(1).op == "Genesis" and log.entries.get(1).prevHash == 0
    and seqs.forall(s => {
      val e = log.entries.get(s)
      e.seq == s and (s == 1 or (
        e.prevHash == log.entries.get(s - 1).entryHash
        and e.ownerEpoch >= log.entries.get(s - 1).ownerEpoch
        and e.recoveryEpoch >= log.entries.get(s - 1).recoveryEpoch
      ))
    })
    and seqs.forall(s1 => seqs.forall(s2 => s1 == s2 or log.entries.get(s1).entryHash != log.entries.get(s2).entryHash))
    and auth.frozen == auth.activeEquivSeen
    and (not(auth.frozen) or (log.headSeq == auth.frozenAtHeadSeq and auth.equivSeq > auth.lastOwnerRotSeq))
    and (ghost.lastOp != "EquivocateRetired" or auth.frozen == ghost.prevFrozen)
  }

  // Invariant 2: Mandatory recovery_wrap restores GMK; co-signed RotateRecoveryKey rotates GMK,
  // re-wraps to new ek_recovery (never old), and is never compacted away.
  val InvRecoveryCompleteness: bool = {
    val rk = (auth.ownerEpoch, crypto.gmkEpoch, auth.ekRecovery)
    rk.in(crypto.recoveryWraps.keys()) and crypto.recoveryWraps.get(rk) == crypto.gmkVal
    and crypto.keyCommit == calcKeyCommit(auth.ownerEpoch, crypto.gmkEpoch, crypto.gmkVal)
    and auth.retiredRecEks.forall(ek => not((auth.ownerEpoch, crypto.gmkEpoch, ek).in(crypto.recoveryWraps.keys())))
    and roster.activeDevices.forall(d =>
      (auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())
      and crypto.deviceWraps.get((auth.ownerEpoch, crypto.gmkEpoch, d)) == crypto.gmkVal
    )
    and roster.revokedPubkeys.exclude(roster.selfRevokedPubkeys).forall(d => not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())))
    and 1.to(log.headSeq).forall(s => {
      val e = log.entries.get(s)
      (not(isGmkRotateOp(e.op)) or (e.hasRecoveryWrap and e.recoveryWrapEk != ""))
      and (e.op != "RotateRecoveryKey" or (
        e.coSigner != "" and e.author != e.coSigner and s > 1
        and e.gmkEpoch > log.entries.get(s - 1).gmkEpoch and e.hasRecoveryWrap and s.in(log.activeSeqs)
      ))
    })
  }

  // Invariant 3: RotateOwner discards old-epoch entries > rollback_to_seq (including thief Checkpoints),
  // atomically revokes stolen device keys, rotates GMK, and 30-day retention preserves rollback history.
  val InvTheftRollbackSafety: bool =
    1.to(log.headSeq).forall(s => {
      val e = log.entries.get(s)
      e.op != "RotateOwner" or (
        s == e.rollbackToSeq + 1 and e.prevHash == log.entries.get(e.rollbackToSeq).entryHash
        and e.gmkEpoch > log.entries.get(e.rollbackToSeq).gmkEpoch and e.hasRecoveryWrap and s.in(log.activeSeqs)
        and s.to(log.headSeq).forall(k => log.entries.get(k).ownerEpoch >= e.ownerEpoch)
      )
    })
    and not(auth.pkOwner.in(auth.retiredOwnerPks))
    and ghost.allRollbackRevoked.forall(d =>
      d.in(roster.revokedPubkeys) and not(d.in(roster.activeDevices)) and not(d.in(roster.hostPubkeys))
      and not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys()))
    )
    and log.activeSeqs.subseteq(log.snapshots.keys())
    and log.archivedAtDay.keys().forall(k => (clockDay - log.archivedAtDay.get(k) > 30) or k.in(log.snapshots.keys()))
    and (not(log.hasCheckpoint) or (
      log.checkpoint.seq <= log.headSeq and log.checkpoint.ownerEpoch <= auth.ownerEpoch
      and log.checkpoint.seq.in(log.snapshots.keys())
      and log.checkpoint.entryHash == log.entries.get(log.checkpoint.seq).entryHash
    ))

  // Invariant 4: Out-of-line Checkpoints preserve monotonic revoked_pubkeys + revoked_grants + active
  // recovery params; compaction never prunes Genesis/RotateOwner/RotateRecoveryKey; no key resurrection
  // outside RotateOwner rollback; Sub-Pen Admins cannot kick other Sub-Pen Admins.
  val InvCheckpointAndRevocationSafety: bool =
    1.to(log.headSeq).forall(s => not(isSpineOp(log.entries.get(s).op)) or s.in(log.activeSeqs))
    and (not(log.hasCheckpoint) or (
      log.checkpoint.revokedPubkeys.subseteq(roster.revokedPubkeys)
      and log.checkpoint.revokedGrants.subseteq(roster.revokedGrants)
      and log.checkpoint.recoveryEpoch <= auth.recoveryEpoch
      and (log.checkpoint.recoveryEpoch != auth.recoveryEpoch
           or (log.checkpoint.pkRecovery == auth.pkRecovery and log.checkpoint.ekRecovery == auth.ekRecovery))
    ))
    and (ghost.lastOp == "RotateOwner" or (
      ghost.prevRevokedPubkeys.subseteq(roster.revokedPubkeys) and ghost.prevRevokedGrants.subseteq(roster.revokedGrants)
    ))
    and roster.activeDevices.intersect(roster.revokedPubkeys) == Set()
    and roster.hostPubkeys.subseteq(roster.activeDevices)
    and roster.grants.keys().intersect(roster.revokedGrants) == Set()
    and VALID_SUBPENS.forall(sp =>
      roster.subPenAdmins.get(sp).subseteq(roster.subPenMembers.get(sp))
      and roster.subPenMembers.get(sp).subseteq(roster.activeDevices)
    )
    and (ghost.lastActor == auth.pkOwner or ghost.lastOp == "RotateOwner" or ghost.lastOp == "Genesis"
         or (ghost.lastOp == "SelfRevokeDevice" and VALID_SUBPENS.forall(sp =>
              roster.subPenAdmins.get(sp) == ghost.prevSubPenAdmins.get(sp).exclude(Set(ghost.lastActor))))
         or ghost.prevSubPenAdmins == roster.subPenAdmins)

  // Invariant 5: Monotonic min_sig_alg / min_wrap_alg + per-key key_alg prevent downgrade;
  // salted Layer-0 dns_scope_commit + RevokeGrant + strict --free grammar prevent ACME hijacks.
  val InvAlgFloorAndDnsScope: bool =
    auth.minSigAlg >= ghost.prevMinSigAlg and auth.minWrapAlg >= ghost.prevMinWrapAlg
    and OWNER_KEY_ALG.get(auth.pkOwner) >= auth.minSigAlg
    and REC_KEY_ALG.get(auth.pkRecovery) >= auth.minSigAlg and REC_WRAP_ALG.get(auth.ekRecovery) >= auth.minWrapAlg
    and 1.to(log.headSeq).forall(s => {
      val e = log.entries.get(s)
      e.sigAlg >= e.floorSigAtWrite and (e.wrapAlg == 0 or e.wrapAlg >= e.floorWrapAtWrite)
    })
    and roster.grants.keys().forall(gid => {
      val g = roster.grants.get(gid)
      g.penSlug == BOUND_PEN_SLUG and isValidFqdn(g.shareSlug, g.subPen, g.penSlug) and not(gid.in(roster.revokedGrants))
      and (g.subPen == "" or (g.scopeCommit != 0 and g.scopeCommit == roster.subPenCommit.get(g.subPen)))
    })
    and effectiveActiveGrants(roster, auth).forall(gid => {
      val g = roster.grants.get(gid)
      g.hostDev.in(roster.hostPubkeys) and (g.subPen == "" or g.hostDev.in(roster.subPenMembers.get(g.subPen)))
    })
    and roster.acceptedAcme.forall(r =>
      r.penSlug == BOUND_PEN_SLUG and isValidFqdn(r.shareSlug, r.subPen, r.penSlug)
      and r.grantWasActive and not(r.grantWasRevoked) and r.hostWasActive and not(r.hostWasRevoked)
      and r.popWasValid and not(r.penWasFrozen)
      and (r.subPen == "" or (r.scopeCommit != 0 and r.hostWasInSubPen))
    )

  // Invariant 6 (v0.2.2 #4665 & #4680): Host-role transitions, atomic grant revocation on
  // SetDeviceHost(false), effective-grant validity (legacy replay compatible), SignedHostShares
  // acceptance gating, Genesis --server fidelity, Sub-Pen non-escalation, and RevokeDevice eviction.
  val InvHostRoleAndGrantRevocation: bool =
    // (a) Only current-epoch owner appends SetDeviceHost (and CommitOwnerEk), with no GMK rotation.
    1.to(log.headSeq).forall(s => {
      val e = log.entries.get(s)
      (e.op != "SetDeviceHost" or (e.wrapAlg == 0 and e.coSigner == ""
        and (e.ownerEpoch != auth.ownerEpoch or e.author == auth.pkOwner)))
      and (e.op != "CommitOwnerEk" or (e.wrapAlg == 0 and e.coSigner == ""
        and (e.ownerEpoch != auth.ownerEpoch or e.author == auth.pkOwner)))
    })
    and (ghost.lastOp != "SetDeviceHost" or ghost.lastResult != "ok" or ghost.lastActor == auth.pkOwner)
    // (b) !is_host(d) => no valid CertGrant(d) (Root-Pen or Sub-Pen), AND active non-host devices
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
      and (g.subPen == "" or g.hostDev.in(roster.subPenMembers.get(g.subPen)))
    })
    // (c) RevokeDevice(d) => !is_host(d), and no revoked key appears in activeDevices,
    //     active hosts, current-epoch wraps, or effective active CertGrants (#4680).
    and roster.revokedPubkeys.forall(d =>
      not(d.in(roster.activeDevices)) and not(d.in(roster.hostPubkeys))
      and (d.in(roster.selfRevokedPubkeys) or not((auth.ownerEpoch, crypto.gmkEpoch, d).in(crypto.deviceWraps.keys())))
      and effectiveActiveGrants(roster, auth).forall(gid => roster.grants.get(gid).hostDev != d)
    )
    // (d) Disabled device's SignedHostShares never accepted at/after disable position (checked
    //     independently against canonical log history and snapshots, not only self-reported flags).
    and roster.acceptedHostShares.forall(r =>
      r.hostWasActive and r.hostWasInActiveDevs and not(r.hostWasRevoked) and not(r.penWasFrozen)
      and (r.ownerEpoch != auth.ownerEpoch or (
        r.seqAtAccept <= log.headSeq
        and (not(r.seqAtAccept.in(log.snapshots.keys())) or r.hostDev.in(log.snapshots.get(r.seqAtAccept).hostPubkeys))
        and 1.to(r.seqAtAccept).exists(s => {
          val e = log.entries.get(s)
          e.targetDev == r.hostDev and e.targetIsHost
        })
        and 1.to(r.seqAtAccept).forall(s => {
          val e = log.entries.get(s)
          not(e.op == "SetDeviceHost" and e.targetDev == r.hostDev and not(e.targetIsHost)
              and not(s.to(r.seqAtAccept).exists(k => {
                val ek = log.entries.get(k)
                k > s and ek.op == "SetDeviceHost" and ek.targetDev == r.hostDev and ek.targetIsHost
              })))
        })
      ))
    )
    // (e) Founding device is_host equals immutable ghost genesisInitialIsHost recorded at init.
    and (
      log.entries.get(1).targetDev == "d1"
      and log.entries.get(1).targetIsHost == ghost.genesisInitialIsHost
      and "d1".in(log.snapshots.get(1).hostPubkeys) == ghost.genesisInitialIsHost
      and (log.headSeq != 1 or "d1".in(roster.hostPubkeys) == ghost.genesisInitialIsHost)
    )
    // (f) Enabling host role never grants Sub-Pen membership, Sub-Pen admin, or CertGrants.
    and (ghost.lastOp != "SetDeviceHost" or ghost.lastResult != "ok"
         or not(log.entries.get(log.headSeq).targetIsHost)
         or (roster.subPenMembers == ghost.prevSubPenMembers
             and roster.subPenAdmins == ghost.prevSubPenAdmins
             and roster.grants == ghost.prevGrants))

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
      val e = log.entries.get(s)
      e.op != "CommitOwnerEk" or (
        e.ownerEkHash != "" and e.wrapAlg == 0 and e.coSigner == ""
        and 1.to(log.headSeq).forall(k =>
          k == s or log.entries.get(k).ownerEpoch != e.ownerEpoch or (
            log.entries.get(k).op != "CommitOwnerEk"
            and (not(log.entries.get(k).op == "Genesis" or log.entries.get(k).op == "RotateOwner")
                 or log.entries.get(k).ownerEkHash == "")
          )
        )
      )
    })
    and (not(log.hasCheckpoint) or log.checkpoint.ownerEpoch != auth.ownerEpoch
         or log.checkpoint.ownerEkHash == "" or log.checkpoint.ownerEkHash == auth.ownerEkHash)

  // Invariant 8 (v0.2.4 D-100): Pen deletion grace window, CancelDelete authorization,
  // blocking of normal ops/ACME/host-shares/checkpoints while PendingDelete, and SelfRevokeDevice safety.
  val InvPenDeleteAndSelfRevokeSafety: bool =
    auth.pendingDelete == (auth.pendingDeleteSeq != 0)
    and (not(auth.pendingDelete) or (
      auth.pendingDeleteSeq == log.headSeq
      and log.entries.get(log.headSeq).op == "DeletePen"
      and effectiveActiveGrants(roster, auth) == Set()
      and (not(log.hasCheckpoint) or log.checkpoint.seq < auth.pendingDeleteSeq)
    ))
    and (not(ghost.prevPendingDelete) or ghost.lastResult != "ok"
         or ghost.lastOp.in(Set("CancelDelete", "RotateOwner", "Equivocate", "EquivocateRetired", "AdvanceDay", "GcExpiredArchive")))
    and (ghost.lastOp != "CancelDelete" or ghost.lastResult != "ok"
         or (ghost.prevPendingDelete and not(auth.pendingDelete)))
    and roster.selfRevokedPubkeys.subseteq(roster.revokedPubkeys)
    and roster.selfRevokedPubkeys.intersect(roster.activeDevices) == Set()
    and roster.acceptedAcme.forall(r => not(r.penWasPendingDelete))
    and roster.acceptedHostShares.forall(r => not(r.penWasPendingDelete))
    and 1.to(log.headSeq).forall(s => {
      val e = log.entries.get(s)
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

  val AllInvariants: bool =
    InvLinearChainAndEquivocation and InvRecoveryCompleteness and InvTheftRollbackSafety
    and InvCheckpointAndRevocationSafety and InvAlgFloorAndDnsScope
    and InvHostRoleAndGrantRevocation and InvOwnerEkHashLifecycle and InvPenDeleteAndSelfRevokeSafety

  // =========================================================================
  // 7. Reachability Witnesses (Non-Vacuity Verification)
  // =========================================================================

  val WitnessRollbackReached: bool = auth.ownerEpoch >= 2 and ghost.lastOp == "RotateOwner"
  val WitnessRecoveryRotated: bool = auth.recoveryEpoch >= 2
  val WitnessEquivFrozen: bool = auth.frozen
  val WitnessRetiredEquivIgnored: bool = ghost.retiredEquivIgnoredCount >= 1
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
      .then(grantSubPenAdmin("own1", "sub1", "d2", 10, 1))
      .then(subPenAddMember("d2", "sub1", "h1", 1))
      .then(issueCertGrant("d2", "g1", "pen1", "sub1", "app1", "h1", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.grants.keys()))
      .then(ns1ValidateAcme("pen1", "sub1", "app1", "g1", "h1", true, 10))
      .expect(ghost.lastResult == "ok" and roster.acceptedAcme != Set())
      .then(rotateRecoveryKey("own1", "own1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.recoveryEpoch == 1)
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "ok" and auth.recoveryEpoch == 2 and auth.ekRecovery == "ek_rec2")
      .then(emitCheckpoint("own1", 1))
      .expect(ghost.lastResult == "ok" and log.hasCheckpoint and auth.lastRecRotSeq.in(log.activeSeqs) and 1.in(log.activeSeqs))
      .expect(AllInvariants)

  run testStolenLaptopRollbackThroughThiefCheckpointTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(advanceDay(45))
      .then(revokeDevice("own1", "d2", 1, 1))
      .then(revokeDevice("own1", "h1", 1, 1))
      .expect("d2".in(roster.quarantinedPins.keys()) and roster.quarantinedPins.get("d2") == "rec1")
      .then(emitCheckpoint("own1", 1))
      .expect(log.hasCheckpoint and not(3.in(log.activeSeqs)))
      .then(advanceDay(10))
      .then(gcExpiredArchive)
      .then(rotateOwner("rec1", "own2", 3, Set("d1"), 1, 1))
      .expect(
        ghost.lastResult == "ok" and auth.ownerEpoch == 2 and auth.pkOwner == "own2"
        and "d2".in(roster.activeDevices) and "h1".in(roster.hostPubkeys)
        and "d1".in(roster.revokedPubkeys) and not("d1".in(roster.activeDevices))
        and not(log.hasCheckpoint) and crypto.gmkEpoch == 4
        and (2, crypto.gmkEpoch, "d2").in(crypto.deviceWraps.keys())
        and not((2, crypto.gmkEpoch, "d1").in(crypto.deviceWraps.keys())) and AllInvariants
      )

  run testEquivocationFreezeAndRetiredEpochIgnoredTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(equivocate("own1", 1, 3, 1))
      .expect(auth.frozen and auth.equivSeq == 3)
      .then(addDevice("own1", "h1", true, 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      .then(rotateOwner("rec1", "own2", 2, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and not(auth.frozen) and auth.ownerEpoch == 2)
      .then(equivocate("own1", 1, 2, 1))
      .expect(ghost.lastResult == "ignored" and not(auth.frozen) and ghost.retiredEquivIgnoredCount == 1 and AllInvariants)

  run testEquivocationOnRotateRecoveryKeyStillRecoverableTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(equivocate("own1", 1, 3, 1))
      .expect(auth.frozen and auth.equivSeq == 3)
      .then(rotateOwner("rec2", "own2", 2, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      .then(rotateOwner("rec2", "own2", 3, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and not(auth.frozen) and auth.ownerEpoch == 2 and auth.recoveryEpoch == 2 and AllInvariants)

  run testMaliciousSubPenAdminAndDnsScopeHijackRejectedTest =
    init
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(grantSubPenAdmin("own1", "sub1", "d2", 10, 1))
      .then(grantSubPenAdmin("own1", "sub1", "d3", 10, 1))
      .then(grantSubPenAdmin("own1", "sub2", "d3", 20, 1))
      .then(revokeSubPenAdmin("d2", "sub1", "d3", 1)).expect(ghost.lastResult == "rejected" and "d3".in(roster.subPenAdmins.get("sub1")))
      .then(subPenRemoveMember("d2", "sub1", "d3", 1)).expect(ghost.lastResult == "rejected" and "d3".in(roster.subPenMembers.get("sub1")))
      .then(issueCertGrant("d2", "g1", "pen1", "", "app1", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("d2", "g1", "pen1", "sub2", "app1", "h1", calcScopeCommit("pen1", "sub2", 20), 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen2", "", "app1", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "", "ab", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "", "x--y", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "", "a.b", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      .then(issueCertGrant("own1", "g1", "pen1", "", "home", "h1", 0, 1)).expect(ghost.lastResult == "rejected")
      // N1: Legacy v0.2.1 Sub-Pen IssueCertGrant for host NOT in sub1 replays in Layer-0,
      // while isGrantValid and ns1ValidateAcme reject it fail-closed until membership is granted!
      .then(issueCertGrant("d2", "g1", "pen1", "sub1", "app1", "h1", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.grants.keys()) and not(isGrantValid(roster, auth, "g1")))
      .then(ns1ValidateAcme("pen1", "sub1", "app1", "g1", "h1", true, 10)).expect(ghost.lastResult == "rejected" and roster.acceptedAcme == Set())
      .then(subPenAddMember("d2", "sub1", "h1", 1)).expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(revokeGrant("d2", "g1", 1)).expect(ghost.lastResult == "ok" and "g1".in(roster.revokedGrants))
      .then(ns1ValidateAcme("pen1", "sub1", "app1", "g1", "h1", true, 10)).expect(ghost.lastResult == "rejected" and roster.acceptedAcme == Set() and AllInvariants)

  run testAlgFloorDowngradeRelinkAndRetentionExpiryTest =
    init
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(raiseAlgFloor("own1", 3, 3, 1)).expect(ghost.lastResult == "rejected" and auth.minSigAlg == 1)
      .then(raiseAlgFloor("own1", 2, 2, 1)).expect(ghost.lastResult == "ok" and auth.minSigAlg == 2)
      .then(addDevice("own1", "d2", false, 1, 2)).expect(ghost.lastResult == "rejected")
      .then(addDevice("own1", "d_weak", false, 2, 2)).expect(ghost.lastResult == "rejected")
      .then(relink("own1", "h1", "h2", true, 2, 2))
      .then(emitCheckpoint("own1", 2))
      .then(advanceDay(31))
      .then(gcExpiredArchive)
      .then(rotateOwner("rec1", "own2", 2, Set("d1"), 2, 2)).expect(ghost.lastResult == "rejected")
      .then(rotateOwner("rec1", "own2", 5, Set("d1"), 2, 2)).expect(ghost.lastResult == "ok" and auth.ownerEpoch == 2 and AllInvariants)

  run testRotateOwnerNeverResurrectsGcCheckpointTest =
    init
      .then(emitCheckpoint("own1", 1))
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .then(emitCheckpoint("own1", 1))
      .then(advanceDay(42))
      .then(gcExpiredArchive)
      .then(equivocate("own1", 1, 4, 1))
      .expect(auth.frozen and auth.equivSeq == 4 and not(2.in(log.snapshots.keys())))
      // Rolling back to seq=3 would resurrect GC'd Checkpoint #1 at seq=2 -> REJECTED!
      .then(rotateOwner("rec2", "own2", 3, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.frozen)
      // Pinning canonical finalized Checkpoint #2 at seq=4 -> SUCCEEDS and stays invariant-safe!
      .then(rotateOwner("rec2", "own2", 4, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and not(auth.frozen) and auth.ownerEpoch == 2)
      .then(emitCheckpoint("own2", 1))
      .expect(ghost.lastResult == "ok" and AllInvariants)

  run testSetDeviceHostAndBatchRevokeAndCommitOwnerEkTest =
    initWithGenesis(true, "")
      .expect("d1".in(roster.hostPubkeys) and ghost.genesisInitialIsHost and auth.ownerEkHash == "")
      // Legacy pen commits owner_ek_hash once; second attempt rejected.
      .then(commitOwnerEk("own1", "ekh1", 1))
      .expect(ghost.lastResult == "ok" and auth.ownerEkHash == "ekh1")
      .then(commitOwnerEk("own1", "ekh2", 1))
      .expect(ghost.lastResult == "rejected" and auth.ownerEkHash == "ekh1")
      // Add client d2 and enable host role (must not grant Sub-Pen scope).
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(addDevice("own1", "d3", false, 1, 1))
      .then(grantSubPenAdmin("own1", "sub1", "d1", 10, 1))
      .then(setDeviceHost("d2", "d2", true, 1)).expect(ghost.lastResult == "rejected")
      .then(setDeviceHost("own1", "d2", false, 1)).expect(ghost.lastResult == "rejected")
      .then(setDeviceHost("own1", "d2", true, 1))
      .expect(ghost.lastResult == "ok" and "d2".in(roster.hostPubkeys) and not("d2".in(roster.subPenMembers.get("sub1"))))
      // N1: Legacy Sub-Pen grant issued before Sub-Pen membership stays inert until SubPenAddMember!
      .then(issueCertGrant("own1", "g2", "pen1", "sub1", "web2", "d2", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g2")))
      .then(ns1ValidateAcme("pen1", "sub1", "web2", "g2", "d2", true, 10)).expect(ghost.lastResult == "rejected")
      .then(subPenAddMember("own1", "sub1", "d2", 1)).expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g2"))
      // Issue RootPen grant for d2, accept HostShares, then disable host role!
      .then(issueCertGrant("own1", "g1", "pen1", "", "app1", "d2", 0, 1)).expect(ghost.lastResult == "ok")
      .then(acceptHostShares("d2")).expect(ghost.lastResult == "ok")
      .then(setDeviceHost("own1", "d2", false, 1))
      .expect(ghost.lastResult == "ok" and not("d2".in(roster.hostPubkeys)) and not("g1".in(roster.grants.keys())) and not("g2".in(roster.grants.keys())) and "g1".in(roster.revokedGrants) and "g2".in(roster.revokedGrants))
      .then(acceptHostShares("d2")).expect(ghost.lastResult == "rejected")
      // Atomic batch revoke of d2 + d3, while rejecting revoking the last remaining device d1.
      .then(revokeDevices("own1", Set("d2", "d3"), 1, 1))
      .expect(ghost.lastResult == "ok" and not("d2".in(roster.activeDevices)) and not("d3".in(roster.activeDevices)) and "d2".in(roster.revokedPubkeys) and "d3".in(roster.revokedPubkeys))
      .then(revokeDevice("own1", "d1", 1, 1))
      .expect(ghost.lastResult == "rejected" and "d1".in(roster.activeDevices) and AllInvariants)

  run testLegacyInertGrantFailClosedAndRevokeGrantCompatTest =
    initWithGenesis(true, "")
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(grantSubPenAdmin("own1", "sub1", "d1", 10, 1))
      .then(subPenAddMember("own1", "sub1", "h1", 1))
      .then(issueCertGrant("own1", "g1", "pen1", "sub1", "app1", "h1", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      // Removing h1 from sub1 leaves g1 inert (B1 replay compat), fails ACME closed, allows RevokeGrant.
      .then(subPenRemoveMember("own1", "sub1", "h1", 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.grants.keys()) and not(isGrantValid(roster, auth, "g1")))
      .then(ns1ValidateAcme("pen1", "sub1", "app1", "g1", "h1", true, 10)).expect(ghost.lastResult == "rejected")
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "ok")
      .then(revokeGrant("own1", "g1", 1)).expect(ghost.lastResult == "ok" and "g1".in(roster.revokedGrants))
      .expect(AllInvariants)

  run testSubPenRemoveAndRevokeGrantStaysInvalidAfterReAddTest =
    initWithGenesis(true, "")
      .then(addDevice("own1", "h1", true, 1, 1))
      .then(grantSubPenAdmin("own1", "sub1", "d1", 10, 1))
      .then(subPenAddMember("own1", "sub1", "h1", 1)).expect(ghost.lastResult == "ok")
      .then(issueCertGrant("own1", "g1", "pen1", "sub1", "app1", "h1", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      // N2: Remove host from Sub-Pen + explicitly revoke grant, then re-add host to Sub-Pen.
      // The old revoked grant MUST stay permanently invalid and cannot be re-activated or reused.
      .then(subPenRemoveMember("own1", "sub1", "h1", 1))
      .expect(ghost.lastResult == "ok" and not(isGrantValid(roster, auth, "g1")))
      .then(revokeGrant("own1", "g1", 1))
      .expect(ghost.lastResult == "ok" and "g1".in(roster.revokedGrants) and not("g1".in(roster.grants.keys())))
      .then(subPenAddMember("own1", "sub1", "h1", 1))
      .expect(ghost.lastResult == "ok" and "h1".in(roster.subPenMembers.get("sub1")) and not(isGrantValid(roster, auth, "g1")) and "g1".in(roster.revokedGrants))
      .then(ns1ValidateAcme("pen1", "sub1", "app1", "g1", "h1", true, 10))
      .expect(ghost.lastResult == "rejected" and roster.acceptedAcme == Set())
      .then(issueCertGrant("own1", "g1", "pen1", "sub1", "app1", "h1", calcScopeCommit("pen1", "sub1", 10), 1))
      .expect(ghost.lastResult == "rejected" and not(isGrantValid(roster, auth, "g1")) and AllInvariants)

  run testDeletePenCancelByOwnerTest =
    initWithGenesis(true, "")
      .then(issueCertGrant("own1", "g1", "pen1", "", "app1", "d1", 0, 1))
      .expect(ghost.lastResult == "ok" and isGrantValid(roster, auth, "g1"))
      .then(deletePen("d2", 1)).expect(ghost.lastResult == "rejected" and not(auth.pendingDelete))
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 3 and not(isGrantValid(roster, auth, "g1")))
      .then(addDevice("own1", "d2", false, 1, 1)).expect(ghost.lastResult == "rejected")
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "rejected")
      .then(ns1ValidateAcme("pen1", "", "app1", "g1", "d1", true, 0)).expect(ghost.lastResult == "rejected")
      .then(acceptHostShares("d1")).expect(ghost.lastResult == "rejected")
      .then(cancelDeleteByOwner("own1", 2, 1)).expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      .then(cancelDeleteByOwner("own1", 3, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.pendingDeleteSeq == 0 and isGrantValid(roster, auth, "g1"))
      .then(emitCheckpoint("own1", 1)).expect(ghost.lastResult == "ok" and AllInvariants)

  run testDeletePenCancelByRecoveryTest =
    initWithGenesis(true, "")
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 2)
      .then(advanceDay(2))
      .then(cancelDeleteByRecovery("rec1", 2, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.pendingDeleteSeq == 0)
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 4)
      .then(advanceDay(4))
      .then(cancelDeleteByRecovery("rec1", 4, 1))
      .expect(ghost.lastResult == "rejected" and auth.pendingDelete and AllInvariants)

  run testDeletePenCancelByRecoveryThenRotateRecoveryKeyTest =
    initWithGenesis(true, "")
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 2)
      .then(cancelDeleteByRecovery("rec1", 2, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.recoveryEpoch == 1)
      .then(rotateRecoveryKey("own1", "rec1", "rec2", "ek_rec2", 1, 1))
      .expect(ghost.lastResult == "ok" and auth.recoveryEpoch == 2 and auth.pkRecovery == "rec2" and "rec1".in(auth.retiredRecPks) and AllInvariants)

  run testDeletePenRollbackByRotateOwnerTest =
    initWithGenesis(true, "")
      .then(addDevice("own1", "d2", false, 1, 1))
      .then(deletePen("own1", 1))
      .expect(ghost.lastResult == "ok" and auth.pendingDelete and auth.pendingDeleteSeq == 3)
      // Cannot roll back onto the pending-delete snapshot itself.
      .then(rotateOwner("rec1", "own2", 3, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "rejected" and auth.pendingDelete)
      // Rolling back to pre-delete snapshot clears pendingDelete cleanly.
      .then(rotateOwner("rec1", "own2", 2, Set("d1"), 1, 1))
      .expect(ghost.lastResult == "ok" and not(auth.pendingDelete) and auth.ownerEpoch == 2 and "d2".in(roster.activeDevices) and AllInvariants)

  run testSelfRevokeDeviceLastDeviceTest =
    initWithGenesis(true, "")
      .then(grantSubPenAdmin("own1", "sub1", "d1", 10, 1))
      .then(selfRevokeDevice("own1", "d1", 1)).expect(ghost.lastResult == "rejected")
      .then(selfRevokeDevice("rec1", "d1", 1)).expect(ghost.lastResult == "rejected")
      .then(selfRevokeDevice("d2", "d1", 1)).expect(ghost.lastResult == "rejected")
      // SelfRevokeDevice bypasses the last-device guard without rotating GMK.
      .then(selfRevokeDevice("d1", "d1", 1))
      .expect(
        ghost.lastResult == "ok" and roster.activeDevices == Set()
        and "d1".in(roster.revokedPubkeys) and "d1".in(roster.selfRevokedPubkeys)
        and "d1".in(roster.quarantinedPins.keys())
        and roster.subPenMembers.get("sub1") == Set()
        and roster.subPenAdmins.get("sub1") == Set()
        and crypto.gmkEpoch == 1 and AllInvariants
      )

  // =========================================================================
  // 9. Negative Tests (Broken-Safeguard Mutants — NOT Reachable From `step`)
  // =========================================================================

  action mutantBreakLinearEquiv: bool = all {
    log' = log, crypto' = crypto, roster' = roster, clockDay' = clockDay, ghost' = ghost,
    auth' = { ...auth, activeEquivSeen: true, frozen: false }
  }
  action mutantDropRecoveryWrap: bool = all {
    log' = log, auth' = auth, roster' = roster, clockDay' = clockDay, ghost' = ghost,
    crypto' = { ...crypto, gmkEpoch: crypto.gmkEpoch + 1, maxGmkEpoch: crypto.maxGmkEpoch + 1 }
  }
  action mutantLeaveThiefCheckpointOnRollback: bool = all {
    auth' = { ...auth, ownerEpoch: auth.ownerEpoch + 1 }, crypto' = crypto, roster' = roster, clockDay' = clockDay, ghost' = ghost,
    log' = { ...log, hasCheckpoint: true, checkpoint: { ...log.checkpoint, seq: log.headSeq + 5 } }
  }
  action mutantCompactSpineEntry: bool = all {
    auth' = auth, crypto' = crypto, roster' = roster, clockDay' = clockDay, ghost' = ghost,
    log' = { ...log, activeSeqs: log.activeSeqs.exclude(Set(1)) }
  }
  action mutantAcceptRevokedGrantAcme: bool = all {
    log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay, ghost' = ghost,
    roster' = { ...roster, acceptedAcme: roster.acceptedAcme.union(Set({
      penSlug: "pen1", subPen: "sub1", shareSlug: "app1", grantId: "g1", hostDev: "h1", scopeCommit: 1110,
      grantWasActive: false, grantWasRevoked: true, hostWasActive: true, hostWasRevoked: false,
      hostWasInSubPen: true, popWasValid: true, penWasFrozen: false, penWasPendingDelete: false
    })) }
  }
  action mutantNonOwnerSetDeviceHost: bool =
    commitAppendTarget(
      "SetDeviceHost", "d2", "", 1, 0, false, "", "d2", true, "", auth, crypto,
      { ...roster, hostPubkeys: roster.hostPubkeys.union(Set("d2")) }
    )
  action mutantLeaveGrantOnDisabledHost: bool = all {
    log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay, ghost' = ghost,
    roster' = { ...roster,
      hostPubkeys: Set(),
      grants: roster.grants.put("g1", { grantId: "g1", penSlug: "pen1", subPen: "", shareSlug: "app1", hostDev: "d1", scopeCommit: 0 })
    }
  }
  action mutantRevokeLeavesHostActive: bool = all {
    log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay, ghost' = ghost,
    roster' = { ...roster,
      activeDevices: roster.activeDevices.exclude(Set("h1")),
      revokedPubkeys: roster.revokedPubkeys.union(Set("h1"))
    }
  }
  action mutantAcceptHostSharesAfterDisable: bool = all {
    log' = log, auth' = auth, crypto' = crypto, clockDay' = clockDay,
    roster' = { ...roster, acceptedHostShares: roster.acceptedHostShares.union(Set({
      ownerEpoch: auth.ownerEpoch, seqAtAccept: log.headSeq, hostDev: "d2",
      hostWasActive: true, hostWasInActiveDevs: true, hostWasRevoked: false,
      penWasFrozen: false, penWasPendingDelete: false
    })) },
    ghost' = nextGhost(ghost, roster, auth, "AcceptHostShares", "d2", "ok")
  }
  action mutantGenesisWrongInitialHost: bool = all {
    auth' = auth, crypto' = crypto, clockDay' = clockDay, ghost' = ghost,
    roster' = { ...roster, hostPubkeys: Set("d1") },
    log' = { ...log, snapshots: log.snapshots.put(1, { ...log.snapshots.get(1), hostPubkeys: Set("d1") }) }
  }
  action mutantEnableHostEscalatesSubPen: bool =
    commitAppendTarget(
      "SetDeviceHost", auth.pkOwner, "", 1, 0, false, "", "d2", true, "", auth, crypto,
      { ...roster,
        hostPubkeys: roster.hostPubkeys.union(Set("d2")),
        subPenMembers: roster.subPenMembers.put("sub1", roster.subPenMembers.get("sub1").union(Set("d2"))) }
    )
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
      { ...auth, pendingDelete: false, pendingDeleteSeq: 0, pendingDeleteAtDay: 0 },
      crypto, roster
    )

  run testNegInv1CatchesUnfrozenEquivTest = init.then(mutantBreakLinearEquiv).expect(not(InvLinearChainAndEquivocation))
  run testNegInv2CatchesMissingRecoveryWrapTest = init.then(mutantDropRecoveryWrap).expect(not(InvRecoveryCompleteness))
  run testNegInv3CatchesStaleThiefCheckpointTest = init.then(mutantLeaveThiefCheckpointOnRollback).expect(not(InvTheftRollbackSafety))
  run testNegInv4CatchesCompactedSpineTest = init.then(mutantCompactSpineEntry).expect(not(InvCheckpointAndRevocationSafety))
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
  run testNegInv6fCatchesEnableHostSubPenEscalationTest =
    init.then(addDevice("own1", "d2", false, 1, 1)).then(grantSubPenAdmin("own1", "sub1", "d1", 10, 1)).then(mutantEnableHostEscalatesSubPen).expect(not(InvHostRoleAndGrantRevocation))
  run testNegOwnerEkOverwriteRejectedTest =
    initWithGenesis(false, "").then(commitOwnerEk("own1", "ekh1", 1)).then(mutantOverwriteCommittedOwnerEk).expect(not(InvOwnerEkHashLifecycle))
  run testNegNormalOpWhilePendingDeleteTest =
    initWithGenesis(true, "").then(deletePen("own1", 1)).then(mutantNormalOpWhilePendingDelete).expect(not(InvPenDeleteAndSelfRevokeSafety))
  run testNegSelfRevokeOtherDeviceTest =
    initWithGenesis(true, "").then(addDevice("own1", "d2", false, 1, 1)).then(mutantSelfRevokeOtherDevice).expect(not(InvPenDeleteAndSelfRevokeSafety))
  run testNegCancelDeleteWhenNotPendingTest =
    initWithGenesis(true, "").then(mutantCancelDeleteWhenNotPending).expect(not(InvPenDeleteAndSelfRevokeSafety))
}
