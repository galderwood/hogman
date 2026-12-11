// Hogman Mobile Outbound SNI Filter — Pen Lock Enforcement State Machine (Quint)
//
// Formal model of core/join/mobile/sni_filter.go (OutboundSNIFilter) governing:
//   - Pen Lock & bootstrap gatePending / LockPinViolation fail-closed enforcement
//   - Non-443 TCP, UDP (QUIC), and ICMP blocking plus ref-counted :41645 revlog leases
//   - TFO SYN-with-payload rejection and multi-segment ClientHello SNI reassembly
//   - ClientHello+FIN skipping verified-flow caching and 5s half-close FIN grace
//   - Async multi-segment ClientHello flush generation vs UpdatePen IP-swap TOCTOU
//   - SetLockState manager-swap flow reset and live revocation / 30s reverify TTL
//   - One-shot inbound TCP RST|ACK on blocked flows
//
// Run offline (no network) with the SHA-pinned Quint TypeScript backend:
//   quint typecheck formal/mobile-sni/sni_filter.qnt
//   quint test --backend typescript --seed 1 formal/mobile-sni/sni_filter.qnt
//   quint run --backend typescript --max-samples=500 --max-steps=30 --invariant=allInvariants formal/mobile-sni/sni_filter.qnt

module mobile_sni_filter {
  // ---------------------------------------------------------------------------
  // 1. Finite Domain & Constants
  // ---------------------------------------------------------------------------

  pure val ZONE_A: str = "alpha.pens.example.com"
  pure val ZONE_B: str = "beta.pens.example.com"
  pure val ALL_ZONES: Set[str] = Set(ZONE_A, ZONE_B)

  pure val IP_1: str = "100.64.0.9"
  pure val IP_2: str = "100.64.0.10"
  pure val ALL_IPS: Set[str] = Set(IP_1, IP_2)

  pure val PUB_A: str = "pubA"
  pure val PUB_B: str = "pubB"
  pure val PUB_CORE: str = "corePub"
  pure val PEER_PUBS: Set[str] = Set(PUB_A, PUB_B)
  pure val PEER_OPT_PUBS: Set[str] = Set("", PUB_A, PUB_B)

  pure val SNI_APP1: str = "app1"
  pure val SNI_APP2: str = "app2"
  pure val SNI_INVALID: str = "evil"
  pure val VALID_SNIS: Set[str] = Set(SNI_APP1, SNI_APP2)
  pure val ALL_SNIS: Set[str] = Set(SNI_APP1, SNI_APP2, SNI_INVALID)

  pure val FLOW_1: str = "f1"
  pure val FLOW_2: str = "f2"
  pure val ALL_FLOWS: Set[str] = Set(FLOW_1, FLOW_2)

  pure val PROTO_TCP80: str = "tcp80"
  pure val PROTO_UDP_QUIC: str = "udp443_quic"
  pure val PROTO_ICMP: str = "icmp"
  pure val PROTO_REVLOG: str = "tcp41645"
  pure val ALL_NON443_PROTOS: Set[str] = Set(PROTO_TCP80, PROTO_UDP_QUIC, PROTO_ICMP, PROTO_REVLOG)

  pure val INIT_NOW: int = 100
  pure val PENDING_IDLE_TIMEOUT: int = 5
  pure val VERIFIED_FIN_GRACE: int = 5
  pure val VERIFIED_REVERIFY_TTL: int = 30
  pure val BLOCKED_FLOW_TTL: int = 30
  // app1 attestation stays valid across bounded traces; app2 expires at t=160
  // so 30s verifiedFlowReverifyTTL catches attestation expiry without stateGen change.
  pure val APP1_EXPIRY: int = 10000
  pure val APP2_EXPIRY: int = 160

  pure def flowDstIP(fid: str): str =
    if (fid == FLOW_1) IP_1 else IP_2

  pure def leaseKey(ip: str, pub: str): str =
    if (ip == IP_1 and pub == PUB_A) "ip1|pubA"
    else if (ip == IP_1 and pub == PUB_B) "ip1|pubB"
    else if (ip == IP_2 and pub == PUB_A) "ip2|pubA"
    else "ip2|pubB"

  pure def mkPeers(p1: str, p2: str): str -> str =
    if (p1 != "" and p2 != "") Map(IP_1 -> p1, IP_2 -> p2)
    else if (p1 != "") Map(IP_1 -> p1)
    else if (p2 != "") Map(IP_2 -> p2)
    else Map()

  pure val EMPTY_LEASES: str -> int = Map(
    "ip1|pubA" -> 0,
    "ip1|pubB" -> 0,
    "ip2|pubA" -> 0,
    "ip2|pubB" -> 0
  )

  // ---------------------------------------------------------------------------
  // 2. Types & State Variables
  // ---------------------------------------------------------------------------

  type FlowState = {
    state: str,        // "absent" | "pending" | "verified" | "blocked"
    targetPub: str,    // pending peer key
    lastSeen: int,     // pending last activity timestamp
    hasPart1: bool,    // pending has buffered ClientHello segment 1
    pendingSNI: str,   // SNI inside buffered segment 1
    verifiedPub: str,  // verified peer key
    sni: str,          // verified SNI
    verifiedGen: int,  // mgr StateGeneration at verification
    verifiedAt: int,   // timestamp of last verification
    finSeen: int,      // -1 if no FIN seen, else timestamp of FIN
    blockedAt: int,    // timestamp when marked blocked
    needRST: bool      // one-shot RST|ACK flag for blocked flow
  }

  type FlushBatch = {
    active: bool,
    gen: int,
    dstIP: str,
    targetPub: str,
    sni: str,
    flow: str
  }

  type StepInput = {
    op: str,
    delta: int,
    locked: bool,
    gatePending: bool,
    pinViolated: bool,
    mgrChanged: bool,
    zone: str,
    ip1Pub: str,
    ip2Pub: str,
    targetKind: str,
    target: str,
    dstIP: str,
    targetPub: str,
    protoKind: str,
    flow: str,
    withTFOPayload: bool,
    sni: str,
    withFin: bool,
    badSeq: bool,
    bareAck: bool
  }

  pure val ABSENT_FLOW: FlowState = {
    state: "absent",
    targetPub: "",
    lastSeen: 0,
    hasPart1: false,
    pendingSNI: "",
    verifiedPub: "",
    sni: "",
    verifiedGen: 0,
    verifiedAt: 0,
    finSeen: -1,
    blockedAt: 0,
    needRST: false
  }

  pure val EMPTY_FLOWS: str -> FlowState = Map(
    FLOW_1 -> ABSENT_FLOW,
    FLOW_2 -> ABSENT_FLOW
  )

  pure val EMPTY_FLUSH: FlushBatch = {
    active: false,
    gen: 0,
    dstIP: "",
    targetPub: "",
    sni: "",
    flow: ""
  }

  pure def mkBlocked(at: int, needRST: bool): FlowState = {
    ...ABSENT_FLOW,
    state: "blocked",
    blockedAt: at,
    needRST: needRST
  }

  pure def mkPending(pub: str, at: int): FlowState = {
    ...ABSENT_FLOW,
    state: "pending",
    targetPub: pub,
    lastSeen: at
  }

  pure def mkVerified(pub: str, sni: str, gen: int, at: int): FlowState = {
    ...ABSENT_FLOW,
    state: "verified",
    verifiedPub: pub,
    sni: sni,
    verifiedGen: gen,
    verifiedAt: at,
    finSeen: -1
  }

  pure val ZERO_INPUT: StepInput = {
    op: "init",
    delta: 0,
    locked: false,
    gatePending: false,
    pinViolated: false,
    mgrChanged: false,
    zone: ZONE_A,
    ip1Pub: PUB_A,
    ip2Pub: PUB_B,
    targetKind: "",
    target: "",
    dstIP: "",
    targetPub: "",
    protoKind: "",
    flow: "",
    withTFOPayload: false,
    sni: "",
    withFin: false,
    badSeq: false,
    bareAck: false
  }

  // Primary model state
  var now: int
  var zone: str
  var peers: str -> str
  var locked: bool
  var gatePending: bool
  var pinViolated: bool
  var mgrId: int
  var nextMgrId: int
  var stateGen: int
  var revokedSites: Set[str]
  var revokedPeers: Set[str]
  var revlogLeases: str -> int
  var flushGen: int
  var flushQueue: FlushBatch
  var flows: str -> FlowState

  // Observable step outputs (projected to Go ITF conformance harness)
  var lastInput: StepInput
  var lastAction: str
  var lastResult: str
  var lastInjectedOutbound: int
  var lastInjectedRST: int

  // Pre-step ghost state for non-tautological invariants
  var prevNow: int
  var prevZone: str
  var prevPeers: str -> str
  var prevLocked: bool
  var prevGatePending: bool
  var prevPinViolated: bool
  var prevMgrId: int
  var prevStateGen: int
  var prevRevokedSites: Set[str]
  var prevRevokedPeers: Set[str]
  var prevRevlogLeases: str -> int
  var prevFlushGen: int
  var prevFlushQueue: FlushBatch
  var prevFlows: str -> FlowState

  // ---------------------------------------------------------------------------
  // 3. Pure Policy Helpers (Exact Mirror of OutboundSNIFilter)
  // ---------------------------------------------------------------------------

  pure def isSNIAuthorized(
    sni: str,
    curPub: str,
    z: str,
    t: int,
    revSites: Set[str],
    revPeers: Set[str],
    pinViol: bool,
    gatePend: bool,
    curMgrId: int
  ): bool = and {
    not(gatePend),
    curMgrId > 0,
    not(pinViol),
    z == ZONE_A,
    curPub != "" and curPub != PUB_CORE,
    not(curPub.in(revPeers)),
    not(sni.in(revSites)),
    or {
      sni == SNI_APP1 and curPub == PUB_A and t < APP1_EXPIRY,
      sni == SNI_APP2 and curPub == PUB_B and t < APP2_EXPIRY
    }
  }

  pure def isRevLogAllowed(
    dstIP: str,
    curPeers: str -> str,
    leases: str -> int,
    revPeers: Set[str],
    pinViol: bool,
    curMgrId: int
  ): bool = and {
    curMgrId > 0,
    not(pinViol),
    dstIP.in(curPeers.keys()),
    val dstPub = curPeers.get(dstIP)
    and {
      dstPub != "" and dstPub != PUB_CORE,
      not(dstPub.in(revPeers)),
      leases.get(leaseKey(dstIP, dstPub)) > 0
    }
  }

  pure def canFlushBatchPure(
    b: FlushBatch,
    curFlushGen: int,
    curLocked: bool,
    curGatePending: bool,
    curPinViolated: bool,
    curMgrId: int,
    curPeers: str -> str,
    curZone: str,
    curNow: int,
    curRevSites: Set[str],
    curRevPeers: Set[str]
  ): bool =
    if (b.gen != curFlushGen) false
    else if (not(curLocked) and not(curGatePending)) true
    else and {
      not(curPinViolated),
      not(curGatePending),
      curMgrId > 0,
      b.dstIP.in(curPeers.keys()),
      curPeers.get(b.dstIP) == b.targetPub,
      isSNIAuthorized(
        b.sni, b.targetPub, curZone, curNow,
        curRevSites, curRevPeers, curPinViolated, curGatePending, curMgrId
      )
    }

  type DataEval = {
    nextFlow: FlowState,
    actionName: str,
    result: str,
    outCount: int,
    rstCount: int
  }

  // Shared helper for a non-SYN data segment hitting a verified flow.
  pure def evalVerifiedData(
    f: FlowState,
    dstPub: str,
    withFin: bool,
    z: str,
    t: int,
    curStateGen: int,
    revSites: Set[str],
    revPeers: Set[str],
    pinViol: bool,
    gatePend: bool,
    curMgrId: int
  ): DataEval = {
    val baseValid = f.finSeen < 0 and dstPub == f.verifiedPub and not(pinViol) and not(gatePend) and curMgrId > 0
    val needsReverify = (curStateGen != f.verifiedGen) or (t - f.verifiedAt >= VERIFIED_REVERIFY_TTL)
    val reverifyOK =
      if (not(baseValid)) false
      else if (not(needsReverify)) true
      else isSNIAuthorized(f.sni, dstPub, z, t, revSites, revPeers, pinViol, gatePend, curMgrId)
    if (not(reverifyOK)) {
      {
        nextFlow: mkBlocked(t, false),
        actionName: "verified_data_rejected_rst",
        result: "drop",
        outCount: 0,
        rstCount: 1
      }
    } else {
      val updated: FlowState = {
        ...f,
        verifiedGen: if (needsReverify) curStateGen else f.verifiedGen,
        verifiedAt: if (needsReverify) t else f.verifiedAt,
        finSeen: if (withFin and f.finSeen < 0) t else f.finSeen
      }
      {
        nextFlow: updated,
        actionName: if (withFin) "verified_data_fin_accept" else "verified_data_accept",
        result: "accept",
        outCount: 1,
        rstCount: 0
      }
    }
  }

  // Shared helper for a non-SYN data segment hitting a blocked or absent flow.
  pure def evalBlockedOrAbsentData(f: FlowState, t: int): DataEval =
    if (f.state == "blocked" and t - f.blockedAt <= BLOCKED_FLOW_TTL) {
      if (f.needRST) {
        {
          nextFlow: { ...f, needRST: false },
          actionName: "blocked_data_oneshot_rst",
          result: "drop",
          outCount: 0,
          rstCount: 1
        }
      } else {
        {
          nextFlow: f,
          actionName: "blocked_data_silent_drop",
          result: "drop",
          outCount: 0,
          rstCount: 0
        }
      }
    } else {
      {
        nextFlow: mkBlocked(t, false),
        actionName: "unknown_data_rejected_rst",
        result: "drop",
        outCount: 0,
        rstCount: 1
      }
    }

  pure def sweepPending(fs: str -> FlowState, t: int): str -> FlowState =
    ALL_FLOWS.mapBy(k => {
      val f = fs.get(k)
      if (f.state == "pending" and t - f.lastSeen > PENDING_IDLE_TIMEOUT) ABSENT_FLOW else f
    })

  pure def sweepExpiredFinVerified(fs: str -> FlowState, t: int): str -> FlowState =
    ALL_FLOWS.mapBy(k => {
      val f = fs.get(k)
      if (f.state == "verified" and f.finSeen >= 0 and t - f.finSeen > VERIFIED_FIN_GRACE) ABSENT_FLOW else f
    })

  pure def sweepExpiredBlocked(fs: str -> FlowState, t: int): str -> FlowState =
    ALL_FLOWS.mapBy(k => {
      val f = fs.get(k)
      if (f.state == "blocked" and t - f.blockedAt > BLOCKED_FLOW_TTL) ABSENT_FLOW else f
    })

  pure def putFlowMarkBlockedAware(fs: str -> FlowState, fid: str, nextFlow: FlowState, newlyMarkedBlocked: bool, t: int): str -> FlowState =
    if (newlyMarkedBlocked) sweepExpiredBlocked(fs, t).put(fid, nextFlow)
    else fs.put(fid, nextFlow)

  action recordPrev = all {
    prevNow' = now,
    prevZone' = zone,
    prevPeers' = peers,
    prevLocked' = locked,
    prevGatePending' = gatePending,
    prevPinViolated' = pinViolated,
    prevMgrId' = mgrId,
    prevStateGen' = stateGen,
    prevRevokedSites' = revokedSites,
    prevRevokedPeers' = revokedPeers,
    prevRevlogLeases' = revlogLeases,
    prevFlushGen' = flushGen,
    prevFlushQueue' = flushQueue,
    prevFlows' = flows
  }

  // ---------------------------------------------------------------------------
  // 4. Initial State & Transitions
  // ---------------------------------------------------------------------------

  action init = all {
    now' = INIT_NOW,
    zone' = ZONE_A,
    peers' = mkPeers(PUB_A, PUB_B),
    locked' = false,
    gatePending' = false,
    pinViolated' = false,
    mgrId' = 0,
    nextMgrId' = 1,
    stateGen' = 0,
    revokedSites' = Set(),
    revokedPeers' = Set(),
    revlogLeases' = EMPTY_LEASES,
    flushGen' = 0,
    flushQueue' = EMPTY_FLUSH,
    flows' = EMPTY_FLOWS,
    lastInput' = ZERO_INPUT,
    lastAction' = "init",
    lastResult' = "ok",
    lastInjectedOutbound' = 0,
    lastInjectedRST' = 0,
    prevNow' = INIT_NOW,
    prevZone' = ZONE_A,
    prevPeers' = mkPeers(PUB_A, PUB_B),
    prevLocked' = false,
    prevGatePending' = false,
    prevPinViolated' = false,
    prevMgrId' = 0,
    prevStateGen' = 0,
    prevRevokedSites' = Set(),
    prevRevokedPeers' = Set(),
    prevRevlogLeases' = EMPTY_LEASES,
    prevFlushGen' = 0,
    prevFlushQueue' = EMPTY_FLUSH,
    prevFlows' = EMPTY_FLOWS
  }

  action advanceClock(delta: int): bool = all {
    recordPrev,
    now' = now + delta,
    zone' = zone,
    peers' = peers,
    locked' = locked,
    gatePending' = gatePending,
    pinViolated' = pinViolated,
    mgrId' = mgrId,
    nextMgrId' = nextMgrId,
    stateGen' = stateGen,
    revokedSites' = revokedSites,
    revokedPeers' = revokedPeers,
    revlogLeases' = revlogLeases,
    flushGen' = flushGen,
    flushQueue' = flushQueue,
    flows' = flows,
    lastInput' = { ...ZERO_INPUT, op: "advance_clock", delta: delta },
    lastAction' = "advance_clock",
    lastResult' = "ok",
    lastInjectedOutbound' = 0,
    lastInjectedRST' = 0
  }

  action setLockState(newLocked: bool, newGatePending: bool, newPinViolated: bool, mgrChanged: bool): bool = {
    val inp = {
      ...ZERO_INPUT,
      op: "set_lock_state",
      locked: newLocked,
      gatePending: newGatePending,
      pinViolated: newPinViolated,
      mgrChanged: mgrChanged
    }
    val allocMgr = newLocked and (mgrId == 0 or mgrChanged)
    val nextId = if (not(newLocked)) 0 else if (allocMgr) nextMgrId else mgrId
    val nextPin =
      if (not(newLocked)) false
      else if (allocMgr) newPinViolated
      else pinViolated or newPinViolated
    val shouldReset =
      (mgrId != nextId)
      or (not(locked) and newLocked)
      or (not(gatePending) and newGatePending)
    val pinLatched = not(allocMgr) and newLocked and not(pinViolated) and nextPin
    val act =
      if (mgrChanged and newLocked and mgrId > 0) "set_lock_mgr_swap_reset"
      else if (pinLatched and not(shouldReset)) "set_lock_pin_violated_latch"
      else if (shouldReset) "set_lock_state_reset"
      else "set_lock_state_keep"
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = newLocked,
      gatePending' = newGatePending,
      pinViolated' = nextPin,
      mgrId' = nextId,
      nextMgrId' = if (allocMgr) nextMgrId + 1 else nextMgrId,
      stateGen' = if (pinLatched) stateGen + 1 else stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = if (shouldReset) flushGen + 1 else flushGen,
      flushQueue' = flushQueue,
      flows' = if (shouldReset) EMPTY_FLOWS else flows,
      lastInput' = inp,
      lastAction' = act,
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action updatePen(newZone: str, ip1Pub: str, ip2Pub: str): bool = {
    val inp = { ...ZERO_INPUT, op: "update_pen", zone: newZone, ip1Pub: ip1Pub, ip2Pub: ip2Pub }
    val newPeers = mkPeers(ip1Pub, ip2Pub)
    val zoneChanged = newZone != "" and newZone != zone
    val peersChanged = newPeers != peers
    val lockedOrGated = locked or gatePending
    val rawUpdatedFlows =
      if (zoneChanged) EMPTY_FLOWS
      else if (not(peersChanged)) flows
      else ALL_FLOWS.mapBy(fid => {
        val f = flows.get(fid)
        val dst = flowDstIP(fid)
        if (f.state == "pending") {
          if (not(dst.in(newPeers.keys())) or newPeers.get(dst) != f.targetPub) {
            if (lockedOrGated) mkBlocked(now, true) else ABSENT_FLOW
          } else f
        } else if (f.state == "verified") {
          if (not(dst.in(newPeers.keys())) or newPeers.get(dst) != f.verifiedPub) {
            if (lockedOrGated) mkBlocked(now, true) else ABSENT_FLOW
          } else f
        } else {
          f
        }
      })
    val markedAnyBlocked =
      not(zoneChanged) and peersChanged and lockedOrGated and ALL_FLOWS.exists(fid =>
        (flows.get(fid).state == "pending" or flows.get(fid).state == "verified")
        and rawUpdatedFlows.get(fid).state == "blocked"
      )
    val updatedFlows =
      if (markedAnyBlocked) sweepExpiredBlocked(rawUpdatedFlows, now) else rawUpdatedFlows
    val act =
      if (zoneChanged) "update_pen_zone_reset"
      else if (peersChanged) "update_pen_peers_changed"
      else "update_pen_noop"
    all {
      recordPrev,
      now' = now,
      zone' = if (newZone != "") newZone else zone,
      peers' = newPeers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = if (zoneChanged or peersChanged) flushGen + 1 else flushGen,
      flushQueue' = flushQueue,
      flows' = updatedFlows,
      lastInput' = inp,
      lastAction' = act,
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action revokeSiteOrPeer(targetKind: str, target: str): bool = {
    val inp = { ...ZERO_INPUT, op: "revoke_site_or_peer", targetKind: targetKind, target: target }
    val addSite = targetKind == "site" and mgrId > 0 and target.in(VALID_SNIS) and not(target.in(revokedSites))
    val addPeer = targetKind == "peer" and mgrId > 0 and target.in(PEER_PUBS) and not(target.in(revokedPeers))
    val changed = addSite or addPeer
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = if (changed) stateGen + 1 else stateGen,
      revokedSites' = if (addSite) revokedSites.union(Set(target)) else revokedSites,
      revokedPeers' = if (addPeer) revokedPeers.union(Set(target)) else revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = flows,
      lastInput' = inp,
      lastAction' = if (addSite) "revoke_site" else if (addPeer) "revoke_peer" else "revoke_noop",
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action purgeInvalidVerifiedFlows: bool = {
    val inp = { ...ZERO_INPUT, op: "purge_invalid_verified_flows" }
    val active = locked or gatePending
    val rawNextFlows =
      if (not(active)) flows
      else ALL_FLOWS.mapBy(fid => {
        val f = flows.get(fid)
        val dst = flowDstIP(fid)
        if (f.state != "verified") f
        else if (f.finSeen >= 0 and now - f.finSeen > VERIFIED_FIN_GRACE) ABSENT_FLOW
        else if (not(dst.in(peers.keys()))) mkBlocked(now, true)
        else {
          val dstPub = peers.get(dst)
          val valid =
            dstPub == f.verifiedPub
            and not(pinViolated)
            and not(gatePending)
            and mgrId > 0
            and isSNIAuthorized(f.sni, dstPub, zone, now, revokedSites, revokedPeers, pinViolated, gatePending, mgrId)
          if (valid) { ...f, verifiedGen: stateGen, verifiedAt: now }
          else mkBlocked(now, true)
        }
      })
    val markedAnyBlocked = active and ALL_FLOWS.exists(fid =>
      flows.get(fid).state == "verified" and rawNextFlows.get(fid).state == "blocked"
    )
    val nextFlows =
      if (markedAnyBlocked) sweepExpiredBlocked(rawNextFlows, now) else rawNextFlows
    val removed = active and ALL_FLOWS.exists(fid =>
      flows.get(fid).state == "verified" and nextFlows.get(fid).state != "verified"
    )
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = if (removed) flushGen + 1 else flushGen,
      flushQueue' = flushQueue,
      flows' = nextFlows,
      lastInput' = inp,
      lastAction' = if (removed) "purge_evicted" else "purge_noop",
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action allowRevLogTarget(dstIP: str, targetPub: str): bool = {
    val inp = { ...ZERO_INPUT, op: "allow_revlog_target", dstIP: dstIP, targetPub: targetPub }
    val k = leaseKey(dstIP, targetPub)
    val cur = revlogLeases.get(k)
    val nextLeases = if (cur < 2) revlogLeases.put(k, cur + 1) else revlogLeases
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = nextLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = flows,
      lastInput' = inp,
      lastAction' = if (cur < 2) "revlog_lease_acquired" else "revlog_lease_capped",
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action releaseRevLogTarget(dstIP: str, targetPub: str): bool = {
    val inp = { ...ZERO_INPUT, op: "release_revlog_target", dstIP: dstIP, targetPub: targetPub }
    val k = leaseKey(dstIP, targetPub)
    val cur = revlogLeases.get(k)
    val nextLeases = if (cur > 0) revlogLeases.put(k, cur - 1) else revlogLeases
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = nextLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = flows,
      lastInput' = inp,
      lastAction' = if (cur > 0) "revlog_lease_released" else "revlog_lease_noop",
      lastResult' = "ok",
      lastInjectedOutbound' = 0,
      lastInjectedRST' = 0
    }
  }

  action sendNon443OrUDPOrICMP(dstIP: str, protoKind: str): bool = {
    val inp = { ...ZERO_INPUT, op: "send_non443", dstIP: dstIP, protoKind: protoKind }
    val unlocked = not(locked) and not(gatePending)
    val allowed =
      if (unlocked) true
      else if (protoKind == PROTO_REVLOG) isRevLogAllowed(dstIP, peers, revlogLeases, revokedPeers, pinViolated, mgrId)
      else false
    val act =
      if (unlocked) "non443_unlocked_accept"
      else if (protoKind == PROTO_REVLOG and allowed) "revlog_41645_accept"
      else if (protoKind == PROTO_REVLOG) "revlog_41645_drop"
      else "non443_locked_drop"
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = flows,
      lastInput' = inp,
      lastAction' = act,
      lastResult' = if (allowed) "accept" else "drop",
      lastInjectedOutbound' = if (allowed) 1 else 0,
      lastInjectedRST' = 0
    }
  }

  action sendTCPSYN(fid: str, withTFOPayload: bool): bool = {
    val inp = { ...ZERO_INPUT, op: "send_tcp_syn", flow: fid, withTFOPayload: withTFOPayload }
    val dst = flowDstIP(fid)
    val f = flows.get(fid)
    val unlocked = not(locked) and not(gatePending)
    val peerOK = dst.in(peers.keys())
    val nextFlow =
      if (unlocked) f
      else if (not(peerOK)) {
        if (f.state == "blocked") f else ABSENT_FLOW
      } else if (withTFOPayload or pinViolated or gatePending or mgrId == 0) {
        f
      } else {
        mkPending(peers.get(dst), now)
      }
    val accepted =
      unlocked or (peerOK and not(withTFOPayload) and not(pinViolated) and not(gatePending) and mgrId > 0)
    val act =
      if (unlocked) "syn_unlocked_accept"
      else if (not(peerOK)) "syn_unknown_peer_drop"
      else if (withTFOPayload) "syn_tfo_payload_drop"
      else if (pinViolated or gatePending or mgrId == 0) "syn_gated_drop"
      else "syn_pending_accept"
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' =
        if (act == "syn_pending_accept") sweepPending(flows, now).put(fid, nextFlow)
        else flows.put(fid, nextFlow),
      lastInput' = inp,
      lastAction' = act,
      lastResult' = if (accepted) "accept" else "drop",
      lastInjectedOutbound' = if (accepted) 1 else 0,
      lastInjectedRST' = 0
    }
  }

  action sendClientHelloPart1(fid: str, sni: str, badSeq: bool): bool = {
    val inp = { ...ZERO_INPUT, op: "send_ch_part1", flow: fid, sni: sni, badSeq: badSeq }
    val dst = flowDstIP(fid)
    val f = flows.get(fid)
    val unlocked = not(locked) and not(gatePending)
    val peerOK = dst.in(peers.keys())
    val ev: DataEval =
      if (unlocked) {
        { nextFlow: f, actionName: "ch1_unlocked_accept", result: "accept", outCount: 1, rstCount: 0 }
      } else if (not(peerOK)) {
        evalBlockedOrAbsentData(f, now)
      } else if (f.state == "verified") {
        evalVerifiedData(f, peers.get(dst), false, zone, now, stateGen, revokedSites, revokedPeers, pinViolated, gatePending, mgrId)
      } else if (f.state == "pending") {
        val dstPub = peers.get(dst)
        val pendingBad =
          (now - f.lastSeen > PENDING_IDLE_TIMEOUT)
          or (dstPub != f.targetPub)
          or pinViolated
          or gatePending
          or (mgrId == 0)
        if (pendingBad) {
          { nextFlow: mkBlocked(now, false), actionName: "ch1_pending_invalid_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else if (badSeq) {
          { nextFlow: mkBlocked(now, false), actionName: "ch1_bad_seq_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else if (f.hasPart1) {
          if (sni == f.pendingSNI) {
            { nextFlow: { ...f, lastSeen: now }, actionName: "ch1_dup_retransmit_drop", result: "drop", outCount: 0, rstCount: 0 }
          } else {
            { nextFlow: mkBlocked(now, false), actionName: "ch1_overlap_tamper_rst", result: "drop", outCount: 0, rstCount: 1 }
          }
        } else {
          {
            nextFlow: { ...f, hasPart1: true, pendingSNI: sni, lastSeen: now },
            actionName: "ch1_buffered",
            result: "drop",
            outCount: 0,
            rstCount: 0
          }
        }
      } else {
        evalBlockedOrAbsentData(f, now)
      }
    val markedBlocked =
      ev.actionName.in(Set(
        "verified_data_rejected_rst",
        "ch1_pending_invalid_rst",
        "ch1_bad_seq_rst",
        "ch1_overlap_tamper_rst",
        "unknown_data_rejected_rst"
      ))
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = putFlowMarkBlockedAware(flows, fid, ev.nextFlow, markedBlocked, now),
      lastInput' = inp,
      lastAction' = ev.actionName,
      lastResult' = ev.result,
      lastInjectedOutbound' = ev.outCount,
      lastInjectedRST' = ev.rstCount
    }
  }

  action sendClientHelloPart2(fid: str, sni: str, withFin: bool, badSeq: bool): bool = {
    val inp = { ...ZERO_INPUT, op: "send_ch_part2", flow: fid, sni: sni, withFin: withFin, badSeq: badSeq }
    val dst = flowDstIP(fid)
    val f = flows.get(fid)
    val unlocked = not(locked) and not(gatePending)
    val peerOK = dst.in(peers.keys())
    val pendingCompleteOK =
      not(unlocked) and peerOK and f.state == "pending"
      and not(badSeq)
      and not(now - f.lastSeen > PENDING_IDLE_TIMEOUT)
      and (peers.get(dst) == f.targetPub)
      and not(pinViolated)
      and not(gatePending)
      and (mgrId > 0)
    val effectiveSNI = if (f.hasPart1) f.pendingSNI else sni
    val sniValid =
      pendingCompleteOK and isSNIAuthorized(
        effectiveSNI, peers.get(dst), zone, now,
        revokedSites, revokedPeers, pinViolated, gatePending, mgrId
      )
    val nextQueue: FlushBatch =
      if (sniValid and f.hasPart1 and not(flushQueue.active)) {
        {
          active: true,
          gen: flushGen,
          dstIP: dst,
          targetPub: peers.get(dst),
          sni: effectiveSNI,
          flow: fid
        }
      } else {
        flushQueue
      }
    val ev: DataEval =
      if (unlocked) {
        { nextFlow: f, actionName: "ch2_unlocked_accept", result: "accept", outCount: 1, rstCount: 0 }
      } else if (not(peerOK)) {
        evalBlockedOrAbsentData(f, now)
      } else if (f.state == "verified") {
        evalVerifiedData(f, peers.get(dst), withFin, zone, now, stateGen, revokedSites, revokedPeers, pinViolated, gatePending, mgrId)
      } else if (f.state == "pending") {
        if (not(pendingCompleteOK)) {
          { nextFlow: mkBlocked(now, false), actionName: if (badSeq) "ch2_bad_seq_rst" else "ch2_pending_invalid_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else if (not(sniValid)) {
          { nextFlow: mkBlocked(now, false), actionName: "ch2_sni_rejected_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else if (f.hasPart1 and flushQueue.active) {
          // Fail closed on async flushCh overflow: never promote to verified; block + RST|ACK.
          { nextFlow: mkBlocked(now, false), actionName: "ch2_multi_flush_overflow_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else {
          val promoted =
            if (withFin) ABSENT_FLOW
            else mkVerified(peers.get(dst), effectiveSNI, stateGen, now)
          if (f.hasPart1) {
            {
              nextFlow: promoted,
              actionName: if (withFin) "ch2_multi_fin_queued" else "ch2_multi_verified_queued",
              result: "drop",
              outCount: 0,
              rstCount: 0
            }
          } else {
            {
              nextFlow: promoted,
              actionName: if (withFin) "ch2_single_fin_accept" else "ch2_single_verified_accept",
              result: "accept",
              outCount: 1,
              rstCount: 0
            }
          }
        }
      } else {
        evalBlockedOrAbsentData(f, now)
      }
    val markedBlocked =
      ev.actionName.in(Set(
        "verified_data_rejected_rst",
        "ch2_bad_seq_rst",
        "ch2_pending_invalid_rst",
        "ch2_sni_rejected_rst",
        "ch2_multi_flush_overflow_rst",
        "unknown_data_rejected_rst"
      ))
    val insertedVerified =
      ev.actionName.in(Set("ch2_multi_verified_queued", "ch2_single_verified_accept"))
    val nextFlows =
      if (insertedVerified) sweepExpiredFinVerified(flows, now).put(fid, ev.nextFlow)
      else putFlowMarkBlockedAware(flows, fid, ev.nextFlow, markedBlocked, now)
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = nextQueue,
      flows' = nextFlows,
      lastInput' = inp,
      lastAction' = ev.actionName,
      lastResult' = ev.result,
      lastInjectedOutbound' = ev.outCount,
      lastInjectedRST' = ev.rstCount
    }
  }

  action runAsyncFlush: bool = {
    val inp = { ...ZERO_INPUT, op: "run_async_flush" }
    val ok = flushQueue.active and canFlushBatchPure(
      flushQueue, flushGen, locked, gatePending, pinViolated, mgrId,
      peers, zone, now, revokedSites, revokedPeers
    )
    val act =
      if (not(flushQueue.active)) "flush_empty"
      else if (ok) "flush_injected"
      else "flush_dropped_stale"
    val res =
      if (not(flushQueue.active)) "noop"
      else if (ok) "injected"
      else "drop"
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = EMPTY_FLUSH,
      flows' = flows,
      lastInput' = inp,
      lastAction' = act,
      lastResult' = res,
      lastInjectedOutbound' = if (ok) 2 else 0,
      lastInjectedRST' = 0
    }
  }

  action sendAppData(fid: str, bareAck: bool, withFin: bool): bool = {
    val inp = { ...ZERO_INPUT, op: "send_app_data", flow: fid, bareAck: bareAck, withFin: withFin }
    val dst = flowDstIP(fid)
    val f = flows.get(fid)
    val unlocked = not(locked) and not(gatePending)
    val peerOK = dst.in(peers.keys())
    val ev: DataEval =
      if (unlocked) {
        { nextFlow: f, actionName: "app_unlocked_accept", result: "accept", outCount: 1, rstCount: 0 }
      } else if (not(peerOK)) {
        if (f.state == "blocked" and now - f.blockedAt <= BLOCKED_FLOW_TTL) {
          if (f.needRST) {
            { nextFlow: { ...f, needRST: false }, actionName: "no_peer_blocked_oneshot_rst", result: "drop", outCount: 0, rstCount: 1 }
          } else {
            { nextFlow: f, actionName: "no_peer_blocked_silent_drop", result: "drop", outCount: 0, rstCount: 0 }
          }
        } else if (not(bareAck) or f.state == "verified") {
          { nextFlow: mkBlocked(now, false), actionName: "no_peer_rejected_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else {
          { nextFlow: ABSENT_FLOW, actionName: "no_peer_bare_drop", result: "drop", outCount: 0, rstCount: 0 }
        }
      } else if (bareAck) {
        if (f.state == "blocked" and now - f.blockedAt <= BLOCKED_FLOW_TTL) {
          if (f.needRST) {
            { nextFlow: { ...f, needRST: false }, actionName: "blocked_ack_oneshot_rst", result: "drop", outCount: 0, rstCount: 1 }
          } else {
            { nextFlow: f, actionName: "blocked_ack_silent_drop", result: "drop", outCount: 0, rstCount: 0 }
          }
        } else if (f.state == "blocked") {
          { nextFlow: ABSENT_FLOW, actionName: "blocked_expired_ack_drop", result: "drop", outCount: 0, rstCount: 0 }
        } else if (f.state == "pending") {
          val dstPub = peers.get(dst)
          val bad =
            (now - f.lastSeen > PENDING_IDLE_TIMEOUT)
            or (dstPub != f.targetPub)
            or pinViolated
            or gatePending
            or (mgrId == 0)
          if (bad) {
            { nextFlow: mkBlocked(now, false), actionName: "pending_ack_invalid_drop", result: "drop", outCount: 0, rstCount: 0 }
          } else if (withFin) {
            { nextFlow: ABSENT_FLOW, actionName: "pending_fin_accept", result: "accept", outCount: 1, rstCount: 0 }
          } else {
            { nextFlow: { ...f, lastSeen: now }, actionName: "pending_ack_accept", result: "accept", outCount: 1, rstCount: 0 }
          }
        } else if (f.state == "verified") {
          if (f.finSeen >= 0 and now - f.finSeen > VERIFIED_FIN_GRACE) {
            { nextFlow: ABSENT_FLOW, actionName: "verified_fin_grace_expired_drop", result: "drop", outCount: 0, rstCount: 0 }
          } else {
            val dstPub = peers.get(dst)
            val baseValid = dstPub == f.verifiedPub and not(pinViolated) and not(gatePending) and mgrId > 0
            val needsReverify = (stateGen != f.verifiedGen) or (now - f.verifiedAt >= VERIFIED_REVERIFY_TTL)
            val reverifyOK =
              if (not(baseValid)) false
              else if (not(needsReverify)) true
              else isSNIAuthorized(f.sni, dstPub, zone, now, revokedSites, revokedPeers, pinViolated, gatePending, mgrId)
            if (not(reverifyOK)) {
              { nextFlow: mkBlocked(now, false), actionName: "verified_ack_rejected_rst", result: "drop", outCount: 0, rstCount: 1 }
            } else {
              val updated: FlowState = {
                ...f,
                verifiedGen: if (needsReverify) stateGen else f.verifiedGen,
                verifiedAt: if (needsReverify) now else f.verifiedAt,
                finSeen: if (withFin and f.finSeen < 0) now else f.finSeen
              }
              {
                nextFlow: updated,
                actionName: if (withFin) "verified_fin_accept" else "verified_ack_accept",
                result: "accept",
                outCount: 1,
                rstCount: 0
              }
            }
          }
        } else {
          { nextFlow: ABSENT_FLOW, actionName: "unknown_ack_drop", result: "drop", outCount: 0, rstCount: 0 }
        }
      } else {
        // Non-empty app data segment
        if (f.state == "verified") {
          evalVerifiedData(f, peers.get(dst), withFin, zone, now, stateGen, revokedSites, revokedPeers, pinViolated, gatePending, mgrId)
        } else if (f.state == "pending") {
          // Out-of-sequence app data on a pending flow rejects the flow with RST|ACK.
          { nextFlow: mkBlocked(now, false), actionName: "pending_app_data_rejected_rst", result: "drop", outCount: 0, rstCount: 1 }
        } else {
          evalBlockedOrAbsentData(f, now)
        }
      }
    val markedBlocked =
      ev.actionName.in(Set(
        "no_peer_rejected_rst",
        "pending_ack_invalid_drop",
        "verified_ack_rejected_rst",
        "verified_data_rejected_rst",
        "pending_app_data_rejected_rst",
        "unknown_data_rejected_rst"
      ))
    all {
      recordPrev,
      now' = now,
      zone' = zone,
      peers' = peers,
      locked' = locked,
      gatePending' = gatePending,
      pinViolated' = pinViolated,
      mgrId' = mgrId,
      nextMgrId' = nextMgrId,
      stateGen' = stateGen,
      revokedSites' = revokedSites,
      revokedPeers' = revokedPeers,
      revlogLeases' = revlogLeases,
      flushGen' = flushGen,
      flushQueue' = flushQueue,
      flows' = putFlowMarkBlockedAware(flows, fid, ev.nextFlow, markedBlocked, now),
      lastInput' = inp,
      lastAction' = ev.actionName,
      lastResult' = ev.result,
      lastInjectedOutbound' = ev.outCount,
      lastInjectedRST' = ev.rstCount
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Nondeterministic Step Relation (Bounded Model Checking / Random Walks)
  // ---------------------------------------------------------------------------

  action step = any {
    {
      nondet d = Set(1, 6, 31).oneOf()
      advanceClock(d)
    },
    {
      nondet l = Set(true, false).oneOf()
      nondet g = Set(true, false).oneOf()
      nondet pv = Set(true, false).oneOf()
      nondet mc = Set(true, false).oneOf()
      setLockState(l, g, pv, mc)
    },
    {
      nondet z = ALL_ZONES.oneOf()
      nondet p1 = PEER_OPT_PUBS.oneOf()
      nondet p2 = PEER_OPT_PUBS.oneOf()
      updatePen(z, p1, p2)
    },
    {
      nondet target = VALID_SNIS.oneOf()
      revokeSiteOrPeer("site", target)
    },
    {
      nondet target = PEER_PUBS.oneOf()
      revokeSiteOrPeer("peer", target)
    },
    purgeInvalidVerifiedFlows,
    {
      nondet ip = ALL_IPS.oneOf()
      nondet pub = PEER_PUBS.oneOf()
      allowRevLogTarget(ip, pub)
    },
    {
      nondet ip = ALL_IPS.oneOf()
      nondet pub = PEER_PUBS.oneOf()
      releaseRevLogTarget(ip, pub)
    },
    {
      nondet ip = ALL_IPS.oneOf()
      nondet pk = ALL_NON443_PROTOS.oneOf()
      sendNon443OrUDPOrICMP(ip, pk)
    },
    {
      nondet fid = ALL_FLOWS.oneOf()
      nondet tfo = Set(true, false).oneOf()
      sendTCPSYN(fid, tfo)
    },
    {
      nondet fid = ALL_FLOWS.oneOf()
      nondet sni = ALL_SNIS.oneOf()
      nondet bad = Set(true, false).oneOf()
      sendClientHelloPart1(fid, sni, bad)
    },
    {
      nondet fid = ALL_FLOWS.oneOf()
      nondet sni = ALL_SNIS.oneOf()
      nondet fin = Set(true, false).oneOf()
      nondet bad = Set(true, false).oneOf()
      sendClientHelloPart2(fid, sni, fin, bad)
    },
    runAsyncFlush,
    {
      nondet fid = ALL_FLOWS.oneOf()
      nondet bare = Set(true, false).oneOf()
      nondet fin = Set(true, false).oneOf()
      sendAppData(fid, bare, fin)
    }
  }

  // ---------------------------------------------------------------------------
  // 6. Non-Tautological Safety Invariants (Keyed on lastInput + Pre-Step Ghost)
  // ---------------------------------------------------------------------------

  // 1. Async flush NEVER injects buffered ClientHello packets after peer swap,
  //    peer removal, pin violation, gatePending, manager swap, flushGen mismatch,
  //    revocation, or attestation expiry; flushCh overflow fails closed without
  //    promoting the flow to verified.
  val invNoUnauthorizedFlushAfterSwap: bool = and {
    (lastInput.op == "run_async_flush" and prevFlushQueue.active and (
      prevFlushQueue.gen != prevFlushGen
      or prevPinViolated
      or prevGatePending
      or prevMgrId == 0
      or not(prevFlushQueue.dstIP.in(prevPeers.keys()))
      or prevPeers.get(prevFlushQueue.dstIP) != prevFlushQueue.targetPub
      or not(isSNIAuthorized(
        prevFlushQueue.sni, prevFlushQueue.targetPub, prevZone, prevNow,
        prevRevokedSites, prevRevokedPeers, prevPinViolated, prevGatePending, prevMgrId
      ))
    )).implies(
      lastInjectedOutbound == 0 and lastResult == "drop" and not(flushQueue.active)
    ),
    (lastInput.op == "send_ch_part2"
      and prevFlushQueue.active
      and (prevLocked or prevGatePending)
      and prevFlows.get(lastInput.flow).state == "pending"
      and prevFlows.get(lastInput.flow).hasPart1).implies(
      flows.get(lastInput.flow).state == "blocked"
      and lastInjectedOutbound == 0
      and lastInjectedRST == 1
    ),
    (lastInput.op == "update_pen" and (
      (lastInput.zone != "" and lastInput.zone != prevZone)
      or mkPeers(lastInput.ip1Pub, lastInput.ip2Pub) != prevPeers
    )).implies(flushGen > prevFlushGen),
    (lastInput.op == "set_lock_state" and lastInput.mgrChanged and lastInput.locked and prevMgrId > 0).implies(
      flushGen > prevFlushGen
      and ALL_FLOWS.forall(fid => flows.get(fid).state == "absent")
    )
  }

  // 2. When gatePending or pinViolated, zero non-revlog data plane packets ever
  //    leave outbound (and when pinViolated, even :41645 revlog is blocked).
  val invNoDataPlaneLeakWhenGated: bool = and {
    prevPinViolated.implies(lastInjectedOutbound == 0),
    (prevGatePending and not(prevPinViolated) and lastInjectedOutbound > 0).implies(and {
      lastInput.op == "send_non443",
      lastInput.protoKind == PROTO_REVLOG,
      isRevLogAllowed(lastInput.dstIP, prevPeers, prevRevlogLeases, prevRevokedPeers, prevPinViolated, prevMgrId)
    })
  }

  // 3. When locked or gatePending, non-443/UDP/QUIC/ICMP packets NEVER pass
  //    unless matching an active :41645 revlog lease to a live non-revoked peer.
  val invNon443BlockedWhenLocked: bool =
    (lastInput.op == "send_non443" and (prevLocked or prevGatePending)).implies(and {
      (lastInput.protoKind != PROTO_REVLOG).implies(lastInjectedOutbound == 0 and lastResult == "drop"),
      (lastInput.protoKind == PROTO_REVLOG and lastInjectedOutbound > 0).implies(
        isRevLogAllowed(lastInput.dstIP, prevPeers, prevRevlogLeases, prevRevokedPeers, prevPinViolated, prevMgrId)
      )
    })

  // 4. TFO SYN-with-payload NEVER injects outbound when locked or gatePending.
  val invTFOSynPayloadBlocked: bool =
    (lastInput.op == "send_tcp_syn" and lastInput.withTFOPayload and (prevLocked or prevGatePending)).implies(
      lastInjectedOutbound == 0 and lastResult == "drop"
    )

  // 5. A verified ClientHello+FIN packet NEVER inserts a verified flow entry.
  val invClientHelloFINNotCached: bool =
    (lastInput.op == "send_ch_part2"
      and lastInput.withFin
      and (prevLocked or prevGatePending)
      and prevFlows.get(lastInput.flow).state == "pending").implies(
      flows.get(lastInput.flow).state != "verified"
    )

  // 6. On an active blocked flow, at most one RST|ACK is ever injected; once
  //    needRST is cleared, subsequent packets produce zero RST.
  val invBlockedOneShotRST: bool =
    (lastInput.op.in(Set("send_app_data", "send_ch_part1", "send_ch_part2"))
      and (prevLocked or prevGatePending)).implies({
      val pf = prevFlows.get(lastInput.flow)
      (pf.state == "blocked" and (prevNow - pf.blockedAt <= BLOCKED_FLOW_TTL)).implies(and {
        lastInjectedOutbound == 0,
        lastResult == "drop",
        if (pf.needRST) (
          lastInjectedRST == 1
          and flows.get(lastInput.flow).state == "blocked"
          and not(flows.get(lastInput.flow).needRST)
        ) else (
          lastInjectedRST == 0
        )
      })
    })

  // 7. Structural binding: while locked or gated, no pending or verified flow
  //    ever points at a removed or remapped peer IP.
  val invLivePeerFlowBinding: bool =
    (locked or gatePending).implies(
      ALL_FLOWS.forall(fid => {
        val f = flows.get(fid)
        val dst = flowDstIP(fid)
        and {
          (f.state == "verified").implies(dst.in(peers.keys()) and peers.get(dst) == f.verifiedPub),
          (f.state == "pending").implies(dst.in(peers.keys()) and peers.get(dst) == f.targetPub)
        }
      })
    )

  val allInvariants: bool = and {
    invNoUnauthorizedFlushAfterSwap,
    invNoDataPlaneLeakWhenGated,
    invNon443BlockedWhenLocked,
    invTFOSynPayloadBlocked,
    invClientHelloFINNotCached,
    invBlockedOneShotRST,
    invLivePeerFlowBinding
  }

  // ---------------------------------------------------------------------------
  // 7. Targeted Unit Scenarios (`quint test` & Go ITF Conformance Replay)
  // ---------------------------------------------------------------------------

  // Scenario 1: Headline async multi-segment ClientHello + interleaved UpdatePen IP-swap TOCTOU.
  run testAsyncFlushIPSwapTOCTOUTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .expect(lastResult == "accept" and flows.get(FLOW_1).state == "pending")
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0 and flows.get(FLOW_1).hasPart1)
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(lastResult == "drop" and flushQueue.active and flows.get(FLOW_1).state == "verified")
      .then(updatePen(ZONE_A, PUB_B, PUB_B))
      .expect(flushGen > prevFlushGen and flows.get(FLOW_1).state == "blocked" and flows.get(FLOW_1).needRST)
      .then(runAsyncFlush)
      .expect(lastAction == "flush_dropped_stale" and lastInjectedOutbound == 0 and not(flushQueue.active))
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastResult == "drop" and lastInjectedRST == 1 and not(flows.get(FLOW_1).needRST))
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastResult == "drop" and lastInjectedRST == 0 and allInvariants)

  // Scenario 2: Multi-segment PQ ClientHello with duplicate Part1 retransmission,
  //             valid async flush, no-op UpdatePen, and verified data/ACK fast path.
  run testMultiSegmentFlushAndVerifiedFastPathTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .expect(lastAction == "ch1_buffered")
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .expect(lastAction == "ch1_dup_retransmit_drop" and lastInjectedRST == 0 and flows.get(FLOW_1).state == "pending")
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(lastAction == "ch2_multi_verified_queued" and flushQueue.active)
      .then(runAsyncFlush)
      .expect(lastAction == "flush_injected" and lastInjectedOutbound == 2 and not(flushQueue.active))
      .then(runAsyncFlush)
      .expect(lastAction == "flush_empty" and lastInjectedOutbound == 0)
      .then(updatePen(ZONE_A, PUB_A, PUB_B))
      .expect(lastAction == "update_pen_noop" and flushGen == prevFlushGen and flows.get(FLOW_1).state == "verified")
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastAction == "verified_data_accept" and lastInjectedOutbound == 1)
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "verified_ack_accept" and lastInjectedOutbound == 1 and allInvariants)

  // Scenario 3: SetLockState manager-swap hardening + UpdatePen zone-change full reset.
  run testSetLockStateManagerSwapAndZoneChangeTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(lastAction == "ch2_single_verified_accept" and flows.get(FLOW_1).state == "verified")
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart1(FLOW_2, SNI_APP2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(flushQueue.active and flows.get(FLOW_2).state == "verified")
      .then(setLockState(true, false, false, true))
      .expect(lastAction == "set_lock_mgr_swap_reset" and flushGen > prevFlushGen and flows.get(FLOW_1).state == "absent" and flows.get(FLOW_2).state == "absent")
      .then(runAsyncFlush)
      .expect(lastAction == "flush_dropped_stale" and lastInjectedOutbound == 0)
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastAction == "unknown_data_rejected_rst" and lastInjectedRST == 1)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(flows.get(FLOW_1).state == "verified")
      .then(updatePen(ZONE_B, PUB_A, PUB_B))
      .expect(lastAction == "update_pen_zone_reset" and flushGen > prevFlushGen and flows.get(FLOW_1).state == "absent")
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(lastAction == "ch2_sni_rejected_rst" and lastInjectedRST == 1)
      .then(updatePen(ZONE_A, PUB_A, PUB_B))
      .expect(lastAction == "update_pen_zone_reset" and allInvariants)

  // Scenario 4: Unlocked pass-through, gatePending isolation, and live pinViolated latch.
  run testGatePendingAndPinViolationIsolationTest =
    init
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_TCP80))
      .expect(lastResult == "accept" and lastInjectedOutbound == 1)
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_UDP_QUIC))
      .expect(lastResult == "accept" and lastInjectedOutbound == 1)
      .then(setLockState(false, true, false, false))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_TCP80))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(sendTCPSYN(FLOW_1, false))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(allowRevLogTarget(IP_1, PUB_A))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(setLockState(true, true, false, false))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastAction == "revlog_41645_accept" and lastInjectedOutbound == 1)
      .then(sendTCPSYN(FLOW_1, false))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(flows.get(FLOW_1).state == "verified")
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart1(FLOW_2, SNI_APP2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(flushQueue.active)
      .then(setLockState(true, false, true, false))
      .expect(lastAction == "set_lock_pin_violated_latch" and pinViolated)
      .then(runAsyncFlush)
      .expect(lastAction == "flush_dropped_stale" and lastInjectedOutbound == 0)
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastResult == "drop" and lastInjectedRST == 1)
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastResult == "drop" and lastInjectedRST == 0 and allInvariants)

  // Scenario 5: Non-443/UDP/ICMP drops and ref-counted :41645 revlog leases + peer revocation.
  run testRevLogLeasesAndNon443BlockingTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_TCP80))
      .expect(lastResult == "drop")
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_UDP_QUIC))
      .expect(lastResult == "drop")
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_ICMP))
      .expect(lastResult == "drop")
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop")
      .then(allowRevLogTarget(IP_1, PUB_B))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop")
      .then(allowRevLogTarget(IP_1, PUB_A))
      .then(allowRevLogTarget(IP_1, PUB_A))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "accept" and lastInjectedOutbound == 1)
      .then(releaseRevLogTarget(IP_1, PUB_A))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "accept" and lastInjectedOutbound == 1)
      .then(releaseRevLogTarget(IP_1, PUB_A))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0)
      .then(allowRevLogTarget(IP_1, PUB_A))
      .then(revokeSiteOrPeer("peer", PUB_A))
      .then(sendNon443OrUDPOrICMP(IP_1, PROTO_REVLOG))
      .expect(lastResult == "drop" and lastInjectedOutbound == 0 and allInvariants)

  // Scenario 6: TFO SYN-with-payload, forward gap, tampered overlap, invalid/mismatched SNI.
  run testTFOSynOverlapGapAndInvalidSNITest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, true))
      .expect(lastAction == "syn_tfo_payload_drop" and lastInjectedOutbound == 0 and flows.get(FLOW_1).state == "absent")
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, true))
      .expect(lastAction == "ch1_bad_seq_rst" and lastInjectedRST == 1 and flows.get(FLOW_1).state == "blocked")
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastAction == "blocked_data_silent_drop" and lastInjectedRST == 0)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP2, false))
      .expect(lastAction == "ch1_overlap_tamper_rst" and lastInjectedRST == 1)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_INVALID, false, false))
      .expect(lastAction == "ch2_sni_rejected_rst" and lastInjectedRST == 1)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP2, false, false))
      .expect(lastAction == "ch2_sni_rejected_rst" and lastInjectedRST == 1 and allInvariants)

  // Scenario 7: Single-segment & multi-segment ClientHello+FIN skipping verified cache + 5s FIN grace.
  run testClientHelloFINNotCachedAndFinGraceTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, true, false))
      .expect(lastAction == "ch2_single_fin_accept" and lastInjectedOutbound == 1 and flows.get(FLOW_1).state == "absent")
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "unknown_ack_drop" and lastInjectedRST == 0)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, true, false))
      .expect(lastAction == "ch2_multi_fin_queued" and flushQueue.active and flows.get(FLOW_1).state == "absent")
      .then(runAsyncFlush)
      .expect(lastAction == "flush_injected" and lastInjectedOutbound == 2)
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(flows.get(FLOW_2).state == "verified")
      .then(sendAppData(FLOW_2, true, true))
      .expect(lastAction == "verified_fin_accept" and flows.get(FLOW_2).finSeen == now)
      .then(advanceClock(1))
      .then(sendAppData(FLOW_2, true, false))
      .expect(lastAction == "verified_ack_accept" and lastInjectedOutbound == 1)
      .then(advanceClock(6))
      .then(sendAppData(FLOW_2, true, false))
      .expect(lastAction == "verified_fin_grace_expired_drop" and flows.get(FLOW_2).state == "absent" and allInvariants)

  // Scenario 8: Live revocation via bare ACK, proactive PurgeInvalidVerifiedFlows,
  //             one-shot RST on blocked flow, and 30s blocked TTL expiry.
  run testRevocationPurgeAndBlockedOneShotRSTTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .then(revokeSiteOrPeer("site", SNI_APP1))
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "verified_ack_rejected_rst" and lastInjectedRST == 1)
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "blocked_ack_silent_drop" and lastInjectedRST == 0)
      .then(revokeSiteOrPeer("peer", PUB_B))
      .then(purgeInvalidVerifiedFlows)
      .expect(lastAction == "purge_evicted" and flushGen > prevFlushGen and flows.get(FLOW_2).state == "blocked" and flows.get(FLOW_2).needRST)
      .then(sendAppData(FLOW_2, true, false))
      .expect(lastAction == "blocked_ack_oneshot_rst" and lastInjectedRST == 1 and not(flows.get(FLOW_2).needRST))
      .then(sendAppData(FLOW_2, false, false))
      .expect(lastAction == "blocked_data_silent_drop" and lastInjectedRST == 0)
      .then(advanceClock(31))
      .then(sendAppData(FLOW_2, true, false))
      .expect(lastAction == "blocked_expired_ack_drop" and flows.get(FLOW_2).state == "absent" and allInvariants)

  // Scenario 9: Pending idle timeout (> 5s), 30s verified reverify TTL attestation expiry,
  //             and live revocation cancelling queued multi-segment ClientHello+FIN flush.
  run testPendingTimeoutReverifyExpiryAndQueuedRevokeTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(advanceClock(6))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .expect(lastAction == "ch1_pending_invalid_rst" and lastInjectedRST == 1)
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(flows.get(FLOW_2).state == "verified")
      .then(advanceClock(31))
      .then(sendAppData(FLOW_2, false, false))
      .expect(lastAction == "verified_data_accept" and flows.get(FLOW_2).verifiedAt == now)
      .then(advanceClock(31))
      .then(sendAppData(FLOW_2, false, false))
      .expect(lastAction == "verified_data_rejected_rst" and lastInjectedRST == 1)
      .then(sendAppData(FLOW_2, false, false))
      .expect(lastAction == "blocked_data_silent_drop" and lastInjectedRST == 0)
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, true, false))
      .expect(flushQueue.active and flows.get(FLOW_1).state == "absent")
      .then(revokeSiteOrPeer("site", SNI_APP1))
      .then(purgeInvalidVerifiedFlows)
      .expect(lastAction == "purge_noop")
      .then(runAsyncFlush)
      .expect(lastAction == "flush_dropped_stale" and lastInjectedOutbound == 0 and allInvariants)

  // Scenario 10: Async flushCh overflow fails closed (never cached as verified, emits RST|ACK),
  //              and queued ClientHello whose attestation expires while queued (unchanged stateGen
  //              and flushGen) is dropped by runAsyncFlush.
  run testQueuedFlushExpiryAndOverflowFailClosedTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart1(FLOW_1, SNI_APP1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(lastAction == "ch2_multi_verified_queued" and flushQueue.active and flows.get(FLOW_1).state == "verified")
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart1(FLOW_2, SNI_APP2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(
        lastAction == "ch2_multi_flush_overflow_rst"
        and lastInjectedOutbound == 0
        and lastInjectedRST == 1
        and flows.get(FLOW_2).state == "blocked"
        and not(flows.get(FLOW_2).needRST)
        and flushQueue.active
      )
      .then(sendAppData(FLOW_2, false, false))
      .expect(lastAction == "blocked_data_silent_drop" and lastInjectedRST == 0)
      .then(runAsyncFlush)
      .expect(lastAction == "flush_injected" and lastInjectedOutbound == 2 and not(flushQueue.active))
      .then(sendTCPSYN(FLOW_2, false))
      .then(sendClientHelloPart1(FLOW_2, SNI_APP2, false))
      .then(sendClientHelloPart2(FLOW_2, SNI_APP2, false, false))
      .expect(lastAction == "ch2_multi_verified_queued" and flushQueue.active and flows.get(FLOW_2).state == "verified")
      .then(advanceClock(31))
      .then(advanceClock(31))
      .expect(now >= APP2_EXPIRY and stateGen == prevStateGen and flushGen == prevFlushGen)
      .then(runAsyncFlush)
      .expect(lastAction == "flush_dropped_stale" and lastInjectedOutbound == 0 and not(flushQueue.active) and allInvariants)

  // Scenario 11: Peer removal via UpdatePen purges verified flow to blocked(needRST=true)
  //              and enforces one-shot RST|ACK on missing-peer (!peerOK) packets.
  run testPeerRemovalBlockedOneShotRSTTest =
    init
      .then(setLockState(true, false, false, false))
      .then(sendTCPSYN(FLOW_1, false))
      .then(sendClientHelloPart2(FLOW_1, SNI_APP1, false, false))
      .expect(flows.get(FLOW_1).state == "verified")
      .then(updatePen(ZONE_A, "", PUB_B))
      .expect(flushGen > prevFlushGen and flows.get(FLOW_1).state == "blocked" and flows.get(FLOW_1).needRST)
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "no_peer_blocked_oneshot_rst" and lastInjectedRST == 1 and not(flows.get(FLOW_1).needRST))
      .then(sendAppData(FLOW_1, false, false))
      .expect(lastAction == "no_peer_blocked_silent_drop" and lastInjectedRST == 0)
      .then(sendAppData(FLOW_1, true, false))
      .expect(lastAction == "no_peer_blocked_silent_drop" and lastInjectedRST == 0 and allInvariants)
}
