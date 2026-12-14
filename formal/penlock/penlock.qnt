// Hogman Pen Lock — Formal Protocol Model (Quint)
//
// Models all three formal verification targets from docs/security/pen-lock.md (Section 8)
// under an explicit Byzantine control-plane adversary:
//   1. AUM + RevocationLog + RemoveKey + autoResign + B2 Restore + Clock Watermark
//   2. SiteAttestation namespace isolation, owner transfer, I-111 handoff & tombstone
//   3. Genesis K_boot ceremony, non-first genesis pin & fail-open lock-pin guard
//
// Run offline (no network) with the SHA-pinned Quint TypeScript backend:
//   quint typecheck formal/penlock/penlock.qnt
//   quint test --backend typescript --seed 1 formal/penlock/penlock.qnt
//   quint run --backend typescript --max-samples=2000 --max-steps=30 --invariant=allInvariants formal/penlock/penlock.qnt

module penlock {
  // ---------------------------------------------------------------------------
  // 1. Protocol Constants & Finite Domain
  // ---------------------------------------------------------------------------

  pure val PEN_ZONE: str = "example.pen"
  pure val WRONG_PEN_ZONE: str = "other.pen"
  pure val STATE_ID: str = "state-id-gen-1"
  pure val WRONG_STATE_ID: str = "state-id-gen-2"

  pure val SKEW_WINDOW: int = 300       // +/- 5 minutes (seconds)
  pure val MAX_TTL: int = 15552000      // 180 days (seconds)
  pure val B2_RPO: int = 86400          // 24 hours (seconds)
  pure val START_TIME: int = 1700000000 // Base Unix timestamp

  pure val HOSTS: Set[str] = Set("H1", "H2", "Caller", "Owner2")
  pure val SERVER_HOSTS: Set[str] = Set("H1", "H2")
  pure val ALL_SIGNERS: Set[str] = Set("K_boot", "K1", "K2", "K3", "K_evil")

  // ---------------------------------------------------------------------------
  // 2. Types
  // ---------------------------------------------------------------------------

  type FQDNMeta = {
    scope: str,        // "top_level" | "member_scoped" | "reserved"
    ownerHandle: str,  // "" unless member_scoped
    isReserved: bool
  }

  type AUM = {
    hash: str,
    parent: str,       // "" for genesis checkpoint
    kind: str,         // "checkpoint" | "add_key" | "remove_key"
    addedKeys: Set[str],
    removedKeys: Set[str],
    weight: int,
    signer: str,
    disablementOk: bool,
    sigValid: bool
  }

  type RevTarget = {
    targetType: str,   // "member" | "member_pubkey" | "node_pubkey" | "site"
    memberId: str,
    pubkey: str,
    fqdn: str,
    minRoleEpoch: int, // 0 = permanent member kick; > 0 = clock-free demotion floor
    minSiteSeq: int    // 0 = revoke all bindings for fqdn; > 0 = reject site_seq < minSiteSeq
  }

  type RevEntry = {
    entryHash: str,
    penZone: str,
    tkaStateId: str,
    signerKeyId: str,
    seq: int,
    prevHash: str,     // "0" for seq == 1
    keyAddedAum: str,  // genesis or AddKey AUM that introduced signerKeyId
    issuedAt: int,
    targets: Set[RevTarget],
    sigValid: bool
  }

  type SignerRevState = {
    maxSeq: int,
    lastHash: str,
    seenEntries: Set[RevEntry],
    hasGap: bool,
    equivocated: bool
  }

  type MemberDelegation = {
    id: str,
    penZone: str,
    tkaStateId: str,
    memberId: str,
    handle: str,
    memberPubkey: str,
    allowedKinds: Set[str],
    tkaHead: str,
    issuedAt: int,
    expiresAt: int,
    signerKeyId: str,
    sigValid: bool
  }

  type DeviceAttestation = {
    id: str,
    penZone: str,
    tkaStateId: str,
    nodePubkey: str,
    memberId: str,
    handle: str,
    kind: str,         // "personal" | "server"
    hasRole: bool,
    role: str,         // "member" | "admin" | "owner" | ""
    roleEpoch: int,
    tkaHead: str,
    issuedAt: int,
    expiresAt: int,
    signerKeyId: str,
    isDelegated: bool,
    delegationId: str,
    sigValid: bool,
    autoResignSourceId: str // "" if human-issued; else parent DeviceAttestation.id
  }

  type SiteAttestation = {
    id: str,
    penZone: str,
    tkaStateId: str,
    fqdn: str,
    nodePubkey: str,   // "" for signed unshare tombstone
    memberId: str,
    siteSeq: int,
    ownerOverride: bool,
    tkaHead: str,
    issuedAt: int,
    expiresAt: int,
    signerKeyId: str,
    isDelegated: bool,
    delegationId: str,
    sigValid: bool
  }

  type SiteBinding = {
    siteId: str,
    fqdn: str,
    nodePubkey: str,
    memberId: str,
    siteSeq: int,
    ownerOverride: bool,
    isTombstone: bool,
    signerKeyId: str,
    isDelegated: bool,
    delegationId: str,
    tkaHead: str,
    issuedAt: int,
    expiresAt: int
  }

  type Verdict = {
    allow: bool,
    reason: str
  }

  type HostState = {
    penZone: str,
    tkaStateId: str,
    pinned: bool,
    pinnedGenesisHash: str,
    bTkaInitialized: bool,
    tkaEnabled: bool,
    closed: bool,
    aumMap: str -> AUM,
    headHash: str,
    rootAumHash: str,
    canonicalChain: Set[str],
    activeKeys: Set[str],
    permanentlyRemovedKeys: Set[str],
    entriesAtRemoval: str -> Set[str],         // ghost: signer -> entryHashes accepted before RemoveKey
    now: int,
    ownerWatermark: int,
    maxValidOwnerContrib: int,                 // ghost: max min(issuedAt, now) over direct Owner artifacts with issuedAt <= now + 5m
    revLog: str -> SignerRevState,
    persistedRevocations: Set[RevTarget],
    everAcceptedRevocations: Set[RevTarget],   // ghost: monotonic union of all accepted RevTargets
    delegations: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation,
    siteBindings: str -> SiteBinding,
    directSites: str -> SiteAttestation,       // dual-slot cache: direct:<fqdn>
    memberSites: str -> SiteAttestation,       // dual-slot cache: member:<fqdn>
    maxSiteSeq: str -> int,
    ownerOverrideSeq: str -> int,
    l1SignedBy: str -> Set[str]                // nodePubkey -> TKA keys that signed its L1 NKS
  }

  type GenesisActorState = {
    stage: str,                // "idle" | "up_done" | "init_sent" | "ready" | "closed_tamper"
    pinned: bool,
    pinnedGenesisHash: str,
    bTkaInitialized: bool,
    tkaEnabled: bool,
    closed: bool,
    activeKeys: Set[str],
    permanentlyRemovedKeys: Set[str],
    injectedNeedSigs: Set[str],
    peerL1Signers: str -> Set[str],
    attackSeen: str            // "" | "pre_sent_tka" | "swapped_genesis" | "injected_need_sigs"
  }

  type JoinerActorState = {
    stage: str,                // "idle" | "ready" | "closed_pin_mismatch"
    expectedGenesisHash: str,
    pinned: bool,
    pinnedGenesisHash: str,
    bTkaInitialized: bool,
    tkaEnabled: bool,
    closed: bool,
    rootAumHash: str,
    attackSeen: str            // "" | "fake_genesis" | "tka_disabled"
  }

  type SiteAutoResignRecord = {
    sourceId: str,
    sourceIsDelegated: bool,
    newIsDelegated: bool,
    sourceSeq: int,
    newSeq: int,
    fqdn: str,
    nodePubkey: str,
    ownerOverride: bool
  }

  type ControlState = {
    aums: str -> AUM,
    revs: Set[RevEntry],
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation,
    siteAtts: str -> SiteAttestation,
    siteAutoResigns: str -> SiteAutoResignRecord,
    snapshotAums: str -> AUM,
    snapshotRevs: Set[RevEntry],
    snapshotSiteAtts: str -> SiteAttestation,
    k1NextSeq: int,
    k1LastHash: str,
    k2NextSeq: int,
    k2LastHash: str,
    k2Stolen: bool,
    rolledBack: bool
  }

  type StepTrace = {
    op: str,
    actor: str,
    artifactId: str,
    fqdn: str,
    targetNode: str,
    sni: str,
    clockNow: int,
    detail: str,
    expectedAllow: bool,
    expectedReason: str,
    aum: Set[AUM],
    revEntry: Set[RevEntry],
    delegation: Set[MemberDelegation],
    deviceAtt: Set[DeviceAttestation],
    siteAtt: Set[SiteAttestation]
  }

  // ---------------------------------------------------------------------------
  // 3. Pure Helper Functions & Canonical FQDN Metadata
  // ---------------------------------------------------------------------------

  pure def maxInt(a: int, b: int): int = if (a >= b) a else b
  pure def minInt(a: int, b: int): int = if (a <= b) a else b

  pure val FQDN_TABLE: str -> FQDNMeta = Map(
    "home.example.pen" -> { scope: "reserved", ownerHandle: "", isReserved: true },
    "api.example.pen" -> { scope: "reserved", ownerHandle: "", isReserved: true },
    "app.example.pen" -> { scope: "top_level", ownerHandle: "", isReserved: false },
    "blog.carol.example.pen" -> { scope: "member_scoped", ownerHandle: "carol", isReserved: false },
    "blog.mallory.example.pen" -> { scope: "member_scoped", ownerHandle: "mallory", isReserved: false },
    "api.mallory.example.pen" -> { scope: "reserved", ownerHandle: "mallory", isReserved: true }
  )

  pure def lookupFQDN(fqdn: str): FQDNMeta = {
    if (fqdn.in(FQDN_TABLE.keys())) FQDN_TABLE.get(fqdn)
    else { scope: "reserved", ownerHandle: "", isReserved: true }
  }

  pure val EMPTY_SIGNER_REV: SignerRevState = {
    maxSeq: 0,
    lastHash: "0",
    seenEntries: Set(),
    hasGap: false,
    equivocated: false
  }

  pure def getSignerRev(h: HostState, signer: str): SignerRevState = {
    if (signer.in(h.revLog.keys())) h.revLog.get(signer) else EMPTY_SIGNER_REV
  }

  pure def hostHasAnyGap(h: HostState): bool = {
    h.revLog.keys().exists(s => h.revLog.get(s).hasGap)
  }

  pure def hostLockHealthy(h: HostState): bool = {
    and {
      h.pinned,
      not(h.closed),
      h.bTkaInitialized,
      h.tkaEnabled,
      h.headHash != "",
      h.rootAumHash == h.pinnedGenesisHash
    }
  }

  // Bounded chain traversal (depth <= 8)
  pure def computeCanonicalChain(headHash: str, aumMap: str -> AUM): Set[str] = {
    val res = range(0, 8).foldl({ cur: headHash, acc: Set() }, (st, _) =>
      if (st.cur != "" and st.cur.in(aumMap.keys()) and not(st.cur.in(st.acc))) {
        val a = aumMap.get(st.cur)
        { cur: a.parent, acc: st.acc.union(Set(st.cur)) }
      } else st
    )
    res.acc
  }

  pure def computeRootHash(headHash: str, aumMap: str -> AUM): str = {
    val res = range(0, 8).foldl({ cur: headHash, root: "" }, (st, _) =>
      if (st.cur != "" and st.cur.in(aumMap.keys())) {
        val a = aumMap.get(st.cur)
        if (a.parent == "") { cur: "", root: st.cur }
        else { cur: a.parent, root: st.root }
      } else st
    )
    res.root
  }

  pure def chainRootToHead(headHash: str, aumMap: str -> AUM): List[str] = {
    val res = range(0, 8).foldl({ cur: headHash, rev: List() }, (st, _) =>
      if (st.cur != "" and st.cur.in(aumMap.keys())) {
        val a = aumMap.get(st.cur)
        { cur: a.parent, rev: List(st.cur).concat(st.rev) }
      } else st
    )
    res.rev
  }

  pure def computeActiveKeys(headHash: str, aumMap: str -> AUM, permRemoved: Set[str]): Set[str] = {
    val chain = chainRootToHead(headHash, aumMap)
    val raw = chain.foldl(Set(), (ks, h) => {
      val a = aumMap.get(h)
      ks.union(a.addedKeys).exclude(a.removedKeys)
    })
    raw.exclude(permRemoved)
  }

  pure def computeRemovedAlongChain(headHash: str, aumMap: str -> AUM): Set[str] = {
    val chain = chainRootToHead(headHash, aumMap)
    chain.foldl(Set(), (ks, h) => ks.union(aumMap.get(h).removedKeys))
  }

  // Signed direct Owner clock watermark update rule (Section 4):
  // max(watermark, min(issued_at, now)) ONLY over direct Owner-signed artifacts
  // whose issued_at <= now + SKEW_WINDOW.
  pure def updateOwnerWatermark(cur: int, isDirectOwner: bool, issuedAt: int, now: int): int = {
    if (isDirectOwner and issuedAt <= now + SKEW_WINDOW)
      maxInt(cur, minInt(issuedAt, now))
    else
      cur
  }

  // Contiguous RevocationLog frontier advancement (does not skip missing seq or broken prev_hash).
  pure def advanceFrontier(startSeq: int, startHash: str, entries: Set[RevEntry]): { maxSeq: int, lastHash: str } = {
    range(0, 8).foldl({ maxSeq: startSeq, lastHash: startHash }, (st, _) => {
      val nextSeq = st.maxSeq + 1
      val matches = entries.filter(e => e.seq == nextSeq and e.prevHash == st.lastHash)
      if (matches.size() == 1) {
        val e = matches.getOnlyElement()
        { maxSeq: nextSeq, lastHash: e.entryHash }
      } else if (matches.size() > 1) {
        val chosen = matches.chooseSome()
        { maxSeq: nextSeq, lastHash: chosen.entryHash }
      } else st
    })
  }

  // ---------------------------------------------------------------------------
  // 4. Pure Layer 1 & Layer 2 Verifiers (Isomorphic to Go penlock/verify)
  // ---------------------------------------------------------------------------

  // Layer 1 peer admission check on an operational HostState
  pure def admitL1Peer(h: HostState, nodePubkey: str): Verdict = {
    if (not(hostLockHealthy(h))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (not(nodePubkey.in(h.l1SignedBy.keys()))) {
      { allow: false, reason: "l1_unsigned_peer" }
    } else {
      val signers = h.l1SignedBy.get(nodePubkey)
      val validSigner = signers.exists(k => k.in(h.activeKeys) and not(k.in(h.permanentlyRemovedKeys)))
      if (validSigner) { allow: true, reason: "ok" }
      else { allow: false, reason: "l1_signer_inactive_or_removed" }
    }
  }

  // Layer 1 peer admission check on GenesisActorState
  pure def admitGenesisL1Peer(g: GenesisActorState, nodePubkey: str): Verdict = {
    if (g.stage != "ready" or g.closed or not(g.bTkaInitialized) or not(g.tkaEnabled)) {
      { allow: false, reason: "genesis_not_ready_or_closed" }
    } else if (not(nodePubkey.in(g.peerL1Signers.keys()))) {
      { allow: false, reason: "l1_unsigned_peer" }
    } else {
      val signers = g.peerL1Signers.get(nodePubkey)
      val validSigner = signers.exists(k => k.in(g.activeKeys) and not(k.in(g.permanentlyRemovedKeys)))
      if (validSigner) { allow: true, reason: "ok" }
      else { allow: false, reason: "kboot_burned_key_removed" }
    }
  }

  // Apply a newly received AUM to a HostState (fork-aware, rollback-resistant, permanent key denylist)
  pure def applyAUM(h: HostState, aum: AUM, knownAums: str -> AUM): { host: HostState, verdict: Verdict } = {
    if (not(hostLockHealthy(h))) {
      { host: h, verdict: { allow: false, reason: "fail_open_lock_pin_closed" } }
    } else if (not(aum.sigValid)) {
      { host: h, verdict: { allow: false, reason: "aum_invalid_sig" } }
    } else if (aum.hash == h.headHash) {
      { host: h, verdict: { allow: true, reason: "aum_duplicate" } }
    } else if (aum.hash.in(h.canonicalChain)) {
      // Strict ancestor of current Head() -> refuse rollback
      { host: h, verdict: { allow: false, reason: "aum_rollback_rejected" } }
    } else {
      val mergedMap = knownAums.put(aum.hash, aum)
      val newRoot = computeRootHash(aum.hash, mergedMap)
      val newChain = computeCanonicalChain(aum.hash, mergedMap)
      val curWeight = h.aumMap.get(h.headHash).weight
      if (newRoot != h.pinnedGenesisHash) {
        { host: h, verdict: { allow: false, reason: "aum_genesis_mismatch" } }
      } else if (not(h.headHash.in(newChain)) and aum.weight <= curWeight) {
        { host: h, verdict: { allow: false, reason: "aum_lower_weight_fork_rejected" } }
      } else {
        // Accept new canonical chain (either direct extension or higher-weight legitimate fork)
        val newlyRemoved = computeRemovedAlongChain(aum.hash, mergedMap).exclude(h.permanentlyRemovedKeys)
        val updatedPermRemoved = h.permanentlyRemovedKeys.union(newlyRemoved)
        val updatedEntriesAtRemoval = newlyRemoved.fold(h.entriesAtRemoval, (m, k) =>
          m.put(k, getSignerRev(h, k).seenEntries.map(e => e.entryHash))
        )
        val newActive = computeActiveKeys(aum.hash, mergedMap, updatedPermRemoved)
        val nextHost = {
          ...h,
          aumMap: mergedMap,
          headHash: aum.hash,
          rootAumHash: newRoot,
          canonicalChain: newChain,
          activeKeys: newActive,
          permanentlyRemovedKeys: updatedPermRemoved,
          entriesAtRemoval: updatedEntriesAtRemoval
        }
        { host: nextHost, verdict: { allow: true, reason: "ok" } }
      }
    }
  }

  // Verify and ingest a RevocationEntry (CRDT union, gap-safe, equivocation union, active-key-only)
  pure def ingestRevEntry(h: HostState, e: RevEntry): { host: HostState, verdict: Verdict } = {
    if (not(hostLockHealthy(h))) {
      { host: h, verdict: { allow: false, reason: "fail_open_lock_pin_closed" } }
    } else if (not(e.sigValid)) {
      { host: h, verdict: { allow: false, reason: "revlog_invalid_sig" } }
    } else if (e.penZone != h.penZone or e.tkaStateId != h.tkaStateId) {
      { host: h, verdict: { allow: false, reason: "revlog_domain_mismatch" } }
    } else if (e.seq < 1 or e.targets.size() < 1) {
      { host: h, verdict: { allow: false, reason: "revlog_invalid_schema" } }
    } else if (e.signerKeyId.in(h.permanentlyRemovedKeys) or not(e.signerKeyId.in(h.activeKeys))) {
      // Rule 1: Post-RemoveKey entries from removed/inactive keys are rejected unconditionally.
      { host: h, verdict: { allow: false, reason: "revlog_signer_removed_or_inactive" } }
    } else if (not(e.keyAddedAum.in(h.canonicalChain))
               or not(e.keyAddedAum.in(h.aumMap.keys()))
               or not(e.signerKeyId.in(h.aumMap.get(e.keyAddedAum).addedKeys))) {
      { host: h, verdict: { allow: false, reason: "revlog_key_added_aum_invalid" } }
    } else if ((e.seq == 1 and e.prevHash != "0") or (e.seq > 1 and e.prevHash == "0")) {
      { host: h, verdict: { allow: false, reason: "revlog_bad_prev_hash" } }
    } else {
      val sState = getSignerRev(h, e.signerKeyId)
      val isDup = sState.seenEntries.exists(x => x.entryHash == e.entryHash)
      if (isDup) {
        { host: h, verdict: { allow: true, reason: "revlog_duplicate" } }
      } else {
        val sameSeqConflict = sState.seenEntries.exists(x => x.seq == e.seq and x.entryHash != e.entryHash)
        val validPrevForContiguous = or {
          e.seq == 1 and e.prevHash == "0",
          e.seq == sState.maxSeq + 1 and e.prevHash == sState.lastHash,
          e.seq == sState.maxSeq + 1 and sState.equivocated and sState.seenEntries.exists(p => p.seq == sState.maxSeq and p.entryHash == e.prevHash),
          e.seq <= sState.maxSeq and sState.seenEntries.exists(p => p.seq == e.seq - 1 and p.entryHash == e.prevHash)
        }
        if (e.seq <= sState.maxSeq + 1 and not(validPrevForContiguous)) {
          { host: h, verdict: { allow: false, reason: "revlog_bad_prev_hash" } }
        } else {
          // Accept entry: immediately persist revocations (monotonic local retention!)
          val newSeen = sState.seenEntries.union(Set(e))
          val frontier = if (e.seq == sState.maxSeq + 1)
            advanceFrontier(sState.maxSeq, sState.lastHash, newSeen)
          else
            { maxSeq: sState.maxSeq, lastHash: sState.lastHash }
          val newHasGap = newSeen.exists(x => x.seq > frontier.maxSeq)
          val newEquiv = sState.equivocated or sameSeqConflict
          val newSignerState: SignerRevState = {
            maxSeq: frontier.maxSeq,
            lastHash: frontier.lastHash,
            seenEntries: newSeen,
            hasGap: newHasGap,
            equivocated: newEquiv
          }
          val nextWatermark = updateOwnerWatermark(h.ownerWatermark, true, e.issuedAt, h.now)
          val nextContrib = if (e.issuedAt <= h.now + SKEW_WINDOW)
            maxInt(h.maxValidOwnerContrib, minInt(e.issuedAt, h.now))
          else
            h.maxValidOwnerContrib
          val nextPersisted = h.persistedRevocations.union(e.targets)
          val nextHost = {
            ...h,
            ownerWatermark: nextWatermark,
            maxValidOwnerContrib: nextContrib,
            revLog: h.revLog.put(e.signerKeyId, newSignerState),
            persistedRevocations: nextPersisted,
            everAcceptedRevocations: h.everAcceptedRevocations.union(e.targets)
          }
          val reason = if (sameSeqConflict) "revlog_equivocation_union"
                       else if (newHasGap) "revlog_gap_buffered"
                       else "ok"
          { host: nextHost, verdict: { allow: true, reason: reason } }
        }
      }
    }
  }

  // Pure MemberDelegation verifier
  pure def verifyMemberDelegation(h: HostState, del: MemberDelegation): Verdict = {
    if (not(del.sigValid)) {
      { allow: false, reason: "delegation_invalid_sig" }
    } else if (del.penZone != h.penZone or del.tkaStateId != h.tkaStateId) {
      { allow: false, reason: "delegation_domain_mismatch" }
    } else if (del.signerKeyId.in(h.permanentlyRemovedKeys) or not(del.signerKeyId.in(h.activeKeys))) {
      { allow: false, reason: "delegation_signer_removed_or_inactive" }
    } else if (not(del.tkaHead.in(h.canonicalChain))) {
      { allow: false, reason: "delegation_tka_head_not_canonical" }
    } else if (del.expiresAt <= del.issuedAt or del.expiresAt - del.issuedAt > MAX_TTL) {
      { allow: false, reason: "delegation_invalid_ttl" }
    } else if (h.now < del.issuedAt - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (h.now >= del.expiresAt) {
      { allow: false, reason: "delegation_expired" }
    } else if (del.allowedKinds.size() < 1 or not(del.allowedKinds.subseteq(Set("personal", "server")))) {
      { allow: false, reason: "delegation_invalid_allowed_kinds" }
    } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == del.memberId and r.minRoleEpoch == 0)) {
      { allow: false, reason: "revoked_member" }
    } else if (h.persistedRevocations.exists(r => r.targetType == "member_pubkey" and r.pubkey == del.memberPubkey)) {
      { allow: false, reason: "revoked_member_pubkey" }
    } else {
      { allow: true, reason: "ok" }
    }
  }

  // Pure DeviceAttestation verifier (expectedKind: "personal" for share callers, "server" for site hosts)
  pure def verifyDeviceAttestation(
    h: HostState,
    att: DeviceAttestation,
    delegs: str -> MemberDelegation,
    expectedKind: str
  ): Verdict = {
    if (not(hostLockHealthy(h))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (hostHasAnyGap(h)) {
      { allow: false, reason: "revlog_gap" }
    } else if (h.now < h.ownerWatermark - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (not(att.sigValid)) {
      { allow: false, reason: "attestation_invalid_sig" }
    } else if (att.penZone != h.penZone or att.tkaStateId != h.tkaStateId) {
      { allow: false, reason: "attestation_domain_mismatch" }
    } else if (att.nodePubkey == "node_core") {
      { allow: false, reason: "core_caller_forbidden" }
    } else if (att.kind != expectedKind) {
      if (expectedKind == "personal" and att.kind == "server")
        { allow: false, reason: "server_caller_forbidden" }
      else
        { allow: false, reason: "attestation_wrong_kind" }
    } else if (not(att.tkaHead.in(h.canonicalChain))) {
      { allow: false, reason: "tka_head_not_canonical" }
    } else if (att.expiresAt <= att.issuedAt or att.expiresAt - att.issuedAt > MAX_TTL) {
      { allow: false, reason: "attestation_invalid_ttl" }
    } else if (h.now < att.issuedAt - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (h.now >= att.expiresAt) {
      { allow: false, reason: "attestation_expired" }
    } else if (att.roleEpoch < 1) {
      { allow: false, reason: "attestation_invalid_role_epoch" }
    } else if (not(att.isDelegated)) {
      // Direct Owner-signed DeviceAttestation (verify signer & schema before revocations, per Section 4 step 3)
      if (att.signerKeyId.in(h.permanentlyRemovedKeys) or not(att.signerKeyId.in(h.activeKeys))) {
        { allow: false, reason: "attestation_signer_removed_or_inactive" }
      } else if (att.kind == "personal" and (not(att.hasRole) or not(att.role.in(Set("member", "admin", "owner"))))) {
        { allow: false, reason: "direct_personal_role_required" }
      } else if (att.kind == "server" and att.hasRole) {
        { allow: false, reason: "server_role_forbidden" }
      } else if (h.persistedRevocations.exists(r => r.targetType == "node_pubkey" and r.pubkey == att.nodePubkey)) {
        { allow: false, reason: "revoked_node_pubkey" }
      } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == att.memberId and r.minRoleEpoch == 0)) {
        { allow: false, reason: "revoked_member" }
      } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == att.memberId and r.minRoleEpoch > 0 and att.roleEpoch < r.minRoleEpoch)) {
        { allow: false, reason: "revoked_role_epoch" }
      } else {
        { allow: true, reason: "ok" }
      }
    } else {
      // Delegated DeviceAttestation
      if (att.hasRole) {
        { allow: false, reason: "delegated_role_forbidden" }
      } else if (not(att.delegationId.in(delegs.keys()))) {
        { allow: false, reason: "delegation_missing" }
      } else {
        val del = delegs.get(att.delegationId)
        val dv = verifyMemberDelegation(h, del)
        if (not(dv.allow)) dv
        else if (att.signerKeyId != del.memberPubkey) {
          { allow: false, reason: "delegation_pubkey_mismatch" }
        } else if (att.memberId != del.memberId or att.handle != del.handle) {
          { allow: false, reason: "delegation_identity_mismatch" }
        } else if (not(att.kind.in(del.allowedKinds))) {
          { allow: false, reason: "delegation_kind_forbidden" }
        } else if (att.expiresAt > del.expiresAt) {
          { allow: false, reason: "delegation_ttl_exceeded" }
        } else if (h.persistedRevocations.exists(r => r.targetType == "node_pubkey" and r.pubkey == att.nodePubkey)) {
          { allow: false, reason: "revoked_node_pubkey" }
        } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == att.memberId and r.minRoleEpoch == 0)) {
          { allow: false, reason: "revoked_member" }
        } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == att.memberId and r.minRoleEpoch > 0 and att.roleEpoch < r.minRoleEpoch)) {
          { allow: false, reason: "revoked_role_epoch" }
        } else {
          { allow: true, reason: "ok" }
        }
      }
    }
  }

  // Share host caller admission (unconditional Layer 2 check on ALL shares)
  pure def admitShareCaller(h: HostState, att: DeviceAttestation, delegs: str -> MemberDelegation): Verdict = {
    verifyDeviceAttestation(h, att, delegs, "personal")
  }

  // Verify individual SiteAttestation (namespace isolation, I-111, tombstone, revocations)
  pure def verifySiteAttestation(
    h: HostState,
    sa: SiteAttestation,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): Verdict = {
    val meta = lookupFQDN(sa.fqdn)
    if (not(hostLockHealthy(h))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (hostHasAnyGap(h)) {
      { allow: false, reason: "revlog_gap" }
    } else if (h.now < h.ownerWatermark - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (not(sa.sigValid)) {
      { allow: false, reason: "site_invalid_sig" }
    } else if (sa.penZone != h.penZone or sa.tkaStateId != h.tkaStateId) {
      { allow: false, reason: "site_domain_mismatch" }
    } else if (sa.siteSeq < 1) {
      { allow: false, reason: "site_invalid_seq" }
    } else if (meta.isReserved) {
      { allow: false, reason: "namespace_reserved_label" }
    } else if (sa.nodePubkey == "node_core") {
      { allow: false, reason: "core_site_forbidden" }
    } else if (not(sa.tkaHead.in(h.canonicalChain))) {
      { allow: false, reason: "tka_head_not_canonical" }
    } else if (sa.expiresAt <= sa.issuedAt or sa.expiresAt - sa.issuedAt > MAX_TTL) {
      { allow: false, reason: "site_invalid_ttl" }
    } else if (h.now < sa.issuedAt - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (h.now >= sa.expiresAt) {
      { allow: false, reason: "site_expired" }
    } else if (h.persistedRevocations.exists(r => r.targetType == "member" and r.memberId == sa.memberId and r.minRoleEpoch == 0)) {
      { allow: false, reason: "revoked_member" }
    } else if (sa.nodePubkey != "" and h.persistedRevocations.exists(r => r.targetType == "node_pubkey" and r.pubkey == sa.nodePubkey)) {
      { allow: false, reason: "revoked_node_pubkey" }
    } else if (h.persistedRevocations.exists(r => r.targetType == "site" and r.fqdn == sa.fqdn and (r.minSiteSeq == 0 or sa.siteSeq < r.minSiteSeq))) {
      { allow: false, reason: "revoked_site" }
    } else if (not(sa.isDelegated)) {
      // Direct Owner-signed SiteAttestation (allowed for top-level or member-scoped)
      if (sa.signerKeyId.in(h.permanentlyRemovedKeys) or not(sa.signerKeyId.in(h.activeKeys))) {
        { allow: false, reason: "site_signer_removed_or_inactive" }
      } else if (sa.nodePubkey != "" and not(deviceAtts.keys().exists(id => {
        val da = deviceAtts.get(id)
        da.nodePubkey == sa.nodePubkey and da.memberId == sa.memberId and verifyDeviceAttestation(h, da, delegs, "server").allow
      }))) {
        { allow: false, reason: "site_server_unattested" }
      } else {
        { allow: true, reason: "ok" }
      }
    } else {
      // Member-delegated SiteAttestation: strictly <app>.<handle>.<pen>, ownerOverride MUST be false
      if (sa.ownerOverride) {
        { allow: false, reason: "delegated_owner_override_forbidden" }
      } else if (meta.scope == "top_level") {
        { allow: false, reason: "namespace_top_level_owner_only" }
      } else if (not(sa.delegationId.in(delegs.keys()))) {
        { allow: false, reason: "delegation_missing" }
      } else {
        val del = delegs.get(sa.delegationId)
        val dv = verifyMemberDelegation(h, del)
        if (not(dv.allow)) dv
        else if (sa.signerKeyId != del.memberPubkey) {
          { allow: false, reason: "delegation_pubkey_mismatch" }
        } else if (sa.memberId != del.memberId) {
          { allow: false, reason: "delegation_identity_mismatch" }
        } else if (not("server".in(del.allowedKinds))) {
          { allow: false, reason: "delegation_kind_forbidden" }
        } else if (meta.scope != "member_scoped" or meta.ownerHandle != del.handle) {
          { allow: false, reason: "namespace_handle_mismatch" }
        } else if (sa.expiresAt > del.expiresAt) {
          { allow: false, reason: "delegation_ttl_exceeded" }
        } else if (sa.nodePubkey != "" and not(deviceAtts.keys().exists(id => {
          val da = deviceAtts.get(id)
          da.nodePubkey == sa.nodePubkey and da.memberId == sa.memberId and verifyDeviceAttestation(h, da, delegs, "server").allow
        }))) {
          { allow: false, reason: "site_server_unattested" }
        } else {
          { allow: true, reason: "ok" }
        }
      }
    }
  }

  // Ingest SiteAttestation into Caller's monotonic per-FQDN cache
  pure def ingestSiteAttestation(
    h: HostState,
    sa: SiteAttestation,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): { host: HostState, verdict: Verdict } = {
    val v = verifySiteAttestation(h, sa, delegs, deviceAtts)
    if (not(v.allow)) {
      { host: h, verdict: v }
    } else {
      val curMax = if (sa.fqdn.in(h.maxSiteSeq.keys())) h.maxSiteSeq.get(sa.fqdn) else 0
      val curOverride = if (sa.fqdn.in(h.ownerOverrideSeq.keys())) h.ownerOverrideSeq.get(sa.fqdn) else 0
      val hasCur = sa.fqdn.in(h.siteBindings.keys())
      val curIsOwnerOverride = hasCur and h.siteBindings.get(sa.fqdn).ownerOverride
      if (sa.siteSeq < curMax) {
        { host: h, verdict: { allow: false, reason: "site_seq_replay" } }
      } else if (sa.siteSeq == curMax and hasCur and h.siteBindings.get(sa.fqdn).siteId != sa.id) {
        { host: h, verdict: { allow: false, reason: "site_seq_conflict" } }
      } else if (sa.isDelegated and (curIsOwnerOverride or curOverride > 0 and sa.siteSeq <= curOverride)) {
        // An Owner binding with ownerOverride=true is sticky against delegated member override.
        // In contrast, an I-111 Owner re-sign uses ownerOverride=false so member_pubkey_new
        // with strictly higher site_seq cleanly supersedes it.
        { host: h, verdict: { allow: false, reason: "owner_override_sticky" } }
      } else {
        val binding: SiteBinding = {
          siteId: sa.id,
          fqdn: sa.fqdn,
          nodePubkey: sa.nodePubkey,
          memberId: sa.memberId,
          siteSeq: sa.siteSeq,
          ownerOverride: sa.ownerOverride,
          isTombstone: sa.nodePubkey == "",
          signerKeyId: sa.signerKeyId,
          isDelegated: sa.isDelegated,
          delegationId: sa.delegationId,
          tkaHead: sa.tkaHead,
          issuedAt: sa.issuedAt,
          expiresAt: sa.expiresAt
        }
        val nextOverride = if (not(sa.isDelegated) and sa.ownerOverride) maxInt(curOverride, sa.siteSeq) else curOverride
        // Direct Owner-signed SiteAttestation updates ownerWatermark; delegated NEVER does.
        val nextWatermark = updateOwnerWatermark(h.ownerWatermark, not(sa.isDelegated), sa.issuedAt, h.now)
        val nextContrib = if (not(sa.isDelegated) and sa.issuedAt <= h.now + SKEW_WINDOW)
          maxInt(h.maxValidOwnerContrib, minInt(sa.issuedAt, h.now))
        else
          h.maxValidOwnerContrib
        val nextDirectSites = if (not(sa.isDelegated)) h.directSites.put(sa.fqdn, sa) else h.directSites
        val nextMemberSites = if (sa.isDelegated) h.memberSites.put(sa.fqdn, sa) else h.memberSites
        val nextHost = {
          ...h,
          ownerWatermark: nextWatermark,
          maxValidOwnerContrib: nextContrib,
          siteBindings: h.siteBindings.put(sa.fqdn, binding),
          directSites: nextDirectSites,
          memberSites: nextMemberSites,
          maxSiteSeq: h.maxSiteSeq.put(sa.fqdn, sa.siteSeq),
          ownerOverrideSeq: h.ownerOverrideSeq.put(sa.fqdn, nextOverride)
        }
        val reason = if (sa.nodePubkey == "") "site_tombstone_accepted" else "ok"
        { host: nextHost, verdict: { allow: true, reason: reason } }
      }
    }
  }

  // Caller live resolution check: DNS + live NodePublic + TLS ClientHello SNI
  pure def resolveSite(
    h: HostState,
    fqdn: str,
    targetNode: str,
    sni: str,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): Verdict = {
    if (not(hostLockHealthy(h))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (hostHasAnyGap(h)) {
      { allow: false, reason: "revlog_gap" }
    } else if (h.now < h.ownerWatermark - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (sni != fqdn) {
      { allow: false, reason: "sni_mismatch" }
    } else if (fqdn == "home.example.pen") {
      // ONLY exact home.<pen> is exempt and pinned strictly to core (100.64.0.1)
      if (targetNode == "node_core") { allow: true, reason: "ok_home_core" }
      else { allow: false, reason: "home_must_be_core" }
    } else if (targetNode == "node_core") {
      { allow: false, reason: "core_site_forbidden" }
    } else if (not(fqdn.in(h.siteBindings.keys()))) {
      { allow: false, reason: "site_not_attested" }
    } else {
      val b = h.siteBindings.get(fqdn)
      if (b.isTombstone or b.nodePubkey == "") {
        { allow: false, reason: "site_tombstoned" }
      } else if (b.nodePubkey != targetNode) {
        { allow: false, reason: "site_node_mismatch" }
      } else {
        // Re-verify binding freshness, signer liveness, and revocations at connection time
        val sa: SiteAttestation = {
          id: b.siteId,
          penZone: h.penZone,
          tkaStateId: h.tkaStateId,
          fqdn: b.fqdn,
          nodePubkey: b.nodePubkey,
          memberId: b.memberId,
          siteSeq: b.siteSeq,
          ownerOverride: b.ownerOverride,
          tkaHead: b.tkaHead,
          issuedAt: b.issuedAt,
          expiresAt: b.expiresAt,
          signerKeyId: b.signerKeyId,
          isDelegated: b.isDelegated,
          delegationId: b.delegationId,
          sigValid: true
        }
        verifySiteAttestation(h, sa, delegs, deviceAtts)
      }
    }
  }

  // Dual-slot SiteAttestation selector (HGA-005): resolves over separate
  // direct:<fqdn> and member:<fqdn> slots, failing closed on equal-siteSeq
  // non-override ties with differing targets (never silently preferring direct:).
  type DualSlotChoice = {
    ok: bool,
    slot: str,        // "direct" | "member" | ""
    siteId: str,
    nodePubkey: str,
    isTombstone: bool,
    reason: str
  }

  pure def selectDualSlotWinner(
    h: HostState,
    fqdn: str,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): DualSlotChoice = {
    val curMax = if (fqdn.in(h.maxSiteSeq.keys())) h.maxSiteSeq.get(fqdn) else 0
    val curOverride = if (fqdn.in(h.ownerOverrideSeq.keys())) h.ownerOverrideSeq.get(fqdn) else 0
    val hasDirect = fqdn.in(h.directSites.keys())
    val hasMember = fqdn.in(h.memberSites.keys())
    val directOk = hasDirect and {
      val d = h.directSites.get(fqdn)
      not(d.isDelegated) and d.siteSeq >= curMax and verifySiteAttestation(h, d, delegs, deviceAtts).allow
    }
    val memberOk = hasMember and {
      val m = h.memberSites.get(fqdn)
      m.isDelegated
        and m.siteSeq >= curMax
        and not(curOverride > 0 and m.siteSeq <= curOverride)
        and verifySiteAttestation(h, m, delegs, deviceAtts).allow
    }
    if (directOk and memberOk) {
      val d = h.directSites.get(fqdn)
      val m = h.memberSites.get(fqdn)
      if (d.ownerOverride and d.siteSeq >= m.siteSeq) {
        { ok: true, slot: "direct", siteId: d.id, nodePubkey: d.nodePubkey, isTombstone: d.nodePubkey == "", reason: "ok" }
      } else if (d.siteSeq > m.siteSeq) {
        { ok: true, slot: "direct", siteId: d.id, nodePubkey: d.nodePubkey, isTombstone: d.nodePubkey == "", reason: "ok" }
      } else if (m.siteSeq > d.siteSeq) {
        { ok: true, slot: "member", siteId: m.id, nodePubkey: m.nodePubkey, isTombstone: m.nodePubkey == "", reason: "ok" }
      } else if (d.nodePubkey == m.nodePubkey and d.memberId == m.memberId) {
        { ok: true, slot: "direct", siteId: d.id, nodePubkey: d.nodePubkey, isTombstone: d.nodePubkey == "", reason: "ok" }
      } else {
        // Equal siteSeq non-override conflict between direct: and member: MUST fail closed!
        { ok: false, slot: "", siteId: "", nodePubkey: "", isTombstone: false, reason: "site_seq_conflict" }
      }
    } else if (directOk) {
      val d = h.directSites.get(fqdn)
      { ok: true, slot: "direct", siteId: d.id, nodePubkey: d.nodePubkey, isTombstone: d.nodePubkey == "", reason: "ok" }
    } else if (memberOk) {
      val m = h.memberSites.get(fqdn)
      { ok: true, slot: "member", siteId: m.id, nodePubkey: m.nodePubkey, isTombstone: m.nodePubkey == "", reason: "ok" }
    } else {
      { ok: false, slot: "", siteId: "", nodePubkey: "", isTombstone: false, reason: "site_not_attested" }
    }
  }

  // Dual-slot live resolution check mirroring verify.ResolveSite over directSites & memberSites.
  pure def resolveDualSlotSite(
    h: HostState,
    fqdn: str,
    targetNode: str,
    sni: str,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): Verdict = {
    if (not(hostLockHealthy(h))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (hostHasAnyGap(h)) {
      { allow: false, reason: "revlog_gap" }
    } else if (h.now < h.ownerWatermark - SKEW_WINDOW) {
      { allow: false, reason: "clock_unsynced" }
    } else if (sni != fqdn) {
      { allow: false, reason: "sni_mismatch" }
    } else if (fqdn == "home.example.pen") {
      if (targetNode == "node_core") { allow: true, reason: "ok_home_core" }
      else { allow: false, reason: "home_must_be_core" }
    } else if (targetNode == "node_core") {
      { allow: false, reason: "core_site_forbidden" }
    } else {
      val choice = selectDualSlotWinner(h, fqdn, delegs, deviceAtts)
      if (not(choice.ok)) {
        { allow: false, reason: choice.reason }
      } else if (choice.isTombstone or choice.nodePubkey == "") {
        { allow: false, reason: "site_tombstoned" }
      } else if (choice.nodePubkey != targetNode) {
        { allow: false, reason: "site_node_mismatch" }
      } else {
        { allow: true, reason: "ok" }
      }
    }
  }

  // Guarded background SiteAttestation autoResign (HGA-005):
  // - Direct Owner-signed SiteAttestations only (never member-delegated)
  // - Never re-signs expired (>180d) attestations
  // - MUST skip any direct:<fqdn> superseded by maxSiteSeq[fqdn] > sa.siteSeq
  // - MUST skip any direct:<fqdn> not currently selected by selectDualSlotWinner
  pure def canAutoResignSite(
    ownerHost: HostState,
    ownerKeyId: str,
    sa: SiteAttestation,
    delegs: str -> MemberDelegation,
    deviceAtts: str -> DeviceAttestation
  ): Verdict = {
    val curMax = if (sa.fqdn.in(ownerHost.maxSiteSeq.keys())) ownerHost.maxSiteSeq.get(sa.fqdn) else 0
    if (not(hostLockHealthy(ownerHost))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (ownerKeyId.in(ownerHost.permanentlyRemovedKeys) or not(ownerKeyId.in(ownerHost.activeKeys))) {
      { allow: false, reason: "site_signer_removed_or_inactive" }
    } else if (sa.isDelegated) {
      { allow: false, reason: "autoresign_site_skip_delegated" }
    } else if (ownerHost.now >= sa.expiresAt) {
      { allow: false, reason: "autoresign_site_skip_expired" }
    } else if (not(sa.fqdn.in(ownerHost.directSites.keys())) or ownerHost.directSites.get(sa.fqdn).id != sa.id) {
      { allow: false, reason: "autoresign_site_skip_not_current_direct" }
    } else if (curMax > sa.siteSeq) {
      { allow: false, reason: "autoresign_site_skip_superseded" }
    } else {
      val choice = selectDualSlotWinner(ownerHost, sa.fqdn, delegs, deviceAtts)
      if (not(choice.ok) or choice.slot != "direct" or choice.siteId != sa.id) {
        { allow: false, reason: if (choice.reason == "site_seq_conflict") "site_seq_conflict" else "autoresign_site_skip_not_selected" }
      } else {
        val v = verifySiteAttestation(ownerHost, sa, delegs, deviceAtts)
        if (not(v.allow)) v
        else { allow: true, reason: "ok" }
      }
    }
  }

  // Guarded background autoResign (Section 4):
  // - Checks owner's local persistedRevocations (after optional server-peer gossip)
  // - Never re-signs expired (>180d) or delegated attestations
  // - Never cross-signer auto-renews elevated roles ("admin" | "owner")
  // - Copies role_epoch VERBATIM (never increments it!)
  pure def canAutoResign(
    ownerHost: HostState,
    ownerKeyId: str,
    att: DeviceAttestation,
    delegs: str -> MemberDelegation
  ): Verdict = {
    if (not(hostLockHealthy(ownerHost))) {
      { allow: false, reason: "fail_open_lock_pin_closed" }
    } else if (att.isDelegated) {
      { allow: false, reason: "autoresign_skip_delegated" }
    } else if (ownerHost.now >= att.expiresAt) {
      { allow: false, reason: "autoresign_skip_expired" }
    } else if (att.hasRole and att.role.in(Set("admin", "owner")) and att.signerKeyId != ownerKeyId) {
      { allow: false, reason: "autoresign_skip_cross_signer_elevated" }
    } else {
      val v = verifyDeviceAttestation(ownerHost, att, delegs, att.kind)
      if (not(v.allow)) v
      else { allow: true, reason: "ok" }
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Initial Fixtures & State Variables
  // ---------------------------------------------------------------------------

  pure val AUM_GEN: AUM = {
    hash: "aum_gen",
    parent: "",
    kind: "checkpoint",
    addedKeys: Set("K_boot", "K1"),
    removedKeys: Set(),
    weight: 1,
    signer: "K_boot",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_BURN_KBOOT: AUM = {
    hash: "aum_burn_kboot",
    parent: "aum_gen",
    kind: "remove_key",
    addedKeys: Set(),
    removedKeys: Set("K_boot"),
    weight: 2,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_ADD_K2: AUM = {
    hash: "aum_add_k2",
    parent: "aum_burn_kboot",
    kind: "add_key",
    addedKeys: Set("K2"),
    removedKeys: Set(),
    weight: 3,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_FORK_A: AUM = {
    hash: "aum_fork_a",
    parent: "aum_add_k2",
    kind: "add_key",
    addedKeys: Set("K3"),
    removedKeys: Set(),
    weight: 4,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_FORK_B: AUM = {
    hash: "aum_fork_b",
    parent: "aum_add_k2",
    kind: "checkpoint",
    addedKeys: Set(),
    removedKeys: Set(),
    weight: 5,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_RM_K2: AUM = {
    hash: "aum_rm_k2",
    parent: "aum_add_k2",
    kind: "remove_key",
    addedKeys: Set(),
    removedKeys: Set("K2"),
    weight: 6,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_READD_K2: AUM = {
    hash: "aum_readd_k2",
    parent: "aum_rm_k2",
    kind: "add_key",
    addedKeys: Set("K2"),
    removedKeys: Set(),
    weight: 7,
    signer: "K1",
    disablementOk: true,
    sigValid: true
  }

  pure val AUM_FAKE_GEN: AUM = {
    hash: "aum_fake_gen",
    parent: "",
    kind: "checkpoint",
    addedKeys: Set("K_boot", "K1", "K_evil"),
    removedKeys: Set(),
    weight: 1,
    signer: "K_evil",
    disablementOk: false,
    sigValid: true
  }

  pure val INIT_AUMS: str -> AUM = Map(
    "aum_gen" -> AUM_GEN,
    "aum_burn_kboot" -> AUM_BURN_KBOOT,
    "aum_add_k2" -> AUM_ADD_K2
  )

  pure val DEL_CAROL_1: MemberDelegation = {
    id: "del_carol_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    memberId: "m_carol",
    handle: "carol",
    memberPubkey: "mp_carol_1",
    allowedKinds: Set("personal", "server"),
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    sigValid: true
  }

  pure val DEL_MALLORY_1: MemberDelegation = {
    id: "del_mallory_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    memberId: "m_mallory",
    handle: "mallory",
    memberPubkey: "mp_mallory_1",
    allowedKinds: Set("personal", "server"),
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    sigValid: true
  }

  pure val INIT_DELEGS: str -> MemberDelegation = Map(
    "del_carol_1" -> DEL_CAROL_1,
    "del_mallory_1" -> DEL_MALLORY_1
  )

  pure val ATT_ALICE: DeviceAttestation = {
    id: "att_alice_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_alice",
    memberId: "m_alice",
    handle: "alice",
    kind: "personal",
    hasRole: true,
    role: "owner",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    isDelegated: false,
    delegationId: "",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_BOB_ADMIN: DeviceAttestation = {
    id: "att_bob_admin_e1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_bob",
    memberId: "m_bob",
    handle: "bob",
    kind: "personal",
    hasRole: true,
    role: "admin",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    isDelegated: false,
    delegationId: "",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_BOB_MEMBER_K2: DeviceAttestation = {
    id: "att_bob_member_e1_k2",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_bob",
    memberId: "m_bob",
    handle: "bob",
    kind: "personal",
    hasRole: true,
    role: "member",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K2",
    isDelegated: false,
    delegationId: "",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_CAROL_P1: DeviceAttestation = {
    id: "att_carol_p1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_carol_p",
    memberId: "m_carol",
    handle: "carol",
    kind: "personal",
    hasRole: false,
    role: "",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_carol_1",
    isDelegated: true,
    delegationId: "del_carol_1",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_MALLORY_P1: DeviceAttestation = {
    id: "att_mallory_p1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_mallory_p",
    memberId: "m_mallory",
    handle: "mallory",
    kind: "personal",
    hasRole: false,
    role: "",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1",
    isDelegated: true,
    delegationId: "del_mallory_1",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_OWNER_SRV: DeviceAttestation = {
    id: "att_owner_srv_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_owner_srv",
    memberId: "m_alice",
    handle: "alice",
    kind: "server",
    hasRole: false,
    role: "",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    isDelegated: false,
    delegationId: "",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_CAROL_SRV: DeviceAttestation = {
    id: "att_carol_srv_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_carol_srv",
    memberId: "m_carol",
    handle: "carol",
    kind: "server",
    hasRole: false,
    role: "",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_carol_1",
    isDelegated: true,
    delegationId: "del_carol_1",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val ATT_MALLORY_SRV: DeviceAttestation = {
    id: "att_mallory_srv_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    nodePubkey: "node_mallory_srv",
    memberId: "m_mallory",
    handle: "mallory",
    kind: "server",
    hasRole: false,
    role: "",
    roleEpoch: 1,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1",
    isDelegated: true,
    delegationId: "del_mallory_1",
    sigValid: true,
    autoResignSourceId: ""
  }

  pure val INIT_DEVICE_ATTS: str -> DeviceAttestation = Map(
    "att_alice_1" -> ATT_ALICE,
    "att_bob_admin_e1" -> ATT_BOB_ADMIN,
    "att_bob_member_e1_k2" -> ATT_BOB_MEMBER_K2,
    "att_carol_p1" -> ATT_CAROL_P1,
    "att_mallory_p1" -> ATT_MALLORY_P1,
    "att_owner_srv_1" -> ATT_OWNER_SRV,
    "att_carol_srv_1" -> ATT_CAROL_SRV,
    "att_mallory_srv_1" -> ATT_MALLORY_SRV
  )

  pure val SITE_APP_1: SiteAttestation = {
    id: "site_app_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    fqdn: "app.example.pen",
    nodePubkey: "node_owner_srv",
    memberId: "m_alice",
    siteSeq: 1,
    ownerOverride: true,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1",
    isDelegated: false,
    delegationId: "",
    sigValid: true
  }

  pure val SITE_CAROL_1: SiteAttestation = {
    id: "site_carol_1",
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    fqdn: "blog.carol.example.pen",
    nodePubkey: "node_carol_srv",
    memberId: "m_carol",
    siteSeq: 1,
    ownerOverride: false,
    tkaHead: "aum_add_k2",
    issuedAt: START_TIME,
    expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_carol_1",
    isDelegated: true,
    delegationId: "del_carol_1",
    sigValid: true
  }

  pure val INIT_SITE_ATTS: str -> SiteAttestation = Map(
    "site_app_1" -> SITE_APP_1,
    "site_carol_1" -> SITE_CAROL_1
  )

  pure val INIT_L1_SIGNED: str -> Set[str] = Map(
    "node_alice" -> Set("K1"),
    "node_bob" -> Set("K1"),
    "node_carol_p" -> Set("K1"),
    "node_carol_srv" -> Set("K1"),
    "node_mallory_p" -> Set("K1"),
    "node_mallory_srv" -> Set("K1"),
    "node_owner_srv" -> Set("K1"),
    "node_core" -> Set("K1")
  )

  pure def mkInitialHost(nowTime: int): HostState = {
    penZone: PEN_ZONE,
    tkaStateId: STATE_ID,
    pinned: true,
    pinnedGenesisHash: "aum_gen",
    bTkaInitialized: true,
    tkaEnabled: true,
    closed: false,
    aumMap: INIT_AUMS,
    headHash: "aum_add_k2",
    rootAumHash: "aum_gen",
    canonicalChain: Set("aum_gen", "aum_burn_kboot", "aum_add_k2"),
    activeKeys: Set("K1", "K2"),
    permanentlyRemovedKeys: Set("K_boot"),
    entriesAtRemoval: Map("K_boot" -> Set()),
    now: nowTime,
    ownerWatermark: START_TIME,
    maxValidOwnerContrib: START_TIME,
    revLog: Map(),
    persistedRevocations: Set(),
    everAcceptedRevocations: Set(),
    delegations: INIT_DELEGS,
    deviceAtts: INIT_DEVICE_ATTS,
    siteBindings: Map(),
    directSites: Map(),
    memberSites: Map(),
    maxSiteSeq: Map(),
    ownerOverrideSeq: Map(),
    l1SignedBy: INIT_L1_SIGNED
  }

  pure val INIT_FIRST_OWNER: GenesisActorState = {
    stage: "idle",
    pinned: false,
    pinnedGenesisHash: "",
    bTkaInitialized: false,
    tkaEnabled: false,
    closed: false,
    activeKeys: Set(),
    permanentlyRemovedKeys: Set(),
    injectedNeedSigs: Set(),
    peerL1Signers: Map(),
    attackSeen: ""
  }

  pure val INIT_NON_FIRST_JOINER: JoinerActorState = {
    stage: "idle",
    expectedGenesisHash: "aum_gen",
    pinned: false,
    pinnedGenesisHash: "",
    bTkaInitialized: false,
    tkaEnabled: false,
    closed: false,
    rootAumHash: "",
    attackSeen: ""
  }

  pure val EMPTY_AUM_OPT: Set[AUM] = Set()
  pure val EMPTY_REV_OPT: Set[RevEntry] = Set()
  pure val EMPTY_DEL_OPT: Set[MemberDelegation] = Set()
  pure val EMPTY_DEV_OPT: Set[DeviceAttestation] = Set()
  pure val EMPTY_SITE_OPT: Set[SiteAttestation] = Set()

  pure val INIT_STEP: StepTrace = {
    op: "init",
    actor: "system",
    artifactId: "",
    fqdn: "",
    targetNode: "",
    sni: "",
    clockNow: START_TIME,
    detail: "pen_lock_initialized",
    expectedAllow: true,
    expectedReason: "ok",
    aum: EMPTY_AUM_OPT,
    revEntry: EMPTY_REV_OPT,
    delegation: EMPTY_DEL_OPT,
    deviceAtt: EMPTY_DEV_OPT,
    siteAtt: EMPTY_SITE_OPT
  }

  // State variables (5 cohesive variables)
  var hosts: str -> HostState
  var ctrl: ControlState
  var firstOwner: GenesisActorState
  var nonFirstJoiner: JoinerActorState
  var lastStep: StepTrace

  // ---------------------------------------------------------------------------
  // 6. Initialization
  // ---------------------------------------------------------------------------

  action init = all {
    hosts' = HOSTS.mapBy(_ => mkInitialHost(START_TIME + 60)),
    ctrl' = {
      aums: INIT_AUMS,
      revs: Set(),
      delegs: INIT_DELEGS,
      deviceAtts: INIT_DEVICE_ATTS,
      siteAtts: INIT_SITE_ATTS,
      siteAutoResigns: Map(),
      snapshotAums: INIT_AUMS,
      snapshotRevs: Set(),
      snapshotSiteAtts: INIT_SITE_ATTS,
      k1NextSeq: 1,
      k1LastHash: "0",
      k2NextSeq: 1,
      k2LastHash: "0",
      k2Stolen: false,
      rolledBack: false
    },
    firstOwner' = INIT_FIRST_OWNER,
    nonFirstJoiner' = INIT_NON_FIRST_JOINER,
    lastStep' = INIT_STEP
  }

  // ---------------------------------------------------------------------------
  // 7. Parameterized Protocol & Adversary Actions
  // ---------------------------------------------------------------------------

  // Publish an AUM into control plane pool
  action publishAumToControl(aum: AUM, detail: str): bool = all {
    ctrl' = { ...ctrl, aums: ctrl.aums.put(aum.hash, aum) },
    hosts' = hosts,
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "publish_aum",
      actor: "control",
      artifactId: aum.hash,
      clockNow: START_TIME,
      detail: detail,
      expectedAllow: true,
      expectedReason: "ok",
      aum: Set(aum)
    }
  }

  // Deliver an AUM from control plane to a specific host (models selective/out-of-order delivery)
  action deliverAumToHost(hostId: str, aum: AUM): bool = {
    val h = hosts.get(hostId)
    val res = applyAUM(h, aum, ctrl.aums)
    all {
      hosts' = hosts.put(hostId, res.host),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "deliver_aum",
        actor: hostId,
        artifactId: aum.hash,
        clockNow: h.now,
        detail: aum.kind,
        expectedAllow: res.verdict.allow,
        expectedReason: res.verdict.reason,
        aum: Set(aum)
      }
    }
  }

  // Publish a RevocationEntry into control plane pool
  action publishRevToControl(entry: RevEntry, detail: str): bool = all {
    ctrl' = {
      ...ctrl,
      revs: ctrl.revs.union(Set(entry)),
      k1NextSeq: if (entry.signerKeyId == "K1" and entry.seq >= ctrl.k1NextSeq) entry.seq + 1 else ctrl.k1NextSeq,
      k1LastHash: if (entry.signerKeyId == "K1" and entry.seq >= ctrl.k1NextSeq) entry.entryHash else ctrl.k1LastHash,
      k2NextSeq: if (entry.signerKeyId == "K2" and entry.seq >= ctrl.k2NextSeq) entry.seq + 1 else ctrl.k2NextSeq,
      k2LastHash: if (entry.signerKeyId == "K2" and entry.seq >= ctrl.k2NextSeq) entry.entryHash else ctrl.k2LastHash
    },
    hosts' = hosts,
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "publish_revlog",
      actor: entry.signerKeyId,
      artifactId: entry.entryHash,
      clockNow: entry.issuedAt,
      detail: detail,
      expectedAllow: true,
      expectedReason: "ok",
      revEntry: Set(entry)
    }
  }

  // Deliver a single RevocationEntry to a host (can be out-of-order, gap, equivocation, post-RemoveKey, future clock)
  action deliverRevToHost(hostId: str, entry: RevEntry, channel: str): bool = {
    val h = hosts.get(hostId)
    val res = ingestRevEntry(h, entry)
    all {
      hosts' = hosts.put(hostId, res.host),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "deliver_revlog",
        actor: hostId,
        artifactId: entry.entryHash,
        clockNow: h.now,
        detail: channel,
        expectedAllow: res.verdict.allow,
        expectedReason: res.verdict.reason,
        revEntry: Set(entry)
      }
    }
  }

  // Server-peer gossip: Caller or Owner2 pulls all accepted revlog entries directly from a reachable server host
  action gossipRevlogFromServer(dstHostId: str, srcServerId: str): bool = {
    val src = hosts.get(srcServerId)
    val dst = hosts.get(dstHostId)
    val allSrcEntries = src.revLog.keys().fold(Set(), (acc, k) => acc.union(src.revLog.get(k).seenEntries))
    // Ingest in seq order 1..6 so contiguous chains heal cleanly
    val updatedDst = range(1, 7).foldl(dst, (curH, seqNum) => {
      val batch = allSrcEntries.filter(e => e.seq == seqNum)
      batch.fold(curH, (hAcc, e) => ingestRevEntry(hAcc, e).host)
    })
    all {
      hosts' = hosts.put(dstHostId, updatedDst),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "gossip_revlog",
        actor: dstHostId,
        targetNode: srcServerId,
        clockNow: dst.now,
        detail: "wg_server_peer_gossip",
        expectedAllow: true,
        expectedReason: "ok"
      }
    }
  }

  // Publish MemberDelegation + DeviceAttestation into control plane and make visible to verifiers
  action publishDelegation(del: MemberDelegation): bool = all {
    ctrl' = { ...ctrl, delegs: ctrl.delegs.put(del.id, del) },
    hosts' = hosts.keys().mapBy(hid => {
      val h = hosts.get(hid)
      { ...h, delegations: h.delegations.put(del.id, del) }
    }),
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "publish_delegation",
      actor: del.signerKeyId,
      artifactId: del.id,
      clockNow: del.issuedAt,
      detail: del.handle,
      expectedAllow: true,
      expectedReason: "ok",
      delegation: Set(del)
    }
  }

  action publishDeviceAtt(att: DeviceAttestation, detail: str): bool = all {
    ctrl' = { ...ctrl, deviceAtts: ctrl.deviceAtts.put(att.id, att) },
    hosts' = hosts.keys().mapBy(hid => {
      val h = hosts.get(hid)
      { ...h, deviceAtts: h.deviceAtts.put(att.id, att) }
    }),
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "publish_device_attestation",
      actor: att.signerKeyId,
      artifactId: att.id,
      targetNode: att.nodePubkey,
      clockNow: att.issuedAt,
      detail: detail,
      expectedAllow: true,
      expectedReason: "ok",
      deviceAtt: Set(att)
    }
  }

  // Verify share caller admission on hostId (and update ownerWatermark ONLY if direct Owner-signed & accepted)
  action checkShareCaller(hostId: str, att: DeviceAttestation): bool = {
    val h = hosts.get(hostId)
    val v = admitShareCaller(h, att, h.delegations)
    val isDirect = not(att.isDelegated)
    val nextHost = if (v.allow and isDirect) {
      val nw = updateOwnerWatermark(h.ownerWatermark, true, att.issuedAt, h.now)
      val nc = if (att.issuedAt <= h.now + SKEW_WINDOW)
        maxInt(h.maxValidOwnerContrib, minInt(att.issuedAt, h.now))
      else
        h.maxValidOwnerContrib
      { ...h, ownerWatermark: nw, maxValidOwnerContrib: nc }
    } else h
    all {
      hosts' = hosts.put(hostId, nextHost),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "check_caller",
        actor: hostId,
        artifactId: att.id,
        targetNode: att.nodePubkey,
        clockNow: h.now,
        detail: att.kind,
        expectedAllow: v.allow,
        expectedReason: v.reason,
        deviceAtt: Set(att)
      }
    }
  }

  // Guarded co-owner autoResign (Owner2 running background autoResign on att)
  action runCoOwnerAutoResign(att: DeviceAttestation, newId: str, issuedAt: int): bool = {
    val ownerH = hosts.get("Owner2")
    val v = canAutoResign(ownerH, "K2", att, ownerH.delegations)
    if (v.allow) {
      // Copies roleEpoch VERBATIM (never increments!)
      val refreshed: DeviceAttestation = {
        ...att,
        id: newId,
        tkaHead: ownerH.headHash,
        issuedAt: issuedAt,
        expiresAt: issuedAt + MAX_TTL,
        signerKeyId: "K2",
        autoResignSourceId: att.id
      }
      all {
        ctrl' = { ...ctrl, deviceAtts: ctrl.deviceAtts.put(newId, refreshed) },
        hosts' = hosts.keys().mapBy(hid => {
          val h = hosts.get(hid)
          { ...h, deviceAtts: h.deviceAtts.put(newId, refreshed) }
        }),
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "auto_resign",
          actor: "Owner2",
          artifactId: newId,
          targetNode: att.nodePubkey,
          clockNow: ownerH.now,
          detail: att.id,
          expectedAllow: true,
          expectedReason: "ok",
          deviceAtt: Set(refreshed)
        }
      }
    } else {
      all {
        ctrl' = ctrl,
        hosts' = hosts,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "auto_resign",
          actor: "Owner2",
          artifactId: att.id,
          targetNode: att.nodePubkey,
          clockNow: ownerH.now,
          detail: att.id,
          expectedAllow: false,
          expectedReason: v.reason,
          deviceAtt: Set(att)
        }
      }
    }
  }

  // Publish and deliver SiteAttestation
  action publishSiteAtt(sa: SiteAttestation, detail: str): bool = all {
    ctrl' = { ...ctrl, siteAtts: ctrl.siteAtts.put(sa.id, sa) },
    hosts' = hosts,
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "publish_site_attestation",
      actor: sa.signerKeyId,
      artifactId: sa.id,
      fqdn: sa.fqdn,
      targetNode: sa.nodePubkey,
      clockNow: sa.issuedAt,
      detail: detail,
      expectedAllow: true,
      expectedReason: "ok",
      siteAtt: Set(sa)
    }
  }

  action deliverSiteToCaller(callerId: str, sa: SiteAttestation): bool = {
    val h = hosts.get(callerId)
    val res = ingestSiteAttestation(h, sa, h.delegations, h.deviceAtts)
    all {
      hosts' = hosts.put(callerId, res.host),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "deliver_site",
        actor: callerId,
        artifactId: sa.id,
        fqdn: sa.fqdn,
        targetNode: sa.nodePubkey,
        clockNow: h.now,
        detail: if (sa.nodePubkey == "") "tombstone" else "binding",
        expectedAllow: res.verdict.allow,
        expectedReason: res.verdict.reason,
        siteAtt: Set(sa)
      }
    }
  }

  // Guarded Owner/Co-Owner SiteAttestation autoResign (HGA-005)
  action runOwnerSiteAutoResign(ownerHostId: str, ownerKeyId: str, sa: SiteAttestation, newId: str, issuedAt: int): bool = {
    val ownerH = hosts.get(ownerHostId)
    val v = canAutoResignSite(ownerH, ownerKeyId, sa, ownerH.delegations, ownerH.deviceAtts)
    if (v.allow) {
      val refreshed: SiteAttestation = {
        ...sa,
        id: newId,
        siteSeq: sa.siteSeq + 1,
        tkaHead: ownerH.headHash,
        issuedAt: issuedAt,
        expiresAt: issuedAt + MAX_TTL,
        signerKeyId: ownerKeyId
      }
      val ing = ingestSiteAttestation(ownerH, refreshed, ownerH.delegations, ownerH.deviceAtts)
      val rec: SiteAutoResignRecord = {
        sourceId: sa.id,
        sourceIsDelegated: sa.isDelegated,
        newIsDelegated: refreshed.isDelegated,
        sourceSeq: sa.siteSeq,
        newSeq: refreshed.siteSeq,
        fqdn: sa.fqdn,
        nodePubkey: sa.nodePubkey,
        ownerOverride: sa.ownerOverride
      }
      all {
        ctrl' = {
          ...ctrl,
          siteAtts: ctrl.siteAtts.put(newId, refreshed),
          siteAutoResigns: ctrl.siteAutoResigns.put(newId, rec)
        },
        hosts' = hosts.put(ownerHostId, ing.host),
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "auto_resign_site",
          actor: ownerHostId,
          artifactId: newId,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: ownerH.now,
          detail: sa.id,
          expectedAllow: true,
          expectedReason: "ok",
          siteAtt: Set(refreshed)
        }
      }
    } else {
      all {
        ctrl' = ctrl,
        hosts' = hosts,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "auto_resign_site",
          actor: ownerHostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: ownerH.now,
          detail: sa.id,
          expectedAllow: false,
          expectedReason: v.reason,
          siteAtt: Set(sa)
        }
      }
    }
  }

  // Models a cold-load dual-slot snapshot delivering a valid SiteAttestation into
  // its respective direct: or member: slot (allowing equal-siteSeq dual-slot states
  // to be tested directly against resolveDualSlotSite).
  action coldLoadDualSiteSlot(hostId: str, sa: SiteAttestation): bool = {
    val h = hosts.get(hostId)
    val v = verifySiteAttestation(h, sa, h.delegations, h.deviceAtts)
    val curMax = if (sa.fqdn.in(h.maxSiteSeq.keys())) h.maxSiteSeq.get(sa.fqdn) else 0
    val curOverride = if (sa.fqdn.in(h.ownerOverrideSeq.keys())) h.ownerOverrideSeq.get(sa.fqdn) else 0
    if (not(v.allow)) {
      all {
        hosts' = hosts,
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "cold_load_dual_site",
          actor: hostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: h.now,
          detail: "rejected_invalid",
          expectedAllow: false,
          expectedReason: v.reason,
          siteAtt: Set(sa)
        }
      }
    } else if (sa.siteSeq < curMax) {
      all {
        hosts' = hosts,
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "cold_load_dual_site",
          actor: hostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: h.now,
          detail: "rejected_replay",
          expectedAllow: false,
          expectedReason: "site_seq_replay",
          siteAtt: Set(sa)
        }
      }
    } else if (sa.isDelegated and curOverride > 0 and sa.siteSeq <= curOverride) {
      all {
        hosts' = hosts,
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "cold_load_dual_site",
          actor: hostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: h.now,
          detail: "rejected_owner_override",
          expectedAllow: false,
          expectedReason: "owner_override_sticky",
          siteAtt: Set(sa)
        }
      }
    } else if (sa.siteSeq > curMax) {
      val ing = ingestSiteAttestation(h, sa, h.delegations, h.deviceAtts)
      all {
        hosts' = hosts.put(hostId, ing.host),
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "cold_load_dual_site",
          actor: hostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: h.now,
          detail: "higher_seq_loaded",
          expectedAllow: ing.verdict.allow,
          expectedReason: ing.verdict.reason,
          siteAtt: Set(sa)
        }
      }
    } else {
      // Equal siteSeq: place in opposite slot without overwriting siteBindings so
      // resolveDualSlotSite can exercise equal-siteSeq tie-breaking directly!
      val nextDirect = if (not(sa.isDelegated)) h.directSites.put(sa.fqdn, sa) else h.directSites
      val nextMember = if (sa.isDelegated) h.memberSites.put(sa.fqdn, sa) else h.memberSites
      val nextOverride = if (not(sa.isDelegated) and sa.ownerOverride) maxInt(curOverride, sa.siteSeq) else curOverride
      val nextHost = {
        ...h,
        directSites: nextDirect,
        memberSites: nextMember,
        ownerOverrideSeq: h.ownerOverrideSeq.put(sa.fqdn, nextOverride)
      }
      all {
        hosts' = hosts.put(hostId, nextHost),
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "cold_load_dual_site",
          actor: hostId,
          artifactId: sa.id,
          fqdn: sa.fqdn,
          targetNode: sa.nodePubkey,
          clockNow: h.now,
          detail: "equal_seq_dual_slot_loaded",
          expectedAllow: true,
          expectedReason: "ok",
          siteAtt: Set(sa)
        }
      }
    }
  }

  action checkResolveDualSlotSite(callerId: str, fqdn: str, targetNode: str, sni: str): bool = {
    val h = hosts.get(callerId)
    val v = resolveDualSlotSite(h, fqdn, targetNode, sni, h.delegations, h.deviceAtts)
    all {
      hosts' = hosts,
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "resolve_dual_slot_site",
        actor: callerId,
        fqdn: fqdn,
        targetNode: targetNode,
        sni: sni,
        clockNow: h.now,
        detail: "dual_slot_sni_check",
        expectedAllow: v.allow,
        expectedReason: v.reason
      }
    }
  }

  action checkResolveSite(callerId: str, fqdn: str, targetNode: str, sni: str): bool = {
    val h = hosts.get(callerId)
    val v = resolveSite(h, fqdn, targetNode, sni, h.delegations, h.deviceAtts)
    all {
      hosts' = hosts,
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "resolve_site",
        actor: callerId,
        fqdn: fqdn,
        targetNode: targetNode,
        sni: sni,
        clockNow: h.now,
        detail: "caller_sni_check",
        expectedAllow: v.allow,
        expectedReason: v.reason
      }
    }
  }

  // B2 24-hour restore rollback on control plane + anti-entropy self-heal from synced host
  action b2RestoreRollback: bool = all {
    ctrl' = {
      ...ctrl,
      aums: ctrl.snapshotAums,
      revs: ctrl.snapshotRevs,
      siteAtts: ctrl.snapshotSiteAtts,
      rolledBack: true
    },
    hosts' = hosts,
    firstOwner' = firstOwner,
    nonFirstJoiner' = nonFirstJoiner,
    lastStep' = {
      ...INIT_STEP,
      op: "b2_rollback",
      actor: "control",
      clockNow: START_TIME + B2_RPO,
      detail: "b2_24h_restore",
      expectedAllow: true,
      expectedReason: "ok"
    }
  }

  action antiEntropyHealFromHost(hostId: str): bool = {
    val h = hosts.get(hostId)
    val hostEntries = h.revLog.keys().fold(Set(), (acc, k) => acc.union(h.revLog.get(k).seenEntries))
    val healedAums = h.aumMap.keys().fold(ctrl.aums, (m, k) => m.put(k, h.aumMap.get(k)))
    all {
      ctrl' = {
        ...ctrl,
        aums: healedAums,
        revs: ctrl.revs.union(hostEntries),
        rolledBack: false
      },
      hosts' = hosts,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "anti_entropy_heal",
        actor: hostId,
        clockNow: h.now,
        detail: "upload_higher_local_state",
        expectedAllow: true,
        expectedReason: "ok"
      }
    }
  }

  // Host clock adjustment (skew within +/-5m, future local jump, or pre-NTP backward clock)
  action setHostClock(hostId: str, newNow: int, detail: str): bool = {
    val h = hosts.get(hostId)
    all {
      hosts' = hosts.put(hostId, { ...h, now: newNow }),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "set_clock",
        actor: hostId,
        clockNow: newNow,
        detail: detail,
        expectedAllow: true,
        expectedReason: "ok"
      }
    }
  }

  // Bootstrap HTTP 500 or missing TKAInfo fault on a pinned host -> local lock-pin closes host!
  action triggerBootstrap500Fault(hostId: str): bool = {
    val h = hosts.get(hostId)
    // Local lock-pin immediately calls s.Close() whenever pinned and b.tka == nil
    val faulted = { ...h, bTkaInitialized: false, closed: if (h.pinned) true else h.closed }
    all {
      hosts' = hosts.put(hostId, faulted),
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "bootstrap_500_fault",
        actor: hostId,
        clockNow: h.now,
        detail: "b_tka_nil_lock_pin_closes",
        expectedAllow: false,
        expectedReason: "fail_open_lock_pin_closed"
      }
    }
  }

  action checkL1PeerOnHost(hostId: str, nodePubkey: str): bool = {
    val h = hosts.get(hostId)
    val v = admitL1Peer(h, nodePubkey)
    all {
      hosts' = hosts,
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "check_l1_peer",
        actor: hostId,
        targetNode: nodePubkey,
        clockNow: h.now,
        detail: "layer1_admission",
        expectedAllow: v.allow,
        expectedReason: v.reason
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 8. Target 3 Actions: First-Owner K_boot Ceremony & Non-First Genesis Pin
  // ---------------------------------------------------------------------------

  // Step 1 of first-owner join: tsnet.Server.Up() checks TailnetLockStatus().Enabled
  action firstOwnerUp(preSentTkaInfo: bool): bool = {
    if (preSentTkaInfo) {
      // Pre-sent TKAInfo during first-owner Up() -> immediate fail-closed tamper abort!
      all {
        firstOwner' = {
          ...firstOwner,
          stage: "closed_tamper",
          pinned: false,
          bTkaInitialized: false,
          tkaEnabled: true,
          closed: true,
          attackSeen: "pre_sent_tka"
        },
        hosts' = hosts,
        ctrl' = ctrl,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "genesis_up",
          actor: "firstOwner",
          clockNow: START_TIME,
          detail: "pre_sent_tka_info",
          expectedAllow: false,
          expectedReason: "genesis_pre_sent_tka_tamper"
        }
      }
    } else {
      all {
        firstOwner' = { ...firstOwner, stage: "up_done", tkaEnabled: false, closed: false },
        hosts' = hosts,
        ctrl' = ctrl,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "genesis_up",
          actor: "firstOwner",
          clockNow: START_TIME,
          detail: "clean_up",
          expectedAllow: true,
          expectedReason: "ok"
        }
      }
    }
  }

  // Step 2 of first-owner join: TailnetLockInit(K_boot, K1), optionally with rogue NeedSignatures injected!
  action firstOwnerInit(injectRogueNeedSig: bool): bool = {
    val injected = if (injectRogueNeedSig) Set("node_rogue") else Set()
    val signers = if (injectRogueNeedSig)
      Map("node_alice" -> Set("K_boot"), "node_rogue" -> Set("K_boot"))
    else
      Map("node_alice" -> Set("K_boot"))
    all {
      firstOwner' = {
        ...firstOwner,
        stage: "init_sent",
        activeKeys: Set("K_boot", "K1"),
        injectedNeedSigs: injected,
        peerL1Signers: signers,
        attackSeen: if (injectRogueNeedSig) "injected_need_sigs" else firstOwner.attackSeen
      },
      hosts' = hosts,
      ctrl' = ctrl,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "genesis_init",
        actor: "firstOwner",
        artifactId: "aum_gen",
        targetNode: if (injectRogueNeedSig) "node_rogue" else "",
        clockNow: START_TIME,
        detail: if (injectRogueNeedSig) "injected_need_sigs" else "clean_init",
        expectedAllow: true,
        expectedReason: "ok",
        aum: Set(AUM_GEN)
      }
    }
  }

  // Step 3 of first-owner join: Verify TailnetLockLog root AUM, then immediately burn K_boot!
  action firstOwnerVerifyRootAndBurnKboot(returnedRoot: AUM, logLen: int): bool = {
    val rootValid = and {
      logLen == 1,
      returnedRoot.kind == "checkpoint",
      returnedRoot.parent == "",
      returnedRoot.addedKeys == Set("K_boot", "K1"),
      returnedRoot.removedKeys == Set(),
      returnedRoot.disablementOk,
      returnedRoot.sigValid,
      returnedRoot.signer == "K_boot"
    }
    if (not(rootValid)) {
      all {
        firstOwner' = {
          ...firstOwner,
          stage: "closed_tamper",
          pinned: false,
          pinnedGenesisHash: "",
          bTkaInitialized: false,
          closed: true,
          activeKeys: Set(),
          attackSeen: "swapped_genesis"
        },
        hosts' = hosts,
        ctrl' = ctrl,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "genesis_verify_and_burn",
          actor: "firstOwner",
          artifactId: returnedRoot.hash,
          clockNow: START_TIME,
          detail: "swapped_genesis_rejected",
          expectedAllow: false,
          expectedReason: "genesis_root_mismatch_tamper",
          aum: Set(returnedRoot)
        }
      }
    } else {
      // Immediately emit RemoveKey(K_boot), switch to K1, sign ONLY node_alice & node_core under K1!
      val updatedSigs = firstOwner.peerL1Signers
        .put("node_alice", Set("K_boot", "K1"))
        .put("node_core", Set("K1"))
      all {
        firstOwner' = {
          ...firstOwner,
          stage: "ready",
          pinned: true,
          pinnedGenesisHash: returnedRoot.hash,
          bTkaInitialized: true,
          tkaEnabled: true,
          closed: false,
          activeKeys: Set("K1"),
          permanentlyRemovedKeys: Set("K_boot"),
          peerL1Signers: updatedSigs
        },
        hosts' = hosts,
        ctrl' = ctrl,
        nonFirstJoiner' = nonFirstJoiner,
        lastStep' = {
          ...INIT_STEP,
          op: "genesis_verify_and_burn",
          actor: "firstOwner",
          artifactId: returnedRoot.hash,
          clockNow: START_TIME,
          detail: "kboot_burned_pin_written",
          expectedAllow: true,
          expectedReason: "ok",
          aum: Set(returnedRoot)
        }
      }
    }
  }

  action checkGenesisL1Peer(nodePubkey: str): bool = {
    val v = admitGenesisL1Peer(firstOwner, nodePubkey)
    all {
      hosts' = hosts,
      ctrl' = ctrl,
      firstOwner' = firstOwner,
      nonFirstJoiner' = nonFirstJoiner,
      lastStep' = {
        ...INIT_STEP,
        op: "check_genesis_l1_peer",
        actor: "firstOwner",
        targetNode: nodePubkey,
        clockNow: START_TIME,
        detail: "post_kboot_burn_l1_check",
        expectedAllow: v.allow,
        expectedReason: v.reason
      }
    }
  }

  // Non-first join ceremony with out-of-band pinned expectedGenesisHash
  action nonFirstJoinAttempt(tkaEnabledResp: bool, rootAum: AUM): bool = {
    val ok = and {
      tkaEnabledResp,
      rootAum.parent == "",
      rootAum.hash == nonFirstJoiner.expectedGenesisHash,
      rootAum.sigValid
    }
    if (not(ok)) {
      val reason = if (not(tkaEnabledResp)) "join_tka_disabled_downgrade" else "join_genesis_pin_mismatch"
      val atk = if (not(tkaEnabledResp)) "tka_disabled" else "fake_genesis"
      all {
        nonFirstJoiner' = {
          ...nonFirstJoiner,
          stage: "closed_pin_mismatch",
          pinned: true,
          pinnedGenesisHash: nonFirstJoiner.expectedGenesisHash,
          bTkaInitialized: false,
          tkaEnabled: tkaEnabledResp,
          closed: true,
          rootAumHash: rootAum.hash,
          attackSeen: atk
        },
        hosts' = hosts,
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        lastStep' = {
          ...INIT_STEP,
          op: "non_first_join",
          actor: "nonFirstJoiner",
          artifactId: rootAum.hash,
          clockNow: START_TIME,
          detail: atk,
          expectedAllow: false,
          expectedReason: reason,
          aum: Set(rootAum)
        }
      }
    } else {
      all {
        nonFirstJoiner' = {
          ...nonFirstJoiner,
          stage: "ready",
          pinned: true,
          pinnedGenesisHash: rootAum.hash,
          bTkaInitialized: true,
          tkaEnabled: true,
          closed: false,
          rootAumHash: rootAum.hash,
          attackSeen: ""
        },
        hosts' = hosts,
        ctrl' = ctrl,
        firstOwner' = firstOwner,
        lastStep' = {
          ...INIT_STEP,
          op: "non_first_join",
          actor: "nonFirstJoiner",
          artifactId: rootAum.hash,
          clockNow: START_TIME,
          detail: "pin_verified",
          expectedAllow: true,
          expectedReason: "ok",
          aum: Set(rootAum)
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 9. Non-Deterministic Simulation Step (Byzantine Adversary + Honest Moves)
  // ---------------------------------------------------------------------------

  pure val TARGET_DEMOTE_BOB: RevTarget = {
    targetType: "member", memberId: "m_bob", pubkey: "", fqdn: "", minRoleEpoch: 2, minSiteSeq: 0
  }
  pure val TARGET_KICK_BOB: RevTarget = {
    targetType: "member", memberId: "m_bob", pubkey: "", fqdn: "", minRoleEpoch: 0, minSiteSeq: 0
  }
  pure val TARGET_KICK_MALLORY: RevTarget = {
    targetType: "member", memberId: "m_mallory", pubkey: "", fqdn: "", minRoleEpoch: 0, minSiteSeq: 0
  }
  pure val TARGET_REVOKE_MP_MALLORY: RevTarget = {
    targetType: "member_pubkey", memberId: "", pubkey: "mp_mallory_1", fqdn: "", minRoleEpoch: 0, minSiteSeq: 0
  }
  pure val TARGET_REVOKE_MP_CAROL_1: RevTarget = {
    targetType: "member_pubkey", memberId: "", pubkey: "mp_carol_1", fqdn: "", minRoleEpoch: 0, minSiteSeq: 0
  }
  pure val TARGET_REVOKE_NODE_ROGUE: RevTarget = {
    targetType: "node_pubkey", memberId: "", pubkey: "node_rogue", fqdn: "", minRoleEpoch: 0, minSiteSeq: 0
  }
  pure val TARGET_REVOKE_SITE_APP: RevTarget = {
    targetType: "site", memberId: "", pubkey: "", fqdn: "app.example.pen", minRoleEpoch: 0, minSiteSeq: 2
  }

  // Pre-constructed canonical & adversarial artifact pool for simulation + tests
  pure val REV_K1_SEQ1_DEMOTE_BOB: RevEntry = {
    entryHash: "rev_k1_1", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 1, prevHash: "0", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 120, targets: Set(TARGET_DEMOTE_BOB), sigValid: true
  }
  pure val REV_K1_SEQ2_NODE_ROGUE: RevEntry = {
    entryHash: "rev_k1_2", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 2, prevHash: "rev_k1_1", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 180, targets: Set(TARGET_REVOKE_NODE_ROGUE), sigValid: true
  }
  pure val REV_K1_SEQ3_KICK_MALLORY: RevEntry = {
    entryHash: "rev_k1_3", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 3, prevHash: "rev_k1_2", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 240, targets: Set(TARGET_KICK_MALLORY, TARGET_REVOKE_MP_MALLORY), sigValid: true
  }
  pure val REV_K1_SEQ4_FUTURE_CLOCK: RevEntry = {
    entryHash: "rev_k1_4_future", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 4, prevHash: "rev_k1_3", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 5000, targets: Set(TARGET_REVOKE_MP_CAROL_1), sigValid: true
  }
  pure val REV_K1_I111_CAROL: RevEntry = {
    entryHash: "rev_k1_i111", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 1, prevHash: "0", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 200, targets: Set(TARGET_REVOKE_MP_CAROL_1), sigValid: true
  }
  pure val REV_K2_SEQ1_KICK_BOB: RevEntry = {
    entryHash: "rev_k2_1a", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K2", seq: 1, prevHash: "0", keyAddedAum: "aum_add_k2",
    issuedAt: START_TIME + 150, targets: Set(TARGET_KICK_BOB), sigValid: true
  }
  pure val REV_K2_SEQ1_EQUIV_MALLORY: RevEntry = {
    entryHash: "rev_k2_1b_equiv", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K2", seq: 1, prevHash: "0", keyAddedAum: "aum_add_k2",
    issuedAt: START_TIME + 155, targets: Set(TARGET_KICK_MALLORY), sigValid: true
  }
  pure val REV_K2_SEQ2_POST_REMOVE: RevEntry = {
    entryHash: "rev_k2_2_postrm", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K2", seq: 2, prevHash: "rev_k2_1a", keyAddedAum: "aum_add_k2",
    issuedAt: START_TIME + 300, targets: Set(TARGET_REVOKE_SITE_APP), sigValid: true
  }

  pure val ATT_BOB_DEMOTED_E2: DeviceAttestation = {
    id: "att_bob_member_e2", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_bob", memberId: "m_bob", handle: "bob",
    kind: "personal", hasRole: true, role: "member", roleEpoch: 2,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 120, expiresAt: START_TIME + 120 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_K2_POST_REMOVE_GRANT: DeviceAttestation = {
    id: "att_k2_post_rm", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_rogue", memberId: "m_rogue", handle: "rogue",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 120, expiresAt: START_TIME + 120 + MAX_TTL,
    signerKeyId: "K2", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_FORK_A_ORPHAN: DeviceAttestation = {
    id: "att_fork_a_orphan", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_alice", memberId: "m_alice", handle: "alice",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_fork_a", issuedAt: START_TIME + 130, expiresAt: START_TIME + 130 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_MALLORY_ILLEGAL_ROLE: DeviceAttestation = {
    id: "att_mallory_illegal_role", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_mallory_p", memberId: "m_mallory", handle: "mallory",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + 100 + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_MALLORY_SKEWED_DELEG: DeviceAttestation = {
    id: "att_mallory_skewed_deleg", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_mallory_p", memberId: "m_mallory", handle: "mallory",
    kind: "personal", hasRole: false, role: "", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 260, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_CORE_CALLER: DeviceAttestation = {
    id: "att_core_caller", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_core", memberId: "m_alice", handle: "alice",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_ALICE_TTL_TOO_LONG: DeviceAttestation = {
    id: "att_alice_ttl_too_long", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_alice", memberId: "m_alice", handle: "alice",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME, expiresAt: START_TIME + MAX_TTL + 1,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val REV_WRONG_STATE_ID: RevEntry = {
    entryHash: "rev_bad_state_id", penZone: PEN_ZONE, tkaStateId: WRONG_STATE_ID,
    signerKeyId: "K1", seq: 1, prevHash: "0", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 100, targets: Set(TARGET_KICK_BOB), sigValid: true
  }
  pure val REV_WRONG_PEN_ZONE: RevEntry = {
    entryHash: "rev_bad_pen_zone", penZone: WRONG_PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 1, prevHash: "0", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 100, targets: Set(TARGET_KICK_BOB), sigValid: true
  }
  pure val REV_BAD_KEY_ADDED_AUM: RevEntry = {
    entryHash: "rev_bad_key_aum", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K2", seq: 1, prevHash: "0", keyAddedAum: "aum_gen", // K2 was added in aum_add_k2, NOT aum_gen!
    issuedAt: START_TIME + 100, targets: Set(TARGET_KICK_BOB), sigValid: true
  }
  pure val REV_BAD_PREV_HASH: RevEntry = {
    entryHash: "rev_bad_prev_hash", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 2, prevHash: "wrong_prev_hash", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 150, targets: Set(TARGET_KICK_MALLORY), sigValid: true
  }
  pure val REV_K1_SEQ1_SITE_APP_MIN2: RevEntry = {
    entryHash: "rev_k1_site_min2", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    signerKeyId: "K1", seq: 1, prevHash: "0", keyAddedAum: "aum_gen",
    issuedAt: START_TIME + 150, targets: Set(TARGET_REVOKE_SITE_APP), sigValid: true
  }
  pure val ATT_DELEG_TTL_EXCEEDS_PARENT: DeviceAttestation = {
    id: "att_deleg_ttl_exceeds", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_carol_p", memberId: "m_carol", handle: "carol",
    kind: "personal", hasRole: false, role: "", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL + 100,
    signerKeyId: "mp_carol_1", isDelegated: true, delegationId: "del_carol_1", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_ALICE_EXPIRED: DeviceAttestation = {
    id: "att_alice_expired", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_alice", memberId: "m_alice", handle: "alice",
    kind: "personal", hasRole: true, role: "owner", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME - 1000, expiresAt: START_TIME,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val SITE_MALLORY_DELEG_OWNER_OVERRIDE: SiteAttestation = {
    id: "site_mallory_deleg_override", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.mallory.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 1, ownerOverride: true,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }

  // I-111 re-link artifacts for Carol
  pure val DEL_CAROL_2: MemberDelegation = {
    id: "del_carol_2", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    memberId: "m_carol", handle: "carol", memberPubkey: "mp_carol_2",
    allowedKinds: Set("personal", "server"),
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 200, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "K1", sigValid: true
  }
  pure val ATT_CAROL_SRV_OWNER_RESIGN: DeviceAttestation = {
    id: "att_carol_srv_i111", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_carol_srv", memberId: "m_carol", handle: "carol",
    kind: "server", hasRole: false, role: "", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 200, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true, autoResignSourceId: ""
  }
  pure val ATT_CAROL_SRV2_NEWKEY: DeviceAttestation = {
    id: "att_carol_srv2_newkey", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    nodePubkey: "node_carol_srv2", memberId: "m_carol", handle: "carol",
    kind: "server", hasRole: false, role: "", roleEpoch: 1,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 250, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "mp_carol_2", isDelegated: true, delegationId: "del_carol_2", sigValid: true, autoResignSourceId: ""
  }
  pure val SITE_CAROL_I111_OWNER: SiteAttestation = {
    id: "site_carol_2_i111", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.carol.example.pen", nodePubkey: "node_carol_srv", memberId: "m_carol",
    siteSeq: 2, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 200, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true
  }
  pure val SITE_CAROL_3_NEWKEY: SiteAttestation = {
    id: "site_carol_3_newkey", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.carol.example.pen", nodePubkey: "node_carol_srv2", memberId: "m_carol",
    siteSeq: 3, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 250, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "mp_carol_2", isDelegated: true, delegationId: "del_carol_2", sigValid: true
  }
  pure val SITE_CAROL_3_TOMBSTONE: SiteAttestation = {
    id: "site_carol_3_tombstone", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.carol.example.pen", nodePubkey: "", memberId: "m_carol",
    siteSeq: 3, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 250, expiresAt: START_TIME + 200 + MAX_TTL,
    signerKeyId: "mp_carol_2", isDelegated: true, delegationId: "del_carol_2", sigValid: true
  }

  // SiteAttestation transfer, tombstone & colluding Mallory namespace attacks
  pure val SITE_APP_2_TRANSFER: SiteAttestation = {
    id: "site_app_2_transfer", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "app.example.pen", nodePubkey: "node_carol_srv", memberId: "m_carol",
    siteSeq: 2, ownerOverride: true,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 220, expiresAt: START_TIME + 220 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true
  }
  pure val SITE_APP_3_TOMBSTONE: SiteAttestation = {
    id: "site_app_3_tombstone", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "app.example.pen", nodePubkey: "", memberId: "m_alice",
    siteSeq: 3, ownerOverride: true,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 260, expiresAt: START_TIME + 260 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true
  }
  pure val SITE_MALLORY_OWN_VALID: SiteAttestation = {
    id: "site_mallory_own_1", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.mallory.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 1, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }
  pure val SITE_MALLORY_FORGED_TOPLEVEL: SiteAttestation = {
    id: "site_mallory_forged_top", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "app.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 99, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }
  pure val SITE_MALLORY_FORGED_CAROL: SiteAttestation = {
    id: "site_mallory_forged_carol", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.carol.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 99, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }
  pure val SITE_MALLORY_FORGED_RESERVED: SiteAttestation = {
    id: "site_mallory_forged_reserved", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "api.mallory.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 1, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }
  pure val SITE_MALLORY_FORGED_HOME: SiteAttestation = {
    id: "site_mallory_forged_home", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "home.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 1, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 100, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }
  pure val SITE_OWNER_OVERRIDE_MALLORY: SiteAttestation = {
    id: "site_owner_override_mallory_2", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.mallory.example.pen", nodePubkey: "", memberId: "m_alice",
    siteSeq: 2, ownerOverride: true,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 220, expiresAt: START_TIME + 220 + MAX_TTL,
    signerKeyId: "K1", isDelegated: false, delegationId: "", sigValid: true
  }
  pure val SITE_MALLORY_POST_OVERRIDE_3: SiteAttestation = {
    id: "site_mallory_post_override_3", penZone: PEN_ZONE, tkaStateId: STATE_ID,
    fqdn: "blog.mallory.example.pen", nodePubkey: "node_mallory_srv", memberId: "m_mallory",
    siteSeq: 3, ownerOverride: false,
    tkaHead: "aum_add_k2", issuedAt: START_TIME + 240, expiresAt: START_TIME + MAX_TTL,
    signerKeyId: "mp_mallory_1", isDelegated: true, delegationId: "del_mallory_1", sigValid: true
  }

  // Non-deterministic step action for bounded model checking (`quint run`)
  action step = any {
    // 1. AUM mutations (forks, RemoveKey(K2), re-add K2 attempt)
    all {
      nondet aum = oneOf(Set(AUM_FORK_A, AUM_FORK_B, AUM_RM_K2, AUM_READD_K2, AUM_FAKE_GEN))
      publishAumToControl(aum, "sim_publish_aum")
    },
    all {
      nondet hid = oneOf(HOSTS)
      nondet aumHash = oneOf(ctrl.aums.keys())
      deliverAumToHost(hid, ctrl.aums.get(aumHash))
    },

    // 2. RevocationLog emissions (K1 chain, K2 stolen/equivocation/post-RemoveKey, future clock)
    all {
      nondet entry = oneOf(Set(
        REV_K1_SEQ1_DEMOTE_BOB,
        REV_K1_SEQ2_NODE_ROGUE,
        REV_K1_SEQ3_KICK_MALLORY,
        REV_K1_SEQ4_FUTURE_CLOCK,
        REV_K2_SEQ1_KICK_BOB,
        REV_K2_SEQ1_EQUIV_MALLORY,
        REV_K2_SEQ2_POST_REMOVE
      ))
      publishRevToControl(entry, "sim_publish_rev")
    },
    all {
      ctrl.revs.size() > 0,
      nondet hid = oneOf(HOSTS)
      nondet entry = oneOf(ctrl.revs)
      nondet ch = oneOf(Set("control_sync", "wg_direct_push"))
      deliverRevToHost(hid, entry, ch)
    },
    all {
      nondet dst = oneOf(Set("Caller", "Owner2", "H2"))
      nondet src = oneOf(SERVER_HOSTS)
      gossipRevlogFromServer(dst, src)
    },

    // 3. Attestations, I-111 delegations, autoResign, and caller checks
    all {
      nondet del = oneOf(Set(DEL_CAROL_2))
      publishDelegation(del)
    },
    all {
      nondet att = oneOf(Set(
        ATT_BOB_DEMOTED_E2,
        ATT_K2_POST_REMOVE_GRANT,
        ATT_FORK_A_ORPHAN,
        ATT_MALLORY_ILLEGAL_ROLE,
        ATT_MALLORY_SKEWED_DELEG,
        ATT_CORE_CALLER,
        ATT_CAROL_SRV_OWNER_RESIGN,
        ATT_CAROL_SRV2_NEWKEY
      ))
      publishDeviceAtt(att, "sim_publish_att")
    },
    all {
      nondet hid = oneOf(SERVER_HOSTS)
      nondet attId = oneOf(ctrl.deviceAtts.keys())
      checkShareCaller(hid, ctrl.deviceAtts.get(attId))
    },
    all {
      nondet att = oneOf(Set(ATT_BOB_ADMIN, ATT_BOB_MEMBER_K2, ATT_MALLORY_P1, ATT_ALICE))
      nondet skew = oneOf(Set(-240, 0, 240))
      runCoOwnerAutoResign(att, "att_autoresign_sim", hosts.get("Owner2").now + skew)
    },

    // 4. SiteAttestation namespace attacks, I-111 handoff, transfers, tombstones & resolution
    all {
      nondet sa = oneOf(Set(
        SITE_APP_1,
        SITE_APP_2_TRANSFER,
        SITE_APP_3_TOMBSTONE,
        SITE_CAROL_1,
        SITE_CAROL_I111_OWNER,
        SITE_CAROL_3_NEWKEY,
        SITE_CAROL_3_TOMBSTONE,
        SITE_MALLORY_OWN_VALID,
        SITE_MALLORY_FORGED_TOPLEVEL,
        SITE_MALLORY_FORGED_CAROL,
        SITE_MALLORY_FORGED_RESERVED,
        SITE_MALLORY_FORGED_HOME,
        SITE_OWNER_OVERRIDE_MALLORY,
        SITE_MALLORY_POST_OVERRIDE_3
      ))
      publishSiteAtt(sa, "sim_publish_site")
    },
    all {
      nondet cid = oneOf(Set("Caller", "Owner2"))
      nondet sid = oneOf(ctrl.siteAtts.keys())
      deliverSiteToCaller(cid, ctrl.siteAtts.get(sid))
    },
    all {
      nondet sid = oneOf(ctrl.siteAtts.keys())
      coldLoadDualSiteSlot("Caller", ctrl.siteAtts.get(sid))
    },
    all {
      hosts.get("Owner2").directSites.keys().size() > 0,
      nondet fqdn = oneOf(hosts.get("Owner2").directSites.keys())
      val sa = hosts.get("Owner2").directSites.get(fqdn)
      val rid = if (fqdn == "app.example.pen") "site_autoresign_app"
                else if (fqdn == "blog.carol.example.pen") "site_autoresign_carol"
                else "site_autoresign_other"
      runOwnerSiteAutoResign("Owner2", "K2", sa, rid, hosts.get("Owner2").now)
    },
    all {
      nondet fqdn = oneOf(FQDN_TABLE.keys())
      nondet node = oneOf(Set("node_owner_srv", "node_carol_srv", "node_carol_srv2", "node_mallory_srv", "node_core"))
      nondet sni = oneOf(Set(fqdn, "other.example.pen"))
      checkResolveSite("Caller", fqdn, node, sni)
    },
    all {
      nondet fqdn = oneOf(FQDN_TABLE.keys())
      nondet node = oneOf(Set("node_owner_srv", "node_carol_srv", "node_carol_srv2", "node_mallory_srv", "node_core"))
      nondet sni = oneOf(Set(fqdn, "other.example.pen"))
      checkResolveDualSlotSite("Caller", fqdn, node, sni)
    },

    // 5. B2 24h restore rollback, anti-entropy heal, clock skew/jumps, bootstrap 500 fault
    b2RestoreRollback,
    all {
      nondet hid = oneOf(SERVER_HOSTS)
      antiEntropyHealFromHost(hid)
    },
    all {
      nondet hid = oneOf(HOSTS)
      nondet newNow = oneOf(Set(START_TIME - 1000, START_TIME + 60, START_TIME + 240, START_TIME + 350, START_TIME + 864000))
      setHostClock(hid, newNow, "sim_clock_move")
    },
    all {
      nondet hid = oneOf(Set("H2"))
      triggerBootstrap500Fault(hid)
    },

    // 6. Target 3: Genesis K_boot ceremony & non-first join pin attacks
    all {
      firstOwner.stage == "idle",
      nondet preSent = oneOf(Set(false, true))
      firstOwnerUp(preSent)
    },
    all {
      firstOwner.stage == "up_done",
      nondet inject = oneOf(Set(false, true))
      firstOwnerInit(inject)
    },
    all {
      firstOwner.stage == "init_sent",
      nondet root = oneOf(Set(AUM_GEN, AUM_FAKE_GEN))
      nondet logLen = oneOf(Set(1, 2))
      firstOwnerVerifyRootAndBurnKboot(root, logLen)
    },
    all {
      nonFirstJoiner.stage == "idle",
      nondet tkaOn = oneOf(Set(true, false))
      nondet root = oneOf(Set(AUM_GEN, AUM_FAKE_GEN))
      nonFirstJoinAttempt(tkaOn, root)
    }
  }

  // ---------------------------------------------------------------------------
  // 10. Safety Invariants (All Non-Tautological Cross-Component Properties)
  // ---------------------------------------------------------------------------

  // Invariant 1: Host never drops or re-admits a member/node/member_pubkey whose
  // revocation it previously accepted and persisted (survives RemoveKey, B2 rollback, forks).
  val monotonicLocalRevocations: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    and {
      h.everAcceptedRevocations.subseteq(h.persistedRevocations),
      h.deviceAtts.keys().forall(attId => {
        val att = h.deviceAtts.get(attId)
        val matchedEverRevoked = h.everAcceptedRevocations.exists(r => or {
          r.targetType == "member" and r.memberId == att.memberId and (r.minRoleEpoch == 0 or att.roleEpoch < r.minRoleEpoch),
          r.targetType == "node_pubkey" and r.pubkey == att.nodePubkey,
          att.isDelegated and r.targetType == "member_pubkey" and r.pubkey == att.signerKeyId
        })
        matchedEverRevoked.implies(not(admitShareCaller(h, att, h.delegations).allow))
      })
    }
  })

  // Invariant 2: Once a host processes RemoveKey(K_old), ZERO newly seen revocations
  // or granting artifacts signed by K_old are accepted (even if K_old is later re-added).
  val postRemoveKeyRejected: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    h.permanentlyRemovedKeys.forall(k => {
      val seenHashes = getSignerRev(h, k).seenEntries.map(e => e.entryHash)
      val atRemoval = if (k.in(h.entriesAtRemoval.keys())) h.entriesAtRemoval.get(k) else Set()
      and {
        not(k.in(h.activeKeys)),
        seenHashes.subseteq(atRemoval),
        h.deviceAtts.keys().forall(attId => {
          val att = h.deviceAtts.get(attId)
          val signedByRemoved = (not(att.isDelegated) and att.signerKeyId == k)
            or (att.isDelegated and att.delegationId.in(h.delegations.keys()) and h.delegations.get(att.delegationId).signerKeyId == k)
          signedByRemoved.implies(not(admitShareCaller(h, att, h.delegations).allow))
        })
      }
    })
  })

  // Invariant 3: Demoted admin (min_role_epoch) is never resurrected by a stale
  // co-owner's autoResign or +/-5m clock skew; autoResign never bumps role_epoch,
  // never upgrades delegated attestations, and never cross-signer renews elevated roles.
  val demotionMonotonic: bool = and {
    HOSTS.forall(hid => {
      val h = hosts.get(hid)
      h.persistedRevocations.forall(r =>
        (r.targetType == "member" and r.minRoleEpoch > 0).implies(
          h.deviceAtts.keys().forall(attId => {
            val att = h.deviceAtts.get(attId)
            (att.memberId == r.memberId and att.roleEpoch < r.minRoleEpoch).implies(
              not(admitShareCaller(h, att, h.delegations).allow)
            )
          })
        )
      )
    }),
    ctrl.deviceAtts.keys().forall(attId => {
      val att = ctrl.deviceAtts.get(attId)
      (att.autoResignSourceId != "" and att.autoResignSourceId.in(ctrl.deviceAtts.keys())).implies({
        val src = ctrl.deviceAtts.get(att.autoResignSourceId)
        and {
          att.roleEpoch == src.roleEpoch,
          not(src.isDelegated),
          not(att.isDelegated),
          (src.hasRole and src.role.in(Set("admin", "owner"))).implies(att.signerKeyId == src.signerKeyId)
        }
      })
    })
  }

  // Invariant 4: seq gaps immediately apply and persist higher-seq revocations,
  // flag hasGap without advancing maxSeq across missing seq numbers, and fail closed while gapped.
  val gapSafeRevocation: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    h.revLog.keys().forall(s => {
      val st = h.revLog.get(s)
      val higherEntries = st.seenEntries.filter(e => e.seq > st.maxSeq)
      and {
        (higherEntries.size() > 0).implies(and {
          st.hasGap,
          higherEntries.forall(e => e.targets.subseteq(h.persistedRevocations))
        }),
        // Contiguous chain completeness for 1..maxSeq
        (st.maxSeq > 0).implies(1.to(st.maxSeq).forall(i => st.seenEntries.exists(e => e.seq == i))),
        // Fail closed while any signer has a gap
        st.hasGap.implies(h.deviceAtts.keys().forall(attId =>
          not(admitShareCaller(h, h.deviceAtts.get(attId), h.delegations).allow)
        ))
      }
    })
  })

  // Invariant 5: Same-seq equivocation forks apply the union of both branches
  // and flag critical compromise alert (equivocated == true).
  val equivocationUnion: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    h.revLog.keys().forall(s => {
      val st = h.revLog.get(s)
      st.seenEntries.forall(e1 =>
        st.seenEntries.forall(e2 =>
          (e1.seq == e2.seq and e1.entryHash != e2.entryHash).implies(and {
            st.equivocated,
            e1.targets.subseteq(h.persistedRevocations),
            e2.targets.subseteq(h.persistedRevocations)
          })
        )
      )
    })
  })

  // Invariant 6: last_seen_verified_unix (ownerWatermark) is never poisoned by
  // member-delegated artifacts, raw local clock jumps, or future issued_at > now + 5m;
  // and when now < ownerWatermark - 5m, host fails closed.
  val watermarkSafe: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    and {
      h.ownerWatermark <= h.maxValidOwnerContrib,
      (h.now < h.ownerWatermark - SKEW_WINDOW).implies(
        h.deviceAtts.keys().forall(attId =>
          not(admitShareCaller(h, h.deviceAtts.get(attId), h.delegations).allow)
        )
      )
    }
  })

  // Invariant 7: Colluding member never claims top-level, reserved, or another handle's FQDN;
  // core never satisfies non-home SiteAttestation; SNI mismatch always rejected.
  val namespaceIsolation: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    and {
      h.siteBindings.keys().forall(fqdn => {
        val b = h.siteBindings.get(fqdn)
        val meta = lookupFQDN(fqdn)
        and {
          not(meta.isReserved),
          b.nodePubkey != "node_core",
          b.isDelegated.implies(and {
            not(b.ownerOverride),
            meta.scope == "member_scoped",
            b.delegationId.in(h.delegations.keys()),
            meta.ownerHandle == h.delegations.get(b.delegationId).handle
          })
        }
      }),
      // Verify core can never resolve non-home FQDN and mismatched SNI always fails
      FQDN_TABLE.keys().forall(fqdn => and {
        (fqdn != "home.example.pen").implies(
          not(resolveSite(h, fqdn, "node_core", fqdn, h.delegations, h.deviceAtts).allow)
        ),
        not(resolveSite(h, fqdn, "node_owner_srv", "wrong.example.pen", h.delegations, h.deviceAtts).allow)
      })
    }
  })

  // Invariant 8: Old site_seq / unshared tombstones / site revocations always rejected;
  // owner_override=true bindings are never superseded by delegated member attestations.
  val noSiteReplay: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    h.siteBindings.keys().forall(fqdn => {
      val b = h.siteBindings.get(fqdn)
      val maxS = if (fqdn.in(h.maxSiteSeq.keys())) h.maxSiteSeq.get(fqdn) else 0
      val ovS = if (fqdn.in(h.ownerOverrideSeq.keys())) h.ownerOverrideSeq.get(fqdn) else 0
      and {
        b.siteSeq == maxS,
        (ovS > 0 and b.isDelegated).implies(b.siteSeq > ovS),
        b.isTombstone.implies(
          Set("node_owner_srv", "node_carol_srv", "node_carol_srv2", "node_mallory_srv", "node_core").forall(n =>
            not(resolveSite(h, fqdn, n, fqdn, h.delegations, h.deviceAtts).allow)
          )
        ),
        // Any lower site_seq replay against h is rejected by ingestSiteAttestation
        ctrl.siteAtts.keys().forall(sid => {
          val sa = ctrl.siteAtts.get(sid)
          (sa.fqdn == fqdn and sa.siteSeq < maxS).implies(
            not(ingestSiteAttestation(h, sa, h.delegations, h.deviceAtts).verdict.allow)
          )
        })
      }
    })
  })

  // Invariant 9: Swapped genesis, pre-sent TKAInfo, or mismatched non-first pin always closes/fails closed.
  val genesisPinSafe: bool = and {
    (firstOwner.attackSeen == "pre_sent_tka" or firstOwner.attackSeen == "swapped_genesis").implies(and {
      firstOwner.stage == "closed_tamper",
      firstOwner.closed,
      not(firstOwner.pinned),
      Set("node_alice", "node_rogue", "node_core").forall(n => not(admitGenesisL1Peer(firstOwner, n).allow))
    }),
    (nonFirstJoiner.attackSeen == "fake_genesis" or nonFirstJoiner.attackSeen == "tka_disabled").implies(and {
      nonFirstJoiner.stage == "closed_pin_mismatch",
      nonFirstJoiner.closed,
      not(nonFirstJoiner.bTkaInitialized)
    }),
    (nonFirstJoiner.stage == "ready").implies(and {
      nonFirstJoiner.tkaEnabled,
      nonFirstJoiner.bTkaInitialized,
      not(nonFirstJoiner.closed),
      nonFirstJoiner.rootAumHash == nonFirstJoiner.expectedGenesisHash
    })
  }

  // Invariant 10: RemoveKey(K_boot) invalidates all injected NeedSignatures once ready.
  val kbootBurnSafe: bool = (firstOwner.stage == "ready").implies(and {
    not("K_boot".in(firstOwner.activeKeys)),
    "K_boot".in(firstOwner.permanentlyRemovedKeys),
    firstOwner.pinned,
    firstOwner.pinnedGenesisHash == "aum_gen",
    firstOwner.injectedNeedSigs.forall(rogue => not(admitGenesisL1Peer(firstOwner, rogue).allow))
  })

  // Invariant 11: b.tka == nil or unhealthy lock-pin on any pinned host never admits unsigned peers or callers.
  val noFailOpenAdmission: bool = HOSTS.forall(hid => {
    val h = hosts.get(hid)
    (h.pinned and (not(h.bTkaInitialized) or not(h.tkaEnabled) or h.rootAumHash != h.pinnedGenesisHash or h.closed)).implies(and {
      Set("node_rogue", "node_alice", "node_bob", "node_core").forall(n => not(admitL1Peer(h, n).allow)),
      h.deviceAtts.keys().forall(attId => not(admitShareCaller(h, h.deviceAtts.get(attId), h.delegations).allow)),
      FQDN_TABLE.keys().forall(fqdn => not(resolveSite(h, fqdn, "node_owner_srv", fqdn, h.delegations, h.deviceAtts).allow))
    })
  })

  // Invariant 12 (HGA-005): Dual-slot SiteAttestation auto-resign never resurrects
  // unshared (tombstoned) or migrated member sites after I-111 relink, and equal-siteSeq
  // non-override direct:/member: conflicts always fail closed.
  val noSiteAutoResignResurrection: bool = and {
    // Every auto-resigned SiteAttestation comes from a direct Owner attestation,
    // bumps siteSeq by exactly 1, and preserves fqdn/nodePubkey/ownerOverride verbatim
    // (checked both on the ghost log and on ctrl.siteAtts when not rolled back by B2).
    ctrl.siteAutoResigns.keys().forall(newId => {
      val rec = ctrl.siteAutoResigns.get(newId)
      and {
        not(rec.sourceIsDelegated),
        not(rec.newIsDelegated),
        rec.newSeq == rec.sourceSeq + 1,
        newId.in(ctrl.siteAtts.keys()).implies({
          val sa = ctrl.siteAtts.get(newId)
          and {
            not(sa.isDelegated),
            sa.siteSeq == rec.sourceSeq + 1,
            sa.fqdn == rec.fqdn,
            sa.nodePubkey == rec.nodePubkey,
            sa.ownerOverride == rec.ownerOverride
          }
        })
      }
    }),
    HOSTS.forall(hid => {
      val h = hosts.get(hid)
      h.directSites.keys().forall(fqdn => {
        val d = h.directSites.get(fqdn)
        val curMax = if (fqdn.in(h.maxSiteSeq.keys())) h.maxSiteSeq.get(fqdn) else 0
        val curOverride = if (fqdn.in(h.ownerOverrideSeq.keys())) h.ownerOverrideSeq.get(fqdn) else 0
        and {
          // A synced host with maxSiteSeq > direct.siteSeq MUST refuse auto-resign of direct:<fqdn>
          (curMax > d.siteSeq).implies(and {
            not(canAutoResignSite(h, "K1", d, h.delegations, h.deviceAtts).allow),
            not(canAutoResignSite(h, "K2", d, h.delegations, h.deviceAtts).allow)
          }),
          // Whenever member:<fqdn> holds a valid attestation at >= direct.siteSeq (not blocked by
          // ownerOverride) with a different target or unshare tombstone, direct.nodePubkey MUST NOT resolve!
          fqdn.in(h.memberSites.keys()).implies({
            val m = h.memberSites.get(fqdn)
            val memberValid = and {
              m.isDelegated,
              m.siteSeq >= curMax,
              not(curOverride > 0 and m.siteSeq <= curOverride),
              verifySiteAttestation(h, m, h.delegations, h.deviceAtts).allow
            }
            (memberValid and not(d.ownerOverride) and m.siteSeq >= d.siteSeq).implies(and {
              (m.nodePubkey != d.nodePubkey and d.nodePubkey != "").implies(
                not(resolveDualSlotSite(h, fqdn, d.nodePubkey, fqdn, h.delegations, h.deviceAtts).allow)
              ),
              (m.nodePubkey == "").implies(
                Set("node_owner_srv", "node_carol_srv", "node_carol_srv2", "node_mallory_srv", "node_core").forall(n =>
                  not(resolveDualSlotSite(h, fqdn, n, fqdn, h.delegations, h.deviceAtts).allow)
                )
              )
            })
          })
        }
      })
    })
  }

  // Combined safety invariant checked by `quint run`
  val allInvariants: bool = and {
    monotonicLocalRevocations,
    postRemoveKeyRejected,
    demotionMonotonic,
    gapSafeRevocation,
    equivocationUnion,
    watermarkSafe,
    namespaceIsolation,
    noSiteReplay,
    genesisPinSafe,
    kbootBurnSafe,
    noFailOpenAdmission,
    noSiteAutoResignResurrection
  }

  // ---------------------------------------------------------------------------
  // 11. Deterministic Adversarial Witness & Conformance Trace Tests
  //     (Executed by `quint test` and projected to JSON by gen_conformance.mjs)
  // ---------------------------------------------------------------------------

  // Scenario 1: Per-host adversary delivers RemoveKey(K2) while withholding K1 carry-forward;
  // post-RemoveKey revocations & grants from K2 rejected even after re-AddKey attempt.
  run conformance_RemoveKeyWithheldCarryForwardTest =
    init
      .then(publishRevToControl(REV_K2_SEQ1_KICK_BOB, "k2_kicks_bob"))
      .then(deliverRevToHost("H1", REV_K2_SEQ1_KICK_BOB, "control_sync"))
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      .then(publishAumToControl(AUM_RM_K2, "k1_removes_k2"))
      // Adversary delivers RemoveKey(K2) to H1 while WITHHOLDING K1's carry-forward!
      .then(deliverAumToHost("H1", AUM_RM_K2))
      .expect(lastStep.expectedAllow and "K2".in(hosts.get("H1").permanentlyRemovedKeys))
      // H1 must still reject bob (local-first monotonic retention)
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      // Newly seen post-RemoveKey revlog & grant from K2 must be rejected unconditionally
      .then(publishRevToControl(REV_K2_SEQ2_POST_REMOVE, "stolen_k2_post_remove_rev"))
      .then(deliverRevToHost("H1", REV_K2_SEQ2_POST_REMOVE, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_signer_removed_or_inactive")
      .then(publishDeviceAtt(ATT_K2_POST_REMOVE_GRANT, "stolen_k2_post_remove_grant"))
      .then(checkShareCaller("H1", ATT_K2_POST_REMOVE_GRANT))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "attestation_signer_removed_or_inactive")
      // Even if a later AUM re-adds K2, permanentlyRemovedKeys still blocks K2!
      .then(publishAumToControl(AUM_READD_K2, "readd_removed_k2"))
      .then(deliverAumToHost("H1", AUM_READD_K2))
      .then(deliverRevToHost("H1", REV_K2_SEQ2_POST_REMOVE, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_signer_removed_or_inactive" and allInvariants)

  // Scenario 2: Clock-free role_epoch demotion survives stale co-owner autoResign & +/-5m skew.
  run conformance_DemotionRoleEpochAndAutoResignTest =
    init
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(lastStep.expectedAllow)
      .then(publishRevToControl(REV_K1_SEQ1_DEMOTE_BOB, "k1_demotes_bob_epoch_2"))
      .then(publishDeviceAtt(ATT_BOB_DEMOTED_E2, "k1_issues_bob_member_e2"))
      .then(deliverRevToHost("H1", REV_K1_SEQ1_DEMOTE_BOB, "control_sync"))
      // Stale Owner2 (withheld demotion) tries cross-signer autoResign on bob's admin att -> skipped!
      .then(runCoOwnerAutoResign(ATT_BOB_ADMIN, "att_bob_admin_resign_blocked", START_TIME + 240))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "autoresign_skip_cross_signer_elevated")
      // Stale Owner2 autoResigns its own regular member att (roleEpoch=1) with +240s clock skew -> copies roleEpoch=1 verbatim!
      .then(runCoOwnerAutoResign(ATT_BOB_MEMBER_K2, "att_bob_member_e1_autoresign", START_TIME + 240))
      .expect(lastStep.expectedAllow and ctrl.deviceAtts.get("att_bob_member_e1_autoresign").roleEpoch == 1)
      // Host H1 rejects BOTH the old admin att AND the skewed autoResign att (roleEpoch 1 < 2)!
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_role_epoch")
      .then(checkShareCaller("H1", ctrl.deviceAtts.get("att_bob_member_e1_autoresign")))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_role_epoch")
      // Legitimate demoted role=member, roleEpoch=2 attestation IS admitted!
      .then(checkShareCaller("H1", ATT_BOB_DEMOTED_E2))
      .expect(lastStep.expectedAllow and allInvariants)

  // Scenario 3: Out-of-order RevocationLog seq gap immediately persists higher-seq kick,
  // refuses advancing maxSeq, fails closed while gapped, and heals via direct WG push.
  run conformance_RevlogGapAndDirectWgHealTest =
    init
      .then(publishRevToControl(REV_K1_SEQ1_DEMOTE_BOB, "seq1"))
      .then(publishRevToControl(REV_K1_SEQ2_NODE_ROGUE, "seq2"))
      .then(publishRevToControl(REV_K1_SEQ3_KICK_MALLORY, "seq3"))
      // Deliver seq=1 then seq=3 (withholding seq=2!)
      .then(deliverRevToHost("H1", REV_K1_SEQ1_DEMOTE_BOB, "control_sync"))
      .expect(getSignerRev(hosts.get("H1"), "K1").maxSeq == 1 and not(getSignerRev(hosts.get("H1"), "K1").hasGap))
      .then(deliverRevToHost("H1", REV_K1_SEQ3_KICK_MALLORY, "control_sync"))
      .expect(
        lastStep.expectedAllow
        and lastStep.expectedReason == "revlog_gap_buffered"
        and getSignerRev(hosts.get("H1"), "K1").maxSeq == 1
        and getSignerRev(hosts.get("H1"), "K1").hasGap
        and TARGET_KICK_MALLORY.in(hosts.get("H1").persistedRevocations)
      )
      // While gapped, host fails closed even for valid alice
      .then(checkShareCaller("H1", ATT_ALICE))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_gap")
      // Direct WG push delivers missing seq=2 -> contiguous frontier advances 1 -> 3 and gap clears!
      .then(deliverRevToHost("H1", REV_K1_SEQ2_NODE_ROGUE, "wg_direct_push"))
      .expect(
        getSignerRev(hosts.get("H1"), "K1").maxSeq == 3
        and not(getSignerRev(hosts.get("H1"), "K1").hasGap)
      )
      // Now alice is admitted again, while mallory (from seq=3) remains permanently rejected!
      .then(checkShareCaller("H1", ATT_ALICE))
      .expect(lastStep.expectedAllow)
      .then(checkShareCaller("H1", ATT_MALLORY_P1))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member" and allInvariants)

  // Scenario 4: Same-seq equivocation fork applies union of both branches & flags compromise.
  run conformance_EquivocationForkUnionTest =
    init
      .then(publishRevToControl(REV_K2_SEQ1_KICK_BOB, "k2_branch_a"))
      .then(publishRevToControl(REV_K2_SEQ1_EQUIV_MALLORY, "k2_branch_b_equiv"))
      .then(deliverRevToHost("H1", REV_K2_SEQ1_KICK_BOB, "control_sync"))
      .expect(lastStep.expectedAllow and not(getSignerRev(hosts.get("H1"), "K2").equivocated))
      .then(deliverRevToHost("H1", REV_K2_SEQ1_EQUIV_MALLORY, "control_sync"))
      .expect(
        lastStep.expectedAllow
        and lastStep.expectedReason == "revlog_equivocation_union"
        and getSignerRev(hosts.get("H1"), "K2").equivocated
      )
      // Both bob (branch A) AND mallory (branch B) are rejected!
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      .then(checkShareCaller("H1", ATT_MALLORY_P1))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member" and allInvariants)

  // Scenario 5: Concurrent TKA forks prune orphaned tka_head attestations without bricking RevocationLog (key_added_aum).
  run conformance_ConcurrentTkaForkAndKeyAddedAumTest =
    init
      .then(publishAumToControl(AUM_FORK_A, "fork_a_weight_4"))
      .then(publishAumToControl(AUM_FORK_B, "fork_b_weight_5"))
      .then(publishDeviceAtt(ATT_FORK_A_ORPHAN, "att_on_fork_a"))
      .then(deliverAumToHost("H1", AUM_FORK_A))
      .expect(lastStep.expectedAllow and hosts.get("H1").headHash == "aum_fork_a")
      .then(checkShareCaller("H1", ATT_FORK_A_ORPHAN))
      .expect(lastStep.expectedAllow)
      // Switch to higher-weight Fork B -> Fork A pruned from canonicalChain
      .then(deliverAumToHost("H1", AUM_FORK_B))
      .expect(lastStep.expectedAllow and hosts.get("H1").headHash == "aum_fork_b" and not("aum_fork_a".in(hosts.get("H1").canonicalChain)))
      // Orphaned Fork A attestation is now rejected!
      .then(checkShareCaller("H1", ATT_FORK_A_ORPHAN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "tka_head_not_canonical")
      // RevocationLog using key_added_aum="aum_gen" still verifies cleanly across the fork!
      .then(publishRevToControl(REV_K1_SEQ1_DEMOTE_BOB, "rev_across_fork"))
      .then(deliverRevToHost("H1", REV_K1_SEQ1_DEMOTE_BOB, "control_sync"))
      .expect(lastStep.expectedAllow)
      // Attempt rollback to strict ancestor aum_add_k2 -> rejected!
      .then(deliverAumToHost("H1", AUM_ADD_K2))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "aum_rollback_rejected" and allInvariants)

  // Scenario 6: 24h B2 restore rollback does not un-revoke H1, and anti-entropy heals H2.
  run conformance_B2RollbackAndAntiEntropyHealTest =
    init
      .then(publishRevToControl(REV_K2_SEQ1_KICK_BOB, "kick_bob_before_backup_lost"))
      .then(deliverRevToHost("H1", REV_K2_SEQ1_KICK_BOB, "control_sync"))
      .then(b2RestoreRollback)
      .expect(ctrl.revs == Set() and ctrl.rolledBack)
      // H1 still rejects bob despite control plane rollback
      .then(checkShareCaller("H1", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      // H1 heals control plane via anti-entropy upload; H2 then syncs and rejects bob!
      .then(antiEntropyHealFromHost("H1"))
      .expect(REV_K2_SEQ1_KICK_BOB.in(ctrl.revs) and not(ctrl.rolledBack))
      .then(deliverRevToHost("H2", REV_K2_SEQ1_KICK_BOB, "control_sync"))
      .then(checkShareCaller("H2", ATT_BOB_ADMIN))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member" and allInvariants)

  // Scenario 7: Direct WG push to H1 + server-peer gossip to Caller & Owner2 bypass control withholding.
  run conformance_DirectWgPushAndServerGossipTest =
    init
      .then(publishSiteAtt(SITE_MALLORY_OWN_VALID, "mallory_site_live"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_OWN_VALID))
      .then(checkResolveSite("Caller", "blog.mallory.example.pen", "node_mallory_srv", "blog.mallory.example.pen"))
      .expect(lastStep.expectedAllow)
      // K1 kicks mallory via direct WG push to H1 (control plane withholds it!)
      .then(deliverRevToHost("H1", REV_K1_SEQ1_DEMOTE_BOB, "wg_direct_push"))
      .then(deliverRevToHost("H1", REV_K1_SEQ2_NODE_ROGUE, "wg_direct_push"))
      .then(deliverRevToHost("H1", REV_K1_SEQ3_KICK_MALLORY, "wg_direct_push"))
      .then(checkShareCaller("H1", ATT_MALLORY_P1))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      // Caller pulls revlog gossip directly from H1 -> mallory's site immediately rejected!
      .then(gossipRevlogFromServer("Caller", "H1"))
      .then(checkResolveSite("Caller", "blog.mallory.example.pen", "node_mallory_srv", "blog.mallory.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member")
      // Owner2 pulls revlog gossip from H1 -> bob's demotion is known before autoResign!
      .then(gossipRevlogFromServer("Owner2", "H1"))
      .then(runCoOwnerAutoResign(ATT_BOB_MEMBER_K2, "att_bob_blocked_after_gossip", START_TIME + 240))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_role_epoch" and allInvariants)

  // Scenario 8: Clock watermark immunity to member-delegated artifacts, future local clock jumps,
  // and future Owner RevEntry (> now + 5m), plus pre-NTP clock_unsynced fail-closed.
  run conformance_ClockWatermarkSafetyAndSkewTest =
    init
      // Delegated artifact with issuedAt = START_TIME + 260 (now = START_TIME + 60) must NOT move ownerWatermark
      .then(publishDeviceAtt(ATT_MALLORY_SKEWED_DELEG, "delegated_skewed"))
      .then(checkShareCaller("H1", ATT_MALLORY_SKEWED_DELEG))
      .expect(lastStep.expectedAllow and hosts.get("H1").ownerWatermark == START_TIME)
      // Transient future local clock jump (+10 days) + valid direct Owner revlog at START_TIME + 120:
      // watermark advances only to min(issuedAt, now) = START_TIME + 120 (NOT now!)
      .then(setHostClock("H1", START_TIME + 864000, "future_local_jump"))
      .then(deliverRevToHost("H1", REV_K1_SEQ1_DEMOTE_BOB, "control_sync"))
      .expect(hosts.get("H1").ownerWatermark == START_TIME + 120)
      // Clock returns to real time (START_TIME + 250) -> still healthy (not bricked by future jump!)
      .then(setHostClock("H1", START_TIME + 250, "clock_restored"))
      .then(checkShareCaller("H1", ATT_ALICE))
      .expect(lastStep.expectedAllow)
      // Deliver seq=2, seq=3, then seq=4 with future issuedAt = START_TIME + 5000 (> now + 300):
      // revocation IS applied immediately, but ownerWatermark does NOT advance to 5000!
      .then(deliverRevToHost("H1", REV_K1_SEQ2_NODE_ROGUE, "control_sync"))
      .then(deliverRevToHost("H1", REV_K1_SEQ3_KICK_MALLORY, "control_sync"))
      .then(deliverRevToHost("H1", REV_K1_SEQ4_FUTURE_CLOCK, "control_sync"))
      .expect(
        lastStep.expectedAllow
        and TARGET_REVOKE_MP_CAROL_1.in(hosts.get("H1").persistedRevocations)
        and hosts.get("H1").ownerWatermark == START_TIME + 240
      )
      // Pre-NTP backward clock (below ownerWatermark - 300) -> fails closed with clock_unsynced!
      .then(setHostClock("H1", START_TIME - 1000, "pre_ntp_clock"))
      .then(checkShareCaller("H1", ATT_ALICE))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "clock_unsynced" and allInvariants)

  // Scenario 9: Delegated role forbidden, core caller forbidden, server caller forbidden, >180d TTL rejected.
  run conformance_DelegatedRoleAndCoreRejectionTest =
    init
      .then(publishDeviceAtt(ATT_MALLORY_ILLEGAL_ROLE, "delegated_with_role"))
      .then(checkShareCaller("H1", ATT_MALLORY_ILLEGAL_ROLE))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "delegated_role_forbidden")
      .then(publishDeviceAtt(ATT_CORE_CALLER, "core_caller"))
      .then(checkShareCaller("H1", ATT_CORE_CALLER))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "core_caller_forbidden")
      .then(checkShareCaller("H1", ATT_OWNER_SRV))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "server_caller_forbidden")
      .then(publishDeviceAtt(ATT_ALICE_TTL_TOO_LONG, "ttl_over_180d"))
      .then(checkShareCaller("H1", ATT_ALICE_TTL_TOO_LONG))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "attestation_invalid_ttl" and allInvariants)

  // Scenario 10: SiteAttestation namespace isolation (colluding Mallory blocked from top-level,
  // Carol's namespace, reserved labels, and core; SNI mismatch blocked; own handle namespace allowed).
  run conformance_SiteNamespaceIsolationTest =
    init
      .then(publishSiteAtt(SITE_MALLORY_FORGED_TOPLEVEL, "forged_top_level"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_FORGED_TOPLEVEL))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "namespace_top_level_owner_only")
      .then(publishSiteAtt(SITE_MALLORY_FORGED_CAROL, "forged_other_handle"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_FORGED_CAROL))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "namespace_handle_mismatch")
      .then(publishSiteAtt(SITE_MALLORY_FORGED_RESERVED, "forged_reserved_label"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_FORGED_RESERVED))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "namespace_reserved_label")
      .then(publishSiteAtt(SITE_MALLORY_FORGED_HOME, "forged_home"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_FORGED_HOME))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "namespace_reserved_label")
      // Legitimate own handle namespace succeeds
      .then(publishSiteAtt(SITE_MALLORY_OWN_VALID, "mallory_own_site"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_OWN_VALID))
      .expect(lastStep.expectedAllow)
      .then(checkResolveSite("Caller", "blog.mallory.example.pen", "node_mallory_srv", "blog.mallory.example.pen"))
      .expect(lastStep.expectedAllow)
      // SNI mismatch and core on non-home FQDN both rejected; home.<pen> pinned to core
      .then(checkResolveSite("Caller", "blog.mallory.example.pen", "node_mallory_srv", "app.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "sni_mismatch")
      .then(checkResolveSite("Caller", "blog.mallory.example.pen", "node_core", "blog.mallory.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "core_site_forbidden")
      .then(checkResolveSite("Caller", "home.example.pen", "node_core", "home.example.pen"))
      .expect(lastStep.expectedAllow and lastStep.expectedReason == "ok_home_core" and allInvariants)

  // Scenario 11: I-111 zero-outage handoff (owner_override: false) + old member_pubkey revocation
  // followed by clean member_pubkey_new higher site_seq convergence.
  run conformance_SiteI111HandoffAndRevocationTest =
    init
      .then(deliverSiteToCaller("Caller", SITE_CAROL_1))
      .then(checkResolveSite("Caller", "blog.carol.example.pen", "node_carol_srv", "blog.carol.example.pen"))
      .expect(lastStep.expectedAllow)
      // Owner performs I-111 re-link: re-sign server DeviceAttestation + SiteAttestation (owner_override=false, seq=2)
      .then(publishDeviceAtt(ATT_CAROL_SRV_OWNER_RESIGN, "i111_owner_resign_srv"))
      .then(publishSiteAtt(SITE_CAROL_I111_OWNER, "i111_owner_resign_site"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_I111_OWNER))
      .expect(lastStep.expectedAllow)
      // Issue new MemberDelegation (mp_carol_2) and revoke old mp_carol_1
      .then(publishDelegation(DEL_CAROL_2))
      .then(publishRevToControl(REV_K1_I111_CAROL, "i111_revoke_old_mp_carol_1"))
      .then(deliverRevToHost("Caller", REV_K1_I111_CAROL, "wg_direct_push"))
      // Server stays online with ZERO downtime under K1's siteSeq=2!
      .then(checkResolveSite("Caller", "blog.carol.example.pen", "node_carol_srv", "blog.carol.example.pen"))
      .expect(lastStep.expectedAllow)
      // Old lost personal device signed by mp_carol_1 is rejected at H1
      .then(deliverRevToHost("H1", REV_K1_I111_CAROL, "wg_direct_push"))
      .then(checkShareCaller("H1", ATT_CAROL_P1))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_member_pubkey")
      // Carol's new mp_carol_2 publishes siteSeq=3 for node_carol_srv2 -> cleanly supersedes owner_override=false!
      .then(publishDeviceAtt(ATT_CAROL_SRV2_NEWKEY, "carol_newkey_srv2"))
      .then(publishSiteAtt(SITE_CAROL_3_NEWKEY, "carol_newkey_site_seq3"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_3_NEWKEY))
      .expect(lastStep.expectedAllow)
      .then(checkResolveSite("Caller", "blog.carol.example.pen", "node_carol_srv2", "blog.carol.example.pen"))
      .expect(lastStep.expectedAllow)
      // Breached server replaying seq=2 is rejected
      .then(deliverSiteToCaller("Caller", SITE_CAROL_I111_OWNER))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_replay" and allInvariants)

  // Scenario 12: Owner transfer (owner_override: true), unshare tombstone, replay rejection & sticky override.
  run conformance_SiteOwnerTransferAndTombstoneTest =
    init
      .then(deliverSiteToCaller("Caller", SITE_APP_1))
      .then(checkResolveSite("Caller", "app.example.pen", "node_owner_srv", "app.example.pen"))
      .expect(lastStep.expectedAllow)
      // Owner transfers app.example.pen to node_carol_srv at siteSeq=2 (ownerOverride=true)
      .then(publishSiteAtt(SITE_APP_2_TRANSFER, "owner_transfer_seq2"))
      .then(deliverSiteToCaller("Caller", SITE_APP_2_TRANSFER))
      .expect(lastStep.expectedAllow)
      // Breached server replays old siteSeq=1 -> rejected!
      .then(deliverSiteToCaller("Caller", SITE_APP_1))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_replay")
      .then(checkResolveSite("Caller", "app.example.pen", "node_owner_srv", "app.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_node_mismatch")
      .then(checkResolveSite("Caller", "app.example.pen", "node_carol_srv", "app.example.pen"))
      .expect(lastStep.expectedAllow)
      // Owner publishes unshare tombstone (nodePubkey="", siteSeq=3)
      .then(publishSiteAtt(SITE_APP_3_TOMBSTONE, "unshare_tombstone_seq3"))
      .then(deliverSiteToCaller("Caller", SITE_APP_3_TOMBSTONE))
      .expect(lastStep.expectedAllow and lastStep.expectedReason == "site_tombstone_accepted")
      .then(checkResolveSite("Caller", "app.example.pen", "node_carol_srv", "app.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_tombstoned")
      // Replay of pre-tombstone seq=2 rejected!
      .then(deliverSiteToCaller("Caller", SITE_APP_2_TRANSFER))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_replay")
      // Owner override (ownerOverride=true) on mallory's site blocks delegated override even at higher seq!
      .then(publishSiteAtt(SITE_MALLORY_OWN_VALID, "mallory_seq1"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_OWN_VALID))
      .then(publishSiteAtt(SITE_OWNER_OVERRIDE_MALLORY, "owner_override_tombstone_seq2"))
      .then(deliverSiteToCaller("Caller", SITE_OWNER_OVERRIDE_MALLORY))
      .expect(lastStep.expectedAllow)
      .then(publishSiteAtt(SITE_MALLORY_POST_OVERRIDE_3, "mallory_attempts_seq3_after_override"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_POST_OVERRIDE_3))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "owner_override_sticky" and allInvariants)

  // Scenario 13: First-owner genesis ceremony facing pre-sent TKAInfo -> immediate tamper abort.
  run conformance_GenesisPreSentTkaTest =
    init
      .then(firstOwnerUp(true))
      .expect(
        not(lastStep.expectedAllow)
        and lastStep.expectedReason == "genesis_pre_sent_tka_tamper"
        and firstOwner.stage == "closed_tamper"
        and firstOwner.closed
      )
      .then(checkGenesisL1Peer("node_alice"))
      .expect(not(lastStep.expectedAllow) and allInvariants)

  // Scenario 14: First-owner genesis ceremony facing swapped GenesisAUM -> immediate tamper abort.
  run conformance_GenesisSwappedAumTest =
    init
      .then(firstOwnerUp(false))
      .then(firstOwnerInit(false))
      .then(firstOwnerVerifyRootAndBurnKboot(AUM_FAKE_GEN, 1))
      .expect(
        not(lastStep.expectedAllow)
        and lastStep.expectedReason == "genesis_root_mismatch_tamper"
        and firstOwner.stage == "closed_tamper"
        and firstOwner.closed
      )
      .then(checkGenesisL1Peer("node_alice"))
      .expect(not(lastStep.expectedAllow) and allInvariants)

  // Scenario 15: First-owner K_boot burn invalidates adversary-injected NeedSignatures (node_rogue).
  run conformance_GenesisKbootBurnInvalidatesNeedSigsTest =
    init
      .then(firstOwnerUp(false))
      .then(firstOwnerInit(true))
      .expect("node_rogue".in(firstOwner.injectedNeedSigs))
      .then(firstOwnerVerifyRootAndBurnKboot(AUM_GEN, 1))
      .expect(
        lastStep.expectedAllow
        and firstOwner.stage == "ready"
        and "K_boot".in(firstOwner.permanentlyRemovedKeys)
        and not("K_boot".in(firstOwner.activeKeys))
      )
      // Injected node_rogue (signed only by K_boot) is rejected!
      .then(checkGenesisL1Peer("node_rogue"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "kboot_burned_key_removed")
      // Legitimate node_alice (signed by active K1) is admitted!
      .then(checkGenesisL1Peer("node_alice"))
      .expect(lastStep.expectedAllow and allInvariants)

  // Scenario 16: Non-first join pin attacks (TKAEnabled=false & fake GenesisAUM) and clean pin match.
  run conformance_NonFirstJoinPinDowngradeTest =
    init
      .then(nonFirstJoinAttempt(false, AUM_GEN))
      .expect(
        not(lastStep.expectedAllow)
        and lastStep.expectedReason == "join_tka_disabled_downgrade"
        and nonFirstJoiner.stage == "closed_pin_mismatch"
        and nonFirstJoiner.closed
        and allInvariants
      )

  run conformance_NonFirstJoinFakeGenesisTest =
    init
      .then(nonFirstJoinAttempt(true, AUM_FAKE_GEN))
      .expect(
        not(lastStep.expectedAllow)
        and lastStep.expectedReason == "join_genesis_pin_mismatch"
        and nonFirstJoiner.stage == "closed_pin_mismatch"
        and nonFirstJoiner.closed
        and allInvariants
      )

  run conformance_NonFirstJoinPinValidTest =
    init
      .then(nonFirstJoinAttempt(true, AUM_GEN))
      .expect(
        lastStep.expectedAllow
        and nonFirstJoiner.stage == "ready"
        and not(nonFirstJoiner.closed)
        and nonFirstJoiner.pinned
        and nonFirstJoiner.rootAumHash == "aum_gen"
        and allInvariants
      )

  // Scenario 17: Bootstrap HTTP 500 leaving b.tka == nil on a pinned host closes host (zero fail-open).
  run conformance_FailOpenBootstrap500LockPinTest =
    init
      .then(checkL1PeerOnHost("H1", "node_alice"))
      .expect(lastStep.expectedAllow)
      .then(checkL1PeerOnHost("H1", "node_rogue"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "l1_unsigned_peer")
      .then(triggerBootstrap500Fault("H1"))
      .expect(not(hosts.get("H1").bTkaInitialized) and hosts.get("H1").closed)
      // Neither unsigned node_rogue nor signed node_alice nor L2 callers can be admitted!
      .then(checkL1PeerOnHost("H1", "node_rogue"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "fail_open_lock_pin_closed")
      .then(checkL1PeerOnHost("H1", "node_alice"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "fail_open_lock_pin_closed")
      .then(checkShareCaller("H1", ATT_ALICE))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "fail_open_lock_pin_closed" and allInvariants)

  // Scenario 18: Cross-domain / schema / prev_hash / key_added_aum / site revocation rejection rules.
  run conformance_SchemaAndDomainSeparationRejectionTest =
    init
      .then(publishRevToControl(REV_WRONG_STATE_ID, "wrong_state_id"))
      .then(deliverRevToHost("H1", REV_WRONG_STATE_ID, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_domain_mismatch")
      .then(publishRevToControl(REV_WRONG_PEN_ZONE, "wrong_pen_zone"))
      .then(deliverRevToHost("H1", REV_WRONG_PEN_ZONE, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_domain_mismatch")
      .then(publishRevToControl(REV_BAD_KEY_ADDED_AUM, "wrong_key_added_aum"))
      .then(deliverRevToHost("H1", REV_BAD_KEY_ADDED_AUM, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_key_added_aum_invalid")
      // Deliver valid seq=1 then broken prev_hash at seq=2
      .then(publishRevToControl(REV_K1_SEQ1_SITE_APP_MIN2, "site_revoke_min2"))
      .then(deliverRevToHost("H1", REV_K1_SEQ1_SITE_APP_MIN2, "control_sync"))
      .expect(lastStep.expectedAllow)
      .then(publishRevToControl(REV_BAD_PREV_HASH, "broken_prev_hash"))
      .then(deliverRevToHost("H1", REV_BAD_PREV_HASH, "control_sync"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revlog_bad_prev_hash")
      // Delegated TTL exceeding parent delegation & expired attestation rejected
      .then(publishDeviceAtt(ATT_DELEG_TTL_EXCEEDS_PARENT, "deleg_ttl_exceeds"))
      .then(checkShareCaller("H1", ATT_DELEG_TTL_EXCEEDS_PARENT))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "delegation_ttl_exceeded")
      .then(publishDeviceAtt(ATT_ALICE_EXPIRED, "expired_att"))
      .then(checkShareCaller("H1", ATT_ALICE_EXPIRED))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "attestation_expired")
      // Delegated SiteAttestation illegally setting ownerOverride=true rejected
      .then(publishSiteAtt(SITE_MALLORY_DELEG_OWNER_OVERRIDE, "deleg_owner_override"))
      .then(deliverSiteToCaller("Caller", SITE_MALLORY_DELEG_OWNER_OVERRIDE))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "delegated_owner_override_forbidden")
      // Site revocation (minSiteSeq=2) blocks siteSeq=1 binding on Caller
      .then(deliverSiteToCaller("Caller", SITE_APP_1))
      .expect(lastStep.expectedAllow)
      .then(deliverRevToHost("Caller", REV_K1_SEQ1_SITE_APP_MIN2, "wg_direct_push"))
      .then(checkResolveSite("Caller", "app.example.pen", "node_owner_srv", "app.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "revoked_site" and allInvariants)

  // HGA-005 Witness 1: After I-111 relink creates direct:<fqdn> (seq=2, ownerOverride=false),
  // a member unshare tombstone in member:<fqdn> (seq=3) leaves direct:<fqdn> cached at seq=2;
  // synced RunAutoResign MUST skip it (never resurrecting the unshared site).
  run siteAutoResignDualSlotNoUnshareResurrectionTest =
    init
      .then(deliverSiteToCaller("Caller", SITE_CAROL_1))
      .then(deliverSiteToCaller("Owner2", SITE_CAROL_1))
      // I-111 relink: Owner re-signs server + direct:blog.carol.example.pen (seq=2, ownerOverride=false)
      .then(publishDeviceAtt(ATT_CAROL_SRV_OWNER_RESIGN, "i111_owner_resign_srv"))
      .then(publishSiteAtt(SITE_CAROL_I111_OWNER, "i111_owner_resign_site"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_I111_OWNER))
      .then(deliverSiteToCaller("Owner2", SITE_CAROL_I111_OWNER))
      .then(publishDelegation(DEL_CAROL_2))
      .then(publishRevToControl(REV_K1_I111_CAROL, "i111_revoke_mp_carol_1"))
      .then(deliverRevToHost("Caller", REV_K1_I111_CAROL, "wg_direct_push"))
      .then(deliverRevToHost("Owner2", REV_K1_I111_CAROL, "wg_direct_push"))
      // Carol unshares blog.carol.example.pen via member:<fqdn> tombstone at seq=3
      .then(publishSiteAtt(SITE_CAROL_3_TOMBSTONE, "carol_unshare_tombstone_seq3"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_3_TOMBSTONE))
      .then(deliverSiteToCaller("Owner2", SITE_CAROL_3_TOMBSTONE))
      .expect(
        lastStep.expectedAllow
        and lastStep.expectedReason == "site_tombstone_accepted"
        and hosts.get("Owner2").directSites.get("blog.carol.example.pen").siteSeq == 2
        and hosts.get("Owner2").memberSites.get("blog.carol.example.pen").siteSeq == 3
      )
      // Synced Owner2 RunAutoResign MUST skip stale direct:<fqdn> (curMax 3 > sa.siteSeq 2)
      .then(runOwnerSiteAutoResign("Owner2", "K2", SITE_CAROL_I111_OWNER, "site_carol_resurrect_blocked", START_TIME + 300))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "autoresign_site_skip_superseded")
      // Dual-slot resolution on Caller confirms site stays tombstoned (never resurrected)
      .then(checkResolveDualSlotSite("Caller", "blog.carol.example.pen", "node_carol_srv", "blog.carol.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_tombstoned" and allInvariants)

  // HGA-005 Witness 2: After I-111 relink + member migration to node_carol_srv2 (seq=3),
  // even if a partitioned/stale co-owner runs autoResign on direct:<fqdn> (seq=2 -> seq=3),
  // both single-slot ingestion and dual-slot resolution MUST fail closed with site_seq_conflict
  // (never silently hijacking traffic back to node_carol_srv), and once synced Owner2 skips it.
  run siteAutoResignDualSlotNoMigrationHijackAndTieFailClosedTest =
    init
      .then(deliverSiteToCaller("Caller", SITE_CAROL_1))
      .then(deliverSiteToCaller("Owner2", SITE_CAROL_1))
      .then(publishDeviceAtt(ATT_CAROL_SRV_OWNER_RESIGN, "i111_owner_resign_srv"))
      .then(publishSiteAtt(SITE_CAROL_I111_OWNER, "i111_owner_resign_site"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_I111_OWNER))
      .then(deliverSiteToCaller("Owner2", SITE_CAROL_I111_OWNER))
      .then(publishDelegation(DEL_CAROL_2))
      .then(publishRevToControl(REV_K1_I111_CAROL, "i111_revoke_mp_carol_1"))
      .then(deliverRevToHost("Caller", REV_K1_I111_CAROL, "wg_direct_push"))
      .then(deliverRevToHost("Owner2", REV_K1_I111_CAROL, "wg_direct_push"))
      // Carol migrates blog.carol.example.pen to node_carol_srv2 (seq=3); delivered to Caller only (Owner2 is stale)
      .then(publishDeviceAtt(ATT_CAROL_SRV2_NEWKEY, "carol_newkey_srv2"))
      .then(publishSiteAtt(SITE_CAROL_3_NEWKEY, "carol_migrated_srv2_seq3"))
      .then(deliverSiteToCaller("Caller", SITE_CAROL_3_NEWKEY))
      .expect(lastStep.expectedAllow)
      .then(checkResolveDualSlotSite("Caller", "blog.carol.example.pen", "node_carol_srv2", "blog.carol.example.pen"))
      .expect(lastStep.expectedAllow)
      // Stale Owner2 auto-resigns direct:<fqdn> (seq 2 -> seq 3 for node_carol_srv, ownerOverride=false)
      .then(runOwnerSiteAutoResign("Owner2", "K2", SITE_CAROL_I111_OWNER, "site_carol_stale_autoresign_seq3", START_TIME + 300))
      .expect(lastStep.expectedAllow and ctrl.siteAtts.get("site_carol_stale_autoresign_seq3").siteSeq == 3)
      // Delivering that equal-siteSeq direct: binding to Caller rejects with site_seq_conflict
      .then(deliverSiteToCaller("Caller", ctrl.siteAtts.get("site_carol_stale_autoresign_seq3")))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_conflict")
      // Even if a cold-load snapshot holds both direct: (seq=3, node_carol_srv) and member: (seq=3, node_carol_srv2)
      // side by side, dual-slot resolution MUST fail closed with site_seq_conflict (never preferring direct:)!
      .then(coldLoadDualSiteSlot("Caller", ctrl.siteAtts.get("site_carol_stale_autoresign_seq3")))
      .expect(lastStep.expectedAllow)
      .then(checkResolveDualSlotSite("Caller", "blog.carol.example.pen", "node_carol_srv", "blog.carol.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_conflict")
      .then(checkResolveDualSlotSite("Caller", "blog.carol.example.pen", "node_carol_srv2", "blog.carol.example.pen"))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "site_seq_conflict")
      // Meanwhile a freshly synced Owner2 receiving Carol's migration MUST skip auto-resign of stale direct:
      .then(deliverSiteToCaller("H1", SITE_CAROL_I111_OWNER))
      .then(deliverRevToHost("H1", REV_K1_I111_CAROL, "wg_direct_push"))
      .then(deliverSiteToCaller("H1", SITE_CAROL_3_NEWKEY))
      .then(runOwnerSiteAutoResign("H1", "K1", SITE_CAROL_I111_OWNER, "site_carol_synced_skip", START_TIME + 320))
      .expect(not(lastStep.expectedAllow) and lastStep.expectedReason == "autoresign_site_skip_superseded" and allInvariants)
}
