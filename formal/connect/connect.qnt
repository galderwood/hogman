// Hogman Connect a Machine — Multi-Pen Lifecycle State Machine (Quint)
//
// Formal model of core/join/internal/hostd/lifecycle.go governing primary pen
// selection, Option A remote console gating (Pen Lock required), secondary
// shares-only attachment, local primary promotion/demotion, per-pen share
// routes, and console self-lockout protection.
//
// Run offline (no network) with the SHA-pinned Quint TypeScript backend:
//   quint typecheck formal/connect/connect.qnt
//   quint test --backend typescript --seed 1 formal/connect/connect.qnt
//   quint run --backend typescript --max-samples=500 --max-steps=30 --invariant=allInvariants formal/connect/connect.qnt

module connect {
  // ---------------------------------------------------------------------------
  // 1. Finite Domain & Constants
  // ---------------------------------------------------------------------------

  pure val ZONE_ALPHA: str = "alpha.pens.example.com"
  pure val ZONE_BETA: str = "beta.pens.example.com"
  pure val ZONE_GAMMA: str = "gamma.pens.example.com"
  pure val ZONE_INVALID: str = ""

  pure val VALID_ZONES: Set[str] = Set(ZONE_ALPHA, ZONE_BETA, ZONE_GAMMA)

  // Valid RFC 9562 UUIDv7 owner member UIDs.
  pure val OWNER_1: str = "0194f3a0-0000-7000-8000-000000000001"
  pure val OWNER_2: str = "0194f3a0-0000-7000-8000-000000000002"
  pure val VALID_OWNERS: Set[str] = Set(OWNER_1, OWNER_2)
  pure val ALL_OWNERS: Set[str] = Set("", OWNER_1, OWNER_2)

  pure val ZONE_BOX: str -> str = Map(
    ZONE_ALPHA -> "box.alpha.pens.example.com",
    ZONE_BETA -> "box.beta.pens.example.com",
    ZONE_GAMMA -> "box.gamma.pens.example.com"
  )
  pure val ZONE_BOX2: str -> str = Map(
    ZONE_ALPHA -> "box2.alpha.pens.example.com",
    ZONE_BETA -> "box2.beta.pens.example.com",
    ZONE_GAMMA -> "box2.gamma.pens.example.com"
  )
  pure val ZONE_APP: str -> str = Map(
    ZONE_ALPHA -> "app.alpha.pens.example.com",
    ZONE_BETA -> "app.beta.pens.example.com",
    ZONE_GAMMA -> "app.gamma.pens.example.com"
  )
  pure val ZONE_DOCS: str -> str = Map(
    ZONE_ALPHA -> "docs.alpha.pens.example.com",
    ZONE_BETA -> "docs.beta.pens.example.com",
    ZONE_GAMMA -> "docs.gamma.pens.example.com"
  )
  pure val ZONE_OTHER_APP: str -> str = Map(
    ZONE_ALPHA -> "app.beta.pens.example.com",
    ZONE_BETA -> "app.gamma.pens.example.com",
    ZONE_GAMMA -> "app.alpha.pens.example.com"
  )

  // Exact mapping of valid non-wildcard strict-subdomain FQDNs to their zone.
  pure val VALID_FQDN_ZONE: str -> str = Map(
    "box.alpha.pens.example.com" -> ZONE_ALPHA,
    "box2.alpha.pens.example.com" -> ZONE_ALPHA,
    "app.alpha.pens.example.com" -> ZONE_ALPHA,
    "docs.alpha.pens.example.com" -> ZONE_ALPHA,
    "box.beta.pens.example.com" -> ZONE_BETA,
    "box2.beta.pens.example.com" -> ZONE_BETA,
    "app.beta.pens.example.com" -> ZONE_BETA,
    "docs.beta.pens.example.com" -> ZONE_BETA,
    "box.gamma.pens.example.com" -> ZONE_GAMMA,
    "box2.gamma.pens.example.com" -> ZONE_GAMMA,
    "app.gamma.pens.example.com" -> ZONE_GAMMA,
    "docs.gamma.pens.example.com" -> ZONE_GAMMA
  )

  pure def isValidZone(z: str): bool = z.in(VALID_ZONES)

  pure def isValidFQDNForZone(fqdn: str, z: str): bool =
    fqdn.in(VALID_FQDN_ZONE.keys()) and VALID_FQDN_ZONE.get(fqdn) == z

  // ---------------------------------------------------------------------------
  // 2. Types & State Variables
  // ---------------------------------------------------------------------------

  type PenState = {
    zone: str,
    primary: bool,
    penLocked: bool,
    ownerMemberUID: str,
    consoleFQDN: str,
    consoleEnabled: bool,
    shares: Set[str]
  }

  type StepInput = {
    op: str,
    zone: str,
    penLocked: bool,
    ownerMemberUID: str,
    consoleFQDN: str,
    noConsole: bool,
    fqdn: str,
    remote: bool
  }

  var primaryPen: str
  var pens: str -> PenState
  var lastInput: StepInput
  var lastAction: str
  var lastResult: str
  var lastErr: str

  // Ghost pre-step primary snapshot for invSelfLockoutProtected.
  var prevPrimaryPen: str
  var prevPrimaryConsoleEnabled: bool
  var prevPrimaryConsoleFQDN: str

  pure def mkInput(
    op: str,
    zone: str,
    penLocked: bool,
    ownerMemberUID: str,
    consoleFQDN: str,
    noConsole: bool,
    fqdn: str,
    remote: bool
  ): StepInput = {
    op: op,
    zone: zone,
    penLocked: penLocked,
    ownerMemberUID: ownerMemberUID,
    consoleFQDN: consoleFQDN,
    noConsole: noConsole,
    fqdn: fqdn,
    remote: remote
  }

  action recordPrevPrimary = all {
    prevPrimaryPen' = primaryPen,
    prevPrimaryConsoleEnabled' =
      if (primaryPen != "" and primaryPen.in(pens.keys())) pens.get(primaryPen).consoleEnabled else false,
    prevPrimaryConsoleFQDN' =
      if (primaryPen != "" and primaryPen.in(pens.keys())) pens.get(primaryPen).consoleFQDN else ""
  }

  action rejectStep(inp: StepInput, act: str, errCode: str): bool = all {
    recordPrevPrimary,
    primaryPen' = primaryPen,
    pens' = pens,
    lastInput' = inp,
    lastAction' = act,
    lastResult' = "err",
    lastErr' = errCode
  }

  // ---------------------------------------------------------------------------
  // 3. Initial State & Transitions (Isomorphic to hostd.LifecycleState)
  // ---------------------------------------------------------------------------

  action init = all {
    primaryPen' = "",
    pens' = Map(),
    lastInput' = mkInput("init", "", false, "", "", false, "", false),
    lastAction' = "init",
    lastResult' = "ok",
    lastErr' = "",
    prevPrimaryPen' = "",
    prevPrimaryConsoleEnabled' = false,
    prevPrimaryConsoleFQDN' = ""
  }

  action connectPen(
    zone: str,
    penLocked: bool,
    ownerMemberUID: str,
    consoleFQDN: str,
    noConsole: bool
  ): bool = {
    val inp = mkInput("connect_pen", zone, penLocked, ownerMemberUID, consoleFQDN, noConsole, "", false)
    if (not(isValidZone(zone))) {
      rejectStep(inp, "connect_invalid_zone_rejected", "invalid_zone")
    } else if (zone.in(pens.keys())) {
      rejectStep(inp, "connect_duplicate_rejected", "pen_already_connected")
    } else if (primaryPen != "") {
      if (consoleFQDN != "") {
        rejectStep(inp, "connect_secondary_console_rejected", "secondary_cannot_expose_console")
      } else {
        val sec: PenState = {
          zone: zone,
          primary: false,
          penLocked: penLocked,
          ownerMemberUID: ownerMemberUID,
          consoleFQDN: "",
          consoleEnabled: false,
          shares: Set()
        }
        all {
          recordPrevPrimary,
          primaryPen' = primaryPen,
          pens' = pens.put(zone, sec),
          lastInput' = inp,
          lastAction' = "connect_secondary_ok",
          lastResult' = "ok",
          lastErr' = ""
        }
      }
    } else if (noConsole) {
      val noCon: PenState = {
        zone: zone,
        primary: false,
        penLocked: penLocked,
        ownerMemberUID: ownerMemberUID,
        consoleFQDN: "",
        consoleEnabled: false,
        shares: Set()
      }
      all {
        recordPrevPrimary,
        primaryPen' = primaryPen,
        pens' = pens.put(zone, noCon),
        lastInput' = inp,
        lastAction' = "connect_noconsole_ok",
        lastResult' = "ok",
        lastErr' = ""
      }
    } else if (not(penLocked)) {
      rejectStep(inp, "connect_unlocked_rejected", "pen_lock_required_for_console")
    } else if (ownerMemberUID == "") {
      rejectStep(inp, "connect_missing_owner_rejected", "owner_member_uid_required")
    } else if (not(isValidFQDNForZone(consoleFQDN, zone))) {
      rejectStep(inp, "connect_invalid_console_rejected", "invalid_console_fqdn")
    } else {
      val pri: PenState = {
        zone: zone,
        primary: true,
        penLocked: true,
        ownerMemberUID: ownerMemberUID,
        consoleFQDN: consoleFQDN,
        consoleEnabled: true,
        shares: Set()
      }
      all {
        recordPrevPrimary,
        primaryPen' = zone,
        pens' = pens.put(zone, pri),
        lastInput' = inp,
        lastAction' = "connect_primary_ok",
        lastResult' = "ok",
        lastErr' = ""
      }
    }
  }

  action disconnectPen(zone: str): bool = {
    val inp = mkInput("disconnect_pen", zone, false, "", "", false, "", false)
    if (not(isValidZone(zone))) {
      rejectStep(inp, "disconnect_invalid_zone_rejected", "invalid_zone")
    } else if (not(zone.in(pens.keys()))) {
      rejectStep(inp, "disconnect_unknown_rejected", "pen_not_found")
    } else {
      val nextPens = pens.keys().exclude(Set(zone)).mapBy(z => pens.get(z))
      val wasPrimary = primaryPen == zone
      all {
        recordPrevPrimary,
        primaryPen' = if (wasPrimary) "" else primaryPen,
        pens' = nextPens,
        lastInput' = inp,
        lastAction' = if (wasPrimary) "disconnect_primary_ok" else "disconnect_secondary_ok",
        lastResult' = "ok",
        lastErr' = ""
      }
    }
  }

  action setPrimaryPenLocal(zone: str, consoleFQDN: str, ownerMemberUID: str): bool = {
    val inp = mkInput("set_primary_local", zone, false, ownerMemberUID, consoleFQDN, false, "", false)
    if (not(isValidZone(zone))) {
      rejectStep(inp, "set_primary_invalid_zone_rejected", "invalid_zone")
    } else if (not(zone.in(pens.keys()))) {
      rejectStep(inp, "set_primary_unknown_rejected", "pen_not_found")
    } else {
      val target = pens.get(zone)
      if (not(target.penLocked)) {
        rejectStep(inp, "set_primary_unlocked_rejected", "pen_lock_required_for_console")
      } else if (ownerMemberUID == "") {
        rejectStep(inp, "set_primary_missing_owner_rejected", "owner_member_uid_required")
      } else if (not(isValidFQDNForZone(consoleFQDN, zone))) {
        rejectStep(inp, "set_primary_invalid_console_rejected", "invalid_console_fqdn")
      } else if (consoleFQDN.in(target.shares)) {
        rejectStep(inp, "set_primary_share_collision_rejected", "share_already_exists")
      } else {
        val demoted =
          if (primaryPen != "" and primaryPen != zone and primaryPen.in(pens.keys())) {
            val old = pens.get(primaryPen)
            pens.put(primaryPen, { ...old, primary: false, consoleEnabled: false, consoleFQDN: "" })
          } else {
            pens
          }
        val promoted: PenState = {
          ...target,
          primary: true,
          consoleEnabled: true,
          consoleFQDN: consoleFQDN,
          ownerMemberUID: ownerMemberUID
        }
        all {
          recordPrevPrimary,
          primaryPen' = zone,
          pens' = demoted.put(zone, promoted),
          lastInput' = inp,
          lastAction' = "set_primary_ok",
          lastResult' = "ok",
          lastErr' = ""
        }
      }
    }
  }

  action addShare(zone: str, fqdn: str): bool = {
    val inp = mkInput("add_share", zone, false, "", "", false, fqdn, false)
    if (not(isValidZone(zone))) {
      rejectStep(inp, "add_share_invalid_zone_rejected", "invalid_zone")
    } else if (not(zone.in(pens.keys()))) {
      rejectStep(inp, "add_share_unknown_pen_rejected", "pen_not_found")
    } else if (not(isValidFQDNForZone(fqdn, zone))) {
      rejectStep(inp, "add_share_invalid_fqdn_rejected", "invalid_share_fqdn")
    } else {
      val p = pens.get(zone)
      if (p.consoleFQDN != "" and fqdn == p.consoleFQDN) {
        rejectStep(inp, "add_share_console_collision_rejected", "share_already_exists")
      } else if (fqdn.in(p.shares)) {
        rejectStep(inp, "add_share_duplicate_rejected", "share_already_exists")
      } else {
        all {
          recordPrevPrimary,
          primaryPen' = primaryPen,
          pens' = pens.put(zone, { ...p, shares: p.shares.union(Set(fqdn)) }),
          lastInput' = inp,
          lastAction' = "add_share_ok",
          lastResult' = "ok",
          lastErr' = ""
        }
      }
    }
  }

  action stopShare(zone: str, fqdn: str, remote: bool): bool = {
    val inp = mkInput("stop_share", zone, false, "", "", false, fqdn, remote)
    if (not(isValidZone(zone))) {
      rejectStep(inp, "stop_share_invalid_zone_rejected", "invalid_zone")
    } else if (not(zone.in(pens.keys()))) {
      rejectStep(inp, "stop_share_unknown_pen_rejected", "pen_not_found")
    } else {
      val p = pens.get(zone)
      if (p.consoleEnabled and p.consoleFQDN != "" and fqdn == p.consoleFQDN) {
        rejectStep(inp, "stop_console_rejected", "console_self_lockout")
      } else if (fqdn == "" or not(fqdn.in(p.shares))) {
        rejectStep(inp, "stop_share_not_found_rejected", "share_not_found")
      } else {
        all {
          recordPrevPrimary,
          primaryPen' = primaryPen,
          pens' = pens.put(zone, { ...p, shares: p.shares.exclude(Set(fqdn)) }),
          lastInput' = inp,
          lastAction' = if (remote) "stop_share_remote_ok" else "stop_share_local_ok",
          lastResult' = "ok",
          lastErr' = ""
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 4. Nondeterministic Step Relation (Bounded Model Checking / Random Walks)
  // ---------------------------------------------------------------------------

  action step = any {
    {
      nondet z = VALID_ZONES.oneOf()
      nondet locked = Set(true, false).oneOf()
      nondet owner = ALL_OWNERS.oneOf()
      nondet cFqdn = Set(ZONE_BOX.get(z), "").oneOf()
      nondet noConsole = Set(true, false).oneOf()
      connectPen(z, locked, owner, cFqdn, noConsole)
    },
    {
      nondet z = VALID_ZONES.union(Set(ZONE_INVALID)).oneOf()
      nondet locked = Set(true, false).oneOf()
      nondet owner = ALL_OWNERS.oneOf()
      nondet cFqdn = Set("", ZONE_ALPHA, "*.alpha.pens.example.com", "box.beta.pens.example.com", "box.alpha.pens.example.com").oneOf()
      connectPen(z, locked, owner, cFqdn, false)
    },
    {
      nondet z = VALID_ZONES.union(Set(ZONE_INVALID)).oneOf()
      disconnectPen(z)
    },
    all {
      pens.keys().size() > 0,
      nondet z = pens.keys().oneOf()
      nondet cFqdn = Set(ZONE_BOX.get(z), ZONE_BOX2.get(z), ZONE_APP.get(z), "*.alpha.pens.example.com").oneOf()
      nondet owner = ALL_OWNERS.oneOf()
      setPrimaryPenLocal(z, cFqdn, owner)
    },
    all {
      pens.keys().size() > 0,
      nondet z = pens.keys().oneOf()
      nondet fqdn = Set(ZONE_APP.get(z), ZONE_DOCS.get(z), ZONE_BOX.get(z), ZONE_OTHER_APP.get(z), "").oneOf()
      addShare(z, fqdn)
    },
    all {
      pens.keys().size() > 0,
      nondet z = pens.keys().oneOf()
      nondet fqdn = Set(ZONE_APP.get(z), ZONE_DOCS.get(z), ZONE_BOX.get(z), ZONE_BOX2.get(z), "").oneOf()
      nondet remote = Set(true, false).oneOf()
      stopShare(z, fqdn, remote)
    },
    {
      nondet z = VALID_ZONES.union(Set(ZONE_INVALID)).oneOf()
      val cFqdn = if (isValidZone(z)) ZONE_BOX.get(z) else "box.alpha.pens.example.com"
      val sFqdn = if (isValidZone(z)) ZONE_APP.get(z) else "app.alpha.pens.example.com"
      any {
        setPrimaryPenLocal(z, cFqdn, OWNER_1),
        addShare(z, sFqdn),
        stopShare(z, sFqdn, true)
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Safety Invariants (Checked on Every Reachable State)
  // ---------------------------------------------------------------------------

  val invPrimaryIntegrity: bool =
    (primaryPen != "").implies(and {
      primaryPen.in(pens.keys()),
      val p = pens.get(primaryPen)
      and {
        p.zone == primaryPen,
        p.primary,
        p.consoleEnabled,
        p.penLocked,
        p.consoleFQDN != "",
        isValidFQDNForZone(p.consoleFQDN, primaryPen),
        p.ownerMemberUID != ""
      }
    })

  val invSingleConsole: bool =
    pens.keys().forall(z => {
      val p = pens.get(z)
      and {
        isValidZone(z),
        p.zone == z,
        (z != primaryPen).implies(and {
          not(p.primary),
          not(p.consoleEnabled),
          p.consoleFQDN == ""
        })
      }
    })

  val invOptionAPenLock: bool =
    pens.keys().forall(z => {
      val p = pens.get(z)
      not(p.penLocked).implies(and {
        not(p.primary),
        not(p.consoleEnabled),
        p.consoleFQDN == ""
      })
    })

  val invDisjointConsoleAndShares: bool =
    pens.keys().forall(z => {
      val p = pens.get(z)
      and {
        (p.consoleFQDN != "").implies(not(p.consoleFQDN.in(p.shares))),
        p.shares.forall(s => isValidFQDNForZone(s, z))
      }
    })

  val invNoSecondaryAutoPromotion: bool = and {
    (lastInput.op == "disconnect_pen"
      and prevPrimaryPen != ""
      and lastInput.zone == prevPrimaryPen).implies(and {
      lastResult == "ok",
      lastAction == "disconnect_primary_ok",
      primaryPen == "",
      not(prevPrimaryPen.in(pens.keys())),
      pens.keys().forall(z => {
        val p = pens.get(z)
        not(p.primary) and not(p.consoleEnabled) and p.consoleFQDN == ""
      })
    }),
    (prevPrimaryPen == "" and primaryPen != "").implies(
      lastInput.op == "set_primary_local"
      or (lastInput.op == "connect_pen" and not(lastInput.noConsole) and primaryPen == lastInput.zone)
    )
  }

  val invSelfLockoutProtected: bool =
    (lastInput.op == "stop_share"
      and prevPrimaryPen != ""
      and prevPrimaryConsoleEnabled
      and prevPrimaryConsoleFQDN != ""
      and lastInput.zone == prevPrimaryPen
      and lastInput.fqdn == prevPrimaryConsoleFQDN).implies(and {
      lastResult == "err",
      lastErr == "console_self_lockout",
      lastAction == "stop_console_rejected",
      primaryPen == prevPrimaryPen,
      primaryPen.in(pens.keys()),
      pens.get(primaryPen).consoleEnabled,
      pens.get(primaryPen).consoleFQDN == prevPrimaryConsoleFQDN
    })

  val allInvariants: bool = and {
    invPrimaryIntegrity,
    invSingleConsole,
    invOptionAPenLock,
    invDisjointConsoleAndShares,
    invNoSecondaryAutoPromotion,
    invSelfLockoutProtected
  }

  // ---------------------------------------------------------------------------
  // 6. Deterministic Multi-Pen Journey Tests (`quint test` & ITF Conformance)
  // ---------------------------------------------------------------------------

  run testOptionAPenLockGateTest =
    init
      .then(connectPen(ZONE_ALPHA, false, OWNER_1, "box.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "pen_lock_required_for_console" and primaryPen == "")
      .then(connectPen(ZONE_ALPHA, true, "", "box.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "owner_member_uid_required")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "", false))
      .expect(lastResult == "err" and lastErr == "invalid_console_fqdn")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, ZONE_ALPHA, false))
      .expect(lastResult == "err" and lastErr == "invalid_console_fqdn")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "*.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "invalid_console_fqdn")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.beta.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "invalid_console_fqdn")
      .then(connectPen(ZONE_GAMMA, false, "", "", true))
      .expect(lastResult == "ok" and lastAction == "connect_noconsole_ok" and primaryPen == "")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .expect(lastResult == "ok" and lastAction == "connect_primary_ok" and primaryPen == ZONE_ALPHA)
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "", true))
      .expect(lastResult == "err" and lastErr == "pen_already_connected" and allInvariants)

  run testSecondarySharesOnlyTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .expect(lastResult == "ok" and primaryPen == ZONE_ALPHA)
      .then(connectPen(ZONE_BETA, true, OWNER_2, "box.beta.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "secondary_cannot_expose_console" and primaryPen == ZONE_ALPHA)
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .expect(
        lastResult == "ok"
        and lastAction == "connect_secondary_ok"
        and primaryPen == ZONE_ALPHA
        and not(pens.get(ZONE_BETA).primary)
        and not(pens.get(ZONE_BETA).consoleEnabled)
      )
      .then(connectPen(ZONE_GAMMA, false, "", "", true))
      .expect(lastResult == "ok" and lastAction == "connect_secondary_ok" and primaryPen == ZONE_ALPHA)
      .then(addShare(ZONE_BETA, "app.beta.pens.example.com"))
      .expect(lastResult == "ok")
      .then(addShare(ZONE_GAMMA, "docs.gamma.pens.example.com"))
      .expect(lastResult == "ok" and allInvariants)

  run testDisconnectNoAutoPromoteTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .then(connectPen(ZONE_GAMMA, false, "", "", true))
      .then(addShare(ZONE_BETA, "app.beta.pens.example.com"))
      .then(disconnectPen(ZONE_GAMMA))
      .expect(lastResult == "ok" and lastAction == "disconnect_secondary_ok" and primaryPen == ZONE_ALPHA)
      .then(disconnectPen(ZONE_GAMMA))
      .expect(lastResult == "err" and lastErr == "pen_not_found")
      .then(disconnectPen(ZONE_ALPHA))
      .expect(
        lastResult == "ok"
        and lastAction == "disconnect_primary_ok"
        and primaryPen == ""
        and not(pens.get(ZONE_BETA).primary)
        and not(pens.get(ZONE_BETA).consoleEnabled)
        and "app.beta.pens.example.com".in(pens.get(ZONE_BETA).shares)
        and allInvariants
      )

  run testSetPrimaryLocalPreservesSharesTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .then(connectPen(ZONE_GAMMA, false, "", "", true))
      .then(addShare(ZONE_ALPHA, "app.alpha.pens.example.com"))
      .then(addShare(ZONE_ALPHA, "docs.alpha.pens.example.com"))
      .then(addShare(ZONE_BETA, "app.beta.pens.example.com"))
      .then(setPrimaryPenLocal(ZONE_GAMMA, "box.gamma.pens.example.com", OWNER_1))
      .expect(lastResult == "err" and lastErr == "pen_lock_required_for_console")
      .then(setPrimaryPenLocal(ZONE_BETA, "box.beta.pens.example.com", ""))
      .expect(lastResult == "err" and lastErr == "owner_member_uid_required")
      .then(setPrimaryPenLocal(ZONE_BETA, "*.beta.pens.example.com", OWNER_2))
      .expect(lastResult == "err" and lastErr == "invalid_console_fqdn")
      .then(setPrimaryPenLocal(ZONE_BETA, "app.beta.pens.example.com", OWNER_2))
      .expect(lastResult == "err" and lastErr == "share_already_exists")
      .then(disconnectPen(ZONE_GAMMA))
      .then(setPrimaryPenLocal(ZONE_GAMMA, "box.gamma.pens.example.com", OWNER_1))
      .expect(lastResult == "err" and lastErr == "pen_not_found")
      .then(setPrimaryPenLocal(ZONE_BETA, "box.beta.pens.example.com", OWNER_2))
      .expect(
        lastResult == "ok"
        and primaryPen == ZONE_BETA
        and pens.get(ZONE_BETA).consoleEnabled
        and not(pens.get(ZONE_ALPHA).primary)
        and not(pens.get(ZONE_ALPHA).consoleEnabled)
        and pens.get(ZONE_ALPHA).consoleFQDN == ""
        and pens.get(ZONE_ALPHA).shares == Set("app.alpha.pens.example.com", "docs.alpha.pens.example.com")
      )
      .then(setPrimaryPenLocal(ZONE_BETA, "box2.beta.pens.example.com", OWNER_1))
      .expect(
        lastResult == "ok"
        and pens.get(ZONE_BETA).consoleFQDN == "box2.beta.pens.example.com"
        and pens.get(ZONE_BETA).ownerMemberUID == OWNER_1
        and "app.beta.pens.example.com".in(pens.get(ZONE_BETA).shares)
        and allInvariants
      )

  run testShareRoutesAndCollisionsTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .then(addShare(ZONE_GAMMA, "app.gamma.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "pen_not_found")
      .then(addShare(ZONE_ALPHA, "app.beta.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "invalid_share_fqdn")
      .then(addShare(ZONE_ALPHA, "*.alpha.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "invalid_share_fqdn")
      .then(addShare(ZONE_ALPHA, ""))
      .expect(lastResult == "err" and lastErr == "invalid_share_fqdn")
      .then(addShare(ZONE_ALPHA, "box.alpha.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "share_already_exists")
      .then(addShare(ZONE_ALPHA, "app.alpha.pens.example.com"))
      .expect(lastResult == "ok")
      .then(addShare(ZONE_ALPHA, "docs.alpha.pens.example.com"))
      .expect(lastResult == "ok")
      .then(addShare(ZONE_ALPHA, "app.alpha.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "share_already_exists")
      .then(addShare(ZONE_BETA, "app.beta.pens.example.com"))
      .expect(lastResult == "ok")
      .then(stopShare(ZONE_ALPHA, "app.alpha.pens.example.com", false))
      .expect(lastResult == "ok" and lastAction == "stop_share_local_ok")
      .then(stopShare(ZONE_ALPHA, "docs.alpha.pens.example.com", true))
      .expect(lastResult == "ok" and lastAction == "stop_share_remote_ok")
      .then(stopShare(ZONE_ALPHA, "app.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "share_not_found")
      .then(stopShare(ZONE_ALPHA, "", true))
      .expect(lastResult == "err" and lastErr == "share_not_found")
      .then(stopShare(ZONE_GAMMA, "app.gamma.pens.example.com", true))
      .expect(lastResult == "err" and lastErr == "pen_not_found" and allInvariants)

  run testConsoleSelfLockoutGuardTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .then(addShare(ZONE_ALPHA, "app.alpha.pens.example.com"))
      .then(stopShare(ZONE_ALPHA, "box.alpha.pens.example.com", true))
      .expect(lastResult == "err" and lastAction == "stop_console_rejected" and lastErr == "console_self_lockout" and allInvariants)
      .then(stopShare(ZONE_ALPHA, "box.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastAction == "stop_console_rejected" and lastErr == "console_self_lockout" and allInvariants)
      .then(stopShare(ZONE_ALPHA, "app.alpha.pens.example.com", true))
      .expect(lastResult == "ok" and pens.get(ZONE_ALPHA).consoleEnabled)
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .then(setPrimaryPenLocal(ZONE_BETA, "box.beta.pens.example.com", OWNER_2))
      .then(stopShare(ZONE_BETA, "box.beta.pens.example.com", true))
      .expect(lastResult == "err" and lastAction == "stop_console_rejected" and lastErr == "console_self_lockout")
      .then(stopShare(ZONE_ALPHA, "box.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "share_not_found" and allInvariants)

  run testReconnectAfterKickTest =
    init
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "box.alpha.pens.example.com", false))
      .then(connectPen(ZONE_BETA, true, OWNER_2, "", false))
      .then(addShare(ZONE_ALPHA, "app.alpha.pens.example.com"))
      .then(addShare(ZONE_BETA, "app.beta.pens.example.com"))
      .then(disconnectPen(ZONE_ALPHA))
      .expect(lastAction == "disconnect_primary_ok" and primaryPen == "")
      .then(connectPen(ZONE_ALPHA, true, OWNER_2, "box2.alpha.pens.example.com", false))
      .expect(lastAction == "connect_primary_ok" and primaryPen == ZONE_ALPHA and pens.get(ZONE_ALPHA).shares == Set())
      .then(disconnectPen(ZONE_ALPHA))
      .expect(lastAction == "disconnect_primary_ok" and primaryPen == "")
      .then(connectPen(ZONE_GAMMA, true, OWNER_1, "box.gamma.pens.example.com", false))
      .expect(lastAction == "connect_primary_ok" and primaryPen == ZONE_GAMMA)
      .then(disconnectPen(ZONE_GAMMA))
      .expect(lastAction == "disconnect_primary_ok" and primaryPen == "")
      .then(setPrimaryPenLocal(ZONE_BETA, "box.beta.pens.example.com", OWNER_2))
      .expect(
        lastAction == "set_primary_ok"
        and primaryPen == ZONE_BETA
        and "app.beta.pens.example.com".in(pens.get(ZONE_BETA).shares)
        and allInvariants
      )

  run testInvalidZoneAndNoConsolePromotionTest =
    init
      .then(connectPen(ZONE_INVALID, true, OWNER_1, "box.alpha.pens.example.com", false))
      .expect(lastResult == "err" and lastErr == "invalid_zone")
      .then(disconnectPen(ZONE_INVALID))
      .expect(lastResult == "err" and lastErr == "invalid_zone")
      .then(setPrimaryPenLocal(ZONE_INVALID, "box.alpha.pens.example.com", OWNER_1))
      .expect(lastResult == "err" and lastErr == "invalid_zone")
      .then(addShare(ZONE_INVALID, "app.alpha.pens.example.com"))
      .expect(lastResult == "err" and lastErr == "invalid_zone")
      .then(stopShare(ZONE_INVALID, "app.alpha.pens.example.com", true))
      .expect(lastResult == "err" and lastErr == "invalid_zone")
      .then(connectPen(ZONE_ALPHA, true, OWNER_1, "", true))
      .expect(lastAction == "connect_noconsole_ok" and primaryPen == "")
      .then(setPrimaryPenLocal(ZONE_ALPHA, "box.alpha.pens.example.com", OWNER_1))
      .expect(lastAction == "set_primary_ok" and primaryPen == ZONE_ALPHA and allInvariants)
}
