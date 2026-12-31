import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import {
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  V2_DEFAULT_PEN_APEX,
  ZONE_SUFFIX,
  buildPACScript,
  computeEffectiveRoutes,
  isKnownPenHost,
  isLoopbackHost,
  isValidExitSlug,
  isValidExitTarget,
  isValidV2EphemeralPort,
  isValidV2PenSlug,
  isValidV2ShareLabel,
  isValidV2Zone,
  matchV2FlattenedHost,
  maybeAutoEnableSolePen,
  normalizeActiveExitPref,
  resolveActiveExitState,
  resolveFirefoxProxy,
  sanitizeNativeShares,
  sanitizeNativeSnapshot,
  shouldWarnMultiPenPrePsl,
  willExceedSinglePenPrePsl,
} from "../src/shared/pac.js";

function evalPAC(script) {
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(script, ctx);
  return ctx.FindProxyForURL;
}

test("sanitizeNativeSnapshot enforces V2 shape, apex, ephemeral port bounds, and squatted/deleted/quarantined blocking", () => {
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    psl_listed: false,
    os_proxy_conflict: true,
    os_proxy_kind: "http,pac",
    pens: [
      { pen: "farm2", apex: "p.hogpen.network.", port: 54321, up: true },
      { pen: "squat", apex: "p.hogpen.network", port: 54322, up: true, squatted: true },
      { pen: "lowport", apex: "p.hogpen.network", port: 1023, up: true },
      { pen: "highport", apex: "p.hogpen.network", port: 65536, up: true },
      { pen: "strport", apex: "p.hogpen.network", port: "54321", up: true },
      { pen: "floatport", apex: "p.hogpen.network", port: 54321.5, up: true },
      { pen: "custom", apex: "other.example.org", port: 54323, up: true },
      { pen: "evil;alert(1)", apex: "p.hogpen.network", port: 54324, up: true },
      // Legacy V1 entry without `pen`/`apex` must be dropped.
      { zone: "legacy.p.hogpen.network", port: 18000, up: true },
      // Legacy V1 admin-* host must be rejected.
      { pen: "admin-k7m3x5p2q4w6", apex: "p.hogpen.network", port: 54325, up: true },
    ],
  });

  assert.equal(snap.ok, true);
  assert.equal(snap.version, "2");
  assert.equal(snap.pslListed, false);
  assert.equal(snap.osProxyConflict, true);
  assert.equal(snap.osProxyKind, "http,pac");

  // Over-long os_proxy_kind is rejected as empty instead of silently truncated.
  const overlong = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    os_proxy_kind: "k".repeat(65),
    pens: [],
  });
  assert.equal(overlong.osProxyKind, "");

  const exact = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    os_proxy_kind: "k".repeat(64),
    pens: [],
  });
  assert.equal(exact.osProxyKind, "k".repeat(64));

  const byZone = Object.fromEntries(snap.pens.map((p) => [p.zone, p]));
  assert.equal(Object.keys(byZone).length, 6);
  assert.equal(byZone["farm2.p.hogpen.network"].pen, "farm2");
  assert.equal(byZone["farm2.p.hogpen.network"].port, 54321);
  assert.equal(byZone["farm2.p.hogpen.network"].up, true);
  assert.equal(byZone["squat.p.hogpen.network"].port, 0);
  assert.equal(byZone["squat.p.hogpen.network"].up, false);
  assert.equal(byZone["lowport.p.hogpen.network"].port, 0);
  assert.equal(byZone["highport.p.hogpen.network"].port, 0);
  assert.equal(byZone["strport.p.hogpen.network"].port, 0);
  assert.equal(byZone["floatport.p.hogpen.network"].port, 0);
  assert.equal(byZone["custom.other.example.org"], undefined);
  assert.equal(byZone["legacy.p.hogpen.network"], undefined);
  assert.equal(byZone["admin-k7m3x5p2q4w6.p.hogpen.network"], undefined);

  assert.equal(isValidV2EphemeralPort(1024), true);
  assert.equal(isValidV2EphemeralPort(54321), true);
  assert.equal(isValidV2EphemeralPort(65535), true);
  assert.equal(isValidV2EphemeralPort(1023), false);
  assert.equal(isValidV2EphemeralPort(65536), false);
  assert.equal(isValidV2EphemeralPort("54321"), false);
  assert.equal(isValidV2EphemeralPort(0), false);
});

test("computeEffectiveRoutes is allowlist-by-default per profile", () => {
  const pens = [
    { pen: "farm2", apex: "p.hogpen.network", zone: "farm2.p.hogpen.network", port: 54321, up: true, squatted: false },
    { pen: "work", apex: "p.hogpen.network", zone: "work.p.hogpen.network", port: 54322, up: true, squatted: false },
    { pen: "squat", apex: "p.hogpen.network", zone: "squat.p.hogpen.network", port: 0, up: false, squatted: true },
  ];

  // Empty prefs (fresh profile): every pen fails closed until explicitly enabled.
  const fresh = computeEffectiveRoutes(pens, {});
  assert.equal(fresh.routes["farm2.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(fresh.routes["work.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(fresh.routes["squat.p.hogpen.network"], FAIL_CLOSED_PROXY);

  // Enabling only farm2 routes farm2 and leaves work + squat fail-closed.
  const enabledOne = computeEffectiveRoutes(pens, {
    enabledZones: {
      "farm2.p.hogpen.network": true,
      "squat.p.hogpen.network": true, // squatted must still fail closed!
    },
  });
  assert.equal(enabledOne.routes["farm2.p.hogpen.network"], "PROXY 127.0.0.1:54321");
  assert.equal(enabledOne.routes["work.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(enabledOne.routes["squat.p.hogpen.network"], FAIL_CLOSED_PROXY);
});

test("buildPACScript is fail-closed for empty/paused/no-host, apex, trailing dots, malformed slugs, and unsafe keys", () => {
  // Baseline PAC with empty routes (no host / zero pens / paused).
  const baselineScript = buildPACScript({});
  assert.ok(!baselineScript.includes("dnsResolve"), "PAC must never call dnsResolve");
  assert.ok(!baselineScript.includes("; DIRECT"), "PAC must never append ; DIRECT");
  const findBaseline = evalPAC(baselineScript);
  assert.equal(findBaseline("https://p.hogpen.network/", "p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://p.hogpen.network./", "p.hogpen.network."), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://.p.hogpen.network/", ".p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://app--farm2.p.hogpen.network/", "app--farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://home.farm2.p.hogpen.network/", "home.farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://example.com/", "example.com"), "DIRECT");

  // Mixed routes including unsafe keys and invalid targets that must be dropped.
  const script = buildPACScript({
    "farm2.p.hogpen.network": "PROXY 127.0.0.1:54321",
    "work.p.hogpen.network": FAIL_CLOSED_PROXY,
    "custom.example.org": "PROXY 127.0.0.1:54322",
    "badtarget.p.hogpen.network": "PROXY 127.0.0.1:54323; DIRECT",
    "badport.p.hogpen.network": "PROXY 127.0.0.1:1023",
    "evil\";return \"DIRECT": "PROXY 127.0.0.1:54324",
  });
  assert.ok(!script.includes("custom.example.org"), "non-hosted zone must be dropped");
  assert.ok(!script.includes("; DIRECT"), "unsafe ; DIRECT target must be dropped");
  assert.ok(!script.includes("1023"), "out-of-range port target must be dropped");
  assert.ok(!script.includes("evil"), "unsafe key must be dropped");

  const findProxy = evalPAC(script);
  assert.equal(findProxy("https://app--farm2.p.hogpen.network/", "app--farm2.p.hogpen.network"), "PROXY 127.0.0.1:54321");
  assert.equal(findProxy("https://app--farm2.p.hogpen.network./", "APP--FARM2.P.HOGPEN.NETWORK."), "PROXY 127.0.0.1:54321");
  assert.equal(findProxy("https://app--dev--farm2.p.hogpen.network/", "app--dev--farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app---farm2.p.hogpen.network/", "app---farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://-app--farm2.p.hogpen.network/", "-app--farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app---dev--farm2.p.hogpen.network/", "app---dev--farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--work.p.hogpen.network/", "app--work.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--badtarget.p.hogpen.network/", "app--badtarget.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--unknown.p.hogpen.network/", "app--unknown.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home.farm2.p.hogpen.network/", "home.farm2.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://p.hogpen.network/", "p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://custom.example.org/", "custom.example.org"), "DIRECT");
  assert.equal(findProxy("https://example.com/", "example.com"), "DIRECT");
});

test("resolveFirefoxProxy and isKnownPenHost handle active, disabled, apex, unknown, multi-label, and trailing dots", () => {
  const routes = {
    "farm2.p.hogpen.network": "PROXY 127.0.0.1:54321",
    "work.p.hogpen.network": FAIL_CLOSED_PROXY,
    "custom.example.org": "PROXY 127.0.0.1:54322", // must be ignored (wrong apex)
  };
  assert.deepEqual(
    resolveFirefoxProxy("photos--farm2.p.hogpen.network.", routes),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(resolveFirefoxProxy("photos--sub--farm2.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("photos.farm2.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("app--work.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("app--other.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("p.hogpen.network.", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy(".p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.equal(resolveFirefoxProxy("custom.example.org", routes), undefined);
  assert.equal(resolveFirefoxProxy("example.com", routes), undefined);

  assert.equal(isKnownPenHost("app--work.p.hogpen.network", routes), true);
  assert.equal(isKnownPenHost("app--other.p.hogpen.network", routes), false);
  assert.equal(isKnownPenHost("home.work.p.hogpen.network", routes), false);
  assert.equal(isKnownPenHost("custom.example.org", routes), false);
});

test("deleted and quarantined pens always fail closed with port 0, up false, and proper routeStatus", () => {
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "gone", apex: "p.hogpen.network", port: 54321, up: true, deleted: true, state: "deleted" },
      { pen: "gone2", apex: "p.hogpen.network", port: 54322, up: true, state: "deleted" },
      { pen: "quar", apex: "p.hogpen.network", port: 54323, up: true, quarantined: true },
      { pen: "live", apex: "p.hogpen.network", port: 54324, up: true },
    ],
  });
  const byZone = Object.fromEntries(snap.pens.map((p) => [p.zone, p]));
  assert.equal(byZone["gone.p.hogpen.network"].deleted, true);
  assert.equal(byZone["gone.p.hogpen.network"].port, 0);
  assert.equal(byZone["gone.p.hogpen.network"].up, false);
  assert.equal(byZone["gone2.p.hogpen.network"].deleted, true);
  assert.equal(byZone["gone2.p.hogpen.network"].port, 0);
  assert.equal(byZone["quar.p.hogpen.network"].quarantined, true);
  assert.equal(byZone["quar.p.hogpen.network"].port, 0);
  assert.equal(byZone["live.p.hogpen.network"].deleted, false);

  const { routes, entries } = computeEffectiveRoutes(snap.pens, {
    enabledZones: {
      "gone.p.hogpen.network": true,
      "gone2.p.hogpen.network": true,
      "quar.p.hogpen.network": true,
      "live.p.hogpen.network": true,
    },
  });
  const entryByZone = Object.fromEntries(entries.map((e) => [e.zone, e]));
  assert.equal(entryByZone["gone.p.hogpen.network"].routeStatus, "deleted");
  assert.equal(routes["gone.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(entryByZone["gone2.p.hogpen.network"].routeStatus, "deleted");
  assert.equal(routes["gone2.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(entryByZone["quar.p.hogpen.network"].routeStatus, "quarantined");
  assert.equal(routes["quar.p.hogpen.network"], FAIL_CLOSED_PROXY);
  assert.equal(entryByZone["live.p.hogpen.network"].routeStatus, "active");
  assert.equal(routes["live.p.hogpen.network"], "PROXY 127.0.0.1:54324");

  assert.deepEqual(resolveFirefoxProxy("app--gone.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("app--quar.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  const pac = buildPACScript(routes);
  assert.ok(!pac.includes("127.0.0.1:54321"));
  assert.ok(!pac.includes("127.0.0.1:54323"));
  assert.ok(pac.includes("127.0.0.1:54324"));
});

test("V2 flattened single-label grammar, exact suffix routing, digit-leading pen slugs, and reserved slug rejection", () => {
  // Slug & label grammar validation (3..=20 share, 3..=20 pen, no `--` inside slugs, reserved blocked).
  assert.equal(isValidV2PenSlug("bar"), true);
  assert.equal(isValidV2PenSlug("42farm"), true);
  assert.equal(isValidV2PenSlug("my-farm-1"), true);
  assert.equal(isValidV2PenSlug("ab"), false); // < 3
  assert.equal(isValidV2PenSlug("a--b"), false); // `--` inside slug

  assert.equal(isValidV2Zone("42farm.p.hogpen.network"), true);
  assert.equal(isValidV2Zone("admin.p.hogpen.network"), false);
  assert.equal(isValidV2Zone("admin-k7m3x5p2q4w6.p.hogpen.network"), false);
  assert.equal(isValidV2Zone("ns1.p.hogpen.network"), false);

  assert.equal(isValidV2ShareLabel("app--bar"), true);
  assert.equal(isValidV2ShareLabel("app--dev--bar"), false); // 3-part label forbidden
  assert.equal(isValidV2ShareLabel("a.b--bar"), false); // multi-label forbidden
  assert.equal(isValidV2ShareLabel("admin--bar"), false); // reserved share slug
  assert.equal(isValidV2ShareLabel("home--bar"), false); // reserved share slug
  assert.equal(isValidV2ShareLabel("ns1--bar"), false); // reserved ns*
  assert.equal(isValidV2ShareLabel("ab--bar"), false); // share < 3 (prevents R-LDH)

  assert.equal(matchV2FlattenedHost("app--bar.p.hogpen.network", "bar"), true);
  assert.equal(matchV2FlattenedHost("APP--DEV--BAR.P.HOGPEN.NETWORK.", "bar"), false);
  assert.equal(matchV2FlattenedHost("app--42farm.p.hogpen.network", "42farm"), true);
  assert.equal(matchV2FlattenedHost("app--foobar.p.hogpen.network", "bar"), false);
  assert.equal(matchV2FlattenedHost("a.b--bar.p.hogpen.network", "bar"), false);
  assert.equal(matchV2FlattenedHost("sub.app--bar.p.hogpen.network", "bar"), false);

  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "42farm", apex: "p.hogpen.network", port: 54321, up: true },
      { pen: "admin", apex: "p.hogpen.network", port: 54322, up: true },
      { pen: "home", apex: "p.hogpen.network", port: 54323, up: true },
      { pen: "admin-k7m3x5p2q4w6", apex: "p.hogpen.network", port: 54324, up: true },
    ],
  });
  assert.deepEqual(snap.pens.map((p) => p.pen), ["42farm"]);

  const { routes } = computeEffectiveRoutes(snap.pens, {
    enabledZones: { "42farm.p.hogpen.network": true },
  });
  assert.equal(routes["42farm.p.hogpen.network"], "PROXY 127.0.0.1:54321");

  // Also inject reserved zones directly into routes to verify buildPACScript & resolveFirefoxProxy drop them.
  const injectedRoutes = {
    ...routes,
    "admin.p.hogpen.network": "PROXY 127.0.0.1:54322",
    "home.p.hogpen.network": "PROXY 127.0.0.1:54323",
    "admin-k7m3x5p2q4w6.p.hogpen.network": "PROXY 127.0.0.1:54324",
  };

  const findProxy = evalPAC(buildPACScript(injectedRoutes));
  assert.equal(findProxy("https://app--42farm.p.hogpen.network/", "app--42farm.p.hogpen.network"), "PROXY 127.0.0.1:54321");
  assert.equal(findProxy("https://app--dev--42farm.p.hogpen.network/", "app--dev--42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--foo42farm.p.hogpen.network/", "app--foo42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://admin--42farm.p.hogpen.network/", "admin--42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home--42farm.p.hogpen.network/", "home--42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://ns1--42farm.p.hogpen.network/", "ns1--42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--admin.p.hogpen.network/", "app--admin.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--home.p.hogpen.network/", "app--home.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://admin-k7m3x5p2q4w6.p.hogpen.network/", "admin-k7m3x5p2q4w6.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home.42farm.p.hogpen.network/", "home.42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://a.b--42farm.p.hogpen.network/", "a.b--42farm.p.hogpen.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://example.com/", "example.com"), "DIRECT");

  assert.deepEqual(
    resolveFirefoxProxy("app--42farm.p.hogpen.network", injectedRoutes),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(resolveFirefoxProxy("app--dev--42farm.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("app--foo42farm.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("admin--42farm.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("home--42farm.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("home.42farm.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("app--admin.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("admin-k7m3x5p2q4w6.p.hogpen.network", injectedRoutes), FAIL_CLOSED_FIREFOX);
  assert.equal(isKnownPenHost("app--42farm.p.hogpen.network", routes), true);
  assert.equal(isKnownPenHost("home.42farm.p.hogpen.network", routes), false);
});

test("pre-PSL >1-pen warning triggers when >1 pen enabled in one profile and clears once PSL listed", () => {
  const onePen = [
    { zone: "alpha.p.hogpen.network", allowedByProfile: true },
    { zone: "beta.p.hogpen.network", allowedByProfile: false },
  ];
  assert.equal(shouldWarnMultiPenPrePsl(onePen, { pslListed: false }), false);
  assert.equal(willExceedSinglePenPrePsl(onePen, "beta.p.hogpen.network", { pslListed: false }), true);
  assert.equal(willExceedSinglePenPrePsl(onePen, "alpha.p.hogpen.network", { pslListed: false }), false);

  const twoPens = [
    { zone: "alpha.p.hogpen.network", allowedByProfile: true },
    { zone: "beta.p.hogpen.network", allowedByProfile: true },
  ];
  assert.equal(shouldWarnMultiPenPrePsl(twoPens, { pslListed: false }), true);
  assert.equal(shouldWarnMultiPenPrePsl(twoPens, { pslListed: true }), false);
  assert.equal(willExceedSinglePenPrePsl(onePen, "beta.p.hogpen.network", { pslListed: true }), false);
});

test("V2_DEFAULT_PEN_APEX locks multi-label p.hogpen.network and rejects any dot before .p.hogpen.network", () => {
  assert.equal(V2_DEFAULT_PEN_APEX, "p.hogpen.network");
  assert.equal(ZONE_SUFFIX, "p.hogpen.network");

  assert.equal(matchV2FlattenedHost("share--pen.p.hogpen.network", "pen"), true);
  assert.equal(matchV2FlattenedHost("share--mid--pen.p.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("SHARE--MID--PEN.P.HOGPEN.NETWORK.", "pen"), false);

  // Reject any `.` before `.p.hogpen.network`, partial pen suffix, and parent/sibling apexes.
  assert.equal(matchV2FlattenedHost("a.share--pen.p.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("share--pen.sub.p.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("sub.share--mid--pen.p.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("share--otherpen.p.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("share--pen.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("share--pen.otherp.hogpen.network", "pen"), false);
  assert.equal(matchV2FlattenedHost("p.hogpen.network", "pen"), false);

  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "pen", apex: "p.hogpen.network", port: 54321, up: true },
      { pen: "wrong", apex: "hogpen.network", port: 54322, up: true },
    ],
  });
  assert.deepEqual(snap.pens.map((p) => p.zone), ["pen.p.hogpen.network"]);

  const { routes } = computeEffectiveRoutes(snap.pens, {
    enabledZones: { "pen.p.hogpen.network": true },
  });
  const findV2 = evalPAC(buildPACScript(routes));
  assert.equal(
    findV2("https://share--pen.p.hogpen.network/", "share--pen.p.hogpen.network"),
    "PROXY 127.0.0.1:54321",
  );
  assert.equal(
    findV2("https://share--mid--pen.p.hogpen.network/", "share--mid--pen.p.hogpen.network"),
    FAIL_CLOSED_PROXY,
  );
  assert.equal(
    findV2("https://a.share--pen.p.hogpen.network/", "a.share--pen.p.hogpen.network"),
    FAIL_CLOSED_PROXY,
  );
  assert.equal(
    findV2("https://share--pen.sub.p.hogpen.network/", "share--pen.sub.p.hogpen.network"),
    FAIL_CLOSED_PROXY,
  );
  assert.equal(
    findV2("https://p.hogpen.network/", "p.hogpen.network"),
    FAIL_CLOSED_PROXY,
  );
  // Parent domain `hogpen.network` and sibling `otherp.hogpen.network` are outside `p.hogpen.network`.
  assert.equal(findV2("https://hogpen.network/", "hogpen.network"), "DIRECT");
  assert.equal(findV2("https://share--pen.hogpen.network/", "share--pen.hogpen.network"), "DIRECT");
  assert.equal(findV2("https://otherp.hogpen.network/", "otherp.hogpen.network"), "DIRECT");

  assert.deepEqual(
    resolveFirefoxProxy("share--pen.p.hogpen.network", routes),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    resolveFirefoxProxy("share--mid--pen.p.hogpen.network", routes),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(resolveFirefoxProxy("a.share--pen.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("share--pen.sub.p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("p.hogpen.network", routes), FAIL_CLOSED_FIREFOX);
  assert.equal(resolveFirefoxProxy("hogpen.network", routes), undefined);
  assert.equal(resolveFirefoxProxy("otherp.hogpen.network", routes), undefined);
});

test("sanitizeNativeSnapshot retains validated shares for up pens and clears shares for down/quarantined/malicious entries", () => {
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      {
        pen: "farm2",
        apex: "p.hogpen.network",
        port: 54321,
        up: true,
        shares: [
          { name: "app", display_name: "Main App", url: "https://app--farm2.p.hogpen.network/" },
          { name: "docs", display_name: "Three Label", url: "https://docs--eng--farm2.p.hogpen.network/" },
          { name: "bad", display_name: "JS", url: "javascript:alert(1)" },
          { name: "wrongpen", display_name: "Other", url: "https://wrongpen--other.p.hogpen.network/" },
        ],
      },
      {
        pen: "quar",
        apex: "p.hogpen.network",
        port: 54322,
        up: true,
        quarantined: true,
        shares: [
          { name: "app", display_name: "Quar App", url: "https://app--quar.p.hogpen.network/" },
        ],
      },
      {
        pen: "down",
        apex: "p.hogpen.network",
        port: 0,
        up: false,
        shares: [
          { name: "app", display_name: "Down App", url: "https://app--down.p.hogpen.network/" },
        ],
      },
    ],
  });

  const byPen = Object.fromEntries(snap.pens.map((p) => [p.pen, p]));
  assert.deepEqual(byPen.farm2.shares, [
    { name: "app", display_name: "Main App", url: "https://app--farm2.p.hogpen.network/" },
  ]);
  assert.equal(byPen.farm2.sharesOmitted, false);
  assert.equal(byPen.farm2.shareCount, 1);
  assert.deepEqual(byPen.quar.shares, []);
  assert.equal(byPen.quar.sharesOmitted, false);
  assert.equal(byPen.quar.shareCount, 0);
  assert.deepEqual(byPen.down.shares, []);
  assert.equal(byPen.down.sharesOmitted, false);
  assert.equal(byPen.down.shareCount, 0);
});

test("D-56 never truncate: sanitizeNativeShares and sanitizeNativeSnapshot omit over-cap lists whole-pen with exact shareCount", () => {
  const overCapShares = Array.from({ length: 65 }, (_, i) => {
    const slug = `app${String(i).padStart(3, "0")}`;
    return {
      name: slug,
      display_name: `App ${i}`,
      url: `https://${slug}--farm2.p.hogpen.network/`,
    };
  });

  // Direct call MUST reject >64 whole-pen instead of keeping first 64.
  assert.deepEqual(sanitizeNativeShares(overCapShares, "farm2", "p.hogpen.network"), {
    shares: [],
    omitted: true,
    shareCount: 65,
  });

  // Exactly 64 valid shares is NOT omitted.
  const exactCap = sanitizeNativeShares(overCapShares.slice(0, 64), "farm2", "p.hogpen.network");
  assert.equal(exactCap.omitted, false);
  assert.equal(exactCap.shareCount, 64);
  assert.equal(exactCap.shares.length, 64);

  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      {
        pen: "farm2",
        apex: "p.hogpen.network",
        port: 54321,
        up: true,
        shares: overCapShares,
      },
      {
        pen: "bigpen",
        apex: "p.hogpen.network",
        port: 54322,
        up: true,
        shares_omitted: true,
        share_count: 120,
      },
      {
        pen: "hybrid",
        apex: "p.hogpen.network",
        port: 54323,
        up: true,
        shares_omitted: true,
        share_count: 80,
        shares: [
          { name: "app", display_name: "Half", url: "https://app--hybrid.p.hogpen.network/" },
        ],
      },
      {
        pen: "downpen",
        apex: "p.hogpen.network",
        port: 0,
        up: false,
        shares_omitted: true,
        share_count: 99,
      },
    ],
  });

  const byPen = Object.fromEntries(snap.pens.map((p) => [p.pen, p]));
  assert.deepEqual(byPen.farm2.shares, []);
  assert.equal(byPen.farm2.sharesOmitted, true);
  assert.equal(byPen.farm2.shareCount, 65);

  assert.deepEqual(byPen.bigpen.shares, []);
  assert.equal(byPen.bigpen.sharesOmitted, true);
  assert.equal(byPen.bigpen.shareCount, 120);

  // Even if a buggy payload mixes shares_omitted=true with partial shares, never expose partial list.
  assert.deepEqual(byPen.hybrid.shares, []);
  assert.equal(byPen.hybrid.sharesOmitted, true);
  assert.equal(byPen.hybrid.shareCount, 80);

  // Down pens never report omitted shares.
  assert.deepEqual(byPen.downpen.shares, []);
  assert.equal(byPen.downpen.sharesOmitted, false);
  assert.equal(byPen.downpen.shareCount, 0);
});

test("maybeAutoEnableSolePen auto-enables a sole active pen on a fresh profile and fails closed otherwise", () => {
  const alpha = {
    pen: "alpha",
    apex: "p.hogpen.network",
    zone: "alpha.p.hogpen.network",
    port: 54321,
    up: true,
    squatted: false,
    deleted: false,
    quarantined: false,
  };
  const beta = {
    pen: "beta",
    apex: "p.hogpen.network",
    zone: "beta.p.hogpen.network",
    port: 54322,
    up: true,
    squatted: false,
    deleted: false,
    quarantined: false,
  };

  // 1. Fresh profile (undefined) + 1 active pen -> auto-enables and requests persistence.
  const oneActive = maybeAutoEnableSolePen([alpha], undefined);
  assert.deepEqual(oneActive, {
    enabledZones: { "alpha.p.hogpen.network": true },
    shouldPersist: true,
    autoEnabledZone: "alpha.p.hogpen.network",
  });
  const routed = computeEffectiveRoutes([alpha], { enabledZones: oneActive.enabledZones });
  assert.equal(routed.routes["alpha.p.hogpen.network"], "PROXY 127.0.0.1:54321");
  assert.equal(routed.entries[0].routeStatus, "active");

  // 2. Fresh profile (undefined) + 0 pens -> leaves unset (do not persist {}).
  assert.deepEqual(maybeAutoEnableSolePen([], undefined), {
    enabledZones: {},
    shouldPersist: false,
    autoEnabledZone: "",
  });

  // 3. Fresh profile (undefined) + 2 active pens -> fails closed and persists {}.
  assert.deepEqual(maybeAutoEnableSolePen([alpha, beta], undefined), {
    enabledZones: {},
    shouldPersist: true,
    autoEnabledZone: "",
  });

  // 4. Fresh profile (undefined) + 2 pens where 1 is quarantined/frozen/down -> STILL fails closed.
  assert.deepEqual(
    maybeAutoEnableSolePen([alpha, { ...beta, quarantined: true, port: 0, up: false }], undefined),
    { enabledZones: {}, shouldPersist: true, autoEnabledZone: "" },
  );
  assert.deepEqual(
    maybeAutoEnableSolePen([alpha, { ...beta, frozen: true, port: 0, up: false }], undefined),
    { enabledZones: {}, shouldPersist: true, autoEnabledZone: "" },
  );

  // 5. Explicitly configured empty {} (user unchecked sole pen) -> stays blocked, never persists.
  assert.deepEqual(maybeAutoEnableSolePen([alpha], {}), {
    enabledZones: {},
    shouldPersist: false,
    autoEnabledZone: "",
  });

  // 6. Existing profile with 1 enabled pen later gains a 2nd pen -> preserves 1st, keeps 2nd blocked.
  const existing = { "alpha.p.hogpen.network": true };
  const afterSecond = maybeAutoEnableSolePen([alpha, beta], existing);
  assert.deepEqual(afterSecond, {
    enabledZones: { "alpha.p.hogpen.network": true },
    shouldPersist: false,
    autoEnabledZone: "",
  });
  const twoRoutes = computeEffectiveRoutes([alpha, beta], { enabledZones: afterSecond.enabledZones });
  assert.equal(twoRoutes.routes["alpha.p.hogpen.network"], "PROXY 127.0.0.1:54321");
  assert.equal(twoRoutes.routes["beta.p.hogpen.network"], FAIL_CLOSED_PROXY);

  // 7. Fresh profile + 1 non-active pen (quarantined, frozen, deleted, squatted, down, bad port) -> never auto-enables.
  const nonActiveVariants = [
    { ...alpha, quarantined: true, port: 0, up: false },
    { ...alpha, state: "quarantined", port: 0, up: false },
    { ...alpha, frozen: true },
    { ...alpha, state: "frozen" },
    { ...alpha, status: "frozen" },
    { ...alpha, deleted: true, port: 0, up: false },
    { ...alpha, squatted: true, port: 0, up: false },
    { ...alpha, up: false, port: 0 },
    { ...alpha, up: false, port: 54321 },
    { ...alpha, up: true, port: 0 },
    { ...alpha, zone: "admin.p.hogpen.network" },
  ];
  for (const variant of nonActiveVariants) {
    assert.deepEqual(
      maybeAutoEnableSolePen([variant], undefined),
      { enabledZones: {}, shouldPersist: false, autoEnabledZone: "" },
      `must not auto-enable non-active sole pen: ${JSON.stringify(variant)}`,
    );
  }

  // 8. Unexpected non-object storage value fails closed without overwriting.
  assert.deepEqual(maybeAutoEnableSolePen([alpha], []), {
    enabledZones: {},
    shouldPersist: false,
    autoEnabledZone: "",
  });
  assert.deepEqual(maybeAutoEnableSolePen([alpha], "corrupt"), {
    enabledZones: {},
    shouldPersist: false,
    autoEnabledZone: "",
  });

  // 9. sanitizeNativeSnapshot also treats frozen/state:"frozen" pens as quarantined (port 0, up false).
  const frozenSnap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "icy1", apex: "p.hogpen.network", port: 54321, up: true, frozen: true },
      { pen: "icy2", apex: "p.hogpen.network", port: 54322, up: true, state: "frozen" },
    ],
  });
  for (const p of frozenSnap.pens) {
    assert.equal(p.quarantined, true);
    assert.equal(p.port, 0);
    assert.equal(p.up, false);
  }
});

test("fail-closed sentinel uses 0.0.0.0:1 and Browser Exit validators, sanitizer, resolver, and PAC precedence work strictly fail-closed", () => {
  assert.equal(FAIL_CLOSED_PROXY, "PROXY 0.0.0.0:1");
  assert.deepEqual(FAIL_CLOSED_FIREFOX, { type: "http", host: "0.0.0.0", port: 1 });

  // Exit slug and target validators.
  assert.equal(isValidExitSlug("home-exit"), true);
  assert.equal(isValidExitSlug("abc"), true);
  assert.equal(isValidExitSlug("a".repeat(32)), true);
  assert.equal(isValidExitSlug("ab"), false);
  assert.equal(isValidExitSlug("a".repeat(33)), false);
  assert.equal(isValidExitSlug("-bad"), false);
  assert.equal(isValidExitSlug("bad-"), false);
  assert.equal(isValidExitSlug("BAD"), false);

  assert.equal(isLoopbackHost("localhost"), true);
  assert.equal(isLoopbackHost("LOCALHOST."), true);
  assert.equal(isLoopbackHost("app.localhost"), true);
  assert.equal(isLoopbackHost("127.0.0.1"), true);
  assert.equal(isLoopbackHost("::1"), true);
  assert.equal(isLoopbackHost("[::1]"), true);
  assert.equal(isLoopbackHost(".localhost"), false);
  assert.equal(isLoopbackHost("localhost.evil.com"), false);
  assert.equal(isLoopbackHost("127.0.0.1.evil.com"), false);
  assert.equal(isLoopbackHost("example.com"), false);

  assert.equal(isValidExitTarget("DIRECT"), true);
  assert.equal(isValidExitTarget(FAIL_CLOSED_PROXY), true);
  assert.equal(isValidExitTarget("SOCKS5 127.0.0.1:1080"), true);
  assert.equal(isValidExitTarget("SOCKS5 127.0.0.1:65535"), true);
  assert.equal(isValidExitTarget("SOCKS5 127.0.0.1:1023"), false);
  assert.equal(isValidExitTarget("SOCKS5 127.0.0.1:1080; DIRECT"), false);
  assert.equal(isValidExitTarget("PROXY 127.0.0.1:1080"), false);
  assert.equal(isValidExitTarget("SOCKS5 192.0.2.1:1080"), false);

  assert.deepEqual(normalizeActiveExitPref({ pen: "Home-Pen", name: "Home-Exit" }), {
    pen: "home-pen",
    name: "home-exit",
  });
  assert.equal(normalizeActiveExitPref({ pen: "bad--pen", name: "exit" }), null);
  assert.equal(normalizeActiveExitPref({ pen: "home-pen", name: "x" }), null);
  assert.equal(normalizeActiveExitPref(null), null);

  // sanitizeNativeSnapshot exits[] validation, provider sanitization, dedupe, and quarantined override.
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "home-pen", apex: "p.hogpen.network", port: 54321, up: true },
      { pen: "quar-pen", apex: "p.hogpen.network", port: 54322, up: true, quarantined: true },
    ],
    exits: [
      {
        pen: "home-pen",
        name: "home-exit",
        service: "home-exit",
        provider: " @alice/home-mini ",
        port: 1080,
        up: true,
      },
      // Duplicate (pen, name) dropped.
      {
        pen: "home-pen",
        name: "home-exit",
        service: "dup-svc",
        port: 1081,
        up: true,
      },
      // BiDi/control chars in provider dropped (entry kept with empty provider).
      {
        pen: "home-pen",
        name: "alpha-exit",
        service: "alpha-exit",
        provider: "@bob/\u202Eevil",
        port: 1082,
        up: true,
      },
      // Over-long provider (>64 chars) dropped.
      {
        pen: "home-pen",
        name: "long-prov",
        service: "long-prov",
        provider: "@" + "a".repeat(64),
        port: 1083,
        up: true,
      },
      // Quarantined pen forces up: false!
      {
        pen: "quar-pen",
        name: "quar-exit",
        service: "quar-exit",
        provider: "@eve/box",
        port: 1084,
        up: true,
      },
      // Invalid port (<1024), invalid slug, non-object dropped.
      { pen: "home-pen", name: "lowport", service: "lowport", port: 1023, up: true },
      { pen: "bad--pen", name: "home-exit", service: "home-exit", port: 1085, up: true },
      { pen: "home-pen", name: "x", service: "home-exit", port: 1086, up: true },
    ],
  });
  assert.deepEqual(snap.exits, [
    { pen: "home-pen", name: "alpha-exit", service: "alpha-exit", provider: "", port: 1082, up: true },
    { pen: "home-pen", name: "home-exit", service: "home-exit", provider: "@alice/home-mini", port: 1080, up: true },
    { pen: "home-pen", name: "long-prov", service: "long-prov", provider: "", port: 1083, up: true },
    { pen: "quar-pen", name: "quar-exit", service: "quar-exit", provider: "@eve/box", port: 1084, up: false },
  ]);

  // resolveActiveExitState checks.
  assert.deepEqual(resolveActiveExitState(snap.exits, null, true), {
    active: false,
    status: "off",
    target: "DIRECT",
    firefoxProxy: { type: "direct" },
    entry: null,
  });
  const activeRes = resolveActiveExitState(snap.exits, { pen: "home-pen", name: "home-exit" }, true);
  assert.equal(activeRes.status, "active");
  assert.equal(activeRes.target, "SOCKS5 127.0.0.1:1080");
  assert.deepEqual(activeRes.firefoxProxy, {
    type: "socks",
    host: "127.0.0.1",
    port: 1080,
    proxyDNS: true,
  });
  // Disconnected fails closed.
  const discRes = resolveActiveExitState(snap.exits, { pen: "home-pen", name: "home-exit" }, false);
  assert.equal(discRes.status, "offline");
  assert.equal(discRes.target, FAIL_CLOSED_PROXY);
  assert.deepEqual(discRes.firefoxProxy, FAIL_CLOSED_FIREFOX);
  // Quarantined pen (up: false) fails closed.
  const quarRes = resolveActiveExitState(snap.exits, { pen: "quar-pen", name: "quar-exit" }, true);
  assert.equal(quarRes.status, "offline");
  assert.equal(quarRes.target, FAIL_CLOSED_PROXY);
  // Removed exit fails closed.
  const goneRes = resolveActiveExitState(snap.exits, { pen: "home-pen", name: "missing" }, true);
  assert.equal(goneRes.status, "offline");
  assert.equal(goneRes.target, FAIL_CLOSED_PROXY);

  // buildPACScript precedence: *.p.hogpen.network > loopback DIRECT > EXIT_TARGET.
  const routes = { "home-pen.p.hogpen.network": "PROXY 127.0.0.1:54321" };
  const exitPac = buildPACScript(routes, "SOCKS5 127.0.0.1:1080");
  assert.ok(!exitPac.includes("; DIRECT"));
  const findExit = evalPAC(exitPac);
  assert.equal(
    findExit("https://app--home-pen.p.hogpen.network/", "app--home-pen.p.hogpen.network"),
    "PROXY 127.0.0.1:54321",
  );
  assert.equal(
    findExit("https://unknown--other.p.hogpen.network/", "unknown--other.p.hogpen.network"),
    FAIL_CLOSED_PROXY,
  );
  assert.equal(findExit("http://localhost:3000/", "localhost"), "DIRECT");
  assert.equal(findExit("http://dev.localhost:3000/", "dev.localhost"), "DIRECT");
  assert.equal(findExit("http://127.0.0.1:8080/", "127.0.0.1"), "DIRECT");
  assert.equal(findExit("http://[::1]:8080/", "[::1]"), "DIRECT");
  assert.equal(findExit("http://[::1]:8080/", "::1"), "DIRECT");
  assert.equal(findExit("https://example.com/", "example.com"), "SOCKS5 127.0.0.1:1080");
  assert.equal(findExit("https://localhost.evil.com/", "localhost.evil.com"), "SOCKS5 127.0.0.1:1080");

  // Invalid exit target injected into buildPACScript MUST fail closed (never DIRECT).
  const badExitPac = buildPACScript(routes, "SOCKS5 127.0.0.1:1080; DIRECT");
  assert.ok(!badExitPac.includes("; DIRECT"));
  const findBad = evalPAC(badExitPac);
  assert.equal(findBad("https://example.com/", "example.com"), FAIL_CLOSED_PROXY);
  assert.equal(findBad("http://localhost:3000/", "localhost"), "DIRECT");
});
