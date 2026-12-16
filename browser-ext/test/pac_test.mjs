import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import {
  ADMIN_HOST_RE,
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  buildPACScript,
  buildV2PACScript,
  computeEffectiveRoutes,
  isDashboardAllowedInProfile,
  isHostedZone,
  isKnownPenHost,
  isValidAdminHost,
  isValidHogmanPort,
  isValidV2EphemeralPort,
  isValidV2PenSlug,
  isValidV2ShareLabel,
  matchV2FlattenedHost,
  resolveFirefoxProxy,
  sanitizeNativeSnapshot,
  shouldWarnMultiPenPrePsl,
  willExceedSinglePenPrePsl,
} from "../src/shared/pac.js";

function evalPAC(script) {
  const ctx = {
    dnsDomainIs(host, domain) {
      return host.endsWith(domain);
    },
  };
  vm.createContext(ctx);
  vm.runInContext(script, ctx);
  return ctx.FindProxyForURL;
}

test("sanitizeNativeSnapshot enforces hosted zones, integer port bounds, and squatted blocking", () => {
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "1",
    os_proxy_conflict: true,
    os_proxy_kind: "http,pac",
    pens: [
      { zone: "farm2.pens.hogman.network.", port: 25148, up: true, hosted: true },
      { zone: "squat.pens.hogman.network", port: 25149, up: true, squatted: true },
      { zone: "lowport.pens.hogman.network", port: 16999, up: true },
      { zone: "highport.pens.hogman.network", port: 27000, up: true },
      { zone: "strport.pens.hogman.network", port: "20000", up: true },
      { zone: "floatport.pens.hogman.network", port: 20000.5, up: true },
      { zone: "custom.example.org", port: 18000, up: true },
      { zone: "evil.com;alert(1)", port: 18001, up: true },
    ],
  });

  assert.equal(snap.osProxyConflict, true);
  assert.equal(snap.osProxyKind, "http,pac");

  // Over-long metadata fields are rejected as empty instead of silently truncated.
  const overlong = sanitizeNativeSnapshot({
    ok: true,
    version: "1",
    os_proxy_kind: "k".repeat(65),
    vpn_interface: "v".repeat(33),
    pens: [],
  });
  assert.equal(overlong.osProxyKind, "");
  assert.equal(overlong.vpnInterface, "");

  const exact = sanitizeNativeSnapshot({
    ok: true,
    version: "1",
    os_proxy_kind: "k".repeat(64),
    vpn_interface: "v".repeat(32),
    pens: [],
  });
  assert.equal(exact.osProxyKind, "k".repeat(64));
  assert.equal(exact.vpnInterface, "v".repeat(32));

  const byZone = Object.fromEntries(snap.pens.map((p) => [p.zone, p]));
  assert.equal(Object.keys(byZone).length, 6);
  assert.equal(byZone["farm2.pens.hogman.network"].port, 25148);
  assert.equal(byZone["farm2.pens.hogman.network"].up, true);
  assert.equal(byZone["squat.pens.hogman.network"].port, 0);
  assert.equal(byZone["squat.pens.hogman.network"].up, false);
  assert.equal(byZone["lowport.pens.hogman.network"].port, 0);
  assert.equal(byZone["highport.pens.hogman.network"].port, 0);
  assert.equal(byZone["strport.pens.hogman.network"].port, 0);
  assert.equal(byZone["floatport.pens.hogman.network"].port, 0);
  assert.equal(byZone["custom.example.org"], undefined);
  assert.equal(byZone["evil.com;alert(1)"], undefined);

  assert.equal(isValidHogmanPort(17000), true);
  assert.equal(isValidHogmanPort(26999), true);
  assert.equal(isValidHogmanPort(16999), false);
  assert.equal(isValidHogmanPort(27000), false);
  assert.equal(isValidHogmanPort("20000"), false);
  assert.equal(isValidHogmanPort(0), false);
});

test("computeEffectiveRoutes is allowlist-by-default per profile", () => {
  const pens = [
    { zone: "farm2.pens.hogman.network", port: 25148, up: true, squatted: false },
    { zone: "work.pens.hogman.network", port: 25149, up: true, squatted: false },
    { zone: "squat.pens.hogman.network", port: 0, up: false, squatted: true },
  ];

  // Empty prefs (fresh profile): every pen fails closed until explicitly enabled.
  const fresh = computeEffectiveRoutes(pens, {});
  assert.equal(fresh.routes["farm2.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(fresh.routes["work.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(fresh.routes["squat.pens.hogman.network"], FAIL_CLOSED_PROXY);

  // Enabling only farm2 routes farm2 and leaves work + squat fail-closed.
  const enabledOne = computeEffectiveRoutes(pens, {
    enabledZones: {
      "farm2.pens.hogman.network": true,
      "squat.pens.hogman.network": true, // squatted must still fail closed!
    },
  });
  assert.equal(enabledOne.routes["farm2.pens.hogman.network"], "PROXY 127.0.0.1:25148");
  assert.equal(enabledOne.routes["work.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(enabledOne.routes["squat.pens.hogman.network"], FAIL_CLOSED_PROXY);
});

test("buildPACScript is fail-closed for empty/paused/no-host, apex, trailing dots, and drops unsafe keys", () => {
  // Baseline PAC with empty routes (no host / zero pens / paused).
  const baselineScript = buildPACScript({});
  assert.ok(!baselineScript.includes("dnsResolve"), "PAC must never call dnsResolve");
  assert.ok(!baselineScript.includes("; DIRECT"), "PAC must never append ; DIRECT");
  const findBaseline = evalPAC(baselineScript);
  assert.equal(findBaseline("https://pens.hogman.network/", "pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://pens.hogman.network./", "pens.hogman.network."), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://home.farm2.pens.hogman.network/", "home.farm2.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findBaseline("https://example.com/", "example.com"), "DIRECT");

  // Mixed routes including unsafe keys and invalid targets that must be dropped.
  const script = buildPACScript({
    "farm2.pens.hogman.network": "PROXY 127.0.0.1:25148",
    "work.pens.hogman.network": FAIL_CLOSED_PROXY,
    "custom.example.org": "PROXY 127.0.0.1:25150",
    "badtarget.pens.hogman.network": "PROXY 127.0.0.1:25151; DIRECT",
    "badport.pens.hogman.network": "PROXY 127.0.0.1:16999",
    "evil\";return \"DIRECT": "PROXY 127.0.0.1:25152",
  });
  assert.ok(!script.includes("custom.example.org"), "non-hosted zone must be dropped");
  assert.ok(!script.includes("; DIRECT"), "unsafe ; DIRECT target must be dropped");
  assert.ok(!script.includes("16999"), "out-of-range port target must be dropped");
  assert.ok(!script.includes("evil"), "unsafe key must be dropped");

  const findProxy = evalPAC(script);
  assert.equal(findProxy("https://home.farm2.pens.hogman.network/", "home.farm2.pens.hogman.network"), "PROXY 127.0.0.1:25148");
  assert.equal(findProxy("https://home.farm2.pens.hogman.network./", "HOME.FARM2.PENS.HOGMAN.NETWORK."), "PROXY 127.0.0.1:25148");
  assert.equal(findProxy("https://home.work.pens.hogman.network/", "home.work.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home.badtarget.pens.hogman.network/", "home.badtarget.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home.unknown.pens.hogman.network/", "home.unknown.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://pens.hogman.network/", "pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://custom.example.org/", "custom.example.org"), "DIRECT");
  assert.equal(findProxy("https://example.com/", "example.com"), "DIRECT");
});

test("resolveFirefoxProxy and isKnownPenHost handle active, disabled, apex, unknown, and trailing dots", () => {
  const routes = {
    "farm2.pens.hogman.network": "PROXY 127.0.0.1:25148",
    "work.pens.hogman.network": FAIL_CLOSED_PROXY,
    "custom.example.org": "PROXY 127.0.0.1:25150", // must be ignored (not hosted)
  };
  assert.deepEqual(
    resolveFirefoxProxy("photos.farm2.pens.hogman.network.", routes),
    { type: "http", host: "127.0.0.1", port: 25148 },
  );
  assert.deepEqual(resolveFirefoxProxy("home.work.pens.hogman.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("home.other.pens.hogman.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("pens.hogman.network", routes), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy("pens.hogman.network.", routes), FAIL_CLOSED_FIREFOX);
  assert.equal(resolveFirefoxProxy("custom.example.org", routes), undefined);
  assert.equal(resolveFirefoxProxy("example.com", routes), undefined);

  assert.equal(isKnownPenHost("home.work.pens.hogman.network", routes), true);
  assert.equal(isKnownPenHost("home.other.pens.hogman.network", routes), false);
  assert.equal(isKnownPenHost("custom.example.org", routes), false);
});

test("deleted pens always fail closed with port 0, up false, and routeStatus deleted", () => {
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "1",
    pens: [
      { zone: "gone.pens.hogman.network", port: 18123, up: true, deleted: true, state: "deleted" },
      { zone: "gone2.pens.hogman.network", port: 18124, up: true, state: "deleted" },
      { zone: "live.pens.hogman.network", port: 18125, up: true },
    ],
  });
  const byZone = Object.fromEntries(snap.pens.map((p) => [p.zone, p]));
  assert.equal(byZone["gone.pens.hogman.network"].deleted, true);
  assert.equal(byZone["gone.pens.hogman.network"].port, 0);
  assert.equal(byZone["gone.pens.hogman.network"].up, false);
  assert.equal(byZone["gone2.pens.hogman.network"].deleted, true);
  assert.equal(byZone["gone2.pens.hogman.network"].port, 0);
  assert.equal(byZone["live.pens.hogman.network"].deleted, false);

  const { routes, entries } = computeEffectiveRoutes(snap.pens, {
    enabledZones: {
      "gone.pens.hogman.network": true,
      "gone2.pens.hogman.network": true,
      "live.pens.hogman.network": true,
    },
  });
  const entryByZone = Object.fromEntries(entries.map((e) => [e.zone, e]));
  assert.equal(entryByZone["gone.pens.hogman.network"].routeStatus, "deleted");
  assert.equal(routes["gone.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(entryByZone["gone2.pens.hogman.network"].routeStatus, "deleted");
  assert.equal(routes["gone2.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(entryByZone["live.pens.hogman.network"].routeStatus, "active");
  assert.equal(routes["live.pens.hogman.network"], "PROXY 127.0.0.1:18125");

  assert.deepEqual(resolveFirefoxProxy("home.gone.pens.hogman.network", routes), FAIL_CLOSED_FIREFOX);
  const pac = buildPACScript(routes);
  assert.ok(!pac.includes("127.0.0.1:18123"));
  assert.ok(pac.includes("127.0.0.1:18125"));
});

test("admin host validation, snapshot sanitization, and fail-closed PAC/Firefox routing", () => {
  const validAdmin = "admin-k7m3x5p2q4w6.pens.hogman.network";
  const otherAdmin = "admin-a2b3c4d5e6f7.pens.hogman.network";

  assert.equal(ADMIN_HOST_RE.test(validAdmin), true);
  assert.equal(isValidAdminHost(validAdmin), true);
  assert.equal(isHostedZone(validAdmin), false, "admin-* hosts must not be accepted as pen zones");

  for (const bad of [
    "",
    "admin-k7m3x9p2q4w8.pens.hogman.network", // 8/9 outside RFC 4648 base32 [a-z2-7]
    "admin-0123456789ab.pens.hogman.network", // 0/1 outside base32
    "admin-k7m3x5p2q4w.pens.hogman.network", // 11 chars
    "admin-k7m3x5p2q4w6a.pens.hogman.network", // 13 chars
    "sub.admin-k7m3x5p2q4w6.pens.hogman.network",
    "admin-k7m3x5p2q4w6.other.example.com",
    "ADMIN-k7m3x5p2q4w6.pens.hogman.network",
  ]) {
    assert.equal(isValidAdminHost(bad), false, `expected rejection for ${bad}`);
  }

  // Valid admin_host + valid admin_port in snapshot; admin-* in pens[] must be ignored.
  const snapValid = sanitizeNativeSnapshot({
    ok: true,
    version: "1",
    admin_host: "ADMIN-K7M3X5P2Q4W6.PENS.HOGMAN.NETWORK.",
    admin_port: 19234,
    pens: [
      { zone: validAdmin, port: 19234, up: true },
      { zone: "farm2.pens.hogman.network", port: 19234, up: true },
    ],
  });
  assert.equal(snapValid.adminHost, validAdmin);
  assert.equal(snapValid.adminPort, 19234);
  assert.deepEqual(snapValid.pens.map((p) => p.zone), ["farm2.pens.hogman.network"]);

  // Out-of-range admin_port clears port to 0 while keeping valid adminHost.
  const snapBadPort = sanitizeNativeSnapshot({
    ok: true,
    admin_host: validAdmin,
    admin_port: 8080,
    pens: [],
  });
  assert.equal(snapBadPort.adminHost, validAdmin);
  assert.equal(snapBadPort.adminPort, 0);

  // Invalid admin_host clears both adminHost and adminPort.
  const snapBadHost = sanitizeNativeSnapshot({
    ok: true,
    admin_host: "evil.pens.hogman.network",
    admin_port: 19234,
    pens: [],
  });
  assert.equal(snapBadHost.adminHost, "");
  assert.equal(snapBadHost.adminPort, 0);

  // Chrome PAC with valid adminRoute routes exact host (case-insensitive / trailing dot)
  // and fails closed on subdomains, other admin-* hosts, and when paused (null adminRoute).
  const routes = { "farm2.pens.hogman.network": "PROXY 127.0.0.1:25148" };
  const findActive = evalPAC(buildPACScript(routes, { host: validAdmin, port: 19234 }));
  assert.equal(findActive(`https://${validAdmin}/`, validAdmin), "PROXY 127.0.0.1:19234");
  assert.equal(findActive(`https://${validAdmin}/`, `${validAdmin.toUpperCase()}.`), "PROXY 127.0.0.1:19234");
  assert.equal(findActive(`https://sub.${validAdmin}/`, `sub.${validAdmin}`), FAIL_CLOSED_PROXY);
  assert.equal(findActive(`https://${otherAdmin}/`, otherAdmin), FAIL_CLOSED_PROXY);
  assert.equal(findActive("https://example.com/", "example.com"), "DIRECT");

  const findPaused = evalPAC(buildPACScript({}, null));
  assert.equal(findPaused(`https://${validAdmin}/`, validAdmin), FAIL_CLOSED_PROXY);

  // Invalid adminRoute passed directly to buildPACScript is safely ignored (fail closed).
  const findInjected = evalPAC(buildPACScript({}, { host: 'evil";return "DIRECT', port: 19234 }));
  assert.equal(findInjected(`https://${validAdmin}/`, validAdmin), FAIL_CLOSED_PROXY);
  assert.equal(findInjected("https://example.com/", "example.com"), "DIRECT");

  // Firefox resolver mirrors exact-host match + fail-closed behavior.
  const ffAdmin = { host: validAdmin, port: 19234 };
  assert.deepEqual(resolveFirefoxProxy(validAdmin, routes, ffAdmin), { type: "http", host: "127.0.0.1", port: 19234 });
  assert.deepEqual(resolveFirefoxProxy(`${validAdmin.toUpperCase()}.`, routes, ffAdmin), { type: "http", host: "127.0.0.1", port: 19234 });
  assert.deepEqual(resolveFirefoxProxy(`sub.${validAdmin}`, routes, ffAdmin), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy(otherAdmin, routes, ffAdmin), FAIL_CLOSED_FIREFOX);
  assert.deepEqual(resolveFirefoxProxy(validAdmin, {}, null), FAIL_CLOSED_FIREFOX);
  assert.equal(resolveFirefoxProxy("example.com", routes, ffAdmin), undefined);
});

test("isDashboardAllowedInProfile fails closed for zero-pen profiles unless explicitly opted in", () => {
  assert.equal(isDashboardAllowedInProfile([], {}), false);
  assert.equal(
    isDashboardAllowedInProfile([{ zone: "a.pens.hogman.network", allowedByProfile: false }], {}),
    false,
  );
  assert.equal(
    isDashboardAllowedInProfile([{ zone: "a.pens.hogman.network", allowedByProfile: true, squatted: true }], {}),
    false,
  );
  assert.equal(
    isDashboardAllowedInProfile([{ zone: "a.pens.hogman.network", allowedByProfile: true, deleted: true }], {}),
    false,
  );
  assert.equal(
    isDashboardAllowedInProfile([{ zone: "a.pens.hogman.network", allowedByProfile: true }], {}),
    true,
  );
  assert.equal(isDashboardAllowedInProfile([], { allowDashboard: true }), true);
});

test("V2 flattened single-label grammar, ephemeral ports, exact suffix routing, and multi-label rejection", () => {
  // Slug & label grammar validation (3..=20 share, 1..=19 subpen, 3..=20 pen, no `--` inside slugs, reserved blocked).
  assert.equal(isValidV2PenSlug("bar"), true);
  assert.equal(isValidV2PenSlug("my-farm-1"), true);
  assert.equal(isValidV2PenSlug("ab"), false); // < 3
  assert.equal(isValidV2PenSlug("a--b"), false); // `--` inside slug

  assert.equal(isValidV2ShareLabel("app--bar"), true);
  assert.equal(isValidV2ShareLabel("app--dev--bar"), true);
  assert.equal(isValidV2ShareLabel("a.b--bar"), false); // multi-label forbidden
  assert.equal(isValidV2ShareLabel("admin--bar"), false); // reserved share slug
  assert.equal(isValidV2ShareLabel("home--bar"), false); // reserved share slug
  assert.equal(isValidV2ShareLabel("ns1--bar"), false); // reserved ns*
  assert.equal(isValidV2ShareLabel("ab--bar"), false); // share < 3 (prevents R-LDH)

  assert.equal(matchV2FlattenedHost("app--bar.pens.hogman.network", "bar"), true);
  assert.equal(matchV2FlattenedHost("APP--DEV--BAR.PENS.HOGMAN.NETWORK.", "bar"), true);
  assert.equal(matchV2FlattenedHost("app--foobar.pens.hogman.network", "bar"), false);
  assert.equal(matchV2FlattenedHost("a.b--bar.pens.hogman.network", "bar"), false);
  assert.equal(matchV2FlattenedHost("sub.app--bar.pens.hogman.network", "bar"), false);

  assert.equal(isValidV2EphemeralPort(54321), true);
  assert.equal(isValidV2EphemeralPort(1024), true);
  assert.equal(isValidV2EphemeralPort(1023), false);

  // V2 native snapshot shape `{ version: "2", pens: [{ pen, apex, port, up }] }` with ephemeral port > 26999.
  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    psl_listed: false,
    pens: [
      { pen: "bar", apex: "pens.hogman.network", port: 54321, up: true },
      { pen: "quar", apex: "pens.hogman.network", port: 54322, up: true, quarantined: true },
      { pen: "wrongapex", apex: "other.example", port: 54323, up: true },
    ],
  });
  assert.equal(snap.v2, true);
  assert.equal(snap.pslListed, false);
  assert.equal(snap.pens.length, 2);
  const byPen = Object.fromEntries(snap.pens.map((p) => [p.pen, p]));
  assert.equal(byPen.bar.port, 54321);
  assert.equal(byPen.bar.up, true);
  assert.equal(byPen.quar.port, 0);
  assert.equal(byPen.quar.quarantined, true);

  const { routes, entries } = computeEffectiveRoutes(snap.pens, {
    enabledZones: {
      "bar.pens.hogman.network": true,
      "quar.pens.hogman.network": true,
    },
  });
  assert.equal(routes["bar.pens.hogman.network"], "PROXY 127.0.0.1:54321");
  assert.equal(routes["quar.pens.hogman.network"], FAIL_CLOSED_PROXY);
  assert.equal(entries.find((e) => e.pen === "quar").routeStatus, "quarantined");

  // Strict V2-only PAC script: routes `--bar.<apex>` single-label only, rejects `app--foobar` & `a.b--bar`.
  const v2Pac = buildV2PACScript(routes);
  assert.ok(!v2Pac.includes("dnsResolve"));
  assert.ok(!v2Pac.includes("; DIRECT"));
  const findV2 = evalPAC(v2Pac);
  assert.equal(findV2("https://app--bar.pens.hogman.network/", "app--bar.pens.hogman.network"), "PROXY 127.0.0.1:54321");
  assert.equal(findV2("https://app--dev--bar.pens.hogman.network/", "app--dev--bar.pens.hogman.network"), "PROXY 127.0.0.1:54321");
  assert.equal(findV2("https://app--foobar.pens.hogman.network/", "app--foobar.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findV2("https://a.b--bar.pens.hogman.network/", "a.b--bar.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findV2("https://home.bar.pens.hogman.network/", "home.bar.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findV2("https://example.com/", "example.com"), "DIRECT");

  // Firefox resolver with v2EphemeralPorts + v2Only mirrors identical behavior.
  const ffOpts = { v2EphemeralPorts: true, v2Only: true };
  assert.deepEqual(
    resolveFirefoxProxy("app--bar.pens.hogman.network", routes, null, ffOpts),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    resolveFirefoxProxy("app--dev--bar.pens.hogman.network", routes, null, ffOpts),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    resolveFirefoxProxy("app--foobar.pens.hogman.network", routes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    resolveFirefoxProxy("a.b--bar.pens.hogman.network", routes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.equal(resolveFirefoxProxy("example.com", routes, null, ffOpts), undefined);
  assert.equal(isKnownPenHost("app--bar.pens.hogman.network", routes), true);
  assert.equal(isKnownPenHost("app--foobar.pens.hogman.network", routes), false);
});

test("pre-PSL >1-pen warning triggers when >1 pen enabled in one profile and clears once PSL listed", () => {
  const onePen = [
    { zone: "alpha.pens.hogman.network", allowedByProfile: true },
    { zone: "beta.pens.hogman.network", allowedByProfile: false },
  ];
  assert.equal(shouldWarnMultiPenPrePsl(onePen, { pslListed: false }), false);
  assert.equal(willExceedSinglePenPrePsl(onePen, "beta.pens.hogman.network", { pslListed: false }), true);
  assert.equal(willExceedSinglePenPrePsl(onePen, "alpha.pens.hogman.network", { pslListed: false }), false);

  const twoPens = [
    { zone: "alpha.pens.hogman.network", allowedByProfile: true },
    { zone: "beta.pens.hogman.network", allowedByProfile: true },
  ];
  assert.equal(shouldWarnMultiPenPrePsl(twoPens, { pslListed: false }), true);
  assert.equal(shouldWarnMultiPenPrePsl(twoPens, { pslListed: true }), false);
  assert.equal(willExceedSinglePenPrePsl(onePen, "beta.pens.hogman.network", { pslListed: true }), false);
});

test("V2 accepts digit-leading pen slug 42farm, enforces v2Only fail-closed on multi-label, and rejects reserved slugs", () => {
  assert.equal(isValidV2PenSlug("42farm"), true);
  assert.equal(matchV2FlattenedHost("app--42farm.pens.hogman.network", "42farm"), true);
  assert.equal(matchV2FlattenedHost("app--dev--42farm.pens.hogman.network", "42farm"), true);

  const snap = sanitizeNativeSnapshot({
    ok: true,
    version: "2",
    pens: [
      { pen: "42farm", apex: "pens.hogman.network", port: 54321, up: true },
      { pen: "admin", apex: "pens.hogman.network", port: 54322, up: true },
      { pen: "home", apex: "pens.hogman.network", port: 54323, up: true },
      { pen: "admin-k7m3x5p2q4w6", apex: "pens.hogman.network", port: 54324, up: true },
    ],
  });
  assert.equal(snap.v2, true);
  assert.deepEqual(snap.pens.map((p) => p.pen), ["42farm"]);

  const { routes } = computeEffectiveRoutes(snap.pens, {
    enabledZones: { "42farm.pens.hogman.network": true },
  });
  assert.equal(routes["42farm.pens.hogman.network"], "PROXY 127.0.0.1:54321");

  // Also inject reserved zones directly into routes to verify buildPACScript & resolveFirefoxProxy drop them.
  const injectedRoutes = {
    ...routes,
    "admin.pens.hogman.network": "PROXY 127.0.0.1:54322",
    "home.pens.hogman.network": "PROXY 127.0.0.1:54323",
    "admin-k7m3x5p2q4w6.pens.hogman.network": "PROXY 127.0.0.1:54324",
  };

  const pacSrc = buildPACScript(injectedRoutes, null, { v2EphemeralPorts: true, v2Only: true });
  const findProxy = evalPAC(pacSrc);
  assert.equal(findProxy("https://app--42farm.pens.hogman.network/", "app--42farm.pens.hogman.network"), "PROXY 127.0.0.1:54321");
  assert.equal(findProxy("https://app--dev--42farm.pens.hogman.network/", "app--dev--42farm.pens.hogman.network"), "PROXY 127.0.0.1:54321");
  // Reserved share slugs MUST fail closed even on valid V2 pen `42farm`.
  assert.equal(findProxy("https://admin--42farm.pens.hogman.network/", "admin--42farm.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://home--42farm.pens.hogman.network/", "home--42farm.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://ns1--42farm.pens.hogman.network/", "ns1--42farm.pens.hogman.network"), FAIL_CLOSED_PROXY);
  // Reserved pen zones MUST be dropped.
  assert.equal(findProxy("https://app--admin.pens.hogman.network/", "app--admin.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://app--home.pens.hogman.network/", "app--home.pens.hogman.network"), FAIL_CLOSED_PROXY);
  // V1 multi-label routes MUST fail closed in v2Only mode.
  assert.equal(findProxy("https://home.42farm.pens.hogman.network/", "home.42farm.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://a.b--42farm.pens.hogman.network/", "a.b--42farm.pens.hogman.network"), FAIL_CLOSED_PROXY);
  assert.equal(findProxy("https://example.com/", "example.com"), "DIRECT");

  const ffOpts = { v2EphemeralPorts: true, v2Only: true };
  assert.deepEqual(
    resolveFirefoxProxy("app--42farm.pens.hogman.network", injectedRoutes, null, ffOpts),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    resolveFirefoxProxy("app--dev--42farm.pens.hogman.network", injectedRoutes, null, ffOpts),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    resolveFirefoxProxy("admin--42farm.pens.hogman.network", injectedRoutes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    resolveFirefoxProxy("home--42farm.pens.hogman.network", injectedRoutes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    resolveFirefoxProxy("home.42farm.pens.hogman.network", injectedRoutes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    resolveFirefoxProxy("app--admin.pens.hogman.network", injectedRoutes, null, ffOpts),
    FAIL_CLOSED_FIREFOX,
  );
  assert.equal(isKnownPenHost("app--42farm.pens.hogman.network", routes, ffOpts), true);
  assert.equal(isKnownPenHost("home.42farm.pens.hogman.network", routes, ffOpts), false);
});
