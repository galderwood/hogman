import assert from "node:assert/strict";
import test from "node:test";

import { BADGE_COLORS, HOST_PERMISSION_ORIGINS, NATIVE_HOST, STORAGE_KEYS } from "../src/shared/constants.js";
import {
  applyBadge,
  buildPenHomeHref,
  computeBadge,
  createInitialState,
  createSerializedRunner,
  describePenDetail,
  formatErrorMessage,
  formatExitTrustDisclosure,
  formatSharesOmittedNotice,
  getRenderablePenShareState,
  getRenderablePenShares,
  isPenActiveForLinks,
  linksAllowed,
  sanitizeNativeShares,
} from "../src/shared/state.js";

test("shared constants and initial state defaults", () => {
  assert.equal(NATIVE_HOST, "network.hogman.browser");
  assert.deepEqual([...HOST_PERMISSION_ORIGINS], [
    "*://*.p.hogpen.network/*",
    "*://p.hogpen.network/*",
  ]);
  assert.equal(STORAGE_KEYS.enabledZones, "enabledZones");
  assert.equal("allowDashboard" in STORAGE_KEYS, false);

  const chrome = createInitialState("chrome");
  assert.equal(chrome.browser, "chrome");
  assert.equal(chrome.incognitoAllowed, true);
  assert.equal(chrome.proxyError, "");
  assert.equal("allowDashboard" in chrome, false);
  assert.equal("adminHost" in chrome, false);
  assert.equal("adminPort" in chrome, false);
  assert.deepEqual(chrome.entries, []);

  const firefox = createInitialState("firefox");
  assert.equal(firefox.browser, "firefox");
  assert.equal(firefox.incognitoAllowed, false);
  assert.equal(firefox.proxyError, "");
  assert.equal("adminHost" in firefox, false);
  assert.equal("adminPort" in firefox, false);
});

test("computeBadge and applyBadge prioritize paused and errors/conflicts, with no badge in normal active state", () => {
  assert.deepEqual(
    computeBadge({ paused: true, nativeError: "boom", entries: [{ routeStatus: "active" }] }),
    { text: "OFF", color: BADGE_COLORS.paused },
  );
  for (const field of ["conflict", "nativeError", "proxyError", "missingHostPermission"]) {
    const st = createInitialState("chrome");
    st[field] = field === "missingHostPermission" ? true : "problem";
    assert.deepEqual(computeBadge(st), { text: "!", color: BADGE_COLORS.error }, field);
  }
  assert.deepEqual(
    computeBadge({ entries: [{ routeStatus: "disabled" }, { routeStatus: "offline" }] }),
    { text: "", color: BADGE_COLORS.active },
  );
  assert.deepEqual(
    computeBadge({ entries: [{ routeStatus: "active" }, { routeStatus: "disabled" }, { routeStatus: "active" }] }),
    { text: "", color: BADGE_COLORS.active },
  );

  const calls = [];
  const fakeAction = {
    setBadgeText(arg) { calls.push(["text", arg]); return Promise.reject(new Error("teardown")); },
    setBadgeBackgroundColor(arg) { calls.push(["color", arg]); return Promise.reject(new Error("teardown")); },
  };
  applyBadge(fakeAction, { entries: [{ routeStatus: "active" }] });
  assert.deepEqual(calls, [
    ["text", { text: "" }],
    ["color", { color: BADGE_COLORS.active }],
  ]);
});

test("createSerializedRunner coalesces overlapping calls into one trailing rerun and recovers from errors", async () => {
  let active = 0;
  let maxActive = 0;
  let runs = 0;
  let releaseFirst;
  const firstEntered = new Promise((resolve) => {
    releaseFirst = resolve;
  });
  let unblockFirst;
  const firstGate = new Promise((resolve) => {
    unblockFirst = resolve;
  });

  const errors = [];
  const run = createSerializedRunner(async () => {
    runs++;
    active++;
    maxActive = Math.max(maxActive, active);
    if (runs === 1) {
      releaseFirst();
      await firstGate;
    } else if (runs === 2) {
      active--;
      throw new Error("transient failure");
    }
    active--;
  }, (err) => {
    errors.push(formatErrorMessage(err));
  });

  const p1 = run();
  await firstEntered;
  // Three overlapping triggers while run 1 is in flight coalesce into one rerun (run 2).
  const p2 = run();
  const p3 = run();
  const p4 = run();
  assert.equal(p1, p2);
  assert.equal(p2, p3);
  assert.equal(p3, p4);
  unblockFirst();
  await p1;
  assert.equal(maxActive, 1);
  assert.equal(runs, 2);
  assert.deepEqual(errors, ["transient failure"]);

  // Runner remains healthy for subsequent calls.
  await run();
  assert.equal(runs, 3);

  // Without onError, errors reject AND reset pending/inFlight cleanly.
  let failOnce = true;
  let throwingRuns = 0;
  const throwingRunner = createSerializedRunner(async () => {
    throwingRuns++;
    if (failOnce) {
      failOnce = false;
      throw new Error("boom");
    }
  });
  await assert.rejects(() => throwingRunner(), /boom/);
  await throwingRunner();
  assert.equal(throwingRuns, 2);

  // Synchronous throw from a non-async taskFn must not wedge inFlight.
  let syncCalls = 0;
  const syncErrors = [];
  const syncRunner = createSerializedRunner(() => {
    syncCalls++;
    if (syncCalls === 1) throw new Error("sync boom");
    return Promise.resolve();
  }, (err) => {
    syncErrors.push(formatErrorMessage(err));
  });
  await syncRunner();
  await syncRunner();
  assert.equal(syncCalls, 2);
  assert.deepEqual(syncErrors, ["sync boom"]);
});

test("describePenDetail and formatErrorMessage cover all states", () => {
  assert.equal(describePenDetail({ squatted: true, port: 0, allowedByProfile: true }), "blocked (unverified port listener)");
  assert.equal(
    describePenDetail({ deleted: true, pen: "gone", zone: "gone.p.hogpen.network", port: 0, allowedByProfile: true }),
    "run hogman leave gone",
  );
  assert.equal(
    describePenDetail({ quarantined: true, pen: "quar", zone: "quar.p.hogpen.network", port: 0, allowedByProfile: true }),
    "quarantined (run hogman recover)",
  );
  assert.equal(describePenDetail({ squatted: false, port: 54321, allowedByProfile: false }), "blocked in this profile");
  assert.equal(describePenDetail({ squatted: false, port: 54321, allowedByProfile: true }), "127.0.0.1:54321");
  assert.equal(describePenDetail({ squatted: false, port: 0, allowedByProfile: true }), "unavailable");

  assert.deepEqual(
    computeBadge({
      paused: false,
      conflict: "",
      nativeError: "",
      proxyError: "",
      missingHostPermission: false,
      entries: [{ zone: "gone.p.hogpen.network", routeStatus: "deleted" }],
    }),
    { text: "", color: "#15803d" },
  );

  assert.equal(formatErrorMessage(new Error("oops")), "oops");
  assert.equal(formatErrorMessage("raw string"), "raw string");
  assert.equal(formatErrorMessage(null, "fallback"), "fallback");
  assert.equal(formatErrorMessage("", "fallback"), "fallback");
});

test("sanitizeNativeShares strictly accepts matching V2 https URLs, rejects malicious entries, and never truncates >64", () => {
  const result = sanitizeNativeShares(
    [
      {
        name: "photos",
        display_name: "Family Photos",
        url: "https://photos--myfarm.p.hogpen.network/",
      },
      // Duplicate URL must be deduplicated.
      {
        name: "photos",
        display_name: "Duplicate Photos",
        url: "https://photos--myfarm.p.hogpen.network/",
      },
      // Blank display_name falls back to share name.
      {
        name: "wiki",
        display_name: "   ",
        url: "https://wiki--myfarm.p.hogpen.network/",
      },
      // Malicious / malformed URLs MUST all be dropped:
      { name: "xss", display_name: "JS", url: "javascript:alert(1)" },
      { name: "plain", display_name: "HTTP", url: "http://plain--myfarm.p.hogpen.network/" },
      { name: "evil", display_name: "Off Apex", url: "https://evil--myfarm.evil.com/" },
      { name: "other", display_name: "Wrong Pen", url: "https://other--otherpen.p.hogpen.network/" },
      { name: "multi", display_name: "Multi Label", url: "https://a.multi--myfarm.p.hogpen.network/" },
      { name: "admin", display_name: "Reserved", url: "https://admin--myfarm.p.hogpen.network/" },
      { name: "path", display_name: "Path", url: "https://path--myfarm.p.hogpen.network/foo" },
      { name: "query", display_name: "Query", url: "https://query--myfarm.p.hogpen.network/?a=1/" },
      { name: "port", display_name: "Port", url: "https://port--myfarm.p.hogpen.network:8443/" },
      { name: "auth", display_name: "Userinfo", url: "https://user@auth--myfarm.p.hogpen.network/" },
      { name: "noslash", display_name: "No Slash", url: "https://noslash--myfarm.p.hogpen.network" },
      { name: "mismatch", display_name: "Slug Mismatch", url: "https://other--myfarm.p.hogpen.network/" },
      { name: "threelbl", display_name: "Three Label", url: "https://threelbl--eng--myfarm.p.hogpen.network/" },
      { name: "bidi", display_name: "Safe\u202ESpoof", url: "https://bidi--myfarm.p.hogpen.network/" },
      { name: "ctrl", display_name: "Bad\nName", url: "https://ctrl--myfarm.p.hogpen.network/" },
      { name: "toolong", display_name: "a".repeat(65), url: "https://toolong--myfarm.p.hogpen.network/" },
    ],
    "myfarm",
    "p.hogpen.network",
  );

  assert.deepEqual(result, {
    omitted: false,
    shareCount: 2,
    shares: [
      {
        name: "photos",
        display_name: "Family Photos",
        url: "https://photos--myfarm.p.hogpen.network/",
      },
      {
        name: "wiki",
        display_name: "wiki",
        url: "https://wiki--myfarm.p.hogpen.network/",
      },
    ],
  });

  // Wrong apex on the pen itself yields empty non-omitted result.
  assert.deepEqual(
    sanitizeNativeShares(
      [{ name: "app", display_name: "App", url: "https://app--myfarm.evil.com/" }],
      "myfarm",
      "evil.com",
    ),
    { shares: [], omitted: false, shareCount: 0 },
  );

  // Over-cap (>64) list is wholly omitted instead of truncated to 64.
  const overCap = Array.from({ length: 65 }, (_, i) => ({
    name: `app${String(i).padStart(3, "0")}`,
    display_name: `App ${i}`,
    url: `https://app${String(i).padStart(3, "0")}--myfarm.p.hogpen.network/`,
  }));
  assert.deepEqual(sanitizeNativeShares(overCap, "myfarm", "p.hogpen.network"), {
    shares: [],
    omitted: true,
    shareCount: 65,
  });
});

test("linksAllowed and link helpers fail closed for every inactive routing state and disabled/quarantined pens", () => {
  const validShares = [
    {
      name: "photos",
      display_name: "Family Photos",
      url: "https://photos--myfarm.p.hogpen.network/",
    },
  ];
  const activeEntry = {
    pen: "myfarm",
    apex: "p.hogpen.network",
    zone: "myfarm.p.hogpen.network",
    port: 54321,
    up: true,
    allowedByProfile: true,
    routeStatus: "active",
    squatted: false,
    deleted: false,
    quarantined: false,
    shares: validShares,
  };
  const okChrome = createInitialState("chrome");
  const okFirefox = createInitialState("firefox");

  assert.equal(linksAllowed(null), false);
  assert.equal(linksAllowed(undefined), false);
  assert.equal(linksAllowed(okChrome), true);
  assert.equal(linksAllowed(okFirefox), true);

  // Missing state argument fails closed.
  assert.equal(isPenActiveForLinks(activeEntry), false);
  assert.deepEqual(getRenderablePenShares(activeEntry), []);

  assert.equal(isPenActiveForLinks(activeEntry, okChrome), true);
  assert.deepEqual(getRenderablePenShares(activeEntry, okChrome), validShares);

  // Every single blocking state individually MUST return false from linksAllowed and block all links.
  const blockingStates = [
    ["paused", { ...okChrome, paused: true }],
    ["nativeError", { ...okChrome, nativeError: "native host disconnected" }],
    ["proxyError", { ...okChrome, proxyError: "proxy write rejected" }],
    ["conflict:other_extension", { ...okChrome, conflict: "other_extension", conflictDetail: "Other VPN" }],
    ["conflict:policy", { ...okChrome, conflict: "policy", conflictDetail: "Org policy" }],
    ["conflict:os_proxy", { ...okChrome, conflict: "os_proxy", conflictDetail: "Corporate PAC" }],
    ["missingHostPermission", { ...okFirefox, missingHostPermission: true }],
  ];
  for (const [label, st] of blockingStates) {
    assert.equal(linksAllowed(st), false, `linksAllowed must be false for ${label}`);
    assert.equal(isPenActiveForLinks(activeEntry, st), false, `isPenActiveForLinks must be false for ${label}`);
    assert.deepEqual(getRenderablePenShares(activeEntry, st), [], `getRenderablePenShares must be [] for ${label}`);
    assert.deepEqual(
      getRenderablePenShareState(activeEntry, st),
      { shares: [], sharesOmitted: false, shareCount: 0 },
      `getRenderablePenShareState must fail closed for ${label}`,
    );
  }

  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, allowedByProfile: false, routeStatus: "disabled" }, okChrome),
    [],
  );
  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, up: false, port: 0, routeStatus: "down" }, okChrome),
    [],
  );
  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, up: false, routeStatus: "offline" }, okChrome),
    [],
  );
  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, quarantined: true, routeStatus: "quarantined" }, okChrome),
    [],
  );
  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, deleted: true, routeStatus: "deleted" }, okChrome),
    [],
  );
  assert.deepEqual(
    getRenderablePenShares({ ...activeEntry, squatted: true, routeStatus: "squatted" }, okChrome),
    [],
  );

  assert.equal(isPenActiveForLinks({ ...activeEntry, allowedByProfile: false }, okChrome), false);
  assert.equal(isPenActiveForLinks({ ...activeEntry, apex: "evil.example" }, okChrome), false);

  // D-56 omitted share state & notice formatting.
  assert.deepEqual(
    getRenderablePenShareState(
      { ...activeEntry, shares: [], sharesOmitted: true, shareCount: 72 },
      okChrome,
    ),
    { shares: [], sharesOmitted: true, shareCount: 72 },
  );
  assert.deepEqual(
    getRenderablePenShareState(
      { ...activeEntry, shares: [], shares_omitted: true, share_count: 88 },
      okChrome,
    ),
    { shares: [], sharesOmitted: true, shareCount: 88 },
  );
  assert.equal(
    formatSharesOmittedNotice(72),
    "Too many shares to list (72); run hogman share list.",
  );
  assert.equal(
    formatSharesOmittedNotice(0),
    "Too many shares to list; run hogman share list.",
  );

  assert.equal(buildPenHomeHref("myfarm"), "home.html#pen=myfarm");
  assert.equal(buildPenHomeHref("42farm"), "home.html#pen=42farm");
  assert.equal(buildPenHomeHref("../evil"), "home.html");
  assert.equal(buildPenHomeHref("bad--slug"), "home.html");
  assert.equal(buildPenHomeHref(""), "home.html");
});

test("Browser Exit initial state, badge precedence (EXIT / amber !), and trust disclosure copy", () => {
  const st = createInitialState("chrome");
  assert.deepEqual(st.exits, []);
  assert.equal(st.activeExit, null);
  assert.equal(st.activeExitStatus, "off");
  assert.equal(st.activeExitEntry, null);
  assert.equal(st.webrtcProtected, false);
  assert.equal(st.missingExitHostPermission, false);
  assert.equal(STORAGE_KEYS.activeExit, "activeExit");

  assert.deepEqual(
    computeBadge({ ...st, activeExitStatus: "active" }),
    { text: "EXIT", color: BADGE_COLORS.exit },
  );
  // Active exit remains visible even when pen domains are paused.
  assert.deepEqual(
    computeBadge({ ...st, paused: true, activeExitStatus: "active" }),
    { text: "EXIT", color: BADGE_COLORS.exit },
  );
  // Offline exit kill-switch takes highest priority with amber !.
  assert.deepEqual(
    computeBadge({ ...st, paused: true, activeExitStatus: "offline" }),
    { text: "!", color: BADGE_COLORS.exitOffline },
  );
  // Unenforceable exit (other extension / policy) renders red error ! even if paused.
  assert.deepEqual(
    computeBadge({ ...st, paused: true, activeExitStatus: "unenforceable" }),
    { text: "!", color: BADGE_COLORS.error },
  );
  assert.deepEqual(
    computeBadge({ ...st, missingExitHostPermission: true }),
    { text: "!", color: BADGE_COLORS.error },
  );

  assert.equal(
    formatExitTrustDisclosure({ pen: "home-pen", name: "home-exit", service: "home-exit", provider: "@alice/home-mini" }),
    "@alice/home-mini can see which sites you visit (not HTTPS page contents).",
  );
  assert.equal(
    formatExitTrustDisclosure({ pen: "home-pen", name: "home-exit", service: "home-exit", provider: "" }),
    "The device running home-pen/home-exit can see which sites you visit (not HTTPS page contents).",
  );
  assert.equal(
    formatExitTrustDisclosure(null, { pen: "home-pen", name: "home-exit" }),
    "The device running home-pen/home-exit can see which sites you visit (not HTTPS page contents).",
  );
});
