import assert from "node:assert/strict";
import test from "node:test";

import { BADGE_COLORS, OPTIONAL_ALL_URLS_ORIGIN, STORAGE_KEYS } from "../src/shared/constants.js";
import { FAIL_CLOSED_FIREFOX } from "../src/shared/pac.js";
import {
  createFakeAction,
  createFakeStorage,
  loadBackgroundModule,
  registerSharedReconciliationTests,
  v2Snapshot,
} from "./background_common_test.mjs";

function makeFakeBrowser({
  initialStorage = {},
  sendNativeMessage,
  hostPermission = true,
  allUrlsPermission = true,
  privacyPermission = false,
  incognitoAllowed = true,
  emitStorageChanged = false,
} = {}) {
  const { storage, storageSetCalls, storageApi } = createFakeStorage({
    initialStorage,
    emitStorageChanged,
  });
  const { badge, actionApi } = createFakeAction();
  const sentMessages = [];
  const proxyRequestRegistrations = [];
  let nativeCalls = 0;
  let hasAllUrls = allUrlsPermission;
  let hasPrivacy = privacyPermission;
  let webrtcLoc = "controllable_by_this_extension";
  let webrtcSetCalls = 0;
  let webrtcClearCalls = 0;

  const browserApi = {
    runtime: {
      async sendNativeMessage(host, payload) {
        nativeCalls++;
        return sendNativeMessage(host, payload, nativeCalls);
      },
      async sendMessage(msg) {
        sentMessages.push(msg);
      },
      onMessage: { addListener() {} },
    },
    storage: storageApi,
    permissions: {
      async contains(query) {
        if (query?.permissions?.includes("privacy")) {
          return hasPrivacy;
        }
        if (query?.origins?.includes(OPTIONAL_ALL_URLS_ORIGIN)) {
          return hasAllUrls;
        }
        return hostPermission;
      },
      onAdded: { addListener() {} },
      onRemoved: { addListener() {} },
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          async get() {
            return { levelOfControl: webrtcLoc };
          },
          async set(cfg) {
            assert.equal(cfg.value, "disable_non_proxied_udp");
            webrtcSetCalls++;
            webrtcLoc = "controlled_by_this_extension";
          },
          async clear() {
            webrtcClearCalls++;
            webrtcLoc = "controllable_by_this_extension";
          },
        },
      },
    },
    extension: {
      async isAllowedIncognitoAccess() {
        return incognitoAllowed;
      },
    },
    proxy: {
      onRequest: {
        addListener(fn, filter) {
          proxyRequestRegistrations.push({ fn, filter });
        },
      },
    },
    action: actionApi,
  };

  return {
    browserApi,
    storage,
    storageSetCalls,
    sentMessages,
    badge,
    proxyRequestRegistrations,
    setAllUrlsPermission(v) {
      hasAllUrls = v;
    },
    setPrivacyPermission(v) {
      hasPrivacy = v;
    },
    getWebRtcSetCalls: () => webrtcSetCalls,
    getWebRtcClearCalls: () => webrtcClearCalls,
    getNativeCalls: () => nativeCalls,
  };
}

registerSharedReconciliationTests("Firefox", {
  async create(t, opts = {}) {
    const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
    let currentSnapshot = v2Snapshot([]);
    const fake = makeFakeBrowser({
      ...opts,
      sendNativeMessage: async () => currentSnapshot,
    });
    const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
    return {
      fake,
      ctrl,
      state: ctrl.state,
      storage: fake.storage,
      storageLocal: fake.browserApi.storage.local,
      storageSetCalls: fake.storageSetCalls,
      setSnapshot(snap) {
        currentSnapshot = snap;
      },
    };
  },
  async deliver(h, snapshot) {
    h.setSnapshot(snapshot);
    await h.ctrl.refreshSnapshot(true);
  },
  async assertRoutesTo(h, url, port) {
    assert.deepEqual(await h.ctrl.handleProxyRequest({ url }), {
      type: "http",
      host: "127.0.0.1",
      port,
    });
  },
  async assertBlocked(h, url) {
    assert.deepEqual(await h.ctrl.handleProxyRequest({ url }), FAIL_CLOSED_FIREFOX);
  },
  sendSetZoneEnabled(h, zone, enabled) {
    return h.ctrl.handleMessage({ type: "setZoneEnabled", zone, enabled });
  },
});

test("Firefox sendNativeMessage timeout fails closed, clears inFlightRefresh, and enforces backoff", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  let now = 10000;
  const fake = makeFakeBrowser({
    sendNativeMessage: () => new Promise(() => {}),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, {
    nativeTimeoutMs: 40,
    nativeErrorBackoffMs: 5000,
    now: () => now,
  });

  const proxyResult = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(proxyResult, FAIL_CLOSED_FIREFOX);
  assert.equal(ctrl.state.connected, false);
  assert.match(ctrl.state.nativeError, /timed out/i);
  assert.equal(fake.getNativeCalls(), 1);

  now += 1000;
  const second = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(second, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 1, "must honor nativeErrorBackoffMs after timeout");
});

test("Firefox cold-start get_state hydrates snapshot before replying and omits dead OS proxy conflict fields", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }], {
        os_proxy_conflict: true,
        os_proxy_kind: "IgnoredOnFirefox",
      }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const resp = await ctrl.handleMessage({ type: "get_state" });
  assert.equal(resp.state.connected, true);
  assert.equal(resp.state.entries.length, 1);
  assert.equal(resp.state.entries[0].routeStatus, "active");
  assert.equal(resp.state.osProxyConflict, false, "Firefox must not track unused Chrome OS proxy conflict fields");
  assert.equal(resp.state.osProxyKind, "");

  const proxy = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(proxy, { type: "http", host: "127.0.0.1", port: 54310 });
});

test("Firefox handleProxyRequest fails closed when paused or when storage throws", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.paused]: true,
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }]),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi);

  const pausedRes = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(pausedRes, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 0);

  fake.browserApi.storage.local.get = async () => {
    throw new Error("storage unavailable");
  };
  const errRes = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(errRes, FAIL_CLOSED_FIREFOX);
});

test("Firefox unknown pen refresh honors cooldown and routes newly added pen", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  let now = 20000;
  let pens = [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }];
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    sendNativeMessage: async () => v2Snapshot(pens),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, {
    now: () => now,
    refreshTtlMs: 10000,
    unknownRefreshCooldownMs: 15000,
  });

  await ctrl.refreshSnapshot(true);
  assert.equal(fake.getNativeCalls(), 1);
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });

  pens = [...pens, { pen: "beta", apex: "p.hogpen.network", port: 54311, up: true }];
  const betaBeforeEnable = await ctrl.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" });
  assert.deepEqual(betaBeforeEnable, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 2);
  assert.ok(ctrl.state.entries.some((e) => e.zone === "beta.p.hogpen.network"));

  await ctrl.handleMessage({
    type: "setZoneEnabled",
    zone: "beta.p.hogpen.network",
    enabled: true,
  });
  const betaProxy = await ctrl.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" });
  assert.deepEqual(betaProxy, { type: "http", host: "127.0.0.1", port: 54311 });

  now += 2000;
  const gammaProxy = await ctrl.handleProxyRequest({ url: "https://app--gamma.p.hogpen.network/" });
  assert.deepEqual(gammaProxy, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 2);
});

test("Firefox background enforces strict V2 single-label routing, supports digit-leading pen 42farm, and fails closed on legacy hosts", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.p.hogpen.network": true },
    },
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "42farm", apex: "p.hogpen.network", port: 54321, up: true }]),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--42farm.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://home.42farm.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://a.b--42farm.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://admin-k7m3x5p2q4w6.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
});

test("Firefox auto-enable aborts and recomputes routes if popup untick persists {} in flight", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  const fake = makeFakeBrowser({
    emitStorageChanged: false,
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }]),
  });

  const origContains = fake.browserApi.permissions.contains.bind(fake.browserApi.permissions);
  let raceInjected = false;
  fake.browserApi.permissions.contains = async (query) => {
    if (!raceInjected) {
      raceInjected = true;
      await fake.browserApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
    }
    return origContains(query);
  };

  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
  await ctrl.refreshSnapshot(true);

  assert.equal(raceInjected, true);
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
    "background auto-enable must NOT overwrite popup untick {}",
  );
  assert.equal(ctrl.state.entries[0].allowedByProfile, false);
  assert.equal(ctrl.state.entries[0].routeStatus, "disabled");
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
});

test("Firefox setZoneEnabled message fully serializes popup untick against in-flight sole-pen auto-enable", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  const fake = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }]),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const origContains = fake.browserApi.permissions.contains.bind(fake.browserApi.permissions);
  let untickPromise = null;
  fake.browserApi.permissions.contains = async (query) => {
    if (!untickPromise) {
      untickPromise = ctrl.handleMessage({
        type: "setZoneEnabled",
        zone: "alpha.p.hogpen.network",
        enabled: false,
      });
    }
    return origContains(query);
  };

  await ctrl.refreshSnapshot(true);
  assert.ok(untickPromise, "expected concurrent setZoneEnabled message to be triggered");
  const resp = await untickPromise;

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
    "serialized runner must persist only {} and never interleave an auto-enable write",
  );
  assert.equal(resp.state.entries[0].allowedByProfile, false);
  assert.equal(resp.state.entries[0].routeStatus, "disabled");
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );

  const enableResp = await ctrl.handleMessage({
    type: "setZoneEnabled",
    zone: "alpha.p.hogpen.network",
    enabled: true,
  });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  assert.equal(enableResp.state.entries[0].allowedByProfile, true);
  assert.equal(enableResp.state.entries[0].routeStatus, "active");
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54310 },
  );

  await ctrl.handleMessage({ type: "setZoneEnabled", zone: "__proto__", enabled: true });
  await ctrl.handleMessage({ type: "setZoneEnabled", zone: "evil.example", enabled: true });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
});

test("Firefox rebuildRoutesFromCache records state.proxyError on storage failure and clears on recovery (SE-28)", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  let failStorage = true;
  const fake = makeFakeBrowser({
    sendNativeMessage: async () =>
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }]),
  });
  const origGet = fake.browserApi.storage.local.get;
  fake.browserApi.storage.local.get = async (...args) => {
    if (failStorage) throw new Error("storage quota backend offline");
    return origGet(...args);
  };

  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
  await ctrl.refreshSnapshot(true);

  assert.match(ctrl.state.proxyError, /storage quota backend offline/);
  assert.deepEqual(ctrl.state.entries, []);

  failStorage = false;
  await ctrl.refreshSnapshot(true);
  assert.equal(ctrl.state.proxyError, "");
  assert.equal(ctrl.state.entries.length, 1);
});

test("Firefox registers proxy.onRequest synchronously with <all_urls>, short-circuits non-pen traffic without native-host churn when exit is OFF, and enforces Browser Exit routing + kill-switch", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  let snapshot = v2Snapshot(
    [{ pen: "home-pen", apex: "p.hogpen.network", port: 54321, up: true }],
    {
      exits: [
        {
          pen: "home-pen",
          name: "home-exit",
          service: "home-exit",
          provider: "@alice/home-mini",
          port: 1080,
          up: true,
        },
      ],
    },
  );
  let failNative = false;
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "home-pen.p.hogpen.network": true },
    },
    privacyPermission: true,
    sendNativeMessage: async () => {
      if (failNative) throw new Error("daemon offline");
      return snapshot;
    },
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  // 1. start() registers proxy.onRequest synchronously at top-level with { urls: ["<all_urls>"] }.
  ctrl.start();
  assert.equal(fake.proxyRequestRegistrations.length, 1);
  assert.deepEqual(fake.proxyRequestRegistrations[0].filter, { urls: ["<all_urls>"] });
  await ctrl.refreshSnapshot(true);
  const callsAfterStartup = fake.getNativeCalls();

  // 2. When activeExit is OFF, non-pen URLs short-circuit to direct with ZERO native-host calls.
  const directCtrl = createFirefoxBackgroundController(
    makeFakeBrowser({
      sendNativeMessage: async () => {
        throw new Error("must not spawn native host when exit is off");
      },
    }).browserApi,
  );
  assert.deepEqual(
    await directCtrl.handleProxyRequest({ url: "https://example.com/" }),
    { type: "direct" },
  );

  // 3. Enable Browser Exit -> non-pen routes via SOCKS5 + proxyDNS: true, loopback stays direct, pen stays HTTP proxy, WebRTC protected.
  const enableResp = await ctrl.handleMessage({
    type: "setActiveExit",
    exit: { pen: "home-pen", name: "home-exit" },
  });
  assert.equal(enableResp.state.activeExitStatus, "active");
  assert.equal(enableResp.state.webrtcProtected, true);
  assert.equal(fake.getWebRtcSetCalls(), 1);
  assert.equal(fake.badge.text, "EXIT");
  assert.equal(fake.badge.color, BADGE_COLORS.exit);

  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://example.com/" }),
    { type: "socks", host: "127.0.0.1", port: 1080, proxyDNS: true },
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--home-pen.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54321 },
  );
  for (const loUrl of [
    "http://localhost:3000/",
    "http://dev.localhost:8080/",
    "http://127.0.0.1:8080/",
    "http://[::1]:8080/",
  ]) {
    assert.deepEqual(
      await ctrl.handleProxyRequest({ url: loUrl }),
      { type: "direct" },
      loUrl,
    );
  }
  assert.equal(fake.getNativeCalls(), callsAfterStartup);

  // 4. Pausing pen domains is strictly decoupled from active Browser Exit!
  fake.storage[STORAGE_KEYS.paused] = true;
  await ctrl.rebuildRoutesFromCache();
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--home-pen.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://example.com/" }),
    { type: "socks", host: "127.0.0.1", port: 1080, proxyDNS: true },
  );

  // 5. Exit going down / native host failure -> fail closed to 0.0.0.0:1!
  failNative = true;
  await ctrl.refreshSnapshot(true);
  assert.equal(ctrl.state.activeExitStatus, "offline");
  assert.equal(fake.badge.text, "!");
  assert.equal(fake.badge.color, BADGE_COLORS.exitOffline);
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://example.com/" }),
    FAIL_CLOSED_FIREFOX,
  );

  // 6. Event-page cold wakeup with activeExit persisted & daemon offline awaits prefsLoaded and fails closed.
  const wakeFake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.activeExit]: { pen: "home-pen", name: "home-exit" },
    },
    allUrlsPermission: false,
    sendNativeMessage: async () => {
      throw new Error("daemon offline");
    },
  });
  const wakeCtrl = createFirefoxBackgroundController(wakeFake.browserApi, { nativeTimeoutMs: 50 });
  assert.deepEqual(
    await wakeCtrl.handleProxyRequest({ url: "https://example.com/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.equal(wakeCtrl.state.missingExitHostPermission, true);

  // 7. Turning exit OFF restores direct browsing and clears WebRTC policy.
  failNative = false;
  await ctrl.refreshSnapshot(true);
  const offResp = await ctrl.handleMessage({ type: "setActiveExit", exit: null });
  assert.equal(offResp.state.activeExitStatus, "off");
  assert.equal(offResp.state.webrtcProtected, false);
  assert.equal(fake.getWebRtcClearCalls(), 1);
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://example.com/" }),
    { type: "direct" },
  );
});

test("Firefox handleProxyRequest outer catch fails closed to 0.0.0.0:1 on unexpected throw while activeExit is ON", async (t) => {
  const { createFirefoxBackgroundController } = await loadBackgroundModule(t, "firefox");
  let throwNow = false;
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.activeExit]: { pen: "home-pen", name: "home-exit" },
    },
    sendNativeMessage: async () =>
      v2Snapshot([], {
        exits: [
          {
            pen: "home-pen",
            name: "home-exit",
            service: "home-exit",
            provider: "@alice/home-mini",
            port: 1080,
            up: true,
          },
        ],
      }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, {
    nativeTimeoutMs: 200,
    now: () => {
      if (throwNow) throw new Error("unexpected clock failure inside handleProxyRequest");
      return 10000;
    },
  });

  // Hydrate activeExit cleanly first so cachedSnapshot & prefsLoaded are warm.
  await ctrl.refreshSnapshot(true);
  assert.equal(ctrl.state.activeExitStatus, "active");

  // Force an exception directly inside handleProxyRequest's try block (when evaluating
  // `nowFn() - lastFetchAt >= refreshTtlMs` on the non-pen exit path) so execution enters
  // the outer `catch (_)` and MUST return FAIL_CLOSED_FIREFOX (0.0.0.0:1), NEVER direct!
  throwNow = true;
  const res = await ctrl.handleProxyRequest({ url: "https://example.com/" });
  assert.deepEqual(res, FAIL_CLOSED_FIREFOX);
  assert.notDeepEqual(res, { type: "direct" });

  // Also verify throwing storage on cold wakeup with activeExit persisted fails closed.
  const coldFake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.activeExit]: { pen: "home-pen", name: "home-exit" },
    },
    sendNativeMessage: async () => v2Snapshot([]),
  });
  coldFake.browserApi.storage.local.get = async () => {
    throw new Error("cold-start storage failure");
  };
  const coldCtrl = createFirefoxBackgroundController(coldFake.browserApi);
  assert.deepEqual(
    await coldCtrl.handleProxyRequest({ url: "https://example.com/" }),
    FAIL_CLOSED_FIREFOX,
  );
});
