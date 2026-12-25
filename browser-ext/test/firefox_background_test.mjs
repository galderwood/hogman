import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { STORAGE_KEYS } from "../src/shared/constants.js";
import { FAIL_CLOSED_FIREFOX } from "../src/shared/pac.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

async function loadFirefoxBackgroundModule(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hogman-ext-firefox-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.cpSync(path.join(SRC_DIR, "shared"), dir, { recursive: true });
  fs.cpSync(path.join(SRC_DIR, "firefox"), dir, { recursive: true });
  return import(pathToFileURL(path.join(dir, "background.js")).href);
}

function makeFakeBrowser({
  initialStorage = {},
  sendNativeMessage,
  hostPermission = true,
  incognitoAllowed = true,
  emitStorageChanged = false,
} = {}) {
  const storage = { ...initialStorage };
  const storageSetCalls = [];
  const storageListeners = [];
  const sentMessages = [];
  const badge = { text: "", color: "" };
  let nativeCalls = 0;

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
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of keys) out[k] = storage[k];
          return out;
        },
        async set(obj) {
          storageSetCalls.push(structuredClone(obj));
          const changes = {};
          for (const [k, v] of Object.entries(obj)) {
            changes[k] = { oldValue: storage[k], newValue: v };
            storage[k] = v;
          }
          if (emitStorageChanged) {
            for (const fn of [...storageListeners]) {
              fn(changes, "local");
            }
          }
        },
        async remove(keys) {
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete storage[k];
        },
      },
      onChanged: { addListener: (fn) => storageListeners.push(fn) },
    },
    permissions: {
      async contains() {
        return hostPermission;
      },
      onAdded: { addListener() {} },
      onRemoved: { addListener() {} },
    },
    extension: {
      async isAllowedIncognitoAccess() {
        return incognitoAllowed;
      },
    },
    proxy: {
      onRequest: { addListener() {} },
    },
    action: {
      setBadgeText({ text }) {
        badge.text = text;
      },
      setBadgeBackgroundColor({ color }) {
        badge.color = color;
      },
    },
  };

  return {
    browserApi,
    storage,
    storageSetCalls,
    sentMessages,
    badge,
    getNativeCalls: () => nativeCalls,
  };
}

test("Firefox sendNativeMessage timeout fails closed, clears inFlightRefresh, and enforces backoff", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  let now = 10000;
  const fake = makeFakeBrowser({
    sendNativeMessage: () => new Promise(() => {}), // hangs forever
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

  // Within backoff window, subsequent request fails closed without spawning another native host.
  now += 1000;
  const second = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(second, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 1, "must honor nativeErrorBackoffMs after timeout");
});

test("Firefox cold-start get_state hydrates snapshot before replying and omits dead OS proxy conflict fields", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      os_proxy_conflict: true,
      os_proxy_kind: "IgnoredOnFirefox",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }],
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
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.paused]: true,
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi);

  // Paused must fail closed without touching native host.
  const pausedRes = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(pausedRes, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 0);

  // Storage exception inside proxy.onRequest must never reject (rejecting fails open to DIRECT in Firefox).
  fake.browserApi.storage.local.get = async () => {
    throw new Error("storage unavailable");
  };
  const errRes = await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" });
  assert.deepEqual(errRes, FAIL_CLOSED_FIREFOX);
});

test("Firefox unknown pen refresh honors cooldown and routes newly added pen", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  let now = 20000;
  let pens = [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }];
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    sendNativeMessage: async () => ({ ok: true, version: "2", pens }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, {
    now: () => now,
    refreshTtlMs: 10000,
    unknownRefreshCooldownMs: 15000,
  });

  await ctrl.refreshSnapshot(true);
  assert.equal(fake.getNativeCalls(), 1);
  // Stale beta zone not present in the live snapshot is pruned from enabledZones.
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });

  // Add beta pen; first request for unknown beta forces refresh (discovering beta, kept
  // blocked until explicitly enabled in this profile).
  pens = [
    ...pens,
    { pen: "beta", apex: "p.hogpen.network", port: 54311, up: true },
  ];
  const betaBeforeEnable = await ctrl.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" });
  assert.deepEqual(betaBeforeEnable, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 2);
  assert.ok(ctrl.state.entries.some((e) => e.zone === "beta.p.hogpen.network"));

  // Once enabled in this profile, beta routes to its loopback port.
  await ctrl.handleMessage({
    type: "setZoneEnabled",
    zone: "beta.p.hogpen.network",
    enabled: true,
  });
  const betaProxy = await ctrl.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" });
  assert.deepEqual(betaProxy, { type: "http", host: "127.0.0.1", port: 54311 });

  // Another unknown pen within 15s cooldown must fail closed without re-spawning native host.
  now += 2000;
  const gammaProxy = await ctrl.handleProxyRequest({ url: "https://app--gamma.p.hogpen.network/" });
  assert.deepEqual(gammaProxy, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 2);
});

test("Firefox background enforces strict V2 single-label routing, supports digit-leading pen 42farm, and fails closed on legacy hosts", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.p.hogpen.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "42farm", apex: "p.hogpen.network", port: 54321, up: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const okProxy = await ctrl.handleProxyRequest({ url: "https://app--42farm.p.hogpen.network/" });
  assert.deepEqual(okProxy, { type: "http", host: "127.0.0.1", port: 54321 });

  // V1 multi-label subdomain, multi-label V2 prefix, and legacy admin-* hosts MUST fail closed.
  const v1MultiLabel = await ctrl.handleProxyRequest({ url: "https://home.42farm.p.hogpen.network/" });
  assert.deepEqual(v1MultiLabel, FAIL_CLOSED_FIREFOX);
  const badMultiLabel = await ctrl.handleProxyRequest({ url: "https://a.b--42farm.p.hogpen.network/" });
  assert.deepEqual(badMultiLabel, FAIL_CLOSED_FIREFOX);
  const legacyAdmin = await ctrl.handleProxyRequest({ url: "https://admin-k7m3x5p2q4w6.p.hogpen.network/" });
  assert.deepEqual(legacyAdmin, FAIL_CLOSED_FIREFOX);
});

test("Firefox fresh profile auto-enables sole active pen, avoids storage.onChanged loops, and respects uncheck/multi-pen", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  // 1. Fresh profile (enabledZones undefined) + 1 active pen -> auto-enables, persists, routes, no write loop.
  let pens = [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }];
  const fake1 = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({ ok: true, version: "2", pens }),
  });
  const ctrl1 = createFirefoxBackgroundController(fake1.browserApi, { nativeTimeoutMs: 200 });
  ctrl1.start();
  await new Promise((r) => setTimeout(r, 15));

  assert.deepEqual(fake1.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  assert.equal(
    fake1.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
    1,
    "must persist enabledZones exactly once without a storage.onChanged write loop",
  );
  assert.deepEqual(
    await ctrl1.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54310 },
  );

  // 5. Existing profile with 1 auto-enabled pen later gains a 2nd pen -> 1st stays routed, 2nd stays blocked.
  pens = [
    { pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true },
    { pen: "beta", apex: "p.hogpen.network", port: 54311, up: true },
  ];
  await ctrl1.refreshSnapshot(true);
  assert.deepEqual(
    await ctrl1.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54310 },
  );
  assert.deepEqual(
    await ctrl1.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.equal(fake1.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);

  // 4. User unchecks sole pen -> persists {} -> refresh & simulated restart keep it blocked.
  pens = [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }];
  await fake1.browserApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
  await ctrl1.refreshSnapshot(true);
  assert.deepEqual(fake1.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    await ctrl1.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );

  // Simulated restart sharing persisted {}: never re-enables.
  const fakeRestart = makeFakeBrowser({
    initialStorage: structuredClone(fake1.storage),
    emitStorageChanged: true,
    sendNativeMessage: async () => ({ ok: true, version: "2", pens }),
  });
  const ctrlRestart = createFirefoxBackgroundController(fakeRestart.browserApi, { nativeTimeoutMs: 200 });
  assert.deepEqual(
    await ctrlRestart.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(fakeRestart.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(fakeRestart.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);
});

test("Firefox fresh profile handles 0 pens -> 1 pen transition, 2+ pens fail-closed, and 1 non-active pen safely", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  // 2. Fresh profile + 0 pens -> leaves enabledZones unset; when 1 active pen appears later, auto-enables it.
  let pens = [];
  const fakeZero = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({ ok: true, version: "2", pens }),
  });
  const ctrlZero = createFirefoxBackgroundController(fakeZero.browserApi, { nativeTimeoutMs: 200 });
  await ctrlZero.refreshSnapshot(true);
  assert.equal(fakeZero.storage[STORAGE_KEYS.enabledZones], undefined);
  assert.equal(fakeZero.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);

  pens = [{ pen: "first", apex: "p.hogpen.network", port: 54315, up: true }];
  assert.deepEqual(
    await ctrlZero.handleProxyRequest({ url: "https://app--first.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54315 },
  );
  assert.deepEqual(fakeZero.storage[STORAGE_KEYS.enabledZones], { "first.p.hogpen.network": true });

  // 3. Fresh profile + 2 pens -> keeps BOTH blocked (pre-PSL isolation) and persists {}.
  const fakeTwo = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [
        { pen: "alpha", apex: "p.hogpen.network", port: 54321, up: true },
        { pen: "beta", apex: "p.hogpen.network", port: 54322, up: true },
      ],
    }),
  });
  const ctrlTwo = createFirefoxBackgroundController(fakeTwo.browserApi, { nativeTimeoutMs: 200 });
  assert.deepEqual(
    await ctrlTwo.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrlTwo.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(fakeTwo.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(fakeTwo.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);

  // 3b. Fresh profile + 1 active pen + 1 quarantined/frozen pen -> STILL keeps BOTH blocked.
  const fakeMixed = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [
        { pen: "alpha", apex: "p.hogpen.network", port: 54321, up: true },
        { pen: "icy", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
      ],
    }),
  });
  const ctrlMixed = createFirefoxBackgroundController(fakeMixed.browserApi, { nativeTimeoutMs: 200 });
  assert.deepEqual(
    await ctrlMixed.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(fakeMixed.storage[STORAGE_KEYS.enabledZones], {});

  // 6. Fresh profile + 1 quarantined/frozen/down pen -> does NOT auto-enable and leaves enabledZones unset.
  let nonActivePen = { pen: "quar", apex: "p.hogpen.network", port: 0, up: false, quarantined: true };
  const fakeNonActive = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({ ok: true, version: "2", pens: [nonActivePen] }),
  });
  const ctrlNonActive = createFirefoxBackgroundController(fakeNonActive.browserApi, { nativeTimeoutMs: 200 });
  for (const variant of [
    { pen: "quar", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
    { pen: "icy", apex: "p.hogpen.network", port: 54330, up: true, frozen: true },
    { pen: "down", apex: "p.hogpen.network", port: 0, up: false },
  ]) {
    nonActivePen = variant;
    await ctrlNonActive.refreshSnapshot(true);
    assert.equal(fakeNonActive.storage[STORAGE_KEYS.enabledZones], undefined);
    assert.deepEqual(
      await ctrlNonActive.handleProxyRequest({
        url: `https://app--${variant.pen}.p.hogpen.network/`,
      }),
      FAIL_CLOSED_FIREFOX,
    );
  }
});

test("Firefox auto-enable aborts and recomputes routes if popup untick persists {} in flight", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  const fake = makeFakeBrowser({
    emitStorageChanged: false,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }],
    }),
  });

  // Simulate a popup untick writing {} while rebuildRoutesFromCacheOnce() is awaiting
  // checkHostPermission() after loadPrefs() observed undefined enabledZones.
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
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  const fake = makeFakeBrowser({
    emitStorageChanged: true,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }],
    }),
  });

  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  // Inject a serialized setZoneEnabled(alpha, false) message right while
  // rebuildRoutesFromCacheOnce() is awaiting permissions.contains() after loadPrefs().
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

  // Re-enabling via setZoneEnabled routes alpha cleanly; invalid zones are ignored.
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

test("Firefox prunes removed pen zones from enabledZones, preserves remaining state, and keeps sole remaining disabled pen off", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  let pens = [
    { pen: "beta", apex: "p.hogpen.network", port: 54312, up: true },
    { pen: "gamma", apex: "p.hogpen.network", port: 54313, up: true },
  ];
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: true,
    sendNativeMessage: async () => ({ ok: true, version: "2", pens }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
  ctrl.start();
  await new Promise((r) => setTimeout(r, 15));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "beta.p.hogpen.network": true });
  assert.equal(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
    1,
    "pruning must persist exactly once without a storage.onChanged write loop",
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--alpha.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--beta.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54312 },
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--gamma.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );

  // Leaving beta leaves only gamma (which was disabled) -> prunes to {} and does NOT auto-enable gamma.
  pens = [{ pen: "gamma", apex: "p.hogpen.network", port: 54313, up: true }];
  await ctrl.refreshSnapshot(true);
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(ctrl.state.entries[0].allowedByProfile, false);
  assert.equal(ctrl.state.entries[0].routeStatus, "disabled");
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--gamma.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );

  // Fresh profile with null/undefined enabledZones still auto-enables sole active pen (null vs {} preserved).
  const fakeFresh = makeFakeBrowser({
    initialStorage: { [STORAGE_KEYS.enabledZones]: null },
    emitStorageChanged: true,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "solo", apex: "p.hogpen.network", port: 54319, up: true }],
    }),
  });
  const ctrlFresh = createFirefoxBackgroundController(fakeFresh.browserApi, { nativeTimeoutMs: 200 });
  await ctrlFresh.refreshSnapshot(true);
  assert.deepEqual(fakeFresh.storage[STORAGE_KEYS.enabledZones], { "solo.p.hogpen.network": true });
});

test("Firefox pruning respects concurrent setZoneEnabled toggles and external writes", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: true,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [
        { pen: "beta", apex: "p.hogpen.network", port: 54312, up: true },
        { pen: "gamma", apex: "p.hogpen.network", port: 54313, up: true },
      ],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const origGet = fake.browserApi.storage.local.get.bind(fake.browserApi.storage.local);
  let togglePromise = null;
  fake.browserApi.storage.local.get = async (keys) => {
    if (!togglePromise && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
      togglePromise = ctrl.handleMessage({
        type: "setZoneEnabled",
        zone: "gamma.p.hogpen.network",
        enabled: true,
      });
    }
    return origGet(keys);
  };

  await ctrl.refreshSnapshot(true);
  assert.ok(togglePromise, "expected concurrent toggle during prune re-read");
  await togglePromise;

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {
    "beta.p.hogpen.network": true,
    "gamma.p.hogpen.network": true,
  });

  // External write clearing enabledZones to {} before re-read must not be overwritten.
  const fakeExt = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: false,
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "beta", apex: "p.hogpen.network", port: 54312, up: true }],
    }),
  });
  const ctrlExt = createFirefoxBackgroundController(fakeExt.browserApi, { nativeTimeoutMs: 200 });

  const origExtGet = fakeExt.browserApi.storage.local.get.bind(fakeExt.browserApi.storage.local);
  let extRaceInjected = false;
  fakeExt.browserApi.storage.local.get = async (keys) => {
    if (!extRaceInjected && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
      extRaceInjected = true;
      await fakeExt.browserApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
    }
    return origExtGet(keys);
  };

  await ctrlExt.refreshSnapshot(true);
  assert.equal(extRaceInjected, true);
  assert.deepEqual(fakeExt.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fakeExt.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
  );
});

test("Firefox blocks pending_delete pens from routing when proxy_port is null or stale port is present", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "dying.p.hogpen.network": true,
        "stale.p.hogpen.network": true,
        "live.p.hogpen.network": true,
      },
    },
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [
        { pen: "dying", apex: "p.hogpen.network", status: "pending_delete", proxy_port: null },
        { pen: "stale", apex: "p.hogpen.network", status: "pending_delete", port: 54399, up: true },
        { pen: "live", apex: "p.hogpen.network", port: 54310, up: true },
      ],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
  await ctrl.refreshSnapshot(true);

  const byZone = Object.fromEntries(ctrl.state.entries.map((e) => [e.zone, e]));
  assert.equal(byZone["dying.p.hogpen.network"].routeStatus, "down");
  assert.equal(byZone["dying.p.hogpen.network"].target, "PROXY 127.0.0.1:1");
  assert.equal(byZone["dying.p.hogpen.network"].port, 0);
  assert.equal(byZone["stale.p.hogpen.network"].routeStatus, "down");
  assert.equal(byZone["stale.p.hogpen.network"].target, "PROXY 127.0.0.1:1");
  assert.equal(byZone["stale.p.hogpen.network"].port, 0);
  assert.equal(byZone["live.p.hogpen.network"].routeStatus, "active");

  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--dying.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--stale.p.hogpen.network/" }),
    FAIL_CLOSED_FIREFOX,
  );
  assert.deepEqual(
    await ctrl.handleProxyRequest({ url: "https://app--live.p.hogpen.network/" }),
    { type: "http", host: "127.0.0.1", port: 54310 },
  );

  // Still present in snap.pens so not pruned yet.
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {
    "dying.p.hogpen.network": true,
    "stale.p.hogpen.network": true,
    "live.p.hogpen.network": true,
  });
});

test("Firefox rebuildRoutesFromCache records state.proxyError on storage failure and clears on recovery (SE-28)", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);

  let failStorage = true;
  const fake = makeFakeBrowser({
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54310, up: true }],
    }),
  });
  const origGet = fake.browserApi.storage.local.get;
  fake.browserApi.storage.local.get = async (...args) => {
    if (failStorage) {
      throw new Error("storage quota backend offline");
    }
    return origGet(...args);
  };

  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });
  await ctrl.refreshSnapshot(true);

  assert.match(ctrl.state.proxyError, /storage quota backend offline/);
  assert.deepEqual(ctrl.state.entries, []);

  // Recovery clears state.proxyError back to "".
  failStorage = false;
  await ctrl.refreshSnapshot(true);
  assert.equal(ctrl.state.proxyError, "");
  assert.equal(ctrl.state.entries.length, 1);
});
