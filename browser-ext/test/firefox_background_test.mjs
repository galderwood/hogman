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
} = {}) {
  const storage = { ...initialStorage };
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
          Object.assign(storage, obj);
        },
        async remove(keys) {
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete storage[k];
        },
      },
      onChanged: { addListener() {} },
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

  const proxyResult = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(proxyResult, FAIL_CLOSED_FIREFOX);
  assert.equal(ctrl.state.connected, false);
  assert.match(ctrl.state.nativeError, /timed out/i);
  assert.equal(fake.getNativeCalls(), 1);

  // Within backoff window, subsequent request fails closed without spawning another native host.
  now += 1000;
  const second = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(second, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 1, "must honor nativeErrorBackoffMs after timeout");
});

test("Firefox cold-start get_state hydrates snapshot before replying and omits dead OS proxy conflict fields", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "alpha.pens.hogman.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      os_proxy_conflict: true,
      os_proxy_kind: "IgnoredOnFirefox",
      pens: [{ zone: "alpha.pens.hogman.network", port: 18010, up: true, hosted: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const resp = await ctrl.handleMessage({ type: "get_state" });
  assert.equal(resp.state.connected, true);
  assert.equal(resp.state.entries.length, 1);
  assert.equal(resp.state.entries[0].routeStatus, "active");
  assert.equal(resp.state.osProxyConflict, false, "Firefox must not track unused Chrome OS proxy conflict fields");
  assert.equal(resp.state.osProxyKind, "");

  const proxy = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(proxy, { type: "http", host: "127.0.0.1", port: 18010 });
});

test("Firefox handleProxyRequest fails closed when paused or when storage throws", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.paused]: true,
      [STORAGE_KEYS.enabledZones]: { "alpha.pens.hogman.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      pens: [{ zone: "alpha.pens.hogman.network", port: 18010, up: true, hosted: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi);

  // Paused must fail closed without touching native host.
  const pausedRes = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(pausedRes, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 0);

  // Storage exception inside proxy.onRequest must never reject (rejecting fails open to DIRECT in Firefox).
  fake.browserApi.storage.local.get = async () => {
    throw new Error("storage unavailable");
  };
  const errRes = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(errRes, FAIL_CLOSED_FIREFOX);
});

test("Firefox unknown pen refresh honors cooldown and routes newly added pen", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  let now = 20000;
  let pens = [{ zone: "alpha.pens.hogman.network", port: 18010, up: true, hosted: true }];
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.pens.hogman.network": true,
        "beta.pens.hogman.network": true,
      },
    },
    sendNativeMessage: async () => ({ ok: true, pens }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, {
    now: () => now,
    refreshTtlMs: 10000,
    unknownRefreshCooldownMs: 15000,
  });

  await ctrl.refreshSnapshot(true);
  assert.equal(fake.getNativeCalls(), 1);

  // Add beta pen; first request for unknown beta forces refresh and succeeds.
  pens = [
    ...pens,
    { zone: "beta.pens.hogman.network", port: 18011, up: true, hosted: true },
  ];
  const betaProxy = await ctrl.handleProxyRequest({ url: "https://home.beta.pens.hogman.network/" });
  assert.deepEqual(betaProxy, { type: "http", host: "127.0.0.1", port: 18011 });
  assert.equal(fake.getNativeCalls(), 2);

  // Another unknown pen within 15s cooldown must fail closed without re-spawning native host.
  now += 2000;
  const gammaProxy = await ctrl.handleProxyRequest({ url: "https://home.gamma.pens.hogman.network/" });
  assert.deepEqual(gammaProxy, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 2);
});

test("Firefox background gates verified admin_host behind per-profile enablement and fails closed otherwise", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const adminHost = "admin-k7m3x5p2q4w6.pens.hogman.network";
  const fake = makeFakeBrowser({
    sendNativeMessage: async () => ({
      ok: true,
      admin_host: adminHost,
      admin_port: 18555,
      pens: [{ zone: "alpha.pens.hogman.network", port: 18555, up: true, hosted: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const resp = await ctrl.handleMessage({ type: "get_state" });
  assert.equal(resp.state.adminHost, adminHost);
  assert.equal(resp.state.adminPort, 18555);
  assert.equal(resp.state.dashboardAllowed, false);

  // Zero-pen profile with allowDashboard=false MUST fail closed on adminHost!
  const blockedAdmin = await ctrl.handleProxyRequest({ url: `https://${adminHost}/` });
  assert.deepEqual(blockedAdmin, FAIL_CLOSED_FIREFOX);
  assert.equal(fake.getNativeCalls(), 1, "blocked known adminHost must not force-respawn native host");

  // Explicit per-profile allowDashboard enables adminHost while pen zones remain blocked.
  fake.storage[STORAGE_KEYS.allowDashboard] = true;
  await ctrl.rebuildRoutesFromCache();
  assert.equal(ctrl.state.dashboardAllowed, true);
  const optInAdmin = await ctrl.handleProxyRequest({ url: `https://${adminHost}/` });
  assert.deepEqual(optInAdmin, { type: "http", host: "127.0.0.1", port: 18555 });
  const penStillBlocked = await ctrl.handleProxyRequest({ url: "https://home.alpha.pens.hogman.network/" });
  assert.deepEqual(penStillBlocked, FAIL_CLOSED_FIREFOX);

  // Enabling a pen in this profile also enables adminHost even when allowDashboard is false.
  fake.storage[STORAGE_KEYS.allowDashboard] = false;
  fake.storage[STORAGE_KEYS.enabledZones] = { "alpha.pens.hogman.network": true };
  await ctrl.rebuildRoutesFromCache();
  assert.equal(ctrl.state.dashboardAllowed, true);
  const adminProxy = await ctrl.handleProxyRequest({ url: `https://${adminHost}/` });
  assert.deepEqual(adminProxy, { type: "http", host: "127.0.0.1", port: 18555 });

  const otherAdminProxy = await ctrl.handleProxyRequest({ url: "https://admin-a2b3c4d5e6f7.pens.hogman.network/" });
  assert.deepEqual(otherAdminProxy, FAIL_CLOSED_FIREFOX);

  // Pause must fail closed for admin host too.
  fake.storage[STORAGE_KEYS.paused] = true;
  await ctrl.rebuildRoutesFromCache();
  const pausedAdmin = await ctrl.handleProxyRequest({ url: `https://${adminHost}/` });
  assert.deepEqual(pausedAdmin, FAIL_CLOSED_FIREFOX);
});

test("Firefox background enforces v2Only fail-closed multi-label routing and supports digit-leading V2 pen 42farm", async (t) => {
  const { createFirefoxBackgroundController } = await loadFirefoxBackgroundModule(t);
  const fake = makeFakeBrowser({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.pens.hogman.network": true },
    },
    sendNativeMessage: async () => ({
      ok: true,
      version: "2",
      pens: [{ pen: "42farm", apex: "pens.hogman.network", port: 54321, up: true }],
    }),
  });
  const ctrl = createFirefoxBackgroundController(fake.browserApi, { nativeTimeoutMs: 200 });

  const okProxy = await ctrl.handleProxyRequest({ url: "https://app--42farm.pens.hogman.network/" });
  assert.deepEqual(okProxy, { type: "http", host: "127.0.0.1", port: 54321 });

  // V1 multi-label subdomain and multi-label V2 prefix MUST fail closed in V2 snapshots.
  const v1MultiLabel = await ctrl.handleProxyRequest({ url: "https://home.42farm.pens.hogman.network/" });
  assert.deepEqual(v1MultiLabel, FAIL_CLOSED_FIREFOX);
  const badMultiLabel = await ctrl.handleProxyRequest({ url: "https://a.b--42farm.pens.hogman.network/" });
  assert.deepEqual(badMultiLabel, FAIL_CLOSED_FIREFOX);
});
