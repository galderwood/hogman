import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import { STORAGE_KEYS } from "../src/shared/constants.js";
import {
  createFakeAction,
  createFakeStorage,
  loadBackgroundModule,
  registerSharedReconciliationTests,
  v2Snapshot,
} from "./background_common_test.mjs";

function evalLatestPAC(fake) {
  const ctx = {};
  vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
  return ctx.FindProxyForURL;
}

function makeFakeChrome({
  initialStorage = {},
  levelOfControl = "controllable_by_this_extension",
  emitStorageChanged = false,
} = {}) {
  const { storage, storageSetCalls, listeners: storageListeners, storageApi } = createFakeStorage({
    initialStorage,
    emitStorageChanged,
  });
  const { badge, actionApi } = createFakeAction();
  const ports = [];
  const pacCalls = [];
  let clearCalls = 0;
  const sentMessages = [];
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onProxyError: [],
    onStorageChanged: storageListeners,
    onMessage: [],
  };
  let connectError = null;

  const chromeApi = {
    runtime: {
      lastError: null,
      connectNative(host) {
        if (connectError) throw connectError;
        const msgListeners = [];
        const discListeners = [];
        const posted = [];
        const port = {
          host,
          posted,
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => discListeners.push(fn) },
          postMessage(msg) {
            posted.push(msg);
          },
          emitMessage(msg) {
            for (const fn of [...msgListeners]) fn(msg);
          },
          emitDisconnect(errMsg) {
            chromeApi.runtime.lastError = errMsg ? { message: errMsg } : null;
            for (const fn of [...discListeners]) fn();
            chromeApi.runtime.lastError = null;
          },
        };
        ports.push(port);
        return port;
      },
      async sendMessage(msg) {
        sentMessages.push(msg);
      },
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
    storage: storageApi,
    proxy: {
      settings: {
        async get() {
          return { levelOfControl };
        },
        async set(cfg) {
          pacCalls.push(cfg);
        },
        async clear() {
          clearCalls++;
        },
      },
      onProxyError: { addListener: (fn) => listeners.onProxyError.push(fn) },
    },
    action: actionApi,
  };

  return {
    chromeApi,
    storage,
    storageSetCalls,
    ports,
    pacCalls,
    getClearCalls: () => clearCalls,
    sentMessages,
    badge,
    listeners,
    setLevelOfControl(v) {
      levelOfControl = v;
    },
    setConnectError(err) {
      connectError = err;
    },
  };
}

registerSharedReconciliationTests("Chrome", {
  async create(t, opts = {}) {
    const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
    const fake = makeFakeChrome(opts);
    const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
    t.after(() => ctrl.destroy());
    ctrl.start();
    await ctrl.applyProxyConfig();
    return {
      fake,
      ctrl,
      state: ctrl.state,
      storage: fake.storage,
      storageLocal: fake.chromeApi.storage.local,
      storageSetCalls: fake.storageSetCalls,
    };
  },
  async deliver(h, snapshot) {
    h.fake.ports[0].emitMessage(snapshot);
    await h.ctrl.applyProxyConfig();
  },
  async assertRoutesTo(h, url, port) {
    const host = new URL(url).hostname;
    assert.equal(evalLatestPAC(h.fake)(url, host), `PROXY 127.0.0.1:${port}`);
  },
  async assertBlocked(h, url) {
    const host = new URL(url).hostname;
    assert.equal(evalLatestPAC(h.fake)(url, host), "PROXY 127.0.0.1:1");
  },
  sendSetZoneEnabled(h, zone, enabled) {
    return new Promise((resolve) => {
      const keepOpen = h.ctrl.handleMessage({ type: "setZoneEnabled", zone, enabled }, {}, resolve);
      assert.equal(keepOpen, true);
    });
  },
});

test("Chrome cold-start get_state waits for initial watch snapshot and pushes updates", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 500 });
  t.after(() => ctrl.destroy());

  ctrl.start();
  assert.equal(fake.ports.length, 1);
  assert.deepEqual(fake.ports[0].posted, [{ op: "watch" }]);

  let replied = null;
  const replyDone = new Promise((resolve) => {
    const keepOpen = ctrl.handleMessage({ type: "get_state" }, {}, (resp) => {
      replied = resp;
      resolve();
    });
    assert.equal(keepOpen, true);
  });

  setTimeout(() => {
    fake.ports[0].emitMessage(
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]),
    );
  }, 15);

  await replyDone;
  assert.equal(replied.state.entries.length, 1);
  assert.equal(replied.state.entries[0].zone, "alpha.p.hogpen.network");
  assert.equal(replied.state.entries[0].routeStatus, "active");
  assert.ok(fake.pacCalls.at(-1).value.pacScript.data.includes("PROXY 127.0.0.1:54301"));
  assert.ok(fake.sentMessages.some((m) => m.type === "state_updated"));
  assert.equal(fake.badge.text, "1");
});

test("Chrome levelOfControl conflicts and OS proxy override/restore behave safely", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const fake = makeFakeChrome({ levelOfControl: "controlled_by_other_extensions" });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "other_extension");
  assert.equal(fake.pacCalls.length, 0);
  assert.equal(fake.badge.text, "!");

  fake.setLevelOfControl("not_controllable");
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "policy");
  assert.equal(fake.pacCalls.length, 0);

  fake.setLevelOfControl("controllable_by_this_extension");
  ctrl.connectWatch();
  fake.ports[0].emitMessage({
    ok: true,
    os_proxy_conflict: true,
    os_proxy_kind: "macOS PAC",
    pens: [],
  });
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "os_proxy");
  assert.equal(ctrl.state.conflictDetail, "macOS PAC");
  assert.equal(fake.getClearCalls(), 1);
  assert.equal(fake.pacCalls.length, 0);

  fake.storage[STORAGE_KEYS.allowOSProxyOverride] = true;
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "");
  assert.equal(ctrl.state.osProxyConflict, true);
  assert.equal(ctrl.state.allowOSProxyOverride, true);
  assert.equal(fake.pacCalls.length, 1);

  fake.storage[STORAGE_KEYS.allowOSProxyOverride] = false;
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "os_proxy");
  assert.equal(fake.getClearCalls(), 2);
});

test("Chrome stops reconnect loop on hostMissing and uses exponential backoff on transient disconnects", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const scheduled = [];
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.lastKnownOSProxyConflict]: true,
      [STORAGE_KEYS.lastKnownOSProxyKind]: "Corporate PAC",
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, {
    reconnectBaseMs: 5000,
    reconnectMaxMs: 60000,
    setTimeout(fn, delay) {
      const handle = { fn, delay, cleared: false };
      scheduled.push(handle);
      return handle;
    },
    clearTimeout(handle) {
      if (handle) handle.cleared = true;
    },
  });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  assert.equal(fake.ports.length, 1);

  fake.ports[0].emitDisconnect("Specified native messaging host not found.");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(scheduled.length, 0, "hostMissing must not schedule reconnect loop");
  assert.equal(fake.storage[STORAGE_KEYS.lastKnownOSProxyConflict], undefined);
  assert.equal(ctrl.state.connected, false);

  ctrl.connectWatch();
  const delays = [];
  for (let i = 0; i < 6; i++) {
    fake.ports.at(-1).emitDisconnect("native host exited unexpectedly");
    const last = scheduled.at(-1);
    delays.push(last.delay);
    last.fn();
  }
  assert.deepEqual(delays, [5000, 10000, 20000, 40000, 60000, 60000]);

  fake.ports.at(-1).emitMessage({ ok: true, pens: [] });
  fake.ports.at(-1).emitDisconnect("transient drop");
  assert.equal(scheduled.at(-1).delay, 5000);
});

test("Chrome onProxyError throttles native refresh probes", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  let now = 10000;
  const fake = makeFakeChrome();
  const ctrl = createChromeBackgroundController(fake.chromeApi, {
    now: () => now,
    proxyErrorCooldownMs: 5000,
    refreshWaitTimeoutMs: 20,
  });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  ctrl.handleProxyError();
  ctrl.handleProxyError();
  assert.equal(fake.ports[0].posted.filter((m) => m.op === "list_pens").length, 1);

  now += 5000;
  ctrl.handleProxyError();
  assert.equal(fake.ports[0].posted.filter((m) => m.op === "list_pens").length, 2);
});

test("Chrome background enforces strict V2 single-label PAC routing, supports digit-leading pen 42farm, and fails closed on pause", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.p.hogpen.network": true },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  fake.ports[0].emitMessage(
    v2Snapshot([{ pen: "42farm", apex: "p.hogpen.network", port: 54321, up: true }]),
  );
  await ctrl.applyProxyConfig();

  const find = evalLatestPAC(fake);
  assert.equal(
    find("https://app--42farm.p.hogpen.network/", "app--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:54321",
  );
  assert.equal(
    find("https://home.42farm.p.hogpen.network/", "home.42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    find("https://a.b--42farm.p.hogpen.network/", "a.b--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    find("https://admin-k7m3x5p2q4w6.p.hogpen.network/", "admin-k7m3x5p2q4w6.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );

  fake.storage[STORAGE_KEYS.paused] = true;
  await ctrl.applyProxyConfig();
  const pausedFind = evalLatestPAC(fake);
  assert.equal(
    pausedFind("https://app--42farm.p.hogpen.network/", "app--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(pausedFind("https://example.com/", "example.com"), "DIRECT");
});

test("Chrome auto-enable aborts and recomputes routes if popup untick persists {} in flight", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const fake = makeFakeChrome({ emitStorageChanged: true });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();
  await ctrl.applyProxyConfig();

  const origGet = fake.chromeApi.storage.local.get.bind(fake.chromeApi.storage.local);
  let raceInjected = false;
  fake.chromeApi.storage.local.get = async (keys) => {
    const out = await origGet(keys);
    if (
      !raceInjected &&
      keys.includes(STORAGE_KEYS.paused) &&
      keys.includes(STORAGE_KEYS.enabledZones) &&
      out[STORAGE_KEYS.enabledZones] === undefined
    ) {
      raceInjected = true;
      await fake.chromeApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
    }
    return out;
  };

  fake.ports[0].emitMessage(
    v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]),
  );
  await ctrl.applyProxyConfig();
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(raceInjected, true);
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
    "background auto-enable must NOT overwrite popup untick {}",
  );
  assert.equal(ctrl.state.entries[0].allowedByProfile, false);
  assert.equal(ctrl.state.entries[0].routeStatus, "disabled");
  assert.equal(
    fake.pacCalls.some((c) => c.value.pacScript.data.includes("54301")),
    false,
    "in-flight applyProxyConfigOnce must recompute effective routes with {} without transiently routing alpha",
  );
  assert.equal(
    evalLatestPAC(fake)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
});

test("Chrome setZoneEnabled message fully serializes popup untick against in-flight sole-pen auto-enable", async (t) => {
  const { createChromeBackgroundController } = await loadBackgroundModule(t, "chrome");
  const fake = makeFakeChrome({ emitStorageChanged: true });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();
  await ctrl.applyProxyConfig();

  const sendMsg = (msg) =>
    new Promise((resolve) => {
      const keepOpen = ctrl.handleMessage(msg, {}, resolve);
      assert.equal(keepOpen, true);
    });

  const origGet = fake.chromeApi.storage.local.get.bind(fake.chromeApi.storage.local);
  let untickPromise = null;
  fake.chromeApi.storage.local.get = async (keys) => {
    const out = await origGet(keys);
    if (
      !untickPromise &&
      keys.includes(STORAGE_KEYS.paused) &&
      keys.includes(STORAGE_KEYS.enabledZones) &&
      out[STORAGE_KEYS.enabledZones] === undefined
    ) {
      untickPromise = sendMsg({
        type: "setZoneEnabled",
        zone: "alpha.p.hogpen.network",
        enabled: false,
      });
    }
    return out;
  };

  fake.ports[0].emitMessage(
    v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]),
  );
  await ctrl.applyProxyConfig();
  assert.ok(untickPromise, "expected concurrent setZoneEnabled message to be triggered");
  const resp = await untickPromise;
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
    "serialized runner must persist only {} and never interleave an auto-enable write",
  );
  assert.equal(resp.state.entries[0].allowedByProfile, false);
  assert.equal(resp.state.entries[0].routeStatus, "disabled");
  assert.equal(
    fake.pacCalls.some((c) => c.value.pacScript.data.includes("54301")),
    false,
    "alpha must never be transiently routed when unticked in flight",
  );

  const enableResp = await sendMsg({
    type: "setZoneEnabled",
    zone: "alpha.p.hogpen.network",
    enabled: true,
  });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  assert.equal(enableResp.state.entries[0].allowedByProfile, true);
  assert.equal(enableResp.state.entries[0].routeStatus, "active");
  assert.equal(
    evalLatestPAC(fake)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:54301",
  );

  await sendMsg({ type: "setZoneEnabled", zone: "__proto__", enabled: true });
  await sendMsg({ type: "setZoneEnabled", zone: "evil.example", enabled: true });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
});
