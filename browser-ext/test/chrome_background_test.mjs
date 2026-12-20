import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { STORAGE_KEYS } from "../src/shared/constants.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

async function loadChromeBackgroundModule(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hogman-ext-chrome-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.cpSync(path.join(SRC_DIR, "shared"), dir, { recursive: true });
  fs.cpSync(path.join(SRC_DIR, "chrome"), dir, { recursive: true });
  return import(pathToFileURL(path.join(dir, "background.js")).href);
}

function makeFakeChrome({
  initialStorage = {},
  levelOfControl = "controllable_by_this_extension",
  emitStorageChanged = false,
} = {}) {
  const storage = { ...initialStorage };
  const storageSetCalls = [];
  const ports = [];
  const pacCalls = [];
  let clearCalls = 0;
  const sentMessages = [];
  const badge = { text: "", color: "" };
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onProxyError: [],
    onStorageChanged: [],
    onMessage: [],
  };

  let connectError = null;

  const chromeApi = {
    runtime: {
      lastError: null,
      connectNative(host) {
        if (connectError) {
          throw connectError;
        }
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
            for (const fn of [...listeners.onStorageChanged]) {
              fn(changes, "local");
            }
          }
        },
        async remove(keys) {
          for (const k of keys) delete storage[k];
        },
      },
      onChanged: { addListener: (fn) => listeners.onStorageChanged.push(fn) },
    },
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

test("Chrome cold-start get_state waits for initial watch snapshot and pushes updates", async (t) => {
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "alpha.p.hogpen.network": true },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, {
    refreshWaitTimeoutMs: 500,
  });
  t.after(() => ctrl.destroy());

  ctrl.start();
  assert.equal(fake.ports.length, 1);
  assert.deepEqual(fake.ports[0].posted, [{ op: "watch" }]);

  // Popup asks get_state before the first snapshot arrives; reply must wait.
  let replied = null;
  const replyDone = new Promise((resolve) => {
    const keepOpen = ctrl.handleMessage({ type: "get_state" }, {}, (resp) => {
      replied = resp;
      resolve();
    });
    assert.equal(keepOpen, true);
  });

  // Deliver V2 snapshot asynchronously.
  setTimeout(() => {
    fake.ports[0].emitMessage({
      ok: true,
      version: "2",
      pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
    });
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
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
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

  // Controllable with OS proxy conflict: steps aside by clearing proxy settings.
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

  // User enables override -> PAC applied, conflict cleared while osProxyConflict remains true.
  fake.storage[STORAGE_KEYS.allowOSProxyOverride] = true;
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "");
  assert.equal(ctrl.state.osProxyConflict, true);
  assert.equal(ctrl.state.allowOSProxyOverride, true);
  assert.equal(fake.pacCalls.length, 1);

  // User restores OS proxy -> clears PAC and returns to os_proxy conflict state.
  fake.storage[STORAGE_KEYS.allowOSProxyOverride] = false;
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.conflict, "os_proxy");
  assert.equal(fake.getClearCalls(), 2);
});

test("Chrome stops reconnect loop on hostMissing and uses exponential backoff on transient disconnects", async (t) => {
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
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

  // Native host uninstalled/missing: must clear persisted OS proxy conflict AND NOT schedule auto-reconnect.
  fake.ports[0].emitDisconnect("Specified native messaging host not found.");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(scheduled.length, 0, "hostMissing must not schedule reconnect loop");
  assert.equal(fake.storage[STORAGE_KEYS.lastKnownOSProxyConflict], undefined);
  assert.equal(ctrl.state.connected, false);

  // Manual reconnect after transient error backs off exponentially: 5s, 10s, 20s, 40s, 60s, 60s.
  ctrl.connectWatch();
  const delays = [];
  for (let i = 0; i < 6; i++) {
    fake.ports.at(-1).emitDisconnect("native host exited unexpectedly");
    const last = scheduled.at(-1);
    delays.push(last.delay);
    last.fn();
  }
  assert.deepEqual(delays, [5000, 10000, 20000, 40000, 60000, 60000]);

  // Successful snapshot resets backoff counter back to base delay.
  fake.ports.at(-1).emitMessage({ ok: true, pens: [] });
  fake.ports.at(-1).emitDisconnect("transient drop");
  assert.equal(scheduled.at(-1).delay, 5000);
});

test("Chrome onProxyError throttles native refresh probes", async (t) => {
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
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
  ctrl.handleProxyError(); // throttled within 5s
  assert.equal(fake.ports[0].posted.filter((m) => m.op === "list_pens").length, 1);

  now += 5000;
  ctrl.handleProxyError();
  assert.equal(fake.ports[0].posted.filter((m) => m.op === "list_pens").length, 2);
});

test("Chrome background enforces strict V2 single-label PAC routing, supports digit-leading pen 42farm, and fails closed on pause", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.p.hogpen.network": true },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "42farm", apex: "p.hogpen.network", port: 54321, up: true }],
  });
  await ctrl.applyProxyConfig();

  const pacData = fake.pacCalls.at(-1).value.pacScript.data;
  const ctx = {};
  vm.runInNewContext(pacData, ctx);
  assert.equal(
    ctx.FindProxyForURL("https://app--42farm.p.hogpen.network/", "app--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:54321",
  );
  assert.equal(
    ctx.FindProxyForURL("https://home.42farm.p.hogpen.network/", "home.42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    ctx.FindProxyForURL("https://a.b--42farm.p.hogpen.network/", "a.b--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    ctx.FindProxyForURL("https://admin-k7m3x5p2q4w6.p.hogpen.network/", "admin-k7m3x5p2q4w6.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );

  // Pausing clears active pen routes and fails closed.
  fake.storage[STORAGE_KEYS.paused] = true;
  await ctrl.applyProxyConfig();
  const pacPaused = fake.pacCalls.at(-1).value.pacScript.data;
  const pausedCtx = {};
  vm.runInNewContext(pacPaused, pausedCtx);
  assert.equal(
    pausedCtx.FindProxyForURL("https://app--42farm.p.hogpen.network/", "app--42farm.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(pausedCtx.FindProxyForURL("https://example.com/", "example.com"), "DIRECT");
});

test("Chrome fresh profile auto-enables sole active pen, persists allowlist, avoids storage.onChanged loops, and respects uncheck/multi-pen", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  function evalLatestPAC(fake) {
    const ctx = {};
    vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
    return ctx.FindProxyForURL;
  }

  // 1. Fresh profile (enabledZones undefined) + 1 active pen -> auto-enables, persists, no write loop.
  const fake1 = makeFakeChrome({ emitStorageChanged: true });
  const ctrl1 = createChromeBackgroundController(fake1.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl1.destroy());
  ctrl1.start();
  fake1.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
  });
  await ctrl1.applyProxyConfig();
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake1.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  assert.equal(
    fake1.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
    1,
    "must persist enabledZones exactly once without a storage.onChanged write loop",
  );
  assert.equal(ctrl1.state.entries[0].allowedByProfile, true);
  assert.equal(ctrl1.state.entries[0].routeStatus, "active");
  assert.equal(fake1.badge.text, "1");
  assert.equal(
    evalLatestPAC(fake1)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:54301",
  );

  // 5. Existing profile with 1 auto-enabled pen later gains a 2nd pen -> 1st stays enabled, 2nd stays blocked.
  fake1.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true },
      { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
    ],
  });
  await ctrl1.applyProxyConfig();
  const findAfterSecond = evalLatestPAC(fake1);
  assert.equal(
    findAfterSecond("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:54301",
  );
  assert.equal(
    findAfterSecond("https://app--beta.p.hogpen.network/", "app--beta.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(ctrl1.state.multiPenWarning, false);
  assert.equal(fake1.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);

  // 4. User unchecks sole pen -> persists {} -> subsequent refresh & simulated restart keep it blocked.
  await fake1.chromeApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
  fake1.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
  });
  await ctrl1.applyProxyConfig();
  assert.deepEqual(fake1.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(ctrl1.state.entries[0].allowedByProfile, false);
  assert.equal(ctrl1.state.entries[0].routeStatus, "disabled");
  assert.equal(
    evalLatestPAC(fake1)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );

  // Simulated browser restart with persisted {}: still blocked, never re-enables.
  const fakeRestart = makeFakeChrome({
    initialStorage: structuredClone(fake1.storage),
    emitStorageChanged: true,
  });
  const ctrlRestart = createChromeBackgroundController(fakeRestart.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlRestart.destroy());
  ctrlRestart.start();
  fakeRestart.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
  });
  await ctrlRestart.applyProxyConfig();
  assert.deepEqual(fakeRestart.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(fakeRestart.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);
  assert.equal(
    evalLatestPAC(fakeRestart)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
});

test("Chrome fresh profile handles 0 pens -> 1 pen transition, 2+ pens fail-closed, and 1 non-active pen safely", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  function evalLatestPAC(fake) {
    const ctx = {};
    vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
    return ctx.FindProxyForURL;
  }

  // 2. Fresh profile + 0 pens -> leaves enabledZones unset; later when 1 active pen appears, auto-enables it.
  const fakeZero = makeFakeChrome({ emitStorageChanged: true });
  const ctrlZero = createChromeBackgroundController(fakeZero.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlZero.destroy());
  ctrlZero.start();
  fakeZero.ports[0].emitMessage({ ok: true, version: "2", pens: [] });
  await ctrlZero.applyProxyConfig();
  assert.equal(fakeZero.storage[STORAGE_KEYS.enabledZones], undefined);
  assert.equal(fakeZero.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);

  fakeZero.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "first", apex: "p.hogpen.network", port: 54305, up: true }],
  });
  await ctrlZero.applyProxyConfig();
  assert.deepEqual(fakeZero.storage[STORAGE_KEYS.enabledZones], { "first.p.hogpen.network": true });
  assert.equal(
    evalLatestPAC(fakeZero)("https://app--first.p.hogpen.network/", "app--first.p.hogpen.network"),
    "PROXY 127.0.0.1:54305",
  );

  // 3. Fresh profile + 2 pens -> keeps BOTH blocked (pre-PSL isolation) and persists {}.
  const fakeTwo = makeFakeChrome({ emitStorageChanged: true });
  const ctrlTwo = createChromeBackgroundController(fakeTwo.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlTwo.destroy());
  ctrlTwo.start();
  fakeTwo.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "alpha", apex: "p.hogpen.network", port: 54311, up: true },
      { pen: "beta", apex: "p.hogpen.network", port: 54312, up: true },
    ],
  });
  await ctrlTwo.applyProxyConfig();
  assert.deepEqual(fakeTwo.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(fakeTwo.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);
  const findTwo = evalLatestPAC(fakeTwo);
  assert.equal(findTwo("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"), "PROXY 127.0.0.1:1");
  assert.equal(findTwo("https://app--beta.p.hogpen.network/", "app--beta.p.hogpen.network"), "PROXY 127.0.0.1:1");

  // 3b. Fresh profile + 1 active pen + 1 quarantined/frozen pen -> STILL keeps BOTH blocked.
  const fakeMixed = makeFakeChrome({ emitStorageChanged: true });
  const ctrlMixed = createChromeBackgroundController(fakeMixed.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlMixed.destroy());
  ctrlMixed.start();
  fakeMixed.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "alpha", apex: "p.hogpen.network", port: 54311, up: true },
      { pen: "icy", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
    ],
  });
  await ctrlMixed.applyProxyConfig();
  assert.deepEqual(fakeMixed.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(
    evalLatestPAC(fakeMixed)("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );

  // 6. Fresh profile + 1 quarantined/frozen/down pen -> does NOT auto-enable and leaves enabledZones unset.
  const fakeNonActive = makeFakeChrome({ emitStorageChanged: true });
  const ctrlNonActive = createChromeBackgroundController(fakeNonActive.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlNonActive.destroy());
  ctrlNonActive.start();
  for (const pen of [
    { pen: "quar", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
    { pen: "icy", apex: "p.hogpen.network", port: 54320, up: true, frozen: true },
    { pen: "down", apex: "p.hogpen.network", port: 0, up: false },
  ]) {
    fakeNonActive.ports[0].emitMessage({ ok: true, version: "2", pens: [pen] });
    await ctrlNonActive.applyProxyConfig();
    assert.equal(fakeNonActive.storage[STORAGE_KEYS.enabledZones], undefined);
    assert.equal(ctrlNonActive.state.entries[0].allowedByProfile, false);
    assert.equal(
      evalLatestPAC(fakeNonActive)(
        `https://app--${pen.pen}.p.hogpen.network/`,
        `app--${pen.pen}.p.hogpen.network`,
      ),
      "PROXY 127.0.0.1:1",
    );
  }
});

test("Chrome auto-enable aborts and recomputes routes if popup untick persists {} in flight", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  const fake = makeFakeChrome({ emitStorageChanged: true });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();
  await ctrl.applyProxyConfig();

  // Simulate a popup untick writing {} after loadPrefs() observed undefined enabledZones
  // and before applyProxyConfigOnce() persists sole-pen auto-enable.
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

  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
  });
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
  const ctx = {};
  vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
  assert.equal(
    ctx.FindProxyForURL("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
});

test("Chrome setZoneEnabled message fully serializes popup untick against in-flight sole-pen auto-enable", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  const fake = makeFakeChrome({ emitStorageChanged: true });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();
  await ctrl.applyProxyConfig();

  function sendMsg(msg) {
    return new Promise((resolve) => {
      const keepOpen = ctrl.handleMessage(msg, {}, resolve);
      assert.equal(keepOpen, true);
    });
  }

  // Trigger a setZoneEnabled(alpha, false) message right while loadPrefs() observes
  // undefined enabledZones during an in-flight sole-pen auto-enable pass.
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

  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }],
  });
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

  // Re-enabling via setZoneEnabled routes alpha cleanly; invalid zones are ignored.
  const enableResp = await sendMsg({
    type: "setZoneEnabled",
    zone: "alpha.p.hogpen.network",
    enabled: true,
  });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  assert.equal(enableResp.state.entries[0].allowedByProfile, true);
  assert.equal(enableResp.state.entries[0].routeStatus, "active");

  const ctx = {};
  vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
  assert.equal(
    ctx.FindProxyForURL("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"),
    "PROXY 127.0.0.1:54301",
  );

  await sendMsg({ type: "setZoneEnabled", zone: "__proto__", enabled: true });
  await sendMsg({ type: "setZoneEnabled", zone: "evil.example", enabled: true });
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
});

test("Chrome prunes removed pen zones from enabledZones, preserves remaining state, and keeps sole remaining disabled pen off", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  function evalLatestPAC(fake) {
    const ctx = {};
    vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
    return ctx.FindProxyForURL;
  }

  // Start with alpha + beta enabled and gamma disabled.
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: true,
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();

  // Leaving alpha removes it from snap.pens -> prunes alpha without write loop, keeps beta enabled and gamma disabled.
  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
      { pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true },
    ],
  });
  await ctrl.applyProxyConfig();
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "beta.p.hogpen.network": true });
  assert.equal(
    fake.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
    1,
    "pruning must persist exactly once without a storage.onChanged write loop",
  );
  const find1 = evalLatestPAC(fake);
  assert.equal(find1("https://app--alpha.p.hogpen.network/", "app--alpha.p.hogpen.network"), "PROXY 127.0.0.1:1");
  assert.equal(find1("https://app--beta.p.hogpen.network/", "app--beta.p.hogpen.network"), "PROXY 127.0.0.1:54302");
  assert.equal(find1("https://app--gamma.p.hogpen.network/", "app--gamma.p.hogpen.network"), "PROXY 127.0.0.1:1");

  // Leaving beta leaves only gamma (which was disabled) -> prunes to {} and does NOT auto-enable gamma.
  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true }],
  });
  await ctrl.applyProxyConfig();
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(ctrl.state.entries[0].allowedByProfile, false);
  assert.equal(ctrl.state.entries[0].routeStatus, "disabled");
  assert.equal(
    evalLatestPAC(fake)("https://app--gamma.p.hogpen.network/", "app--gamma.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );

  // Fresh profile with null/undefined enabledZones still auto-enables sole active pen (null vs {} preserved).
  const fakeFresh = makeFakeChrome({
    initialStorage: { [STORAGE_KEYS.enabledZones]: null },
    emitStorageChanged: true,
  });
  const ctrlFresh = createChromeBackgroundController(fakeFresh.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlFresh.destroy());
  ctrlFresh.start();
  fakeFresh.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "solo", apex: "p.hogpen.network", port: 54309, up: true }],
  });
  await ctrlFresh.applyProxyConfig();
  assert.deepEqual(fakeFresh.storage[STORAGE_KEYS.enabledZones], { "solo.p.hogpen.network": true });
});

test("Chrome pruning respects concurrent setZoneEnabled toggles and external writes", async (t) => {
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: true,
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());
  ctrl.start();
  await ctrl.applyProxyConfig();

  function sendMsg(msg) {
    return new Promise((resolve) => {
      const keepOpen = ctrl.handleMessage(msg, {}, resolve);
      assert.equal(keepOpen, true);
    });
  }

  // Inject setZoneEnabled(gamma, true) right before the prune re-read.
  const origGet = fake.chromeApi.storage.local.get.bind(fake.chromeApi.storage.local);
  let togglePromise = null;
  fake.chromeApi.storage.local.get = async (keys) => {
    if (!togglePromise && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
      togglePromise = sendMsg({
        type: "setZoneEnabled",
        zone: "gamma.p.hogpen.network",
        enabled: true,
      });
    }
    return origGet(keys);
  };

  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
      { pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true },
    ],
  });
  await ctrl.applyProxyConfig();
  assert.ok(togglePromise, "expected concurrent toggle during prune re-read");
  await togglePromise;
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {
    "beta.p.hogpen.network": true,
    "gamma.p.hogpen.network": true,
  });

  // External write clearing enabledZones to {} before re-read must not be overwritten.
  const fakeExt = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "alpha.p.hogpen.network": true,
        "beta.p.hogpen.network": true,
      },
    },
    emitStorageChanged: false,
  });
  const ctrlExt = createChromeBackgroundController(fakeExt.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrlExt.destroy());
  ctrlExt.start();
  await ctrlExt.applyProxyConfig();

  const origExtGet = fakeExt.chromeApi.storage.local.get.bind(fakeExt.chromeApi.storage.local);
  let extRaceInjected = false;
  fakeExt.chromeApi.storage.local.get = async (keys) => {
    if (!extRaceInjected && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
      extRaceInjected = true;
      await fakeExt.chromeApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: {} });
    }
    return origExtGet(keys);
  };

  fakeExt.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "beta", apex: "p.hogpen.network", port: 54302, up: true }],
  });
  await ctrlExt.applyProxyConfig();
  assert.equal(extRaceInjected, true);
  assert.deepEqual(fakeExt.storage[STORAGE_KEYS.enabledZones], {});
  assert.deepEqual(
    fakeExt.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
    [{ [STORAGE_KEYS.enabledZones]: {} }],
  );
});

test("Chrome blocks pending_delete pens from routing when proxy_port is null or stale port is present", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);

  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: {
        "dying.p.hogpen.network": true,
        "stale.p.hogpen.network": true,
        "live.p.hogpen.network": true,
      },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [
      { pen: "dying", apex: "p.hogpen.network", status: "pending_delete", proxy_port: null },
      { pen: "stale", apex: "p.hogpen.network", status: "pending_delete", port: 54399, up: true },
      { pen: "live", apex: "p.hogpen.network", port: 54301, up: true },
    ],
  });
  await ctrl.applyProxyConfig();

  const byZone = Object.fromEntries(ctrl.state.entries.map((e) => [e.zone, e]));
  assert.equal(byZone["dying.p.hogpen.network"].routeStatus, "down");
  assert.equal(byZone["dying.p.hogpen.network"].target, "PROXY 127.0.0.1:1");
  assert.equal(byZone["dying.p.hogpen.network"].port, 0);
  assert.equal(byZone["stale.p.hogpen.network"].routeStatus, "down");
  assert.equal(byZone["stale.p.hogpen.network"].target, "PROXY 127.0.0.1:1");
  assert.equal(byZone["stale.p.hogpen.network"].port, 0);
  assert.equal(byZone["live.p.hogpen.network"].routeStatus, "active");

  const ctx = {};
  vm.runInNewContext(fake.pacCalls.at(-1).value.pacScript.data, ctx);
  assert.equal(
    ctx.FindProxyForURL("https://app--dying.p.hogpen.network/", "app--dying.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    ctx.FindProxyForURL("https://app--stale.p.hogpen.network/", "app--stale.p.hogpen.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    ctx.FindProxyForURL("https://app--live.p.hogpen.network/", "app--live.p.hogpen.network"),
    "PROXY 127.0.0.1:54301",
  );

  // Still present in snap.pens so not pruned yet.
  assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], {
    "dying.p.hogpen.network": true,
    "stale.p.hogpen.network": true,
    "live.p.hogpen.network": true,
  });
});
