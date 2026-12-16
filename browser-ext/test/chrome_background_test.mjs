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
} = {}) {
  const storage = { ...initialStorage };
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
          Object.assign(storage, obj);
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
      [STORAGE_KEYS.enabledZones]: { "alpha.pens.hogman.network": true },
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

  // Deliver snapshot asynchronously.
  setTimeout(() => {
    fake.ports[0].emitMessage({
      ok: true,
      pens: [{ zone: "alpha.pens.hogman.network", port: 18001, up: true, hosted: true }],
    });
  }, 15);

  await replyDone;
  assert.equal(replied.state.entries.length, 1);
  assert.equal(replied.state.entries[0].zone, "alpha.pens.hogman.network");
  assert.equal(replied.state.entries[0].routeStatus, "active");
  assert.ok(fake.pacCalls.at(-1).value.pacScript.data.includes("PROXY 127.0.0.1:18001"));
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

test("Chrome background gates admin PAC route behind per-profile enablement and clears when paused or disconnected", async (t) => {
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
  const fake = makeFakeChrome();
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  fake.ports[0].emitMessage({
    ok: true,
    admin_host: "admin-k7m3x5p2q4w6.pens.hogman.network",
    admin_port: 18444,
    pens: [{ zone: "alpha.pens.hogman.network", port: 18444, up: true, hosted: true }],
  });
  await ctrl.applyProxyConfig();

  // Zero-pen profile with allowDashboard=false MUST fail closed on admin_host!
  assert.equal(ctrl.state.adminHost, "admin-k7m3x5p2q4w6.pens.hogman.network");
  assert.equal(ctrl.state.adminPort, 18444);
  assert.equal(ctrl.state.dashboardAllowed, false);
  const pacZeroPen = fake.pacCalls.at(-1).value.pacScript.data;
  assert.ok(!pacZeroPen.includes("admin-k7m3x5p2q4w6.pens.hogman.network"));
  assert.ok(!pacZeroPen.includes("18444"));

  // Explicit per-profile allowDashboard enables admin PAC route while pens remain blocked.
  fake.storage[STORAGE_KEYS.allowDashboard] = true;
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.dashboardAllowed, true);
  const pacOptIn = fake.pacCalls.at(-1).value.pacScript.data;
  assert.ok(pacOptIn.includes('"admin-k7m3x5p2q4w6.pens.hogman.network"'));
  assert.ok(pacOptIn.includes('"PROXY 127.0.0.1:18444"'));

  // Turning off allowDashboard and enabling a pen in this profile also enables admin PAC route.
  fake.storage[STORAGE_KEYS.allowDashboard] = false;
  fake.storage[STORAGE_KEYS.enabledZones] = { "alpha.pens.hogman.network": true };
  await ctrl.applyProxyConfig();
  assert.equal(ctrl.state.dashboardAllowed, true);
  const pacActive = fake.pacCalls.at(-1).value.pacScript.data;
  assert.ok(pacActive.includes('"admin-k7m3x5p2q4w6.pens.hogman.network"'));
  assert.ok(pacActive.includes('"PROXY 127.0.0.1:18444"'));

  // Pausing removes admin route from PAC (fail closed).
  fake.storage[STORAGE_KEYS.paused] = true;
  await ctrl.applyProxyConfig();
  const pacPaused = fake.pacCalls.at(-1).value.pacScript.data;
  assert.ok(!pacPaused.includes("admin-k7m3x5p2q4w6.pens.hogman.network"));
  assert.ok(!pacPaused.includes("18444"));

  // Disconnect clears adminHost/adminPort in state.
  fake.storage[STORAGE_KEYS.paused] = false;
  fake.ports[0].emitDisconnect("native host exited");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(ctrl.state.adminHost, "");
  assert.equal(ctrl.state.adminPort, 0);
});

test("Chrome background enforces v2Only fail-closed multi-label routing and supports digit-leading V2 pen 42farm", async (t) => {
  const vm = await import("node:vm");
  const { createChromeBackgroundController } = await loadChromeBackgroundModule(t);
  const fake = makeFakeChrome({
    initialStorage: {
      [STORAGE_KEYS.enabledZones]: { "42farm.pens.hogman.network": true },
    },
  });
  const ctrl = createChromeBackgroundController(fake.chromeApi, { refreshWaitTimeoutMs: 100 });
  t.after(() => ctrl.destroy());

  ctrl.connectWatch();
  fake.ports[0].emitMessage({
    ok: true,
    version: "2",
    pens: [{ pen: "42farm", apex: "pens.hogman.network", port: 54321, up: true }],
  });
  await ctrl.applyProxyConfig();

  const pacData = fake.pacCalls.at(-1).value.pacScript.data;
  assert.ok(pacData.includes("var V2_ONLY = true;"), "V2 snapshot must enable v2Only in PAC");
  const ctx = { dnsDomainIs: (h, d) => h.endsWith(d) };
  vm.runInNewContext(pacData, ctx);
  assert.equal(
    ctx.FindProxyForURL("https://app--42farm.pens.hogman.network/", "app--42farm.pens.hogman.network"),
    "PROXY 127.0.0.1:54321",
  );
  assert.equal(
    ctx.FindProxyForURL("https://home.42farm.pens.hogman.network/", "home.42farm.pens.hogman.network"),
    "PROXY 127.0.0.1:1",
  );
  assert.equal(
    ctx.FindProxyForURL("https://a.b--42farm.pens.hogman.network/", "a.b--42farm.pens.hogman.network"),
    "PROXY 127.0.0.1:1",
  );
});
