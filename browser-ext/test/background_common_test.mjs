import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  createStorageChangedListener,
  enqueueZoneToggle,
  flushPendingZoneToggles,
  isPlainObject,
  loadPrefs,
  normalizePendingDeleteSnapshot,
  notifyPopup,
  pruneEnabledZones,
  reconcileSnapshotRoutes,
  syncWebRtcPrivacyPolicy,
} from "../src/shared/background_common.js";
import { FAIL_CLOSED_PROXY, STORAGE_KEYS } from "../src/shared/constants.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

export async function loadBackgroundModule(t, target) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `hogman-ext-${target}-`));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.cpSync(path.join(SRC_DIR, "shared"), dir, { recursive: true });
  fs.cpSync(path.join(SRC_DIR, target), dir, { recursive: true });
  return import(pathToFileURL(path.join(dir, "background.js")).href);
}

export function createFakeStorage({ initialStorage = {}, emitStorageChanged = false } = {}) {
  const storage = { ...initialStorage };
  const storageSetCalls = [];
  const listeners = [];

  const storageApi = {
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
          for (const fn of [...listeners]) {
            fn(changes, "local");
          }
        }
      },
      async remove(keys) {
        const arr = Array.isArray(keys) ? keys : [keys];
        for (const k of arr) delete storage[k];
      },
    },
    onChanged: { addListener: (fn) => listeners.push(fn) },
  };

  return { storage, storageSetCalls, listeners, storageApi };
}

export function createFakeAction() {
  const badge = { text: "", color: "" };
  const actionApi = {
    setBadgeText({ text }) {
      badge.text = text;
    },
    setBadgeBackgroundColor({ color }) {
      badge.color = color;
    },
  };
  return { badge, actionApi };
}

export function v2Snapshot(pens, extra = {}) {
  return { ok: true, version: "2", pens, ...extra };
}

/**
 * Registers the shared end-to-end reconciliation, auto-enable, pruning, concurrent
 * toggle/write race, and pending_delete test suite against either Chrome or Firefox.
 */
export function registerSharedReconciliationTests(browserLabel, adapter) {
  test(`${browserLabel} fresh profile auto-enables sole active pen, avoids storage.onChanged loops, and respects uncheck/multi-pen`, async (t) => {
    const h = await adapter.create(t, { emitStorageChanged: true });
    await adapter.deliver(h, v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]));
    await new Promise((r) => setTimeout(r, 10));

    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
    assert.equal(
      h.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
      1,
      "must persist enabledZones exactly once without a storage.onChanged write loop",
    );
    assert.equal(h.state.entries[0].allowedByProfile, true);
    assert.equal(h.state.entries[0].routeStatus, "active");
    await adapter.assertRoutesTo(h, "https://app--alpha.p.hogpen.network/", 54301);

    // Gaining a 2nd pen keeps 1st enabled and 2nd blocked.
    await adapter.deliver(
      h,
      v2Snapshot([
        { pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true },
        { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
      ]),
    );
    await adapter.assertRoutesTo(h, "https://app--alpha.p.hogpen.network/", 54301);
    await adapter.assertBlocked(h, "https://app--beta.p.hogpen.network/");
    assert.equal(h.state.multiPenWarning, false);
    assert.equal(h.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);

    // User unchecks sole pen -> persists {} -> refresh & simulated restart keep it blocked.
    await h.storageLocal.set({ [STORAGE_KEYS.enabledZones]: {} });
    await adapter.deliver(h, v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]));
    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], {});
    assert.equal(h.state.entries[0].allowedByProfile, false);
    assert.equal(h.state.entries[0].routeStatus, "disabled");
    await adapter.assertBlocked(h, "https://app--alpha.p.hogpen.network/");

    const hRestart = await adapter.create(t, {
      initialStorage: structuredClone(h.storage),
      emitStorageChanged: true,
    });
    await adapter.deliver(hRestart, v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]));
    assert.deepEqual(hRestart.storage[STORAGE_KEYS.enabledZones], {});
    assert.equal(hRestart.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);
    await adapter.assertBlocked(hRestart, "https://app--alpha.p.hogpen.network/");
  });

  test(`${browserLabel} fresh profile handles 0->1 pen transition, 2+ pens fail-closed, and 1 non-active pen safely`, async (t) => {
    const hZero = await adapter.create(t, { emitStorageChanged: true });
    await adapter.deliver(hZero, v2Snapshot([]));
    assert.equal(hZero.storage[STORAGE_KEYS.enabledZones], undefined);
    assert.equal(hZero.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 0);

    await adapter.deliver(hZero, v2Snapshot([{ pen: "first", apex: "p.hogpen.network", port: 54305, up: true }]));
    assert.deepEqual(hZero.storage[STORAGE_KEYS.enabledZones], { "first.p.hogpen.network": true });
    await adapter.assertRoutesTo(hZero, "https://app--first.p.hogpen.network/", 54305);

    const hTwo = await adapter.create(t, { emitStorageChanged: true });
    await adapter.deliver(
      hTwo,
      v2Snapshot([
        { pen: "alpha", apex: "p.hogpen.network", port: 54311, up: true },
        { pen: "beta", apex: "p.hogpen.network", port: 54312, up: true },
      ]),
    );
    assert.deepEqual(hTwo.storage[STORAGE_KEYS.enabledZones], {});
    assert.equal(hTwo.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length, 1);
    await adapter.assertBlocked(hTwo, "https://app--alpha.p.hogpen.network/");
    await adapter.assertBlocked(hTwo, "https://app--beta.p.hogpen.network/");

    const hMixed = await adapter.create(t, { emitStorageChanged: true });
    await adapter.deliver(
      hMixed,
      v2Snapshot([
        { pen: "alpha", apex: "p.hogpen.network", port: 54311, up: true },
        { pen: "icy", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
      ]),
    );
    assert.deepEqual(hMixed.storage[STORAGE_KEYS.enabledZones], {});
    await adapter.assertBlocked(hMixed, "https://app--alpha.p.hogpen.network/");

    const hNonActive = await adapter.create(t, { emitStorageChanged: true });
    for (const pen of [
      { pen: "quar", apex: "p.hogpen.network", port: 0, up: false, quarantined: true },
      { pen: "icy", apex: "p.hogpen.network", port: 54320, up: true, frozen: true },
      { pen: "down", apex: "p.hogpen.network", port: 0, up: false },
    ]) {
      await adapter.deliver(hNonActive, v2Snapshot([pen]));
      assert.equal(hNonActive.storage[STORAGE_KEYS.enabledZones], undefined);
      assert.equal(hNonActive.state.entries[0].allowedByProfile, false);
      await adapter.assertBlocked(hNonActive, `https://app--${pen.pen}.p.hogpen.network/`);
    }
  });

  test(`${browserLabel} prunes removed pen zones, preserves remaining state, and keeps sole remaining disabled pen off`, async (t) => {
    const h = await adapter.create(t, {
      initialStorage: {
        [STORAGE_KEYS.enabledZones]: {
          "alpha.p.hogpen.network": true,
          "beta.p.hogpen.network": true,
        },
      },
      emitStorageChanged: true,
    });
    await adapter.deliver(
      h,
      v2Snapshot([
        { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
        { pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true },
      ]),
    );
    await new Promise((r) => setTimeout(r, 10));

    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], { "beta.p.hogpen.network": true });
    assert.equal(
      h.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c).length,
      1,
      "pruning must persist exactly once without a storage.onChanged write loop",
    );
    await adapter.assertBlocked(h, "https://app--alpha.p.hogpen.network/");
    await adapter.assertRoutesTo(h, "https://app--beta.p.hogpen.network/", 54302);
    await adapter.assertBlocked(h, "https://app--gamma.p.hogpen.network/");

    await adapter.deliver(h, v2Snapshot([{ pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true }]));
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], {});
    assert.equal(h.state.entries[0].allowedByProfile, false);
    assert.equal(h.state.entries[0].routeStatus, "disabled");
    await adapter.assertBlocked(h, "https://app--gamma.p.hogpen.network/");

    const hFresh = await adapter.create(t, {
      initialStorage: { [STORAGE_KEYS.enabledZones]: null },
      emitStorageChanged: true,
    });
    await adapter.deliver(hFresh, v2Snapshot([{ pen: "solo", apex: "p.hogpen.network", port: 54309, up: true }]));
    assert.deepEqual(hFresh.storage[STORAGE_KEYS.enabledZones], { "solo.p.hogpen.network": true });
  });

  test(`${browserLabel} pruning respects concurrent setZoneEnabled toggles and external writes`, async (t) => {
    const h = await adapter.create(t, {
      initialStorage: {
        [STORAGE_KEYS.enabledZones]: {
          "alpha.p.hogpen.network": true,
          "beta.p.hogpen.network": true,
        },
      },
      emitStorageChanged: true,
    });
    const origGet = h.storageLocal.get.bind(h.storageLocal);
    let togglePromise = null;
    h.storageLocal.get = async (keys) => {
      if (!togglePromise && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
        togglePromise = adapter.sendSetZoneEnabled(h, "gamma.p.hogpen.network", true);
      }
      return origGet(keys);
    };
    await adapter.deliver(
      h,
      v2Snapshot([
        { pen: "beta", apex: "p.hogpen.network", port: 54302, up: true },
        { pen: "gamma", apex: "p.hogpen.network", port: 54303, up: true },
      ]),
    );
    assert.ok(togglePromise, "expected concurrent toggle during prune re-read");
    await togglePromise;
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], {
      "beta.p.hogpen.network": true,
      "gamma.p.hogpen.network": true,
    });

    const hExt = await adapter.create(t, {
      initialStorage: {
        [STORAGE_KEYS.enabledZones]: {
          "alpha.p.hogpen.network": true,
          "beta.p.hogpen.network": true,
        },
      },
      emitStorageChanged: false,
    });
    const origExtGet = hExt.storageLocal.get.bind(hExt.storageLocal);
    let extRaceInjected = false;
    hExt.storageLocal.get = async (keys) => {
      if (!extRaceInjected && keys.length === 1 && keys[0] === STORAGE_KEYS.enabledZones) {
        extRaceInjected = true;
        await hExt.storageLocal.set({ [STORAGE_KEYS.enabledZones]: {} });
      }
      return origExtGet(keys);
    };
    await adapter.deliver(hExt, v2Snapshot([{ pen: "beta", apex: "p.hogpen.network", port: 54302, up: true }]));
    assert.equal(extRaceInjected, true);
    assert.deepEqual(hExt.storage[STORAGE_KEYS.enabledZones], {});
    assert.deepEqual(
      hExt.storageSetCalls.filter((c) => STORAGE_KEYS.enabledZones in c),
      [{ [STORAGE_KEYS.enabledZones]: {} }],
    );
  });

  test(`${browserLabel} blocks pending_delete pens when proxy_port is null or stale port is present`, async (t) => {
    const h = await adapter.create(t, {
      initialStorage: {
        [STORAGE_KEYS.enabledZones]: {
          "dying.p.hogpen.network": true,
          "stale.p.hogpen.network": true,
          "live.p.hogpen.network": true,
        },
      },
    });
    await adapter.deliver(
      h,
      v2Snapshot([
        { pen: "dying", apex: "p.hogpen.network", status: "pending_delete", proxy_port: null },
        { pen: "stale", apex: "p.hogpen.network", status: "pending_delete", port: 54399, up: true },
        { pen: "live", apex: "p.hogpen.network", port: 54301, up: true },
      ]),
    );
    const byZone = Object.fromEntries(h.state.entries.map((e) => [e.zone, e]));
    assert.equal(byZone["dying.p.hogpen.network"].routeStatus, "down");
    assert.equal(byZone["dying.p.hogpen.network"].target, FAIL_CLOSED_PROXY);
    assert.equal(byZone["dying.p.hogpen.network"].port, 0);
    assert.equal(byZone["stale.p.hogpen.network"].routeStatus, "down");
    assert.equal(byZone["stale.p.hogpen.network"].target, FAIL_CLOSED_PROXY);
    assert.equal(byZone["stale.p.hogpen.network"].port, 0);
    assert.equal(byZone["live.p.hogpen.network"].routeStatus, "active");

    await adapter.assertBlocked(h, "https://app--dying.p.hogpen.network/");
    await adapter.assertBlocked(h, "https://app--stale.p.hogpen.network/");
    await adapter.assertRoutesTo(h, "https://app--live.p.hogpen.network/", 54301);
    assert.deepEqual(h.storage[STORAGE_KEYS.enabledZones], {
      "dying.p.hogpen.network": true,
      "stale.p.hogpen.network": true,
      "live.p.hogpen.network": true,
    });
  });
}

const IS_DIRECT_RUN =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (IS_DIRECT_RUN) {
  test("background_common helpers validate objects, prune zones, normalize pending_delete, and filter storage changes", async () => {
    assert.equal(isPlainObject({}), true);
    assert.equal(isPlainObject(null), false);
    assert.equal(isPlainObject([]), false);

    assert.deepEqual(
      pruneEnabledZones([{ zone: "a.p.hogpen.network" }], {
        "a.p.hogpen.network": true,
        "stale.p.hogpen.network": true,
      }),
      { enabledZones: { "a.p.hogpen.network": true }, pruned: true },
    );

    const raw = v2Snapshot([
      { pen: "a", apex: "p.hogpen.network", status: "pending_delete", port: 54301, up: true },
      { pen: "b", apex: "p.hogpen.network", port: 54302, up: true },
    ]);
    const normalized = normalizePendingDeleteSnapshot(raw);
    assert.equal(normalized.pens[0].port, 0);
    assert.equal(normalized.pens[0].up, false);
    assert.equal(normalized.pens[1].port, 54302);

    const queue = [];
    enqueueZoneToggle(queue, "alpha.p.hogpen.network", true);
    enqueueZoneToggle(queue, "__proto__", true);
    enqueueZoneToggle(queue, "evil.example", true);
    assert.deepEqual(queue, [{ zone: "alpha.p.hogpen.network", enabled: true }]);

    const fake = createFakeStorage({
      initialStorage: {
        [STORAGE_KEYS.paused]: true,
        [STORAGE_KEYS.allowOSProxyOverride]: true,
        [STORAGE_KEYS.lastKnownOSProxyKind]: "PAC",
      },
    });
    const prefs = await loadPrefs(fake.storageApi.local, { includeOSProxy: true });
    assert.equal(prefs.paused, true);
    assert.equal(prefs.allowOSProxyOverride, true);
    assert.equal(prefs.lastKnownOSProxyKind, "PAC");
    await flushPendingZoneToggles(fake.storageApi.local, prefs, queue);
    assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });

    let fired = 0;
    const listener = createStorageChangedListener([STORAGE_KEYS.paused], () => fired++);
    listener({ [STORAGE_KEYS.paused]: { newValue: true } }, "sync");
    listener({ [STORAGE_KEYS.enabledZones]: { newValue: {} } }, "local");
    listener({ [STORAGE_KEYS.paused]: { newValue: false } }, "local");
    assert.equal(fired, 1);

    const pushed = [];
    notifyPopup({ sendMessage: async (m) => pushed.push(m) }, { connected: true });
    assert.equal(pushed.length, 1);
    assert.equal(pushed[0].type, "state_updated");
  });

  test("reconcileSnapshotRoutes respects paused state, sole-pen auto-enable, and pending toggle guard", async () => {
    const fake = createFakeStorage();
    const prefs = await loadPrefs(fake.storageApi.local);
    const pending = [];
    const res = await reconcileSnapshotRoutes(
      fake.storageApi.local,
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]),
      prefs,
      pending,
    );
    assert.deepEqual(fake.storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
    assert.equal(res.routes["alpha.p.hogpen.network"], "PROXY 127.0.0.1:54301");

    const pausedRes = await reconcileSnapshotRoutes(
      fake.storageApi.local,
      v2Snapshot([{ pen: "alpha", apex: "p.hogpen.network", port: 54301, up: true }]),
      { ...prefs, paused: true, enabledZones: { "alpha.p.hogpen.network": true } },
      pending,
    );
    assert.deepEqual(pausedRes.routes, {});
  });

  test("loadPrefs normalizes activeExit and syncWebRtcPrivacyPolicy enforces levelOfControl", async () => {
    const fakeValid = createFakeStorage({
      initialStorage: {
        [STORAGE_KEYS.activeExit]: { pen: "HOME-PEN", name: "HOME-EXIT" },
      },
    });
    assert.deepEqual((await loadPrefs(fakeValid.storageApi.local)).activeExit, {
      pen: "home-pen",
      name: "home-exit",
    });

    const fakeBad = createFakeStorage({
      initialStorage: {
        [STORAGE_KEYS.activeExit]: { pen: "../evil", name: "exit" },
      },
    });
    assert.equal((await loadPrefs(fakeBad.storageApi.local)).activeExit, null);

    // Without privacy API or permission -> webrtcProtected: false, no calls.
    assert.deepEqual(await syncWebRtcPrivacyPolicy({}, true), { webrtcProtected: false });
    let setCalls = 0;
    let clearCalls = 0;
    let hasPrivacy = false;
    let loc = "controllable_by_this_extension";
    const api = {
      permissions: {
        async contains(q) {
          return Boolean(hasPrivacy && q.permissions?.includes("privacy"));
        },
      },
      privacy: {
        network: {
          webRTCIPHandlingPolicy: {
            async get() {
              return { levelOfControl: loc };
            },
            async set(arg) {
              assert.equal(arg.value, "disable_non_proxied_udp");
              setCalls++;
              loc = "controlled_by_this_extension";
            },
            async clear() {
              clearCalls++;
              loc = "controllable_by_this_extension";
            },
          },
        },
      },
    };
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, true), { webrtcProtected: false });
    assert.equal(setCalls, 0);

    hasPrivacy = true;
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, true), { webrtcProtected: true });
    assert.equal(setCalls, 1);

    // Turning off clears ONLY when controlled_by_this_extension.
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, false), { webrtcProtected: false });
    assert.equal(clearCalls, 1);
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, false), { webrtcProtected: false });
    assert.equal(clearCalls, 1);

    // Never clobber another extension or org policy.
    loc = "controlled_by_other_extensions";
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, true), { webrtcProtected: false });
    assert.equal(setCalls, 1);
    assert.deepEqual(await syncWebRtcPrivacyPolicy(api, false), { webrtcProtected: false });
    assert.equal(clearCalls, 1);
  });
}
