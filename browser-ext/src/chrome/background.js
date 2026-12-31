import {
  createStorageChangedListener,
  enqueueZoneToggle,
  flushPendingZoneToggles,
  loadPrefs,
  notifyPopup,
  reconcileSnapshotRoutes,
} from "./background_common.js";
import { NATIVE_HOST, STORAGE_KEYS } from "./constants.js";
import { buildPACScript } from "./pac.js";
import {
  applyBadge,
  createInitialState,
  createSerializedRunner,
  formatErrorMessage,
} from "./state.js";

export const PROXY_ERROR_COOLDOWN_MS = 5000;
export const REFRESH_WAIT_TIMEOUT_MS = 2500;
export const RECONNECT_BASE_MS = 5000;
export const RECONNECT_MAX_MS = 60000;

const HOST_MISSING_RE = /not found|does not exist|not registered/i;

export function createChromeBackgroundController(chromeApi, opts = {}) {
  const proxyErrorCooldownMs = opts.proxyErrorCooldownMs ?? PROXY_ERROR_COOLDOWN_MS;
  const refreshWaitTimeoutMs = opts.refreshWaitTimeoutMs ?? REFRESH_WAIT_TIMEOUT_MS;
  const reconnectBaseMs = opts.reconnectBaseMs ?? RECONNECT_BASE_MS;
  const reconnectMaxMs = opts.reconnectMaxMs ?? RECONNECT_MAX_MS;
  const nowFn = opts.now ?? (() => Date.now());
  const setTimer = opts.setTimeout ?? setTimeout;
  const clearTimer = opts.clearTimeout ?? clearTimeout;

  let nativePort = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  let hostMissing = false;
  let lastSnapshot = null;
  let lastProxyErrorRefreshAt = 0;
  let nativeReplySeq = 0;
  let pendingRefreshWaiters = [];
  const pendingZoneToggles = [];
  let destroyed = false;
  const state = createInitialState("chrome");

  const pushState = () => notifyPopup(chromeApi.runtime, state);
  const updateBadge = () => applyBadge(chromeApi.action, state);

  function settleRefreshWaiters(completedSeq) {
    if (pendingRefreshWaiters.length === 0) return;
    const remaining = [];
    for (const w of pendingRefreshWaiters) {
      if (w.wantSeq <= completedSeq) {
        w.resolve();
      } else {
        remaining.push(w);
      }
    }
    pendingRefreshWaiters = remaining;
  }

  function waitForNativeUpdate(timeoutMs = refreshWaitTimeoutMs) {
    const wantSeq = nativeReplySeq + 1;
    return new Promise((resolve) => {
      let settled = false;
      const entry = {
        wantSeq,
        resolve: () => {
          if (settled) return;
          settled = true;
          clearTimer(timer);
          const idx = pendingRefreshWaiters.indexOf(entry);
          if (idx !== -1) pendingRefreshWaiters.splice(idx, 1);
          resolve();
        },
      };
      const timer = setTimer(entry.resolve, timeoutMs);
      pendingRefreshWaiters.push(entry);
    });
  }

  // Serialize proxy settings updates so concurrent startup, storage, and native
  // host events cannot race and overwrite newer state with stale PAC data.
  const applyProxyConfig = createSerializedRunner(applyProxyConfigOnce, (err) => {
    state.proxyError = formatErrorMessage(err);
    updateBadge();
    pushState();
  });

  async function applyProxyConfigOnce() {
    const prefs = await loadPrefs(chromeApi.storage.local, { includeOSProxy: true });
    await flushPendingZoneToggles(chromeApi.storage.local, prefs, pendingZoneToggles);
    state.paused = prefs.paused;
    state.allowOSProxyOverride = prefs.allowOSProxyOverride;

    let snap = null;
    let routes = {};
    let nextEntries = [];
    if (lastSnapshot) {
      const reconciled = await reconcileSnapshotRoutes(
        chromeApi.storage.local,
        lastSnapshot,
        prefs,
        pendingZoneToggles,
      );
      snap = reconciled.snap;
      nextEntries = reconciled.entries;
      routes = reconciled.routes;
      state.pslListed = reconciled.pslListed;
      state.multiPenWarning = reconciled.multiPenWarning;
      state.osProxyConflict = snap.osProxyConflict;
      state.osProxyKind = snap.osProxyKind;
      if (
        snap.osProxyConflict !== prefs.lastKnownOSProxyConflict ||
        snap.osProxyKind !== prefs.lastKnownOSProxyKind
      ) {
        await chromeApi.storage.local.set({
          [STORAGE_KEYS.lastKnownOSProxyConflict]: snap.osProxyConflict,
          [STORAGE_KEYS.lastKnownOSProxyKind]: snap.osProxyKind,
        });
      }
    } else {
      state.osProxyConflict = prefs.lastKnownOSProxyConflict;
      state.osProxyKind = prefs.lastKnownOSProxyKind;
      state.pslListed = false;
      state.multiPenWarning = false;
    }

    // Inspect levelOfControl before writing chrome.proxy.settings so we never
    // silently override another VPN/proxy extension or organization policy.
    const current = await chromeApi.proxy.settings.get({});
    if (current.levelOfControl === "controlled_by_other_extensions") {
      state.entries = nextEntries;
      state.proxyError = "";
      state.conflict = "other_extension";
      state.conflictDetail = "Another browser extension controls proxy settings in this profile.";
      updateBadge();
      pushState();
      return;
    }
    if (current.levelOfControl === "not_controllable") {
      state.entries = nextEntries;
      state.proxyError = "";
      state.conflict = "policy";
      state.conflictDetail = "Browser proxy settings are locked by an organization policy.";
      updateBadge();
      pushState();
      return;
    }
    const osProxyActive = snap ? snap.osProxyConflict : prefs.lastKnownOSProxyConflict;
    const osProxyKind = snap ? snap.osProxyKind : prefs.lastKnownOSProxyKind;
    if (osProxyActive && !prefs.allowOSProxyOverride) {
      // Step aside so a corporate OS proxy is not overridden with DIRECT.
      await chromeApi.proxy.settings.clear({ scope: "regular" });
      state.entries = nextEntries;
      state.proxyError = "";
      state.conflict = "os_proxy";
      state.conflictDetail = osProxyKind || "non-Hogman OS proxy";
      updateBadge();
      pushState();
      return;
    }

    // Always fail closed in every controllable state (including no host, zero pens,
    // paused, or all pens disabled in this profile): buildPACScript({}) routes
    // p.hogpen.network and *.p.hogpen.network to 127.0.0.1:1 while keeping
    // ordinary browsing DIRECT.
    const pacData = buildPACScript(routes);
    await chromeApi.proxy.settings.set({
      value: {
        mode: "pac_script",
        pacScript: { data: pacData, mandatory: true },
      },
      scope: "regular",
    });
    state.entries = nextEntries;
    state.conflict = "";
    state.conflictDetail = "";
    state.proxyError = "";
    updateBadge();
    pushState();
  }

  function scheduleReconnect() {
    if (destroyed || hostMissing || reconnectTimer) return;
    const exp = Math.min(reconnectAttempts, 4);
    const delay = Math.min(reconnectBaseMs * (1 << exp), reconnectMaxMs);
    reconnectAttempts++;
    reconnectTimer = setTimer(() => {
      reconnectTimer = null;
      if (!destroyed) connectWatch();
    }, delay);
  }

  function connectWatch() {
    if (destroyed || nativePort) return;
    if (reconnectTimer) {
      clearTimer(reconnectTimer);
      reconnectTimer = null;
    }
    try {
      const port = chromeApi.runtime.connectNative(NATIVE_HOST);
      nativePort = port;
      state.connected = true;
      state.nativeError = "";

      port.onMessage.addListener((msg) => {
        if (nativePort !== port) return;
        const seq = ++nativeReplySeq;
        if (msg && msg.ok) {
          hostMissing = false;
          reconnectAttempts = 0;
          lastSnapshot = msg;
          state.nativeError = "";
          applyProxyConfig().finally(() => settleRefreshWaiters(seq));
        } else {
          state.nativeError = msg && msg.error ? String(msg.error) : "unexpected native host response";
          updateBadge();
          pushState();
          settleRefreshWaiters(seq);
        }
      });

      port.onDisconnect.addListener(() => {
        if (nativePort !== port) return;
        const seq = ++nativeReplySeq;
        const errMsg = chromeApi.runtime.lastError
          ? chromeApi.runtime.lastError.message
          : "native host disconnected";
        nativePort = null;
        lastSnapshot = null;
        state.connected = false;
        state.nativeError = errMsg;
        // If the native host was uninstalled/missing, clear any persisted OS proxy
        // conflict flag so Chrome does not stay stepped aside forever, and stop
        // respawning in a tight loop until the user opens the popup or triggers a retry.
        hostMissing = HOST_MISSING_RE.test(errMsg);
        const prep = hostMissing
          ? Promise.resolve(
              chromeApi.storage.local.remove([
                STORAGE_KEYS.lastKnownOSProxyConflict,
                STORAGE_KEYS.lastKnownOSProxyKind,
              ]),
            ).catch(() => {})
          : Promise.resolve();
        prep
          .then(() => applyProxyConfig())
          .finally(() => settleRefreshWaiters(seq));
        if (!hostMissing) {
          scheduleReconnect();
        }
      });

      port.postMessage({ op: "watch" });
    } catch (err) {
      const seq = ++nativeReplySeq;
      const errMsg = formatErrorMessage(err);
      nativePort = null;
      lastSnapshot = null;
      state.connected = false;
      state.nativeError = errMsg;
      hostMissing = HOST_MISSING_RE.test(errMsg);
      applyProxyConfig().finally(() => settleRefreshWaiters(seq));
      if (!hostMissing) {
        scheduleReconnect();
      }
    }
  }

  async function refreshNow() {
    hostMissing = false;
    reconnectAttempts = 0;
    const wait = waitForNativeUpdate();
    if (nativePort) {
      try {
        nativePort.postMessage({ op: "list_pens" });
        await wait;
        return;
      } catch (_) {
        nativePort = null;
      }
    }
    connectWatch();
    await wait;
  }

  async function hydrateForGetState() {
    if (!lastSnapshot) {
      if (!nativePort) {
        hostMissing = false;
        const wait = waitForNativeUpdate();
        connectWatch();
        await wait;
      } else if (!state.nativeError) {
        // Initial watch snapshot is still in flight on cold start/reconnect;
        // wait briefly so the popup does not flash "No pens found".
        await waitForNativeUpdate();
      }
    }
    await applyProxyConfig();
  }

  function setZoneEnabled(zone, enabled) {
    enqueueZoneToggle(pendingZoneToggles, zone, enabled);
    return applyProxyConfig();
  }

  function handleMessage(msg, _sender, sendResponse) {
    if (!msg || typeof msg !== "object") return false;
    const reply = (promise) => {
      promise.then(() => sendResponse({ state })).catch(() => sendResponse({ state }));
      return true;
    };
    if (msg.type === "get_state") return reply(hydrateForGetState());
    if (msg.type === "refresh") return reply(refreshNow().then(() => applyProxyConfig()));
    if (msg.type === "setZoneEnabled") return reply(setZoneEnabled(msg.zone, msg.enabled));
    return false;
  }

  function handleProxyError() {
    // Wakes a sleeping worker when an unmapped *.p.hogpen.network hits fail-closed,
    // throttled so repeated subresource errors do not hammer the native host.
    const now = nowFn();
    if (now - lastProxyErrorRefreshAt < proxyErrorCooldownMs) return;
    lastProxyErrorRefreshAt = now;
    refreshNow().catch(() => {});
  }

  function start() {
    const resetAndConnect = () => {
      hostMissing = false;
      reconnectAttempts = 0;
      applyProxyConfig().catch(() => {});
      connectWatch();
    };
    chromeApi.runtime.onInstalled.addListener(resetAndConnect);
    chromeApi.runtime.onStartup.addListener(resetAndConnect);
    chromeApi.proxy.onProxyError.addListener(handleProxyError);
    chromeApi.storage.onChanged.addListener(
      createStorageChangedListener(
        [STORAGE_KEYS.paused, STORAGE_KEYS.enabledZones, STORAGE_KEYS.allowOSProxyOverride],
        () => applyProxyConfig().catch(() => {}),
      ),
    );
    chromeApi.runtime.onMessage.addListener(handleMessage);

    applyProxyConfig().catch(() => {});
    connectWatch();
  }

  function destroy() {
    destroyed = true;
    if (reconnectTimer) {
      clearTimer(reconnectTimer);
      reconnectTimer = null;
    }
    settleRefreshWaiters(Number.MAX_SAFE_INTEGER);
    nativePort = null;
  }

  return {
    state,
    applyProxyConfig,
    connectWatch,
    refreshNow,
    setZoneEnabled,
    handleMessage,
    handleProxyError,
    start,
    destroy,
  };
}

if (typeof chrome !== "undefined" && chrome?.runtime && chrome?.proxy) {
  createChromeBackgroundController(chrome).start();
}
