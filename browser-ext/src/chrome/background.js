import { NATIVE_HOST, STORAGE_KEYS } from "./constants.js";
import {
  buildPACScript,
  computeEffectiveRoutes,
  isValidV2Zone,
  maybeAutoEnableSolePen,
  normalizeHost,
  sanitizeNativeSnapshot,
  shouldWarnMultiPenPrePsl,
} from "./pac.js";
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

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function pruneEnabledZones(pens, enabledZones) {
  if (!isPlainObject(enabledZones)) {
    return { enabledZones, pruned: false };
  }
  const liveZones = new Set(pens.map((p) => p.zone));
  const next = {};
  let pruned = false;
  for (const key of Object.keys(enabledZones)) {
    if (liveZones.has(key)) {
      next[key] = enabledZones[key];
    } else {
      pruned = true;
    }
  }
  return pruned ? { enabledZones: next, pruned: true } : { enabledZones, pruned: false };
}

function normalizePendingDeleteSnapshot(raw) {
  if (!raw || typeof raw !== "object" || !Array.isArray(raw.pens)) {
    return raw;
  }
  const hasPendingDelete = raw.pens.some(
    (item) =>
      item &&
      typeof item === "object" &&
      (item.status === "pending_delete" || item.state === "pending_delete"),
  );
  if (!hasPendingDelete) {
    return raw;
  }
  return {
    ...raw,
    pens: raw.pens.map((item) =>
      item &&
      typeof item === "object" &&
      (item.status === "pending_delete" || item.state === "pending_delete")
        ? { ...item, port: 0, up: false }
        : item,
    ),
  };
}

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

  function notifyPopup() {
    if (typeof chromeApi.runtime?.sendMessage !== "function") return;
    try {
      Promise.resolve(chromeApi.runtime.sendMessage({ type: "state_updated", state })).catch(() => {});
    } catch (_) {
      // Ignore when no popup is open.
    }
  }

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

  async function loadPrefs() {
    const stored = await chromeApi.storage.local.get([
      STORAGE_KEYS.paused,
      STORAGE_KEYS.enabledZones,
      STORAGE_KEYS.allowOSProxyOverride,
      STORAGE_KEYS.lastKnownOSProxyConflict,
      STORAGE_KEYS.lastKnownOSProxyKind,
    ]);
    return {
      paused: Boolean(stored[STORAGE_KEYS.paused]),
      enabledZones: stored[STORAGE_KEYS.enabledZones],
      allowOSProxyOverride: Boolean(stored[STORAGE_KEYS.allowOSProxyOverride]),
      lastKnownOSProxyConflict: Boolean(stored[STORAGE_KEYS.lastKnownOSProxyConflict]),
      lastKnownOSProxyKind:
        typeof stored[STORAGE_KEYS.lastKnownOSProxyKind] === "string"
          ? stored[STORAGE_KEYS.lastKnownOSProxyKind]
          : "",
    };
  }

  function updateBadge() {
    applyBadge(chromeApi.action, state);
  }

  // Serialize proxy settings updates so concurrent startup, storage, and native
  // host events cannot race and overwrite newer state with stale PAC data.
  const applyProxyConfig = createSerializedRunner(applyProxyConfigOnce, (err) => {
    state.proxyError = formatErrorMessage(err);
    updateBadge();
    notifyPopup();
  });

  async function applyProxyConfigOnce() {
    const prefs = await loadPrefs();
    if (pendingZoneToggles.length > 0) {
      const toggles = pendingZoneToggles.splice(0, pendingZoneToggles.length);
      const nextEnabled =
        prefs.enabledZones &&
        typeof prefs.enabledZones === "object" &&
        !Array.isArray(prefs.enabledZones)
          ? { ...prefs.enabledZones }
          : {};
      for (const toggle of toggles) {
        if (toggle.enabled) nextEnabled[toggle.zone] = true;
        else delete nextEnabled[toggle.zone];
      }
      await chromeApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: nextEnabled });
      prefs.enabledZones = nextEnabled;
    }
    state.paused = prefs.paused;
    state.allowOSProxyOverride = prefs.allowOSProxyOverride;

    let snap = null;
    let routes = {};
    let nextEntries = [];
    if (lastSnapshot) {
      snap = sanitizeNativeSnapshot(normalizePendingDeleteSnapshot(lastSnapshot));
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

      let effectiveEnabledZones = prefs.enabledZones;
      const pruned = snap.ok
        ? pruneEnabledZones(snap.pens, prefs.enabledZones)
        : { enabledZones: prefs.enabledZones, pruned: false };
      if (pruned.pruned) {
        effectiveEnabledZones = pruned.enabledZones;
        if (pendingZoneToggles.length === 0) {
          // Re-read enabledZones right before writing so a concurrent user
          // toggle or external storage write is never overwritten.
          const freshStored = await chromeApi.storage.local.get([STORAGE_KEYS.enabledZones]);
          const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
          if (pendingZoneToggles.length > 0) {
            effectiveEnabledZones = pruned.enabledZones;
          } else if (isPlainObject(freshEnabledZones)) {
            const freshPruned = pruneEnabledZones(snap.pens, freshEnabledZones);
            effectiveEnabledZones = freshPruned.enabledZones;
            if (freshPruned.pruned) {
              await chromeApi.storage.local.set({
                [STORAGE_KEYS.enabledZones]: freshPruned.enabledZones,
              });
            }
          } else {
            effectiveEnabledZones = {};
          }
        }
      } else {
        const autoEnable = maybeAutoEnableSolePen(snap.pens, prefs.enabledZones);
        effectiveEnabledZones = autoEnable.enabledZones;
        if (autoEnable.shouldPersist) {
          if (pendingZoneToggles.length > 0) {
            // A serialized popup toggle arrived while this pass was awaiting I/O;
            // skip auto-enable so the trailing rerun applies the user's toggle cleanly.
            effectiveEnabledZones = {};
          } else {
            // Re-read enabledZones right before writing as defense in depth against
            // any external storage write racing with an in-flight auto-enable.
            const freshStored = await chromeApi.storage.local.get([STORAGE_KEYS.enabledZones]);
            const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
            if (pendingZoneToggles.length > 0) {
              effectiveEnabledZones = {};
            } else if (freshEnabledZones !== undefined && freshEnabledZones !== null) {
              effectiveEnabledZones = maybeAutoEnableSolePen(snap.pens, freshEnabledZones).enabledZones;
            } else {
              await chromeApi.storage.local.set({
                [STORAGE_KEYS.enabledZones]: autoEnable.enabledZones,
              });
            }
          }
        }
      }

      const computed = computeEffectiveRoutes(snap.pens, {
        ...prefs,
        enabledZones: effectiveEnabledZones,
      });
      nextEntries = computed.entries;
      routes = prefs.paused ? {} : computed.routes;
      state.pslListed = Boolean(snap.pslListed);
      state.multiPenWarning = shouldWarnMultiPenPrePsl(nextEntries, { pslListed: state.pslListed });
    } else {
      state.osProxyConflict = prefs.lastKnownOSProxyConflict;
      state.osProxyKind = prefs.lastKnownOSProxyKind;
      state.pslListed = false;
      state.multiPenWarning = false;
      nextEntries = [];
      routes = {};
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
      notifyPopup();
      return;
    }
    if (current.levelOfControl === "not_controllable") {
      state.entries = nextEntries;
      state.proxyError = "";
      state.conflict = "policy";
      state.conflictDetail = "Browser proxy settings are locked by an organization policy.";
      updateBadge();
      notifyPopup();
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
      notifyPopup();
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
    notifyPopup();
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
          state.nativeError = (msg && msg.error) ? String(msg.error) : "unexpected native host response";
          updateBadge();
          notifyPopup();
          settleRefreshWaiters(seq);
        }
      });

      port.onDisconnect.addListener(() => {
        if (nativePort !== port) return;
        const seq = ++nativeReplySeq;
        const errMsg = chromeApi.runtime.lastError ? chromeApi.runtime.lastError.message : "native host disconnected";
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
    const normZone = normalizeHost(zone);
    if (normZone && isValidV2Zone(normZone)) {
      pendingZoneToggles.push({ zone: normZone, enabled: Boolean(enabled) });
    }
    return applyProxyConfig();
  }

  function handleMessage(msg, _sender, sendResponse) {
    if (!msg || typeof msg !== "object") return false;
    if (msg.type === "get_state") {
      hydrateForGetState()
        .then(() => sendResponse({ state }))
        .catch(() => sendResponse({ state }));
      return true;
    }
    if (msg.type === "refresh") {
      refreshNow()
        .then(() => applyProxyConfig())
        .then(() => sendResponse({ state }))
        .catch(() => sendResponse({ state }));
      return true;
    }
    if (msg.type === "setZoneEnabled") {
      setZoneEnabled(msg.zone, msg.enabled)
        .then(() => sendResponse({ state }))
        .catch(() => sendResponse({ state }));
      return true;
    }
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
    chromeApi.runtime.onInstalled.addListener(() => {
      hostMissing = false;
      reconnectAttempts = 0;
      applyProxyConfig().catch(() => {});
      connectWatch();
    });
    chromeApi.runtime.onStartup.addListener(() => {
      hostMissing = false;
      reconnectAttempts = 0;
      applyProxyConfig().catch(() => {});
      connectWatch();
    });
    chromeApi.proxy.onProxyError.addListener(handleProxyError);
    chromeApi.storage.onChanged.addListener((changes, area) => {
      if (
        area === "local" &&
        (changes[STORAGE_KEYS.paused] ||
          changes[STORAGE_KEYS.enabledZones] ||
          changes[STORAGE_KEYS.allowOSProxyOverride])
      ) {
        applyProxyConfig().catch(() => {});
      }
    });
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
