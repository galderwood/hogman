import {
  HOST_PERMISSION_ORIGINS,
  NATIVE_HOST,
  STORAGE_KEYS,
} from "./constants.js";
import {
  FAIL_CLOSED_FIREFOX,
  computeEffectiveRoutes,
  isKnownPenHost,
  isValidV2Zone,
  maybeAutoEnableSolePen,
  normalizeHost,
  resolveFirefoxProxy,
  sanitizeNativeSnapshot,
  shouldWarnMultiPenPrePsl,
} from "./pac.js";
import {
  applyBadge,
  createInitialState,
  createSerializedRunner,
  formatErrorMessage,
} from "./state.js";

export const REFRESH_TTL_MS = 10000;
export const NATIVE_ERROR_BACKOFF_MS = 5000;
export const UNKNOWN_REFRESH_COOLDOWN_MS = 15000;
export const NATIVE_MESSAGE_TIMEOUT_MS = 3500;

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

export function createFirefoxBackgroundController(browserApi, opts = {}) {
  const refreshTtlMs = opts.refreshTtlMs ?? REFRESH_TTL_MS;
  const nativeErrorBackoffMs = opts.nativeErrorBackoffMs ?? NATIVE_ERROR_BACKOFF_MS;
  const unknownRefreshCooldownMs = opts.unknownRefreshCooldownMs ?? UNKNOWN_REFRESH_COOLDOWN_MS;
  const nativeTimeoutMs = opts.nativeTimeoutMs ?? NATIVE_MESSAGE_TIMEOUT_MS;
  const nowFn = opts.now ?? (() => Date.now());

  let cachedSnapshot = null;
  let cachedRoutes = {};
  let prefsLoaded = false;
  let lastFetchAt = 0;
  let lastFailedFetchAt = 0;
  let lastUnknownRefreshAt = 0;
  let inFlightRefresh = null;
  const pendingZoneToggles = [];

  const state = createInitialState("firefox");

  function notifyPopup() {
    if (typeof browserApi.runtime?.sendMessage !== "function") return;
    try {
      Promise.resolve(browserApi.runtime.sendMessage({ type: "state_updated", state })).catch(() => {});
    } catch (_) {
      // Ignore when no popup is listening.
    }
  }

  async function loadPrefs() {
    const stored = await browserApi.storage.local.get([
      STORAGE_KEYS.paused,
      STORAGE_KEYS.enabledZones,
    ]);
    return {
      paused: Boolean(stored[STORAGE_KEYS.paused]),
      enabledZones: stored[STORAGE_KEYS.enabledZones],
    };
  }

  async function checkHostPermission() {
    if (typeof browserApi.permissions?.contains !== "function") {
      return true;
    }
    try {
      return await browserApi.permissions.contains({ origins: [...HOST_PERMISSION_ORIGINS] });
    } catch (_) {
      return false;
    }
  }

  function updateBadge() {
    applyBadge(browserApi.action, state);
  }

  function sendNativeWithTimeout(payload) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        reject(new Error("native host timed out"));
      }, nativeTimeoutMs);

      let req;
      try {
        req = Promise.resolve(browserApi.runtime.sendNativeMessage(NATIVE_HOST, payload));
      } catch (err) {
        clearTimeout(timer);
        settled = true;
        reject(err);
        return;
      }
      req.then(
        (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(resp);
        },
        (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        },
      );
    });
  }

  const rebuildRoutesFromCache = createSerializedRunner(rebuildRoutesFromCacheOnce, (err) => {
    cachedRoutes = {};
    prefsLoaded = false;
    state.entries = [];
    state.proxyError = formatErrorMessage(err);
    console.error("[hogman] failed rebuilding Firefox routes:", err);
    updateBadge();
    notifyPopup();
  });

  async function rebuildRoutesFromCacheOnce() {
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
      await browserApi.storage.local.set({ [STORAGE_KEYS.enabledZones]: nextEnabled });
      prefs.enabledZones = nextEnabled;
    }
    const missingHostPermission = !(await checkHostPermission());
    let incognitoAllowed = state.incognitoAllowed;
    if (typeof browserApi.extension?.isAllowedIncognitoAccess === "function") {
      try {
        incognitoAllowed = await browserApi.extension.isAllowedIncognitoAccess();
      } catch (_) {
        incognitoAllowed = false;
      }
    }
    state.paused = prefs.paused;
    state.missingHostPermission = missingHostPermission;
    state.incognitoAllowed = incognitoAllowed;
    if (!cachedSnapshot) {
      cachedRoutes = {};
      state.pslListed = false;
      state.multiPenWarning = false;
      state.entries = [];
      state.proxyError = "";
      prefsLoaded = true;
      updateBadge();
      notifyPopup();
      return;
    }
    const snap = sanitizeNativeSnapshot(normalizePendingDeleteSnapshot(cachedSnapshot));
    let effectiveEnabledZones = prefs.enabledZones;
    const pruned = snap.ok
      ? pruneEnabledZones(snap.pens, prefs.enabledZones)
      : { enabledZones: prefs.enabledZones, pruned: false };
    if (pruned.pruned) {
      effectiveEnabledZones = pruned.enabledZones;
      if (pendingZoneToggles.length === 0) {
        // Re-read enabledZones right before writing so a concurrent user
        // toggle or external storage write is never overwritten.
        const freshStored = await browserApi.storage.local.get([STORAGE_KEYS.enabledZones]);
        const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
        if (pendingZoneToggles.length > 0) {
          effectiveEnabledZones = pruned.enabledZones;
        } else if (isPlainObject(freshEnabledZones)) {
          const freshPruned = pruneEnabledZones(snap.pens, freshEnabledZones);
          effectiveEnabledZones = freshPruned.enabledZones;
          if (freshPruned.pruned) {
            await browserApi.storage.local.set({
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
          const freshStored = await browserApi.storage.local.get([STORAGE_KEYS.enabledZones]);
          const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
          if (pendingZoneToggles.length > 0) {
            effectiveEnabledZones = {};
          } else if (freshEnabledZones !== undefined && freshEnabledZones !== null) {
            effectiveEnabledZones = maybeAutoEnableSolePen(snap.pens, freshEnabledZones).enabledZones;
          } else {
            await browserApi.storage.local.set({
              [STORAGE_KEYS.enabledZones]: autoEnable.enabledZones,
            });
          }
        }
      }
    }
    const { routes, entries } = computeEffectiveRoutes(snap.pens, {
      ...prefs,
      enabledZones: effectiveEnabledZones,
    });
    cachedRoutes = prefs.paused ? {} : routes;
    state.pslListed = Boolean(snap.pslListed);
    state.multiPenWarning = shouldWarnMultiPenPrePsl(entries, { pslListed: state.pslListed });
    state.entries = entries;
    state.proxyError = "";
    prefsLoaded = true;
    updateBadge();
    notifyPopup();
  }

  // Singleflight refresh prevents spawning concurrent native host processes on
  // browser startup / session restore. Never fall back to persisted snapshots on
  // native-host error: unverified loopback ports must fail closed.
  function refreshSnapshot(force = false) {
    const now = nowFn();
    if (!force && cachedSnapshot && now - lastFetchAt < refreshTtlMs) {
      return prefsLoaded ? Promise.resolve() : rebuildRoutesFromCache();
    }
    if (!force && !cachedSnapshot && lastFailedFetchAt > 0 && now - lastFailedFetchAt < nativeErrorBackoffMs) {
      return prefsLoaded ? Promise.resolve() : rebuildRoutesFromCache();
    }
    if (inFlightRefresh) return inFlightRefresh;
    inFlightRefresh = (async () => {
      try {
        const resp = await sendNativeWithTimeout({ op: "list_pens" });
        if (resp && resp.ok) {
          cachedSnapshot = resp;
          lastFetchAt = nowFn();
          lastFailedFetchAt = 0;
          state.connected = true;
          state.nativeError = "";
        } else {
          cachedSnapshot = null;
          cachedRoutes = {};
          lastFetchAt = 0;
          lastFailedFetchAt = nowFn();
          state.connected = false;
          state.nativeError = (resp && resp.error) || "unexpected native host response";
        }
      } catch (err) {
        cachedSnapshot = null;
        cachedRoutes = {};
        lastFetchAt = 0;
        lastFailedFetchAt = nowFn();
        state.connected = false;
        state.nativeError = formatErrorMessage(err);
      } finally {
        try {
          await rebuildRoutesFromCache();
        } finally {
          inFlightRefresh = null;
        }
      }
    })();
    return inFlightRefresh;
  }

  async function handleProxyRequest(details) {
    try {
      if (!prefsLoaded) {
        await rebuildRoutesFromCache();
      }
      if (state.paused) {
        // Fail closed when paused: this listener fires only for pen URLs, so
        // non-pen browsing stays untouched while pen names never leak to public DNS.
        return FAIL_CLOSED_FIREFOX;
      }
      let host = "";
      try {
        host = normalizeHost(new URL(details.url).hostname);
      } catch (_) {
        return FAIL_CLOSED_FIREFOX;
      }

      if (!cachedSnapshot || nowFn() - lastFetchAt >= refreshTtlMs) {
        await refreshSnapshot(false);
      }
      if (state.paused) return FAIL_CLOSED_FIREFOX;
      let resolved = resolveFirefoxProxy(host, cachedRoutes);
      // Only force-refresh for a genuinely unknown pen zone when connected (never
      // bypass nativeErrorBackoffMs when !cachedSnapshot, and never respawn the
      // native host for a pen already known disabled/squatted/down).
      if (
        cachedSnapshot &&
        resolved === FAIL_CLOSED_FIREFOX &&
        !isKnownPenHost(host, cachedRoutes) &&
        nowFn() - lastUnknownRefreshAt >= unknownRefreshCooldownMs
      ) {
        lastUnknownRefreshAt = nowFn();
        await refreshSnapshot(true);
        if (state.paused) return FAIL_CLOSED_FIREFOX;
        resolved = resolveFirefoxProxy(host, cachedRoutes);
      }
      return resolved || FAIL_CLOSED_FIREFOX;
    } catch (_) {
      // Never reject from proxy.onRequest: Firefox treats a rejected promise as
      // DIRECT, which would fail open and leak pen hostnames to public DNS.
      return FAIL_CLOSED_FIREFOX;
    }
  }

  function setZoneEnabled(zone, enabled) {
    const normZone = normalizeHost(zone);
    if (normZone && isValidV2Zone(normZone)) {
      pendingZoneToggles.push({ zone: normZone, enabled: Boolean(enabled) });
    }
    return rebuildRoutesFromCache();
  }

  function handleMessage(msg) {
    if (!msg || typeof msg !== "object") return undefined;
    if (msg.type === "get_state") {
      // Hydrate before replying on cold start or stale cache so the popup does
      // not flash "No pens found" while the initial native query is in flight.
      const needsFetch = !cachedSnapshot || nowFn() - lastFetchAt >= refreshTtlMs;
      const ready = needsFetch
        ? refreshSnapshot(false).then(() => rebuildRoutesFromCache())
        : rebuildRoutesFromCache();
      return ready.then(() => ({ state }));
    }
    if (msg.type === "refresh") {
      return refreshSnapshot(true).then(() => ({ state }));
    }
    if (msg.type === "setZoneEnabled") {
      return setZoneEnabled(msg.zone, msg.enabled).then(() => ({ state }));
    }
    return undefined;
  }

  function start() {
    browserApi.proxy.onRequest.addListener(handleProxyRequest, {
      urls: [...HOST_PERMISSION_ORIGINS],
    });
    if (browserApi.permissions?.onAdded) {
      browserApi.permissions.onAdded.addListener(() => rebuildRoutesFromCache().catch(() => {}));
    }
    if (browserApi.permissions?.onRemoved) {
      browserApi.permissions.onRemoved.addListener(() => rebuildRoutesFromCache().catch(() => {}));
    }
    browserApi.storage.onChanged.addListener((changes, area) => {
      if (
        area === "local" &&
        (changes[STORAGE_KEYS.paused] || changes[STORAGE_KEYS.enabledZones])
      ) {
        rebuildRoutesFromCache().catch(() => {});
      }
    });
    browserApi.runtime.onMessage.addListener(handleMessage);

    // Clean up any snapshot persisted by pre-0.1.1 development installs.
    Promise.resolve(browserApi.storage.local.remove("cachedSnapshot")).catch(() => {});
    refreshSnapshot(true).catch(() => {});
  }

  return {
    state,
    handleProxyRequest,
    handleMessage,
    refreshSnapshot,
    rebuildRoutesFromCache,
    setZoneEnabled,
    start,
  };
}

if (typeof browser !== "undefined" && browser?.runtime && browser?.proxy) {
  createFirefoxBackgroundController(browser).start();
}
