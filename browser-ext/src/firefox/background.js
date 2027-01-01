import {
  createStorageChangedListener,
  enqueueZoneToggle,
  flushPendingZoneToggles,
  loadPrefs,
  notifyPopup,
  reconcileSnapshotRoutes,
  syncWebRtcPrivacyPolicy,
} from "./background_common.js";
import {
  HOST_PERMISSION_ORIGINS,
  NATIVE_HOST,
  OPTIONAL_ALL_URLS_ORIGIN,
  STORAGE_KEYS,
  ZONE_SUFFIX,
} from "./constants.js";
import {
  FAIL_CLOSED_FIREFOX,
  isKnownPenHost,
  isLoopbackHost,
  normalizeActiveExitPref,
  normalizeHost,
  resolveActiveExitState,
  resolveFirefoxProxy,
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

  const pushState = () => notifyPopup(browserApi.runtime, state);
  const updateBadge = () => applyBadge(browserApi.action, state);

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

  async function checkAllUrlsPermission() {
    if (typeof browserApi.permissions?.contains !== "function") {
      return true;
    }
    try {
      return await browserApi.permissions.contains({ origins: [OPTIONAL_ALL_URLS_ORIGIN] });
    } catch (_) {
      return false;
    }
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
    state.exits = [];
    if (state.activeExit) {
      state.activeExitStatus = "offline";
      state.activeExitEntry = null;
    }
    state.proxyError = formatErrorMessage(err);
    console.error("[hogman] failed rebuilding Firefox routes:", err);
    updateBadge();
    pushState();
  });

  async function rebuildRoutesFromCacheOnce() {
    const prefs = await loadPrefs(browserApi.storage.local);
    await flushPendingZoneToggles(browserApi.storage.local, prefs, pendingZoneToggles);
    const missingHostPermission = !(await checkHostPermission());
    const activeExit = prefs.activeExit;
    const missingExitHostPermission = Boolean(activeExit) && !(await checkAllUrlsPermission());
    let incognitoAllowed = state.incognitoAllowed;
    if (typeof browserApi.extension?.isAllowedIncognitoAccess === "function") {
      try {
        incognitoAllowed = await browserApi.extension.isAllowedIncognitoAccess();
      } catch (_) {
        incognitoAllowed = false;
      }
    }
    const { webrtcProtected } = await syncWebRtcPrivacyPolicy(browserApi, Boolean(activeExit));
    state.paused = prefs.paused;
    state.missingHostPermission = missingHostPermission;
    state.missingExitHostPermission = missingExitHostPermission;
    state.incognitoAllowed = incognitoAllowed;
    state.activeExit = activeExit;
    state.webrtcProtected = webrtcProtected;
    state.exitError = "";
    if (!cachedSnapshot) {
      const exitRes = resolveActiveExitState([], activeExit, false);
      cachedRoutes = {};
      state.pslListed = false;
      state.multiPenWarning = false;
      state.entries = [];
      state.exits = [];
      state.activeExitStatus = exitRes.status;
      state.activeExitEntry = null;
      state.proxyError = "";
      prefsLoaded = true;
      updateBadge();
      pushState();
      return;
    }
    const reconciled = await reconcileSnapshotRoutes(
      browserApi.storage.local,
      cachedSnapshot,
      prefs,
      pendingZoneToggles,
    );
    const exitRes = resolveActiveExitState(
      reconciled.exits,
      activeExit,
      Boolean(state.connected && cachedSnapshot),
    );
    cachedRoutes = reconciled.routes;
    state.pslListed = reconciled.pslListed;
    state.multiPenWarning = reconciled.multiPenWarning;
    state.entries = reconciled.entries;
    state.exits = reconciled.exits;
    state.activeExitStatus = exitRes.status;
    state.activeExitEntry = exitRes.entry;
    state.proxyError = "";
    prefsLoaded = true;
    updateBadge();
    pushState();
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
      if (!prefsLoaded) {
        // Storage failed while waking up: fail closed so neither pen domains
        // nor an active Browser Exit can leak traffic directly.
        return FAIL_CLOSED_FIREFOX;
      }
      let host = "";
      try {
        host = normalizeHost(new URL(details.url).hostname);
      } catch (_) {
        return FAIL_CLOSED_FIREFOX;
      }

      const apexDot = "." + ZONE_SUFFIX;
      const isPenHost = host === ZONE_SUFFIX || host.endsWith(apexDot);

      if (isPenHost) {
        if (state.paused) {
          // Fail closed when paused: pen domains are blocked while ordinary
          // browsing and Browser Exit remain decoupled from pen pause.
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
      }

      // Non-pen URL (decoupled from state.paused!).
      // Short-circuit BEFORE refreshSnapshot() when no Browser Exit is active
      // so ordinary browsing never causes 10s native-host spawn churn.
      if (!state.activeExit) {
        return { type: "direct" };
      }
      if (isLoopbackHost(host)) {
        return { type: "direct" };
      }
      if (!cachedSnapshot || nowFn() - lastFetchAt >= refreshTtlMs) {
        await refreshSnapshot(false);
      }
      if (!state.activeExit) {
        return { type: "direct" };
      }
      const exitRes = resolveActiveExitState(
        state.exits,
        state.activeExit,
        Boolean(state.connected && cachedSnapshot),
      );
      return exitRes.firefoxProxy || FAIL_CLOSED_FIREFOX;
    } catch (_) {
      // Never reject from proxy.onRequest: Firefox treats a rejected promise as
      // DIRECT, which would fail open and leak pen hostnames or exit traffic.
      return FAIL_CLOSED_FIREFOX;
    }
  }

  function setZoneEnabled(zone, enabled) {
    enqueueZoneToggle(pendingZoneToggles, zone, enabled);
    return rebuildRoutesFromCache();
  }

  async function setActiveExit(rawExit) {
    if (rawExit === null || rawExit === undefined) {
      await browserApi.storage.local.remove(STORAGE_KEYS.activeExit);
      await rebuildRoutesFromCache();
      return;
    }
    const norm = normalizeActiveExitPref(rawExit);
    if (!norm) {
      return;
    }
    await browserApi.storage.local.set({ [STORAGE_KEYS.activeExit]: norm });
    await rebuildRoutesFromCache();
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
    if (msg.type === "setActiveExit") {
      return setActiveExit(msg.exit).then(() => ({ state }));
    }
    return undefined;
  }

  function start() {
    // Synchronous top-level registration with <all_urls> avoids MV3 event-page
    // wakeup races on session restore; Firefox dispatches only granted origins
    // (*.p.hogpen.network until optional <all_urls> is granted by the user).
    browserApi.proxy.onRequest.addListener(handleProxyRequest, {
      urls: [OPTIONAL_ALL_URLS_ORIGIN],
    });
    if (browserApi.permissions?.onAdded) {
      browserApi.permissions.onAdded.addListener(() => rebuildRoutesFromCache().catch(() => {}));
    }
    if (browserApi.permissions?.onRemoved) {
      browserApi.permissions.onRemoved.addListener(() => rebuildRoutesFromCache().catch(() => {}));
    }
    browserApi.storage.onChanged.addListener(
      createStorageChangedListener(
        [STORAGE_KEYS.paused, STORAGE_KEYS.enabledZones, STORAGE_KEYS.activeExit],
        () => rebuildRoutesFromCache().catch(() => {}),
      ),
    );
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
    setActiveExit,
    start,
  };
}

if (typeof browser !== "undefined" && browser?.runtime && browser?.proxy) {
  createFirefoxBackgroundController(browser).start();
}
