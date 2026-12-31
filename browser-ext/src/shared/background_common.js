import { OPTIONAL_PRIVACY_PERMISSION, STORAGE_KEYS } from "./constants.js";
import {
  computeEffectiveRoutes,
  isValidV2Zone,
  maybeAutoEnableSolePen,
  normalizeActiveExitPref,
  normalizeHost,
  sanitizeNativeSnapshot,
  shouldWarnMultiPenPrePsl,
} from "./pac.js";

export function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

export function pruneEnabledZones(pens, enabledZones) {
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

export function normalizePendingDeleteSnapshot(raw) {
  if (!raw || typeof raw !== "object" || !Array.isArray(raw.pens)) {
    return raw;
  }
  const isPendingDelete = (item) =>
    item &&
    typeof item === "object" &&
    (item.status === "pending_delete" || item.state === "pending_delete");
  if (!raw.pens.some(isPendingDelete)) {
    return raw;
  }
  return {
    ...raw,
    pens: raw.pens.map((item) => (isPendingDelete(item) ? { ...item, port: 0, up: false } : item)),
  };
}

export async function loadPrefs(storageLocal, { includeOSProxy = false } = {}) {
  const keys = includeOSProxy
    ? [
        STORAGE_KEYS.paused,
        STORAGE_KEYS.enabledZones,
        STORAGE_KEYS.activeExit,
        STORAGE_KEYS.allowOSProxyOverride,
        STORAGE_KEYS.lastKnownOSProxyConflict,
        STORAGE_KEYS.lastKnownOSProxyKind,
      ]
    : [STORAGE_KEYS.paused, STORAGE_KEYS.enabledZones, STORAGE_KEYS.activeExit];
  const stored = await storageLocal.get(keys);
  const prefs = {
    paused: Boolean(stored[STORAGE_KEYS.paused]),
    enabledZones: stored[STORAGE_KEYS.enabledZones],
    activeExit: normalizeActiveExitPref(stored[STORAGE_KEYS.activeExit]),
  };
  if (includeOSProxy) {
    prefs.allowOSProxyOverride = Boolean(stored[STORAGE_KEYS.allowOSProxyOverride]);
    prefs.lastKnownOSProxyConflict = Boolean(stored[STORAGE_KEYS.lastKnownOSProxyConflict]);
    prefs.lastKnownOSProxyKind =
      typeof stored[STORAGE_KEYS.lastKnownOSProxyKind] === "string"
        ? stored[STORAGE_KEYS.lastKnownOSProxyKind]
        : "";
  }
  return prefs;
}

// Synchronizes browser.privacy.network.webRTCIPHandlingPolicy when the optional
// "privacy" permission is granted and this extension can control the setting.
// Never throws or clobbers organization policy or another extension's setting.
export async function syncWebRtcPrivacyPolicy(api, shouldProtect) {
  const policyApi = api?.privacy?.network?.webRTCIPHandlingPolicy;
  const permsApi = api?.permissions;
  if (
    !policyApi ||
    typeof policyApi.get !== "function" ||
    typeof policyApi.set !== "function" ||
    typeof policyApi.clear !== "function" ||
    !permsApi ||
    typeof permsApi.contains !== "function"
  ) {
    return { webrtcProtected: false };
  }
  try {
    const hasPrivacy = await permsApi.contains({
      permissions: [OPTIONAL_PRIVACY_PERMISSION],
    });
    if (!hasPrivacy) {
      return { webrtcProtected: false };
    }
    const cur = await policyApi.get({});
    const loc = cur && cur.levelOfControl;
    if (shouldProtect) {
      if (loc === "controllable_by_this_extension" || loc === "controlled_by_this_extension") {
        await policyApi.set({ value: "disable_non_proxied_udp" });
        return { webrtcProtected: true };
      }
      return { webrtcProtected: false };
    }
    if (loc === "controlled_by_this_extension") {
      await policyApi.clear({});
    }
    return { webrtcProtected: false };
  } catch (_) {
    return { webrtcProtected: false };
  }
}

export function notifyPopup(runtime, state) {
  if (typeof runtime?.sendMessage !== "function") return;
  try {
    Promise.resolve(runtime.sendMessage({ type: "state_updated", state })).catch(() => {});
  } catch (_) {
    // Ignore when no popup is open.
  }
}

export function enqueueZoneToggle(pendingZoneToggles, zone, enabled) {
  const normZone = normalizeHost(zone);
  if (normZone && isValidV2Zone(normZone)) {
    pendingZoneToggles.push({ zone: normZone, enabled: Boolean(enabled) });
  }
}

export async function flushPendingZoneToggles(storageLocal, prefs, pendingZoneToggles) {
  if (pendingZoneToggles.length === 0) return;
  const toggles = pendingZoneToggles.splice(0, pendingZoneToggles.length);
  const nextEnabled = isPlainObject(prefs.enabledZones) ? { ...prefs.enabledZones } : {};
  for (const toggle of toggles) {
    if (toggle.enabled) nextEnabled[toggle.zone] = true;
    else delete nextEnabled[toggle.zone];
  }
  await storageLocal.set({ [STORAGE_KEYS.enabledZones]: nextEnabled });
  prefs.enabledZones = nextEnabled;
}

export function createStorageChangedListener(keys, onRelevantChange) {
  return (changes, area) => {
    if (area === "local" && keys.some((key) => Boolean(changes[key]))) {
      onRelevantChange();
    }
  };
}

export async function reconcileSnapshotRoutes(storageLocal, rawSnapshot, prefs, pendingZoneToggles) {
  const snap = sanitizeNativeSnapshot(normalizePendingDeleteSnapshot(rawSnapshot));
  let effectiveEnabledZones = prefs.enabledZones;
  const pruned = snap.ok
    ? pruneEnabledZones(snap.pens, prefs.enabledZones)
    : { enabledZones: prefs.enabledZones, pruned: false };
  if (pruned.pruned) {
    effectiveEnabledZones = pruned.enabledZones;
    if (pendingZoneToggles.length === 0) {
      // Re-read enabledZones right before writing so a concurrent user
      // toggle or external storage write is never overwritten.
      const freshStored = await storageLocal.get([STORAGE_KEYS.enabledZones]);
      const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
      if (pendingZoneToggles.length > 0) {
        effectiveEnabledZones = pruned.enabledZones;
      } else if (isPlainObject(freshEnabledZones)) {
        const freshPruned = pruneEnabledZones(snap.pens, freshEnabledZones);
        effectiveEnabledZones = freshPruned.enabledZones;
        if (freshPruned.pruned) {
          await storageLocal.set({ [STORAGE_KEYS.enabledZones]: freshPruned.enabledZones });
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
        const freshStored = await storageLocal.get([STORAGE_KEYS.enabledZones]);
        const freshEnabledZones = freshStored?.[STORAGE_KEYS.enabledZones];
        if (pendingZoneToggles.length > 0) {
          effectiveEnabledZones = {};
        } else if (freshEnabledZones !== undefined && freshEnabledZones !== null) {
          effectiveEnabledZones = maybeAutoEnableSolePen(snap.pens, freshEnabledZones).enabledZones;
        } else {
          await storageLocal.set({ [STORAGE_KEYS.enabledZones]: autoEnable.enabledZones });
        }
      }
    }
  }

  const computed = computeEffectiveRoutes(snap.pens, {
    ...prefs,
    enabledZones: effectiveEnabledZones,
  });
  const pslListed = Boolean(snap.pslListed);
  return {
    snap,
    entries: computed.entries,
    exits: snap.exits,
    routes: prefs.paused ? {} : computed.routes,
    pslListed,
    multiPenWarning: shouldWarnMultiPenPrePsl(computed.entries, { pslListed }),
  };
}
