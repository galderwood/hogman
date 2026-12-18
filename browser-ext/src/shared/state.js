// Shared state model, badge computation, popup copy helpers, and async
// serialization for the Chrome and Firefox MV3 extensions.

import { BADGE_COLORS, ZONE_SUFFIX } from "./constants.js";
import {
  isValidV2EphemeralPort,
  isValidV2PenSlug,
  isValidV2Zone,
  normalizeHost,
  sanitizeNativeShares,
} from "./pac.js";

export { sanitizeNativeShares };

export function createInitialState(browser) {
  return {
    browser,
    connected: false,
    nativeError: "",
    proxyError: "",
    paused: false,
    conflict: "", // "", "other_extension", "policy", "os_proxy"
    conflictDetail: "",
    osProxyConflict: false,
    osProxyKind: "",
    allowOSProxyOverride: false,
    pslListed: false,
    multiPenWarning: false,
    entries: [],
    incognitoAllowed: browser === "chrome",
    missingHostPermission: false,
  };
}

export function formatErrorMessage(err, fallback = "unknown error") {
  if (err && typeof err === "object" && typeof err.message === "string" && err.message) {
    return err.message;
  }
  const s = err == null ? "" : String(err);
  return s || fallback;
}

export function computeBadge(state) {
  if (state.paused) {
    return { text: "OFF", color: BADGE_COLORS.paused };
  }
  if (state.conflict || state.nativeError || state.proxyError || state.missingHostPermission) {
    return { text: "!", color: BADGE_COLORS.error };
  }
  const entries = Array.isArray(state.entries) ? state.entries : [];
  const activeCount = entries.filter((e) => e.routeStatus === "active").length;
  return {
    text: activeCount > 0 ? String(activeCount) : "",
    color: BADGE_COLORS.active,
  };
}

export function applyBadge(actionApi, state) {
  if (!actionApi) return;
  const { text, color } = computeBadge(state);
  Promise.resolve(actionApi.setBadgeText({ text })).catch(() => {});
  Promise.resolve(actionApi.setBadgeBackgroundColor({ color })).catch(() => {});
}

// createSerializedRunner wraps an async task so overlapping invocations coalesce
// into at most one trailing rerun after the current run completes.
export function createSerializedRunner(taskFn, onError) {
  let inFlight = null;
  let pending = false;

  return function run() {
    if (inFlight) {
      pending = true;
      return inFlight;
    }
    inFlight = Promise.resolve().then(async () => {
      try {
        do {
          pending = false;
          try {
            await taskFn();
          } catch (err) {
            if (onError) onError(err);
            else throw err;
          }
        } while (pending);
      } finally {
        pending = false;
        inFlight = null;
      }
    });
    return inFlight;
  };
}

export function describePenDetail(entry) {
  if (entry.squatted) {
    return "blocked (unverified port listener)";
  }
  if (entry.deleted) {
    const pen = entry.pen || entry.zone;
    return `run hogman leave ${pen}`;
  }
  if (entry.quarantined) {
    return "quarantined (run hogman recover)";
  }
  if (!entry.allowedByProfile) {
    return "blocked in this profile";
  }
  if (entry.port) {
    return `127.0.0.1:${entry.port}`;
  }
  return "unavailable";
}

function resolveEntryApex(entry, pen) {
  if (typeof entry.apex === "string" && entry.apex.trim()) {
    return normalizeHost(entry.apex);
  }
  if (typeof entry.zone === "string") {
    const normZone = normalizeHost(entry.zone);
    const prefix = `${pen}.`;
    if (normZone.startsWith(prefix)) {
      return normZone.slice(prefix.length);
    }
  }
  return "";
}

// isPenActiveForLinks reports whether a pen entry is enabled in this browser
// profile, active, unpaused, and strictly scoped to ZONE_SUFFIX (fail-closed
// gate for clickable pen/share links in the popup and Pen Home page).
export function isPenActiveForLinks(entry, { paused = false } = {}) {
  if (paused || !entry || typeof entry !== "object") {
    return false;
  }
  if (
    !entry.allowedByProfile ||
    entry.routeStatus !== "active" ||
    entry.squatted ||
    entry.deleted ||
    entry.quarantined ||
    entry.up === false ||
    !isValidV2EphemeralPort(entry.port)
  ) {
    return false;
  }
  const pen = normalizeHost(entry.pen);
  if (!pen || !isValidV2PenSlug(pen)) {
    return false;
  }
  const apex = resolveEntryApex(entry, pen);
  return apex === ZONE_SUFFIX && isValidV2Zone(`${pen}.${apex}`);
}

// buildPenHomeHref returns a safe extension-relative link to the built-in Pen
// Home page scoped to penSlug (or all pens if penSlug is invalid/omitted).
export function buildPenHomeHref(penSlug) {
  const pen = normalizeHost(penSlug);
  if (!pen || !isValidV2PenSlug(pen)) {
    return "home.html";
  }
  return `home.html#pen=${encodeURIComponent(pen)}`;
}

// getRenderablePenShares returns strictly validated clickable shares ONLY for
// enabled, active, unpaused pens belonging to ZONE_SUFFIX (fail-closed UX:
// disabled, down, offline, paused, squatted, deleted, and quarantined pens
// never expose clickable links).
export function getRenderablePenShares(entry, { paused = false } = {}) {
  if (!isPenActiveForLinks(entry, { paused })) {
    return [];
  }
  const pen = normalizeHost(entry.pen);
  const apex = resolveEntryApex(entry, pen);
  return sanitizeNativeShares(entry.shares, pen, apex);
}
