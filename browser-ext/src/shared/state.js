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
    exitError: "",
    paused: false,
    conflict: "", // "", "other_extension", "policy", "os_proxy"
    conflictDetail: "",
    osProxyConflict: false,
    osProxyKind: "",
    allowOSProxyOverride: false,
    pslListed: false,
    multiPenWarning: false,
    entries: [],
    exits: [],
    activeExit: null, // null | { pen, name }
    activeExitStatus: "off", // "off" | "active" | "offline" | "unenforceable"
    activeExitEntry: null,
    webrtcProtected: false,
    incognitoAllowed: browser === "chrome",
    missingHostPermission: false,
    missingExitHostPermission: false,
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
  if (state.activeExitStatus === "unenforceable") {
    return { text: "!", color: BADGE_COLORS.error };
  }
  if (state.activeExitStatus === "offline") {
    return { text: "!", color: BADGE_COLORS.exitOffline };
  }
  if (state.missingExitHostPermission) {
    return { text: "!", color: BADGE_COLORS.error };
  }
  if (state.paused && state.activeExitStatus !== "active") {
    return { text: "OFF", color: BADGE_COLORS.paused };
  }
  if (state.conflict || state.nativeError || state.proxyError || state.missingHostPermission) {
    return { text: "!", color: BADGE_COLORS.error };
  }
  if (state.activeExitStatus === "active") {
    return { text: "EXIT", color: BADGE_COLORS.exit };
  }
  const entries = Array.isArray(state.entries) ? state.entries : [];
  const activeCount = entries.filter((e) => e.routeStatus === "active").length;
  return {
    text: activeCount > 0 ? String(activeCount) : "",
    color: BADGE_COLORS.active,
  };
}

export function formatExitTrustDisclosure(exitEntry, fallbackPref = null) {
  if (exitEntry && typeof exitEntry.provider === "string" && exitEntry.provider.trim()) {
    return `${exitEntry.provider.trim()} can see which sites you visit (not HTTPS page contents).`;
  }
  const pen = (exitEntry && exitEntry.pen) || (fallbackPref && fallbackPref.pen) || "";
  const svc =
    (exitEntry && (exitEntry.service || exitEntry.name)) ||
    (fallbackPref && fallbackPref.name) ||
    "";
  if (pen && svc) {
    return `The device running ${pen}/${svc} can see which sites you visit (not HTTPS page contents).`;
  }
  return "The device running this Browser Exit can see which sites you visit (not HTTPS page contents).";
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

function parsePositiveShareCount(val) {
  return Number.isInteger(val) && val > 0 && val <= 0xffffffff ? val : 0;
}

// linksAllowed is the single fail-closed gate controlling whether any clickable
// pen or share links may be rendered in the popup or Pen Home page. Returns
// false whenever Hogman routing is inactive (missing state, paused, native host
// error, proxy error, proxy conflict, or missing Firefox host permission) so
// clicking a link can never leak pen hostnames to public DNS or another proxy.
export function linksAllowed(st) {
  if (!st || typeof st !== "object") {
    return false;
  }
  return !(
    Boolean(st.paused) ||
    Boolean(st.nativeError) ||
    Boolean(st.proxyError) ||
    Boolean(st.conflict) ||
    Boolean(st.missingHostPermission)
  );
}

// isPenActiveForLinks reports whether Hogman routing is active (`linksAllowed(st)`)
// AND `entry` is enabled in this browser profile, active, and strictly scoped to
// ZONE_SUFFIX (fail-closed gate for clickable pen/share links).
export function isPenActiveForLinks(entry, st) {
  if (!linksAllowed(st) || !entry || typeof entry !== "object") {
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

// getRenderablePenShareState returns `{ shares, sharesOmitted, shareCount }`
// strictly gated on `isPenActiveForLinks(entry, st)` (which enforces
// `linksAllowed(st)`). Enforces D-56 ("never truncate"): if shares were omitted
// by the native host or exceed the per-pen cap, returns `{ shares: [],
// sharesOmitted: true, shareCount }` so the UI shows an explicit notice rather
// than a truncated list or fake count.
export function getRenderablePenShareState(entry, st) {
  if (!isPenActiveForLinks(entry, st)) {
    return { shares: [], sharesOmitted: false, shareCount: 0 };
  }
  const pen = normalizeHost(entry.pen);
  const apex = resolveEntryApex(entry, pen);
  const rawCount =
    parsePositiveShareCount(entry.shareCount) ||
    parsePositiveShareCount(entry.share_count);
  const flaggedOmitted = Boolean(entry.sharesOmitted || entry.shares_omitted);
  if (flaggedOmitted) {
    const fallbackLen = Array.isArray(entry.shares) ? entry.shares.length : 0;
    return {
      shares: [],
      sharesOmitted: true,
      shareCount: rawCount || fallbackLen,
    };
  }
  const sanitized = sanitizeNativeShares(entry.shares, pen, apex);
  if (sanitized.omitted) {
    return {
      shares: [],
      sharesOmitted: true,
      shareCount: Math.max(sanitized.shareCount, rawCount),
    };
  }
  return {
    shares: sanitized.shares,
    sharesOmitted: false,
    shareCount: sanitized.shares.length,
  };
}

// getRenderablePenShares returns strictly validated clickable shares ONLY when
// `linksAllowed(st)` holds and the pen is enabled, active, and scoped to
// ZONE_SUFFIX (fail-closed UX: inactive routing, disabled, down, offline,
// squatted, deleted, quarantined, and over-cap omitted pens return []).
export function getRenderablePenShares(entry, st) {
  return getRenderablePenShareState(entry, st).shares;
}

export function formatSharesOmittedNotice(shareCount) {
  const count = parsePositiveShareCount(shareCount);
  if (count > 0) {
    return `Too many shares to list (${count}); run hogman share list.`;
  }
  return "Too many shares to list; run hogman share list.";
}
