// Shared V2 validation, per-profile allowlist, flattened single-label matching,
// pre-PSL multi-pen warning helpers, and fail-closed PAC builder.
// Loaded as an ES module by Chrome/Firefox background workers, popup, and tests.

import {
  EXIT_PROVIDER_MAX_LEN,
  EXIT_SLUG_RE,
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  MAX_NATIVE_EXITS,
  V2_DEFAULT_PEN_APEX,
  V2_EPHEMERAL_PORT_MAX,
  V2_EPHEMERAL_PORT_MIN,
  V2_MAX_DISPLAY_NAME_LEN,
  V2_MAX_SHARES_PER_PEN,
  V2_PEN_SLUG_RE,
  V2_RESERVED_SHARE_SLUGS,
  V2_SHARE_SLUG_RE,
  ZONE_SUFFIX,
} from "./constants.js";

export {
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  V2_DEFAULT_PEN_APEX,
  V2_EPHEMERAL_PORT_MAX,
  V2_EPHEMERAL_PORT_MIN,
  ZONE_SUFFIX,
};

export function normalizeHost(host) {
  if (typeof host !== "string") return "";
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

export function isValidV2EphemeralPort(port) {
  return Number.isInteger(port) && port >= V2_EPHEMERAL_PORT_MIN && port <= V2_EPHEMERAL_PORT_MAX;
}

export function isValidV2PenSlug(slug) {
  return typeof slug === "string" && !slug.includes("--") && V2_PEN_SLUG_RE.test(slug);
}

export function isValidExitSlug(slug) {
  return typeof slug === "string" && EXIT_SLUG_RE.test(slug);
}

export function isLoopbackHost(rawHost) {
  const host = normalizeHost(rawHost);
  if (!host) return false;
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    (host.length > 10 && host.endsWith(".localhost"))
  );
}

export function normalizeActiveExitPref(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (typeof raw.pen !== "string" || typeof raw.name !== "string") return null;
  const pen = normalizeHost(raw.pen);
  const name = raw.name.trim().toLowerCase();
  if (!isValidV2PenSlug(pen) || !isValidExitSlug(name)) return null;
  return { pen, name };
}

export function isValidV2ShareSlug(slug) {
  if (typeof slug !== "string" || slug.includes("--") || !V2_SHARE_SLUG_RE.test(slug)) {
    return false;
  }
  if (V2_RESERVED_SHARE_SLUGS.includes(slug) || slug.startsWith("ns")) {
    return false;
  }
  return true;
}

// Validates a Hogman V2 flattened single DNS label:
//   <share>--<pen>
// Rejects dots, wildcards, >63 chars, reserved share slugs, and `--` inside any slug.
export function isValidV2ShareLabel(label) {
  if (typeof label !== "string" || label.length === 0 || label.length > 63) {
    return false;
  }
  if (label.includes(".") || label.includes("*")) {
    return false;
  }
  const parts = label.split("--");
  if (parts.length === 2) {
    return isValidV2ShareSlug(parts[0]) && isValidV2PenSlug(parts[1]);
  }
  return false;
}

// Matches a V2 flattened single-label share FQDN strictly belonging to (penSlug, apex):
// - Rejects any `.` before `.${apex}` (e.g. `a.b--bar.<apex>` -> false)
// - Enforces exact `--${penSlug}.${apex}` suffix (e.g. `app--foobar.<apex>` never matches `bar`)
// - Validates the single-label share/pen grammar.
export function matchV2FlattenedHost(rawHost, penSlug, apex = ZONE_SUFFIX) {
  const host = normalizeHost(rawHost);
  const normApex = normalizeHost(apex);
  if (!host || !normApex || !isValidV2PenSlug(penSlug)) {
    return false;
  }
  const apexDot = "." + normApex;
  if (!host.endsWith(apexDot) || host.length <= apexDot.length) {
    return false;
  }
  const label = host.slice(0, host.length - apexDot.length);
  if (label.includes(".")) {
    return false;
  }
  const penSuffix = "--" + penSlug;
  if (!label.endsWith(penSuffix) || label.length <= penSuffix.length) {
    return false;
  }
  return isValidV2ShareLabel(label);
}

function extractPenSlugFromZone(zone, apex = ZONE_SUFFIX) {
  const dotApex = "." + apex;
  if (typeof zone !== "string" || !zone.endsWith(dotApex)) return "";
  const candidate = zone.slice(0, zone.length - dotApex.length);
  return isValidV2PenSlug(candidate) ? candidate : "";
}

export function isValidV2Zone(zone) {
  if (typeof zone !== "string" || zone.startsWith("admin-")) return false;
  const penSlug = extractPenSlugFromZone(zone, ZONE_SUFFIX);
  if (!penSlug) return false;
  if (V2_RESERVED_SHARE_SLUGS.includes(penSlug) || penSlug.startsWith("ns")) {
    return false;
  }
  return true;
}

function isValidProxyTarget(val) {
  if (val === FAIL_CLOSED_PROXY) return true;
  if (typeof val !== "string") return false;
  const m = /^PROXY 127\.0\.0\.1:(\d+)$/.exec(val);
  if (!m) return false;
  return isValidV2EphemeralPort(Number(m[1]));
}

// Strict validator for Browser Exit PAC targets — strictly separate from
// pen proxy targets (`isValidProxyTarget`) and never allows "; DIRECT".
export function isValidExitTarget(val) {
  if (val === "DIRECT" || val === FAIL_CLOSED_PROXY) return true;
  if (typeof val !== "string") return false;
  const m = /^SOCKS5 127\.0\.0\.1:(\d+)$/.exec(val);
  if (!m) return false;
  return isValidV2EphemeralPort(Number(m[1]));
}

// shouldWarnMultiPenPrePsl reports whether >1 pen is currently enabled in the same
// browser profile before `<pen-apex>` is listed on the Public Suffix List.
export function shouldWarnMultiPenPrePsl(entries, { pslListed = false } = {}) {
  if (pslListed || !Array.isArray(entries)) {
    return false;
  }
  const enabledCount = entries.filter(
    (e) => Boolean(e && e.allowedByProfile && !e.squatted && !e.deleted && !e.quarantined),
  ).length;
  return enabledCount > 1;
}

// willExceedSinglePenPrePsl reports whether enabling candidateZone in this profile
// would put >1 pen active in the same profile pre-PSL.
export function willExceedSinglePenPrePsl(entries, candidateZone, { pslListed = false } = {}) {
  if (pslListed || !Array.isArray(entries)) {
    return false;
  }
  let enabledCount = 0;
  let alreadyEnabled = false;
  for (const e of entries) {
    if (e && e.allowedByProfile && !e.squatted && !e.deleted && !e.quarantined) {
      enabledCount++;
      if (e.zone === candidateZone) alreadyEnabled = true;
    }
  }
  return !alreadyEnabled && enabledCount >= 1;
}

const UNSAFE_DISPLAY_CHAR_RE =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
const UNSAFE_URL_CHAR_RE = /[\s\u0000-\u001f\u007f-\u009f]/;

function parsePositiveShareCount(val) {
  return Number.isInteger(val) && val > 0 && val <= 0xffffffff ? val : 0;
}

// sanitizeNativeShares strictly validates read-only HTTP(S) shares scoped to
// (penSlug, apex). Only canonical `https://<valid-v2-host>/` URLs matching the
// exact pen slug and ZONE_SUFFIX apex are kept; non-https, javascript:, off-apex,
// wrong-pen, multi-label, path/query/port, and control/BiDi entries are dropped.
//
// Enforces D-56 ("never truncate"): if `rawShares.length > V2_MAX_SHARES_PER_PEN`,
// rejects the entire over-cap list and returns `{ shares: [], omitted: true,
// shareCount: rawShares.length }` instead of silently keeping only the first 64.
export function sanitizeNativeShares(rawShares, penSlug, apex = ZONE_SUFFIX) {
  const pen = normalizeHost(penSlug);
  const normApex = normalizeHost(apex);
  if (
    !Array.isArray(rawShares) ||
    !pen ||
    normApex !== ZONE_SUFFIX ||
    !isValidV2Zone(`${pen}.${normApex}`)
  ) {
    return { shares: [], omitted: false, shareCount: 0 };
  }
  if (rawShares.length > V2_MAX_SHARES_PER_PEN) {
    return { shares: [], omitted: true, shareCount: rawShares.length };
  }

  const out = [];
  const seenUrls = new Set();
  const apexSuffix = "." + normApex;

  for (const item of rawShares) {
    if (!item || typeof item !== "object") continue;
    if (typeof item.url !== "string" || !item.url || UNSAFE_URL_CHAR_RE.test(item.url)) {
      continue;
    }
    if (!item.url.startsWith("https://") || !item.url.endsWith("/")) {
      continue;
    }
    const rawHost = item.url.slice("https://".length, -1);
    if (
      !rawHost ||
      rawHost !== rawHost.toLowerCase() ||
      rawHost.startsWith(".") ||
      rawHost.endsWith(".") ||
      !matchV2FlattenedHost(rawHost, pen, normApex)
    ) {
      continue;
    }

    let parsed;
    try {
      parsed = new URL(item.url);
    } catch (_) {
      continue;
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname !== rawHost ||
      parsed.port !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.href !== item.url
    ) {
      continue;
    }

    const label = rawHost.slice(0, rawHost.length - apexSuffix.length);
    const parts = label.split("--");
    if (parts.length !== 2) {
      continue;
    }
    const urlShare = parts[0];
    const urlPen = parts[1];
    if (urlPen !== pen || !isValidV2ShareSlug(urlShare)) {
      continue;
    }

    if (typeof item.name !== "string" || item.name !== urlShare) {
      continue;
    }

    let displayName = urlShare;
    if (item.display_name != null) {
      if (typeof item.display_name !== "string") continue;
      if (UNSAFE_DISPLAY_CHAR_RE.test(item.display_name)) continue;
      const trimmed = item.display_name.trim();
      if ([...trimmed].length > V2_MAX_DISPLAY_NAME_LEN) continue;
      if (trimmed.length > 0) displayName = trimmed;
    }

    if (seenUrls.has(item.url)) continue;
    seenUrls.add(item.url);

    out.push({
      name: urlShare,
      display_name: displayName,
      url: item.url,
    });
  }

  return { shares: out, omitted: false, shareCount: out.length };
}

// sanitizeNativeSnapshot strictly validates V2 data returned by hogman-native-host.
// Accepts only V2 read-only entries `{ pen, apex, port, up, shares?, shares_omitted?,
// share_count? }` scoped to ZONE_SUFFIX with ephemeral loopback ports (1024..65535).
// Squatted, deleted, quarantined, or malformed entries are forced to port 0 and empty shares.
export function sanitizeNativeSnapshot(raw) {
  const pens = [];
  const seen = new Set();
  const list = Array.isArray(raw && raw.pens) ? raw.pens : [];

  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    if (typeof item.pen !== "string" || typeof item.apex !== "string") continue;

    const penSlug = normalizeHost(item.pen);
    const apex = normalizeHost(item.apex);
    const zone = `${penSlug}.${apex}`;
    if (apex !== ZONE_SUFFIX || !isValidV2Zone(zone)) continue;
    if (seen.has(zone)) continue;

    const squatted = Boolean(item.squatted);
    const deleted = Boolean(item.deleted) || item.state === "deleted";
    const frozen = Boolean(item.frozen) || item.state === "frozen";
    const quarantined = Boolean(item.quarantined) || item.state === "quarantined" || frozen;
    const validPort =
      !squatted && !deleted && !quarantined && isValidV2EphemeralPort(item.port);
    const up = Boolean(item.up) && validPort;
    let shares = [];
    let sharesOmitted = false;
    let shareCount = 0;
    if (up) {
      const rawCount = parsePositiveShareCount(item.share_count);
      if (Boolean(item.shares_omitted)) {
        shares = [];
        sharesOmitted = true;
        shareCount = rawCount || (Array.isArray(item.shares) ? item.shares.length : 0);
      } else {
        const sanitized = sanitizeNativeShares(item.shares, penSlug, apex);
        shares = sanitized.shares;
        sharesOmitted = sanitized.omitted;
        shareCount = sanitized.omitted
          ? Math.max(sanitized.shareCount, rawCount)
          : sanitized.shares.length;
      }
    }
    seen.add(zone);
    pens.push({
      zone,
      pen: penSlug,
      apex,
      port: validPort ? item.port : 0,
      up,
      squatted,
      deleted,
      quarantined,
      shares,
      sharesOmitted,
      shareCount,
    });
  }

  pens.sort((a, b) => (b.zone.length - a.zone.length) || a.zone.localeCompare(b.zone));

  const pensBySlug = new Map();
  for (const p of pens) {
    pensBySlug.set(p.pen, p);
  }

  const exits = [];
  const seenExits = new Set();
  const rawExits = Array.isArray(raw && raw.exits) ? raw.exits : [];
  for (const item of rawExits) {
    if (exits.length >= MAX_NATIVE_EXITS) break;
    if (!item || typeof item !== "object") continue;
    if (
      typeof item.pen !== "string" ||
      typeof item.name !== "string" ||
      typeof item.service !== "string"
    ) {
      continue;
    }
    const pen = normalizeHost(item.pen);
    const name = item.name;
    const service = item.service;
    if (
      !isValidV2PenSlug(pen) ||
      !isValidV2Zone(`${pen}.${ZONE_SUFFIX}`) ||
      !isValidExitSlug(name) ||
      !isValidExitSlug(service) ||
      !isValidV2EphemeralPort(item.port)
    ) {
      continue;
    }
    const key = `${pen}/${name}`;
    if (seenExits.has(key)) continue;

    const matchingPen = pensBySlug.get(pen);
    const penBlocked = Boolean(
      matchingPen && (matchingPen.squatted || matchingPen.deleted || matchingPen.quarantined),
    );
    const up = !penBlocked && Boolean(item.up);

    let provider = "";
    if (typeof item.provider === "string") {
      if (!UNSAFE_DISPLAY_CHAR_RE.test(item.provider)) {
        const trimmed = item.provider.trim();
        if (trimmed.length > 0 && [...trimmed].length <= EXIT_PROVIDER_MAX_LEN) {
          provider = trimmed;
        }
      }
    }

    seenExits.add(key);
    exits.push({
      pen,
      name,
      service,
      provider,
      port: item.port,
      up,
    });
  }
  exits.sort((a, b) => a.pen.localeCompare(b.pen) || a.name.localeCompare(b.name));

  const rawProxyKind = typeof (raw && raw.os_proxy_kind) === "string" ? raw.os_proxy_kind : "";
  const version = typeof (raw && raw.version) === "string" ? raw.version : "";

  return {
    ok: Boolean(raw && raw.ok),
    version,
    pslListed: Boolean(raw && raw.psl_listed),
    pens,
    exits,
    osProxyConflict: Boolean(raw && raw.os_proxy_conflict),
    osProxyKind: rawProxyKind.length <= 64 ? rawProxyKind : "",
  };
}

// resolveActiveExitState resolves the active Browser Exit target strictly
// fail-closed: when an exit is selected and healthy while connected, routes
// via SOCKS5 127.0.0.1:<port> (with remote DNS); otherwise (disconnected,
// daemon stopped, exit down/removed, or pen quarantined) fails closed to
// 0.0.0.0:1 so ordinary browsing never leaks the user's real IP.
export function resolveActiveExitState(exits, activeExitPref, connected) {
  const pref = normalizeActiveExitPref(activeExitPref);
  if (!pref) {
    return {
      active: false,
      status: "off",
      target: "DIRECT",
      firefoxProxy: { type: "direct" },
      entry: null,
    };
  }
  const list = Array.isArray(exits) ? exits : [];
  const entry =
    connected === true
      ? list.find((e) => e && e.pen === pref.pen && e.name === pref.name) || null
      : null;
  if (connected === true && entry && entry.up === true && isValidV2EphemeralPort(entry.port)) {
    return {
      active: true,
      status: "active",
      target: `SOCKS5 127.0.0.1:${entry.port}`,
      firefoxProxy: {
        type: "socks",
        host: "127.0.0.1",
        port: entry.port,
        proxyDNS: true,
      },
      entry,
    };
  }
  return {
    active: true,
    status: "offline",
    target: FAIL_CLOSED_PROXY,
    firefoxProxy: FAIL_CLOSED_FIREFOX,
    entry,
  };
}

function isConfiguredEnabledZones(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function isAutoEnableEligiblePen(pen) {
  if (!pen || typeof pen !== "object") return false;
  if (typeof pen.zone !== "string" || !isValidV2Zone(pen.zone)) return false;
  if (
    pen.squatted ||
    pen.deleted ||
    pen.quarantined ||
    pen.frozen ||
    pen.state === "deleted" ||
    pen.state === "quarantined" ||
    pen.state === "frozen" ||
    (typeof pen.status === "string" && pen.status !== "active")
  ) {
    return false;
  }
  return Boolean(pen.up) && isValidV2EphemeralPort(pen.port);
}

// maybeAutoEnableSolePen implements the v0.2.2 per-profile allowlist rule:
// - If storedEnabledZones is already configured (any plain object, including
//   `{}` saved after the user unchecked a pen), honor it verbatim and never
//   auto-enable anything.
// - On a fresh profile (`storedEnabledZones` is `undefined` or `null`):
//   - 0 pens: leave unset (`shouldPersist: false`) so the user's first pen can
//     auto-enable once created/joined.
//   - Exactly 1 pen AND it is active (up, valid ephemeral port, not squatted,
//     deleted, quarantined, or frozen): auto-enable `{ [zone]: true }` and
//     persist it so future pens start blocked by default.
//   - 1 non-active pen (quarantined, frozen, deleted, squatted, or down):
//     do not auto-enable and leave unset (`shouldPersist: false`).
//   - 2 or more pens: fail closed (keep all blocked) and persist `{}` to
//     preserve pre-PSL multi-pen isolation.
export function maybeAutoEnableSolePen(pens, storedEnabledZones) {
  if (isConfiguredEnabledZones(storedEnabledZones)) {
    return { enabledZones: storedEnabledZones, shouldPersist: false, autoEnabledZone: "" };
  }
  if (storedEnabledZones !== undefined && storedEnabledZones !== null) {
    return { enabledZones: {}, shouldPersist: false, autoEnabledZone: "" };
  }
  const list = Array.isArray(pens) ? pens : [];
  if (list.length === 0) {
    return { enabledZones: {}, shouldPersist: false, autoEnabledZone: "" };
  }
  if (list.length === 1) {
    const sole = list[0];
    if (isAutoEnableEligiblePen(sole)) {
      return {
        enabledZones: { [sole.zone]: true },
        shouldPersist: true,
        autoEnabledZone: sole.zone,
      };
    }
    return { enabledZones: {}, shouldPersist: false, autoEnabledZone: "" };
  }
  return { enabledZones: {}, shouldPersist: true, autoEnabledZone: "" };
}

// computeEffectiveRoutes enforces a per-profile allowlist by default:
// - Empty enabledZones means NOTHING routes in this browser profile until the
//   user explicitly enables a pen in this profile.
// - Disabled, squatted, deleted, quarantined, or invalid-port pens always fail closed.
export function computeEffectiveRoutes(pens, profilePrefs = {}) {
  const enabled = (profilePrefs && profilePrefs.enabledZones) || {};

  const routes = {}; // zone -> "PROXY 127.0.0.1:<port>" | FAIL_CLOSED_PROXY
  const entries = [];
  for (const pen of pens) {
    const allowedByProfile = Boolean(enabled[pen.zone]);
    const portValid = isValidV2EphemeralPort(pen.port);
    let target = FAIL_CLOSED_PROXY;
    let routeStatus = "disabled";
    if (pen.squatted) {
      target = FAIL_CLOSED_PROXY;
      routeStatus = "squatted";
    } else if (pen.deleted) {
      target = FAIL_CLOSED_PROXY;
      routeStatus = "deleted";
    } else if (pen.quarantined) {
      target = FAIL_CLOSED_PROXY;
      routeStatus = "quarantined";
    } else if (!portValid) {
      target = FAIL_CLOSED_PROXY;
      routeStatus = "down";
    } else if (allowedByProfile) {
      target = `PROXY 127.0.0.1:${pen.port}`;
      routeStatus = pen.up ? "active" : "offline";
    }
    routes[pen.zone] = target;
    entries.push({ ...pen, allowedByProfile, routeStatus, target });
  }
  return { routes, entries };
}

// buildPACScript generates a pure-data, fail-closed V2 PAC script in memory.
// Precedence:
//   1. `p.hogpen.network` and `*.p.hogpen.network` strictly first (unchanged).
//   2. When activeExitTarget !== "DIRECT": loopback hosts (`localhost`,
//      `*.localhost`, `127.0.0.1`, `::1`, `[::1]`) return `"DIRECT"`, and all
//      other hosts return `activeExitTarget` (`SOCKS5 127.0.0.1:<port>` or
//      `FAIL_CLOSED_PROXY`).
//   3. Otherwise `"DIRECT"`.
// Never interpolates raw strings as JS code, never uses dnsResolve(), and never
// appends "; DIRECT". Invalid activeExitTarget values fail closed.
export function buildPACScript(routes = {}, activeExitTarget = "DIRECT") {
  const safeInput = routes && typeof routes === "object" ? routes : {};
  const zones = Object.keys(safeInput).sort((a, b) => (b.length - a.length) || a.localeCompare(b));
  const v2Pens = [];
  const v2Routes = {};

  for (const z of zones) {
    const val = safeInput[z];
    if (!isValidV2Zone(z)) continue;
    if (!isValidProxyTarget(val)) continue;
    const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
    if (penSlug) {
      v2Pens.push(penSlug);
      v2Routes[penSlug] = val;
    }
  }

  const safeExitTarget = isValidExitTarget(activeExitTarget)
    ? activeExitTarget
    : FAIL_CLOSED_PROXY;

  return [
    "// Generated in memory by the Hogman browser extension.",
    `var APEX = ${JSON.stringify(ZONE_SUFFIX)};`,
    `var APEX_DOT = ${JSON.stringify("." + ZONE_SUFFIX)};`,
    `var V2_PENS = ${JSON.stringify(v2Pens)};`,
    `var V2_ROUTES = ${JSON.stringify(v2Routes)};`,
    `var V2_RESERVED = ${JSON.stringify(V2_RESERVED_SHARE_SLUGS)};`,
    `var SHARE_RE = ${V2_SHARE_SLUG_RE.toString()};`,
    `var FAIL_CLOSED = ${JSON.stringify(FAIL_CLOSED_PROXY)};`,
    `var EXIT_TARGET = ${JSON.stringify(safeExitTarget)};`,
    "function FindProxyForURL(url, host) {",
    '  host = String(host || "").toLowerCase().replace(/\\.+$/, "");',
    "  if (host === APEX) return FAIL_CLOSED;",
    "  if (host.length >= APEX_DOT.length && host.slice(-APEX_DOT.length) === APEX_DOT) {",
    "    var label = host.slice(0, host.length - APEX_DOT.length);",
    '    if (label.length > 0 && label.indexOf(".") === -1 && label.length <= 63) {',
    "      for (var j = 0; j < V2_PENS.length; j++) {",
    '        var sfx = "--" + V2_PENS[j];',
    "        if (label.length >= sfx.length + 3 && label.slice(-sfx.length) === sfx) {",
    "          var prefix = label.slice(0, label.length - sfx.length);",
    '          var parts = prefix.split("--");',
    "          if (parts.length !== 1) return FAIL_CLOSED;",
    "          var share = parts[0];",
    '          if (!SHARE_RE.test(share) || share.slice(0, 2) === "ns") return FAIL_CLOSED;',
    "          for (var k = 0; k < V2_RESERVED.length; k++) {",
    "            if (share === V2_RESERVED[k]) return FAIL_CLOSED;",
    "          }",
    "          return V2_ROUTES[V2_PENS[j]];",
    "        }",
    "      }",
    "    }",
    "    return FAIL_CLOSED;",
    "  }",
    '  if (EXIT_TARGET !== "DIRECT") {',
    '    if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]" || (host.length > 10 && host.slice(-10) === ".localhost")) return "DIRECT";',
    "    return EXIT_TARGET;",
    "  }",
    '  return "DIRECT";',
    "}",
    "",
  ].join("\n");
}

// isKnownPenHost reports whether rawHost matches a V2 flattened single-label
// share host (`<share>--<pen>.<apex>`)
// for a pen already present in routes.
export function isKnownPenHost(rawHost, routes = {}) {
  const host = normalizeHost(rawHost);
  if (!host || !routes || typeof routes !== "object") return false;
  for (const z of Object.keys(routes)) {
    if (!isValidV2Zone(z)) continue;
    const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
    if (penSlug && matchV2FlattenedHost(host, penSlug, ZONE_SUFFIX)) return true;
  }
  return false;
}

// resolveFirefoxProxy returns a Firefox proxy.ProxyInfo object for a V2
// flattened request host under `<pen-apex>` (always fail-closed for disabled,
// squatted, deleted, quarantined, multi-label, paused, or unknown hosts).
export function resolveFirefoxProxy(rawHost, routes = {}) {
  const host = normalizeHost(rawHost);
  if (!host) return FAIL_CLOSED_FIREFOX;

  const apexDot = "." + ZONE_SUFFIX;
  if (host === ZONE_SUFFIX) return FAIL_CLOSED_FIREFOX;
  if (!host.endsWith(apexDot)) return undefined;

  const label = host.slice(0, host.length - apexDot.length);
  if (label.length > 0 && !label.includes(".")) {
    const safeRoutes = routes && typeof routes === "object" ? routes : {};
    const zones = Object.keys(safeRoutes).sort((a, b) => (b.length - a.length) || a.localeCompare(b));
    for (const z of zones) {
      if (!isValidV2Zone(z)) continue;
      const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
      if (penSlug && matchV2FlattenedHost(host, penSlug, ZONE_SUFFIX)) {
        const m = /^PROXY 127\.0\.0\.1:(\d+)$/.exec(safeRoutes[z]);
        if (!m) return FAIL_CLOSED_FIREFOX;
        const port = Number(m[1]);
        return isValidV2EphemeralPort(port)
          ? { type: "http", host: "127.0.0.1", port }
          : FAIL_CLOSED_FIREFOX;
      }
    }
  }

  return FAIL_CLOSED_FIREFOX;
}
