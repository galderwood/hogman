// Shared validation, per-profile allowlist, V2 flattened single-label matching,
// pre-PSL multi-pen warning helpers, and fail-closed PAC builder.
// Loaded as an ES module by Chrome/Firefox background workers, popup, and tests.

import {
  ADMIN_HOST_RE,
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  HOGMAN_PORT_MAX,
  HOGMAN_PORT_MIN,
  HOSTED_ZONE_RE,
  V2_DEFAULT_PEN_APEX,
  V2_EPHEMERAL_PORT_MAX,
  V2_EPHEMERAL_PORT_MIN,
  V2_PEN_SLUG_RE,
  V2_RESERVED_SHARE_SLUGS,
  V2_SHARE_SLUG_RE,
  V2_SUBPEN_SLUG_RE,
  ZONE_SUFFIX,
} from "./constants.js";

export {
  ADMIN_HOST_RE,
  FAIL_CLOSED_FIREFOX,
  FAIL_CLOSED_PROXY,
  HOGMAN_PORT_MAX,
  HOGMAN_PORT_MIN,
  HOSTED_ZONE_RE,
  V2_DEFAULT_PEN_APEX,
  V2_EPHEMERAL_PORT_MAX,
  V2_EPHEMERAL_PORT_MIN,
  ZONE_SUFFIX,
};

export function normalizeHost(host) {
  if (typeof host !== "string") return "";
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

export function isHostedZone(zone) {
  return typeof zone === "string" && !zone.startsWith("admin-") && HOSTED_ZONE_RE.test(zone);
}

export function isValidAdminHost(host) {
  return typeof host === "string" && ADMIN_HOST_RE.test(host);
}

export function isValidHogmanPort(port) {
  return Number.isInteger(port) && port >= HOGMAN_PORT_MIN && port <= HOGMAN_PORT_MAX;
}

export function isValidV2EphemeralPort(port) {
  return Number.isInteger(port) && port >= V2_EPHEMERAL_PORT_MIN && port <= V2_EPHEMERAL_PORT_MAX;
}

export function isValidV2PenSlug(slug) {
  return typeof slug === "string" && !slug.includes("--") && V2_PEN_SLUG_RE.test(slug);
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

export function isValidV2SubPenSlug(slug) {
  return typeof slug === "string" && !slug.includes("--") && V2_SUBPEN_SLUG_RE.test(slug);
}

// Validates a Hogman V2 flattened single DNS label:
//   <share>--<pen> or <share>--<subpen>--<pen>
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
  if (parts.length === 3) {
    return (
      isValidV2ShareSlug(parts[0]) &&
      isValidV2SubPenSlug(parts[1]) &&
      isValidV2PenSlug(parts[2])
    );
  }
  return false;
}

// Matches a V2 flattened single-label share FQDN strictly belonging to (penSlug, apex):
// - Rejects any `.` before `.${apex}` (e.g. `a.b--bar.<apex>` -> false)
// - Enforces exact `--${penSlug}.${apex}` suffix (e.g. `app--foobar.<apex>` never matches `bar`)
// - Validates the single-label share/subpen/pen grammar.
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

function isValidV2Zone(zone) {
  if (typeof zone !== "string" || zone.startsWith("admin-")) return false;
  const penSlug = extractPenSlugFromZone(zone, ZONE_SUFFIX);
  if (!penSlug) return false;
  if (V2_RESERVED_SHARE_SLUGS.includes(penSlug) || penSlug.startsWith("ns")) {
    return false;
  }
  return true;
}

function isValidProxyTarget(val, allowEphemeralPorts) {
  if (val === FAIL_CLOSED_PROXY) return true;
  const m = /^PROXY 127\.0\.0\.1:(\d+)$/.exec(val);
  if (!m) return false;
  const port = Number(m[1]);
  return allowEphemeralPorts ? isValidV2EphemeralPort(port) : isValidHogmanPort(port);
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

// sanitizeNativeSnapshot strictly validates data returned by hogman native host.
// Supports both V2 read-only entries `{ pen, apex, port, up }` (ephemeral 1024..65535)
// and V1 entries `{ zone, port, up }` (17000..26999). Squatted, deleted, quarantined,
// or malformed entries are forced to port 0.
export function sanitizeNativeSnapshot(raw) {
  const pens = [];
  const seen = new Set();
  const list = Array.isArray(raw && raw.pens) ? raw.pens : [];
  let hasV2Entry = false;

  for (const item of list) {
    if (!item || typeof item !== "object") continue;

    const hasV2Shape = typeof item.pen === "string" && typeof item.apex === "string";
    let zone = "";
    let penSlug = "";
    let apex = ZONE_SUFFIX;
    let isV2 = false;

    if (hasV2Shape) {
      penSlug = normalizeHost(item.pen);
      apex = normalizeHost(item.apex);
      zone = `${penSlug}.${apex}`;
      if (apex !== ZONE_SUFFIX || !isValidV2Zone(zone)) continue;
      isV2 = true;
      hasV2Entry = true;
    } else {
      zone = normalizeHost(item.zone);
      if (!zone || !isHostedZone(zone)) continue;
      penSlug = extractPenSlugFromZone(zone, ZONE_SUFFIX);
    }

    if (!zone || seen.has(zone)) continue;
    const squatted = Boolean(item.squatted);
    const deleted = Boolean(item.deleted) || item.state === "deleted";
    const quarantined = Boolean(item.quarantined) || item.state === "quarantined";
    const portOk = isV2 ? isValidV2EphemeralPort(item.port) : isValidHogmanPort(item.port);
    const validPort = !squatted && !deleted && !quarantined && portOk;
    seen.add(zone);
    pens.push({
      zone,
      pen: penSlug,
      apex,
      v2: isV2,
      port: validPort ? item.port : 0,
      up: Boolean(item.up) && validPort,
      hosted: true,
      squatted,
      deleted,
      quarantined,
    });
  }

  pens.sort((a, b) => (b.zone.length - a.zone.length) || a.zone.localeCompare(b.zone));
  const rawProxyKind = typeof (raw && raw.os_proxy_kind) === "string" ? raw.os_proxy_kind : "";
  const rawVpnIface = typeof (raw && raw.vpn_interface) === "string" ? raw.vpn_interface : "";
  const rawAdminHost = normalizeHost(raw && raw.admin_host);
  const adminHost = isValidAdminHost(rawAdminHost) ? rawAdminHost : "";
  const adminPort = adminHost && isValidHogmanPort(raw && raw.admin_port) ? raw.admin_port : 0;
  const version = typeof (raw && raw.version) === "string" ? raw.version : "";

  return {
    ok: Boolean(raw && raw.ok),
    version,
    v2: version === "2" || hasV2Entry,
    pslListed: Boolean(raw && raw.psl_listed),
    pens,
    adminHost,
    adminPort,
    osProxyConflict: Boolean(raw && raw.os_proxy_conflict),
    osProxyKind: rawProxyKind.length <= 64 ? rawProxyKind : "",
    vpnOverride: Boolean(raw && raw.vpn_override),
    vpnInterface: rawVpnIface.length <= 32 ? rawVpnIface : "",
  };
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
    const portValid = pen.v2 ? isValidV2EphemeralPort(pen.port) : isValidHogmanPort(pen.port);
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

// isDashboardAllowedInProfile reports whether the local admin dashboard host
// may be routed in this browser profile. Zero-pen profiles fail closed by default
// until the user enables at least one pen or explicitly opts in via allowDashboard.
export function isDashboardAllowedInProfile(entries, profilePrefs = {}) {
  if (Boolean(profilePrefs && profilePrefs.allowDashboard)) {
    return true;
  }
  if (!Array.isArray(entries)) {
    return false;
  }
  return entries.some(
    (e) => Boolean(e && e.allowedByProfile && !e.squatted && !e.deleted && !e.quarantined),
  );
}

// buildPACScript generates a pure-data, fail-closed PAC script in memory.
// Supports V2 flattened single-label `<share>--<pen>.<apex>` / `<share>--<subpen>--<pen>.<apex>`
// matching (strictly rejecting any `.` before `.<apex>` and rejecting partial pen suffixes
// such as `app--foobar.<apex>` against pen `bar`), while keeping V1 subdomain routes compatible.
// Never interpolates raw strings as JS code, never uses dnsResolve(), and never appends "; DIRECT".
export function buildPACScript(routes = {}, adminRoute = null, opts = {}) {
  const allowEphemeralPorts = Boolean(opts && opts.v2EphemeralPorts);
  const v2Only = Boolean(opts && opts.v2Only);
  const allowV2Zones = allowEphemeralPorts || v2Only;
  const safeInput = routes && typeof routes === "object" ? routes : {};
  const zones = Object.keys(safeInput).sort((a, b) => (b.length - a.length) || a.localeCompare(b));
  const table = {};
  const v2Pens = [];
  const v2Routes = {};

  for (const z of zones) {
    const val = safeInput[z];
    const v2ZoneOk = isValidV2Zone(z);
    const v1ZoneOk = isHostedZone(z);
    if (allowV2Zones ? !(v2ZoneOk || (!v2Only && v1ZoneOk)) : !v1ZoneOk) continue;
    if (!isValidProxyTarget(val, allowEphemeralPorts)) continue;
    if (!v2Only && v1ZoneOk) {
      table[z] = val;
    }
    if (v2ZoneOk) {
      const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
      if (penSlug) {
        v2Pens.push(penSlug);
        v2Routes[penSlug] = val;
      }
    }
  }
  const ordered = Object.keys(table);
  let adminHost = "";
  let adminTarget = "";
  if (adminRoute && typeof adminRoute === "object") {
    const candidateHost = normalizeHost(adminRoute.host);
    if (isValidAdminHost(candidateHost) && isValidHogmanPort(adminRoute.port)) {
      adminHost = candidateHost;
      adminTarget = `PROXY 127.0.0.1:${adminRoute.port}`;
    }
  }
  return [
    "// Generated in memory by the Hogman browser extension.",
    `var APEX = ${JSON.stringify(ZONE_SUFFIX)};`,
    `var APEX_DOT = ${JSON.stringify("." + ZONE_SUFFIX)};`,
    `var V2_ONLY = ${JSON.stringify(v2Only)};`,
    `var ADMIN_HOST = ${JSON.stringify(adminHost)};`,
    `var ADMIN_TARGET = ${JSON.stringify(adminTarget)};`,
    `var V2_PENS = ${JSON.stringify(v2Pens)};`,
    `var V2_ROUTES = ${JSON.stringify(v2Routes)};`,
    `var V2_RESERVED = ${JSON.stringify(V2_RESERVED_SHARE_SLUGS)};`,
    `var ZONES = ${JSON.stringify(ordered)};`,
    `var ROUTES = ${JSON.stringify(table)};`,
    `var FAIL_CLOSED = ${JSON.stringify(FAIL_CLOSED_PROXY)};`,
    "function FindProxyForURL(url, host) {",
    '  host = String(host || "").toLowerCase().replace(/\\.+$/, "");',
    "  if (ADMIN_HOST && host === ADMIN_HOST) return ADMIN_TARGET;",
    "  if (host.length > APEX_DOT.length && host.slice(-APEX_DOT.length) === APEX_DOT) {",
    "    var label = host.slice(0, host.length - APEX_DOT.length);",
    '    if (label.indexOf(".") === -1 && label.length <= 63) {',
    "      for (var j = 0; j < V2_PENS.length; j++) {",
    '        var sfx = "--" + V2_PENS[j];',
    "        if (label.length >= sfx.length + 3 && label.slice(-sfx.length) === sfx) {",
    "          var prefix = label.slice(0, label.length - sfx.length);",
    '          var parts = prefix.split("--");',
    "          if (parts.length !== 1 && parts.length !== 2) return FAIL_CLOSED;",
    "          var share = parts[0];",
    '          if (share.length < 3 || share.length > 20 || share.slice(0, 2) === "ns") return FAIL_CLOSED;',
    "          for (var k = 0; k < V2_RESERVED.length; k++) {",
    "            if (share === V2_RESERVED[k]) return FAIL_CLOSED;",
    "          }",
    "          if (parts.length === 2 && (parts[1].length < 1 || parts[1].length > 19)) return FAIL_CLOSED;",
    "          return V2_ROUTES[V2_PENS[j]];",
    "        }",
    "      }",
    "      if (V2_ONLY) return FAIL_CLOSED;",
    "    } else if (V2_ONLY) {",
    "      return FAIL_CLOSED;",
    "    }",
    "  }",
    "  if (!V2_ONLY) {",
    "    for (var i = 0; i < ZONES.length; i++) {",
    "      var z = ZONES[i];",
    '      if (host === z || dnsDomainIs(host, "." + z)) return ROUTES[z];',
    "    }",
    "  }",
    "  if (host === APEX || dnsDomainIs(host, APEX_DOT)) return FAIL_CLOSED;",
    '  return "DIRECT";',
    "}",
    "",
  ].join("\n");
}

// buildV2PACScript builds a strict V2-only single-label flattened PAC supporting
// ephemeral loopback ports (1024..65535) and rejecting all multi-label prefixes before `.<apex>`.
export function buildV2PACScript(routes = {}) {
  return buildPACScript(routes, null, { v2EphemeralPorts: true, v2Only: true });
}

// isKnownPenHost reports whether rawHost matches a pen already present in routes
// (either V2 flattened single-label `--<pen>.<apex>` or V1 `<pen>.<apex>`).
export function isKnownPenHost(rawHost, routes = {}, opts = {}) {
  const v2Only = Boolean(opts && opts.v2Only);
  const host = normalizeHost(rawHost);
  if (!host || !routes || typeof routes !== "object") return false;
  for (const z of Object.keys(routes)) {
    const v2ZoneOk = isValidV2Zone(z);
    const v1ZoneOk = isHostedZone(z);
    if (!v2ZoneOk && !v1ZoneOk) continue;
    if (v2ZoneOk) {
      const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
      if (penSlug && matchV2FlattenedHost(host, penSlug, ZONE_SUFFIX)) return true;
    }
    if (!v2Only && v1ZoneOk && (host === z || host.endsWith("." + z))) return true;
  }
  return false;
}

// resolveFirefoxProxy returns a Firefox proxy.ProxyInfo object for a request
// host matching `<pen-apex>` (always fail-closed for disabled, squatted, deleted,
// quarantined, multi-label V2, paused, or unknown pen hostnames).
export function resolveFirefoxProxy(rawHost, routes = {}, adminRoute = null, opts = {}) {
  const allowEphemeralPorts = Boolean(opts && opts.v2EphemeralPorts);
  const v2Only = Boolean(opts && opts.v2Only);
  const allowV2Zones = allowEphemeralPorts || v2Only;
  const host = normalizeHost(rawHost);
  if (!host) return FAIL_CLOSED_FIREFOX;
  if (adminRoute && typeof adminRoute === "object") {
    const adminHost = normalizeHost(adminRoute.host);
    if (isValidAdminHost(adminHost) && isValidHogmanPort(adminRoute.port) && host === adminHost) {
      return { type: "http", host: "127.0.0.1", port: adminRoute.port };
    }
  }
  const safeRoutes = routes && typeof routes === "object" ? routes : {};
  const zones = Object.keys(safeRoutes).sort((a, b) => (b.length - a.length) || a.localeCompare(b));

  const parseTargetPort = (target) => {
    const m = /^PROXY 127\.0\.0\.1:(\d+)$/.exec(target);
    if (!m) return 0;
    const port = Number(m[1]);
    return (allowEphemeralPorts ? isValidV2EphemeralPort(port) : isValidHogmanPort(port)) ? port : 0;
  };

  // 1. V2 flattened single-label `<share>--<pen>.<apex>` / `<share>--<subpen>--<pen>.<apex>`.
  const apexDot = "." + ZONE_SUFFIX;
  if (host.endsWith(apexDot) && host.length > apexDot.length) {
    const label = host.slice(0, host.length - apexDot.length);
    if (!label.includes(".")) {
      for (const z of zones) {
        const zoneOk = allowV2Zones ? isValidV2Zone(z) : isHostedZone(z) && isValidV2Zone(z);
        if (!zoneOk) continue;
        const penSlug = extractPenSlugFromZone(z, ZONE_SUFFIX);
        if (penSlug && matchV2FlattenedHost(host, penSlug, ZONE_SUFFIX)) {
          const port = parseTargetPort(safeRoutes[z]);
          return port > 0 ? { type: "http", host: "127.0.0.1", port } : FAIL_CLOSED_FIREFOX;
        }
      }
      if (v2Only) return FAIL_CLOSED_FIREFOX;
    } else if (v2Only) {
      return FAIL_CLOSED_FIREFOX;
    }
  }

  // 2. Legacy V1 subdomain routing (disabled in strict v2Only mode).
  if (!v2Only) {
    for (const z of zones) {
      if (!isHostedZone(z)) continue;
      if (host === z || host.endsWith("." + z)) {
        const port = parseTargetPort(safeRoutes[z]);
        return port > 0 ? { type: "http", host: "127.0.0.1", port } : FAIL_CLOSED_FIREFOX;
      }
    }
  }

  if (host === ZONE_SUFFIX || host.endsWith(apexDot)) {
    return FAIL_CLOSED_FIREFOX;
  }
  return undefined;
}
