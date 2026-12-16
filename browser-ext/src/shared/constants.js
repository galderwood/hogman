// Shared constants for the Hogman browser extensions (Chrome & Firefox MV3).
// Imported as an ES module by background workers, popup UI, PAC builder, and tests.

export const NATIVE_HOST = "network.hogman.browser";

export const ZONE_SUFFIX = "p.hogpen.network";
export const V2_DEFAULT_PEN_APEX = ZONE_SUFFIX;

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export const HOST_PERMISSION_ORIGINS = Object.freeze([
  `*://*.${ZONE_SUFFIX}/*`,
  `*://${ZONE_SUFFIX}/*`,
]);

export const HOSTED_ZONE_RE = new RegExp(
  `^[a-z][a-z0-9-]{1,28}[a-z0-9]\\.${escapeRegExp(ZONE_SUFFIX)}$`,
);
export const ADMIN_HOST_RE = new RegExp(
  `^admin-[a-z2-7]{12}\\.${escapeRegExp(ZONE_SUFFIX)}$`,
);
export const HOGMAN_PORT_MIN = 17000;
export const HOGMAN_PORT_MAX = 26999;

// Hogman V2 flattened URL grammar and ephemeral loopback port bounds:
//   <share>--<pen>.<pen-apex>
//   <share>--<subpen>--<pen>.<pen-apex>
export const V2_EPHEMERAL_PORT_MIN = 1024;
export const V2_EPHEMERAL_PORT_MAX = 65535;
export const V2_PEN_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,18}[a-z0-9])$/;
export const V2_SHARE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,18}[a-z0-9])$/;
export const V2_SUBPEN_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,17}[a-z0-9])?$/;
export const V2_RESERVED_SHARE_SLUGS = Object.freeze([
  "home",
  "admin",
  "console",
  "_psl",
  "_dmarc",
]);

// Port 1 on 127.0.0.1 is used for fail-closed routing (never port 0, which
// Chromium treats as invalid syntax and silently falls back to DIRECT).
export const FAIL_CLOSED_PROXY = "PROXY 127.0.0.1:1";
export const FAIL_CLOSED_FIREFOX = Object.freeze({
  type: "http",
  host: "127.0.0.1",
  port: 1,
});

export const BADGE_COLORS = Object.freeze({
  paused: "#666666",
  error: "#b91c1c",
  active: "#15803d",
});

export const STORAGE_KEYS = Object.freeze({
  paused: "paused",
  enabledZones: "enabledZones",
  allowDashboard: "allowDashboard",
  allowOSProxyOverride: "allowOSProxyOverride",
  lastKnownOSProxyConflict: "lastKnownOSProxyConflict",
  lastKnownOSProxyKind: "lastKnownOSProxyKind",
});
