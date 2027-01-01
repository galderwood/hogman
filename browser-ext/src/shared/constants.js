// Shared constants for the Hogman browser extensions (Chrome & Firefox MV3).
// Imported as an ES module by background workers, popup UI, PAC builder, and tests.

export const NATIVE_HOST = "network.hogman.browser";

export const ZONE_SUFFIX = "p.hogpen.network";
export const V2_DEFAULT_PEN_APEX = ZONE_SUFFIX;

export const HOST_PERMISSION_ORIGINS = Object.freeze([
  `*://*.${ZONE_SUFFIX}/*`,
  `*://${ZONE_SUFFIX}/*`,
]);

// Hogman V2 flattened URL grammar and ephemeral loopback port bounds:
//   <share>--<pen>.<pen-apex>
export const V2_EPHEMERAL_PORT_MIN = 1024;
export const V2_EPHEMERAL_PORT_MAX = 65535;
export const V2_MAX_SHARES_PER_PEN = 64;
export const V2_MAX_DISPLAY_NAME_LEN = 64;
export const POPUP_INLINE_SHARE_LIMIT = 6;
export const V2_PEN_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,18}[a-z0-9])$/;
export const V2_SHARE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,18}[a-z0-9])$/;
export const V2_RESERVED_SHARE_SLUGS = Object.freeze([
  "home",
  "admin",
  "console",
  "_psl",
  "_dmarc",
]);

export const EXIT_SLUG_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
export const EXIT_PROVIDER_MAX_LEN = 64;
export const MAX_NATIVE_EXITS = 64;
export const OPTIONAL_PRIVACY_PERMISSION = "privacy";
export const OPTIONAL_ALL_URLS_ORIGIN = "<all_urls>";

// 0.0.0.0:1 is used for fail-closed routing (never port 0, which Chromium treats
// as invalid syntax and silently falls back to DIRECT):
// - On Windows (Winsock), connect(0.0.0.0:1) fails immediately with WSAEADDRNOTAVAIL,
//   defeating non-admin local port-1 squatting.
// - On macOS/Linux, port 1 is privileged and zero packets ever leave the host,
//   defeating rogue Wi-Fi SYN-ACK interception of off-box IPs (e.g. 192.0.2.1:9)
//   with an instant error instead of a 30-75s SYN hang.
export const FAIL_CLOSED_PROXY = "PROXY 0.0.0.0:1";
export const FAIL_CLOSED_FIREFOX = Object.freeze({
  type: "http",
  host: "0.0.0.0",
  port: 1,
});

export const BADGE_COLORS = Object.freeze({
  paused: "#666666",
  error: "#b91c1c",
  active: "#15803d",
  exit: "#0f766e",
  exitOffline: "#d97706",
});

export const STORAGE_KEYS = Object.freeze({
  paused: "paused",
  enabledZones: "enabledZones",
  activeExit: "activeExit",
  allowOSProxyOverride: "allowOSProxyOverride",
  lastKnownOSProxyConflict: "lastKnownOSProxyConflict",
  lastKnownOSProxyKind: "lastKnownOSProxyKind",
});
