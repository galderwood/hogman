# Hogman Browser Extension

Minimal Manifest V3 browser extension for Chrome, Brave, Edge, Arc, Vivaldi, Chromium, Firefox (140+), and LibreWolf that routes your Hogman pen sites (`*.p.hogpen.network`) straight to your local `hogman` proxy — even while an OS VPN (ProtonVPN, Mullvad, corporate VPNs) is connected and overriding system proxy settings.

> **Status (v0.2.3):** Packaged for the Chrome Web Store (`mgokdogedagoejnjmjpmbcmicbmhplkk`) and Firefox Add-ons (AMO, `hogman-browser@hogman.network`). Developers can also build and load unpacked builds locally from `browser-ext/dist/` using the steps below. Run `hogman vt100` in a terminal for the live pen console.
>
> **Scope (hosted `*.p.hogpen.network` only):** Desktop Chrome, Brave, Edge, Arc, Vivaldi, Chromium, and Firefox (140+) are supported (there is no Safari extension yet). The published store builds cover hosted `*.p.hogpen.network` pens exclusively so extension permissions stay minimal (no `<all_urls>`). Pens on any other domain (such as staging environments or custom/self-hosted domains) are ignored by the store build — build an unpacked staging extension with `--zone-suffix` below.

Ordinary browsing is never routed through Hogman: non-pen traffic returns `DIRECT` (on Chrome/Brave/Edge) or passes through untouched (on Firefox), so it continues riding through your VPN as normal.

## How it works

1. `hogman init` / `hogman knock` (or `hogman browser-setup`) installs a read-only per-user Native Messaging host (`hogman-native-host`, `network.hogman.browser`) and registers `network.hogman.browser.json` with zero `sudo`, alongside the per-user background daemon (`hogman service status|stop|uninstall`).
2. `hogman-native-host` verifies the browser caller origin against the compiled-in official extension allowlist before connecting to the `0600` owner-verified local daemon socket (`daemon.sock`).
3. The extension receives read-only pen snapshots (`pen`, `apex`, loopback `127.0.0.1:<ephemeral>` port `1024-65535`, liveness, and verified HTTP(S) `shares`), validates every pen slug, port, and flattened share URL itself, builds its own fail-closed routing rules in memory (never downloading or evaluating remote PAC scripts), displays clickable inline share links in the popup (up to 6 per pen, with an overflow link), and provides a built-in full-tab Pen Home directory (`home.html`) with live search — strictly for pens enabled and active in that browser profile, with zero additional permissions.
4. **Fail-closed everywhere:** in every controllable state (no host, zero pens, paused, disabled pen, or unknown pen), `p.hogpen.network` and `*.p.hogpen.network` route to `0.0.0.0:1` (never `DIRECT`), so pen hostnames never leak to public DNS. When an optional Browser Exit (`browser_exit = true`) is enabled and goes offline or the daemon disconnects, non-pen traffic fails closed to `0.0.0.0:1` until you switch back to **Off (Direct)**.
5. **Per-profile allowlist with sole-pen auto-enable:** in a fresh browser profile with no saved allowlist, a single active pen is enabled automatically and persisted to that profile's `enabledZones` so first-time setup works immediately. Fresh profiles that already see two or more pens start with an empty allowlist (`{}`), and additional pens joined later start blocked until you explicitly enable them in that profile's popup, keeping mutually untrusted pens isolated across browser profiles. Unchecking a pen saves `{}` so it stays blocked across refreshes and browser restarts.
6. **Proxy conflict safety:** on Chromium, the extension checks `chrome.proxy.settings.get({})` (`levelOfControl`) and the native host's OS-proxy check before applying its PAC, refusing to silently overwrite another VPN/proxy extension or corporate OS proxy.
7. **Firefox Private Windows:** Firefox disables extensions in Private Windows by default. Pen names opened in a Private Window go to public DNS unless you enable **"Run in Private Windows"** for Hogman in Add-ons.
8. **Clean removal:** to stop and remove Hogman's per-user background services, launcher symlink, and browser Native Messaging manifests from this machine, run `hogman service uninstall --all` and `hogman browser-setup --uninstall`. To revoke a device from a pen, run `hogman kick --pen <pen> <target>` from the owner device.

## Permissions

- **Chrome / Brave / Edge:** `proxy`, `nativeMessaging`, `storage`, plus optional `privacy` (requested only when enabling a Browser Exit to set `disable_non_proxied_udp` for WebRTC IP leak protection; no `host_permissions`, no `<all_urls>`, no `tabs`, no `cookies`, no `webRequest`).
- **Firefox (140+):** `proxy`, `nativeMessaging`, `storage`, and `host_permissions` scoped strictly to `*://*.p.hogpen.network/*` and `*://p.hogpen.network/*`, plus optional `<all_urls>` host permission and optional `privacy` permission (requested only when enabling a Browser Exit). Declares `data_collection_permissions: { required: ["none"] }`.

## Build and test

Requires Python 3 and Node.js (zero third-party runtime dependencies):

```bash
node --test browser-ext/test/*_test.mjs
python3 -IB -m unittest discover -s browser-ext/test -p 'test_*.py' -v
python3 browser-ext/build.py
```

`build.py` creates unpacked directories under `browser-ext/dist/chrome/` and `browser-ext/dist/firefox/` plus reproducible archives (`hogman-ext-chrome.zip`, `hogman-ext-firefox.zip`) and `SHA256SUMS`.

## Local developer install

Production/release builds of `hogman` strictly allow **only** the compiled-in official Chrome Web Store (`mgokdogedagoejnjmjpmbcmicbmhplkk`) and Firefox AMO (`hogman-browser@hogman.network`) extension IDs via `hogman browser-setup`. Testing an unpacked local build requires a debug build of `hogman` (`cargo build -p hogman-cli`), which adds debug-only manifest flags and `HOGMAN_DEV_EXT_IDS` caller verification (both compiled completely out of release builds):

1. Run `python3 browser-ext/build.py`.
2. **Chrome / Brave / Edge:**
   - Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `browser-ext/dist/chrome/`.
   - Copy the assigned 32-character extension ID and register it in the browser manifest using a debug build:
     ```bash
     hogman browser-setup --chrome-id <32-char-id>
     ```
   - Launch Chrome with `HOGMAN_DEV_EXT_IDS=<32-char-id>` in its environment so the debug `hogman-native-host` accepts that unpacked caller origin.
   - Open the Hogman extension popup and toggle ON the pen(s) you want in that browser profile.
3. **Firefox (140+) / LibreWolf:**
   - Ensure the native messaging host is registered (`hogman-browser@hogman.network` is included in `hogman`'s compiled-in official Firefox allowlist):
     ```bash
     hogman browser-setup
     ```
   - Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select `browser-ext/dist/firefox/manifest.json`.
   - Note: Firefox removes temporary add-ons when the browser restarts (until a signed AMO build is installed). Open the Hogman popup and enable the pen(s) you want in that profile.

## Staging / custom-domain unpacked test build

To test the extension against a non-production pens zone (without widening the published store build's permissions), pass `--zone-suffix` to `build.py`:

```bash
python3 browser-ext/build.py --zone-suffix pens.staging.example
```

This creates **unpacked-only** builds (`Hogman (staging)`) under `browser-ext/dist/staging/chrome/` and `browser-ext/dist/staging/firefox/` — no `.zip` archives or `SHA256SUMS` are produced, and `browser-ext/src/` is never modified. Its `ZONE_SUFFIX` validation, Firefox `host_permissions`, fail-closed PAC rule, and popup labels are scoped exclusively to `*.<zone-suffix>`.

1. Load the unpacked directory into a **separate browser profile** so staging pens stay isolated from production profiles.
2. Using a debug build of `hogman`, register the staging extension ID in the manifest AND launch the browser with `HOGMAN_DEV_EXT_IDS` set to that exact ID (both mechanisms are compiled out of release builds):
   - Chrome / Chromium: copy the 32-character unpacked ID from `chrome://extensions` and run:
     ```bash
     hogman browser-setup --chrome-id <32-char-id>
     # Launch Chrome with HOGMAN_DEV_EXT_IDS=<32-char-id>
     ```
   - Firefox: register the staging Gecko ID printed by `build.py`:
     ```bash
     hogman browser-setup --firefox-id hogman-browser-staging@pens.staging.example
     # Launch Firefox with HOGMAN_DEV_EXT_IDS=hogman-browser-staging@pens.staging.example
     ```
