# `hogman-mobile`

C-ABI static and shared core (`libhogman_mobile.a` for iOS 17.0+, `libhogman_mobile.so` 16 KiB-aligned for Android) powering Hogman V2.0's strictly **VPN-free** mobile WebView architecture.

Optional split-tunnel mobile VPN (`NEPacketTunnelProvider` / `VpnService`) is intentionally deferred to V2.1.

## Architecture Summary

- **Low-memory capped Tokio runtime:** Runs a dedicated `2–4` worker-thread pool (default `2`, 1 MiB stacks) with `rustls::crypto::aws_lc_rs::default_provider()`, matching the Gate 1 iOS footprint (`6.84 MiB` steady / `7.28 MiB` peak for 2 concurrent active pens).
- **Zero `ring`, zero `portmapper`, zero public `n0` leakage:** Links `hogman-net` without `portmapper` and builds lazy per-active-pen `iroh::Endpoint`s (`tls-aws-lc-rs`, V3 relay pinning, `clear_address_lookup()`).
- **Per-`(pen_id, subpen_id)` blind `CONNECT` loopback proxy (`127.0.0.1:<port>`):**
  - Accepts only `CONNECT <share>--<pen>.<pen-apex>:443` or `CONNECT <share>--<subpen>--<pen>.<pen-apex>:443` scoped strictly to that listener's `(pen_slug, subpen_slug)`.
  - Tees raw bytes (`<= 16 KiB`, `<= 16` TLS records, `5 s` timeout) through `rustls::server::Acceptor`, enforces exact `CONNECT host == ClientHello SNI`, and flushes the raw buffer verbatim to the `iroh` `ALPN_WEB` bi-stream (preserving trailing / TLS 1.3 0-RTT bytes).
- **Quarantined remote-kick / Sub-Pen-kick transition:** Tears down affected loopback listeners and active connections immediately, zeroizes in-memory `GMK`, and invokes `HOGMAN_EVENT_SCOPE_QUARANTINED` so Swift/Kotlin destroys live WebViews and purges storage while keeping the pen identity keypair and `pk_recovery` pin intact until explicit user removal (`hogman_mobile_delete_pen_identity`).
- **C-ABI header:** [`include/hogman_mobile.h`](include/hogman_mobile.h). All `unsafe` code is confined to [`src/ffi.rs`](src/ffi.rs) and every FFI entry point catches Rust panics before returning.

---

## iOS 17.0+ Integration (`WKWebView`)

### 1. Per-`(pen_id, subpen_id)` Data Store Isolation & Loopback Proxy

Derive a deterministic UUIDv5 per `(pen_id, subpen_id)` scope so cookies, `localStorage`, IndexedDB, HTTP cache, and TLS session state never leak across Pens or Sub-Pens:

```swift
import Network
import WebKit

let dataStore = WKWebsiteDataStore(forIdentifier: scopeUUID)
let endpoint = NWEndpoint.hostPort(
    host: .ipv4(.loopback),
    port: NWEndpoint.Port(rawValue: scopePort)!
)
dataStore.proxyConfigurations = [ProxyConfiguration(httpConnectProxy: endpoint)]

let config = WKWebViewConfiguration()
config.websiteDataStore = dataStore
```

### 2. Disable `RTCPeerConnection` & `WebTransport` via `WKUserScript`

Inject a document-start script across all frames to prevent WebRTC / WebTransport from bypassing the `WKWebsiteDataStore` HTTP `CONNECT` proxy:

```swift
let disableDirectMediaJS = """
(() => {
  const blocked = () => { throw new Error('Disabled in Hogman isolated WebView'); };
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport']) {
    if (name in window) {
      Object.defineProperty(window, name, {
        value: blocked,
        writable: false,
        configurable: false
      });
    }
  }
})();
"""
config.userContentController.addUserScript(
    WKUserScript(source: disableDirectMediaJS, injectionTime: .atDocumentStart, forMainFrameOnly: false)
)
```

> **Caveat:** `WKUserScript` injects into document and iframe `window` contexts, not dedicated/shared Web Workers (`WorkerGlobalScope`). Apps that must harden against untrusted worker scripts should pair this with strict upstream CSP (`connect-src 'self'`).

### 3. Foreground Resume Re-Bind & WebContent Recovery

- On `sceneDidEnterBackground`: optionally call `hogman_mobile_on_background(handle)` to release loopback sockets cleanly while preserving bound port numbers.
- On `sceneWillEnterForeground`: call `hogman_mobile_on_foreground(handle, &flags)`:
  - `hogman-mobile` tries to re-bind each scope's **exact previous loopback port** first and calls `iroh` `network_change()` across all active pens.
  - If `(flags & HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED) == 0`, keep existing `WKWebView` instances intact (the `NetworkProcess` connection pool recovers cleanly).
  - If `(flags & HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED) != 0`, query updated ports via `hogman_mobile_get_scope_port` (or handle `HOGMAN_EVENT_SCOPE_PORT_CHANGED`) and recreate the affected `WKWebView` with a refreshed `ProxyConfiguration`.
- Implement `WKNavigationDelegate.webViewWebContentProcessDidTerminate(_:)` to reload the active share URL cleanly after iOS jetsam kills the WebContent process.

### 4. Quarantine / Remote-Kick Handling

When `HOGMAN_EVENT_SCOPE_QUARANTINED` fires:
1. Dispatch to the main thread, stop loading, and deallocate every live `WKWebView` belonging to `scope_id`.
2. Purge all persistent state for that scope via `WKWebsiteDataStore.remove(forIdentifier: scopeUUID)`.
3. Keep the pen identity keypair (`kSecAttrSynchronizable = false`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) and `pk_recovery` pin until the user explicitly deletes the pen, at which point call `hogman_mobile_delete_pen_identity(handle, penIdHex)`.

### 5. `Info.plist` App Transport Security (ATS)

Never enable `NSAllowsArbitraryLoads`. Keep strict HTTPS TLS validation for all `<pen-apex>` share origins and enable only `NSAllowsLocalNetworking` so the local `127.0.0.1` HTTP `CONNECT` proxy hop is permitted:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <key>NSAllowsLocalNetworking</key>
    <true/>
</dict>
```

---

## Android Integration (`androidx.webkit`)

### 1. Mandatory Feature Gate

Gate VPN-free WebView mode on **both** `WebViewFeature.MULTI_PROFILE` and `WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS` at startup:

```kotlin
val vpnFreeSupported =
    WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE) &&
    WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)
```

If either feature is unavailable, fall back cleanly instead of running without isolation.

### 2. Per-`(pen_id, subpen_id)` Profile Isolation & Serialized Pen Switch

Because Android's `ProxyController.setProxyOverride` applies process-wide, switching between Pen A and Pen B **must be serialized** so Pen A's loopback port is closed before Pen B's port is exposed:

1. Destroy all live `WebView` instances attached to Pen A's `Profile`.
2. Call `hogman_mobile_switch_active_pen(handle, penAScopeId, penBConfigJson, &penBPort, errBuf, errLen)` — this closes Pen A's loopback listener, awaits full socket and endpoint teardown, and only then binds and returns `penBPort`.
3. Await `ProxyController.getInstance().setProxyOverride(...)` targeting ONLY `*.<pen-apex>` via reverse bypass:

```kotlin
val proxyConfig = ProxyConfig.Builder()
    .addProxyRule("127.0.0.1:$penBPort")
    .addBypassRule("*.$penApex")
    .setReverseBypassEnabled(true)
    .build()

ProxyController.getInstance().setProxyOverride(proxyConfig, executor) {
    // Only create Pen B WebView bound to Pen B's Profile after proxy override completes.
    val profile = ProfileStore.getInstance().getOrCreateProfile(penBProfileName)
    WebViewCompat.setProfile(webView, profile.name)
}
```

On `HOGMAN_EVENT_SCOPE_QUARANTINED`, destroy live `WebView`s for the scope and call `ProfileStore.getInstance().deleteProfile(scopeProfileName)` while preserving the pen identity keypair and `pk_recovery` pin until explicit user removal.

### 3. 16 KiB ELF Page Alignment (Android 15+ Requirement)

Build `libhogman_mobile.so` with 16 KiB ELF segment alignment so APKs/AABs pass Google Play's 16 KiB page-size check:

```sh
RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --release -p hogman-mobile --target aarch64-linux-android
```

---

## Local Verification Commands

```sh
# Unit + loopback integration tests (offline)
cargo test --offline -p hogman-mobile

# Strict Clippy check
cargo clippy --offline -p hogman-mobile --all-targets -- -D warnings

# iOS device & simulator cross-compile verification
cargo check --offline -p hogman-mobile --target aarch64-apple-ios
cargo check --offline -p hogman-mobile --target aarch64-apple-ios-sim

# Confirm zero `ring` transitive dependencies
cargo tree -p hogman-mobile -i ring
```
