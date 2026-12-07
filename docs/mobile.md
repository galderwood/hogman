# Hogman Mobile Architecture (iOS & Android)

This document specifies how Hogman works on iOS and Android: how traffic is routed, how the shared Go engine stays within iOS's 50 MB Network Extension memory limit, how device keys and secrets are protected, and how users join and switch pens on a phone.

---

## Goals and Non-Goals

**Goals:**
- Join a Hogman pen on iOS or Android using the same invite (`#i=` / `#t=`), personal device (`#d=` / `#k=`), pen code (`#c=`), and bare `<pen>/<code>` links as desktop.
- Open pen sites (`https://home.bobo.pens.hogman.network`, `https://photos.bobo.pens.hogman.network`) in Safari, Chrome, Home Screen PWAs, and native mobile apps with standard public-CA HTTPS certificates and no custom root CA.
- Route **only** pen traffic through Hogman; normal internet browsing and carrier DNS never enter the tunnel.
- Share the exact enrollment, link-parsing, control-plane, and WireGuard/Tailscale logic with the desktop client (`core/join`) instead of reimplementing protocol logic in Swift and Kotlin.
- Keep the memory footprint safely under iOS's 50 MB `NEPacketTunnelProvider` limit.

**Non-goals:**
- **No `hogman share` on phones.** Mobile devices are personal client devices only; server links (`for=share`) are refused just as `hogman join` refuses them on desktop.
- **No full-device commercial VPN / exit-node mode.** Hogman never installs a default route (`0.0.0.0/0` or `::/0`).
- **No account recovery or device locking.** Leaving or uninstalling removes only that phone's device entry.
- **No third-party crash or analytics SDKs.**

---

## Why Mobile Uses Split-Tunnel VPN Instead of Desktop Side-by-Side Proxy

On macOS, Linux, and Windows, Hogman runs an unprivileged local HTTP CONNECT proxy (`127.0.0.1:<port>`) paired with the browser extension or a PAC file so it never occupies the OS VPN slot or asks for administrator rights.

Mobile browsers (Safari on iOS, Chrome on Android) do not support native-messaging browser extensions or persistent unprivileged localhost background proxies. To make every browser, Home Screen PWA, and native app reach `https://<site>.<pen>` seamlessly, Hogman Mobile uses the platform's standard user-consented split-tunnel VPN API:
- **Android:** `android.net.VpnService`
- **iOS:** `NEPacketTunnelProvider` (Network Extension)

**Explicit trade-offs:**
- iOS and Android allow only one active VPN tunnel at a time, so Hogman Mobile cannot run simultaneously with another VPN app (such as Proton VPN, Mullvad, Tailscale, or a corporate VPN) on the same phone. For the planned option to coexist with other VPNs when browsing pen web apps, see [Future Option: In-App No-VPN Viewer Mode (VPN Coexistence)](#future-option-in-app-no-vpn-viewer-mode-vpn-coexistence).
- On Android, users must **not** enable Android's **"Block connections without VPN"** ("Always-on VPN" kill-switch) setting for Hogman: because Hogman routes only pen peers and tears down when disconnected, enabling that OS setting blocks all non-pen internet access. The app warns users if this mode is detected or when explaining VPN settings.

---

## Network Routing, Peer Scoping, and Split DNS

```mermaid
flowchart LR
    App["Safari / Chrome / Native App"] -->|"google.com"| Direct["Wi-Fi / Cellular (Direct)"]
    App -->|"DNS: photos.bobo.pens.hogman.network"| SplitDNS["Split DNS"]
    SplitDNS -->|"iOS: NEDNSSettings matchDomains\nAndroid: 100.100.100.100 stub"| Filter["Peer-Filtered DNS + AAAA Drop"]
    Filter -->|"Verified netmap IPv4 (100.x.y.z)"| App
    App -->|"HTTPS 100.x.y.z:443"| TUN["Kernel TUN (per-peer /32 routes only)"]
    TUN --> Engine["libhogman (wgengine + ipnlocal)"]
    Engine -->|"WireGuard UDP (protected socket)"| Peer["Pen Core or Share Server (:443)"]
```

### 1. Per-Peer `/32` IPv4 Routes (Never Broad `100.64.0.0/10`)
Hogman's Headscale ACL policy (`core/registrar/internal/registrar/policy.go`) is intentionally IPv4-only and grants only:
- `tag:infra`: ports `53` (DNS) and `443` (Home portal)
- `tag:server` (shares): port `443` (HTTPS only)

Mobile must **not** claim all of `100.64.0.0/10` (RFC 6598): many cellular carriers assign phone interfaces or carrier DNS resolvers inside `100.64.0.0/10`, and routing the entire `/10` into the tunnel breaks cellular DNS (especially on iOS).

Instead, `libhogman` configures narrow `/32` routes via `reconfig_cb` whenever the Headscale netmap changes:
- Local interface address: `<self_ipv4>/32`
- Included routes:
  - One `/32` route per active `tag:infra` peer IPv4 and `tag:server` peer IPv4 in the pen's live netmap (other personal devices are unreachable under the ACL and are not routed).
  - `100.100.100.100/32` on both iOS and Android for the in-engine peer-filtered split-DNS stub.
- **Zero IPv6 routes and zero default route (`0.0.0.0/0` or `::/0`).**

Regular internet traffic and carrier CGNAT infrastructure never enter the TUN interface.

### 2. Enforcing "Dial Only Pen Devices" on Mobile DNS
On desktop, `agent.Dial` refuses to connect to any IP not present in the pen's Headscale netmap regardless of what DNS answers. On mobile, the OS dials whatever address DNS returns, so `libhogman` enforces the same invariant directly on DNS answers and TUN routing:
- **Strict allowlist on `<zone>` DNS:** for any `<zone>` lookup (excluding the pen's public `LoginServer` host), `libhogman` forwards only `Qtype=A` queries, keeps **only** `A` records whose owner name matches the exact query name and whose IP is an active peer in the pen's live Headscale netmap, clears `Ns` and `Extra`, and answers every other `Qtype` (`AAAA`, `CNAME`, `DNAME`, `HTTPS`, `SVCB`, `TXT`, `SRV`, `ANY`, etc.) locally with an empty `NOERROR`. A compromised registrar cannot redirect pen names off-mesh via `CNAME`, `DNAME`, `HTTPS`/`SVCB` `ipv4hint`, or authority/additional records.
- **Engine-internal pen DNS and TUN-bound fail-closed sockets:** `libhogman` injects pen DNS UDP queries directly into the WireGuard `tstun` engine (zero OS sockets) and refuses until OS VPN routes are confirmed, so `100.64/10` DNS packets can never leak onto physical or cellular carrier interfaces on iOS or Android. Pen-management TCP calls (`Leave`) likewise refuse until routes are confirmed and bind strictly to the active TUN interface/IP (`IP_BOUND_IF` on iOS/Darwin, `SO_BINDTODEVICE` on Linux, verified active TUN `LocalAddr` on Android).
- **Device acceptance test:** packet capture on the physical interface (Wi-Fi/cellular) on both Android and iOS must show **zero** `100.64.0.0/10` packets during connect, browsing, DNS resolution, network handoff, and leave.
- Because only active `tag:infra` and `tag:server` peer `/32` routes are installed on the TUN, a compromised registrar cannot redirect pen names to LAN hosts or public internet IPs through the tunnel.
- Both Android (`100.100.100.100` catch-all stub) and iOS (`100.100.100.100` matched to `zone`) pass through the exact same in-engine `SplitDNSStub` allowlist.

### 3. Platform-Specific Split DNS
- **iOS (`NEPacketTunnelNetworkSettings`):**
  iOS supports native domain-matched split DNS directly in `NEDNSSettings`:
  - `servers = [penDNSStubIPv4]` (`100.100.100.100`, peer-filtered DNS forwarded to the active `tag:infra` peer resolved via `peerstatus.ResolvePenDNSIP`, refusing member/server peers from impersonating pen DNS; queries for a self-hosted `LoginServer` inside `zone` forward to the device's physical network resolvers read via Darwin `<resolv.h>`)
  - `matchDomains = [zone]` (e.g. `bobo.pens.hogman.network`)
  - `matchDomainsNoSearch = true`
  - Result: iOS sends **only** `*.<zone>` DNS queries into the extension; all other DNS queries go directly to Wi-Fi/cellular DNS without waking the extension.
- **Android (`VpnService.Builder`):**
  Android's `VpnService` does not provide per-domain `matchDomains`. Sending all queries to Registrar DNS would break general browsing because Registrar DNS refuses non-pen queries. Instead:
  - `VpnService.Builder` installs the per-peer `/32` routes plus `100.100.100.100/32` and sets `addDnsServer("100.100.100.100")`.
  - Inside `libhogman`, the local DNS forwarder at `100.100.100.100:53`:
    - Routes queries under `<zone>` over WireGuard to `penDNSIPv4:53`, applying the netmap peer filter and dropping `AAAA`.
    - Forwards all other queries to the phone's active network DNS servers (read via `ConnectivityManager.getLinkProperties(activeNetwork).dnsServers`) over sockets protected with `VpnService.protect(fd)` (`netns.SetAndroidProtectFunc`).
  - **Catch-all DNS forwarder invariants (required because all device DNS transits our process on Android):**
    1. **Data minimization:** Never log, count, persist, or cache beyond response TTL any non-pen domain names.
    2. **Fail-safe teardown:** If `libhogman` crashes or exits unexpectedly, `HogmanVpnService` must immediately close the TUN fd and call `stopSelf()` so Android drops `100.100.100.100` and normal device DNS recovers immediately.
    3. **Private DNS strict-mode detection:** When Android Private DNS is set to a fixed DoT hostname (`LinkProperties.isPrivateDnsActive()` with non-null `getPrivateDnsServerName()`), Android bypasses `VpnService` DNS servers and `*.<zone>` lookups will fail. The app detects this state and displays a clear notice instructing the user to set Private DNS to *Automatic* or *Off* while using Hogman.
    4. **Network handoff:** On Wi-Fi ↔ cellular changes or `LinkProperties` updates, `HogmanVpnService` calls `hogman_update_network(...)` with the refreshed upstream DNS list and nudges `netmon` so WireGuard rebinds promptly.
  - Because `libhogman` uses `VpnService.protect(fd)` rather than `addDisallowedApplication(packageName)`, outbound WireGuard, DERP, Headscale, and upstream DNS sockets bypass the VPN while in-app checks can still reach `https://home.<zone>` through the tunnel.

### 4. One Active Pen at a Time (Multiple Enrolled Pens)
Users can enroll multiple pens on one phone; each pen keeps its own isolated state directory (`<data_dir>/pens/<zone>/`) and WireGuard identity. Only **one pen tunnel is active at a time**, with a single-tap switcher in the app. This matches iOS's single-VPN-slot model and keeps memory usage predictable and well under 50 MB.

---

## iOS 50 MB Network Extension Memory Budget

iOS terminates `NEPacketTunnelProvider` extensions via Jetsam at **50 MB RSS**. Desktop `hogman` embeds full `tsnet` with gVisor's userspace TCP/IP stack (`netstack`), which is unnecessary when the OS already provides a real kernel TUN interface and pushes RSS too close to 50 MB.

Hogman Mobile avoids gVisor entirely:
1. **Direct kernel TUN:** Wire `tailscale.com/wgengine.NewUserspaceEngine` + `tailscale.com/ipn/ipnlocal.NewLocalBackend` directly onto the OS TUN file descriptor:
   - Android: `tun.CreateUnmonitoredTUNFromFD(tunFD)` from `VpnService.Builder.establish().detachFd()`
   - iOS: sandbox-safe unmonitored `utun` wrapper (`darwinUnmonitoredTUN`, no `AF_ROUTE` raw socket or `SIOCSIFMTU` ioctl) over `NEPacketTunnelProvider`'s utun descriptor
2. **Compile-time feature stripping (`ts_omit_*`):** Build mobile artifacts with `-tags` sourced from the allowlist-generated `core/join/mobile/build-tags.txt` (derived from `core/mobile-build-tags-allowlist.txt` by `core/join/cmd/gen-build-tags` and verified in CI), omitting gVisor netstack (`ts_omit_netstack`) and unused desktop/server subsystems, enforced via the shared compile-time guards in `core/internal/tsnetguard/` (`peerapi_guard.go`, `bakedroots_guard.go`).
3. **Go GC tuning:** Inside the mobile tunnel entrypoint, set `debug.SetMemoryLimit(28 << 20)` (28 MiB soft cap) and `debug.SetGCPercent(25)` on iOS so garbage collection stays ahead of Jetsam.
4. **Verification gate:** Measure steady-state and active HTTPS transfer RSS on Android Emulator and macOS/iOS harnesses during Stage 2 before moving to App Store packaging, targeting **≤ 25 MB steady-state RSS**.

---

## Shared Go Core and Native Bridge (`core/join/mobile`)

### Repository Layout
```text
core/join/
  internal/{link,penapi,peerstatus,...}   # Existing shared protocol & peer-status packages
  mobile/                                 # Shared Go mobile engine + C-ABI exports (no separate go.mod)
mobile/
  android/                                # Kotlin + Jetpack Compose + VpnService + JNI C shim
  ios/                                    # SwiftUI + NEPacketTunnelProvider + HogmanCore.xcframework
docs/mobile.md                            # This specification
```

Placing the Go mobile package at `core/join/mobile/` inside the unified `github.com/galderwood/hogman/core` module lets it import `github.com/galderwood/hogman/core/join/internal/{link,penapi,peerstatus}` and `github.com/galderwood/hogman/core/internal/*` directly with a single `core/go.mod` and a single pinned `tailscale.com` version — zero duplicate link parsing, invite redemption, or peer-status logic.

### Why C-ABI (`c-shared` / `c-archive`) Instead of `gomobile`
The boundary between Swift/Kotlin and Go is small (10 coarse-grained JSON/callback calls). Using Go's built-in `-buildmode=c-shared` (Android) and `-buildmode=c-archive` (iOS):
- Requires no `golang.org/x/mobile` code generator (which routinely lags new Go releases).
- Passes all `ts_omit_*` build tags cleanly and deterministically in CI.
- Links cleanly with `-Wl,-z,max-page-size=16384` under Android NDK 28 to satisfy Google Play's 16 KB ELF page-alignment requirement (API 35+).
- Bridges into Swift natively via a C header + `module.modulemap` inside `HogmanCore.xcframework`, and into Kotlin via a small JNI C shim (`hogman_jni.c`).

### C-ABI Safety Rules
- **Hard input size caps, reject — never truncate:** Every C-ABI string parameter enforces an explicit byte limit (e.g., 4 KiB for join links, 256 B for zone/handle/hostname, 16 KiB for DNS JSON, 64 KiB for debug-only CA PEM) and returns a structured `{"ok":false,"error":"..."}` error if exceeded rather than truncating.
- **No secret leakage in error strings or crash dumps:** Join links, invite/device/pen-code tokens (`#i=`, `#d=`, `#c=`, `#t=`, `#k=`), and `state_key` values are never included in returned errors, logs, or panic traces.
- **JNI thread attachment:** Callbacks invoked from Go goroutines (`protect_cb`, `reconfig_cb`) attach the calling OS thread to the JVM (`AttachCurrentThread`) and detach automatically on thread exit via `pthread_key_create` in `hogman_jni.c`.
- **Fuzzing:** Fuzz JSON input parsing and C-ABI round-trips in `core/join/mobile` unit tests.
- **`control_ca_pem` restricted to debug/staging builds:** Release builds compile out/ignore custom CA PEMs (trusting only OS system roots) and never accept CA material from links or user paste.

### Native Bridge Contract

All string returns are heap-allocated UTF-8 JSON (`{"ok":true,...}` or `{"ok":false,"error":"..."}`) freed by the caller with `hogman_free(ptr)`:

| Function | Purpose |
|---|---|
| `hogman_parse_link(raw_link)` | Validates `#i=` / `#d=` / `#c=` / bare `<pen>/<code>` and legacy `#t=` / `#k=` links using `internal/link`; rejects `for=share` and `#s=` server links; returns `{host, kind, for_share}` (`kind` is `"device"`, `"invite"`, `"pen_code"`, or `"code"`). |
| `hogman_join(data_dir, state_key, state_key_len, raw_link, handle, device_name, control_ca_pem)` | Validates `state_key_len == 32` (`const uint8_t*`, copied into a mutable `[]byte` and zeroed on return), fetches `/hogman/v1/network`, redeems short codes / `#t=` invites with `purpose: "personal"` (or validates `#k=`), rejects `kind == "server"` responses, returns `error_code: "handle_required"` when a bare `<pen>/<code>` requires a member handle, persists `<data_dir>/pens/<zone>/pen.json` + AEAD-encrypted one-time `authkey.enc`, and returns pen metadata (`zone`, `portal`, `handle`, `hostname`). `control_ca_pem` is rejected/ignored in release builds. |
| `hogman_list_pens(data_dir)` | Lists enrolled pens (`zone`, `portal`, `hostname`, `dns_server`). |
| `hogman_start_tunnel(data_dir, state_key, state_key_len, zone, mtu, upstream_dns_json, protect_cb, reconfig_cb, user_data)` | Validates `state_key_len == 32`, starts `wgengine` + `ipnlocal` backed by the AEAD-encrypted `ipn.StateStore` on `SwappableTUN`, registers `protect_cb` (Android `VpnService.protect`), deletes `authkey.enc` once enrolled, resolves `tag:infra` DNS IP, and invokes `reconfig_cb` with `{self_ipv4, dns_ip, dns_stub_ip, zone, mtu, peer_routes}` (`reconfig_cb` returns a new TUN fd `>= 0`, `-1` to keep existing TUN, or `-2` on fatal OS VPN error). |
| `hogman_update_network(upstream_dns_json, link_changed)` | Refreshes Android split-DNS upstream resolvers and triggers `netmon` / WireGuard rebind on Wi-Fi ↔ cellular switches. |
| `hogman_status()` | Returns `{state, zone, portal, self_ipv4, dns_ip, peer_routes, needs_login, error}`. |
| `hogman_stop_tunnel()` | Gracefully shuts down the active tunnel engine, releases resources, and zeroes the in-memory DEK `[]byte`. |
| `hogman_leave(data_dir, state_key, state_key_len, zone, force)` | Calls self-delete over the active tunnel when reachable (enforcing sole-owner safety unless `force`), stops the tunnel if active for `zone`, and deletes `<data_dir>/pens/<zone>`. UI must require typing the exact pen name before passing `force=true`. |
| `hogman_is_debug_build()` | Returns `1` when compiled with `-tags hogman_mobile_debug`, `0` in release builds; asserted at runtime by both Android and iOS Release builds so a debug core cannot ship in production. |
| `hogman_free(ptr)` | Frees a C string returned by any `hogman_*` call. |

---

## Security and Device-Key Protection

### 1. Non-Cloneable Device Keys (Preventing Backup & Phone-to-Phone Transfer)
A cloned WireGuard/Tailscale node private key gives two phones the same device identity; revoking one silently revokes the other. Hogman Mobile prevents cloning across both backups and device-to-device migrations:

- **Encrypted `ipn.StateStore` in `core/join/mobile`:** The Tailscale node state (containing the WireGuard/node private key) and pending one-time `authkey` are encrypted at rest with AES-256-GCM using a per-device 32-byte data-encryption key (DEK) supplied by the platform at startup and zeroed on teardown.
- **iOS:**
  - The 32-byte DEK is stored exclusively in the **iOS Keychain** with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` inside a Keychain Access Group shared between the main app and the `NEPacketTunnelProvider` extension.
  - `ThisDeviceOnly` guarantees the key is excluded from iCloud Backup, Finder/iTunes backups, **and** iPhone-to-iPhone Quick Start migration, while still permitting locked-screen VPN reconnects after first unlock.
  - Non-key pen metadata and ciphertext state files in the shared App Group container (`group.network.hogman.mobile`) also set `NSFileProtectionCompleteUntilFirstUserAuthentication` and `NSURLIsExcludedFromBackupKey = true`.
- **Android:**
  - Generate the 32-byte DEK once, wrap it with a **non-exportable Android Keystore** AES-GCM `SecretKey` (hardware-backed / StrongBox when available), and store the wrapped DEK and ciphertext pen state in `context.noBackupFilesDir` (`0700`).
  - Set `android:allowBackup="false"` **and** provide `res/xml/data_extraction_rules.xml` explicitly excluding all pen state from **both** `<cloud-backup>` and `<device-transfer>` (required on Android 12+ where `allowBackup="false"` alone does not block device-to-device cable/cloud transfers).

### 2. Fragments, Logging, and Crash Reports
- **Fragments never leave the device:** Invite, device, and pen-code secrets (`#i=`, `#d=`, `#c=`, `#t=`, `#k=`) stay strictly in the URL fragment, never in query parameters, server logs, crash reports, or OS logs.
- **No custom URL scheme for secrets:** Custom URL schemes (`hogman://...`) are unverified and can be claimed by any installed app on iOS or Android. Secrets are **never** carried over a custom URL scheme — only via verified Universal Links / App Links, QR scan, or explicit Paste. If a custom scheme is ever added later (e.g. `hogman://open`), it must never accept or carry join secrets.
- **No telemetry or stray logs:** `core/join/mobile` imports `core/internal/tsnetguard` (which calls `envknob.SetNoLogsNoSupport()` at init alongside desktop and registrar), suppresses `Logf`/`UserLogf` by default, and ships **zero** third-party crash or analytics SDKs. Join links and tokens are kept out of error strings and stack frames so OS crash logs never capture them.
- **One-time `authkey` cleanup:** Just like desktop, the encrypted pending `authkey` is deleted immediately once Headscale enrollment succeeds (`Up` completes).
- **No background clipboard snooping:** The app never reads the system clipboard automatically; pasting a link requires an explicit user tap on **Paste**.
- **Removal / revocation handling:** If Headscale returns `NeedsLogin` after enrollment, the tunnel stops cleanly and marks the pen as removed so the user sees a clear "This device was removed from `<pen>`" state rather than retrying forever.

---

## Phone-First Onboarding UX

Nobody copies a shell command on a phone. Mobile supports these join paths using the exact same links as desktop:

1. **Scan QR code (primary laptop → phone flow):**
   - `home.<pen>` displays registrar-rendered inline QR SVGs (zero third-party scripts or CDNs, preserving the portal's strict CSP) for **Add another device** (`#d=`, single use, default 7-day expiry), **Invite one person** (`#i=`), and **Invite a group** (`#c=`).
   - Scanning in the Hogman app parses the link locally, prompts for a handle when needed (`#i=` / `#t=` / `#c=`, or when a bare `<pen>/<code>` returns `handle_required`, validating `link.HandleRE` and handling `409` handle-taken retries cleanly), joins, and prompts once for the OS VPN permission.
2. **Paste join link:** Explicit **Paste** button in the app for links received over Signal/iMessage/email.
3. **Verified Universal Links / App Links (post-store launch only):**
   - Until Apple Developer and Google Play Organization accounts exist and publish `apple-app-site-association` (AASA) and `assetlinks.json` (`autoVerify`), `/join` on mobile must **not** render a custom-scheme "Open in Hogman" button; instead it instructs the user to scan the QR code or paste the link inside the Hogman app.
   - Once store accounts are active, verified Universal Links / App Links can open `https://<pen>/join#...` directly in the Hogman app with OS-verified domain ownership.

**Main screen:**
- Active pen status card (Disconnected / Connecting / Connected with green indicator), one-tap **Connect / Disconnect** toggle, and one-tap **Open Home** button (opens `https://home.<pen>` in the system browser).
- Enrolled pens list (switch active pen with one tap, **Join a pen**, **Leave pen** with confirmation — requiring the user to type the exact pen name before overriding the sole-owner guard).

---

## Build and Delivery Stages

1. **Stage 1 — Architecture spec (this document):** Align on routing, per-peer `/32` scoping, non-cloneable device keys, memory budget, C-ABI boundary, and security invariants.
2. **Stage 2 — Shared Go mobile core (`core/join/mobile`):**
   - Implement the 9-function C-ABI engine over `wgengine` + `ipnlocal` + AES-256-GCM `ipn.StateStore` + peer-filtered split-DNS forwarder.
   - Unit and fuzz tests for link parsing, C-ABI size caps (reject, never truncate), encrypted `StateStore`, peer-filtered DNS (`A` peer check + `AAAA` drop), `NeedsLogin` handling, and JSON round-trips.
   - Cross-compile `libhogman.so` (`android/arm64`, `android/amd64` with 16 KB ELF alignment) and `HogmanCore.xcframework` (`ios/arm64`, `ios-simulator`), and benchmark RSS against the 50 MB iOS ceiling.
3. **Stage 3 — Android app (`mobile/android`):**
   - Kotlin + Jetpack Compose UI, `HogmanVpnService` (per-peer `/32` routes, fail-safe teardown on engine exit, Private DNS strict-mode notice), Keystore-wrapped DEK + `noBackupFilesDir` + `<cloud-backup>`/`<device-transfer>` exclusion rules, `ConnectivityManager` callback, QR scanner, and JNI shim with proper thread attachment.
   - End-to-end verification on Android Emulator + Chrome against staging: join, split-tunnel HTTPS padlock on `home` + a shared site, general internet browsing unaffected, Private DNS strict-mode detection, network change resilience, and clean leave.
4. **Stage 4 — iOS app (`mobile/ios`):**
   - SwiftUI app + `NEPacketTunnelProvider` extension target linked against `HogmanCore.xcframework`, Keychain DEK (`AfterFirstUnlockThisDeviceOnly` in shared Keychain Access Group), App Group backup exclusion.
   - Build & verify all non-NE flows (join, pen list, Keychain/App Group storage, QR, leave) on iOS Simulator immediately; enable `com.apple.developer.networking.networkextension`, test on a physical iPhone, and ship to TestFlight as soon as the Apple Developer Organization account is active.
5. **Stage 5 — Mobile onboarding polish on `/join` and `home.<pen>`:**
   - Inline QR code cards on `home.<pen>` (single-use invite, group pen code, and add another device) and mobile `/join` copy (plus verified Universal Links / App Links once store accounts publish AASA and `assetlinks.json`).

---

## Future Option: In-App No-VPN Viewer Mode (VPN Coexistence)

> **Status:** Future design record only — not implemented and not scheduled ahead of current mobile stages.

### Why Offer Two Modes Instead of Exit Nodes

Because iOS and Android allow only one active OS VPN tunnel at a time, turning on Hogman's split-tunnel VPN disconnects Proton VPN, Tailscale, or corporate VPNs. Making Hogman a full-device exit node (`0.0.0.0/0`) would solve the wrong problem: it would push all phone traffic through hosted DERP relays on cellular CGNAT, create double-VPN MTU and latency overhead, and break Hogman's non-VPN scope.

Keeping two user-selectable modes preserves both workflows:

1. **In-App Viewer mode (no OS VPN):** Opens `home.<pen>` and pen web apps inside an embedded WebView in the Hogman app using a foreground loopback HTTP CONNECT proxy (the same model as desktop). It coexists completely with Proton VPN, Tailscale, and corporate VPNs, needs no OS VPN permission, stays out of iOS's 50 MB Network Extension memory limit, and uses zero background battery when closed.
2. **System Split-Tunnel VPN mode (existing design above):** User-controlled toggle when they want Safari/Chrome, Home Screen PWAs, iOS Shortcuts, or native third-party apps (Immich, Jellyfin, Home Assistant).

### Transport and Platform Wiring

- **Foreground Go proxy engine:** Runs `wgengine` + `ipnlocal` + userspace TCP/IP (`netstack`) inside the foreground app process, backed by the pen's existing `<data_dir>/pens/<zone>/` directory and `EncryptedStateStore`. Because both modes share the same encrypted node state and device DEK, a phone remains a single enrolled device in the pen with no re-enrollment when switching modes. The engine listens on an ephemeral IPv4 loopback address (`127.0.0.1:0`) and serves an authenticated HTTP `CONNECT` proxy.
- **iOS (17.0+):** Configures `WKWebsiteDataStore.proxyConfigurations` on the viewer's `WKWebsiteDataStore` with `Network.ProxyConfiguration(httpCONNECTProxy:)`, `applyCredential(username:password:)`, and `matchDomains = [zone]`. Because `proxyConfigurations` requires iOS 17 (whereas current builds target `IOS_MIN_VERSION=16.0`), In-App Viewer mode must be hidden/disabled on iOS 16 unless the minimum deployment target is raised to iOS 17 when implemented.
- **Android:** Configures `androidx.webkit.ProxyController.setProxyOverride(...)` gated on `WebViewFeature.PROXY_OVERRIDE`, `WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS`, and `WebViewFeature.MULTI_PROFILE`, using `setReverseBypassEnabled(true)` and `addBypassRule("*." + zone)` so **only** `*.<zone>` routes to `127.0.0.1:<port>` while external subresources use the phone's normal network/VPN. Do **not** chain `addDirect()`: if the local proxy stops, pen requests must fail closed rather than falling back to external DNS. Call `clearProxyOverride(...)` on viewer teardown. Because `ProxyController` applies process-wide to all WebViews in the Android app, ensure no other WebView in the app (such as a future help or billing page) runs under the pen proxy override — open non-pen pages in the system browser / Custom Tabs or clear the override first.
- **Real end-to-end TLS:** The proxy pipes raw TCP bytes for `CONNECT` tunnels without terminating TLS or installing a custom root CA. WebKit and Android WebView verify real public-CA Let's Encrypt certificates end-to-end.
- **External links:** Top-level navigations outside `*.<zone>` (including `target="_blank"` / `window.open`) are intercepted in `WKNavigationDelegate` / `WebViewClient.shouldOverrideUrlLoading` and opened in the system browser only after confirming the scheme is `https://` or `http://` (never blindly forwarding `intent:`, `file:`, `javascript:`, or `tel:`).

### Security Invariants

1. **Per-pen WebView data store isolation (cleared on Leave):** Because `pens.hogman.network` is not on the Public Suffix List, a site in pen A could set a cookie scoped to `.pens.hogman.network` and leak it to pen B if both pens shared a WebView store. Every enrolled zone must use its own isolated WebView data store — `WKWebsiteDataStore(forIdentifier:)` on iOS 17+ (`removeDataStore(forIdentifier:)` on Leave) and AndroidX `ProfileStore` + `WebViewCompat.setProfile` on Android (`deleteProfile(zone)` on Leave; if `MULTI_PROFILE` is unavailable on an older WebView, refuse In-App Viewer mode rather than sharing cookies across pens). Clear the zone's WebView data store whenever the user runs `Leave pen` / `hogman_leave`.
2. **Loopback-only listener with ephemeral port and per-launch credentials:** Bind strictly to `127.0.0.1:0` (never `0.0.0.0` or `::`), using an OS-assigned random port and a fresh 256-bit random `Proxy-Authorization: Basic` credential (`crypto/rand`) on every start. Verify credentials with constant-time comparison (`subtle.ConstantTimeCompare`), returning `407 Proxy Authentication Required` otherwise. When the viewer stops or the app relaunches, any previous port and credential must stop working immediately. On Android, `WebViewClient.onReceivedHttpAuthRequest` must verify `host == "127.0.0.1"` (matching the active proxy listener) and call `handler.cancel()` for every other host so a remote site can never harvest the local proxy credential.
3. **`proxy_pass` stays strictly in memory:** Never write `proxy_pass` to logs, crash reports, analytics, `hogman_status()`, the clipboard, or disk. Keep it in memory only and zero it on `hogman_stop_proxy()`.
4. **Stop proxy on background:** Tear down the foreground proxy engine immediately when the app moves to the background (iOS suspends background apps anyway; Android must match in `onStop`), so the loopback proxy socket exists only while the viewer is on screen.
5. **Strict dial allowlist and DNS rebinding protection (`*.<zone>:443` only):** Accept only `CONNECT <host>:443` where `<host>` is a valid subdomain of the active `<zone>` (reject plain HTTP proxy requests, any port other than `443`, and IP literals). Resolve `<host>` strictly through the pen's verified `tag:infra` DNS peer (`penDNS:53`) over WireGuard, confirm the resolved IPv4 is inside `100.64.0.0/10` and belongs to an active `tag:infra` or `tag:server` peer in the live Headscale netmap (the same allowlist as `ComputeTunnelPlan`), and **dial that exact verified peer mesh IP** directly over `netstack` — never re-resolve or dial the hostname string (preventing DNS rebinding). Never fall back to OS DNS or dial loopback, link-local, LAN, public IPs, or other personal devices.
6. **No extra loopback HTTP endpoints:** Unlike desktop (where the browser extension queries `/status` and `/proxy.pac`), the mobile loopback proxy exposes **only** `CONNECT`. App status stays on the C-ABI `hogman_status()` call.
7. **WebView hardening and no release debugging:** Never register native JS bridges (`WKScriptMessageHandler` / `addJavascriptInterface`) on pen web pages; disable Android `allowFileAccess` and `allowContentAccess`; never bypass TLS errors (`onReceivedSslError` always calls `handler.cancel()`); reject `javascript:`, `file:`, and `data:` top-level navigations; and disable WebView inspection in release builds (`WKWebView.isInspectable = false` on iOS, `WebView.setWebContentsDebuggingEnabled(false)` on Android, gated on the same debug-only build flag as `control_ca_pem`).
8. **Safe downloads:** Sanitize `Content-Disposition` filenames strictly — reject path separators, `..`, control characters, or Unicode bidi overrides (reject rather than truncating) — and save files only through the OS share sheet or system file picker, never directly into shared storage.

### Strict Mutual Exclusion

Running the foreground proxy engine and the OS VPN tunnel at the same time on the same `tailscaled.state.enc` corrupts encrypted state on disk and causes Headscale session flapping on the shared node key. Mutual exclusion must be enforced at both layers:

- **Platform orchestration:**
  - If System VPN is already active for the requested pen, use it directly instead of starting the proxy.
  - Switching between modes stops the running engine and waits for full teardown (`.disconnected` on iOS / `stopSelf()` + `hogman_stop_tunnel()` on Android) before starting the other.
  - On iOS, if the user activates Hogman's VPN from iOS Settings while the in-app viewer is open, `TunnelManager` (`NEVPNStatusDidChange`) must immediately call `hogman_stop_proxy()` on `.connecting`/`.connected`.
- **Engine-level lockfile (defense in depth):** Both `StartTunnel` and `StartProxy` acquire a non-blocking advisory `flock` on `<data_dir>/pens/<zone>/.engine.lock` inside the shared App Group container (iOS) or `noBackupFilesDir` (Android), held until shutdown (and released automatically by the kernel on crash or Jetsam). If the lock is already held by the other process, fail closed with an explicit engine-busy error before touching `tailscaled.state.enc`.

### `core/join/mobile` and `libhogman` Implications

#### 1. Keeping `ts_omit_netstack` out of the iOS Network Extension
Today `mobile/build-core.sh` compiles one library with `ts_omit_netstack` so the iOS `NEPacketTunnelProvider` stays well below 50 MB RSS. Because In-App Viewer mode has no kernel TUN, WireGuard TCP dialing requires userspace TCP/IP (`netstack`):

- **iOS (two separate link targets):** `HogmanTunnel` (Network Extension, 50 MB Jetsam ceiling) must continue linking the lean `ts_omit_netstack` static archive (`proxy_stub.go`). `HogmanApp` (foreground process, not subject to the 50 MB NE cap) links a second archive built without `ts_omit_netstack` (`proxy_enabled.go`), keeping all other desktop/server `ts_omit_*` omissions.
- **Android (single shared library, lazy init):** `MainActivity` and `HogmanVpnService` share `libhogman.so` without a 50 MB NE Jetsam cap. Android can drop `ts_omit_netstack` and initialize `netstack` lazily inside `StartProxy` only, so System VPN mode continues using direct kernel TUN with zero runtime gVisor memory overhead.

#### 2. Additive C-ABI Surface
Extending the 9-function bridge requires only two additive functions (existing callers remain compatible):

| Function | Purpose |
|---|---|
| `hogman_start_proxy(data_dir, state_key, state_key_len, zone)` | Validates `state_key_len == 32`, acquires `.engine.lock`, starts `wgengine` + `netstack` + `ipnlocal` backed by `EncryptedStateStore` and an authenticated `127.0.0.1:0` HTTP CONNECT proxy; returns `{mode: "proxy", zone, portal, proxy_addr, proxy_user, proxy_pass}` (`proxy_pass` returned once on startup only). |
| `hogman_stop_proxy()` | Closes the proxy listener, shuts down `ipnlocal`/`wgengine`, releases `.engine.lock`, and zeroes the DEK and proxy credential in memory. |

Existing bridge calls adapt cleanly:
- `hogman_status()` includes `"mode": "vpn" | "proxy"` (never `proxy_pass`).
- `hogman_update_network(...)` also nudges `netMon` in proxy mode on Wi-Fi ↔ cellular handoffs.
- `hogman_leave(...)` sends `DELETE /api/devices/<self>` over `netstack` when `mode == "proxy"` (using the same sole-owner guard) instead of a TUN-bound OS socket.

### UX Trade-Offs and Plumbing Required When Built

- **Isolated WebView storage:** Cookies, `localStorage`, and app sessions inside the embedded WebView are isolated per pen and separate from Safari and Chrome. Standard OS password autofill (iCloud Keychain, Android Autofill, password managers) still works on web login forms.
- **Foreground-only lifecycle:** Backgrounding or closing the Hogman app stops the foreground proxy immediately, guaranteeing zero background battery drain and ensuring the loopback socket exists only while the viewer is on screen (returning from another app reconnects transparently).
- **Native viewer glue:** Building the viewer still requires minimal browser chrome (verified host + TLS indicator, back/forward/reload, external-link handoff), sanitized file downloads via share sheet / system file picker (`WKDownloadDelegate` / `DownloadListener`), camera/microphone/file-picker prompts (`UIDocumentPicker` / `onShowFileChooser`), and `target="_blank"` handling.
- **Scope boundary:** In-App Viewer mode covers `home.<pen>` and pen web apps only; Safari/Chrome tabs, Home Screen PWAs, iOS Shortcuts, and native third-party apps continue to require System Split-Tunnel VPN mode.
