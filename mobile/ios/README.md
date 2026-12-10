# Hogman Mobile (iOS)

Native SwiftUI iOS client + `NEPacketTunnelProvider` Network Extension backed by the shared Go core (`HogmanCore.xcframework`).

## Prerequisites

- Apple Silicon macOS with Xcode 16+ (iOS 16.0+ deployment target; the XCFramework ships an `arm64` iOS Simulator slice)
- Go 1.27.5+

## Build & Test on Simulator (No Developer Account Required)

1. Build `HogmanCore.xcframework` (`iphoneos` arm64 + `iphonesimulator` arm64) from the repository root:

```sh
mobile/build-core.sh ios
```

2. Build both targets (`Hogman` app and `HogmanTunnel` extension) for the iOS Simulator:

```sh
cd mobile/ios
xcodebuild -project Hogman.xcodeproj -scheme Hogman \
  -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO build
```

3. Run XCTests against an installed iOS Simulator runtime (substitute an available simulator name from `xcrun simctl list devices`):

```sh
cd mobile/ios
xcodebuild -project Hogman.xcodeproj -scheme Hogman \
  -sdk iphonesimulator -destination 'platform=iOS Simulator,name=iPhone 16' \
  CODE_SIGNING_ALLOWED=NO test
```

## Enabling Live `NEPacketTunnelProvider` on a Physical iPhone

iOS Simulator does not run `NEPacketTunnelProvider` extensions. Once your Apple Developer Organization account is active:

1. In Apple Developer Portal, register App IDs `network.hogman.mobile` and `network.hogman.mobile.tunnel` with the **Network Extensions (Packet Tunnel)**, **App Groups** (`group.network.hogman.mobile`), and **Keychain Sharing** (`$(DEVELOPMENT_TEAM).network.hogman.mobile.shared`) capabilities.
2. Open `mobile/ios/Hogman.xcodeproj` in Xcode, set `DEVELOPMENT_TEAM` on both `Hogman` and `HogmanTunnel` targets, and build/archive for a physical iPhone or TestFlight. Release builds fail fast if `mobile/build/ios/build-mode.txt` is not `release`.

## Security & Networking Notes

- **Domain-matched split DNS + per-peer `/32` routes only:** `PacketTunnelProvider` sets `NEDNSSettings.matchDomains = [zone]` (`matchDomainsNoSearch = true`) and installs only exact `/32` routes for active `tag:infra` and `tag:server` peers plus `100.100.100.100/32`. Non-pen DNS and internet traffic never enter the extension.
- **Non-cloneable device keys:** The 32-byte state DEK is stored in iOS Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` inside the shared Keychain Access Group (`$(DEVELOPMENT_TEAM).network.hogman.mobile.shared`) and explicitly zeroed after every C-ABI call. The shared App Group state directory is marked `NSURLIsExcludedFromBackupKey = true` and `NSFileProtectionCompleteUntilFirstUserAuthentication`.
- **No custom URL scheme:** Join links (`#i=`, `#d=`, `#c=`, bare `<pen>/<code>`, and legacy `#t=` / `#k=`) are entered via the native `AVCaptureSession` QR scanner or the explicit Paste button.
