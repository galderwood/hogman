import Foundation
import HogmanCore

public final class TunnelReconfigBox {
    let handler: (TunnelReconfig) -> Int32

    public init(handler: @escaping (TunnelReconfig) -> Int32) {
        self.handler = handler
    }
}

private func cReconfigTrampoline(
    _ reconfigJSON: UnsafePointer<CChar>?,
    _ userData: UnsafeMutableRawPointer?
) -> Int32 {
    guard let reconfigJSON, let userData else { return -2 }
    let gen = UInt(bitPattern: userData)
    guard let box = HogmanCoreBridge.retainedReconfigBox(forGeneration: gen) else {
        return -2
    }
    let str = String(cString: reconfigJSON)
    guard let data = str.data(using: .utf8),
          let cfg = try? JSONDecoder().decode(TunnelReconfig.self, from: data) else {
        return -2
    }
    return box.handler(cfg)
}

/// Safe Swift boundary over libhogman's C-ABI.
public enum HogmanCoreBridge {
    private static let lock = NSLock()
    private static var activeGeneration: UInt = 0
    private static var activeReconfigBox: TunnelReconfigBox?

    fileprivate static func retainedReconfigBox(forGeneration gen: UInt) -> TunnelReconfigBox? {
        lock.lock()
        defer { lock.unlock() }
        guard gen != 0, gen == activeGeneration else { return nil }
        return activeReconfigBox
    }

    /// Returns true if the linked HogmanCore archive was compiled with `-tags hogman_mobile_debug`.
    public static func isDebugCoreBuild() -> Bool {
        hogman_is_debug_build() != 0
    }

    /// Fails closed at runtime if a debug HogmanCore archive is ever linked into a Release build.
    public static func assertReleaseCoreBuild() {
        #if !DEBUG
        precondition(!isDebugCoreBuild(), "Refusing to run debug HogmanCore in a Release build")
        #endif
    }

    public static func parseLink(_ rawLink: String) throws -> ParsedLink {
        let json = rawLink.withCString { cLink in
            takeCString(hogman_parse_link(UnsafeMutablePointer(mutating: cLink)))
        }
        return try decodeEnvelope(json, as: ParsedLink.self)
    }

    public static func join(
        dataDir: String,
        rawLink: String,
        handle: String,
        deviceName: String,
        controlCAPEM: String = ""
    ) throws -> PenMeta {
        assertReleaseCoreBuild()
        let json: String = try DeviceKeyStore.withStateKey { keyPtr, keyLen in
            dataDir.withCString { cDir in
                rawLink.withCString { cLink in
                    handle.withCString { cHandle in
                        deviceName.withCString { cDev in
                            controlCAPEM.withCString { cCA in
                                takeCString(
                                    hogman_join(
                                        UnsafeMutablePointer(mutating: cDir),
                                        UnsafeMutablePointer(mutating: keyPtr),
                                        keyLen,
                                        UnsafeMutablePointer(mutating: cLink),
                                        UnsafeMutablePointer(mutating: cHandle),
                                        UnsafeMutablePointer(mutating: cDev),
                                        UnsafeMutablePointer(mutating: cCA)
                                    )
                                )
                            }
                        }
                    }
                }
            }
        }
        return try decodeEnvelope(json, as: PenMeta.self)
    }

    public static func listPens(dataDir: String) throws -> [PenMeta] {
        let json = dataDir.withCString { cDir in
            takeCString(hogman_list_pens(UnsafeMutablePointer(mutating: cDir)))
        }
        return try decodeEnvelope(json, as: [PenMeta].self)
    }

    public static func startTunnel(
        dataDir: String,
        zone: String,
        mtu: Int32 = 1280,
        upstreamDNSJSON: String = "[]",
        onReconfig: @escaping (TunnelReconfig) -> Int32
    ) throws -> TunnelStatus {
        assertReleaseCoreBuild()
        let newBox = TunnelReconfigBox(handler: onReconfig)

        // Stop any previous tunnel first so old Go goroutines exit before swapping the box.
        _ = takeCString(hogman_stop_tunnel())

        lock.lock()
        activeGeneration &+= 1
        if activeGeneration == 0 {
            activeGeneration = 1
        }
        let gen = activeGeneration
        activeReconfigBox = newBox
        lock.unlock()

        do {
            let json: String = try DeviceKeyStore.withStateKey { keyPtr, keyLen in
                dataDir.withCString { cDir in
                    zone.withCString { cZone in
                        upstreamDNSJSON.withCString { cDNS in
                            takeCString(
                                hogman_start_tunnel(
                                    UnsafeMutablePointer(mutating: cDir),
                                    UnsafeMutablePointer(mutating: keyPtr),
                                    keyLen,
                                    UnsafeMutablePointer(mutating: cZone),
                                    mtu,
                                    UnsafeMutablePointer(mutating: cDNS),
                                    nil,
                                    cReconfigTrampoline,
                                    UnsafeMutableRawPointer(bitPattern: gen)
                                )
                            )
                        }
                    }
                }
            }
            return try decodeEnvelope(json, as: TunnelStatus.self)
        } catch {
            // Stop any partially started tunnel and invalidate the generation token.
            _ = takeCString(hogman_stop_tunnel())
            lock.lock()
            if activeGeneration == gen {
                activeReconfigBox = nil
            }
            lock.unlock()
            throw error
        }
    }

    public static func updateNetwork(upstreamDNSJSON: String = "[]", linkChanged: Bool) throws {
        let json = upstreamDNSJSON.withCString { cDNS in
            takeCString(hogman_update_network(UnsafeMutablePointer(mutating: cDNS), linkChanged ? 1 : 0))
        }
        try decodeUnitEnvelope(json)
    }

    public static func statusJSON() -> String {
        takeCString(hogman_status())
    }

    public static func status() -> TunnelStatus {
        let json = statusJSON()
        return (try? decodeEnvelope(json, as: TunnelStatus.self)) ?? .disconnected
    }

    @discardableResult
    public static func stopTunnel() -> TunnelStatus {
        // Invalidate generation token first so any late callback returns -2
        // cleanly without ever dereferencing a freed raw pointer.
        lock.lock()
        activeGeneration &+= 1
        activeReconfigBox = nil
        lock.unlock()
        let json = takeCString(hogman_stop_tunnel())
        return (try? decodeEnvelope(json, as: TunnelStatus.self)) ?? .disconnected
    }

    public static func leaveRawJSON(dataDir: String, zone: String, force: Bool) throws -> String {
        try DeviceKeyStore.withStateKey { keyPtr, keyLen in
            dataDir.withCString { cDir in
                zone.withCString { cZone in
                    takeCString(
                        hogman_leave(
                            UnsafeMutablePointer(mutating: cDir),
                            UnsafeMutablePointer(mutating: keyPtr),
                            keyLen,
                            UnsafeMutablePointer(mutating: cZone),
                            force ? 1 : 0
                        )
                    )
                }
            }
        }
    }

    public static func leave(dataDir: String, zone: String, force: Bool) throws {
        let json = try leaveRawJSON(dataDir: dataDir, zone: zone, force: force)
        try decodeUnitEnvelope(json)
    }

    public static func penLockCallRawJSON(
        dataDir: String,
        zone: String,
        op: String,
        reqJSON: String = "{}"
    ) throws -> String {
        assertReleaseCoreBuild()
        return try DeviceKeyStore.withStateKey { keyPtr, keyLen in
            penLockCallRawJSON(
                dataDir: dataDir,
                stateKey: keyPtr,
                stateKeyLen: keyLen,
                zone: zone,
                op: op,
                reqJSON: reqJSON
            )
        }
    }

    internal static func penLockCallRawJSON(
        dataDir: String,
        stateKey: UnsafePointer<UInt8>,
        stateKeyLen: Int,
        zone: String,
        op: String,
        reqJSON: String = "{}"
    ) -> String {
        assertReleaseCoreBuild()
        return dataDir.withCString { cDir in
            zone.withCString { cZone in
                op.withCString { cOp in
                    reqJSON.withCString { cReq in
                        takeCString(
                            hogman_pen_lock_call(
                                UnsafeMutablePointer(mutating: cDir),
                                UnsafeMutablePointer(mutating: stateKey),
                                stateKeyLen,
                                UnsafeMutablePointer(mutating: cZone),
                                UnsafeMutablePointer(mutating: cOp),
                                UnsafeMutablePointer(mutating: cReq)
                            )
                        )
                    }
                }
            }
        }
    }

    public static func penLockCall<Res: Decodable>(
        dataDir: String,
        zone: String,
        op: String,
        reqJSON: String = "{}",
        as type: Res.Type
    ) throws -> Res {
        let json = try penLockCallRawJSON(
            dataDir: dataDir,
            zone: zone,
            op: op,
            reqJSON: reqJSON
        )
        return try decodeEnvelope(json, as: type)
    }

    public static func penLockCall<Req: Encodable, Res: Decodable>(
        dataDir: String,
        zone: String,
        op: String,
        request: Req,
        as type: Res.Type
    ) throws -> Res {
        let data = try JSONEncoder().encode(request)
        guard let reqJSON = String(data: data, encoding: .utf8) else {
            throw HogmanError.invalidResponse
        }
        return try penLockCall(
            dataDir: dataDir,
            zone: zone,
            op: op,
            reqJSON: reqJSON,
            as: type
        )
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else {
            return #"{"ok":false,"error":"null native response"}"#
        }
        defer { hogman_free(ptr) }
        return String(cString: ptr)
    }

    public static func decodeEnvelope<T: Decodable>(_ raw: String, as type: T.Type) throws -> T {
        guard let data = raw.data(using: .utf8),
              let env = try? JSONDecoder().decode(ApiEnvelope<T>.self, from: data) else {
            throw HogmanError.invalidResponse
        }
        if !env.ok {
            let msg = env.error ?? "Unknown Hogman error"
            throw HogmanError.fromEnvelope(code: env.errorCode, message: msg)
        }
        guard let payload = env.data else {
            throw HogmanError.invalidResponse
        }
        return payload
    }

    public static func decodeUnitEnvelope(_ raw: String) throws {
        guard let data = raw.data(using: .utf8),
              let env = try? JSONDecoder().decode(ApiEnvelope<EmptyData>.self, from: data) else {
            throw HogmanError.invalidResponse
        }
        if !env.ok {
            let msg = env.error ?? "Unknown Hogman error"
            throw HogmanError.fromEnvelope(code: env.errorCode, message: msg)
        }
    }
}
