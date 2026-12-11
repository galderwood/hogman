import Foundation
import NetworkExtension

@MainActor
final class TunnelManager: ObservableObject {
    @Published var pens: [PenMeta] = []
    @Published var status: TunnelStatus = .disconnected
    @Published var errorMessage: String?

    private var vpnManager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var userInitiatedDisconnect = false
    private var lastVPNStatus: NEVPNStatus = .invalid

    private let tunnelBundleID = "network.hogman.mobile.tunnel"

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.syncStatusFromManager()
            }
        }
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        pollTimer?.invalidate()
    }

    func bootstrap() async {
        refreshPens()
        await ensureVPNManagerLoaded()
    }

    func refreshPens() {
        do {
            let dir = try DeviceKeyStore.dataDir()
            pens = try HogmanCoreBridge.listPens(dataDir: dir)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func parseLink(_ raw: String) -> Result<ParsedLink, Error> {
        Result { try HogmanCoreBridge.parseLink(raw) }
    }

    /// Determines whether an active/connecting VPN tunnel must be stopped before
    /// re-enrolling so the Network Extension releases `.engine.lock` cleanly.
    /// Fails safe (returns `true`) whenever the active pen cannot be matched
    /// confidently to a different host than the incoming link.
    nonisolated static func shouldStopTunnelBeforeJoin(
        activeZone: String?,
        activePen: PenMeta?,
        parsedHost: String?
    ) -> Bool {
        let normActiveZone = activeZone?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        let rawParsedHost = parsedHost?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        guard !normActiveZone.isEmpty, !rawParsedHost.isEmpty else {
            return true
        }
        let normParsedHost = URL(string: "https://\(rawParsedHost)")?.host?.lowercased() ?? rawParsedHost
        guard !normParsedHost.isEmpty else {
            return true
        }
        if normActiveZone == normParsedHost || normActiveZone == rawParsedHost {
            return true
        }
        guard let activePen else {
            return true
        }
        guard let loginHost = URL(string: activePen.loginServer)?.host?.lowercased(),
              !loginHost.isEmpty else {
            return true
        }
        return loginHost == normParsedHost
    }

    func join(rawLink: String, handle: String, deviceName: String) async throws -> PenMeta {
        await ensureVPNManagerLoaded()

        // Stop an active/connecting/disconnecting tunnel for the same pen (or whenever
        // active pen metadata cannot be matched safely) BEFORE calling HogmanCoreBridge.join
        // so the Network Extension releases `.engine.lock`.
        if let manager = vpnManager {
            let st = manager.connection.status
            if st == .connected || st == .connecting || st == .reasserting || st == .disconnecting {
                let parsed = try? HogmanCoreBridge.parseLink(rawLink)
                let activeZone = status.zone ?? configuredZone(for: manager)
                let normActiveZone = activeZone?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let activePen = normActiveZone.flatMap { zone in
                    pens.first(where: { $0.zone.lowercased() == zone })
                }
                if Self.shouldStopTunnelBeforeJoin(
                    activeZone: activeZone,
                    activePen: activePen,
                    parsedHost: parsed?.host
                ) {
                    userInitiatedDisconnect = true
                    stopPolling()
                    if st != .disconnecting {
                        manager.connection.stopVPNTunnel()
                    }
                    let stopped = await awaitDisconnected(manager, timeoutSeconds: 8.0)
                    if !stopped {
                        throw HogmanError.core("Timed out waiting for the active VPN tunnel to stop; try again.")
                    }
                    status = .disconnected
                }
            }
        }

        let dir = try DeviceKeyStore.dataDir()
        let meta = try await Task.detached(priority: .userInitiated) {
            try HogmanCoreBridge.join(
                dataDir: dir,
                rawLink: rawLink,
                handle: handle,
                deviceName: deviceName
            )
        }.value
        refreshPens()
        return meta
    }

    func connect(zone: String) async {
        errorMessage = nil
        #if targetEnvironment(simulator)
        status = TunnelStatus(
            state: "disconnected",
            zone: zone,
            portal: pens.first(where: { $0.zone == zone })?.portal,
            selfIpv4: nil,
            dnsIp: nil,
            peerRoutes: nil,
            needsLogin: nil,
            error: nil,
            penLock: nil
        )
        errorMessage = "iOS Simulator does not run NEPacketTunnelProvider. Pen enrollment and Keychain storage succeeded; sign with an Apple Developer Organization Team ID on a physical iPhone to start the split tunnel."
        return
        #else
        do {
            await ensureVPNManagerLoaded()
            // If another pen (or an earlier session) is still active or tearing down,
            // stop it and wait for .disconnected first; startVPNTunnel() is a no-op
            // when a tunnel is already active.
            if let existing = vpnManager {
                let st = existing.connection.status
                if st == .connected || st == .connecting || st == .reasserting || st == .disconnecting {
                    userInitiatedDisconnect = true
                    stopPolling()
                    if st != .disconnecting {
                        existing.connection.stopVPNTunnel()
                    }
                    let stopped = await awaitDisconnected(existing, timeoutSeconds: 8.0)
                    if !stopped {
                        errorMessage = "Timed out waiting for the active VPN tunnel to stop; try again."
                        return
                    }
                }
            }
            let manager = try await ensureVPNManager(zone: zone)
            let session = manager.connection as? NETunnelProviderSession
            userInitiatedDisconnect = false
            status = TunnelStatus(
                state: "connecting",
                zone: zone,
                portal: pens.first(where: { $0.zone == zone })?.portal,
                selfIpv4: nil,
                dnsIp: nil,
                peerRoutes: nil,
                needsLogin: nil,
                error: nil,
                penLock: nil
            )
            try session?.startVPNTunnel()
            startPolling()
        } catch {
            errorMessage = error.localizedDescription
        }
        #endif
    }

    func disconnect() {
        userInitiatedDisconnect = true
        stopPolling()
        vpnManager?.connection.stopVPNTunnel()
        status = .disconnected
    }

    func leave(zone: String, force: Bool) async throws {
        errorMessage = nil
        await ensureVPNManagerLoaded()

        // When connected to this pen inside the Network Extension process,
        // delegate Leave over app IPC so selfDeleteOverTunnel runs bound to utun
        // and Owner signing key guard error codes propagate cleanly.
        if status.state == "connected",
           status.zone == zone,
           let session = vpnManager?.connection as? NETunnelProviderSession {
            let payload = try JSONSerialization.data(withJSONObject: [
                "action": "leave",
                "zone": zone,
                "force": force,
            ])
            let replyData: Data? = try await withCheckedThrowingContinuation { cont in
                do {
                    try session.sendProviderMessage(payload) { resp in
                        cont.resume(returning: resp)
                    }
                } catch {
                    cont.resume(throwing: error)
                }
            }
            guard let replyData,
                  let raw = String(data: replyData, encoding: .utf8),
                  !raw.isEmpty else {
                throw HogmanError.core("Could not confirm leave with the active VPN extension.")
            }
            try HogmanCoreBridge.decodeUnitEnvelope(raw)
            disconnect()
            refreshPens()
            return
        }

        // If the Network Extension is active, connecting, or disconnecting for this zone,
        // wait for .disconnected before touching its encrypted state files.
        if let manager = vpnManager {
            let normZone = zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let cfgZone = configuredZone(for: manager)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let st = manager.connection.status
            if (status.zone?.lowercased() == normZone || cfgZone == normZone) &&
                (st == .connected || st == .connecting || st == .reasserting || st == .disconnecting) {
                userInitiatedDisconnect = true
                stopPolling()
                if st != .disconnecting {
                    manager.connection.stopVPNTunnel()
                }
                let stopped = await awaitDisconnected(manager, timeoutSeconds: 8.0)
                if !stopped {
                    throw HogmanError.core("Timed out waiting for the active VPN tunnel to stop; try again.")
                }
                status = .disconnected
            }
        }

        let dir = try DeviceKeyStore.dataDir()
        try await Task.detached(priority: .userInitiated) {
            try HogmanCoreBridge.leave(dataDir: dir, zone: zone, force: force)
        }.value
        if status.zone == zone {
            disconnect()
        }
        refreshPens()
    }

    // MARK: - Pen Lock RPCs

    func penLockStatus(zone: String) async throws -> PenLockStatusResponse {
        try await penLockCall(zone: zone, op: "status", reqJSON: "{}", as: PenLockStatusResponse.self)
    }

    func lookupApproval(zone: String, target: String) async throws -> PenLockPendingDevice {
        try await penLockCall(
            zone: zone,
            op: "lookup_approval",
            request: PenLockLookupApprovalRequest(target: target),
            as: PenLockPendingDevice.self
        )
    }

    func approveDevice(zone: String, request: PenLockApproveRequest) async throws -> PenLockApproveResponse {
        let res = try await penLockCall(
            zone: zone,
            op: "approve",
            request: request,
            as: PenLockApproveResponse.self
        )
        refreshPens()
        queryProviderStatus(fallbackZone: zone)
        return res
    }

    func lookupSiteApproval(zone: String, fqdn: String, target: String) async throws -> PenLockPendingSite {
        try await penLockCall(
            zone: zone,
            op: "lookup_site_approval",
            request: PenLockLookupSiteApprovalRequest(fqdn: fqdn, target: target),
            as: PenLockPendingSite.self
        )
    }

    func approveSite(zone: String, request: PenLockApproveSiteRequest) async throws -> PenLockApproveSiteResponse {
        let res = try await penLockCall(
            zone: zone,
            op: "approve_site",
            request: request,
            as: PenLockApproveSiteResponse.self
        )
        refreshPens()
        queryProviderStatus(fallbackZone: zone)
        return res
    }

    func planRevive(zone: String) async throws -> PenLockRevivePlan {
        try await penLockCall(zone: zone, op: "plan_revive", reqJSON: "{}", as: PenLockRevivePlan.self)
    }

    func revive(zone: String, confirmed: Bool = true) async throws -> PenLockReviveResponse {
        let res = try await penLockCall(
            zone: zone,
            op: "revive",
            request: PenLockConfirmRequest(confirmed: confirmed),
            as: PenLockReviveResponse.self
        )
        refreshPens()
        queryProviderStatus(fallbackZone: zone)
        return res
    }

    func resetClockWatermark(zone: String, confirmed: Bool = true) async throws -> PenLockResetClockWatermarkResponse {
        let res = try await penLockCall(
            zone: zone,
            op: "reset_clock_watermark",
            request: PenLockConfirmRequest(confirmed: confirmed),
            as: PenLockResetClockWatermarkResponse.self
        )
        refreshPens()
        queryProviderStatus(fallbackZone: zone)
        return res
    }

    func lookupRemoveKey(zone: String, keyID: String) async throws -> PenLockRemoveKeyPlan {
        try await penLockCall(
            zone: zone,
            op: "lookup_remove_key",
            request: PenLockLookupRemoveKeyRequest(keyID: keyID),
            as: PenLockRemoveKeyPlan.self
        )
    }

    func removeKey(zone: String, request: PenLockRemoveKeyRequest) async throws -> PenLockRemoveKeyResponse {
        let res = try await penLockCall(
            zone: zone,
            op: "remove_key",
            request: request,
            as: PenLockRemoveKeyResponse.self
        )
        refreshPens()
        queryProviderStatus(fallbackZone: zone)
        return res
    }

    private func configuredZone(for manager: NETunnelProviderManager) -> String? {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["zone"] as? String
    }

    private func isTunnelActiveOrConnecting(forZone zone: String) -> Bool {
        guard let manager = vpnManager else { return false }
        let st = manager.connection.status
        guard st == .connected || st == .connecting || st == .reasserting else {
            return false
        }
        let target = zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let statusZone = status.zone?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cfgZone = configuredZone(for: manager)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return statusZone == target || cfgZone == target
    }

    private func penLockCallRaw(zone: String, op: String, reqJSON: String = "{}") async throws -> String {
        await ensureVPNManagerLoaded()

        // Whenever the Network Extension is active or connecting for `zone`, route ALL
        // Pen Lock calls (including offline-capable ops like `status`, `plan_revive`,
        // and `reset_clock_watermark`) over IPC so we never contend on `.engine.lock`.
        if isTunnelActiveOrConnecting(forZone: zone),
           let session = vpnManager?.connection as? NETunnelProviderSession {
            let payload = try JSONSerialization.data(withJSONObject: [
                "action": "pen_lock",
                "zone": zone,
                "op": op,
                "req_json": reqJSON,
            ])
            let replyData: Data? = try await withCheckedThrowingContinuation { cont in
                do {
                    try session.sendProviderMessage(payload) { resp in
                        cont.resume(returning: resp)
                    }
                } catch {
                    cont.resume(throwing: error)
                }
            }
            guard let replyData,
                  let raw = String(data: replyData, encoding: .utf8),
                  !raw.isEmpty else {
                throw HogmanError.core("Could not reach the active VPN extension for Pen Lock (\(op)).")
            }
            return raw
        }

        // If the NE is currently disconnecting for this zone, wait for it to
        // release `.engine.lock` before opening encrypted pen state locally.
        if let manager = vpnManager,
           manager.connection.status == .disconnecting {
            let target = zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let cfgZone = configuredZone(for: manager)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if cfgZone == target || status.zone?.lowercased() == target {
                let stopped = await awaitDisconnected(manager, timeoutSeconds: 8.0)
                if !stopped {
                    throw HogmanError.core("Timed out waiting for the active VPN tunnel to stop; try again.")
                }
            }
        }

        let dir = try DeviceKeyStore.dataDir()
        return try await Task.detached(priority: .userInitiated) {
            try HogmanCoreBridge.penLockCallRawJSON(
                dataDir: dir,
                zone: zone,
                op: op,
                reqJSON: reqJSON
            )
        }.value
    }

    private func penLockCall<Res: Decodable>(
        zone: String,
        op: String,
        reqJSON: String = "{}",
        as type: Res.Type
    ) async throws -> Res {
        let raw = try await penLockCallRaw(zone: zone, op: op, reqJSON: reqJSON)
        return try HogmanCoreBridge.decodeEnvelope(raw, as: type)
    }

    private func penLockCall<Req: Encodable, Res: Decodable>(
        zone: String,
        op: String,
        request: Req,
        as type: Res.Type
    ) async throws -> Res {
        let data = try JSONEncoder().encode(request)
        guard let reqJSON = String(data: data, encoding: .utf8) else {
            throw HogmanError.invalidResponse
        }
        return try await penLockCall(zone: zone, op: op, reqJSON: reqJSON, as: type)
    }

    // MARK: - VPN Lifecycle

    private func ensureVPNManagerLoaded() async {
        #if !targetEnvironment(simulator)
        if vpnManager == nil {
            await loadVPNManager()
        }
        #endif
    }

    private func awaitDisconnected(
        _ manager: NETunnelProviderManager,
        timeoutSeconds: Double = 8.0
    ) async -> Bool {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            let st = manager.connection.status
            if st == .disconnected || st == .invalid {
                return true
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        let finalStatus = manager.connection.status
        return finalStatus == .disconnected || finalStatus == .invalid
    }

    private func loadVPNManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            vpnManager = managers.first
            syncStatusFromManager()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func ensureVPNManager(zone: String) async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = managers.first ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundleID
        proto.serverAddress = zone
        proto.providerConfiguration = ["zone": zone]

        manager.protocolConfiguration = proto
        manager.localizedDescription = "Hogman · \(zone)"
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        vpnManager = manager
        return manager
    }

    private func syncStatusFromManager() {
        guard let manager = vpnManager else {
            lastVPNStatus = .invalid
            status = .disconnected
            stopPolling()
            return
        }
        let prevVPNStatus = lastVPNStatus
        let curVPNStatus = manager.connection.status
        lastVPNStatus = curVPNStatus

        let zone = configuredZone(for: manager)
        switch curVPNStatus {
        case .connected:
            if prevVPNStatus == .disconnected || prevVPNStatus == .invalid {
                userInitiatedDisconnect = false
            }
            startPolling()
            queryProviderStatus(fallbackZone: zone)
        case .connecting, .reasserting:
            status = TunnelStatus(
                state: "connecting",
                zone: zone,
                portal: zone.map { "https://home.\($0)" },
                selfIpv4: nil,
                dnsIp: nil,
                peerRoutes: nil,
                needsLogin: nil,
                error: nil,
                penLock: nil
            )
            startPolling()
        case .disconnecting:
            stopPolling()
            status = .disconnected
        case .disconnected, .invalid:
            let wasUserInitiated = userInitiatedDisconnect
            userInitiatedDisconnect = false
            let wasActive = prevVPNStatus == .connecting
                || prevVPNStatus == .connected
                || prevVPNStatus == .reasserting
                || status.isActive
            let preservedStatusError = status.error
            stopPolling()
            status = .disconnected
            if curVPNStatus == .disconnected && !wasUserInitiated && (wasActive || errorMessage == nil) {
                if let preservedStatusError, !preservedStatusError.isEmpty,
                   (errorMessage == nil || errorMessage?.isEmpty == true) {
                    errorMessage = preservedStatusError
                }
                manager.connection.fetchLastDisconnectError { [weak self] err in
                    guard let err else { return }
                    let msg = err.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !msg.isEmpty else { return }
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        if !self.userInitiatedDisconnect,
                           self.vpnManager?.connection.status == .disconnected,
                           (self.errorMessage == nil || self.errorMessage?.isEmpty == true) {
                            self.errorMessage = msg
                        }
                    }
                }
            }
        @unknown default:
            stopPolling()
            status = .disconnected
        }
    }

    private func startPolling() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                let zone = self.vpnManager.flatMap { self.configuredZone(for: $0) }
                self.queryProviderStatus(fallbackZone: zone)
            }
        }
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    private func queryProviderStatus(fallbackZone: String?) {
        guard let session = vpnManager?.connection as? NETunnelProviderSession,
              let msg = "status".data(using: .utf8) else {
            return
        }
        try? session.sendProviderMessage(msg) { [weak self] data in
            guard let data,
                  let env = try? JSONDecoder().decode(ApiEnvelope<TunnelStatus>.self, from: data),
                  let st = env.data else {
                return
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard let curStatus = self.vpnManager?.connection.status,
                      curStatus == .connected || curStatus == .connecting || curStatus == .reasserting else {
                    return
                }
                let prevPenLock = self.status.penLock
                let prevState = self.status.state
                if curStatus == .connecting && st.state == "disconnected" {
                    let preservedZone = fallbackZone ?? self.status.zone
                    self.status = TunnelStatus(
                        state: "connecting",
                        zone: preservedZone,
                        portal: preservedZone.map { "https://home.\($0)" },
                        selfIpv4: nil,
                        dnsIp: nil,
                        peerRoutes: nil,
                        needsLogin: nil,
                        error: st.error ?? self.status.error,
                        penLock: st.penLock ?? self.status.penLock
                    )
                    return
                }
                self.status = st
                if st.state == "removed" || st.state == "error" {
                    self.errorMessage = st.error
                }
                if (st.state == "connected" && prevState != "connected") || (st.penLock != prevPenLock) {
                    self.refreshPens()
                }
            }
        }
    }
}
