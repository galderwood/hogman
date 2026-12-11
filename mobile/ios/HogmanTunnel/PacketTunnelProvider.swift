import Darwin
import Foundation
import Network
import NetworkExtension

/// iOS NEPacketTunnelProvider backed by libhogman.
///
/// Configures domain-matched split DNS (`matchDomains = [zone]`,
/// `matchDomainsNoSearch = true`) and installs ONLY exact `/32` routes for active
/// `tag:infra` and `tag:server` pen peers plus `100.100.100.100/32`. Regular
/// internet browsing and non-pen DNS never enter the extension.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let monitorQueue = DispatchQueue(label: "network.hogman.mobile.pathmonitor")
    private var pathMonitor: NWPathMonitor?
    private var statusTimer: DispatchSourceTimer?
    private var startTimeoutTimer: DispatchSourceTimer?
    private var pendingStartCompletion: ((Error?) -> Void)?
    private var attachedFD = false
    private var expectedZone: String?
    private var tearingDown = false
    private var leavingInProgress = false
    private let stateLock = NSLock()

    private func completeStartIfPending(_ error: Error?) {
        stateLock.lock()
        let cb = pendingStartCompletion
        pendingStartCompletion = nil
        let timer = startTimeoutTimer
        startTimeoutTimer = nil
        stateLock.unlock()
        timer?.cancel()
        cb?(error)
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        HogmanCoreBridge.assertReleaseCoreBuild()
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let rawZone = proto.providerConfiguration?["zone"] as? String else {
            completionHandler(HogmanError.core("Missing pen zone in VPN configuration."))
            return
        }
        let zone = rawZone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard HogmanValidation.isValidZone(zone) else {
            completionHandler(HogmanError.core("Invalid pen zone in VPN configuration."))
            return
        }

        let dataDir: String
        do {
            dataDir = try DeviceKeyStore.dataDir()
        } catch {
            completionHandler(error)
            return
        }

        stateLock.lock()
        attachedFD = false
        expectedZone = zone
        tearingDown = false
        leavingInProgress = false
        pendingStartCompletion = completionHandler
        stateLock.unlock()

        startPathMonitor()
        startStatusWatchdog()

        // Bound initial Headscale auth + route confirmation so iOS never hangs
        // indefinitely in .connecting if the pen is unreachable.
        let timeout = DispatchSource.makeTimerSource(queue: monitorQueue)
        timeout.schedule(deadline: .now() + .seconds(30))
        timeout.setEventHandler { [weak self] in
            guard let self else { return }
            self.failAndCancelTunnel("Timed out connecting to \(zone).")
        }
        stateLock.lock()
        startTimeoutTimer = timeout
        stateLock.unlock()
        timeout.resume()

        do {
            _ = try HogmanCoreBridge.startTunnel(
                dataDir: dataDir,
                zone: zone,
                mtu: 1280,
                upstreamDNSJSON: "[]"
            ) { [weak self] cfg in
                guard let self else { return -2 }
                return self.applyNetworkSettings(cfg)
            }
        } catch {
            stopStatusWatchdog()
            stopPathMonitor()
            completeStartIfPending(error)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        stateLock.lock()
        attachedFD = false
        expectedZone = nil
        tearingDown = true
        leavingInProgress = false
        stateLock.unlock()
        stopStatusWatchdog()
        stopPathMonitor()
        HogmanCoreBridge.stopTunnel()
        completeStartIfPending(HogmanError.core("Tunnel stopped before connecting."))
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        if let req = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
           let action = req["action"] as? String {
            switch action {
            case "leave":
                guard let rawZone = req["zone"] as? String else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Missing pen zone."))
                    return
                }
                let zone = rawZone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard HogmanValidation.isValidZone(zone) else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Invalid pen zone."))
                    return
                }
                let force = (req["force"] as? Bool) ?? false
                stateLock.lock()
                leavingInProgress = true
                stateLock.unlock()
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else {
                        completionHandler?(Self.encodeIPCErrorStatic(code: nil, message: "Tunnel provider stopped."))
                        return
                    }
                    do {
                        let dataDir = try DeviceKeyStore.dataDir()
                        let rawJSON = try HogmanCoreBridge.leaveRawJSON(
                            dataDir: dataDir,
                            zone: zone,
                            force: force
                        )
                        let rawData = rawJSON.data(using: .utf8)
                        let succeeded = rawData.flatMap {
                            try? JSONDecoder().decode(ApiEnvelope<EmptyData>.self, from: $0)
                        }?.ok == true

                        if !succeeded {
                            self.stateLock.lock()
                            self.leavingInProgress = false
                            self.stateLock.unlock()
                            completionHandler?(rawData)
                            return
                        }

                        completionHandler?(rawData)

                        self.stateLock.lock()
                        let shouldCancel = (self.expectedZone == nil || self.expectedZone == zone) && !self.tearingDown
                        if shouldCancel {
                            self.tearingDown = true
                        }
                        self.leavingInProgress = false
                        self.stateLock.unlock()

                        if shouldCancel {
                            self.monitorQueue.async { [weak self] in
                                guard let self else { return }
                                // Apple does not invoke stopTunnel(with:) after cancelTunnelWithError(_:);
                                // tear down monitors, Go engine, and DEK explicitly before cancelling.
                                self.stopStatusWatchdog()
                                self.stopPathMonitor()
                                HogmanCoreBridge.stopTunnel()
                                self.completeStartIfPending(nil)
                                self.cancelTunnelWithError(nil)
                            }
                        }
                    } catch {
                        self.stateLock.lock()
                        self.leavingInProgress = false
                        self.stateLock.unlock()
                        completionHandler?(self.encodeIPCError(error))
                    }
                }
                return

            case "pen_lock":
                guard let rawZone = req["zone"] as? String else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Missing pen zone."))
                    return
                }
                let zone = rawZone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard HogmanValidation.isValidZone(zone) else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Invalid pen zone."))
                    return
                }
                guard let rawOp = req["op"] as? String else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Missing pen_lock operation."))
                    return
                }
                let op = rawOp.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !op.isEmpty else {
                    completionHandler?(encodeIPCError(code: "invalid_request", message: "Missing pen_lock operation."))
                    return
                }
                let reqJSON = (req["req_json"] as? String) ?? "{}"
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    do {
                        let dataDir = try DeviceKeyStore.dataDir()
                        let rawJSON = try HogmanCoreBridge.penLockCallRawJSON(
                            dataDir: dataDir,
                            zone: zone,
                            op: op,
                            reqJSON: reqJSON
                        )
                        completionHandler?(rawJSON.data(using: .utf8))
                    } catch {
                        completionHandler?(self?.encodeIPCError(error) ?? Self.encodeIPCErrorStatic(error))
                    }
                }
                return

            default:
                break
            }
        }
        let json = HogmanCoreBridge.statusJSON()
        completionHandler?(json.data(using: .utf8))
    }

    private func encodeIPCError(_ error: Error) -> Data? {
        Self.encodeIPCErrorStatic(error)
    }

    private func encodeIPCError(code: String?, message: String) -> Data? {
        Self.encodeIPCErrorStatic(code: code, message: message)
    }

    private static func encodeIPCErrorStatic(_ error: Error) -> Data? {
        let code = (error as? HogmanError)?.errorCode
        return encodeIPCErrorStatic(code: code, message: error.localizedDescription)
    }

    private static func encodeIPCErrorStatic(code: String?, message: String) -> Data? {
        var obj: [String: Any] = ["ok": false, "error": message]
        if let code, !code.isEmpty {
            obj["error_code"] = code
        }
        return try? JSONSerialization.data(withJSONObject: obj)
    }

    private func applyNetworkSettings(_ cfg: TunnelReconfig) -> Int32 {
        stateLock.lock()
        let expected = expectedZone
        stateLock.unlock()

        guard let routes = HogmanValidation.validateTunnelReconfig(cfg, expectedZone: expected) else {
            failAndCancelTunnel("Rejected invalid tunnel reconfiguration.")
            return -2
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: cfg.mtu)

        let ipv4 = NEIPv4Settings(addresses: [cfg.selfIpv4], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = routes.map { ip in
            NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255")
        }
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: [cfg.dnsStubIp])
        dns.matchDomains = [cfg.zone]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        let sem = DispatchSemaphore(value: 0)
        let errLock = NSLock()
        var applyErr: Error?
        setTunnelNetworkSettings(settings) { err in
            errLock.lock()
            applyErr = err
            errLock.unlock()
            sem.signal()
        }
        // Keep timeout (4s) strictly below Go StopTunnel's watcher wait (6s) so
        // the callback cannot outlive its Swift context during shutdown.
        guard sem.wait(timeout: .now() + .seconds(4)) == .success else {
            failAndCancelTunnel("Timed out applying tunnel network settings.")
            return -2
        }
        errLock.lock()
        let err = applyErr
        errLock.unlock()
        if let err {
            failAndCancelTunnel("Failed to apply tunnel network settings: \(err.localizedDescription)")
            return -2
        }

        stateLock.lock()
        let alreadyAttached = attachedFD
        stateLock.unlock()
        if alreadyAttached {
            // Routes updated in place; keep existing utun descriptor open.
            return -1
        }

        guard let rawFD = extractUtunFD() else {
            failAndCancelTunnel("Unable to locate utun file descriptor.")
            return -2
        }
        // dup() gives SwappableTUN its own owned descriptor so Close() never
        // double-closes NEPacketTunnelFlow's underlying socket.
        let dupFD = dup(rawFD)
        guard dupFD >= 0 else {
            failAndCancelTunnel("Unable to duplicate utun file descriptor.")
            return -2
        }

        stateLock.lock()
        attachedFD = true
        stateLock.unlock()
        // Signal iOS .connected only once initial network settings and utun are live.
        completeStartIfPending(nil)
        return dupFD
    }

    /// Scans open file descriptors for the kernel `utun` control socket owned by
    /// `NEPacketTunnelFlow`, avoiding private KVC (`socket.fileDescriptor`).
    private func extractUtunFD() -> Int32? {
        var maxFD: Int32 = 1024
        var limit = rlimit()
        if getrlimit(RLIMIT_NOFILE, &limit) == 0, limit.rlim_cur > 0 {
            maxFD = Int32(min(limit.rlim_cur, 4096))
        }
        var nameBuf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        for fd in Int32(0)..<maxFD {
            var ss = sockaddr_storage()
            var ssLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let peerRC = withUnsafeMutablePointer(to: &ss) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getpeername(fd, sa, &ssLen)
                }
            }
            guard peerRC == 0, ss.ss_family == UInt8(AF_SYSTEM) else {
                continue
            }
            var nameLen = socklen_t(nameBuf.count)
            nameBuf[0] = 0
            // SYSPROTO_CONTROL = 2, UTUN_OPT_IFNAME = 2
            guard getsockopt(fd, 2, 2, &nameBuf, &nameLen) == 0, nameLen > 0 else {
                continue
            }
            nameBuf[nameBuf.count - 1] = 0
            let name = String(cString: nameBuf)
            if HogmanValidation.isValidUtunName(name) {
                return fd
            }
        }
        return nil
    }

    private func failAndCancelTunnel(_ reason: String) {
        stateLock.lock()
        if tearingDown {
            stateLock.unlock()
            return
        }
        tearingDown = true
        stateLock.unlock()

        monitorQueue.async { [weak self] in
            guard let self else { return }
            self.stopStatusWatchdog()
            self.stopPathMonitor()
            // Apple does not invoke stopTunnel(with:) after cancelTunnelWithError(_:);
            // stop the Go engine and zero the DEK explicitly before cancelling.
            HogmanCoreBridge.stopTunnel()
            let err = HogmanError.core(reason)
            self.completeStartIfPending(err)
            self.cancelTunnelWithError(err)
        }
    }

    private func startStatusWatchdog() {
        stopStatusWatchdog()
        let timer = DispatchSource.makeTimerSource(queue: monitorQueue)
        timer.schedule(deadline: .now() + .seconds(5), repeating: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let st = HogmanCoreBridge.status()
            self.stateLock.lock()
            let leaving = self.leavingInProgress
            self.stateLock.unlock()
            if leaving && st.state == "removed" {
                return
            }
            if st.state == "removed" || st.state == "error" {
                self.failAndCancelTunnel(st.error ?? "Tunnel stopped (\(st.state)).")
            }
        }
        stateLock.lock()
        if tearingDown {
            stateLock.unlock()
            timer.cancel()
            timer.resume()
            return
        }
        statusTimer = timer
        stateLock.unlock()
        timer.resume()
    }

    private func stopStatusWatchdog() {
        stateLock.lock()
        let timer = statusTimer
        statusTimer = nil
        stateLock.unlock()
        timer?.cancel()
    }

    private func startPathMonitor() {
        stopPathMonitor()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { _ in
            try? HogmanCoreBridge.updateNetwork(upstreamDNSJSON: "[]", linkChanged: true)
        }
        stateLock.lock()
        if tearingDown {
            stateLock.unlock()
            monitor.cancel()
            return
        }
        pathMonitor = monitor
        stateLock.unlock()
        monitor.start(queue: monitorQueue)
    }

    private func stopPathMonitor() {
        stateLock.lock()
        let monitor = pathMonitor
        pathMonitor = nil
        stateLock.unlock()
        monitor?.cancel()
    }
}
