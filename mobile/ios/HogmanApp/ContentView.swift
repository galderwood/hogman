import SwiftUI

extension Color {
    init(hex: UInt32) {
        self.init(
            red: Double((hex >> 16) & 0xFF) / 255.0,
            green: Double((hex >> 8) & 0xFF) / 255.0,
            blue: Double(hex & 0xFF) / 255.0
        )
    }
}

enum HogmanPalette {
    static let bg = Color(hex: 0x0E080C)
    static let surface = Color(hex: 0x1F131B)
    static let well = Color(hex: 0x140C11)
    static let border = Color(hex: 0x3A2A33)
    static let ink = Color(hex: 0xF3E6D3)
    static let muted = Color(hex: 0xB9A79A)
    static let accent = Color(hex: 0xFFC233)
    static let accentHot = Color(hex: 0xFF6A1A)
    static let ok = Color(hex: 0x8FD16A)
    static let danger = Color(hex: 0xFF7A7A)
    static let dangerBg = Color(hex: 0x311319)
}

enum PenLockFormatting {
    static func stateBadge(_ state: String, locked: Bool) -> (label: String, color: Color) {
        switch state {
        case "locked":
            return ("Locked", HogmanPalette.ok)
        case "pending_approval":
            return ("Pending approval", HogmanPalette.accent)
        case "syncing":
            return ("Syncing", HogmanPalette.accent)
        case "reconciling":
            return ("Reconciling", HogmanPalette.accent)
        case "error":
            return ("Error", HogmanPalette.danger)
        case "unlocked":
            return ("Unlocked", HogmanPalette.muted)
        default:
            return locked ? ("Locked", HogmanPalette.ok) : ("Unlocked", HogmanPalette.muted)
        }
    }

    static func expiryBadge(unix: Int64, now: Date = Date()) -> (label: String, color: Color)? {
        guard unix > 0 else { return nil }
        let nowUnix = Int64(now.timeIntervalSince1970)
        let remaining = unix - nowUnix
        if remaining <= 0 {
            return ("Expired", HogmanPalette.danger)
        }
        let thirtyDays: Int64 = 30 * 86_400
        if remaining <= thirtyDays {
            let days = max(1, Int((remaining + 86_399) / 86_400))
            return ("Expires in \(days)d", HogmanPalette.accent)
        }
        return nil
    }

    /// Formats a security identifier (hex key/hash, `nodekey:<hex>`, `tlpub:<hex>`,
    /// or UUID) without any truncation or ellipsis, grouping contiguous hex payloads
    /// into space-separated 4-character blocks so every bit wraps cleanly across lines.
    static func groupedFullKey(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        if let colonIdx = trimmed.firstIndex(of: ":") {
            let prefix = String(trimmed[...colonIdx])
            let body = String(trimmed[trimmed.index(after: colonIdx)...])
            if !body.isEmpty, body.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
                return "\(prefix) \(groupFour(body))"
            }
            return trimmed
        }

        if trimmed.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
            return groupFour(trimmed)
        }

        return trimmed
    }

    static func removeKeyConfirmationText(keyID: String, reason: String) -> String {
        let mode = reason.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let displayKey = groupedFullKey(keyID)
        return "I confirm permanent removal of key \(displayKey) (\(mode) mode)"
    }

    static func reviveTargetDisplayKey(_ raw: String) -> String {
        groupedFullKey(raw)
    }

    private static func groupFour(_ s: String) -> String {
        guard s.count > 4 else { return s }
        var out = ""
        out.reserveCapacity(s.count + s.count / 4)
        var i = 0
        for ch in s {
            if i > 0 && i % 4 == 0 {
                out.append(" ")
            }
            out.append(ch)
            i += 1
        }
        return out
    }

    static func formatUnix(_ unix: Int64) -> String {
        guard unix > 0 else { return "—" }
        let date = Date(timeIntervalSince1970: TimeInterval(unix))
        let fmt = DateFormatter()
        fmt.dateStyle = .medium
        fmt.timeStyle = .short
        return fmt.string(from: date)
    }
}

struct FullKeyBlock: View {
    let title: String
    let value: String
    var color: Color = HogmanPalette.muted

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.caption)
                .foregroundColor(HogmanPalette.muted)
            Text(PenLockFormatting.groupedFullKey(value))
                .font(.caption.monospaced())
                .foregroundColor(color)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }
}

private struct ZoneSheetTarget: Identifiable {
    let id: String
    var zone: String { id }
}

struct ContentView: View {
    @StateObject private var manager = TunnelManager()
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase

    @State private var showJoinSheet = false
    @State private var leaveTarget: PenMeta?
    @State private var penLockTarget: ZoneSheetTarget?
    @State private var approvalTarget: ZoneSheetTarget?
    @State private var reviveTarget: ZoneSheetTarget?

    private var showsPendingApprovalSAS: Bool {
        guard let pl = manager.status.penLock else { return false }
        return pl.state == "pending_approval" && (!pl.sasNumeric.isEmpty || !pl.sasWords.isEmpty)
    }

    var body: some View {
        ZStack {
            NavigationStack {
                ZStack {
                    HogmanPalette.bg.ignoresSafeArea()

                    ScrollView {
                        VStack(alignment: .leading, spacing: 14) {
                            HStack(spacing: 8) {
                                Text("HOGMAN")
                                    .font(.title2.weight(.black))
                                    .foregroundColor(HogmanPalette.ink)
                                Text("MOBILE")
                                    .font(.caption2.bold())
                                    .foregroundColor(HogmanPalette.accent)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(HogmanPalette.surface)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 4)
                                            .stroke(HogmanPalette.border, lineWidth: 1)
                                    )
                                Spacer()
                            }

                            activeCard

                            if let err = manager.errorMessage, !err.isEmpty {
                                HStack(alignment: .top, spacing: 10) {
                                    Text(err)
                                        .font(.footnote)
                                        .foregroundColor(HogmanPalette.ink)
                                    Spacer()
                                    Button("Dismiss") {
                                        manager.errorMessage = nil
                                    }
                                    .font(.footnote.bold())
                                    .foregroundColor(HogmanPalette.danger)
                                }
                                .padding(14)
                                .background(HogmanPalette.dangerBg)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10)
                                        .stroke(HogmanPalette.danger, lineWidth: 1)
                                )
                                .cornerRadius(10)
                            }

                            HStack {
                                Text("Enrolled pens")
                                    .font(.headline)
                                    .foregroundColor(HogmanPalette.ink)
                                Spacer()
                                Button {
                                    showJoinSheet = true
                                } label: {
                                    Text("Join a pen")
                                        .font(.subheadline.bold())
                                        .padding(.horizontal, 14)
                                        .padding(.vertical, 8)
                                        .background(HogmanPalette.accentHot)
                                        .foregroundColor(Color(hex: 0x1A0A04))
                                        .cornerRadius(18)
                                }
                            }
                            .padding(.top, 6)

                            if manager.pens.isEmpty {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("No pens enrolled on this device yet.")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundColor(HogmanPalette.ink)
                                    Text("Scan a QR code from home.<pen> or paste a join link, pen/code, or Pen Lock token to join.")
                                        .font(.footnote)
                                        .foregroundColor(HogmanPalette.muted)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(16)
                                .background(HogmanPalette.surface)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 12)
                                        .stroke(HogmanPalette.border, lineWidth: 1)
                                )
                                .cornerRadius(12)
                            } else {
                                ForEach(manager.pens) { pen in
                                    penRow(pen)
                                }
                            }
                        }
                        .padding(16)
                    }
                }
                .toolbar {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button("Join pen") {
                            showJoinSheet = true
                        }
                        .foregroundColor(HogmanPalette.accent)
                    }
                }
                .toolbarBackground(HogmanPalette.bg, for: .navigationBar)
                .toolbarBackground(.visible, for: .navigationBar)
                .preferredColorScheme(.dark)
            }

            if scenePhase != .active && showsPendingApprovalSAS {
                HogmanPalette.bg
                    .ignoresSafeArea()
            }
        }
        .task {
            await manager.bootstrap()
        }
        .sheet(isPresented: $showJoinSheet) {
            JoinPenSheet(manager: manager) { joined in
                showJoinSheet = false
                Task {
                    await manager.connect(zone: joined.zone)
                }
            }
        }
        .sheet(item: $leaveTarget) { pen in
            LeavePenSheet(
                pen: pen,
                isConnected: manager.status.state == "connected" && manager.status.zone == pen.zone,
                manager: manager,
                onDone: { leaveTarget = nil }
            )
        }
        .sheet(item: $penLockTarget) { target in
            PenLockSheet(
                zone: target.zone,
                manager: manager
            )
        }
        .sheet(item: $approvalTarget) { target in
            PenLockApprovalSheet(
                zone: target.zone,
                manager: manager
            )
        }
        .sheet(item: $reviveTarget) { target in
            PenLockReviveSheet(
                zone: target.zone,
                manager: manager
            )
        }
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .foregroundColor(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.14))
            .overlay(
                RoundedRectangle(cornerRadius: 5)
                    .stroke(color.opacity(0.55), lineWidth: 1)
            )
            .cornerRadius(5)
    }

    private var activeCard: some View {
        let dotColor: Color = {
            switch manager.status.state {
            case "connected": return HogmanPalette.ok
            case "connecting": return HogmanPalette.accent
            case "removed", "error": return HogmanPalette.danger
            default: return HogmanPalette.muted
            }
        }()
        let label: String = {
            switch manager.status.state {
            case "connected": return "Connected"
            case "connecting": return "Connecting…"
            case "removed": return "Removed from pen"
            case "error": return "Error"
            default: return "Disconnected"
            }
        }()
        let penLock = manager.status.penLock

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 10, height: 10)
                Text(label)
                    .font(.subheadline.bold())
                    .foregroundColor(dotColor)
                Spacer()
                if let pl = penLock, pl.locked || !pl.state.isEmpty {
                    let badge = PenLockFormatting.stateBadge(pl.state, locked: pl.locked)
                    badgePill("Pen Lock: \(badge.label)", color: badge.color)
                }
                if penLock?.isOwnerSigner == true {
                    badgePill("Owner", color: HogmanPalette.accent)
                }
            }

            if let zone = manager.status.zone, !zone.isEmpty {
                Text(zone)
                    .font(.system(.headline, design: .monospaced).bold())
                    .foregroundColor(HogmanPalette.ink)
            } else {
                Text(manager.pens.isEmpty ? "Ready to join a pen" : "Select a pen below to connect")
                    .font(.headline)
                    .foregroundColor(HogmanPalette.ink)
            }

            if manager.status.state == "connected", let selfIP = manager.status.selfIpv4, !selfIP.isEmpty {
                let routeCount = manager.status.peerRoutes?.count ?? 0
                Text("Device \(selfIP) · \(routeCount) split /32 route(s) · Regular internet untouched")
                    .font(.caption)
                    .foregroundColor(HogmanPalette.muted)
            }

            if let pl = penLock, pl.state == "pending_approval" {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: "lock.shield")
                            .foregroundColor(HogmanPalette.accent)
                        Text("Waiting for Owner Approval")
                            .font(.subheadline.bold())
                            .foregroundColor(HogmanPalette.accent)
                    }
                    Text("Read this verification code to an active Owner device so they can approve this device:")
                        .font(.caption)
                        .foregroundColor(HogmanPalette.muted)
                    if !pl.sasNumeric.isEmpty {
                        Text(pl.sasNumeric)
                            .font(.system(.title2, design: .monospaced).bold())
                            .foregroundColor(HogmanPalette.ink)
                            .textSelection(.enabled)
                    }
                    if !pl.sasWords.isEmpty {
                        Text(pl.sasWords)
                            .font(.caption.monospaced())
                            .foregroundColor(HogmanPalette.accent)
                            .textSelection(.enabled)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(HogmanPalette.well)
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(HogmanPalette.accent.opacity(0.75), lineWidth: 1)
                )
                .cornerRadius(10)
            }

            if let pl = penLock, pl.reviveRequired, let zone = manager.status.zone, !zone.isEmpty {
                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Pen Lock Revive Required")
                            .font(.caption.bold())
                            .foregroundColor(HogmanPalette.danger)
                        Text("Attestations have expired. Review and re-sign the roster from an Owner device.")
                            .font(.caption2)
                            .foregroundColor(HogmanPalette.ink)
                    }
                    Spacer()
                    Button("Revive") {
                        reviveTarget = ZoneSheetTarget(id: zone)
                    }
                    .font(.caption.bold())
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(HogmanPalette.danger)
                    .foregroundColor(Color(hex: 0x1A0A04))
                    .cornerRadius(12)
                }
                .padding(10)
                .background(HogmanPalette.dangerBg)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(HogmanPalette.danger, lineWidth: 1)
                )
                .cornerRadius(8)
            }

            if let pl = penLock, !pl.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(pl.warnings.enumerated()), id: \.offset) { _, warning in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.caption2)
                                .foregroundColor(HogmanPalette.accent)
                                .padding(.top, 2)
                            Text(warning)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.ink)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(HogmanPalette.well)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(HogmanPalette.accent.opacity(0.5), lineWidth: 1)
                )
                .cornerRadius(8)
            }

            HStack(spacing: 10) {
                if manager.status.isActive {
                    Button {
                        manager.disconnect()
                    } label: {
                        Text("Disconnect")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .overlay(
                                RoundedRectangle(cornerRadius: 18)
                                    .stroke(HogmanPalette.border, lineWidth: 1)
                            )
                            .foregroundColor(HogmanPalette.ink)
                    }
                    if manager.status.state == "connected",
                       let zone = manager.status.zone,
                       let url = HogmanValidation.homeURL(forZone: zone) {
                        Button {
                            openURL(url)
                        } label: {
                            Text("Open Home")
                                .font(.subheadline.bold())
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                                .background(HogmanPalette.accent)
                                .foregroundColor(Color(hex: 0x1A0A04))
                                .cornerRadius(18)
                        }
                    }
                } else if manager.pens.count == 1, let only = manager.pens.first {
                    Button {
                        Task { await manager.connect(zone: only.zone) }
                    } label: {
                        Text("Connect to \(only.zone)")
                            .font(.subheadline.bold())
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(HogmanPalette.accentHot)
                            .foregroundColor(Color(hex: 0x1A0A04))
                            .cornerRadius(18)
                    }
                }
            }

            if manager.status.isActive,
               let zone = manager.status.zone,
               !zone.isEmpty {
                let activePenLocked = penLock?.locked == true
                    || manager.pens.first(where: { $0.zone == zone })?.penLock == true
                if activePenLocked || penLock != nil {
                    HStack(spacing: 10) {
                        Button {
                            penLockTarget = ZoneSheetTarget(id: zone)
                        } label: {
                            Label("Pen Lock", systemImage: "lock.shield")
                                .font(.footnote.bold())
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 8)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 14)
                                        .stroke(HogmanPalette.border, lineWidth: 1)
                                )
                                .foregroundColor(HogmanPalette.ink)
                        }

                        if manager.status.state == "connected"
                            && penLock?.locked == true
                            && penLock?.state != "pending_approval" {
                            Button {
                                approvalTarget = ZoneSheetTarget(id: zone)
                            } label: {
                                Label("Approve", systemImage: "checkmark.shield")
                                    .font(.footnote.bold())
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 14)
                                            .stroke(HogmanPalette.ok.opacity(0.75), lineWidth: 1)
                                    )
                                    .foregroundColor(HogmanPalette.ok)
                            }
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(HogmanPalette.surface)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(manager.status.state == "connected" ? HogmanPalette.ok : HogmanPalette.border, lineWidth: 1.5)
        )
        .cornerRadius(12)
    }

    private func penRow(_ pen: PenMeta) -> some View {
        let isActive = manager.status.isActive && manager.status.zone == pen.zone
        let isConnected = manager.status.state == "connected" && manager.status.zone == pen.zone
        let expiryBadge = PenLockFormatting.expiryBadge(unix: pen.penLockEarliestExpiryUnix)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(pen.zone)
                        .font(.system(.subheadline, design: .monospaced).bold())
                        .foregroundColor(HogmanPalette.ink)
                    let details = [
                        pen.handle.flatMap { $0.isEmpty ? nil : "@\($0)" },
                        pen.hostname.isEmpty ? nil : pen.hostname,
                    ].compactMap { $0 }.joined(separator: " · ")
                    if !details.isEmpty {
                        Text(details)
                            .font(.caption)
                            .foregroundColor(HogmanPalette.muted)
                    }
                    if pen.penLock || pen.penLockIsOwner || expiryBadge != nil {
                        HStack(spacing: 6) {
                            if pen.penLock {
                                badgePill("Pen Lock", color: HogmanPalette.ok)
                            }
                            if pen.penLockIsOwner {
                                badgePill("Owner", color: HogmanPalette.accent)
                            }
                            if let expiryBadge {
                                badgePill(expiryBadge.label, color: expiryBadge.color)
                            }
                        }
                        .padding(.top, 2)
                    }
                }
                Spacer()
                Button("Leave") {
                    leaveTarget = pen
                }
                .font(.footnote.bold())
                .foregroundColor(HogmanPalette.danger)
            }

            HStack(spacing: 10) {
                if isActive {
                    Button("Disconnect") {
                        manager.disconnect()
                    }
                    .buttonStyle(.bordered)
                } else {
                    Button {
                        Task { await manager.connect(zone: pen.zone) }
                    } label: {
                        Text("Connect")
                            .font(.subheadline.bold())
                            .padding(.horizontal, 14)
                            .padding(.vertical, 7)
                            .background(HogmanPalette.accentHot)
                            .foregroundColor(Color(hex: 0x1A0A04))
                            .cornerRadius(16)
                    }
                }
                if isConnected, let url = HogmanValidation.homeURL(forZone: pen.zone) {
                    Button("Open Home") {
                        openURL(url)
                    }
                    .foregroundColor(HogmanPalette.accent)
                    .buttonStyle(.bordered)
                }
                Button("Pen Lock") {
                    penLockTarget = ZoneSheetTarget(id: pen.zone)
                }
                .font(.footnote.bold())
                .foregroundColor(HogmanPalette.ink)
                .buttonStyle(.bordered)
            }
        }
        .padding(14)
        .background(HogmanPalette.well)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(isConnected ? HogmanPalette.ok : HogmanPalette.border, lineWidth: 1)
        )
        .cornerRadius(12)
    }
}
