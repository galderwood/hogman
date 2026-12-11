import SwiftUI

private struct RemoveKeyTarget: Identifiable {
    let id: String
    var keyID: String { id }
}

struct PenLockSheet: View {
    let zone: String
    @ObservedObject var manager: TunnelManager

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var status: PenLockStatusResponse?
    @State private var loading = true
    @State private var errorMessage: String?
    @State private var infoMessage: String?
    @State private var resettingWatermark = false
    @State private var showResetWatermarkConfirm = false
    @State private var showApprovalSheet = false
    @State private var showReviveSheet = false
    @State private var removeKeyTarget: RemoveKeyTarget?

    private var isConnectedToZone: Bool {
        manager.status.state == "connected" && manager.status.zone == zone
    }

    var body: some View {
        ZStack {
            NavigationStack {
                Form {
                    if loading && status == nil {
                        Section {
                            HStack(spacing: 10) {
                                ProgressView()
                                Text("Loading Pen Lock status…")
                                    .font(.subheadline)
                                    .foregroundColor(HogmanPalette.muted)
                            }
                        }
                    }

                    if let errorMessage {
                        Section {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.danger)
                        }
                    }

                    if let infoMessage {
                        Section {
                            Text(infoMessage)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.ok)
                        }
                    }

                    if let st = status {
                        if st.tampered {
                            Section {
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack(spacing: 6) {
                                        Image(systemName: "exclamationmark.octagon.fill")
                                            .foregroundColor(HogmanPalette.danger)
                                        Text("Pen Lock Tamper Detected")
                                            .font(.subheadline.bold())
                                            .foregroundColor(HogmanPalette.danger)
                                    }
                                    Text("Local Pen Lock state failed verification. Re-enroll this device to recover safely.")
                                        .font(.caption)
                                        .foregroundColor(HogmanPalette.ink)
                                }
                                .padding(.vertical, 4)
                            }
                            .listRowBackground(HogmanPalette.dangerBg)
                        }

                        Section("Status") {
                            let badge = PenLockFormatting.stateBadge(st.state, locked: st.locked)
                            LabeledContent("Pen") {
                                Text(st.penZone)
                                    .font(.footnote.monospaced())
                                    .foregroundColor(HogmanPalette.ink)
                            }
                            LabeledContent("State") {
                                Text(badge.label)
                                    .font(.footnote.bold())
                                    .foregroundColor(badge.color)
                            }
                            LabeledContent("Authority role") {
                                Text(st.isOwnerSigner ? "Active Owner signer" : "Member device")
                                    .font(.footnote)
                                    .foregroundColor(st.isOwnerSigner ? HogmanPalette.accent : HogmanPalette.muted)
                            }
                            LabeledContent("Node key signed") {
                                Text(st.nodeKeySigned ? "Signed" : (st.locked ? "Pending / Offline" : "—"))
                                    .font(.footnote)
                                    .foregroundColor(st.nodeKeySigned ? HogmanPalette.ok : HogmanPalette.muted)
                            }
                        }

                        if !st.sasNumeric.isEmpty || !st.sasWords.isEmpty {
                            Section {
                                VStack(alignment: .leading, spacing: 6) {
                                    if !st.sasNumeric.isEmpty {
                                        Text(st.sasNumeric)
                                            .font(.system(.title2, design: .monospaced).bold())
                                            .foregroundColor(HogmanPalette.ink)
                                            .textSelection(.enabled)
                                    }
                                    if !st.sasWords.isEmpty {
                                        Text(st.sasWords)
                                            .font(.footnote.monospaced())
                                            .foregroundColor(HogmanPalette.accent)
                                            .textSelection(.enabled)
                                    }
                                    Text("Read this code out-of-band to an Owner device to verify this device.")
                                        .font(.caption)
                                        .foregroundColor(HogmanPalette.muted)
                                }
                                .padding(.vertical, 4)
                            } header: {
                                Text("This Device Verification Code (SAS)")
                            }
                        }

                        if st.reviveRequired || !st.warnings.isEmpty {
                            Section("Warnings") {
                                if st.reviveRequired {
                                    HStack {
                                        Text("Attestations expired — Revive required")
                                            .font(.footnote.bold())
                                            .foregroundColor(HogmanPalette.danger)
                                        Spacer()
                                        if !st.tampered {
                                            Button("Revive") {
                                                showReviveSheet = true
                                            }
                                            .font(.footnote.bold())
                                            .foregroundColor(HogmanPalette.accent)
                                        }
                                    }
                                }
                                ForEach(Array(st.warnings.enumerated()), id: \.offset) { _, warning in
                                    Text(warning)
                                        .font(.caption)
                                        .foregroundColor(HogmanPalette.accent)
                                }
                            }
                        }

                        if st.locked {
                            Section {
                                Button {
                                    showApprovalSheet = true
                                } label: {
                                    Label("Approve Device or Site", systemImage: "checkmark.shield")
                                }
                                .disabled(!isConnectedToZone || st.tampered)

                                Button {
                                    showReviveSheet = true
                                } label: {
                                    Label("Revive Expired Roster", systemImage: "arrow.clockwise.circle")
                                }
                                .disabled(st.tampered)

                                Button(role: .destructive) {
                                    showResetWatermarkConfirm = true
                                } label: {
                                    Label(
                                        resettingWatermark ? "Resetting Clock Watermark…" : "Reset Clock Watermark",
                                        systemImage: "clock.arrow.circlepath"
                                    )
                                }
                                .disabled(resettingWatermark || st.tampered)
                            } header: {
                                Text("Actions")
                            } footer: {
                                if st.tampered {
                                    Text("Pen Lock actions are disabled because local state failed verification. Leave and re-enroll this device to recover safely.")
                                        .font(.caption2)
                                        .foregroundColor(HogmanPalette.danger)
                                } else if !isConnectedToZone {
                                    Text("Connect to \(zone) to approve devices/sites, execute revive, or remove authority keys. Offline inspection, revive planning, and clock watermark reset remain available.")
                                        .font(.caption2)
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                        }

                        if !st.activeKeys.isEmpty {
                            Section("Active Authority Keys (\(st.activeKeys.count))") {
                                ForEach(st.activeKeys) { key in
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text(PenLockFormatting.shortKey(key.keyID))
                                                .font(.caption.monospaced().bold())
                                                .foregroundColor(HogmanPalette.ink)
                                                .textSelection(.enabled)
                                            Spacer()
                                            if key.thisDevice {
                                                Text("This device")
                                                    .font(.caption2.bold())
                                                    .foregroundColor(HogmanPalette.ok)
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(HogmanPalette.ok.opacity(0.15))
                                                    .cornerRadius(4)
                                            }
                                        }
                                        HStack {
                                            let subtitle = [
                                                key.label.isEmpty ? nil : key.label,
                                                "\(key.votes) vote\(key.votes == 1 ? "" : "s")",
                                            ].compactMap { $0 }.joined(separator: " · ")
                                            Text(subtitle)
                                                .font(.caption)
                                                .foregroundColor(HogmanPalette.muted)
                                            Spacer()
                                            if !key.thisDevice && st.isOwnerSigner {
                                                Button("Remove key", role: .destructive) {
                                                    removeKeyTarget = RemoveKeyTarget(id: key.keyID)
                                                }
                                                .font(.caption.bold())
                                                .disabled(!isConnectedToZone || st.tampered)
                                            }
                                        }
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        Section("Revocation Log") {
                            LabeledContent("Total entries", value: "\(st.revlog.totalEntries)")
                            LabeledContent("Active signers", value: "\(st.revlog.activeSigners)")
                            LabeledContent("Revoked members", value: "\(st.revlog.revokedMembers)")
                            LabeledContent("Revoked devices", value: "\(st.revlog.revokedDevices)")
                            LabeledContent("Revoked sites", value: "\(st.revlog.revokedSites)")
                        }

                        Section("Pin State") {
                            if !st.genesisAUMHash.isEmpty {
                                LabeledContent("Genesis AUM") {
                                    Text(PenLockFormatting.shortKey(st.genesisAUMHash))
                                        .font(.caption.monospaced())
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                            if !st.tkaHead.isEmpty {
                                LabeledContent("TKA head") {
                                    Text(PenLockFormatting.shortKey(st.tkaHead))
                                        .font(.caption.monospaced())
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                            if !st.nodePubKeyHex.isEmpty {
                                LabeledContent("Node key") {
                                    Text(PenLockFormatting.shortKey(st.nodePubKeyHex))
                                        .font(.caption.monospaced())
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                            LabeledContent("Last synced", value: PenLockFormatting.formatUnix(st.lastSyncedUnix))
                            LabeledContent("Earliest expiry", value: PenLockFormatting.formatUnix(st.earliestExpiryUnix))
                            LabeledContent("Clock watermark", value: PenLockFormatting.formatUnix(st.clockWatermarkUnix))
                        }
                    }
                }
                .navigationTitle("Pen Lock")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Done") { dismiss() }
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            Task { await reload() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .disabled(loading)
                    }
                }
                .alert("Reset clock watermark?", isPresented: $showResetWatermarkConfirm) {
                    Button("Cancel", role: .cancel) {}
                    Button("Reset", role: .destructive) {
                        Task { await performResetWatermark() }
                    }
                } message: {
                    Text("Use this only if your device clock jumped backward after an incorrect future date. This resets the monotonic Pen Lock clock watermark for \(zone) to the current device time.")
                }
            }

            if scenePhase != .active {
                HogmanPalette.bg
                    .ignoresSafeArea()
            }
        }
        .preferredColorScheme(.dark)
        .task {
            await reload()
        }
        .sheet(isPresented: $showApprovalSheet, onDismiss: {
            Task { await reload() }
        }) {
            PenLockApprovalSheet(zone: zone, manager: manager)
        }
        .sheet(isPresented: $showReviveSheet, onDismiss: {
            Task { await reload() }
        }) {
            PenLockReviveSheet(zone: zone, manager: manager)
        }
        .sheet(item: $removeKeyTarget, onDismiss: {
            Task { await reload() }
        }) { target in
            PenLockRemoveKeySheet(
                zone: zone,
                keyID: target.keyID,
                manager: manager,
                onRemoved: {
                    Task { await reload() }
                }
            )
        }
    }

    private func reload() async {
        loading = true
        errorMessage = nil
        do {
            status = try await manager.penLockStatus(zone: zone)
        } catch {
            errorMessage = error.localizedDescription
        }
        loading = false
    }

    private func performResetWatermark() async {
        resettingWatermark = true
        errorMessage = nil
        infoMessage = nil
        do {
            let res = try await manager.resetClockWatermark(zone: zone, confirmed: true)
            infoMessage = "Clock watermark reset to \(PenLockFormatting.formatUnix(res.clockWatermarkUnix))."
            status = try await manager.penLockStatus(zone: zone)
        } catch {
            errorMessage = error.localizedDescription
        }
        resettingWatermark = false
    }
}
