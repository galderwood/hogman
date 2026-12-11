import SwiftUI

struct PenLockReviveSheet: View {
    let zone: String
    @ObservedObject var manager: TunnelManager

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var plan: PenLockRevivePlan?
    @State private var penLockStatus: PenLockStatusResponse?
    @State private var result: PenLockReviveResponse?
    @State private var loading = true
    @State private var submitting = false
    @State private var confirmed = false
    @State private var errorMessage: String?

    private var isConnectedToZone: Bool {
        manager.status.state == "connected" && manager.status.zone == zone
    }

    private var isOwnerSigner: Bool {
        penLockStatus?.isOwnerSigner == true
    }

    private var isTampered: Bool {
        penLockStatus?.tampered == true
    }

    private var canExecuteRevive: Bool {
        isConnectedToZone && isOwnerSigner && !isTampered
    }

    var body: some View {
        ZStack {
            NavigationStack {
                Form {
                    if loading && plan == nil {
                        Section {
                            HStack(spacing: 10) {
                                ProgressView()
                                Text("Building revive plan…")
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

                    if let res = result {
                        Section("Roster Revived") {
                            LabeledContent("Re-signed members", value: "\(res.resignedMembers)")
                            LabeledContent("Re-signed devices", value: "\(res.resignedDevices)")
                            LabeledContent("Re-signed sites", value: "\(res.resignedSites)")
                            LabeledContent("New expiry", value: PenLockFormatting.formatUnix(res.newExpiresAtUnix))
                            if !res.tkaHead.isEmpty {
                                FullKeyBlock(title: "TKA head", value: res.tkaHead)
                            }
                        }
                    }

                    if let plan {
                        Section("Members (\(plan.members.count))") {
                            if plan.members.isEmpty {
                                Text("No member delegations to re-sign.")
                                    .font(.caption)
                                    .foregroundColor(HogmanPalette.muted)
                            } else {
                                ForEach(plan.members) { member in
                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack {
                                            Text("@\(member.handle)")
                                                .font(.subheadline.bold())
                                                .foregroundColor(HogmanPalette.ink)
                                            Spacer()
                                            Text(member.role)
                                                .font(.caption.bold())
                                                .foregroundColor(HogmanPalette.accent)
                                        }
                                        Text(PenLockFormatting.reviveTargetDisplayKey(member.memberID))
                                            .font(.caption.monospaced())
                                            .foregroundColor(HogmanPalette.muted)
                                            .multilineTextAlignment(.leading)
                                            .fixedSize(horizontal: false, vertical: true)
                                            .textSelection(.enabled)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        Section("Devices (\(plan.devices.count))") {
                            if plan.devices.isEmpty {
                                Text("No device attestations to re-sign.")
                                    .font(.caption)
                                    .foregroundColor(HogmanPalette.muted)
                            } else {
                                ForEach(plan.devices) { device in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack {
                                            Text(device.deviceName)
                                                .font(.subheadline.bold())
                                                .foregroundColor(HogmanPalette.ink)
                                            Spacer()
                                            Text(device.kind)
                                                .font(.caption)
                                                .foregroundColor(HogmanPalette.muted)
                                        }
                                        Text("@\(device.handle)")
                                            .font(.caption)
                                            .foregroundColor(HogmanPalette.muted)
                                        Text(PenLockFormatting.reviveTargetDisplayKey(device.nodeKey))
                                            .font(.caption.monospaced())
                                            .foregroundColor(HogmanPalette.muted)
                                            .multilineTextAlignment(.leading)
                                            .fixedSize(horizontal: false, vertical: true)
                                            .textSelection(.enabled)
                                        Text("Previous expiry: \(PenLockFormatting.formatUnix(device.expiredAtUnix))")
                                            .font(.caption2)
                                            .foregroundColor(HogmanPalette.accent)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        Section("Sites (\(plan.sites.count))") {
                            if plan.sites.isEmpty {
                                Text("No site attestations to re-sign.")
                                    .font(.caption)
                                    .foregroundColor(HogmanPalette.muted)
                            } else {
                                ForEach(plan.sites) { site in
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(site.fqdn)
                                            .font(.subheadline.monospaced().bold())
                                            .foregroundColor(HogmanPalette.ink)
                                        Text("@\(site.handle)")
                                            .font(.caption)
                                            .foregroundColor(HogmanPalette.muted)
                                        Text(PenLockFormatting.reviveTargetDisplayKey(site.nodeKey))
                                            .font(.caption.monospaced())
                                            .foregroundColor(HogmanPalette.muted)
                                            .multilineTextAlignment(.leading)
                                            .fixedSize(horizontal: false, vertical: true)
                                            .textSelection(.enabled)
                                        Text("Previous expiry: \(PenLockFormatting.formatUnix(site.expiredAtUnix))")
                                            .font(.caption2)
                                            .foregroundColor(HogmanPalette.accent)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        Section {
                            Toggle(
                                "I have reviewed this roster and confirm re-signing all active entries.",
                                isOn: $confirmed
                            )
                            .disabled(submitting || !canExecuteRevive)

                            Button {
                                Task { await submitRevive() }
                            } label: {
                                Text(submitting ? "Reviving…" : "Revive Roster")
                                    .frame(maxWidth: .infinity)
                                    .font(.subheadline.bold())
                            }
                            .disabled(submitting || !confirmed || !canExecuteRevive)
                        } header: {
                            Text("Confirm Revive")
                        } footer: {
                            if isTampered {
                                Text("Local Pen Lock state failed verification. Re-enroll this device to recover safely.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.danger)
                            } else if !isOwnerSigner {
                                Text("Only an active Pen Lock Owner signing device can execute Revive. You can review the revive plan here, then run Revive from an Owner device.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.accent)
                            } else if !isConnectedToZone {
                                Text("Connect to \(zone) from this Owner device to pull latest server revocations and execute Revive.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.accent)
                            } else {
                                Text("Revive pulls latest server revocations fail-closed before re-signing active delegations, devices, and sites under this Owner key.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.muted)
                            }
                        }
                    }
                }
                .navigationTitle("Revive \(zone)")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                            .disabled(submitting)
                    }
                }
            }

            if scenePhase != .active {
                HogmanPalette.bg
                    .ignoresSafeArea()
            }
        }
        .preferredColorScheme(.dark)
        .task {
            await loadPlan()
        }
    }

    private func loadPlan() async {
        loading = true
        errorMessage = nil
        do {
            // Run sequentially so offline calls never contend on `.engine.lock`.
            plan = try await manager.planRevive(zone: zone)
            penLockStatus = try await manager.penLockStatus(zone: zone)
        } catch {
            errorMessage = error.localizedDescription
        }
        loading = false
    }

    private func submitRevive() async {
        submitting = true
        errorMessage = nil
        do {
            let res = try await manager.revive(zone: zone, confirmed: true)
            result = res
            confirmed = false
            plan = try? await manager.planRevive(zone: zone)
            penLockStatus = try? await manager.penLockStatus(zone: zone)
        } catch {
            errorMessage = error.localizedDescription
        }
        submitting = false
    }
}
