import SwiftUI

struct PenLockRemoveKeySheet: View {
    enum Reason: String, CaseIterable, Identifiable {
        case stolen = "stolen"
        case routine = "routine"

        var id: String { rawValue }
        var title: String {
            switch self {
            case .stolen: return "Stolen / Compromised"
            case .routine: return "Routine Rotation"
            }
        }
    }

    let zone: String
    let keyID: String
    @ObservedObject var manager: TunnelManager
    var onRemoved: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var plan: PenLockRemoveKeyPlan?
    @State private var result: PenLockRemoveKeyResponse?
    @State private var loading = true
    @State private var submitting = false
    @State private var reason: Reason = .stolen
    // Stolen mode defaults strictly safe: ZERO carry-forward unless user explicitly checks entries.
    @State private var selectedCarryHashes: Set<String> = []
    @State private var targetNodePubKeyHex = ""
    @State private var confirmed = false
    @State private var errorMessage: String?

    var body: some View {
        ZStack {
            NavigationStack {
                Form {
                    if loading && plan == nil {
                        Section {
                            HStack(spacing: 10) {
                                ProgressView()
                                Text("Inspecting key impact and peeking server revocations…")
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
                        Section("Authority Key Removed") {
                            LabeledContent("Key ID") {
                                Text(PenLockFormatting.shortKey(res.keyID))
                                    .font(.caption.monospaced())
                                    .foregroundColor(HogmanPalette.ink)
                            }
                            LabeledContent("Mode", value: res.reason)
                            LabeledContent("Carried revocations", value: "\(res.carriedForwardCount)")
                            if res.reason == "routine" {
                                LabeledContent("Re-signed delegations", value: "\(res.resignedDelegations)")
                                LabeledContent("Re-signed devices", value: "\(res.resignedDevices)")
                                LabeledContent("Re-signed sites", value: "\(res.resignedSites)")
                            } else {
                                LabeledContent("Revoked delegations", value: "\(res.revokedDelegations)")
                                LabeledContent("Revoked devices", value: "\(res.revokedDevices)")
                                LabeledContent("Revoked sites", value: "\(res.revokedSites)")
                            }
                            LabeledContent("Direct server push", value: "\(res.directPushSucceeded)/\(res.directPushAttempted)")
                            if !res.tkaHead.isEmpty {
                                LabeledContent("TKA head") {
                                    Text(PenLockFormatting.shortKey(res.tkaHead))
                                        .font(.caption.monospaced())
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                        }
                    }

                    if let plan, result == nil {
                        Section("Target Authority Key") {
                            LabeledContent("Pen", value: plan.penZone)
                            LabeledContent("Key ID") {
                                Text(PenLockFormatting.shortKey(plan.keyID))
                                    .font(.caption.monospaced())
                                    .foregroundColor(HogmanPalette.ink)
                                    .textSelection(.enabled)
                            }
                            if !plan.nodePubKeyHex.isEmpty {
                                LabeledContent("Detected node key") {
                                    Text(PenLockFormatting.shortKey(plan.nodePubKeyHex))
                                        .font(.caption.monospaced())
                                        .foregroundColor(HogmanPalette.muted)
                                }
                            }
                        }

                        Section {
                            Picker("Removal reason", selection: $reason) {
                                ForEach(Reason.allCases) { r in
                                    Text(r.title).tag(r)
                                }
                            }
                            .pickerStyle(.segmented)
                            .disabled(submitting)
                            .onChange(of: reason) { newVal in
                                confirmed = false
                                if newVal == .stolen {
                                    selectedCarryHashes.removeAll()
                                }
                            }
                        } header: {
                            Text("Removal Mode")
                        } footer: {
                            Text(
                                reason == .stolen
                                ? "Stolen mode revokes artifacts signed by this key and carries forward ZERO revocations unless you explicitly check specific entries below."
                                : "Routine mode re-signs active delegations, devices, and sites under this device's Owner key and automatically carries forward all revocations."
                            )
                            .font(.caption2)
                            .foregroundColor(reason == .stolen ? HogmanPalette.danger : HogmanPalette.muted)
                        }

                        Section("Affected Artifacts Signed By This Key") {
                            affectedList(
                                title: "Member delegations",
                                items: plan.affectedMemberDelegations
                            )
                            affectedList(
                                title: "Device attestations",
                                items: plan.affectedDeviceAttestations
                            )
                            affectedList(
                                title: "Site attestations",
                                items: plan.affectedSiteAttestations
                            )
                        }

                        Section {
                            LabeledContent("Local revocations", value: "\(plan.localRevocationsToCarry)")
                            LabeledContent("Unseen server revocations") {
                                Text("\(plan.unseenServerRevocations)")
                                    .foregroundColor(plan.unseenServerRevocations > 0 ? HogmanPalette.accent : HogmanPalette.muted)
                            }

                            if plan.revocationEntries.isEmpty {
                                Text("No revocation entries were signed by this key.")
                                    .font(.caption)
                                    .foregroundColor(HogmanPalette.muted)
                            } else {
                                ForEach(plan.revocationEntries) { entry in
                                    revocationEntryRow(entry)
                                }
                            }
                        } header: {
                            Text("Revocations Signed By This Key")
                        } footer: {
                            if reason == .stolen {
                                Text("Only check revocation entries you explicitly recognize as legitimate. Unchecked entries are dropped.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.accent)
                            } else {
                                Text("Routine mode automatically carries forward all revocation entries signed by this key.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.muted)
                            }
                        }

                        if reason == .stolen {
                            Section {
                                TextField("Optional 64-hex or nodekey:...", text: $targetNodePubKeyHex)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .font(.caption.monospaced())
                                    .disabled(submitting)
                            } header: {
                                Text("Target Owner Node Key (Optional)")
                            } footer: {
                                Text("Specify the removed Owner device's node public key to revoke its device access immediately if it could not be inferred automatically.")
                                    .font(.caption2)
                                    .foregroundColor(HogmanPalette.muted)
                            }
                        }

                        Section {
                            Toggle(
                                "I confirm permanently removing authority key \(PenLockFormatting.shortKey(plan.keyID)) in \(reason == .stolen ? "stolen" : "routine") mode.",
                                isOn: $confirmed
                            )
                            .disabled(submitting)

                            Button(role: .destructive) {
                                Task { await submitRemoval() }
                            } label: {
                                Text(submitting ? "Removing Key…" : "Permanently Remove Key")
                                    .frame(maxWidth: .infinity)
                                    .font(.subheadline.bold())
                            }
                            .disabled(submitting || !confirmed)
                        } header: {
                            Text("Confirm Permanent Removal")
                        }
                    }
                }
                .navigationTitle("Remove Authority Key")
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

    @ViewBuilder
    private func affectedList(title: String, items: [String]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.subheadline)
                Spacer()
                Text("\(items.count)")
                    .font(.caption.bold())
                    .foregroundColor(items.isEmpty ? HogmanPalette.muted : HogmanPalette.accent)
            }
            if !items.isEmpty {
                Text(items.joined(separator: ", "))
                    .font(.caption2.monospaced())
                    .foregroundColor(HogmanPalette.muted)
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func revocationEntryRow(_ entry: PenLockRevEntrySummary) -> some View {
        let isSelected = Binding<Bool>(
            get: { selectedCarryHashes.contains(entry.entryHashHex) },
            set: { checked in
                if checked {
                    selectedCarryHashes.insert(entry.entryHashHex)
                } else {
                    selectedCarryHashes.remove(entry.entryHashHex)
                }
            }
        )

        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Seq #\(entry.seq)")
                    .font(.caption.bold())
                    .foregroundColor(HogmanPalette.ink)
                if entry.unseenServer {
                    Text("UNSEEN ON SERVER")
                        .font(.caption2.bold())
                        .foregroundColor(HogmanPalette.danger)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(HogmanPalette.dangerBg)
                        .cornerRadius(4)
                }
                Spacer()
                Text(PenLockFormatting.formatUnix(entry.issuedAtUnix))
                    .font(.caption2)
                    .foregroundColor(HogmanPalette.muted)
            }

            ForEach(Array(entry.targets.enumerated()), id: \.offset) { _, target in
                Text("• \(target)")
                    .font(.caption2.monospaced())
                    .foregroundColor(HogmanPalette.muted)
            }

            if reason == .stolen {
                Toggle("Carry forward this revocation", isOn: isSelected)
                    .font(.caption)
                    .disabled(submitting)
            }
        }
        .padding(.vertical, 4)
    }

    private func loadPlan() async {
        loading = true
        errorMessage = nil
        selectedCarryHashes = []
        do {
            let loaded = try await manager.lookupRemoveKey(zone: zone, keyID: keyID)
            plan = loaded
            targetNodePubKeyHex = loaded.nodePubKeyHex
        } catch {
            errorMessage = error.localizedDescription
        }
        loading = false
    }

    private func submitRemoval() async {
        submitting = true
        errorMessage = nil
        let carryHashes: [String]? = (reason == .stolen) ? Array(selectedCarryHashes).sorted() : nil
        let targetNode: String? = (reason == .stolen) ? targetNodePubKeyHex : nil
        let req = PenLockRemoveKeyRequest(
            keyID: keyID,
            reason: reason.rawValue,
            confirmed: true,
            carryForwardEntryHashes: carryHashes,
            targetNodePubKeyHex: targetNode
        )
        do {
            let res = try await manager.removeKey(zone: zone, request: req)
            result = res
            confirmed = false
            onRemoved?()
        } catch {
            errorMessage = error.localizedDescription
        }
        submitting = false
    }
}
