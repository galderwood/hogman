import SwiftUI

struct LeavePenSheet: View {
    let pen: PenMeta
    let isConnected: Bool
    @ObservedObject var manager: TunnelManager
    let onDone: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var ownerKeyWarning: Bool
    @State private var needForceConfirm: Bool
    @State private var typedZone = ""
    @State private var errMsg: String?
    @State private var leaving = false

    init(pen: PenMeta, isConnected: Bool, manager: TunnelManager, onDone: @escaping () -> Void) {
        self.pen = pen
        self.isConnected = isConnected
        self.manager = manager
        self.onDone = onDone
        _ownerKeyWarning = State(initialValue: pen.penLockIsOwner)
        _needForceConfirm = State(initialValue: !isConnected || pen.penLockIsOwner)
    }

    private var zoneConfirmed: Bool {
        typedZone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == pen.zone.lowercased()
    }

    var body: some View {
        NavigationStack {
            Form {
                if ownerKeyWarning {
                    Section {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundColor(HogmanPalette.danger)
                                Text("Owner Signing Key Loss Warning")
                                    .font(.subheadline.bold())
                                    .foregroundColor(HogmanPalette.danger)
                            }
                            Text("This device holds an active Pen Lock Owner signing key for \(pen.zone). Force-leaving permanently wipes that signing key from this device. If no other Owner device is active, you will permanently lose the ability to approve devices, rotate keys, or revive the pen.")
                                .font(.footnote)
                                .foregroundColor(HogmanPalette.ink)
                            Text("Add another Owner device first if you plan to keep managing \(pen.zone). Otherwise type \(pen.zone) below to confirm owner key loss.")
                                .font(.caption)
                                .foregroundColor(HogmanPalette.muted)
                        }
                        .padding(.vertical, 4)
                    }
                    .listRowBackground(HogmanPalette.dangerBg)
                }

                Section {
                    Text(
                        needForceConfirm
                        ? "Force-leaving deletes local keys on this device even if the pen cannot be reached or if this device holds an Owner signing key. Type \(pen.zone) to confirm."
                        : "This removes this device from \(pen.zone) and deletes its local keys."
                    )
                    .font(.footnote)
                    .foregroundColor(HogmanPalette.muted)
                }

                if needForceConfirm {
                    Section("Confirm pen name") {
                        TextField(pen.zone, text: $typedZone)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(leaving)
                    }
                }

                if let errMsg {
                    Section {
                        Text(errMsg)
                            .font(.caption)
                            .foregroundColor(HogmanPalette.danger)
                    }
                }
            }
            .navigationTitle("Leave \(pen.zone)?")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(leaving)
                }
                ToolbarItem(placement: .destructiveAction) {
                    Button(
                        leaving ? "Leaving…" : (needForceConfirm ? "Force leave" : "Leave"),
                        role: .destructive
                    ) {
                        submit()
                    }
                    .disabled(leaving || (needForceConfirm && !zoneConfirmed))
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func submit() {
        leaving = true
        errMsg = nil
        let force = needForceConfirm
        Task {
            do {
                try await manager.leave(zone: pen.zone, force: force)
                leaving = false
                onDone()
            } catch let err as HogmanError {
                leaving = false
                if err.errorCode == "sole_owner_signing_key" || err.errorCode == "active_owner_signing_key" {
                    ownerKeyWarning = true
                }
                errMsg = err.localizedDescription
                needForceConfirm = true
            } catch {
                leaving = false
                errMsg = error.localizedDescription
                needForceConfirm = true
            }
        }
    }
}
