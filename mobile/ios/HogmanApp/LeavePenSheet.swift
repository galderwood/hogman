import SwiftUI

struct LeavePenSheet: View {
    let pen: PenMeta
    let isConnected: Bool
    @ObservedObject var manager: TunnelManager
    let onDone: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var needForceConfirm: Bool
    @State private var typedZone = ""
    @State private var errMsg: String?
    @State private var leaving = false

    init(pen: PenMeta, isConnected: Bool, manager: TunnelManager, onDone: @escaping () -> Void) {
        self.pen = pen
        self.isConnected = isConnected
        self.manager = manager
        self.onDone = onDone
        _needForceConfirm = State(initialValue: !isConnected)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(
                        needForceConfirm
                        ? "Force-leaving deletes local keys on this device even if the pen cannot be reached (or if this is your last owner device). Type \(pen.zone) to confirm."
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
                    Button(leaving ? "Leaving…" : (needForceConfirm ? "Force leave" : "Leave"), role: .destructive) {
                        submit()
                    }
                    .disabled(leaving || (needForceConfirm && typedZone.trimmingCharacters(in: .whitespacesAndNewlines) != pen.zone))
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
            } catch {
                leaving = false
                errMsg = error.localizedDescription
                needForceConfirm = true
            }
        }
    }
}
