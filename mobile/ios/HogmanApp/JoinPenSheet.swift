import SwiftUI
import UIKit

struct JoinPenSheet: View {
    @ObservedObject var manager: TunnelManager
    let onJoined: (PenMeta) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var rawLink = ""
    @State private var pasteChangeCount: Int?
    @State private var parsed: ParsedLink?
    @State private var parseErr: String?
    @State private var handle = ""
    @State private var handleRequiredByServer = false
    @State private var deviceName = defaultIOSDeviceName()
    @State private var submitErr: String?
    @State private var submitting = false
    @State private var showScanner = false

    private var showsHandleField: Bool {
        guard let kind = parsed?.kind else { return false }
        return kind == "invite"
            || kind == "pen_code"
            || ((kind == "code" || kind == "penlock_group") && handleRequiredByServer)
    }

    private var parsedSummary: String? {
        guard let parsed else { return nil }
        switch parsed.kind {
        case "penlock_invite":
            return "Pen Lock invite token for \(parsed.host) (handle provided by invite)"
        case "penlock_group":
            return "Pen Lock join token for \(parsed.host)"
        case "invite":
            return "Invite link for \(parsed.host)"
        case "pen_code":
            return "Pen join code for \(parsed.host)"
        case "code":
            return "Join code for \(parsed.host)"
        default:
            return "One-time device link for \(parsed.host)"
        }
    }

    var body: some View {
        ZStack {
            NavigationStack {
                Form {
                    Section {
                        HStack(spacing: 12) {
                            Button("Scan QR") {
                                showScanner = true
                            }
                            .buttonStyle(.bordered)
                            .disabled(submitting)

                            Button("Paste token / link") {
                                let count = UIPasteboard.general.changeCount
                                if let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                                   !clip.isEmpty {
                                    rawLink = clip
                                    pasteChangeCount = count
                                    submitErr = nil
                                } else {
                                    submitErr = "Clipboard is empty."
                                }
                            }
                            .buttonStyle(.bordered)
                            .disabled(submitting)
                        }

                        PasteAwareTextField(
                            placeholder: "Join link, pen/code, or Pen Lock token",
                            text: $rawLink,
                            isDisabled: submitting,
                            onPaste: { count in
                                pasteChangeCount = count
                                submitErr = nil
                            }
                        )
                        .onChange(of: rawLink) { newVal in
                            validate(newVal)
                        }

                        if let summary = parsedSummary {
                            HStack(spacing: 6) {
                                if parsed?.penLock == true {
                                    Image(systemName: "lock.shield.fill")
                                        .font(.caption)
                                        .foregroundColor(HogmanPalette.ok)
                                }
                                Text(summary)
                                    .font(.caption)
                                    .foregroundColor(HogmanPalette.ok)
                            }
                        } else if let parseErr {
                            Text(parseErr)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.danger)
                        }
                    } footer: {
                        Text("Pen Lock pens use non-URL join tokens (scan the QR code or paste the token). Seed-bearing URLs and custom URL schemes are rejected.")
                            .font(.caption2)
                            .foregroundColor(HogmanPalette.muted)
                    }

                    if showsHandleField {
                        Section("Member handle") {
                            TextField("e.g. alice", text: $handle)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .disabled(submitting)
                        }
                    }

                    Section("Device name") {
                        TextField("iphone", text: $deviceName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(submitting)
                    }

                    if let submitErr {
                        Section {
                            Text(submitErr)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.danger)
                        }
                    }
                }
                .navigationTitle("Join a pen")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            rawLink = ""
                            clearClipboardIfUnchanged()
                            dismiss()
                        }
                        .disabled(submitting)
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(submitting ? "Joining…" : "Join") {
                            submit()
                        }
                        .disabled(
                            submitting
                                || parsed == nil
                                || (showsHandleField && handle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        )
                    }
                }
            }

            if scenePhase != .active {
                HogmanPalette.bg
                    .ignoresSafeArea()
            }
        }
        .preferredColorScheme(.dark)
        .onDisappear {
            rawLink = ""
            clearClipboardIfUnchanged()
        }
        .fullScreenCover(isPresented: $showScanner) {
            QrScannerSheet(
                onScanned: { text in
                    rawLink = text
                    pasteChangeCount = nil
                    showScanner = false
                    validate(text)
                },
                onCancel: {
                    showScanner = false
                }
            )
        }
    }

    private func validate(_ text: String) {
        submitErr = nil
        handleRequiredByServer = false
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            parsed = nil
            parseErr = nil
            return
        }
        switch manager.parseLink(trimmed) {
        case .success(let p):
            parsed = p
            parseErr = nil
            if p.kind == "penlock_invite" {
                handle = ""
            }
        case .failure(let err):
            parsed = nil
            if let herr = err as? HogmanError, herr.errorCode == "disallowed_seed_url" {
                parseErr = "Seed-bearing URLs are blocked for security. Ask the pen owner for a non-URL Pen Lock join token or scan its QR code."
            } else {
                parseErr = err.localizedDescription
            }
        }
    }

    private func clearClipboardIfUnchanged() {
        guard let count = pasteChangeCount else { return }
        if UIPasteboard.general.changeCount == count {
            UIPasteboard.general.items = []
        }
        pasteChangeCount = nil
    }

    private func submit() {
        submitting = true
        submitErr = nil
        let linkCopy = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        let handleCopy = showsHandleField
            ? handle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            : ""
        let devCopy = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)

        Task {
            do {
                let meta = try await manager.join(rawLink: linkCopy, handle: handleCopy, deviceName: devCopy)
                clearClipboardIfUnchanged()
                rawLink = ""
                submitting = false
                onJoined(meta)
            } catch let err as HogmanError {
                switch err.errorCode {
                case "handle_required":
                    handleRequiredByServer = true
                    submitting = false
                    submitErr = err.localizedDescription
                case "disallowed_seed_url":
                    clearClipboardIfUnchanged()
                    submitting = false
                    submitErr = "Seed-bearing URLs are blocked for security. Ask the pen owner for a non-URL Pen Lock join token or scan its QR code."
                case "sole_owner_signing_key", "active_owner_signing_key":
                    clearClipboardIfUnchanged()
                    submitting = false
                    submitErr = "\(err.localizedDescription) Leave this pen from the main screen first (after adding another Owner device or confirming owner key loss) before re-enrolling."
                default:
                    clearClipboardIfUnchanged()
                    submitting = false
                    submitErr = err.localizedDescription
                }
            } catch {
                clearClipboardIfUnchanged()
                submitting = false
                submitErr = error.localizedDescription
            }
        }
    }
}

private final class PasteAwareUITextField: UITextField {
    var onPasteChangeCount: ((Int) -> Void)?

    override func paste(_ sender: Any?) {
        let before = text ?? ""
        let count = UIPasteboard.general.changeCount
        super.paste(sender)
        let current = text ?? ""
        if current != before && !current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            onPasteChangeCount?(count)
        }
    }
}

private struct PasteAwareTextField: UIViewRepresentable {
    let placeholder: String
    @Binding var text: String
    let isDisabled: Bool
    let onPaste: (Int) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeUIView(context: Context) -> PasteAwareUITextField {
        let tf = PasteAwareUITextField()
        tf.placeholder = placeholder
        tf.autocapitalizationType = .none
        tf.autocorrectionType = .no
        tf.spellCheckingType = .no
        tf.smartQuotesType = .no
        tf.smartDashesType = .no
        tf.smartInsertDeleteType = .no
        tf.returnKeyType = .done
        tf.clearButtonMode = .whileEditing
        tf.font = UIFont.preferredFont(forTextStyle: .body)
        tf.adjustsFontForContentSizeCategory = true
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        tf.delegate = context.coordinator
        tf.addTarget(
            context.coordinator,
            action: #selector(Coordinator.editingChanged(_:)),
            for: .editingChanged
        )
        tf.onPasteChangeCount = { count in
            context.coordinator.handlePaste(count)
        }
        return tf
    }

    func updateUIView(_ uiView: PasteAwareUITextField, context: Context) {
        context.coordinator.parent = self
        if uiView.text != text {
            uiView.text = text
        }
        uiView.isEnabled = !isDisabled
        uiView.textColor = isDisabled ? .secondaryLabel : .label
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var parent: PasteAwareTextField

        init(parent: PasteAwareTextField) {
            self.parent = parent
        }

        @objc func editingChanged(_ sender: UITextField) {
            let newText = sender.text ?? ""
            if parent.text != newText {
                parent.text = newText
            }
        }

        func handlePaste(_ count: Int) {
            parent.onPaste(count)
        }

        func textFieldShouldReturn(_ textField: UITextField) -> Bool {
            textField.resignFirstResponder()
            return true
        }
    }
}

private func defaultIOSDeviceName() -> String {
    let raw = UIDevice.current.name.lowercased()
    let allowed = raw.map { ch -> Character in
        (ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-")) ? ch : "-"
    }
    let collapsed = String(allowed)
        .split(separator: "-")
        .joined(separator: "-")
    // Never truncate: fall back to "iphone" if device name exceeds 32 chars.
    return (!collapsed.isEmpty && collapsed.count <= 32) ? collapsed : "iphone"
}
