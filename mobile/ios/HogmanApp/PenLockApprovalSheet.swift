import SwiftUI

struct PenLockApprovalSheet: View {
    enum Mode: String, CaseIterable, Identifiable {
        case device = "Device"
        case site = "Site"
        var id: String { rawValue }
    }

    let zone: String
    @ObservedObject var manager: TunnelManager

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var mode: Mode = .device

    // Device lookup & approval state
    @State private var deviceTarget = ""
    @State private var pendingDevice: PenLockPendingDevice?
    @State private var manualHandle = ""
    @State private var manualMemberUID = ""
    @State private var deviceResult: PenLockApproveResponse?

    // Site lookup & approval state
    @State private var siteFQDN = ""
    @State private var siteTarget = ""
    @State private var pendingSite: PenLockPendingSite?
    @State private var ownerOverride = false
    @State private var siteResult: PenLockApproveSiteResponse?

    // Out-of-band SAS entry: NEVER pre-filled and NEVER displayed beside this field.
    @State private var expectedSAS = ""

    @State private var busy = false
    @State private var errorMessage: String?

    var body: some View {
        ZStack {
            NavigationStack {
                Form {
                    Section {
                        Picker("Approval type", selection: $mode) {
                            ForEach(Mode.allCases) { item in
                                Text(item.rawValue).tag(item)
                            }
                        }
                        .pickerStyle(.segmented)
                        .disabled(busy)
                        .onChange(of: mode) { _ in
                            expectedSAS = ""
                            errorMessage = nil
                        }
                    }

                    if mode == .device {
                        deviceSections
                    } else {
                        siteSections
                    }

                    if let errorMessage {
                        Section {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundColor(HogmanPalette.danger)
                        }
                    }
                }
                .navigationTitle("Approve in \(zone)")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                            .disabled(busy)
                    }
                }
            }

            if scenePhase != .active {
                HogmanPalette.bg
                    .ignoresSafeArea()
            }
        }
        .preferredColorScheme(.dark)
    }

    @ViewBuilder
    private var deviceSections: some View {
        Section {
            TextField("Device name or nodekey:...", text: $deviceTarget)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(busy)

            Button(busy ? "Looking up…" : "Look up device") {
                Task { await lookupDevice() }
            }
            .disabled(busy || deviceTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } header: {
            Text("Find Pending Device")
        } footer: {
            Text("Enter the target device hostname or full nodekey from your pen.")
                .font(.caption2)
                .foregroundColor(HogmanPalette.muted)
        }

        if let pending = pendingDevice {
            Section("Target Device Metadata") {
                LabeledContent("Device name", value: pending.deviceName.isEmpty ? "—" : pending.deviceName)
                if !pending.handle.isEmpty {
                    LabeledContent("Member handle", value: "@\(pending.handle)")
                } else {
                    TextField("Confirmed member handle (e.g. alice)", text: $manualHandle)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(busy)
                }
                LabeledContent("Kind", value: pending.kind)
                LabeledContent("Member verification") {
                    Text(pending.knownMember ? "Known member" : "New / unseen member")
                        .font(.caption.bold())
                        .foregroundColor(pending.knownMember ? HogmanPalette.ok : HogmanPalette.accent)
                }
                LabeledContent("Node key") {
                    Text(PenLockFormatting.shortKey(pending.nodeKeyText))
                        .font(.caption.monospaced())
                        .foregroundColor(HogmanPalette.muted)
                }
                if !pending.memberUID.isEmpty {
                    LabeledContent("Member UID") {
                        Text(PenLockFormatting.shortKey(pending.memberUID))
                            .font(.caption.monospaced())
                            .foregroundColor(HogmanPalette.muted)
                    }
                } else {
                    TextField("Confirmed member UUIDv7", text: $manualMemberUID)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(busy)
                }
            }

            Section {
                TextField("000-000", text: $expectedSAS)
                    .keyboardType(.numbersAndPunctuation)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.title3, design: .monospaced))
                    .disabled(busy)

                Button {
                    Task { await submitDeviceApproval(pending) }
                } label: {
                    Text(busy ? "Approving…" : "Approve Device")
                        .frame(maxWidth: .infinity)
                        .font(.subheadline.bold())
                }
                .disabled(
                    busy
                        || expectedSAS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || effectiveDeviceHandle(pending).isEmpty
                        || effectiveDeviceMemberUID(pending).isEmpty
                )
            } header: {
                Text("Out-of-Band Verification Code")
            } footer: {
                Text("Type the 6-digit verification code displayed on the target device. It is verified in constant time before signing.")
                    .font(.caption2)
                    .foregroundColor(HogmanPalette.muted)
            }
        }

        if let res = deviceResult {
            Section("Device Approved") {
                LabeledContent("Device", value: res.deviceName)
                LabeledContent("Member", value: "@\(res.handle)")
                LabeledContent("Kind", value: res.kind)
                LabeledContent("Verified SAS") {
                    Text(res.verifiedSAS)
                        .font(.caption.monospaced())
                        .foregroundColor(HogmanPalette.ok)
                }
                if !res.tkaHead.isEmpty {
                    LabeledContent("TKA head") {
                        Text(PenLockFormatting.shortKey(res.tkaHead))
                            .font(.caption.monospaced())
                            .foregroundColor(HogmanPalette.muted)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var siteSections: some View {
        Section {
            TextField("Site FQDN (e.g. app or app.\(zone))", text: $siteFQDN)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(busy)

            TextField("Server device name or nodekey:...", text: $siteTarget)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(busy)

            Button(busy ? "Looking up…" : "Look up site") {
                Task { await lookupSite() }
            }
            .disabled(
                busy
                    || siteFQDN.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || siteTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            )
        } header: {
            Text("Find Pending Site")
        } footer: {
            Text("Enter the site hostname and the server hosting it.")
                .font(.caption2)
                .foregroundColor(HogmanPalette.muted)
        }

        if let pending = pendingSite {
            Section("Target Site Metadata") {
                LabeledContent("Site FQDN") {
                    Text(pending.fqdn)
                        .font(.footnote.monospaced())
                        .foregroundColor(HogmanPalette.ink)
                }
                LabeledContent("Server device", value: pending.deviceName.isEmpty ? "—" : pending.deviceName)
                LabeledContent("Member handle", value: pending.handle.isEmpty ? "—" : "@\(pending.handle)")
                LabeledContent("Node key") {
                    Text(PenLockFormatting.shortKey(pending.nodeKeyText))
                        .font(.caption.monospaced())
                        .foregroundColor(HogmanPalette.muted)
                }
                LabeledContent("Next site seq", value: "#\(pending.nextSiteSeq)")
                LabeledContent("Signer mode", value: pending.isOwnerSigner ? "Owner signer" : "Delegated member signer")
                if pending.isOwnerSigner {
                    Toggle("Owner override", isOn: $ownerOverride)
                        .disabled(busy)
                }
            }

            Section {
                TextField("000-000", text: $expectedSAS)
                    .keyboardType(.numbersAndPunctuation)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.title3, design: .monospaced))
                    .disabled(busy)

                Button {
                    Task { await submitSiteApproval(pending) }
                } label: {
                    Text(busy ? "Approving…" : "Approve Site")
                        .frame(maxWidth: .infinity)
                        .font(.subheadline.bold())
                }
                .disabled(busy || expectedSAS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            } header: {
                Text("Out-of-Band Site Verification Code")
            } footer: {
                Text("Type the 6-digit Site verification code read directly from the server hosting \(pending.fqdn).")
                    .font(.caption2)
                    .foregroundColor(HogmanPalette.muted)
            }
        }

        if let res = siteResult {
            Section("Site Approved") {
                LabeledContent("Site FQDN") {
                    Text(res.fqdn)
                        .font(.footnote.monospaced())
                        .foregroundColor(HogmanPalette.ok)
                }
                LabeledContent("Site seq", value: "#\(res.siteSeq)")
                LabeledContent("Mode", value: res.delegated ? "Delegated" : (res.ownerOverride ? "Owner override" : "Owner"))
                LabeledContent("Verified SAS") {
                    Text(res.verifiedSAS)
                        .font(.caption.monospaced())
                        .foregroundColor(HogmanPalette.ok)
                }
                if !res.tkaHead.isEmpty {
                    LabeledContent("TKA head") {
                        Text(PenLockFormatting.shortKey(res.tkaHead))
                            .font(.caption.monospaced())
                            .foregroundColor(HogmanPalette.muted)
                    }
                }
            }
        }
    }

    private func effectiveDeviceHandle(_ pending: PenLockPendingDevice) -> String {
        let h = pending.handle.isEmpty ? manualHandle : pending.handle
        return h.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private func effectiveDeviceMemberUID(_ pending: PenLockPendingDevice) -> String {
        let u = pending.memberUID.isEmpty ? manualMemberUID : pending.memberUID
        return u.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func lookupDevice() async {
        busy = true
        errorMessage = nil
        deviceResult = nil
        pendingDevice = nil
        expectedSAS = ""
        let target = deviceTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let found = try await manager.lookupApproval(zone: zone, target: target)
            pendingDevice = found
            manualHandle = found.handle
            manualMemberUID = found.memberUID
        } catch {
            errorMessage = error.localizedDescription
        }
        busy = false
    }

    private func submitDeviceApproval(_ pending: PenLockPendingDevice) async {
        busy = true
        errorMessage = nil
        let req = PenLockApproveRequest(
            target: pending.target,
            expectedSAS: expectedSAS.trimmingCharacters(in: .whitespacesAndNewlines),
            nodePubKeyHex: pending.nodePubKeyHex,
            memberUID: effectiveDeviceMemberUID(pending),
            handle: effectiveDeviceHandle(pending),
            kind: pending.kind
        )
        do {
            let res = try await manager.approveDevice(zone: zone, request: req)
            deviceResult = res
            pendingDevice = nil
            expectedSAS = ""
        } catch let err as HogmanError where err.errorCode == "sas_mismatch" {
            errorMessage = "Verification code did not match the target device. Confirm the 6-digit code out-of-band and try again."
        } catch {
            errorMessage = error.localizedDescription
        }
        busy = false
    }

    private func lookupSite() async {
        busy = true
        errorMessage = nil
        siteResult = nil
        pendingSite = nil
        expectedSAS = ""
        let fqdn = siteFQDN.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = siteTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let found = try await manager.lookupSiteApproval(zone: zone, fqdn: fqdn, target: target)
            pendingSite = found
            ownerOverride = found.isOwnerSigner
        } catch {
            errorMessage = error.localizedDescription
        }
        busy = false
    }

    private func submitSiteApproval(_ pending: PenLockPendingSite) async {
        busy = true
        errorMessage = nil
        let req = PenLockApproveSiteRequest(
            fqdn: pending.fqdn,
            nodePubKeyHex: pending.nodePubKeyHex,
            expectedSAS: expectedSAS.trimmingCharacters(in: .whitespacesAndNewlines),
            ownerOverride: pending.isOwnerSigner ? ownerOverride : nil,
            memberUID: pending.memberUID.isEmpty ? nil : pending.memberUID
        )
        do {
            let res = try await manager.approveSite(zone: zone, request: req)
            siteResult = res
            pendingSite = nil
            expectedSAS = ""
        } catch let err as HogmanError where err.errorCode == "sas_mismatch" {
            errorMessage = "Site verification code did not match the target server and FQDN. Confirm the 6-digit code directly from the server and try again."
        } catch {
            errorMessage = error.localizedDescription
        }
        busy = false
    }
}
