import Foundation

public struct ApiEnvelope<T: Decodable>: Decodable {
    public let ok: Bool
    public let error: String?
    public let errorCode: String?
    public let data: T?

    enum CodingKeys: String, CodingKey {
        case ok
        case error
        case errorCode = "error_code"
        case data
    }
}

public struct EmptyData: Decodable {}

public struct ParsedLink: Decodable, Equatable, Sendable {
    public let host: String
    public let kind: String // "device", "invite", "pen_code", "code", "penlock_invite", or "penlock_group"
    public let forShare: Bool
    public let penLock: Bool
    public let hasSeed: Bool

    public init(
        host: String,
        kind: String,
        forShare: Bool,
        penLock: Bool = false,
        hasSeed: Bool = false
    ) {
        self.host = host
        self.kind = kind
        self.forShare = forShare
        self.penLock = penLock
        self.hasSeed = hasSeed
    }

    enum CodingKeys: String, CodingKey {
        case host
        case kind
        case forShare = "for_share"
        case penLock = "pen_lock"
        case hasSeed = "has_seed"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        host = try c.decode(String.self, forKey: .host)
        kind = try c.decode(String.self, forKey: .kind)
        forShare = try c.decodeIfPresent(Bool.self, forKey: .forShare) ?? false
        penLock = try c.decodeIfPresent(Bool.self, forKey: .penLock) ?? false
        hasSeed = try c.decodeIfPresent(Bool.self, forKey: .hasSeed) ?? false
    }
}

public struct PenMeta: Decodable, Equatable, Identifiable, Sendable {
    public var id: String { zone }
    public let zone: String
    public let loginServer: String
    public let portal: String
    public let dnsServer: String
    public let hostname: String
    public let handle: String?
    public let penLock: Bool
    public let penLockIsOwner: Bool
    public let penLockEarliestExpiryUnix: Int64

    public init(
        zone: String,
        loginServer: String,
        portal: String,
        dnsServer: String,
        hostname: String,
        handle: String? = nil,
        penLock: Bool = false,
        penLockIsOwner: Bool = false,
        penLockEarliestExpiryUnix: Int64 = 0
    ) {
        self.zone = zone
        self.loginServer = loginServer
        self.portal = portal
        self.dnsServer = dnsServer
        self.hostname = hostname
        self.handle = handle
        self.penLock = penLock
        self.penLockIsOwner = penLockIsOwner
        self.penLockEarliestExpiryUnix = penLockEarliestExpiryUnix
    }

    enum CodingKeys: String, CodingKey {
        case zone
        case loginServer = "login_server"
        case portal
        case dnsServer = "dns_server"
        case hostname
        case handle
        case penLock = "pen_lock"
        case penLockIsOwner = "pen_lock_is_owner"
        case penLockEarliestExpiryUnix = "pen_lock_earliest_expiry_unix"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        zone = try c.decode(String.self, forKey: .zone)
        loginServer = try c.decode(String.self, forKey: .loginServer)
        portal = try c.decode(String.self, forKey: .portal)
        dnsServer = try c.decode(String.self, forKey: .dnsServer)
        hostname = try c.decode(String.self, forKey: .hostname)
        handle = try c.decodeIfPresent(String.self, forKey: .handle)
        penLock = try c.decodeIfPresent(Bool.self, forKey: .penLock) ?? false
        penLockIsOwner = try c.decodeIfPresent(Bool.self, forKey: .penLockIsOwner) ?? false
        penLockEarliestExpiryUnix = try c.decodeIfPresent(Int64.self, forKey: .penLockEarliestExpiryUnix) ?? 0
    }
}

public struct PenLockSummary: Codable, Equatable, Sendable {
    public let locked: Bool
    public let state: String // "locked", "pending_approval", "syncing", "reconciling", "error"
    public let sasNumeric: String
    public let sasWords: String
    public let isOwnerSigner: Bool
    public let warnings: [String]
    public let reviveRequired: Bool
    public let earliestExpiryUnix: Int64

    public init(
        locked: Bool,
        state: String = "",
        sasNumeric: String = "",
        sasWords: String = "",
        isOwnerSigner: Bool = false,
        warnings: [String] = [],
        reviveRequired: Bool = false,
        earliestExpiryUnix: Int64 = 0
    ) {
        self.locked = locked
        self.state = state
        self.sasNumeric = sasNumeric
        self.sasWords = sasWords
        self.isOwnerSigner = isOwnerSigner
        self.warnings = warnings
        self.reviveRequired = reviveRequired
        self.earliestExpiryUnix = earliestExpiryUnix
    }

    enum CodingKeys: String, CodingKey {
        case locked
        case state
        case sasNumeric = "sas_numeric"
        case sasWords = "sas_words"
        case isOwnerSigner = "is_owner_signer"
        case warnings
        case reviveRequired = "revive_required"
        case earliestExpiryUnix = "earliest_expiry_unix"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        locked = try c.decodeIfPresent(Bool.self, forKey: .locked) ?? false
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? ""
        sasNumeric = try c.decodeIfPresent(String.self, forKey: .sasNumeric) ?? ""
        sasWords = try c.decodeIfPresent(String.self, forKey: .sasWords) ?? ""
        isOwnerSigner = try c.decodeIfPresent(Bool.self, forKey: .isOwnerSigner) ?? false
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        reviveRequired = try c.decodeIfPresent(Bool.self, forKey: .reviveRequired) ?? false
        earliestExpiryUnix = try c.decodeIfPresent(Int64.self, forKey: .earliestExpiryUnix) ?? 0
    }
}

public struct TunnelReconfig: Decodable, Equatable, Sendable {
    public let zone: String
    public let selfIpv4: String
    public let dnsIp: String
    public let dnsStubIp: String
    public let mtu: Int
    public let peerRoutes: [String]

    enum CodingKeys: String, CodingKey {
        case zone
        case selfIpv4 = "self_ipv4"
        case dnsIp = "dns_ip"
        case dnsStubIp = "dns_stub_ip"
        case mtu
        case peerRoutes = "peer_routes"
    }
}

public struct TunnelStatus: Decodable, Equatable, Sendable {
    public let state: String // "disconnected", "connecting", "connected", "removed", "error"
    public let zone: String?
    public let portal: String?
    public let selfIpv4: String?
    public let dnsIp: String?
    public let peerRoutes: [String]?
    public let needsLogin: Bool?
    public let error: String?
    public let penLock: PenLockSummary?

    public init(
        state: String,
        zone: String?,
        portal: String?,
        selfIpv4: String?,
        dnsIp: String?,
        peerRoutes: [String]?,
        needsLogin: Bool?,
        error: String?,
        penLock: PenLockSummary? = nil
    ) {
        self.state = state
        self.zone = zone
        self.portal = portal
        self.selfIpv4 = selfIpv4
        self.dnsIp = dnsIp
        self.peerRoutes = peerRoutes
        self.needsLogin = needsLogin
        self.error = error
        self.penLock = penLock
    }

    public var isActive: Bool {
        state == "connecting" || state == "connected"
    }

    public static let disconnected = TunnelStatus(
        state: "disconnected",
        zone: nil,
        portal: nil,
        selfIpv4: nil,
        dnsIp: nil,
        peerRoutes: nil,
        needsLogin: nil,
        error: nil,
        penLock: nil
    )

    enum CodingKeys: String, CodingKey {
        case state
        case zone
        case portal
        case selfIpv4 = "self_ipv4"
        case dnsIp = "dns_ip"
        case peerRoutes = "peer_routes"
        case needsLogin = "needs_login"
        case error
        case penLock = "pen_lock"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decode(String.self, forKey: .state)
        zone = try c.decodeIfPresent(String.self, forKey: .zone)
        portal = try c.decodeIfPresent(String.self, forKey: .portal)
        selfIpv4 = try c.decodeIfPresent(String.self, forKey: .selfIpv4)
        dnsIp = try c.decodeIfPresent(String.self, forKey: .dnsIp)
        peerRoutes = try c.decodeIfPresent([String].self, forKey: .peerRoutes)
        needsLogin = try c.decodeIfPresent(Bool.self, forKey: .needsLogin)
        error = try c.decodeIfPresent(String.self, forKey: .error)
        penLock = try c.decodeIfPresent(PenLockSummary.self, forKey: .penLock)
    }
}

// MARK: - Pen Lock RPC DTOs (matching core/join/mobile/penlock_api.go)

public struct PenLockAuthorityKeyInfo: Codable, Equatable, Identifiable, Sendable {
    public var id: String { keyID }
    public let keyID: String
    public let votes: UInt
    public let label: String
    public let thisDevice: Bool

    public init(keyID: String, votes: UInt, label: String = "", thisDevice: Bool = false) {
        self.keyID = keyID
        self.votes = votes
        self.label = label
        self.thisDevice = thisDevice
    }

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case votes
        case label
        case thisDevice = "this_device"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        keyID = try c.decode(String.self, forKey: .keyID)
        votes = try c.decodeIfPresent(UInt.self, forKey: .votes) ?? 0
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        thisDevice = try c.decodeIfPresent(Bool.self, forKey: .thisDevice) ?? false
    }
}

public struct PenLockRevLogSummary: Codable, Equatable, Sendable {
    public let totalEntries: Int
    public let revokedMembers: Int
    public let revokedDevices: Int
    public let revokedSites: Int
    public let activeSigners: Int

    public static let empty = PenLockRevLogSummary(
        totalEntries: 0,
        revokedMembers: 0,
        revokedDevices: 0,
        revokedSites: 0,
        activeSigners: 0
    )

    public init(
        totalEntries: Int,
        revokedMembers: Int,
        revokedDevices: Int,
        revokedSites: Int,
        activeSigners: Int
    ) {
        self.totalEntries = totalEntries
        self.revokedMembers = revokedMembers
        self.revokedDevices = revokedDevices
        self.revokedSites = revokedSites
        self.activeSigners = activeSigners
    }

    enum CodingKeys: String, CodingKey {
        case totalEntries = "total_entries"
        case revokedMembers = "revoked_members"
        case revokedDevices = "revoked_devices"
        case revokedSites = "revoked_sites"
        case activeSigners = "active_signers"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        totalEntries = try c.decodeIfPresent(Int.self, forKey: .totalEntries) ?? 0
        revokedMembers = try c.decodeIfPresent(Int.self, forKey: .revokedMembers) ?? 0
        revokedDevices = try c.decodeIfPresent(Int.self, forKey: .revokedDevices) ?? 0
        revokedSites = try c.decodeIfPresent(Int.self, forKey: .revokedSites) ?? 0
        activeSigners = try c.decodeIfPresent(Int.self, forKey: .activeSigners) ?? 0
    }
}

public struct PenLockStatusResponse: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let locked: Bool
    public let state: String // "unlocked", "locked", "pending_approval", "syncing", "reconciling", "error"
    public let penZone: String
    public let genesisAUMHash: String
    public let tkaHead: String
    public let tkaStateIDHex: String
    public let nodePubKeyHex: String
    public let deviceKind: String
    public let nodeKeySigned: Bool
    public let isOwnerSigner: Bool
    public let sasDisplay: String
    public let sasNumeric: String
    public let sasWords: String
    public let activeKeys: [PenLockAuthorityKeyInfo]
    public let revlog: PenLockRevLogSummary
    public let lastSyncedUnix: Int64
    public let earliestExpiryUnix: Int64
    public let clockWatermarkUnix: Int64
    public let reviveRequired: Bool
    public let tampered: Bool
    public let warnings: [String]

    public init(
        enabled: Bool,
        locked: Bool,
        state: String,
        penZone: String,
        genesisAUMHash: String = "",
        tkaHead: String = "",
        tkaStateIDHex: String = "",
        nodePubKeyHex: String = "",
        deviceKind: String = "",
        nodeKeySigned: Bool = false,
        isOwnerSigner: Bool = false,
        sasDisplay: String = "",
        sasNumeric: String = "",
        sasWords: String = "",
        activeKeys: [PenLockAuthorityKeyInfo] = [],
        revlog: PenLockRevLogSummary = .empty,
        lastSyncedUnix: Int64 = 0,
        earliestExpiryUnix: Int64 = 0,
        clockWatermarkUnix: Int64 = 0,
        reviveRequired: Bool = false,
        tampered: Bool = false,
        warnings: [String] = []
    ) {
        self.enabled = enabled
        self.locked = locked
        self.state = state
        self.penZone = penZone
        self.genesisAUMHash = genesisAUMHash
        self.tkaHead = tkaHead
        self.tkaStateIDHex = tkaStateIDHex
        self.nodePubKeyHex = nodePubKeyHex
        self.deviceKind = deviceKind
        self.nodeKeySigned = nodeKeySigned
        self.isOwnerSigner = isOwnerSigner
        self.sasDisplay = sasDisplay
        self.sasNumeric = sasNumeric
        self.sasWords = sasWords
        self.activeKeys = activeKeys
        self.revlog = revlog
        self.lastSyncedUnix = lastSyncedUnix
        self.earliestExpiryUnix = earliestExpiryUnix
        self.clockWatermarkUnix = clockWatermarkUnix
        self.reviveRequired = reviveRequired
        self.tampered = tampered
        self.warnings = warnings
    }

    enum CodingKeys: String, CodingKey {
        case enabled
        case locked
        case state
        case penZone = "pen_zone"
        case genesisAUMHash = "genesis_aum_hash"
        case tkaHead = "tka_head"
        case tkaStateIDHex = "tka_state_id_hex"
        case nodePubKeyHex = "node_pubkey_hex"
        case deviceKind = "device_kind"
        case nodeKeySigned = "node_key_signed"
        case isOwnerSigner = "is_owner_signer"
        case sasDisplay = "sas"
        case sasNumeric = "sas_numeric"
        case sasWords = "sas_words"
        case activeKeys = "active_keys"
        case revlog
        case lastSyncedUnix = "last_synced_unix"
        case earliestExpiryUnix = "earliest_expiry_unix"
        case clockWatermarkUnix = "clock_watermark_unix"
        case reviveRequired = "revive_required"
        case tampered
        case warnings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        locked = try c.decodeIfPresent(Bool.self, forKey: .locked) ?? false
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "unlocked"
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        genesisAUMHash = try c.decodeIfPresent(String.self, forKey: .genesisAUMHash) ?? ""
        tkaHead = try c.decodeIfPresent(String.self, forKey: .tkaHead) ?? ""
        tkaStateIDHex = try c.decodeIfPresent(String.self, forKey: .tkaStateIDHex) ?? ""
        nodePubKeyHex = try c.decodeIfPresent(String.self, forKey: .nodePubKeyHex) ?? ""
        deviceKind = try c.decodeIfPresent(String.self, forKey: .deviceKind) ?? ""
        nodeKeySigned = try c.decodeIfPresent(Bool.self, forKey: .nodeKeySigned) ?? false
        isOwnerSigner = try c.decodeIfPresent(Bool.self, forKey: .isOwnerSigner) ?? false
        sasDisplay = try c.decodeIfPresent(String.self, forKey: .sasDisplay) ?? ""
        sasNumeric = try c.decodeIfPresent(String.self, forKey: .sasNumeric) ?? ""
        sasWords = try c.decodeIfPresent(String.self, forKey: .sasWords) ?? ""
        activeKeys = try c.decodeIfPresent([PenLockAuthorityKeyInfo].self, forKey: .activeKeys) ?? []
        revlog = try c.decodeIfPresent(PenLockRevLogSummary.self, forKey: .revlog) ?? .empty
        lastSyncedUnix = try c.decodeIfPresent(Int64.self, forKey: .lastSyncedUnix) ?? 0
        earliestExpiryUnix = try c.decodeIfPresent(Int64.self, forKey: .earliestExpiryUnix) ?? 0
        clockWatermarkUnix = try c.decodeIfPresent(Int64.self, forKey: .clockWatermarkUnix) ?? 0
        reviveRequired = try c.decodeIfPresent(Bool.self, forKey: .reviveRequired) ?? false
        tampered = try c.decodeIfPresent(Bool.self, forKey: .tampered) ?? false
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }
}

public struct PenLockLookupApprovalRequest: Codable, Equatable, Sendable {
    public let target: String

    public init(target: String) {
        self.target = target
    }

    enum CodingKeys: String, CodingKey {
        case target
    }
}

public struct PenLockPendingDevice: Codable, Equatable, Sendable {
    public let penZone: String
    public let target: String
    public let handle: String
    public let memberUID: String
    public let knownMember: Bool
    public let deviceName: String
    public let kind: String
    public let nodePubKeyHex: String
    public let nodeKeyText: String
    public let tkaStateIDHex: String
    public let sasDisplay: String
    public let sasNumeric: String
    public let sasWords: String

    public init(
        penZone: String,
        target: String,
        handle: String,
        memberUID: String = "",
        knownMember: Bool = false,
        deviceName: String,
        kind: String,
        nodePubKeyHex: String,
        nodeKeyText: String,
        tkaStateIDHex: String,
        sasDisplay: String = "",
        sasNumeric: String = "",
        sasWords: String = ""
    ) {
        self.penZone = penZone
        self.target = target
        self.handle = handle
        self.memberUID = memberUID
        self.knownMember = knownMember
        self.deviceName = deviceName
        self.kind = kind
        self.nodePubKeyHex = nodePubKeyHex
        self.nodeKeyText = nodeKeyText
        self.tkaStateIDHex = tkaStateIDHex
        self.sasDisplay = sasDisplay
        self.sasNumeric = sasNumeric
        self.sasWords = sasWords
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case target
        case handle
        case memberUID = "member_uid"
        case knownMember = "known_member"
        case deviceName = "device_name"
        case kind
        case nodePubKeyHex = "node_pubkey_hex"
        case nodeKeyText = "node_key_text"
        case tkaStateIDHex = "tka_state_id_hex"
        case sasDisplay = "sas"
        case sasNumeric = "sas_numeric"
        case sasWords = "sas_words"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        memberUID = try c.decodeIfPresent(String.self, forKey: .memberUID) ?? ""
        knownMember = try c.decodeIfPresent(Bool.self, forKey: .knownMember) ?? false
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        nodePubKeyHex = try c.decodeIfPresent(String.self, forKey: .nodePubKeyHex) ?? ""
        nodeKeyText = try c.decodeIfPresent(String.self, forKey: .nodeKeyText) ?? ""
        tkaStateIDHex = try c.decodeIfPresent(String.self, forKey: .tkaStateIDHex) ?? ""
        sasDisplay = try c.decodeIfPresent(String.self, forKey: .sasDisplay) ?? ""
        sasNumeric = try c.decodeIfPresent(String.self, forKey: .sasNumeric) ?? ""
        sasWords = try c.decodeIfPresent(String.self, forKey: .sasWords) ?? ""
    }
}

public struct PenLockApproveRequest: Codable, Equatable, Sendable {
    public let target: String?
    public let expectedSAS: String
    public let nodePubKeyHex: String
    public let memberUID: String
    public let handle: String
    public let kind: String

    public init(
        target: String? = nil,
        expectedSAS: String,
        nodePubKeyHex: String,
        memberUID: String,
        handle: String,
        kind: String
    ) {
        let trimmedTarget = target?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.target = (trimmedTarget?.isEmpty == false) ? trimmedTarget : nil
        self.expectedSAS = expectedSAS
        self.nodePubKeyHex = nodePubKeyHex
        self.memberUID = memberUID
        self.handle = handle
        self.kind = kind
    }

    enum CodingKeys: String, CodingKey {
        case target
        case expectedSAS = "expected_sas"
        case nodePubKeyHex = "node_pubkey_hex"
        case memberUID = "member_uid"
        case handle
        case kind
    }
}

public struct PenLockApproveResponse: Codable, Equatable, Sendable {
    public let penZone: String
    public let target: String
    public let handle: String
    public let deviceName: String
    public let kind: String
    public let verifiedSAS: String
    public let tkaHead: String

    public init(
        penZone: String,
        target: String,
        handle: String,
        deviceName: String,
        kind: String,
        verifiedSAS: String,
        tkaHead: String
    ) {
        self.penZone = penZone
        self.target = target
        self.handle = handle
        self.deviceName = deviceName
        self.kind = kind
        self.verifiedSAS = verifiedSAS
        self.tkaHead = tkaHead
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case target
        case handle
        case deviceName = "device_name"
        case kind
        case verifiedSAS = "verified_sas"
        case tkaHead = "tka_head"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        verifiedSAS = try c.decodeIfPresent(String.self, forKey: .verifiedSAS) ?? ""
        tkaHead = try c.decodeIfPresent(String.self, forKey: .tkaHead) ?? ""
    }
}

public struct PenLockLookupSiteApprovalRequest: Codable, Equatable, Sendable {
    public let fqdn: String
    public let target: String

    public init(fqdn: String, target: String) {
        self.fqdn = fqdn
        self.target = target
    }

    enum CodingKeys: String, CodingKey {
        case fqdn
        case target
    }
}

public struct PenLockPendingSite: Codable, Equatable, Sendable {
    public let penZone: String
    public let fqdn: String
    public let target: String
    public let deviceName: String
    public let handle: String
    public let memberUID: String
    public let nodePubKeyHex: String
    public let nodeKeyText: String
    public let tkaStateIDHex: String
    public let nextSiteSeq: UInt64
    public let isOwnerSigner: Bool
    public let sasDisplay: String
    public let sasNumeric: String
    public let sasWords: String

    public init(
        penZone: String,
        fqdn: String,
        target: String,
        deviceName: String,
        handle: String,
        memberUID: String = "",
        nodePubKeyHex: String,
        nodeKeyText: String,
        tkaStateIDHex: String,
        nextSiteSeq: UInt64,
        isOwnerSigner: Bool,
        sasDisplay: String = "",
        sasNumeric: String = "",
        sasWords: String = ""
    ) {
        self.penZone = penZone
        self.fqdn = fqdn
        self.target = target
        self.deviceName = deviceName
        self.handle = handle
        self.memberUID = memberUID
        self.nodePubKeyHex = nodePubKeyHex
        self.nodeKeyText = nodeKeyText
        self.tkaStateIDHex = tkaStateIDHex
        self.nextSiteSeq = nextSiteSeq
        self.isOwnerSigner = isOwnerSigner
        self.sasDisplay = sasDisplay
        self.sasNumeric = sasNumeric
        self.sasWords = sasWords
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case fqdn
        case target
        case deviceName = "device_name"
        case handle
        case memberUID = "member_uid"
        case nodePubKeyHex = "node_pubkey_hex"
        case nodeKeyText = "node_key_text"
        case tkaStateIDHex = "tka_state_id_hex"
        case nextSiteSeq = "next_site_seq"
        case isOwnerSigner = "is_owner_signer"
        case sasDisplay = "sas"
        case sasNumeric = "sas_numeric"
        case sasWords = "sas_words"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
        target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        memberUID = try c.decodeIfPresent(String.self, forKey: .memberUID) ?? ""
        nodePubKeyHex = try c.decodeIfPresent(String.self, forKey: .nodePubKeyHex) ?? ""
        nodeKeyText = try c.decodeIfPresent(String.self, forKey: .nodeKeyText) ?? ""
        tkaStateIDHex = try c.decodeIfPresent(String.self, forKey: .tkaStateIDHex) ?? ""
        nextSiteSeq = try c.decodeIfPresent(UInt64.self, forKey: .nextSiteSeq) ?? 0
        isOwnerSigner = try c.decodeIfPresent(Bool.self, forKey: .isOwnerSigner) ?? false
        sasDisplay = try c.decodeIfPresent(String.self, forKey: .sasDisplay) ?? ""
        sasNumeric = try c.decodeIfPresent(String.self, forKey: .sasNumeric) ?? ""
        sasWords = try c.decodeIfPresent(String.self, forKey: .sasWords) ?? ""
    }
}

public struct PenLockApproveSiteRequest: Codable, Equatable, Sendable {
    public let fqdn: String
    public let nodePubKeyHex: String
    public let expectedSAS: String
    public let ownerOverride: Bool?
    public let memberUID: String?

    public init(
        fqdn: String,
        nodePubKeyHex: String,
        expectedSAS: String,
        ownerOverride: Bool? = nil,
        memberUID: String? = nil
    ) {
        self.fqdn = fqdn
        self.nodePubKeyHex = nodePubKeyHex
        self.expectedSAS = expectedSAS
        self.ownerOverride = ownerOverride
        let trimmedUID = memberUID?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.memberUID = (trimmedUID?.isEmpty == false) ? trimmedUID : nil
    }

    enum CodingKeys: String, CodingKey {
        case fqdn
        case nodePubKeyHex = "node_pubkey_hex"
        case expectedSAS = "expected_sas"
        case ownerOverride = "owner_override"
        case memberUID = "member_uid"
    }
}

public struct PenLockApproveSiteResponse: Codable, Equatable, Sendable {
    public let penZone: String
    public let fqdn: String
    public let nodePubKeyHex: String
    public let memberID: String
    public let siteSeq: UInt64
    public let ownerOverride: Bool
    public let delegated: Bool
    public let verifiedSAS: String
    public let tkaHead: String

    public init(
        penZone: String,
        fqdn: String,
        nodePubKeyHex: String,
        memberID: String,
        siteSeq: UInt64,
        ownerOverride: Bool,
        delegated: Bool,
        verifiedSAS: String,
        tkaHead: String
    ) {
        self.penZone = penZone
        self.fqdn = fqdn
        self.nodePubKeyHex = nodePubKeyHex
        self.memberID = memberID
        self.siteSeq = siteSeq
        self.ownerOverride = ownerOverride
        self.delegated = delegated
        self.verifiedSAS = verifiedSAS
        self.tkaHead = tkaHead
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case fqdn
        case nodePubKeyHex = "node_pubkey_hex"
        case memberID = "member_id"
        case siteSeq = "site_seq"
        case ownerOverride = "owner_override"
        case delegated
        case verifiedSAS = "verified_sas"
        case tkaHead = "tka_head"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
        nodePubKeyHex = try c.decodeIfPresent(String.self, forKey: .nodePubKeyHex) ?? ""
        memberID = try c.decodeIfPresent(String.self, forKey: .memberID) ?? ""
        siteSeq = try c.decodeIfPresent(UInt64.self, forKey: .siteSeq) ?? 0
        ownerOverride = try c.decodeIfPresent(Bool.self, forKey: .ownerOverride) ?? false
        delegated = try c.decodeIfPresent(Bool.self, forKey: .delegated) ?? false
        verifiedSAS = try c.decodeIfPresent(String.self, forKey: .verifiedSAS) ?? ""
        tkaHead = try c.decodeIfPresent(String.self, forKey: .tkaHead) ?? ""
    }
}

public struct PenLockConfirmRequest: Codable, Equatable, Sendable {
    public let confirmed: Bool

    public init(confirmed: Bool) {
        self.confirmed = confirmed
    }

    enum CodingKeys: String, CodingKey {
        case confirmed
    }
}

public struct PenLockResetClockWatermarkResponse: Codable, Equatable, Sendable {
    public let penZone: String
    public let clockWatermarkUnix: Int64

    public init(penZone: String, clockWatermarkUnix: Int64) {
        self.penZone = penZone
        self.clockWatermarkUnix = clockWatermarkUnix
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case clockWatermarkUnix = "clock_watermark_unix"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        clockWatermarkUnix = try c.decodeIfPresent(Int64.self, forKey: .clockWatermarkUnix) ?? 0
    }
}

public struct PenLockReviveMember: Codable, Equatable, Identifiable, Sendable {
    public var id: String { memberID }
    public let handle: String
    public let memberID: String
    public let role: String

    public init(handle: String, memberID: String, role: String) {
        self.handle = handle
        self.memberID = memberID
        self.role = role
    }

    enum CodingKeys: String, CodingKey {
        case handle
        case memberID = "member_id"
        case role
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        memberID = try c.decodeIfPresent(String.self, forKey: .memberID) ?? ""
        role = try c.decodeIfPresent(String.self, forKey: .role) ?? ""
    }
}

public struct PenLockReviveDevice: Codable, Equatable, Identifiable, Sendable {
    public var id: String { nodeKey }
    public let handle: String
    public let deviceName: String
    public let kind: String
    public let nodeKey: String
    public let expiredAtUnix: Int64

    public init(
        handle: String,
        deviceName: String,
        kind: String,
        nodeKey: String,
        expiredAtUnix: Int64
    ) {
        self.handle = handle
        self.deviceName = deviceName
        self.kind = kind
        self.nodeKey = nodeKey
        self.expiredAtUnix = expiredAtUnix
    }

    enum CodingKeys: String, CodingKey {
        case handle
        case deviceName = "device_name"
        case kind
        case nodeKey = "node_key"
        case expiredAtUnix = "expired_at_unix"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        nodeKey = try c.decodeIfPresent(String.self, forKey: .nodeKey) ?? ""
        expiredAtUnix = try c.decodeIfPresent(Int64.self, forKey: .expiredAtUnix) ?? 0
    }
}

public struct PenLockReviveSite: Codable, Equatable, Identifiable, Sendable {
    public var id: String { fqdn }
    public let fqdn: String
    public let handle: String
    public let nodeKey: String
    public let expiredAtUnix: Int64

    public init(fqdn: String, handle: String, nodeKey: String, expiredAtUnix: Int64) {
        self.fqdn = fqdn
        self.handle = handle
        self.nodeKey = nodeKey
        self.expiredAtUnix = expiredAtUnix
    }

    enum CodingKeys: String, CodingKey {
        case fqdn
        case handle
        case nodeKey = "node_key"
        case expiredAtUnix = "expired_at_unix"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
        handle = try c.decodeIfPresent(String.self, forKey: .handle) ?? ""
        nodeKey = try c.decodeIfPresent(String.self, forKey: .nodeKey) ?? ""
        expiredAtUnix = try c.decodeIfPresent(Int64.self, forKey: .expiredAtUnix) ?? 0
    }
}

public struct PenLockRevivePlan: Codable, Equatable, Sendable {
    public let penZone: String
    public let members: [PenLockReviveMember]
    public let devices: [PenLockReviveDevice]
    public let sites: [PenLockReviveSite]

    public init(
        penZone: String,
        members: [PenLockReviveMember] = [],
        devices: [PenLockReviveDevice] = [],
        sites: [PenLockReviveSite] = []
    ) {
        self.penZone = penZone
        self.members = members
        self.devices = devices
        self.sites = sites
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case members
        case devices
        case sites
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        members = try c.decodeIfPresent([PenLockReviveMember].self, forKey: .members) ?? []
        devices = try c.decodeIfPresent([PenLockReviveDevice].self, forKey: .devices) ?? []
        sites = try c.decodeIfPresent([PenLockReviveSite].self, forKey: .sites) ?? []
    }
}

public struct PenLockReviveResponse: Codable, Equatable, Sendable {
    public let penZone: String
    public let resignedMembers: Int
    public let resignedDevices: Int
    public let resignedSites: Int
    public let newExpiresAtUnix: Int64
    public let tkaHead: String

    public init(
        penZone: String,
        resignedMembers: Int,
        resignedDevices: Int,
        resignedSites: Int,
        newExpiresAtUnix: Int64,
        tkaHead: String
    ) {
        self.penZone = penZone
        self.resignedMembers = resignedMembers
        self.resignedDevices = resignedDevices
        self.resignedSites = resignedSites
        self.newExpiresAtUnix = newExpiresAtUnix
        self.tkaHead = tkaHead
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case resignedMembers = "resigned_members"
        case resignedDevices = "resigned_devices"
        case resignedSites = "resigned_sites"
        case newExpiresAtUnix = "new_expires_at_unix"
        case tkaHead = "tka_head"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        resignedMembers = try c.decodeIfPresent(Int.self, forKey: .resignedMembers) ?? 0
        resignedDevices = try c.decodeIfPresent(Int.self, forKey: .resignedDevices) ?? 0
        resignedSites = try c.decodeIfPresent(Int.self, forKey: .resignedSites) ?? 0
        newExpiresAtUnix = try c.decodeIfPresent(Int64.self, forKey: .newExpiresAtUnix) ?? 0
        tkaHead = try c.decodeIfPresent(String.self, forKey: .tkaHead) ?? ""
    }
}

public struct PenLockRevEntrySummary: Codable, Equatable, Identifiable, Sendable {
    public var id: String { entryHashHex }
    public let entryHashHex: String
    public let seq: UInt64
    public let issuedAtUnix: Int64
    public let targets: [String]
    public let unseenServer: Bool

    public init(
        entryHashHex: String,
        seq: UInt64,
        issuedAtUnix: Int64,
        targets: [String] = [],
        unseenServer: Bool = false
    ) {
        self.entryHashHex = entryHashHex
        self.seq = seq
        self.issuedAtUnix = issuedAtUnix
        self.targets = targets
        self.unseenServer = unseenServer
    }

    enum CodingKeys: String, CodingKey {
        case entryHashHex = "entry_hash_hex"
        case seq
        case issuedAtUnix = "issued_at_unix"
        case targets
        case unseenServer = "unseen_server"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        entryHashHex = try c.decodeIfPresent(String.self, forKey: .entryHashHex) ?? ""
        seq = try c.decodeIfPresent(UInt64.self, forKey: .seq) ?? 0
        issuedAtUnix = try c.decodeIfPresent(Int64.self, forKey: .issuedAtUnix) ?? 0
        targets = try c.decodeIfPresent([String].self, forKey: .targets) ?? []
        unseenServer = try c.decodeIfPresent(Bool.self, forKey: .unseenServer) ?? false
    }
}

public struct PenLockLookupRemoveKeyRequest: Codable, Equatable, Sendable {
    public let keyID: String

    public init(keyID: String) {
        self.keyID = keyID
    }

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
    }
}

public struct PenLockRemoveKeyPlan: Codable, Equatable, Sendable {
    public let penZone: String
    public let keyID: String
    public let tkaStateIDHex: String
    public let nodePubKeyHex: String
    public let localRevocationsToCarry: Int
    public let unseenServerRevocations: Int
    public let revocationEntries: [PenLockRevEntrySummary]
    public let affectedMemberDelegations: [String]
    public let affectedDeviceAttestations: [String]
    public let affectedSiteAttestations: [String]

    public init(
        penZone: String,
        keyID: String,
        tkaStateIDHex: String,
        nodePubKeyHex: String = "",
        localRevocationsToCarry: Int = 0,
        unseenServerRevocations: Int = 0,
        revocationEntries: [PenLockRevEntrySummary] = [],
        affectedMemberDelegations: [String] = [],
        affectedDeviceAttestations: [String] = [],
        affectedSiteAttestations: [String] = []
    ) {
        self.penZone = penZone
        self.keyID = keyID
        self.tkaStateIDHex = tkaStateIDHex
        self.nodePubKeyHex = nodePubKeyHex
        self.localRevocationsToCarry = localRevocationsToCarry
        self.unseenServerRevocations = unseenServerRevocations
        self.revocationEntries = revocationEntries
        self.affectedMemberDelegations = affectedMemberDelegations
        self.affectedDeviceAttestations = affectedDeviceAttestations
        self.affectedSiteAttestations = affectedSiteAttestations
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case keyID = "key_id"
        case tkaStateIDHex = "tka_state_id_hex"
        case nodePubKeyHex = "node_pubkey_hex"
        case localRevocationsToCarry = "local_revocations_to_carry"
        case unseenServerRevocations = "unseen_server_revocations"
        case revocationEntries = "revocation_entries"
        case affectedMemberDelegations = "affected_member_delegations"
        case affectedDeviceAttestations = "affected_device_attestations"
        case affectedSiteAttestations = "affected_site_attestations"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        keyID = try c.decodeIfPresent(String.self, forKey: .keyID) ?? ""
        tkaStateIDHex = try c.decodeIfPresent(String.self, forKey: .tkaStateIDHex) ?? ""
        nodePubKeyHex = try c.decodeIfPresent(String.self, forKey: .nodePubKeyHex) ?? ""
        localRevocationsToCarry = try c.decodeIfPresent(Int.self, forKey: .localRevocationsToCarry) ?? 0
        unseenServerRevocations = try c.decodeIfPresent(Int.self, forKey: .unseenServerRevocations) ?? 0
        revocationEntries = try c.decodeIfPresent([PenLockRevEntrySummary].self, forKey: .revocationEntries) ?? []
        affectedMemberDelegations = try c.decodeIfPresent([String].self, forKey: .affectedMemberDelegations) ?? []
        affectedDeviceAttestations = try c.decodeIfPresent([String].self, forKey: .affectedDeviceAttestations) ?? []
        affectedSiteAttestations = try c.decodeIfPresent([String].self, forKey: .affectedSiteAttestations) ?? []
    }
}

public struct PenLockRemoveKeyRequest: Codable, Equatable, Sendable {
    public let keyID: String
    public let reason: String // "stolen" or "routine"
    public let confirmed: Bool
    public let carryForwardEntryHashes: [String]?
    public let targetNodePubKeyHex: String?

    public init(
        keyID: String,
        reason: String,
        confirmed: Bool,
        carryForwardEntryHashes: [String]? = nil,
        targetNodePubKeyHex: String? = nil
    ) {
        self.keyID = keyID
        self.reason = reason
        self.confirmed = confirmed
        if let hashes = carryForwardEntryHashes, !hashes.isEmpty {
            self.carryForwardEntryHashes = hashes
        } else {
            self.carryForwardEntryHashes = nil
        }
        let trimmedNode = targetNodePubKeyHex?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.targetNodePubKeyHex = (trimmedNode?.isEmpty == false) ? trimmedNode : nil
    }

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case reason
        case confirmed
        case carryForwardEntryHashes = "carry_forward_entry_hashes"
        case targetNodePubKeyHex = "target_node_pubkey_hex"
    }
}

public struct PenLockRemoveKeyResponse: Codable, Equatable, Sendable {
    public let penZone: String
    public let keyID: String
    public let reason: String
    public let tkaHead: String
    public let carriedForwardCount: Int
    public let resignedDelegations: Int
    public let resignedDevices: Int
    public let resignedSites: Int
    public let revokedDelegations: Int
    public let revokedDevices: Int
    public let revokedSites: Int
    public let directPushAttempted: Int
    public let directPushSucceeded: Int

    public init(
        penZone: String,
        keyID: String,
        reason: String,
        tkaHead: String,
        carriedForwardCount: Int = 0,
        resignedDelegations: Int = 0,
        resignedDevices: Int = 0,
        resignedSites: Int = 0,
        revokedDelegations: Int = 0,
        revokedDevices: Int = 0,
        revokedSites: Int = 0,
        directPushAttempted: Int = 0,
        directPushSucceeded: Int = 0
    ) {
        self.penZone = penZone
        self.keyID = keyID
        self.reason = reason
        self.tkaHead = tkaHead
        self.carriedForwardCount = carriedForwardCount
        self.resignedDelegations = resignedDelegations
        self.resignedDevices = resignedDevices
        self.resignedSites = resignedSites
        self.revokedDelegations = revokedDelegations
        self.revokedDevices = revokedDevices
        self.revokedSites = revokedSites
        self.directPushAttempted = directPushAttempted
        self.directPushSucceeded = directPushSucceeded
    }

    enum CodingKeys: String, CodingKey {
        case penZone = "pen_zone"
        case keyID = "key_id"
        case reason
        case tkaHead = "tka_head"
        case carriedForwardCount = "carried_forward_count"
        case resignedDelegations = "resigned_delegations"
        case resignedDevices = "resigned_devices"
        case resignedSites = "resigned_sites"
        case revokedDelegations = "revoked_delegations"
        case revokedDevices = "revoked_devices"
        case revokedSites = "revoked_sites"
        case directPushAttempted = "direct_push_attempted"
        case directPushSucceeded = "direct_push_succeeded"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        penZone = try c.decodeIfPresent(String.self, forKey: .penZone) ?? ""
        keyID = try c.decodeIfPresent(String.self, forKey: .keyID) ?? ""
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        tkaHead = try c.decodeIfPresent(String.self, forKey: .tkaHead) ?? ""
        carriedForwardCount = try c.decodeIfPresent(Int.self, forKey: .carriedForwardCount) ?? 0
        resignedDelegations = try c.decodeIfPresent(Int.self, forKey: .resignedDelegations) ?? 0
        resignedDevices = try c.decodeIfPresent(Int.self, forKey: .resignedDevices) ?? 0
        resignedSites = try c.decodeIfPresent(Int.self, forKey: .resignedSites) ?? 0
        revokedDelegations = try c.decodeIfPresent(Int.self, forKey: .revokedDelegations) ?? 0
        revokedDevices = try c.decodeIfPresent(Int.self, forKey: .revokedDevices) ?? 0
        revokedSites = try c.decodeIfPresent(Int.self, forKey: .revokedSites) ?? 0
        directPushAttempted = try c.decodeIfPresent(Int.self, forKey: .directPushAttempted) ?? 0
        directPushSucceeded = try c.decodeIfPresent(Int.self, forKey: .directPushSucceeded) ?? 0
    }
}

public enum HogmanError: LocalizedError, Equatable, Sendable {
    case core(String)
    case handleRequired(String)
    case coded(code: String, message: String)
    case invalidResponse
    case keychain(OSStatus)
    case storage(String)

    public var errorCode: String? {
        switch self {
        case .handleRequired:
            return "handle_required"
        case .coded(let code, _):
            return code
        default:
            return nil
        }
    }

    public static func fromEnvelope(code: String?, message: String) -> HogmanError {
        let trimmedCode = code?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmedCode == "handle_required" {
            return .handleRequired(message)
        }
        if !trimmedCode.isEmpty {
            return .coded(code: trimmedCode, message: message)
        }
        return .core(message)
    }

    public var errorDescription: String? {
        switch self {
        case .core(let msg): return msg
        case .handleRequired(let msg): return msg
        case .coded(_, let msg): return msg
        case .invalidResponse: return "Invalid response from Hogman core."
        case .keychain(let status): return "Keychain error (\(status))."
        case .storage(let msg): return msg
        }
    }
}

public enum HogmanValidation {
    public static let splitDNSStubIP = "100.100.100.100"

    /// Strictly accepts exact IPv4 /32 host routes inside RFC 6598 100.64.0.0/10
    /// (rejects public IPs like 8.8.8.8/32, LAN ranges, 0.0.0.0/0, 100.64.0.0/10,
    /// /24, IPv6, and malformed strings).
    public static func parseHost32Route(_ cidr: String) -> String? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasSuffix("/32") else { return nil }
        let ip = String(trimmed.dropLast(3))
        return isInCgnat10064(ip) ? ip : nil
    }

    public static func isInCgnat10064(_ ip: String) -> Bool {
        guard let (a, b, _, _) = parseIPv4Octets(ip) else { return false }
        return a == 100 && (64...127).contains(b)
    }

    private static func parseIPv4Octets(_ ip: String) -> (Int, Int, Int, Int)? {
        let parts = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [Int] = []
        octets.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty,
                  part.allSatisfy(\.isASCII),
                  part.allSatisfy(\.isNumber),
                  !(part.count > 1 && part.first == "0"),
                  let val = Int(part),
                  (0...255).contains(val) else {
                return nil
            }
            octets.append(val)
        }
        return (octets[0], octets[1], octets[2], octets[3])
    }

    public static func isValidZone(_ zone: String) -> Bool {
        let z = zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard (1...253).contains(z.count),
              !z.hasPrefix("."),
              !z.hasSuffix(".") else {
            return false
        }
        let labels = z.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard (1...63).contains(label.count),
                  label.first != "-",
                  label.last != "-" else {
                return false
            }
            for ch in label {
                guard ch.isASCII && (ch.isLowercase || ch.isNumber || ch == "-") else {
                    return false
                }
            }
        }
        return true
    }

    /// Always constructs the canonical `https://home.<zone>` URL from a strictly
    /// validated pen zone, ignoring any untrusted server-supplied portal URL.
    public static func homeURL(forZone zone: String) -> URL? {
        let normalized = zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidZone(normalized) else { return nil }
        return URL(string: "https://home.\(normalized)")
    }

    public static func validateTunnelReconfig(
        _ cfg: TunnelReconfig,
        expectedZone: String? = nil
    ) -> [String]? {
        let zone = cfg.zone.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidZone(zone) else { return nil }
        if let expected = expectedZone?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !expected.isEmpty,
           zone != expected {
            return nil
        }
        guard isInCgnat10064(cfg.selfIpv4),
              cfg.dnsStubIp == splitDNSStubIP,
              (1280...9000).contains(cfg.mtu) else {
            return nil
        }
        var routes: [String] = []
        routes.reserveCapacity(cfg.peerRoutes.count)
        for cidr in cfg.peerRoutes {
            guard let host = parseHost32Route(cidr) else { return nil }
            routes.append(host)
        }
        return routes.isEmpty ? nil : routes
    }

    /// Accepts only Darwin kernel utun interface names ("utun" + 1..6 ASCII digits).
    public static func isValidUtunName(_ name: String) -> Bool {
        guard name.hasPrefix("utun") else { return false }
        let suffix = name.dropFirst(4)
        guard (1...6).contains(suffix.count) else { return false }
        return suffix.allSatisfy { $0.isASCII && $0.isNumber }
    }
}
