import Security
import XCTest
@testable import Hogman

final class HogmanModelsTests: XCTestCase {
    private static func base64URLNoPad(_ bytes: [UInt8]) -> String {
        Data(bytes)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func testParseHost32RouteStrictlyEnforces10064CgnatRange() {
        XCTAssertEqual(HogmanValidation.parseHost32Route("100.64.0.0/32"), "100.64.0.0")
        XCTAssertEqual(HogmanValidation.parseHost32Route("100.64.0.1/32"), "100.64.0.1")
        XCTAssertEqual(HogmanValidation.parseHost32Route("100.100.100.100/32"), "100.100.100.100")
        XCTAssertEqual(HogmanValidation.parseHost32Route("100.127.255.255/32"), "100.127.255.255")

        // Public, carrier, LAN, and boundary-adjacent IPs MUST be rejected.
        XCTAssertNil(HogmanValidation.parseHost32Route("8.8.8.8/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("1.1.1.1/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("192.168.1.1/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.63.255.255/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.128.0.0/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.064.0.1/32"))

        // Broad prefixes, non-/32, IPv6, and malformed strings MUST be rejected.
        XCTAssertNil(HogmanValidation.parseHost32Route("0.0.0.0/0"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.64.0.0/10"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.64.0.1/24"))
        XCTAssertNil(HogmanValidation.parseHost32Route("100.64.0.1"))
        XCTAssertNil(HogmanValidation.parseHost32Route("999.0.0.1/32"))
        XCTAssertNil(HogmanValidation.parseHost32Route("fd7a:115c:a1e0::1/128"))
    }

    func testValidateTunnelReconfigRejectsOutOfRangeAndMismatchedZone() {
        let valid = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "100.64.0.12",
            dnsIp: "100.64.0.1",
            dnsStubIp: "100.100.100.100",
            mtu: 1280,
            peerRoutes: ["100.64.0.1/32", "100.100.100.100/32"]
        )
        XCTAssertEqual(
            HogmanValidation.validateTunnelReconfig(valid, expectedZone: "demo.pens.example.com"),
            ["100.64.0.1", "100.100.100.100"]
        )

        // Mismatched zone rejected.
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(valid, expectedZone: "other.pens.example.com"))

        // Even one public /32 route alongside valid pen routes rejects the entire reconfig.
        let hijackedRoute = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "100.64.0.12",
            dnsIp: "100.64.0.1",
            dnsStubIp: "100.100.100.100",
            mtu: 1280,
            peerRoutes: ["100.64.0.1/32", "8.8.8.8/32"]
        )
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(hijackedRoute))

        // Out-of-range selfIpv4 rejected.
        let badSelf = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "192.168.1.10",
            dnsIp: "100.64.0.1",
            dnsStubIp: "100.100.100.100",
            mtu: 1280,
            peerRoutes: ["100.64.0.1/32"]
        )
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(badSelf))

        // Non-canonical dnsStubIp rejected.
        let badStub = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "100.64.0.12",
            dnsIp: "100.64.0.1",
            dnsStubIp: "8.8.8.8",
            mtu: 1280,
            peerRoutes: ["100.64.0.1/32"]
        )
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(badStub))

        let broad = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "100.64.0.12",
            dnsIp: "100.64.0.1",
            dnsStubIp: "100.100.100.100",
            mtu: 1280,
            peerRoutes: ["100.64.0.0/10"]
        )
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(broad))

        let badMtu = TunnelReconfig(
            zone: "demo.pens.example.com",
            selfIpv4: "100.64.0.12",
            dnsIp: "100.64.0.1",
            dnsStubIp: "100.100.100.100",
            mtu: 500,
            peerRoutes: ["100.64.0.1/32"]
        )
        XCTAssertNil(HogmanValidation.validateTunnelReconfig(badMtu))
    }

    func testHomeURLAlwaysBuildsCanonicalHttpsFromValidatedZone() {
        XCTAssertEqual(
            HogmanValidation.homeURL(forZone: "Demo.Pens.Example.Com")?.absoluteString,
            "https://home.demo.pens.example.com"
        )
        XCTAssertNil(HogmanValidation.homeURL(forZone: ""))
        XCTAssertNil(HogmanValidation.homeURL(forZone: "localhost"))
        XCTAssertNil(HogmanValidation.homeURL(forZone: "tel:911"))
        XCTAssertNil(HogmanValidation.homeURL(forZone: "demo.example.com/evil"))
        XCTAssertNil(HogmanValidation.homeURL(forZone: "demo.example.com:8443"))
        XCTAssertNil(HogmanValidation.homeURL(forZone: "demo.example.com@attacker.com"))
    }

    func testIsValidUtunNameRejectsNonUtunNames() {
        XCTAssertTrue(HogmanValidation.isValidUtunName("utun0"))
        XCTAssertTrue(HogmanValidation.isValidUtunName("utun42"))
        XCTAssertFalse(HogmanValidation.isValidUtunName("utun"))
        XCTAssertFalse(HogmanValidation.isValidUtunName("en0"))
        XCTAssertFalse(HogmanValidation.isValidUtunName("utun0a"))
        XCTAssertFalse(HogmanValidation.isValidUtunName("utun1234567"))
    }

    // MARK: - Legacy & Pen Lock DTO Decoding (including omitted Go `omitempty` fields)

    func testParsedLinkDecodesLegacyOmittedAndPenLockFields() throws {
        let legacyJSON = #"{"host":"demo.gate.example.com","kind":"invite","for_share":false}"#
        let legacy = try JSONDecoder().decode(ParsedLink.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(legacy.host, "demo.gate.example.com")
        XCTAssertEqual(legacy.kind, "invite")
        XCTAssertFalse(legacy.forShare)
        XCTAssertFalse(legacy.penLock)
        XCTAssertFalse(legacy.hasSeed)

        let plJSON = #"{"host":"demo.gate.example.com","kind":"penlock_invite","for_share":false,"pen_lock":true,"has_seed":true}"#
        let pl = try JSONDecoder().decode(ParsedLink.self, from: Data(plJSON.utf8))
        XCTAssertEqual(pl.kind, "penlock_invite")
        XCTAssertTrue(pl.penLock)
        XCTAssertTrue(pl.hasSeed)
    }

    func testPenMetaDecodesLegacyOmittedAndPenLockFields() throws {
        let legacyJSON = """
        {
          "zone": "demo.pens.example.com",
          "login_server": "https://demo.gate.example.com",
          "portal": "https://home.demo.pens.example.com",
          "dns_server": "100.64.0.1",
          "hostname": "iphone"
        }
        """
        let legacy = try JSONDecoder().decode(PenMeta.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(legacy.zone, "demo.pens.example.com")
        XCTAssertNil(legacy.handle)
        XCTAssertFalse(legacy.penLock)
        XCTAssertFalse(legacy.penLockIsOwner)
        XCTAssertEqual(legacy.penLockEarliestExpiryUnix, 0)

        let lockedJSON = """
        {
          "zone": "locked.pens.example.com",
          "login_server": "https://locked.gate.example.com",
          "portal": "https://home.locked.pens.example.com",
          "dns_server": "100.64.0.1",
          "hostname": "iphone",
          "handle": "alice",
          "pen_lock": true,
          "pen_lock_is_owner": true,
          "pen_lock_earliest_expiry_unix": 1799999999
        }
        """
        let locked = try JSONDecoder().decode(PenMeta.self, from: Data(lockedJSON.utf8))
        XCTAssertEqual(locked.handle, "alice")
        XCTAssertTrue(locked.penLock)
        XCTAssertTrue(locked.penLockIsOwner)
        XCTAssertEqual(locked.penLockEarliestExpiryUnix, 1799999999)
    }

    func testTunnelStatusDecodesLegacyAndPenLockSummary() throws {
        let legacyJSON = #"{"state":"connected","zone":"demo.pens.example.com"}"#
        let legacy = try JSONDecoder().decode(TunnelStatus.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(legacy.state, "connected")
        XCTAssertNil(legacy.penLock)

        let lockedMinimalJSON = """
        {
          "state": "connected",
          "zone": "demo.pens.example.com",
          "pen_lock": {
            "locked": true
          }
        }
        """
        let lockedMinimal = try JSONDecoder().decode(TunnelStatus.self, from: Data(lockedMinimalJSON.utf8))
        XCTAssertEqual(lockedMinimal.penLock?.locked, true)
        XCTAssertEqual(lockedMinimal.penLock?.state, "")
        XCTAssertEqual(lockedMinimal.penLock?.sasNumeric, "")
        XCTAssertEqual(lockedMinimal.penLock?.sasWords, "")
        XCTAssertEqual(lockedMinimal.penLock?.isOwnerSigner, false)
        XCTAssertEqual(lockedMinimal.penLock?.warnings, [])
        XCTAssertEqual(lockedMinimal.penLock?.reviveRequired, false)
        XCTAssertEqual(lockedMinimal.penLock?.earliestExpiryUnix, 0)

        let pendingJSON = """
        {
          "state": "connected",
          "zone": "demo.pens.example.com",
          "pen_lock": {
            "locked": true,
            "state": "pending_approval",
            "sas_numeric": "482-915",
            "sas_words": "amber cedar fox river",
            "is_owner_signer": false,
            "warnings": ["Pen Lock state has not synced in over 24 hours"],
            "revive_required": true,
            "earliest_expiry_unix": 1780000000
          }
        }
        """
        let pending = try JSONDecoder().decode(TunnelStatus.self, from: Data(pendingJSON.utf8))
        XCTAssertEqual(pending.penLock?.state, "pending_approval")
        XCTAssertEqual(pending.penLock?.sasNumeric, "482-915")
        XCTAssertEqual(pending.penLock?.sasWords, "amber cedar fox river")
        XCTAssertEqual(pending.penLock?.warnings, ["Pen Lock state has not synced in over 24 hours"])
        XCTAssertEqual(pending.penLock?.reviveRequired, true)
        XCTAssertEqual(pending.penLock?.earliestExpiryUnix, 1780000000)
    }

    // MARK: - All 10 Pen Lock RPC Request/Response Codecs

    func testPenLockStatusResponseDecodingMinimalAndFull() throws {
        let minimalJSON = """
        {
          "enabled": false,
          "locked": false,
          "state": "unlocked",
          "pen_zone": "demo.pens.example.com",
          "revlog": {
            "total_entries": 0,
            "revoked_members": 0,
            "revoked_devices": 0,
            "revoked_sites": 0,
            "active_signers": 0
          }
        }
        """
        let minimal = try JSONDecoder().decode(PenLockStatusResponse.self, from: Data(minimalJSON.utf8))
        XCTAssertFalse(minimal.enabled)
        XCTAssertFalse(minimal.locked)
        XCTAssertEqual(minimal.state, "unlocked")
        XCTAssertEqual(minimal.activeKeys, [])
        XCTAssertEqual(minimal.warnings, [])
        XCTAssertFalse(minimal.tampered)

        let fullJSON = """
        {
          "enabled": true,
          "locked": true,
          "state": "locked",
          "pen_zone": "demo.pens.example.com",
          "genesis_aum_hash": "aaaa",
          "tka_head": "bbbb",
          "tka_state_id_hex": "cccc",
          "node_pubkey_hex": "dddd",
          "device_kind": "personal",
          "node_key_signed": true,
          "is_owner_signer": true,
          "sas": "123-456 (alpha bravo charlie delta)",
          "sas_numeric": "123-456",
          "sas_words": "alpha bravo charlie delta",
          "active_keys": [
            {"key_id": "1111", "votes": 1, "this_device": true},
            {"key_id": "2222", "votes": 2, "label": "backup"}
          ],
          "revlog": {
            "total_entries": 3,
            "revoked_members": 1,
            "revoked_devices": 2,
            "revoked_sites": 1,
            "active_signers": 2
          },
          "last_synced_unix": 1750000000,
          "earliest_expiry_unix": 1760000000,
          "clock_watermark_unix": 1750000100,
          "revive_required": false,
          "tampered": false,
          "warnings": ["Pen Lock state reconciling"]
        }
        """
        let full = try JSONDecoder().decode(PenLockStatusResponse.self, from: Data(fullJSON.utf8))
        XCTAssertTrue(full.locked)
        XCTAssertTrue(full.isOwnerSigner)
        XCTAssertEqual(full.activeKeys.count, 2)
        XCTAssertTrue(full.activeKeys[0].thisDevice)
        XCTAssertEqual(full.activeKeys[0].label, "")
        XCTAssertFalse(full.activeKeys[1].thisDevice)
        XCTAssertEqual(full.activeKeys[1].label, "backup")
        XCTAssertEqual(full.revlog.totalEntries, 3)
        XCTAssertEqual(full.revlog.activeSigners, 2)
        XCTAssertEqual(full.warnings, ["Pen Lock state reconciling"])
    }

    func testPenLockApprovalAndSiteCodecs() throws {
        // 1. lookup_approval request & response
        let lookupReqData = try JSONEncoder().encode(PenLockLookupApprovalRequest(target: "alice-phone"))
        let lookupReqObj = try JSONSerialization.jsonObject(with: lookupReqData) as? [String: Any]
        XCTAssertEqual(lookupReqObj?["target"] as? String, "alice-phone")
        XCTAssertEqual(lookupReqObj?.count, 1)

        let pendingDevJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "target": "alice-phone",
          "handle": "alice",
          "device_name": "alice-phone",
          "kind": "personal",
          "node_pubkey_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "node_key_text": "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "tka_state_id_hex": "fedcba9876543210"
        }
        """
        let pendingDev = try JSONDecoder().decode(PenLockPendingDevice.self, from: Data(pendingDevJSON.utf8))
        XCTAssertEqual(pendingDev.memberUID, "")
        XCTAssertFalse(pendingDev.knownMember)
        XCTAssertEqual(pendingDev.sasNumeric, "")

        // 2. approve request (omit empty target) & response
        let approveNoTarget = PenLockApproveRequest(
            target: "   ",
            expectedSAS: "123-456",
            nodePubKeyHex: "abcd",
            memberUID: "01900000-0000-7000-8000-000000000001",
            handle: "alice",
            kind: "personal"
        )
        let approveObj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(approveNoTarget)) as? [String: Any]
        XCTAssertNil(approveObj?["target"])
        XCTAssertEqual(approveObj?["expected_sas"] as? String, "123-456")
        XCTAssertEqual(approveObj?["node_pubkey_hex"] as? String, "abcd")
        XCTAssertEqual(approveObj?["member_uid"] as? String, "01900000-0000-7000-8000-000000000001")
        XCTAssertEqual(approveObj?["handle"] as? String, "alice")
        XCTAssertEqual(approveObj?["kind"] as? String, "personal")

        let approveRespJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "target": "alice-phone",
          "handle": "alice",
          "device_name": "alice-phone",
          "kind": "personal",
          "verified_sas": "123-456 (alpha bravo charlie delta)",
          "tka_head": "deadbeef"
        }
        """
        let approveResp = try JSONDecoder().decode(PenLockApproveResponse.self, from: Data(approveRespJSON.utf8))
        XCTAssertEqual(approveResp.verifiedSAS, "123-456 (alpha bravo charlie delta)")
        XCTAssertEqual(approveResp.tkaHead, "deadbeef")

        // 3. lookup_site_approval request & response
        let siteLookupObj = try JSONSerialization.jsonObject(
            with: JSONEncoder().encode(PenLockLookupSiteApprovalRequest(fqdn: "blog.demo.pens.example.com", target: "srv1"))
        ) as? [String: Any]
        XCTAssertEqual(siteLookupObj?["fqdn"] as? String, "blog.demo.pens.example.com")
        XCTAssertEqual(siteLookupObj?["target"] as? String, "srv1")

        let pendingSiteJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "fqdn": "blog.demo.pens.example.com",
          "target": "srv1",
          "device_name": "srv1",
          "handle": "alice",
          "node_pubkey_hex": "aaaa",
          "node_key_text": "nodekey:aaaa",
          "tka_state_id_hex": "bbbb",
          "next_site_seq": 4,
          "is_owner_signer": true
        }
        """
        let pendingSite = try JSONDecoder().decode(PenLockPendingSite.self, from: Data(pendingSiteJSON.utf8))
        XCTAssertEqual(pendingSite.nextSiteSeq, 4)
        XCTAssertTrue(pendingSite.isOwnerSigner)
        XCTAssertEqual(pendingSite.memberUID, "")

        // 4. approve_site request (omitting optional fields cleanly) & response
        let approveSiteMinimal = PenLockApproveSiteRequest(
            fqdn: "blog.demo.pens.example.com",
            nodePubKeyHex: "aaaa",
            expectedSAS: "654-321",
            ownerOverride: nil,
            memberUID: ""
        )
        let siteReqObj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(approveSiteMinimal)) as? [String: Any]
        XCTAssertEqual(siteReqObj?.count, 3)
        XCTAssertNil(siteReqObj?["owner_override"])
        XCTAssertNil(siteReqObj?["member_uid"])

        let approveSiteRespJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "fqdn": "blog.demo.pens.example.com",
          "node_pubkey_hex": "aaaa",
          "member_id": "01900000-0000-7000-8000-000000000001",
          "site_seq": 4,
          "owner_override": true,
          "delegated": false,
          "verified_sas": "654-321",
          "tka_head": "cafebabe"
        }
        """
        let approveSiteResp = try JSONDecoder().decode(PenLockApproveSiteResponse.self, from: Data(approveSiteRespJSON.utf8))
        XCTAssertEqual(approveSiteResp.siteSeq, 4)
        XCTAssertTrue(approveSiteResp.ownerOverride)
        XCTAssertFalse(approveSiteResp.delegated)
    }

    func testPenLockReviveWatermarkAndRemoveKeyCodecs() throws {
        // plan_revive (empty lists omitted)
        let emptyPlanJSON = #"{"pen_zone":"demo.pens.example.com"}"#
        let emptyPlan = try JSONDecoder().decode(PenLockRevivePlan.self, from: Data(emptyPlanJSON.utf8))
        XCTAssertEqual(emptyPlan.penZone, "demo.pens.example.com")
        XCTAssertTrue(emptyPlan.members.isEmpty)
        XCTAssertTrue(emptyPlan.devices.isEmpty)
        XCTAssertTrue(emptyPlan.sites.isEmpty)

        let fullPlanJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "members": [{"handle":"alice","member_id":"m1","role":"member"}],
          "devices": [{"handle":"alice","device_name":"laptop","kind":"personal","node_key":"nodekey:11","expired_at_unix":1700000000}],
          "sites": [{"fqdn":"app.demo.pens.example.com","handle":"alice","node_key":"nodekey:22","expired_at_unix":1700000000}]
        }
        """
        let fullPlan = try JSONDecoder().decode(PenLockRevivePlan.self, from: Data(fullPlanJSON.utf8))
        XCTAssertEqual(fullPlan.members.count, 1)
        XCTAssertEqual(fullPlan.devices.count, 1)
        XCTAssertEqual(fullPlan.sites.count, 1)

        // revive & reset_clock_watermark confirm request
        let confirmObj = try JSONSerialization.jsonObject(
            with: JSONEncoder().encode(PenLockConfirmRequest(confirmed: true))
        ) as? [String: Any]
        XCTAssertEqual(confirmObj?["confirmed"] as? Bool, true)
        XCTAssertEqual(confirmObj?.count, 1)

        let reviveRespJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "resigned_members": 2,
          "resigned_devices": 3,
          "resigned_sites": 1,
          "new_expires_at_unix": 1800000000,
          "tka_head": "1234"
        }
        """
        let reviveResp = try JSONDecoder().decode(PenLockReviveResponse.self, from: Data(reviveRespJSON.utf8))
        XCTAssertEqual(reviveResp.resignedDevices, 3)
        XCTAssertEqual(reviveResp.newExpiresAtUnix, 1800000000)

        let wmRespJSON = #"{"pen_zone":"demo.pens.example.com","clock_watermark_unix":1755555555}"#
        let wmResp = try JSONDecoder().decode(PenLockResetClockWatermarkResponse.self, from: Data(wmRespJSON.utf8))
        XCTAssertEqual(wmResp.clockWatermarkUnix, 1755555555)

        // lookup_remove_key & remove_key
        let lookupRmObj = try JSONSerialization.jsonObject(
            with: JSONEncoder().encode(PenLockLookupRemoveKeyRequest(keyID: "abcd"))
        ) as? [String: Any]
        XCTAssertEqual(lookupRmObj?["key_id"] as? String, "abcd")

        let rmPlanJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "key_id": "abcd",
          "tka_state_id_hex": "ef01",
          "local_revocations_to_carry": 1,
          "unseen_server_revocations": 2,
          "revocation_entries": [
            {
              "entry_hash_hex": "h1",
              "seq": 1,
              "issued_at_unix": 1750000000,
              "targets": ["revoke node_pubkey 112233"]
            },
            {
              "entry_hash_hex": "h2",
              "seq": 2,
              "issued_at_unix": 1750000100,
              "targets": ["kick member m9 (permanent)"],
              "unseen_server": true
            }
          ],
          "affected_device_attestations": ["alice/laptop"]
        }
        """
        let rmPlan = try JSONDecoder().decode(PenLockRemoveKeyPlan.self, from: Data(rmPlanJSON.utf8))
        XCTAssertEqual(rmPlan.nodePubKeyHex, "")
        XCTAssertEqual(rmPlan.revocationEntries.count, 2)
        XCTAssertFalse(rmPlan.revocationEntries[0].unseenServer)
        XCTAssertTrue(rmPlan.revocationEntries[1].unseenServer)
        XCTAssertEqual(rmPlan.affectedMemberDelegations, [])
        XCTAssertEqual(rmPlan.affectedDeviceAttestations, ["alice/laptop"])

        let stolenSafeReq = PenLockRemoveKeyRequest(
            keyID: "abcd",
            reason: "stolen",
            confirmed: true,
            carryForwardEntryHashes: [],
            targetNodePubKeyHex: "  "
        )
        let stolenObj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(stolenSafeReq)) as? [String: Any]
        XCTAssertEqual(stolenObj?.count, 3)
        XCTAssertNil(stolenObj?["carry_forward_entry_hashes"])
        XCTAssertNil(stolenObj?["target_node_pubkey_hex"])

        let stolenCarryReq = PenLockRemoveKeyRequest(
            keyID: "abcd",
            reason: "stolen",
            confirmed: true,
            carryForwardEntryHashes: ["h1"],
            targetNodePubKeyHex: "0123"
        )
        let stolenCarryObj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(stolenCarryReq)) as? [String: Any]
        XCTAssertEqual(stolenCarryObj?["carry_forward_entry_hashes"] as? [String], ["h1"])
        XCTAssertEqual(stolenCarryObj?["target_node_pubkey_hex"] as? String, "0123")

        let rmRespJSON = """
        {
          "pen_zone": "demo.pens.example.com",
          "key_id": "abcd",
          "reason": "stolen",
          "tka_head": "9999",
          "carried_forward_count": 1,
          "resigned_delegations": 0,
          "resigned_devices": 0,
          "resigned_sites": 0,
          "revoked_delegations": 1,
          "revoked_devices": 2,
          "revoked_sites": 1,
          "direct_push_attempted": 2,
          "direct_push_succeeded": 2
        }
        """
        let rmResp = try JSONDecoder().decode(PenLockRemoveKeyResponse.self, from: Data(rmRespJSON.utf8))
        XCTAssertEqual(rmResp.carriedForwardCount, 1)
        XCTAssertEqual(rmResp.revokedDevices, 2)
        XCTAssertEqual(rmResp.directPushSucceeded, 2)
    }

    // MARK: - Error Code Preservation

    func testHogmanErrorPreservesErrorCodesAcrossEnvelopes() throws {
        let codes = [
            "disallowed_seed_url",
            "sole_owner_signing_key",
            "active_owner_signing_key",
            "sas_mismatch",
            "pen_lock_tampered",
            "tunnel_not_active",
            "pen_lock_violation",
            "pen_lock_not_enabled",
            "not_owner_signer",
            "not_authorized_signer",
            "unverified_member_uid",
            "confirmation_required",
            "invalid_request",
            "unknown_op",
        ]
        for code in codes {
            let envJSON = #"{"ok":false,"error":"failure for \#(code)","error_code":"\#(code)"}"#
            XCTAssertThrowsError(try HogmanCoreBridge.decodeUnitEnvelope(envJSON)) { err in
                guard let herr = err as? HogmanError else {
                    return XCTFail("Expected HogmanError for \(code), got \(err)")
                }
                XCTAssertEqual(herr.errorCode, code)
                XCTAssertEqual(herr.localizedDescription, "failure for \(code)")
            }
        }

        // handle_required preserves .handleRequired case AND errorCode property.
        let handleJSON = #"{"ok":false,"error":"choose a handle to join this pen","error_code":"handle_required"}"#
        XCTAssertThrowsError(try HogmanCoreBridge.decodeEnvelope(handleJSON, as: PenMeta.self)) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            if case .handleRequired(let msg) = herr {
                XCTAssertEqual(msg, "choose a handle to join this pen")
            } else {
                XCTFail("Expected .handleRequired, got \(herr)")
            }
            XCTAssertEqual(herr.errorCode, "handle_required")
        }

        // Uncoded errors map to .core with nil errorCode.
        let plainJSON = #"{"ok":false,"error":"generic failure"}"#
        XCTAssertThrowsError(try HogmanCoreBridge.decodeUnitEnvelope(plainJSON)) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertEqual(herr, .core("generic failure"))
            XCTAssertNil(herr.errorCode)
        }
    }

    // MARK: - Re-enroll Tunnel Stop Matching & Expiry Formatting

    func testShouldStopTunnelBeforeJoinMatchesHostAndFailsSafe() {
        let activePen = PenMeta(
            zone: "demo.pens.example.com",
            loginServer: "https://demo.gate.example.com",
            portal: "https://home.demo.pens.example.com",
            dnsServer: "100.64.0.1",
            hostname: "iphone"
        )
        // Same loginServer host -> must stop tunnel to release .engine.lock.
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "demo.pens.example.com",
                activePen: activePen,
                parsedHost: "demo.gate.example.com"
            )
        )
        // Same zone host -> must stop.
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "demo.pens.example.com",
                activePen: activePen,
                parsedHost: "demo.pens.example.com"
            )
        )
        // Custom-port staging loginServer and :port parsedHost must match cleanly.
        let stagingPen = PenMeta(
            zone: "staging.pens.example.com",
            loginServer: "https://staging.gate.example.com:8443",
            portal: "https://home.staging.pens.example.com",
            dnsServer: "100.64.0.1",
            hostname: "iphone"
        )
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "staging.pens.example.com",
                activePen: stagingPen,
                parsedHost: "staging.gate.example.com:8443"
            )
        )
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "staging.pens.example.com",
                activePen: stagingPen,
                parsedHost: "staging.gate.example.com"
            )
        )
        XCTAssertFalse(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "staging.pens.example.com",
                activePen: stagingPen,
                parsedHost: "other.gate.example.com:8443"
            )
        )
        // Different pen host -> safe to keep active tunnel running.
        XCTAssertFalse(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "demo.pens.example.com",
                activePen: activePen,
                parsedHost: "other.gate.example.com"
            )
        )
        // Missing metadata or unparseable host -> fail safe and stop tunnel.
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "demo.pens.example.com",
                activePen: nil,
                parsedHost: "other.gate.example.com"
            )
        )
        XCTAssertTrue(
            TunnelManager.shouldStopTunnelBeforeJoin(
                activeZone: "demo.pens.example.com",
                activePen: activePen,
                parsedHost: nil
            )
        )
    }

    func testExpiryBadgeFormatting() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        XCTAssertNil(PenLockFormatting.expiryBadge(unix: 0, now: now))
        XCTAssertEqual(PenLockFormatting.expiryBadge(unix: 1_749_999_000, now: now)?.label, "Expired")
        XCTAssertEqual(PenLockFormatting.expiryBadge(unix: 1_750_000_000 + 5 * 86_400, now: now)?.label, "Expires in 5d")
        XCTAssertNil(PenLockFormatting.expiryBadge(unix: 1_750_000_000 + 60 * 86_400, now: now))
    }

    func testFullKeyFormattingNeverTruncatesSecurityIdentifiers() {
        let fullHex = "0123456789abcdef112233445566778899aabbccddeeff00fedcba9876543210"
        XCTAssertEqual(fullHex.count, 64)

        let groupedHex = PenLockFormatting.groupedFullKey(fullHex)
        XCTAssertFalse(groupedHex.contains("…"))
        XCTAssertFalse(groupedHex.contains("..."))
        XCTAssertEqual(groupedHex.replacingOccurrences(of: " ", with: ""), fullHex)
        XCTAssertEqual(groupedHex.split(separator: " ").count, 16)
        XCTAssertTrue(groupedHex.split(separator: " ").allSatisfy { $0.count == 4 })

        let fullNodeKey = "nodekey:\(fullHex)"
        let groupedNodeKey = PenLockFormatting.groupedFullKey(fullNodeKey)
        XCTAssertFalse(groupedNodeKey.contains("…"))
        XCTAssertFalse(groupedNodeKey.contains("..."))
        XCTAssertTrue(groupedNodeKey.hasPrefix("nodekey: "))
        XCTAssertEqual(groupedNodeKey.replacingOccurrences(of: " ", with: ""), fullNodeKey)

        let memberUUID = "01900000-0000-7000-8000-000000000001"
        let displayUUID = PenLockFormatting.groupedFullKey(memberUUID)
        XCTAssertFalse(displayUUID.contains("…"))
        XCTAssertEqual(displayUUID, memberUUID)

        let stolenConfirm = PenLockFormatting.removeKeyConfirmationText(keyID: fullHex, reason: "stolen")
        XCTAssertFalse(stolenConfirm.contains("…"))
        XCTAssertFalse(stolenConfirm.contains("..."))
        XCTAssertTrue(stolenConfirm.contains(groupedHex))
        XCTAssertTrue(stolenConfirm.replacingOccurrences(of: " ", with: "").contains(fullHex))
        XCTAssertTrue(stolenConfirm.contains("(stolen mode)"))

        let routineConfirm = PenLockFormatting.removeKeyConfirmationText(keyID: fullHex, reason: "routine")
        XCTAssertFalse(routineConfirm.contains("…"))
        XCTAssertTrue(routineConfirm.contains(groupedHex))
        XCTAssertTrue(routineConfirm.contains("(routine mode)"))

        let reviveNodeDisplay = PenLockFormatting.reviveTargetDisplayKey(fullNodeKey)
        XCTAssertFalse(reviveNodeDisplay.contains("…"))
        XCTAssertEqual(reviveNodeDisplay.replacingOccurrences(of: " ", with: ""), fullNodeKey)

        let reviveMemberDisplay = PenLockFormatting.reviveTargetDisplayKey(memberUUID)
        XCTAssertFalse(reviveMemberDisplay.contains("…"))
        XCTAssertEqual(reviveMemberDisplay, memberUUID)
    }

    // MARK: - Live HogmanCoreBridge Tests (C-ABI Round-Trips)

    func testCoreBridgeParseLinkLegacyPenLockAndDisallowedZeroEchoLive() throws {
        let parsed = try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#t=exampletoken")
        XCTAssertEqual(parsed.host, "demo.gate.example.com")
        XCTAssertEqual(parsed.kind, "invite")
        XCTAssertFalse(parsed.forShare)
        XCTAssertFalse(parsed.penLock)
        XCTAssertFalse(parsed.hasSeed)

        let shortInvite = try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#i=2345-6789-abcd")
        XCTAssertEqual(shortInvite.kind, "invite")

        let shortDevice = try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#d=2345-6789-abcd")
        XCTAssertEqual(shortDevice.kind, "device")

        let penCode = try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#c=2345-6789-abcd")
        XCTAssertEqual(penCode.kind, "pen_code")

        let bareCode = try HogmanCoreBridge.parseLink("demo.gate.example.com/2345-6789-abcd")
        XCTAssertEqual(bareCode.host, "demo.gate.example.com")
        XCTAssertEqual(bareCode.kind, "code")

        // Valid synthetic Pen Lock group token (32-byte genesis hash) & invite token (32-byte genesis + 32-byte seed).
        let genesis = [UInt8](repeating: 0xB1, count: 32)
        let seed = [UInt8](repeating: 0x42, count: 32)
        let groupPayload = Self.base64URLNoPad(genesis)
        let invitePayload = Self.base64URLNoPad(genesis + seed)
        let groupToken = "demo.gate.example.com/2345-6789-abcd.\(groupPayload)"
        let inviteToken = "demo.gate.example.com/2345-6789-abcd.\(invitePayload)"

        let parsedGroup = try HogmanCoreBridge.parseLink(groupToken)
        XCTAssertEqual(parsedGroup.host, "demo.gate.example.com")
        XCTAssertEqual(parsedGroup.kind, "penlock_group")
        XCTAssertTrue(parsedGroup.penLock)
        XCTAssertFalse(parsedGroup.hasSeed)

        let parsedInvite = try HogmanCoreBridge.parseLink(inviteToken)
        XCTAssertEqual(parsedInvite.host, "demo.gate.example.com")
        XCTAssertEqual(parsedInvite.kind, "penlock_invite")
        XCTAssertTrue(parsedInvite.penLock)
        XCTAssertTrue(parsedInvite.hasSeed)

        // Server links must be rejected on mobile.
        XCTAssertThrowsError(try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#k=key&for=share"))
        XCTAssertThrowsError(try HogmanCoreBridge.parseLink("https://demo.gate.example.com/join#s=2345-6789-abcd"))

        // Disallowed hogman:// and seed-bearing https:// URLs MUST fail with
        // error_code == "disallowed_seed_url" and ZERO secret echo.
        let sentinel = "SECRET_SENTINEL_NEVER_ECHO_998877"
        let disallowedInputs = [
            "hogman://join#t=\(sentinel)",
            "hogman://join#m=\(sentinel)",
            "https://demo.gate.example.com/join#m=\(sentinel)",
            "https://demo.gate.example.com/join#member_seed=\(sentinel)",
            "https://demo.gate.example.com/join?member_seed=\(sentinel)",
            "https://demo.gate.example.com/join#\(inviteToken)",
        ]
        for input in disallowedInputs {
            XCTAssertThrowsError(try HogmanCoreBridge.parseLink(input)) { err in
                guard let herr = err as? HogmanError else {
                    return XCTFail("Expected HogmanError for \(input), got \(err)")
                }
                XCTAssertEqual(herr.errorCode, "disallowed_seed_url", "Unexpected error code for \(input)")
                let msg = herr.localizedDescription
                XCTAssertFalse(msg.contains(sentinel), "Error message echoed secret sentinel: \(msg)")
                XCTAssertFalse(msg.contains(invitePayload), "Error message echoed invite seed payload: \(msg)")
            }
        }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("hogman-ios-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let pens = try HogmanCoreBridge.listPens(dataDir: tmpDir.path)
        XCTAssertTrue(pens.isEmpty)
        XCTAssertFalse(HogmanCoreBridge.isDebugCoreBuild())
    }

    func testCoreBridgePenLockCallLiveRoundTrips() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("hogman-ios-pl-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let testKey = [UInt8](repeating: 0x5A, count: 32)
        func callLive<Res: Decodable>(
            zone: String = "demo.pens.example.com",
            op: String,
            reqJSON: String = "{}",
            as type: Res.Type
        ) throws -> Res {
            let raw = testKey.withUnsafeBufferPointer { buf in
                HogmanCoreBridge.penLockCallRawJSON(
                    dataDir: tmpDir.path,
                    stateKey: buf.baseAddress!,
                    stateKeyLen: buf.count,
                    zone: zone,
                    op: op,
                    reqJSON: reqJSON
                )
            }
            return try HogmanCoreBridge.decodeEnvelope(raw, as: type)
        }

        // 1. Unknown op returns error_code == "unknown_op".
        XCTAssertThrowsError(
            try callLive(op: "does_not_exist", as: PenLockStatusResponse.self)
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertEqual(herr.errorCode, "unknown_op")
        }

        // 2. Unenrolled pen on status fails cleanly.
        XCTAssertThrowsError(
            try callLive(op: "status", as: PenLockStatusResponse.self)
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertTrue(
                herr.localizedDescription.contains("not enrolled"),
                "Unexpected error: \(herr.localizedDescription)"
            )
        }

        // 3. Unknown JSON field is rejected by DisallowUnknownFields with "invalid_request".
        XCTAssertThrowsError(
            try callLive(
                op: "status",
                reqJSON: #"{"unexpected":true}"#,
                as: PenLockStatusResponse.self
            )
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertEqual(herr.errorCode, "invalid_request")
        }

        // 4. reset_clock_watermark with confirmed: false returns "confirmation_required".
        let unconfirmedJSON = try String(
            decoding: JSONEncoder().encode(PenLockConfirmRequest(confirmed: false)),
            as: UTF8.self
        )
        XCTAssertThrowsError(
            try callLive(
                op: "reset_clock_watermark",
                reqJSON: unconfirmedJSON,
                as: PenLockResetClockWatermarkResponse.self
            )
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertEqual(herr.errorCode, "confirmation_required")
        }

        // 5. Online-only op without active tunnel returns "tunnel_not_active".
        let lookupJSON = try String(
            decoding: JSONEncoder().encode(PenLockLookupApprovalRequest(target: "alice-phone")),
            as: UTF8.self
        )
        XCTAssertThrowsError(
            try callLive(
                op: "lookup_approval",
                reqJSON: lookupJSON,
                as: PenLockPendingDevice.self
            )
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            XCTAssertEqual(herr.errorCode, "tunnel_not_active")
        }

        // 6. Invalid state key length rejected at C-ABI boundary.
        let invalidLenKey = [UInt8](repeating: 0x01, count: 16)
        let shortRaw = invalidLenKey.withUnsafeBufferPointer { buf in
            HogmanCoreBridge.penLockCallRawJSON(
                dataDir: tmpDir.path,
                stateKey: buf.baseAddress!,
                stateKeyLen: buf.count,
                zone: "demo.pens.example.com",
                op: "status",
                reqJSON: "{}"
            )
        }
        XCTAssertThrowsError(
            try HogmanCoreBridge.decodeEnvelope(shortRaw, as: PenLockStatusResponse.self)
        ) { err in
            XCTAssertTrue(err.localizedDescription.contains("32 bytes"))
        }

        // 7. Public Keychain-backed wrapper either completes with "unknown_op" (signed)
        //    or reports errSecMissingEntitlement (-34018) on unsigned simulator runs.
        XCTAssertThrowsError(
            try HogmanCoreBridge.penLockCall(
                dataDir: tmpDir.path,
                zone: "demo.pens.example.com",
                op: "does_not_exist",
                as: PenLockStatusResponse.self
            )
        ) { err in
            guard let herr = err as? HogmanError else {
                return XCTFail("Expected HogmanError, got \(err)")
            }
            let okSigned = herr.errorCode == "unknown_op"
            let okUnsignedSim = herr == .keychain(errSecMissingEntitlement)
            XCTAssertTrue(okSigned || okUnsignedSim, "Unexpected error from Keychain-backed penLockCall: \(herr)")
        }
    }
}
