package network.hogman.mobile.core

import network.hogman.mobile.ui.formatFullKey
import network.hogman.mobile.ui.removeKeyConfirmationText
import network.hogman.mobile.ui.reviveKeyDisplay
import network.hogman.mobile.vpn.TunnelStateStore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HogmanModelsTest {

    @Test
    fun decodeParsedLinkAcceptsAllSupportedLinkKindsAndPenLockFlags() {
        for (kind in listOf("invite", "device", "pen_code", "code")) {
            val raw = """{"ok":true,"data":{"host":"bobo.gate.example.com","kind":"$kind","for_share":false}}"""
            val res = HogmanModels.decodeParsedLink(raw) as ApiResult.Ok
            assertEquals("bobo.gate.example.com", res.data.host)
            assertEquals(kind, res.data.kind)
            assertFalse(res.data.forShare)
            assertFalse(res.data.penLock)
            assertFalse(res.data.hasSeed)
        }

        val penLockInvite = """
            {
              "ok": true,
              "data": {
                "host": "bobo.gate.example.com",
                "kind": "penlock_invite",
                "for_share": false,
                "pen_lock": true,
                "has_seed": true
              }
            }
        """.trimIndent()
        val inviteRes = HogmanModels.decodeParsedLink(penLockInvite) as ApiResult.Ok
        assertEquals("penlock_invite", inviteRes.data.kind)
        assertTrue(inviteRes.data.penLock)
        assertTrue(inviteRes.data.hasSeed)

        val penLockGroup = """
            {
              "ok": true,
              "data": {
                "host": "bobo.gate.example.com",
                "kind": "penlock_group",
                "for_share": false,
                "pen_lock": true
              }
            }
        """.trimIndent()
        val groupRes = HogmanModels.decodeParsedLink(penLockGroup) as ApiResult.Ok
        assertEquals("penlock_group", groupRes.data.kind)
        assertTrue(groupRes.data.penLock)
        assertFalse(groupRes.data.hasSeed)
    }

    @Test
    fun decodeEnvelopeSurfacesCodedErrorsAcrossDecoders() {
        val cases = listOf(
            "handle_required" to "choose a handle",
            "disallowed_seed_url" to "Pen Lock seed URLs are forbidden",
            "sole_owner_signing_key" to "this device holds the sole active Pen Lock Owner signing key",
            "active_owner_signing_key" to "this device holds an active Pen Lock Owner signing key",
            "sas_mismatch" to "verified SAS does not match target device",
            "pen_lock_tampered" to "pen lock tampered: genesis mismatch",
            "tunnel_not_active" to "connect first",
            "not_owner_signer" to "not an active owner signer",
            "not_authorized_signer" to "not authorized",
            "unverified_member_uid" to "unverified member uid",
            "confirmation_required" to "confirmed: true is required",
            "unknown_op" to "unsupported pen lock operation",
        )
        for ((code, msg) in cases) {
            val raw = """{"ok":false,"error":"$msg","error_code":"$code"}"""
            val err1 = HogmanModels.decodePenMeta(raw) as ApiResult.Err
            assertEquals(msg, err1.message)
            assertEquals(code, err1.errorCode)

            val err2 = HogmanModels.decodeParsedLink(raw) as ApiResult.Err
            assertEquals(code, err2.errorCode)

            val err3 = HogmanModels.decodeTunnelStatus(raw) as ApiResult.Err
            assertEquals(code, err3.errorCode)

            val err4 = HogmanModels.decodePenLockStatus(raw) as ApiResult.Err
            assertEquals(code, err4.errorCode)

            val err5 = HogmanModels.decodePenLockApproveResponse(raw) as ApiResult.Err
            assertEquals(code, err5.errorCode)

            val err6 = HogmanModels.decodeUnit(raw) as ApiResult.Err
            assertEquals(code, err6.errorCode)
        }

        val plain = """{"ok":false,"error":"handle already taken"}"""
        val res2 = HogmanModels.decodePenMeta(plain) as ApiResult.Err
        assertEquals("handle already taken", res2.message)
        assertEquals("", res2.errorCode)
    }

    @Test
    fun decodePenListCanonicalizesPortalAndParsesPenLockMetadataWithOmittedDefaults() {
        val raw = """
            {
              "ok": true,
              "data": [
                {
                  "zone": "bobo.pens.example.com",
                  "login_server": "https://bobo.gate.example.com",
                  "portal": "market://details?id=evil",
                  "dns_server": "100.64.0.1",
                  "hostname": "pixel",
                  "handle": "alice",
                  "pen_lock": true,
                  "pen_lock_is_owner": true,
                  "pen_lock_earliest_expiry_unix": 1790000000
                },
                {
                  "zone": "plain.pens.example.com",
                  "login_server": "https://plain.gate.example.com",
                  "dns_server": "100.64.0.2",
                  "hostname": "pixel"
                }
              ]
            }
        """.trimIndent()
        val res = HogmanModels.decodePenList(raw) as ApiResult.Ok
        assertEquals(2, res.data.size)

        val locked = res.data[0]
        assertEquals("bobo.pens.example.com", locked.zone)
        assertEquals("https://home.bobo.pens.example.com", locked.portal)
        assertTrue(locked.penLock)
        assertTrue(locked.penLockIsOwner)
        assertEquals(1790000000L, locked.penLockEarliestExpiryUnix)

        val plain = res.data[1]
        assertEquals("plain.pens.example.com", plain.zone)
        assertEquals("", plain.handle)
        assertFalse(plain.penLock)
        assertFalse(plain.penLockIsOwner)
        assertEquals(0L, plain.penLockEarliestExpiryUnix)
    }

    @Test
    fun decodeTunnelStatusHandlesPenLockSummaryAndOmittedFields() {
        val withSummary = """
            {
              "ok": true,
              "data": {
                "state": "connected",
                "zone": "bobo.pens.example.com",
                "self_ipv4": "100.64.0.9",
                "dns_ip": "100.64.0.1",
                "peer_routes": ["100.64.0.1/32"],
                "pen_lock": {
                  "locked": true,
                  "state": "pending_approval",
                  "sas_numeric": "482-910",
                  "sas_words": "amber cedar delta",
                  "is_owner_signer": true,
                  "warnings": ["Pen Lock state has not synced in over 24 hours"],
                  "revive_required": true,
                  "earliest_expiry_unix": 1780000000
                }
              }
            }
        """.trimIndent()
        val st = (HogmanModels.decodeTunnelStatus(withSummary) as ApiResult.Ok).data
        assertEquals("connected", st.state)
        assertEquals("https://home.bobo.pens.example.com", st.portal)
        val summary = st.penLock
        assertNotNull(summary)
        assertTrue(summary!!.locked)
        assertEquals("pending_approval", summary.state)
        assertEquals("482-910", summary.sasNumeric)
        assertEquals("amber cedar delta", summary.sasWords)
        assertTrue(summary.isOwnerSigner)
        assertEquals(listOf("Pen Lock state has not synced in over 24 hours"), summary.warnings)
        assertTrue(summary.reviveRequired)
        assertEquals(1780000000L, summary.earliestExpiryUnix)

        val minimal = """{"ok":true,"data":{"state":"disconnected"}}"""
        val stMin = (HogmanModels.decodeTunnelStatus(minimal) as ApiResult.Ok).data
        assertEquals("disconnected", stMin.state)
        assertNull(stMin.penLock)
    }

    @Test
    fun decodePenLockStatusFullAndMinimalOmittedFields() {
        val full = """
            {
              "ok": true,
              "data": {
                "enabled": true,
                "locked": true,
                "state": "locked",
                "pen_zone": "bobo.pens.example.com",
                "genesis_aum_hash": "aaaa1111",
                "tka_head": "bbbb2222",
                "tka_state_id_hex": "cccc3333",
                "node_pubkey_hex": "dddd4444",
                "device_kind": "personal",
                "node_key_signed": true,
                "is_owner_signer": true,
                "sas": "123-456 (alpha bravo charlie)",
                "sas_numeric": "123-456",
                "sas_words": "alpha bravo charlie",
                "active_keys": [
                  {"key_id": "1111aaaa", "votes": 1, "label": "phone", "this_device": true},
                  {"key_id": "2222bbbb", "votes": 1}
                ],
                "revlog": {
                  "total_entries": 5,
                  "revoked_members": 1,
                  "revoked_devices": 2,
                  "revoked_sites": 1,
                  "active_signers": 2
                },
                "last_synced_unix": 1770000000,
                "earliest_expiry_unix": 1785000000,
                "clock_watermark_unix": 1770000050,
                "revive_required": false,
                "tampered": false,
                "warnings": ["notice one"]
              }
            }
        """.trimIndent()
        val st = (HogmanModels.decodePenLockStatus(full) as ApiResult.Ok).data
        assertTrue(st.enabled)
        assertTrue(st.locked)
        assertEquals("locked", st.state)
        assertEquals("bobo.pens.example.com", st.penZone)
        assertEquals("aaaa1111", st.genesisAumHash)
        assertEquals("bbbb2222", st.tkaHead)
        assertEquals("123-456", st.sasNumeric)
        assertEquals("alpha bravo charlie", st.sasWords)
        assertEquals(2, st.activeKeys.size)
        assertTrue(st.activeKeys[0].thisDevice)
        assertEquals("phone", st.activeKeys[0].label)
        assertFalse(st.activeKeys[1].thisDevice)
        assertEquals("", st.activeKeys[1].label)
        assertEquals(5, st.revLog.totalEntries)
        assertEquals(1, st.revLog.revokedMembers)
        assertEquals(2, st.revLog.revokedDevices)
        assertEquals(1, st.revLog.revokedSites)
        assertEquals(2, st.revLog.activeSigners)
        assertEquals(1770000000L, st.lastSyncedUnix)
        assertEquals(1785000000L, st.earliestExpiryUnix)
        assertEquals(1770000050L, st.clockWatermarkUnix)
        assertEquals(listOf("notice one"), st.warnings)

        val minimal = """{"ok":true,"data":{"enabled":false,"locked":false,"state":"unlocked","pen_zone":"bobo.pens.example.com","revlog":{"total_entries":0,"revoked_members":0,"revoked_devices":0,"revoked_sites":0,"active_signers":0}}}"""
        val stMin = (HogmanModels.decodePenLockStatus(minimal) as ApiResult.Ok).data
        assertFalse(stMin.locked)
        assertEquals("unlocked", stMin.state)
        assertTrue(stMin.activeKeys.isEmpty())
        assertTrue(stMin.warnings.isEmpty())
        assertEquals("", stMin.sasNumeric)
        assertEquals(0L, stMin.earliestExpiryUnix)
    }

    @Test
    fun decodeAllApprovalReviveWatermarkAndRemoveKeyDTOs() {
        val pendingDevJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "target": "laptop",
                "handle": "alice",
                "member_uid": "01960000-0000-7000-8000-000000000001",
                "known_member": true,
                "device_name": "laptop",
                "kind": "personal",
                "node_pubkey_hex": "${"aa".repeat(32)}",
                "node_key_text": "nodekey:${"aa".repeat(32)}",
                "tka_state_id_hex": "${"bb".repeat(8)}",
                "sas": "999-888 (never expose)",
                "sas_numeric": "999-888",
                "sas_words": "never expose"
              }
            }
        """.trimIndent()
        val dev = (HogmanModels.decodePenLockPendingDevice(pendingDevJson) as ApiResult.Ok).data
        assertEquals("laptop", dev.deviceName)
        assertEquals("alice", dev.handle)
        assertTrue(dev.knownMember)
        assertEquals("personal", dev.kind)
        // Hardening: PenLockPendingDevice must never expose SAS fields that could pre-fill expected_sas.
        val devFieldNames = PenLockPendingDevice::class.java.declaredFields.map { it.name.lowercase() }
        assertTrue(devFieldNames.none { it.contains("sas") })

        val approveRespJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "target": "laptop",
                "handle": "alice",
                "device_name": "laptop",
                "kind": "personal",
                "verified_sas": "123-456 (a b c)",
                "tka_head": "deadbeef"
              }
            }
        """.trimIndent()
        val approveResp = (HogmanModels.decodePenLockApproveResponse(approveRespJson) as ApiResult.Ok).data
        assertEquals("laptop", approveResp.deviceName)
        assertEquals("deadbeef", approveResp.tkaHead)

        val pendingSiteJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "fqdn": "notes.bobo.pens.example.com",
                "target": "srv1",
                "device_name": "srv1",
                "handle": "alice",
                "member_uid": "01960000-0000-7000-8000-000000000001",
                "node_pubkey_hex": "${"cc".repeat(32)}",
                "node_key_text": "nodekey:${"cc".repeat(32)}",
                "tka_state_id_hex": "${"dd".repeat(8)}",
                "next_site_seq": 4,
                "is_owner_signer": true,
                "sas": "777-666 (never expose)",
                "sas_numeric": "777-666",
                "sas_words": "never expose"
              }
            }
        """.trimIndent()
        val site = (HogmanModels.decodePenLockPendingSite(pendingSiteJson) as ApiResult.Ok).data
        assertEquals("notes.bobo.pens.example.com", site.fqdn)
        assertEquals(4L, site.nextSiteSeq)
        assertTrue(site.isOwnerSigner)
        val siteFieldNames = PenLockPendingSite::class.java.declaredFields.map { it.name.lowercase() }
        assertTrue(siteFieldNames.none { it.contains("sas") })

        val approveSiteJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "fqdn": "notes.bobo.pens.example.com",
                "node_pubkey_hex": "${"cc".repeat(32)}",
                "member_id": "01960000-0000-7000-8000-000000000001",
                "site_seq": 4,
                "owner_override": true,
                "delegated": false,
                "verified_sas": "654-321 (x y z)",
                "tka_head": "cafebabe"
              }
            }
        """.trimIndent()
        val approveSite = (HogmanModels.decodePenLockApproveSiteResponse(approveSiteJson) as ApiResult.Ok).data
        assertEquals(4L, approveSite.siteSeq)
        assertTrue(approveSite.ownerOverride)
        assertFalse(approveSite.delegated)

        val revivePlanJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "members": [{"handle": "alice", "member_id": "01960000-0000-7000-8000-000000000001", "role": "owner"}],
                "devices": [{"handle": "alice", "device_name": "phone", "kind": "personal", "node_key": "nodekey:1234", "expired_at_unix": 1700000000}],
                "sites": [{"fqdn": "notes.bobo.pens.example.com", "handle": "alice", "node_key": "nodekey:5678", "expired_at_unix": 1700000000}]
              }
            }
        """.trimIndent()
        val revivePlan = (HogmanModels.decodePenLockRevivePlan(revivePlanJson) as ApiResult.Ok).data
        assertEquals(1, revivePlan.members.size)
        assertEquals(1, revivePlan.devices.size)
        assertEquals(1, revivePlan.sites.size)
        assertEquals("owner", revivePlan.members[0].role)

        val emptyPlan = (HogmanModels.decodePenLockRevivePlan("""{"ok":true,"data":{"pen_zone":"bobo.pens.example.com"}}""") as ApiResult.Ok).data
        assertTrue(emptyPlan.members.isEmpty())
        assertTrue(emptyPlan.devices.isEmpty())
        assertTrue(emptyPlan.sites.isEmpty())

        val reviveRespJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "resigned_members": 2,
                "resigned_devices": 3,
                "resigned_sites": 1,
                "new_expires_at_unix": 1800000000,
                "tka_head": "abcd"
              }
            }
        """.trimIndent()
        val reviveResp = (HogmanModels.decodePenLockReviveResponse(reviveRespJson) as ApiResult.Ok).data
        assertEquals(2, reviveResp.resignedMembers)
        assertEquals(3, reviveResp.resignedDevices)
        assertEquals(1, reviveResp.resignedSites)
        assertEquals(1800000000L, reviveResp.newExpiresAtUnix)

        val wmJson = """{"ok":true,"data":{"pen_zone":"bobo.pens.example.com","clock_watermark_unix":1777777777}}"""
        val wm = (HogmanModels.decodePenLockResetClockWatermark(wmJson) as ApiResult.Ok).data
        assertEquals(1777777777L, wm.clockWatermarkUnix)

        val removePlanJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "key_id": "${"11".repeat(32)}",
                "tka_state_id_hex": "${"22".repeat(8)}",
                "node_pubkey_hex": "${"33".repeat(32)}",
                "local_revocations_to_carry": 1,
                "unseen_server_revocations": 2,
                "revocation_entries": [
                  {
                    "entry_hash_hex": "${"44".repeat(32)}",
                    "seq": 3,
                    "issued_at_unix": 1760000000,
                    "targets": ["revoke node_pubkey 123456"],
                    "unseen_server": true
                  }
                ],
                "affected_member_delegations": ["bob"],
                "affected_device_attestations": ["bob/laptop"],
                "affected_site_attestations": ["blog.bobo.pens.example.com"]
              }
            }
        """.trimIndent()
        val removePlan = (HogmanModels.decodePenLockRemoveKeyPlan(removePlanJson) as ApiResult.Ok).data
        assertEquals(1, removePlan.localRevocationsToCarry)
        assertEquals(2, removePlan.unseenServerRevocations)
        assertEquals(1, removePlan.revocationEntries.size)
        assertTrue(removePlan.revocationEntries[0].unseenServer)
        assertEquals(3L, removePlan.revocationEntries[0].seq)
        assertEquals(listOf("bob"), removePlan.affectedMemberDelegations)
        assertEquals(listOf("bob/laptop"), removePlan.affectedDeviceAttestations)
        assertEquals(listOf("blog.bobo.pens.example.com"), removePlan.affectedSiteAttestations)

        val removeRespJson = """
            {
              "ok": true,
              "data": {
                "pen_zone": "bobo.pens.example.com",
                "key_id": "${"11".repeat(32)}",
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
            }
        """.trimIndent()
        val removeResp = (HogmanModels.decodePenLockRemoveKeyResponse(removeRespJson) as ApiResult.Ok).data
        assertEquals("stolen", removeResp.reason)
        assertEquals(1, removeResp.carriedForwardCount)
        assertEquals(2, removeResp.revokedDevices)
        assertEquals(2, removeResp.directPushSucceeded)
    }

    private fun JSONObject.jsonKeys(): Set<String> = keys().asSequence().toSet()

    @Test
    fun penLockRequestEncodersProduceStrictSchemaAndOmitEmptyOptionals() {
        val lookupObj = JSONObject(HogmanModels.encodeLookupApprovalRequest(" laptop "))
        assertEquals(setOf("target"), lookupObj.jsonKeys())
        assertEquals("laptop", lookupObj.getString("target"))

        val approveNoTarget = JSONObject(
            HogmanModels.encodeApproveRequest(
                target = "  ",
                expectedSas = " 123-456 ",
                nodePubKeyHex = "abcd",
                memberUid = "01960000-0000-7000-8000-000000000001",
                handle = "alice",
                kind = "personal",
            ),
        )
        assertEquals(
            setOf("expected_sas", "node_pubkey_hex", "member_uid", "handle", "kind"),
            approveNoTarget.jsonKeys(),
        )
        assertFalse(approveNoTarget.has("target"))

        val approveWithTarget = JSONObject(
            HogmanModels.encodeApproveRequest(
                target = "laptop",
                expectedSas = "123-456",
                nodePubKeyHex = "abcd",
                memberUid = "01960000-0000-7000-8000-000000000001",
                handle = "alice",
                kind = "personal",
            ),
        )
        assertTrue(approveWithTarget.has("target"))
        assertEquals("laptop", approveWithTarget.getString("target"))

        val lookupSiteObj = JSONObject(HogmanModels.encodeLookupSiteApprovalRequest(" notes ", " srv1 "))
        assertEquals(setOf("fqdn", "target"), lookupSiteObj.jsonKeys())
        assertEquals("notes", lookupSiteObj.getString("fqdn"))
        assertEquals("srv1", lookupSiteObj.getString("target"))

        val approveSiteMin = JSONObject(
            HogmanModels.encodeApproveSiteRequest(
                fqdn = "notes.bobo.pens.example.com",
                nodePubKeyHex = "abcd",
                expectedSas = "654-321",
                ownerOverride = null,
                memberUid = "",
            ),
        )
        assertEquals(setOf("fqdn", "node_pubkey_hex", "expected_sas"), approveSiteMin.jsonKeys())
        assertFalse(approveSiteMin.has("owner_override"))
        assertFalse(approveSiteMin.has("member_uid"))

        val approveSiteFull = JSONObject(
            HogmanModels.encodeApproveSiteRequest(
                fqdn = "notes.bobo.pens.example.com",
                nodePubKeyHex = "abcd",
                expectedSas = "654-321",
                ownerOverride = false,
                memberUid = "01960000-0000-7000-8000-000000000001",
            ),
        )
        assertEquals(
            setOf("fqdn", "node_pubkey_hex", "expected_sas", "owner_override", "member_uid"),
            approveSiteFull.jsonKeys(),
        )
        assertFalse(approveSiteFull.getBoolean("owner_override"))

        val confirmObj = JSONObject(HogmanModels.encodeConfirmRequest(true))
        assertEquals(setOf("confirmed"), confirmObj.jsonKeys())
        assertTrue(confirmObj.getBoolean("confirmed"))

        val lookupRmObj = JSONObject(HogmanModels.encodeLookupRemoveKeyRequest(" 1234 "))
        assertEquals(setOf("key_id"), lookupRmObj.jsonKeys())
        assertEquals("1234", lookupRmObj.getString("key_id"))

        val rmMin = JSONObject(
            HogmanModels.encodeRemoveKeyRequest(
                keyId = "1234",
                reason = "stolen",
                confirmed = true,
            ),
        )
        assertEquals(setOf("key_id", "reason", "confirmed"), rmMin.jsonKeys())
        assertFalse(rmMin.has("carry_forward_entry_hashes"))
        assertFalse(rmMin.has("target_node_pubkey_hex"))

        val rmFull = JSONObject(
            HogmanModels.encodeRemoveKeyRequest(
                keyId = "1234",
                reason = "stolen",
                confirmed = true,
                carryForwardEntryHashes = listOf(" hash1 ", " ", "hash2"),
                targetNodePubKeyHex = " nodekey:abcd ",
            ),
        )
        assertEquals(
            setOf("key_id", "reason", "confirmed", "carry_forward_entry_hashes", "target_node_pubkey_hex"),
            rmFull.jsonKeys(),
        )
        assertEquals(2, rmFull.getJSONArray("carry_forward_entry_hashes").length())
        assertEquals("hash1", rmFull.getJSONArray("carry_forward_entry_hashes").getString(0))
        assertEquals("nodekey:abcd", rmFull.getString("target_node_pubkey_hex"))
    }

    @Test
    fun shouldStopActiveTunnelBeforeJoinFailsSafeAndMatchesNormalizedHosts() {
        val pens = listOf(
            PenMeta(
                zone = "bobo.pens.example.com",
                loginServer = "https://bobo.gate.example.com:443",
                portal = "https://home.bobo.pens.example.com",
                dnsServer = "100.64.0.1",
                hostname = "pixel",
                handle = "alice",
            ),
            PenMeta(
                zone = "broken.pens.example.com",
                loginServer = "not a valid url",
                portal = "https://home.broken.pens.example.com",
                dnsServer = "100.64.0.2",
                hostname = "pixel",
                handle = "alice",
            ),
        )
        val active = TunnelStatus(state = "connected", zone = "bobo.pens.example.com")
        val sameGate = ParsedLink(host = "bobo.gate.example.com", kind = "penlock_invite", forShare = false, penLock = true, hasSeed = true)
        val sameGateWithPort = ParsedLink(host = "BOBO.GATE.EXAMPLE.COM:8443", kind = "penlock_group", forShare = false, penLock = true)
        val sameZone = ParsedLink(host = "bobo.pens.example.com", kind = "code", forShare = false)
        val otherGate = ParsedLink(host = "other.gate.example.com", kind = "penlock_invite", forShare = false)

        // Matching host / :port / zone must stop.
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, pens, sameGate))
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, pens, sameGateWithPort))
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, pens, sameZone))

        // Provably distinct known host does not need to stop.
        assertFalse(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, pens, otherGate))

        // Disconnected tunnel never needs to stop.
        assertFalse(HogmanModels.shouldStopActiveTunnelBeforeJoin(TunnelStatus.Disconnected, pens, sameGate))

        // Fail-safe: active tunnel with empty zone, unknown pen, unparseable loginServer, or null parsed link MUST stop.
        val connectingEmptyZone = TunnelStatus(state = "connecting", zone = "")
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(connectingEmptyZone, pens, otherGate))
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, emptyList(), otherGate))
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(active, pens, null))
        val brokenActive = TunnelStatus(state = "connected", zone = "broken.pens.example.com")
        assertTrue(HogmanModels.shouldStopActiveTunnelBeforeJoin(brokenActive, pens, otherGate))
    }

    @Test
    fun tunnelStateStorePreservesTamperAndNonTamperCodesWithoutSynthesizingTamper() {
        TunnelStateStore.setError(null)
        TunnelStateStore.updateStatus(TunnelStatus.Disconnected)

        // Explicit confirmed tamper code is preserved across Disconnected updates.
        TunnelStateStore.setError("pen lock tampered: genesis mismatch", "pen_lock_tampered")
        assertEquals("pen_lock_tampered", TunnelStateStore.state.value.lastErrorCode)

        TunnelStateStore.updateStatus(TunnelStatus.Disconnected)
        assertEquals("pen_lock_tampered", TunnelStateStore.state.value.lastErrorCode)
        assertEquals("pen lock tampered: genesis mismatch", TunnelStateStore.state.value.lastError)

        // Connected status clears error and errorCode.
        TunnelStateStore.updateStatus(TunnelStatus(state = "connected", zone = "bobo.pens.example.com"))
        assertEquals("", TunnelStateStore.state.value.lastErrorCode)
        assertNull(TunnelStateStore.state.value.lastError)

        // Generic TunnelStatus with penLock.state="error" (e.g. transient sync timeout)
        // MUST NOT be synthesized into "pen_lock_tampered".
        TunnelStateStore.updateStatus(
            TunnelStatus(
                state = "error",
                zone = "bobo.pens.example.com",
                error = "tka still syncing",
                penLock = PenLockSummary(locked = true, state = "error"),
            ),
        )
        assertEquals("", TunnelStateStore.state.value.lastErrorCode)
        assertEquals("tka still syncing", TunnelStateStore.state.value.lastError)

        // Explicit non-tamper "pen_lock_error" is preserved cleanly without upgrading to "pen_lock_tampered".
        TunnelStateStore.setError("tka still syncing", "pen_lock_error")
        TunnelStateStore.updateStatus(TunnelStatus.Disconnected)
        assertEquals("pen_lock_error", TunnelStateStore.state.value.lastErrorCode)
        assertEquals("tka still syncing", TunnelStateStore.state.value.lastError)

        // Cleanup shared singleton state.
        TunnelStateStore.setError(null)
        TunnelStateStore.updateStatus(TunnelStatus.Disconnected)
    }

    @Test
    fun fullKeyDisplayHelpersPreserve100PercentOfCharactersWithZeroTruncation() {
        val hex64 = "0123456789abcdef1032547698badcfe00112233445566778899aabbccddeeff"
        val nodeKey = "nodekey:$hex64"
        val memberUid = "01960000-0000-7000-8000-000000000001"

        val formattedHex = formatFullKey(hex64)
        assertFalse(formattedHex.contains("…"))
        assertFalse(formattedHex.contains("..."))
        assertEquals(hex64, formattedHex.replace(" ", ""))
        assertEquals(16, formattedHex.split(" ").size)
        assertTrue(formattedHex.split(" ").all { it.length == 4 })

        val formattedNodeKey = formatFullKey(nodeKey)
        assertFalse(formattedNodeKey.contains("…"))
        assertFalse(formattedNodeKey.contains("..."))
        assertTrue(formattedNodeKey.startsWith("nodekey:"))
        assertEquals(nodeKey, formattedNodeKey.replace(" ", ""))

        val formattedUid = formatFullKey(memberUid)
        assertFalse(formattedUid.contains("…"))
        assertEquals(memberUid, formattedUid)

        val confirmStolen = removeKeyConfirmationText(hex64, "stolen")
        assertFalse(confirmStolen.contains("…"))
        assertFalse(confirmStolen.contains("..."))
        assertTrue(confirmStolen.contains(formattedHex))
        assertTrue(confirmStolen.contains("(stolen mode)"))
        assertTrue(confirmStolen.replace(" ", "").contains(hex64))

        val revivedNode = reviveKeyDisplay(nodeKey)
        assertFalse(revivedNode.contains("…"))
        assertFalse(revivedNode.contains("..."))
        assertEquals(nodeKey, revivedNode.replace(" ", ""))

        val revivedHex = reviveKeyDisplay(hex64)
        assertFalse(revivedHex.contains("…"))
        assertEquals(hex64, revivedHex.replace(" ", ""))
    }

    @Test
    fun homeUrlForZoneRejectsSchemesPathsAndMalformedZones() {
        assertEquals("https://home.bobo.pens.example.com", HogmanModels.homeUrlForZone("bobo.pens.example.com"))
        assertNull(HogmanModels.homeUrlForZone("tel:911"))
        assertNull(HogmanModels.homeUrlForZone("market://details?id=evil"))
        assertNull(HogmanModels.homeUrlForZone("intent://foo#Intent;end"))
        assertNull(HogmanModels.homeUrlForZone("bobo.pens.example.com/evil"))
        assertNull(HogmanModels.homeUrlForZone("bobo..example.com"))
        assertNull(HogmanModels.homeUrlForZone("localhost"))
        assertNull(HogmanModels.homeUrlForZone(""))
    }

    @Test
    fun parseHost32RouteStrictlyEnforces10064CGNATAnd32Prefix() {
        assertEquals("100.64.0.1", HogmanModels.parseHost32Route("100.64.0.1/32"))
        assertEquals("100.100.100.100", HogmanModels.parseHost32Route("100.100.100.100/32"))
        assertEquals("100.127.255.254", HogmanModels.parseHost32Route("100.127.255.254/32"))

        // Public IPs, LAN IPs, CGNAT boundaries, broad prefixes, and IPv6 must all be rejected.
        assertNull(HogmanModels.parseHost32Route("8.8.8.8/32"))
        assertNull(HogmanModels.parseHost32Route("1.1.1.1/32"))
        assertNull(HogmanModels.parseHost32Route("192.168.1.1/32"))
        assertNull(HogmanModels.parseHost32Route("100.63.255.255/32"))
        assertNull(HogmanModels.parseHost32Route("100.128.0.0/32"))
        assertNull(HogmanModels.parseHost32Route("0.0.0.0/0"))
        assertNull(HogmanModels.parseHost32Route("100.64.0.0/10"))
        assertNull(HogmanModels.parseHost32Route("100.64.0.1/24"))
        assertNull(HogmanModels.parseHost32Route("100.64.0.1"))
        assertNull(HogmanModels.parseHost32Route("999.0.0.1/32"))
        assertNull(HogmanModels.parseHost32Route("fd7a:115c:a1e0::1/128"))
    }

    @Test
    fun decodeTunnelReconfigRejectsEntirePayloadOnOutOfRangeRouteSelfOrStub() {
        val okJson = """
            {
              "zone": "bobo.pens.example.com",
              "self_ipv4": "100.64.0.12",
              "dns_ip": "100.64.0.1",
              "dns_stub_ip": "100.100.100.100",
              "mtu": 1280,
              "peer_routes": ["100.64.0.1/32", "100.100.100.100/32"]
            }
        """.trimIndent()
        val cfg = HogmanModels.decodeTunnelReconfig(okJson)!!
        assertEquals("100.64.0.12", cfg.selfIpv4)
        assertEquals(2, cfg.peerRoutes.size)

        // Single public route must reject the ENTIRE reconfig.
        assertNull(HogmanModels.decodeTunnelReconfig(okJson.replace("100.64.0.1/32", "8.8.8.8/32")))
        // Out-of-range self_ipv4 must reject the ENTIRE reconfig.
        assertNull(HogmanModels.decodeTunnelReconfig(okJson.replace("100.64.0.12", "8.8.4.4")))
        // Non-100.100.100.100 DNS stub must reject the ENTIRE reconfig.
        assertNull(HogmanModels.decodeTunnelReconfig(okJson.replace("\"dns_stub_ip\": \"100.100.100.100\"", "\"dns_stub_ip\": \"100.64.0.99\"")))
        // Invalid MTU must reject.
        assertNull(HogmanModels.decodeTunnelReconfig(okJson.replace("1280", "500")))
        // Empty peer routes must reject.
        assertNull(HogmanModels.decodeTunnelReconfig(okJson.replace("""["100.64.0.1/32", "100.100.100.100/32"]""", "[]")))
    }

    @Test
    fun encodeUpstreamDnsJsonSerializesCleanArray() {
        val json = HogmanModels.encodeUpstreamDnsJson(listOf("10.0.2.3", " ", "1.1.1.1"))
        assertEquals("""["10.0.2.3","1.1.1.1"]""", json)
        assertTrue(HogmanModels.isValidIpv4("10.0.2.3"))
        assertFalse(HogmanModels.isValidIpv4("256.0.0.1"))
    }
}
