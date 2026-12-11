package network.hogman.mobile.core

import java.net.URI
import org.json.JSONArray
import org.json.JSONObject

sealed interface ApiResult<out T> {
    data class Ok<T>(val data: T) : ApiResult<T>
    data class Err(val message: String, val errorCode: String = "") : ApiResult<Nothing>
}

data class ParsedLink(
    val host: String,
    val kind: String, // "device", "invite", "pen_code", "code", "penlock_invite", or "penlock_group"
    val forShare: Boolean,
    val penLock: Boolean = false,
    val hasSeed: Boolean = false,
)

data class PenMeta(
    val zone: String,
    val loginServer: String,
    val portal: String,
    val dnsServer: String,
    val hostname: String,
    val handle: String,
    val penLock: Boolean = false,
    val penLockIsOwner: Boolean = false,
    val penLockEarliestExpiryUnix: Long = 0L,
)

data class PenLockSummary(
    val locked: Boolean = false,
    val state: String = "", // "locked", "pending_approval", "syncing", "reconciling", "error"
    val sasNumeric: String = "",
    val sasWords: String = "",
    val isOwnerSigner: Boolean = false,
    val warnings: List<String> = emptyList(),
    val reviveRequired: Boolean = false,
    val earliestExpiryUnix: Long = 0L,
)

data class TunnelReconfig(
    val zone: String,
    val selfIpv4: String,
    val dnsIp: String,
    val dnsStubIp: String,
    val mtu: Int,
    val peerRoutes: List<String>,
)

data class TunnelStatus(
    val state: String, // "disconnected", "connecting", "connected", "removed", "error"
    val zone: String = "",
    val portal: String = "",
    val selfIpv4: String = "",
    val dnsIp: String = "",
    val peerRoutes: List<String> = emptyList(),
    val needsLogin: Boolean = false,
    val error: String = "",
    val penLock: PenLockSummary? = null,
) {
    val isActive: Boolean
        get() = state == "connecting" || state == "connected"

    companion object {
        val Disconnected = TunnelStatus(state = "disconnected")
    }
}

data class PenLockAuthorityKeyInfo(
    val keyId: String,
    val votes: Int,
    val label: String = "",
    val thisDevice: Boolean = false,
)

data class PenLockRevLogSummary(
    val totalEntries: Int = 0,
    val revokedMembers: Int = 0,
    val revokedDevices: Int = 0,
    val revokedSites: Int = 0,
    val activeSigners: Int = 0,
)

data class PenLockStatusResponse(
    val enabled: Boolean = false,
    val locked: Boolean = false,
    val state: String = "unlocked",
    val penZone: String = "",
    val genesisAumHash: String = "",
    val tkaHead: String = "",
    val tkaStateIdHex: String = "",
    val nodePubKeyHex: String = "",
    val deviceKind: String = "",
    val nodeKeySigned: Boolean = false,
    val isOwnerSigner: Boolean = false,
    val sasDisplay: String = "",
    val sasNumeric: String = "",
    val sasWords: String = "",
    val activeKeys: List<PenLockAuthorityKeyInfo> = emptyList(),
    val revLog: PenLockRevLogSummary = PenLockRevLogSummary(),
    val lastSyncedUnix: Long = 0L,
    val earliestExpiryUnix: Long = 0L,
    val clockWatermarkUnix: Long = 0L,
    val reviveRequired: Boolean = false,
    val tampered: Boolean = false,
    val warnings: List<String> = emptyList(),
)

data class PenLockPendingDevice(
    val penZone: String = "",
    val target: String = "",
    val handle: String = "",
    val memberUid: String = "",
    val knownMember: Boolean = false,
    val deviceName: String = "",
    val kind: String = "",
    val nodePubKeyHex: String = "",
    val nodeKeyText: String = "",
    val tkaStateIdHex: String = "",
    val sasDisplay: String = "",
    val sasNumeric: String = "",
    val sasWords: String = "",
)

data class PenLockApproveResponse(
    val penZone: String = "",
    val target: String = "",
    val handle: String = "",
    val deviceName: String = "",
    val kind: String = "",
    val verifiedSas: String = "",
    val tkaHead: String = "",
)

data class PenLockPendingSite(
    val penZone: String = "",
    val fqdn: String = "",
    val target: String = "",
    val deviceName: String = "",
    val handle: String = "",
    val memberUid: String = "",
    val nodePubKeyHex: String = "",
    val nodeKeyText: String = "",
    val tkaStateIdHex: String = "",
    val nextSiteSeq: Long = 0L,
    val isOwnerSigner: Boolean = false,
    val sasDisplay: String = "",
    val sasNumeric: String = "",
    val sasWords: String = "",
)

data class PenLockApproveSiteResponse(
    val penZone: String = "",
    val fqdn: String = "",
    val nodePubKeyHex: String = "",
    val memberId: String = "",
    val siteSeq: Long = 0L,
    val ownerOverride: Boolean = false,
    val delegated: Boolean = false,
    val verifiedSas: String = "",
    val tkaHead: String = "",
)

data class PenLockReviveMember(
    val handle: String = "",
    val memberId: String = "",
    val role: String = "",
)

data class PenLockReviveDevice(
    val handle: String = "",
    val deviceName: String = "",
    val kind: String = "",
    val nodeKey: String = "",
    val expiredAtUnix: Long = 0L,
)

data class PenLockReviveSite(
    val fqdn: String = "",
    val handle: String = "",
    val nodeKey: String = "",
    val expiredAtUnix: Long = 0L,
)

data class PenLockRevivePlan(
    val penZone: String = "",
    val members: List<PenLockReviveMember> = emptyList(),
    val devices: List<PenLockReviveDevice> = emptyList(),
    val sites: List<PenLockReviveSite> = emptyList(),
)

data class PenLockReviveResponse(
    val penZone: String = "",
    val resignedMembers: Int = 0,
    val resignedDevices: Int = 0,
    val resignedSites: Int = 0,
    val newExpiresAtUnix: Long = 0L,
    val tkaHead: String = "",
)

data class PenLockResetClockWatermarkResponse(
    val penZone: String = "",
    val clockWatermarkUnix: Long = 0L,
)

data class PenLockRevEntrySummary(
    val entryHashHex: String = "",
    val seq: Long = 0L,
    val issuedAtUnix: Long = 0L,
    val targets: List<String> = emptyList(),
    val unseenServer: Boolean = false,
)

data class PenLockRemoveKeyPlan(
    val penZone: String = "",
    val keyId: String = "",
    val tkaStateIdHex: String = "",
    val nodePubKeyHex: String = "",
    val localRevocationsToCarry: Int = 0,
    val unseenServerRevocations: Int = 0,
    val revocationEntries: List<PenLockRevEntrySummary> = emptyList(),
    val affectedMemberDelegations: List<String> = emptyList(),
    val affectedDeviceAttestations: List<String> = emptyList(),
    val affectedSiteAttestations: List<String> = emptyList(),
)

data class PenLockRemoveKeyResponse(
    val penZone: String = "",
    val keyId: String = "",
    val reason: String = "",
    val tkaHead: String = "",
    val carriedForwardCount: Int = 0,
    val resignedDelegations: Int = 0,
    val resignedDevices: Int = 0,
    val resignedSites: Int = 0,
    val revokedDelegations: Int = 0,
    val revokedDevices: Int = 0,
    val revokedSites: Int = 0,
    val directPushAttempted: Int = 0,
    val directPushSucceeded: Int = 0,
)

object HogmanModels {
    const val SPLIT_DNS_STUB_IP = "100.100.100.100"

    private val ipv4Regex = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
    private val dnsLabelRegex = Regex("""^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$""")

    fun decodeParsedLink(rawJson: String): ApiResult<ParsedLink> =
        decodeObjectEnvelope(rawJson) { obj ->
            ParsedLink(
                host = obj.str("host"),
                kind = obj.str("kind"),
                forShare = obj.optBoolean("for_share", false),
                penLock = obj.optBoolean("pen_lock", false),
                hasSeed = obj.optBoolean("has_seed", false),
            )
        }

    fun decodePenMeta(rawJson: String): ApiResult<PenMeta> =
        decodeObjectEnvelope(rawJson) { parsePenMeta(it) }

    fun decodePenList(rawJson: String): ApiResult<List<PenMeta>> {
        val env = parseEnvelope(rawJson) ?: return ApiResult.Err("invalid native JSON response")
        if (!env.optBoolean("ok", false)) {
            return ApiResult.Err(
                message = env.str("error", "unknown error"),
                errorCode = env.str("error_code"),
            )
        }
        val arr = env.optJSONArray("data") ?: return ApiResult.Ok(emptyList())
        val out = ArrayList<PenMeta>(arr.length())
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val meta = parsePenMeta(item)
            if (isValidZone(meta.zone)) {
                out.add(meta)
            }
        }
        return ApiResult.Ok(out)
    }

    fun decodeTunnelStatus(rawJson: String): ApiResult<TunnelStatus> =
        decodeObjectEnvelope(rawJson) { obj ->
            val zone = obj.str("zone").trim().lowercase()
            TunnelStatus(
                state = obj.str("state", "disconnected"),
                zone = zone,
                portal = homeUrlForZone(zone).orEmpty(),
                selfIpv4 = obj.str("self_ipv4"),
                dnsIp = obj.str("dns_ip"),
                peerRoutes = readStringList(obj.optJSONArray("peer_routes")),
                needsLogin = obj.optBoolean("needs_login", false),
                error = obj.str("error"),
                penLock = obj.optJSONObject("pen_lock")?.let { parsePenLockSummary(it) },
            )
        }

    fun decodeUnit(rawJson: String): ApiResult<Unit> {
        val env = parseEnvelope(rawJson) ?: return ApiResult.Err("invalid native JSON response")
        if (!env.optBoolean("ok", false)) {
            return ApiResult.Err(
                message = env.str("error", "unknown error"),
                errorCode = env.str("error_code"),
            )
        }
        return ApiResult.Ok(Unit)
    }

    fun decodePenLockStatus(rawJson: String): ApiResult<PenLockStatusResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            val keysArr = obj.optJSONArray("active_keys")
            val activeKeys = if (keysArr == null) {
                emptyList()
            } else {
                buildList(keysArr.length()) {
                    for (i in 0 until keysArr.length()) {
                        val k = keysArr.optJSONObject(i) ?: continue
                        add(
                            PenLockAuthorityKeyInfo(
                                keyId = k.str("key_id"),
                                votes = k.optInt("votes", 0),
                                label = k.str("label"),
                                thisDevice = k.optBoolean("this_device", false),
                            ),
                        )
                    }
                }
            }
            val revObj = obj.optJSONObject("revlog")
            val revLog = if (revObj == null) {
                PenLockRevLogSummary()
            } else {
                PenLockRevLogSummary(
                    totalEntries = revObj.optInt("total_entries", 0),
                    revokedMembers = revObj.optInt("revoked_members", 0),
                    revokedDevices = revObj.optInt("revoked_devices", 0),
                    revokedSites = revObj.optInt("revoked_sites", 0),
                    activeSigners = revObj.optInt("active_signers", 0),
                )
            }
            PenLockStatusResponse(
                enabled = obj.optBoolean("enabled", false),
                locked = obj.optBoolean("locked", false),
                state = obj.str("state", "unlocked"),
                penZone = obj.str("pen_zone"),
                genesisAumHash = obj.str("genesis_aum_hash"),
                tkaHead = obj.str("tka_head"),
                tkaStateIdHex = obj.str("tka_state_id_hex"),
                nodePubKeyHex = obj.str("node_pubkey_hex"),
                deviceKind = obj.str("device_kind"),
                nodeKeySigned = obj.optBoolean("node_key_signed", false),
                isOwnerSigner = obj.optBoolean("is_owner_signer", false),
                sasDisplay = obj.str("sas"),
                sasNumeric = obj.str("sas_numeric"),
                sasWords = obj.str("sas_words"),
                activeKeys = activeKeys,
                revLog = revLog,
                lastSyncedUnix = obj.optLong("last_synced_unix", 0L),
                earliestExpiryUnix = obj.optLong("earliest_expiry_unix", 0L),
                clockWatermarkUnix = obj.optLong("clock_watermark_unix", 0L),
                reviveRequired = obj.optBoolean("revive_required", false),
                tampered = obj.optBoolean("tampered", false),
                warnings = readStringList(obj.optJSONArray("warnings")),
            )
        }

    fun decodePenLockPendingDevice(rawJson: String): ApiResult<PenLockPendingDevice> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockPendingDevice(
                penZone = obj.str("pen_zone"),
                target = obj.str("target"),
                handle = obj.str("handle"),
                memberUid = obj.str("member_uid"),
                knownMember = obj.optBoolean("known_member", false),
                deviceName = obj.str("device_name"),
                kind = obj.str("kind"),
                nodePubKeyHex = obj.str("node_pubkey_hex"),
                nodeKeyText = obj.str("node_key_text"),
                tkaStateIdHex = obj.str("tka_state_id_hex"),
                sasDisplay = obj.str("sas"),
                sasNumeric = obj.str("sas_numeric"),
                sasWords = obj.str("sas_words"),
            )
        }

    fun decodePenLockApproveResponse(rawJson: String): ApiResult<PenLockApproveResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockApproveResponse(
                penZone = obj.str("pen_zone"),
                target = obj.str("target"),
                handle = obj.str("handle"),
                deviceName = obj.str("device_name"),
                kind = obj.str("kind"),
                verifiedSas = obj.str("verified_sas"),
                tkaHead = obj.str("tka_head"),
            )
        }

    fun decodePenLockPendingSite(rawJson: String): ApiResult<PenLockPendingSite> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockPendingSite(
                penZone = obj.str("pen_zone"),
                fqdn = obj.str("fqdn"),
                target = obj.str("target"),
                deviceName = obj.str("device_name"),
                handle = obj.str("handle"),
                memberUid = obj.str("member_uid"),
                nodePubKeyHex = obj.str("node_pubkey_hex"),
                nodeKeyText = obj.str("node_key_text"),
                tkaStateIdHex = obj.str("tka_state_id_hex"),
                nextSiteSeq = obj.optLong("next_site_seq", 0L),
                isOwnerSigner = obj.optBoolean("is_owner_signer", false),
                sasDisplay = obj.str("sas"),
                sasNumeric = obj.str("sas_numeric"),
                sasWords = obj.str("sas_words"),
            )
        }

    fun decodePenLockApproveSiteResponse(rawJson: String): ApiResult<PenLockApproveSiteResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockApproveSiteResponse(
                penZone = obj.str("pen_zone"),
                fqdn = obj.str("fqdn"),
                nodePubKeyHex = obj.str("node_pubkey_hex"),
                memberId = obj.str("member_id"),
                siteSeq = obj.optLong("site_seq", 0L),
                ownerOverride = obj.optBoolean("owner_override", false),
                delegated = obj.optBoolean("delegated", false),
                verifiedSas = obj.str("verified_sas"),
                tkaHead = obj.str("tka_head"),
            )
        }

    fun decodePenLockRevivePlan(rawJson: String): ApiResult<PenLockRevivePlan> =
        decodeObjectEnvelope(rawJson) { obj ->
            val membersArr = obj.optJSONArray("members")
            val members = if (membersArr == null) {
                emptyList()
            } else {
                buildList(membersArr.length()) {
                    for (i in 0 until membersArr.length()) {
                        val m = membersArr.optJSONObject(i) ?: continue
                        add(
                            PenLockReviveMember(
                                handle = m.str("handle"),
                                memberId = m.str("member_id"),
                                role = m.str("role"),
                            ),
                        )
                    }
                }
            }
            val devicesArr = obj.optJSONArray("devices")
            val devices = if (devicesArr == null) {
                emptyList()
            } else {
                buildList(devicesArr.length()) {
                    for (i in 0 until devicesArr.length()) {
                        val d = devicesArr.optJSONObject(i) ?: continue
                        add(
                            PenLockReviveDevice(
                                handle = d.str("handle"),
                                deviceName = d.str("device_name"),
                                kind = d.str("kind"),
                                nodeKey = d.str("node_key"),
                                expiredAtUnix = d.optLong("expired_at_unix", 0L),
                            ),
                        )
                    }
                }
            }
            val sitesArr = obj.optJSONArray("sites")
            val sites = if (sitesArr == null) {
                emptyList()
            } else {
                buildList(sitesArr.length()) {
                    for (i in 0 until sitesArr.length()) {
                        val s = sitesArr.optJSONObject(i) ?: continue
                        add(
                            PenLockReviveSite(
                                fqdn = s.str("fqdn"),
                                handle = s.str("handle"),
                                nodeKey = s.str("node_key"),
                                expiredAtUnix = s.optLong("expired_at_unix", 0L),
                            ),
                        )
                    }
                }
            }
            PenLockRevivePlan(
                penZone = obj.str("pen_zone"),
                members = members,
                devices = devices,
                sites = sites,
            )
        }

    fun decodePenLockReviveResponse(rawJson: String): ApiResult<PenLockReviveResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockReviveResponse(
                penZone = obj.str("pen_zone"),
                resignedMembers = obj.optInt("resigned_members", 0),
                resignedDevices = obj.optInt("resigned_devices", 0),
                resignedSites = obj.optInt("resigned_sites", 0),
                newExpiresAtUnix = obj.optLong("new_expires_at_unix", 0L),
                tkaHead = obj.str("tka_head"),
            )
        }

    fun decodePenLockResetClockWatermark(rawJson: String): ApiResult<PenLockResetClockWatermarkResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockResetClockWatermarkResponse(
                penZone = obj.str("pen_zone"),
                clockWatermarkUnix = obj.optLong("clock_watermark_unix", 0L),
            )
        }

    fun decodePenLockRemoveKeyPlan(rawJson: String): ApiResult<PenLockRemoveKeyPlan> =
        decodeObjectEnvelope(rawJson) { obj ->
            val revArr = obj.optJSONArray("revocation_entries")
            val entries = if (revArr == null) {
                emptyList()
            } else {
                buildList(revArr.length()) {
                    for (i in 0 until revArr.length()) {
                        val e = revArr.optJSONObject(i) ?: continue
                        add(
                            PenLockRevEntrySummary(
                                entryHashHex = e.str("entry_hash_hex"),
                                seq = e.optLong("seq", 0L),
                                issuedAtUnix = e.optLong("issued_at_unix", 0L),
                                targets = readStringList(e.optJSONArray("targets")),
                                unseenServer = e.optBoolean("unseen_server", false),
                            ),
                        )
                    }
                }
            }
            PenLockRemoveKeyPlan(
                penZone = obj.str("pen_zone"),
                keyId = obj.str("key_id"),
                tkaStateIdHex = obj.str("tka_state_id_hex"),
                nodePubKeyHex = obj.str("node_pubkey_hex"),
                localRevocationsToCarry = obj.optInt("local_revocations_to_carry", 0),
                unseenServerRevocations = obj.optInt("unseen_server_revocations", 0),
                revocationEntries = entries,
                affectedMemberDelegations = readStringList(obj.optJSONArray("affected_member_delegations")),
                affectedDeviceAttestations = readStringList(obj.optJSONArray("affected_device_attestations")),
                affectedSiteAttestations = readStringList(obj.optJSONArray("affected_site_attestations")),
            )
        }

    fun decodePenLockRemoveKeyResponse(rawJson: String): ApiResult<PenLockRemoveKeyResponse> =
        decodeObjectEnvelope(rawJson) { obj ->
            PenLockRemoveKeyResponse(
                penZone = obj.str("pen_zone"),
                keyId = obj.str("key_id"),
                reason = obj.str("reason"),
                tkaHead = obj.str("tka_head"),
                carriedForwardCount = obj.optInt("carried_forward_count", 0),
                resignedDelegations = obj.optInt("resigned_delegations", 0),
                resignedDevices = obj.optInt("resigned_devices", 0),
                resignedSites = obj.optInt("resigned_sites", 0),
                revokedDelegations = obj.optInt("revoked_delegations", 0),
                revokedDevices = obj.optInt("revoked_devices", 0),
                revokedSites = obj.optInt("revoked_sites", 0),
                directPushAttempted = obj.optInt("direct_push_attempted", 0),
                directPushSucceeded = obj.optInt("direct_push_succeeded", 0),
            )
        }

    // Strict JSON request encoders for Go's DisallowUnknownFields() Pen Lock RPCs.

    fun encodeLookupApprovalRequest(target: String): String =
        JSONObject().put("target", target.trim()).toString()

    fun encodeApproveRequest(
        target: String?,
        expectedSas: String,
        nodePubKeyHex: String,
        memberUid: String,
        handle: String,
        kind: String,
    ): String {
        val obj = JSONObject()
        val trimmedTarget = target?.trim().orEmpty()
        if (trimmedTarget.isNotEmpty()) {
            obj.put("target", trimmedTarget)
        }
        obj.put("expected_sas", expectedSas.trim())
        obj.put("node_pubkey_hex", nodePubKeyHex.trim())
        obj.put("member_uid", memberUid.trim())
        obj.put("handle", handle.trim())
        obj.put("kind", kind.trim())
        return obj.toString()
    }

    fun encodeLookupSiteApprovalRequest(fqdn: String, target: String): String =
        JSONObject()
            .put("fqdn", fqdn.trim())
            .put("target", target.trim())
            .toString()

    fun encodeApproveSiteRequest(
        fqdn: String,
        nodePubKeyHex: String,
        expectedSas: String,
        ownerOverride: Boolean? = null,
        memberUid: String? = null,
    ): String {
        val obj = JSONObject()
            .put("fqdn", fqdn.trim())
            .put("node_pubkey_hex", nodePubKeyHex.trim())
            .put("expected_sas", expectedSas.trim())
        if (ownerOverride != null) {
            obj.put("owner_override", ownerOverride)
        }
        val trimmedUid = memberUid?.trim().orEmpty()
        if (trimmedUid.isNotEmpty()) {
            obj.put("member_uid", trimmedUid)
        }
        return obj.toString()
    }

    fun encodeConfirmRequest(confirmed: Boolean): String =
        JSONObject().put("confirmed", confirmed).toString()

    fun encodeLookupRemoveKeyRequest(keyId: String): String =
        JSONObject().put("key_id", keyId.trim()).toString()

    fun encodeRemoveKeyRequest(
        keyId: String,
        reason: String,
        confirmed: Boolean,
        carryForwardEntryHashes: List<String> = emptyList(),
        targetNodePubKeyHex: String? = null,
    ): String {
        val obj = JSONObject()
            .put("key_id", keyId.trim())
            .put("reason", reason.trim())
            .put("confirmed", confirmed)
        val cleanedHashes = carryForwardEntryHashes.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanedHashes.isNotEmpty()) {
            val arr = JSONArray()
            for (h in cleanedHashes) {
                arr.put(h)
            }
            obj.put("carry_forward_entry_hashes", arr)
        }
        val trimmedTargetNode = targetNodePubKeyHex?.trim().orEmpty()
        if (trimmedTargetNode.isNotEmpty()) {
            obj.put("target_node_pubkey_hex", trimmedTargetNode)
        }
        return obj.toString()
    }

    /**
     * Strictly validates a TunnelReconfig before applying OS VPN settings.
     * Rejects the entire reconfig if:
     *  - zone is invalid,
     *  - selfIpv4 is outside RFC 6598 (100.64.0.0/10),
     *  - dnsStubIp is not exactly 100.100.100.100,
     *  - mtu is outside [1280, 9000], or
     *  - peerRoutes is empty or contains ANY route that is not an exact /32
     *    inside 100.64.0.0/10.
     */
    fun decodeTunnelReconfig(rawJson: String): TunnelReconfig? {
        val obj = parseEnvelope(rawJson) ?: return null
        val zone = obj.str("zone").trim().lowercase()
        val selfIpv4 = obj.str("self_ipv4").trim()
        val dnsStubIp = obj.str("dns_stub_ip").trim()
        val mtu = obj.optInt("mtu", 1280)
        if (!isValidZone(zone) || !isInCgnat10064(selfIpv4) || dnsStubIp != SPLIT_DNS_STUB_IP) {
            return null
        }
        if (mtu < 1280 || mtu > 9000) {
            return null
        }
        val rawRoutes = readStringList(obj.optJSONArray("peer_routes"))
        if (rawRoutes.isEmpty()) {
            return null
        }
        for (cidr in rawRoutes) {
            if (parseHost32Route(cidr) == null) {
                return null
            }
        }
        return TunnelReconfig(
            zone = zone,
            selfIpv4 = selfIpv4,
            dnsIp = obj.str("dns_ip").trim(),
            dnsStubIp = dnsStubIp,
            mtu = mtu,
            peerRoutes = rawRoutes,
        )
    }

    /**
     * Strictly accepts exact IPv4 /32 host routes inside RFC 6598 (100.64.0.0/10)
     * only, rejecting broad prefixes and public/LAN addresses.
     */
    fun parseHost32Route(cidr: String): String? {
        val trimmed = cidr.trim()
        if (!trimmed.endsWith("/32")) {
            return null
        }
        val ip = trimmed.removeSuffix("/32")
        return if (isInCgnat10064(ip)) ip else null
    }

    fun isInCgnat10064(ip: String): Boolean {
        val m = ipv4Regex.matchEntire(ip) ?: return false
        val octets = IntArray(4) { idx ->
            val v = m.groupValues[idx + 1].toIntOrNull() ?: return false
            if (v !in 0..255) return false
            v
        }
        // RFC 6598: 100.64.0.0/10 -> first octet 100, second octet 64..127.
        return octets[0] == 100 && octets[1] in 64..127
    }

    fun isValidIpv4(ip: String): Boolean {
        val m = ipv4Regex.matchEntire(ip) ?: return false
        return (1..4).all { idx ->
            val octet = m.groupValues[idx].toIntOrNull()
            octet != null && octet in 0..255
        }
    }

    fun isValidZone(zone: String): Boolean {
        val norm = zone.trim().lowercase()
        if (norm.isEmpty() || norm.length > 253 || !norm.contains('.')) {
            return false
        }
        val labels = norm.split('.')
        return labels.size >= 2 && labels.all { dnsLabelRegex.matches(it) }
    }

    /**
     * Always constructs https://home.<zone> from a strictly validated zone name
     * instead of launching an untrusted server-supplied portal URL.
     */
    fun homeUrlForZone(zone: String): String? {
        val norm = zone.trim().lowercase()
        if (!isValidZone(norm)) {
            return null
        }
        return "https://home.$norm"
    }

    fun extractHostFromUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return ""
        return try {
            URI(trimmed).host?.trim()?.lowercase()?.trimEnd('.').orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    private fun normalizeHost(rawHost: String): String {
        val trimmed = rawHost.trim().lowercase()
        if (trimmed.isEmpty()) return ""
        val parsedHost = try {
            val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
            URI(withScheme).host?.trim()?.lowercase().orEmpty()
        } catch (_: Exception) {
            ""
        }
        val host = if (parsedHost.isNotEmpty()) parsedHost else trimmed.substringBefore(':')
        return host.trimEnd('.')
    }

    /**
     * Reports whether an active tunnel must be stopped before joining [parsed].
     *
     * Fails safe whenever an active tunnel is running and its identity cannot
     * be proved distinct from [parsed] (for example while still connecting with
     * an empty zone, when the active pen is absent from [enrolledPens], or when
     * `loginServer` cannot be parsed). Returns `false` only when the tunnel is
     * inactive or both `status.zone` and `activePen.loginServer` are known and
     * provably distinct from [parsed.host].
     */
    fun shouldStopActiveTunnelBeforeJoin(
        status: TunnelStatus,
        enrolledPens: List<PenMeta>,
        parsed: ParsedLink?,
    ): Boolean {
        if (!status.isActive) return false
        if (parsed == null) return true
        val targetHost = normalizeHost(parsed.host)
        if (targetHost.isEmpty()) return true
        val activeZone = status.zone.trim().lowercase().trimEnd('.')
        if (activeZone.isEmpty()) return true
        if (activeZone == targetHost) return true
        val activePen = enrolledPens.firstOrNull {
            it.zone.trim().lowercase().trimEnd('.') == activeZone
        } ?: return true
        val loginHost = extractHostFromUrl(activePen.loginServer)
        if (loginHost.isEmpty()) return true
        return loginHost == targetHost
    }

    fun encodeUpstreamDnsJson(servers: List<String>): String {
        val arr = JSONArray()
        for (s in servers) {
            val trimmed = s.trim()
            if (trimmed.isNotEmpty()) {
                arr.put(trimmed)
            }
        }
        return arr.toString()
    }

    private fun parsePenMeta(obj: JSONObject): PenMeta {
        val zone = obj.str("zone").trim().lowercase()
        return PenMeta(
            zone = zone,
            loginServer = obj.str("login_server"),
            portal = homeUrlForZone(zone).orEmpty(),
            dnsServer = obj.str("dns_server"),
            hostname = obj.str("hostname"),
            handle = obj.str("handle"),
            penLock = obj.optBoolean("pen_lock", false),
            penLockIsOwner = obj.optBoolean("pen_lock_is_owner", false),
            penLockEarliestExpiryUnix = obj.optLong("pen_lock_earliest_expiry_unix", 0L),
        )
    }

    private fun parsePenLockSummary(obj: JSONObject): PenLockSummary =
        PenLockSummary(
            locked = obj.optBoolean("locked", false),
            state = obj.str("state"),
            sasNumeric = obj.str("sas_numeric"),
            sasWords = obj.str("sas_words"),
            isOwnerSigner = obj.optBoolean("is_owner_signer", false),
            warnings = readStringList(obj.optJSONArray("warnings")),
            reviveRequired = obj.optBoolean("revive_required", false),
            earliestExpiryUnix = obj.optLong("earliest_expiry_unix", 0L),
        )

    private fun readStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            if (arr.isNull(i)) continue
            val s = arr.optString(i, "").trim()
            if (s.isNotEmpty()) {
                out.add(s)
            }
        }
        return out
    }

    private fun JSONObject.str(key: String, default: String = ""): String =
        if (isNull(key)) default else optString(key, default)

    private fun <T> decodeObjectEnvelope(rawJson: String, decode: (JSONObject) -> T): ApiResult<T> {
        val env = parseEnvelope(rawJson) ?: return ApiResult.Err("invalid native JSON response")
        if (!env.optBoolean("ok", false)) {
            return ApiResult.Err(
                message = env.str("error", "unknown error"),
                errorCode = env.str("error_code"),
            )
        }
        val data = env.optJSONObject("data") ?: return ApiResult.Err("missing response data")
        return ApiResult.Ok(decode(data))
    }

    private fun parseEnvelope(rawJson: String): JSONObject? =
        try {
            JSONObject(rawJson)
        } catch (_: Exception) {
            null
        }
}
