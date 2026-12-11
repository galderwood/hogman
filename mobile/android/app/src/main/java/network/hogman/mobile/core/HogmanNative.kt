package network.hogman.mobile.core

import network.hogman.mobile.BuildConfig

interface TunnelCallbackTarget {
    fun protectFd(fd: Int): Int
    fun onTunnelReconfig(reconfigUtf8: ByteArray): Int
}

object HogmanNative {
    init {
        System.loadLibrary("hogman")
        System.loadLibrary("hogman_jni")
        if (!BuildConfig.DEBUG && nativeIsDebugBuild()) {
            throw IllegalStateException("Refusing to run debug libhogman core in a release Android build")
        }
    }

    @JvmStatic
    private external fun nativeIsDebugBuild(): Boolean

    @JvmStatic
    private external fun nativeParseLink(rawLinkUtf8: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeJoin(
        dataDirUtf8: ByteArray,
        stateKey: ByteArray,
        rawLinkUtf8: ByteArray,
        handleUtf8: ByteArray,
        deviceNameUtf8: ByteArray,
        controlCAPEMUtf8: ByteArray,
    ): ByteArray?

    @JvmStatic
    private external fun nativeListPens(dataDirUtf8: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeStartTunnel(
        dataDirUtf8: ByteArray,
        stateKey: ByteArray,
        zoneUtf8: ByteArray,
        mtu: Int,
        upstreamDNSJSONUtf8: ByteArray,
        callbackTarget: TunnelCallbackTarget,
    ): ByteArray?

    @JvmStatic
    private external fun nativeUpdateNetwork(
        upstreamDNSJSONUtf8: ByteArray,
        linkChanged: Boolean,
    ): ByteArray?

    @JvmStatic
    private external fun nativeStatus(): ByteArray?

    @JvmStatic
    private external fun nativeStopTunnel(): ByteArray?

    @JvmStatic
    private external fun nativeLeave(
        dataDirUtf8: ByteArray,
        stateKey: ByteArray,
        zoneUtf8: ByteArray,
        force: Boolean,
    ): ByteArray?

    @JvmStatic
    private external fun nativePenLockCall(
        dataDirUtf8: ByteArray,
        stateKey: ByteArray,
        zoneUtf8: ByteArray,
        opUtf8: ByteArray,
        reqJsonUtf8: ByteArray,
    ): ByteArray?

    private fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

    private fun decodeUtf8(raw: ByteArray?): String =
        if (raw == null) {
            """{"ok":false,"error":"null native response"}"""
        } else {
            String(raw, Charsets.UTF_8)
        }

    fun parseLink(rawLink: String): ApiResult<ParsedLink> {
        val linkBytes = utf8(rawLink)
        return try {
            HogmanModels.decodeParsedLink(decodeUtf8(nativeParseLink(linkBytes)))
        } finally {
            linkBytes.fill(0)
        }
    }

    fun join(
        dataDir: String,
        stateKey: ByteArray,
        rawLink: String,
        handle: String,
        deviceName: String,
        controlCAPEM: String = "",
    ): ApiResult<PenMeta> {
        val linkBytes = utf8(rawLink)
        return try {
            HogmanModels.decodePenMeta(
                decodeUtf8(
                    nativeJoin(
                        utf8(dataDir),
                        stateKey,
                        linkBytes,
                        utf8(handle),
                        utf8(deviceName),
                        utf8(controlCAPEM),
                    ),
                ),
            )
        } finally {
            linkBytes.fill(0)
        }
    }

    fun listPens(dataDir: String): ApiResult<List<PenMeta>> =
        HogmanModels.decodePenList(decodeUtf8(nativeListPens(utf8(dataDir))))

    fun startTunnel(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        mtu: Int,
        upstreamDNSJSON: String,
        callbackTarget: TunnelCallbackTarget,
    ): ApiResult<TunnelStatus> =
        HogmanModels.decodeTunnelStatus(
            decodeUtf8(
                nativeStartTunnel(
                    utf8(dataDir),
                    stateKey,
                    utf8(zone),
                    mtu,
                    utf8(upstreamDNSJSON),
                    callbackTarget,
                ),
            ),
        )

    fun updateNetwork(upstreamDNSJSON: String, linkChanged: Boolean): ApiResult<Unit> =
        HogmanModels.decodeUnit(decodeUtf8(nativeUpdateNetwork(utf8(upstreamDNSJSON), linkChanged)))

    fun status(): TunnelStatus =
        when (val res = HogmanModels.decodeTunnelStatus(decodeUtf8(nativeStatus()))) {
            is ApiResult.Ok -> res.data
            is ApiResult.Err -> TunnelStatus(state = "error", error = res.message)
        }

    fun stopTunnel(): TunnelStatus =
        when (val res = HogmanModels.decodeTunnelStatus(decodeUtf8(nativeStopTunnel()))) {
            is ApiResult.Ok -> res.data
            is ApiResult.Err -> TunnelStatus.Disconnected
        }

    fun leave(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        force: Boolean,
    ): ApiResult<Unit> =
        HogmanModels.decodeUnit(decodeUtf8(nativeLeave(utf8(dataDir), stateKey, utf8(zone), force)))

    fun penLockCallRaw(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        op: String,
        reqJson: String = "{}",
    ): String {
        val dirBytes = utf8(dataDir)
        val zoneBytes = utf8(zone)
        val opBytes = utf8(op)
        val reqBytes = utf8(reqJson)
        return try {
            decodeUtf8(nativePenLockCall(dirBytes, stateKey, zoneBytes, opBytes, reqBytes))
        } finally {
            reqBytes.fill(0)
        }
    }

    fun penLockStatus(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
    ): ApiResult<PenLockStatusResponse> =
        HogmanModels.decodePenLockStatus(penLockCallRaw(dataDir, stateKey, zone, "status", "{}"))

    fun lookupApproval(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        target: String,
    ): ApiResult<PenLockPendingDevice> =
        HogmanModels.decodePenLockPendingDevice(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "lookup_approval",
                reqJson = HogmanModels.encodeLookupApprovalRequest(target),
            ),
        )

    fun approveDevice(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        target: String?,
        expectedSas: String,
        nodePubKeyHex: String,
        memberUid: String,
        handle: String,
        kind: String,
    ): ApiResult<PenLockApproveResponse> =
        HogmanModels.decodePenLockApproveResponse(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "approve",
                reqJson = HogmanModels.encodeApproveRequest(
                    target = target,
                    expectedSas = expectedSas,
                    nodePubKeyHex = nodePubKeyHex,
                    memberUid = memberUid,
                    handle = handle,
                    kind = kind,
                ),
            ),
        )

    fun lookupSiteApproval(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        fqdn: String,
        target: String,
    ): ApiResult<PenLockPendingSite> =
        HogmanModels.decodePenLockPendingSite(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "lookup_site_approval",
                reqJson = HogmanModels.encodeLookupSiteApprovalRequest(fqdn, target),
            ),
        )

    fun approveSite(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        fqdn: String,
        nodePubKeyHex: String,
        expectedSas: String,
        ownerOverride: Boolean? = null,
        memberUid: String? = null,
    ): ApiResult<PenLockApproveSiteResponse> =
        HogmanModels.decodePenLockApproveSiteResponse(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "approve_site",
                reqJson = HogmanModels.encodeApproveSiteRequest(
                    fqdn = fqdn,
                    nodePubKeyHex = nodePubKeyHex,
                    expectedSas = expectedSas,
                    ownerOverride = ownerOverride,
                    memberUid = memberUid,
                ),
            ),
        )

    fun planRevive(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
    ): ApiResult<PenLockRevivePlan> =
        HogmanModels.decodePenLockRevivePlan(penLockCallRaw(dataDir, stateKey, zone, "plan_revive", "{}"))

    fun revive(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        confirmed: Boolean = true,
    ): ApiResult<PenLockReviveResponse> =
        HogmanModels.decodePenLockReviveResponse(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "revive",
                reqJson = HogmanModels.encodeConfirmRequest(confirmed),
            ),
        )

    fun resetClockWatermark(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        confirmed: Boolean = true,
    ): ApiResult<PenLockResetClockWatermarkResponse> =
        HogmanModels.decodePenLockResetClockWatermark(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "reset_clock_watermark",
                reqJson = HogmanModels.encodeConfirmRequest(confirmed),
            ),
        )

    fun lookupRemoveKey(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        keyId: String,
    ): ApiResult<PenLockRemoveKeyPlan> =
        HogmanModels.decodePenLockRemoveKeyPlan(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "lookup_remove_key",
                reqJson = HogmanModels.encodeLookupRemoveKeyRequest(keyId),
            ),
        )

    fun removeKey(
        dataDir: String,
        stateKey: ByteArray,
        zone: String,
        keyId: String,
        reason: String,
        confirmed: Boolean = true,
        carryForwardEntryHashes: List<String> = emptyList(),
        targetNodePubKeyHex: String? = null,
    ): ApiResult<PenLockRemoveKeyResponse> =
        HogmanModels.decodePenLockRemoveKeyResponse(
            penLockCallRaw(
                dataDir = dataDir,
                stateKey = stateKey,
                zone = zone,
                op = "remove_key",
                reqJson = HogmanModels.encodeRemoveKeyRequest(
                    keyId = keyId,
                    reason = reason,
                    confirmed = confirmed,
                    carryForwardEntryHashes = carryForwardEntryHashes,
                    targetNodePubKeyHex = targetNodePubKeyHex,
                ),
            ),
        )
}
