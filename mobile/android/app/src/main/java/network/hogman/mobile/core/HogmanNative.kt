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

    private fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

    private fun decodeUtf8(raw: ByteArray?): String =
        if (raw == null) {
            """{"ok":false,"error":"null native response"}"""
        } else {
            String(raw, Charsets.UTF_8)
        }

    fun parseLink(rawLink: String): ApiResult<ParsedLink> =
        HogmanModels.decodeParsedLink(decodeUtf8(nativeParseLink(utf8(rawLink))))

    fun join(
        dataDir: String,
        stateKey: ByteArray,
        rawLink: String,
        handle: String,
        deviceName: String,
        controlCAPEM: String = "",
    ): ApiResult<PenMeta> =
        HogmanModels.decodePenMeta(
            decodeUtf8(
                nativeJoin(
                    utf8(dataDir),
                    stateKey,
                    utf8(rawLink),
                    utf8(handle),
                    utf8(deviceName),
                    utf8(controlCAPEM),
                ),
            ),
        )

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
}
