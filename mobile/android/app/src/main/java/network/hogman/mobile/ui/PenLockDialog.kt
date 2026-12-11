package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.PenLockStatusResponse

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun PenLockDialog(
    zone: String,
    isConnectedToZone: Boolean,
    onDismiss: () -> Unit,
    onOpenApprove: () -> Unit,
    onOpenRevive: () -> Unit,
    onOpenRemoveKey: (keyId: String) -> Unit,
    onStatusChanged: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var status by remember(zone) { mutableStateOf<PenLockStatusResponse?>(null) }
    var loading by remember(zone) { mutableStateOf(true) }
    var loadErr by remember(zone) { mutableStateOf<String?>(null) }
    var refreshNonce by remember(zone) { mutableIntStateOf(0) }

    var showWatermarkConfirm by remember(zone) { mutableStateOf(false) }
    var watermarkChecked by remember(zone) { mutableStateOf(false) }
    var resettingWatermark by remember(zone) { mutableStateOf(false) }
    var actionMsg by remember(zone) { mutableStateOf<String?>(null) }
    var actionErr by remember(zone) { mutableStateOf<String?>(null) }

    LaunchedEffect(zone, refreshNonce) {
        loading = true
        loadErr = null
        val res = withContext(Dispatchers.IO) {
            try {
                val dataDir = DeviceKeyStore.dataDir(context)
                DeviceKeyStore.withStateKey(context) { dek ->
                    HogmanNative.penLockStatus(dataDir, dek, zone)
                }
            } catch (t: Throwable) {
                ApiResult.Err(t.message ?: "failed to read Pen Lock status")
            }
        }
        loading = false
        when (res) {
            is ApiResult.Ok -> status = res.data
            is ApiResult.Err -> loadErr = res.message
        }
    }

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = { if (!resettingWatermark) onDismiss() },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Pen Lock", color = HogmanColors.Ink)
                Text(
                    text = zone,
                    color = HogmanColors.InkMuted,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (loading && status == null) {
                    Text(
                        text = "Loading Pen Lock status…",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                loadErr?.let { err ->
                    Text(
                        text = err,
                        color = HogmanColors.Danger,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                status?.let { st ->
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        PenLockBadge(
                            text = penLockStateLabel(st.state, st.locked),
                            tint = penLockStateColor(st.state, st.locked),
                        )
                        if (st.isOwnerSigner) {
                            PenLockBadge(text = "Owner signer", tint = HogmanColors.Accent)
                        }
                        if (st.locked) {
                            PenLockBadge(
                                text = if (st.nodeKeySigned) "Node key signed" else "Node key pending",
                                tint = if (st.nodeKeySigned) HogmanColors.Ok else HogmanColors.Accent,
                            )
                        }
                    }

                    if (st.tampered) {
                        Surface(
                            color = HogmanColors.DangerBg,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.5.dp, HogmanColors.Danger),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = "Pen Lock Tamper Detected",
                                    color = HogmanColors.Danger,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.titleSmall,
                                )
                                Text(
                                    text = "Local Pen Lock verification failed. Leave this pen and re-enroll with a fresh Pen Lock token from an Owner device to recover.",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }

                    if (st.sasNumeric.isNotBlank() || st.sasWords.isNotBlank()) {
                        Surface(
                            color = if (st.state == "pending_approval") HogmanColors.WarnBg else HogmanColors.SurfaceWell,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(
                                width = 1.dp,
                                color = if (st.state == "pending_approval") HogmanColors.Accent else HogmanColors.Border,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = "This device's verification code (SAS)",
                                    color = HogmanColors.Accent,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.labelMedium,
                                )
                                if (st.sasNumeric.isNotBlank()) {
                                    Text(
                                        text = st.sasNumeric,
                                        color = HogmanColors.Ink,
                                        style = MaterialTheme.typography.headlineSmall,
                                        fontWeight = FontWeight.Black,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                if (st.sasWords.isNotBlank()) {
                                    Text(
                                        text = st.sasWords,
                                        color = HogmanColors.Ink,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                Text(
                                    text = if (st.state == "pending_approval") {
                                        "Read this code out-of-band to an Owner device to approve this device."
                                    } else {
                                        "Compare this code out-of-band to verify this device's identity."
                                    },
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }

                    if (st.warnings.isNotEmpty()) {
                        Surface(
                            color = HogmanColors.WarnBg,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, HogmanColors.Accent.copy(alpha = 0.7f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = "Warnings",
                                    color = HogmanColors.Accent,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.labelMedium,
                                )
                                for (w in st.warnings) {
                                    Text(
                                        text = "• $w",
                                        color = HogmanColors.Ink,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                    }

                    if (!st.locked && !st.tampered) {
                        Text(
                            text = if (st.state == "syncing") {
                                "Pen Lock enrollment is staged and will complete once connected."
                            } else {
                                "Pen Lock is not active on this pen."
                            },
                            color = HogmanColors.InkMuted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    if (st.locked) {
                        val nowUnix = System.currentTimeMillis() / 1000L
                        val expiryColor = when {
                            st.earliestExpiryUnix <= 0L -> HogmanColors.InkMuted
                            st.earliestExpiryUnix <= nowUnix -> HogmanColors.Danger
                            st.earliestExpiryUnix - nowUnix <= PEN_LOCK_EXPIRY_WARN_SECONDS -> HogmanColors.Accent
                            else -> HogmanColors.InkMuted
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (st.genesisAumHash.isNotBlank()) {
                                FullKeyMetadataBlock("Genesis AUM", st.genesisAumHash)
                            }
                            if (st.tkaHead.isNotBlank()) {
                                FullKeyMetadataBlock("TKA Head", st.tkaHead)
                            }
                            if (st.nodePubKeyHex.isNotBlank()) {
                                FullKeyMetadataBlock("Node pubkey", st.nodePubKeyHex)
                            }
                            if (st.lastSyncedUnix > 0L) {
                                MetadataLine("Last synced", formatUnixDate(st.lastSyncedUnix))
                            }
                            if (st.earliestExpiryUnix > 0L) {
                                MetadataLine(
                                    label = "Earliest expiry",
                                    value = formatUnixDate(st.earliestExpiryUnix),
                                    valueColor = expiryColor,
                                )
                            }
                            if (st.clockWatermarkUnix > 0L) {
                                MetadataLine("Clock watermark", formatUnixDate(st.clockWatermarkUnix))
                            }
                        }

                        if (!st.tampered) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (isConnectedToZone && st.state != "pending_approval") {
                                    Button(
                                        onClick = onOpenApprove,
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = HogmanColors.Accent,
                                            contentColor = MaterialTheme.colorScheme.onSecondary,
                                        ),
                                    ) {
                                        Text("Approve", fontWeight = FontWeight.Bold)
                                    }
                                }
                                if (st.isOwnerSigner || st.reviveRequired) {
                                    OutlinedButton(onClick = onOpenRevive) {
                                        Text(
                                            text = if (st.reviveRequired) "Revive (required)" else "Revive",
                                            color = if (st.reviveRequired) HogmanColors.Danger else HogmanColors.Accent,
                                        )
                                    }
                                }
                            }
                            if (!isConnectedToZone) {
                                Text(
                                    text = "Connect to $zone to approve devices/sites, execute revive, or remove authority keys.",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }

                        HorizontalDivider(color = HogmanColors.Border)

                        Text(
                            text = "Active authority keys (${st.activeKeys.size})",
                            color = HogmanColors.Ink,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.labelLarge,
                        )
                        if (st.activeKeys.isEmpty()) {
                            Text(
                                text = "No active authority keys recorded.",
                                color = HogmanColors.InkMuted,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        } else {
                            for (keyInfo in st.activeKeys) {
                                Surface(
                                    color = HogmanColors.SurfaceWell,
                                    shape = RoundedCornerShape(6.dp),
                                    border = BorderStroke(1.dp, HogmanColors.Border),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 10.dp, vertical = 8.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            val detail = buildList {
                                                if (keyInfo.label.isNotBlank()) add(keyInfo.label)
                                                add("votes: ${keyInfo.votes}")
                                            }.joinToString(" · ")
                                            Text(
                                                text = detail,
                                                color = HogmanColors.InkMuted,
                                                style = MaterialTheme.typography.labelSmall,
                                            )
                                            if (keyInfo.thisDevice) {
                                                PenLockBadge(text = "This device", tint = HogmanColors.Accent)
                                            } else if (st.isOwnerSigner && isConnectedToZone && !st.tampered) {
                                                TextButton(
                                                    onClick = { onOpenRemoveKey(keyInfo.keyId) },
                                                ) {
                                                    Text("Remove key", color = HogmanColors.Danger)
                                                }
                                            }
                                        }
                                        Text(
                                            text = formatFullKey(keyInfo.keyId),
                                            color = HogmanColors.Ink,
                                            style = MaterialTheme.typography.bodySmall,
                                            fontFamily = FontFamily.Monospace,
                                            softWrap = true,
                                        )
                                    }
                                }
                            }
                        }

                        HorizontalDivider(color = HogmanColors.Border)

                        Text(
                            text = "Revocation log",
                            color = HogmanColors.Ink,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.labelLarge,
                        )
                        Text(
                            text = "Entries: ${st.revLog.totalEntries} · Active signers: ${st.revLog.activeSigners}",
                            color = HogmanColors.InkMuted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            text = "Revoked: ${st.revLog.revokedMembers} member(s), ${st.revLog.revokedDevices} device(s), ${st.revLog.revokedSites} site(s)",
                            color = HogmanColors.InkMuted,
                            style = MaterialTheme.typography.bodySmall,
                        )

                        if (!st.tampered) {
                            HorizontalDivider(color = HogmanColors.Border)

                            if (!showWatermarkConfirm) {
                                OutlinedButton(
                                    onClick = {
                                        showWatermarkConfirm = true
                                        watermarkChecked = false
                                        actionErr = null
                                        actionMsg = null
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Reset clock watermark")
                                }
                            } else {
                                Surface(
                                    color = HogmanColors.WarnBg,
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, HogmanColors.Accent),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = "Reset anti-rollback clock watermark?",
                                            color = HogmanColors.Accent,
                                            fontWeight = FontWeight.Bold,
                                            style = MaterialTheme.typography.labelLarge,
                                        )
                                        Text(
                                            text = "Only do this if this device's clock previously jumped far into the future and is now set accurately.",
                                            color = HogmanColors.Ink,
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        ) {
                                            Checkbox(
                                                checked = watermarkChecked,
                                                onCheckedChange = { watermarkChecked = it },
                                                enabled = !resettingWatermark,
                                            )
                                            Text(
                                                text = "I confirm my device clock is accurate now.",
                                                color = HogmanColors.Ink,
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Button(
                                                enabled = watermarkChecked && !resettingWatermark,
                                                onClick = {
                                                    resettingWatermark = true
                                                    actionErr = null
                                                    actionMsg = null
                                                    scope.launch {
                                                        val res = withContext(Dispatchers.IO) {
                                                            try {
                                                                val dataDir = DeviceKeyStore.dataDir(context)
                                                                DeviceKeyStore.withStateKey(context) { dek ->
                                                                    HogmanNative.resetClockWatermark(
                                                                        dataDir = dataDir,
                                                                        stateKey = dek,
                                                                        zone = zone,
                                                                        confirmed = true,
                                                                    )
                                                                }
                                                            } catch (t: Throwable) {
                                                                ApiResult.Err(t.message ?: "failed to reset clock watermark")
                                                            }
                                                        }
                                                        resettingWatermark = false
                                                        when (res) {
                                                            is ApiResult.Ok -> {
                                                                showWatermarkConfirm = false
                                                                watermarkChecked = false
                                                                actionMsg = "Clock watermark reset to ${formatUnixDate(res.data.clockWatermarkUnix)}."
                                                                refreshNonce++
                                                                onStatusChanged()
                                                            }

                                                            is ApiResult.Err -> actionErr = res.message
                                                        }
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(
                                                    containerColor = HogmanColors.AccentHot,
                                                    contentColor = MaterialTheme.colorScheme.onPrimary,
                                                ),
                                            ) {
                                                Text(if (resettingWatermark) "Resetting…" else "Confirm reset")
                                            }
                                            TextButton(
                                                enabled = !resettingWatermark,
                                                onClick = { showWatermarkConfirm = false },
                                            ) {
                                                Text("Cancel")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    actionMsg?.let {
                        Text(it, color = HogmanColors.Ok, style = MaterialTheme.typography.bodySmall)
                    }
                    actionErr?.let {
                        Text(it, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !loading && !resettingWatermark,
                onClick = { refreshNonce++ },
            ) {
                Text("Refresh", color = HogmanColors.Accent)
            }
        },
        dismissButton = {
            TextButton(
                enabled = !resettingWatermark,
                onClick = onDismiss,
            ) {
                Text("Close")
            }
        },
    )
}

@Composable
private fun FullKeyMetadataBlock(
    label: String,
    value: String,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = label,
            color = HogmanColors.InkMuted,
            style = MaterialTheme.typography.labelSmall,
        )
        Text(
            text = formatFullKey(value),
            color = HogmanColors.Ink,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            softWrap = true,
        )
    }
}

@Composable
private fun MetadataLine(
    label: String,
    value: String,
    valueColor: androidx.compose.ui.graphics.Color = HogmanColors.InkMuted,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            color = HogmanColors.InkMuted,
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            text = value,
            color = valueColor,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}
