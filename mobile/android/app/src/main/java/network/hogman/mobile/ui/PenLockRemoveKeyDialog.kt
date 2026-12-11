package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import network.hogman.mobile.core.PenLockRemoveKeyPlan
import network.hogman.mobile.core.PenLockRemoveKeyResponse

/**
 * Authority key removal dialog.
 *
 * Defaults safely to `"stolen"` mode with ZERO revocation entries carried
 * forward unless the owner explicitly inspects and checks specific entries.
 */
@Composable
internal fun PenLockRemoveKeyDialog(
    zone: String,
    keyId: String,
    onDismiss: () -> Unit,
    onKeyRemoved: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var loading by remember(zone, keyId) { mutableStateOf(true) }
    var plan by remember(zone, keyId) { mutableStateOf<PenLockRemoveKeyPlan?>(null) }
    var reason by remember(zone, keyId) { mutableStateOf("stolen") }
    var selectedCarryHashes by remember(zone, keyId) { mutableStateOf<Set<String>>(emptySet()) }
    var targetNodePubKeyHex by remember(zone, keyId) { mutableStateOf("") }
    var confirmed by remember(zone, keyId) { mutableStateOf(false) }
    var submitting by remember(zone, keyId) { mutableStateOf(false) }
    var errMsg by remember(zone, keyId) { mutableStateOf<String?>(null) }
    var result by remember(zone, keyId) { mutableStateOf<PenLockRemoveKeyResponse?>(null) }

    LaunchedEffect(zone, keyId) {
        loading = true
        errMsg = null
        val res = withContext(Dispatchers.IO) {
            try {
                val dataDir = DeviceKeyStore.dataDir(context)
                DeviceKeyStore.withStateKey(context) { dek ->
                    HogmanNative.lookupRemoveKey(dataDir, dek, zone, keyId)
                }
            } catch (t: Throwable) {
                ApiResult.Err(t.message ?: "failed to inspect authority key impact")
            }
        }
        loading = false
        when (res) {
            is ApiResult.Ok -> plan = res.data
            is ApiResult.Err -> errMsg = res.message
        }
    }

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = { if (!submitting) onDismiss() },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Remove authority key", color = HogmanColors.Danger)
                Text(
                    text = zone,
                    color = HogmanColors.InkMuted,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    softWrap = true,
                )
                Text(
                    text = formatFullKey(keyId),
                    color = HogmanColors.Ink,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    softWrap = true,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (loading) {
                    Text(
                        text = "Inspecting key impact and peeking server revocation logs…",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                plan?.let { p ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val isStolen = reason == "stolen"
                        if (isStolen) {
                            Button(
                                onClick = {},
                                enabled = !submitting && result == null,
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = HogmanColors.Danger,
                                    contentColor = MaterialTheme.colorScheme.onError,
                                ),
                            ) {
                                Text("Stolen / lost", fontWeight = FontWeight.Bold)
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    reason = "stolen"
                                    selectedCarryHashes = emptySet()
                                    confirmed = false
                                },
                                enabled = !submitting && result == null,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Stolen / lost")
                            }
                        }

                        if (!isStolen) {
                            Button(
                                onClick = {},
                                enabled = !submitting && result == null,
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = HogmanColors.Accent,
                                    contentColor = MaterialTheme.colorScheme.onSecondary,
                                ),
                            ) {
                                Text("Routine", fontWeight = FontWeight.Bold)
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    reason = "routine"
                                    confirmed = false
                                },
                                enabled = !submitting && result == null,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Routine")
                            }
                        }
                    }

                    Surface(
                        color = if (reason == "stolen") HogmanColors.DangerBg else HogmanColors.WarnBg,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(
                            width = 1.dp,
                            color = if (reason == "stolen") HogmanColors.Danger else HogmanColors.Accent,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = if (reason == "stolen") {
                                "Stolen mode permanently revokes delegations, devices, and sites signed by this key. Zero revocations are carried forward unless you explicitly check trusted entries below."
                            } else {
                                "Routine rotation pulls fresh server revocations, carries forward revocations signed by this key, and re-signs active delegations, devices, and sites under your local Owner key."
                            },
                            color = HogmanColors.Ink,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }

                    Text(
                        text = "Affected artifacts",
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Text(
                        text = "Delegations (${p.affectedMemberDelegations.size}): ${p.affectedMemberDelegations.ifEmpty { listOf("none") }.joinToString(", ")}",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Devices (${p.affectedDeviceAttestations.size}): ${p.affectedDeviceAttestations.ifEmpty { listOf("none") }.joinToString(", ")}",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Sites (${p.affectedSiteAttestations.size}): ${p.affectedSiteAttestations.ifEmpty { listOf("none") }.joinToString(", ")}",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )

                    HorizontalDivider(color = HogmanColors.Border)

                    Text(
                        text = "Revocations signed by this key",
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Text(
                        text = "Local: ${p.localRevocationsToCarry} · Unseen on server: ${p.unseenServerRevocations}",
                        color = if (p.unseenServerRevocations > 0) HogmanColors.Danger else HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )

                    if (p.revocationEntries.isEmpty()) {
                        Text(
                            text = "No revocation entries signed by this key.",
                            color = HogmanColors.InkMuted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    } else {
                        for (entry in p.revocationEntries) {
                            val checked = selectedCarryHashes.contains(entry.entryHashHex)
                            Surface(
                                color = if (entry.unseenServer) HogmanColors.DangerBg else HogmanColors.SurfaceWell,
                                shape = RoundedCornerShape(6.dp),
                                border = BorderStroke(
                                    width = 1.dp,
                                    color = if (entry.unseenServer) HogmanColors.Danger else HogmanColors.Border,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(8.dp),
                                    verticalAlignment = Alignment.Top,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    if (reason == "stolen" && result == null) {
                                        Checkbox(
                                            checked = checked,
                                            onCheckedChange = { isChecked ->
                                                selectedCarryHashes = if (isChecked) {
                                                    selectedCarryHashes + entry.entryHashHex
                                                } else {
                                                    selectedCarryHashes - entry.entryHashHex
                                                }
                                            },
                                            enabled = !submitting,
                                        )
                                    }
                                    Column(
                                        modifier = Modifier.weight(1f),
                                        verticalArrangement = Arrangement.spacedBy(3.dp),
                                    ) {
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Text(
                                                text = "Seq #${entry.seq}",
                                                color = HogmanColors.Ink,
                                                style = MaterialTheme.typography.labelMedium,
                                                fontFamily = FontFamily.Monospace,
                                            )
                                            if (entry.unseenServer) {
                                                PenLockBadge(
                                                    text = "UNSEEN ON SERVER",
                                                    tint = HogmanColors.Danger,
                                                )
                                            }
                                        }
                                        Text(
                                            text = formatFullKey(entry.entryHashHex),
                                            color = HogmanColors.Ink,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            softWrap = true,
                                        )
                                        Text(
                                            text = formatUnixDate(entry.issuedAtUnix),
                                            color = HogmanColors.InkMuted,
                                            style = MaterialTheme.typography.labelSmall,
                                        )
                                        for (t in entry.targets) {
                                            Text(
                                                text = "• $t",
                                                color = HogmanColors.Ink,
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (reason == "stolen" && result == null) {
                        HorizontalDivider(color = HogmanColors.Border)
                        if (p.nodePubKeyHex.isNotBlank()) {
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "Auto-detected device key:",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                )
                                Text(
                                    text = formatFullKey(p.nodePubKeyHex),
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                            }
                        }
                        OutlinedTextField(
                            value = targetNodePubKeyHex,
                            onValueChange = { targetNodePubKeyHex = it },
                            label = { Text("Target node key override (optional)") },
                            supportingText = {
                                Text("Optional 64-hex pubkey or nodekey:<hex> of the stolen device to revoke alongside the signing key.")
                            },
                            singleLine = true,
                            enabled = !submitting,
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    if (result == null) {
                        HorizontalDivider(color = HogmanColors.Border)
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Checkbox(
                                checked = confirmed,
                                onCheckedChange = { confirmed = it },
                                enabled = !submitting,
                            )
                            Text(
                                text = removeKeyConfirmationText(keyId, reason),
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                softWrap = true,
                            )
                        }
                    }
                }

                result?.let { res ->
                    Surface(
                        color = HogmanColors.SurfaceWell,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, HogmanColors.Ok),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = "Authority key removed (${res.reason})",
                                color = HogmanColors.Ok,
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Text(
                                text = "Carried forward revocations: ${res.carriedForwardCount}",
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (res.reason == "routine") {
                                Text(
                                    text = "Re-signed: ${res.resignedDelegations} delegation(s), ${res.resignedDevices} device(s), ${res.resignedSites} site(s)",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            } else {
                                Text(
                                    text = "Revoked: ${res.revokedDelegations} delegation(s), ${res.revokedDevices} device(s), ${res.revokedSites} site(s)",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (res.directPushAttempted > 0) {
                                Text(
                                    text = "Server revlog push: ${res.directPushSucceeded}/${res.directPushAttempted} succeeded",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (res.tkaHead.isNotBlank()) {
                                Text(
                                    text = "TKA Head: ${formatFullKey(res.tkaHead)}",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                            }
                        }
                    }
                }

                errMsg?.let {
                    Text(it, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            if (result != null) {
                Button(onClick = onDismiss) {
                    Text("Done")
                }
            } else {
                Button(
                    enabled = !loading && !submitting && plan != null && confirmed,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HogmanColors.Danger,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    onClick = {
                        submitting = true
                        errMsg = null
                        val currentReason = reason
                        val carryList = if (currentReason == "stolen") {
                            selectedCarryHashes.toList().sorted()
                        } else {
                            emptyList()
                        }
                        val targetNode = if (currentReason == "stolen") {
                            targetNodePubKeyHex.trim().ifBlank { null }
                        } else {
                            null
                        }
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    val dataDir = DeviceKeyStore.dataDir(context)
                                    DeviceKeyStore.withStateKey(context) { dek ->
                                        HogmanNative.removeKey(
                                            dataDir = dataDir,
                                            stateKey = dek,
                                            zone = zone,
                                            keyId = keyId,
                                            reason = currentReason,
                                            confirmed = true,
                                            carryForwardEntryHashes = carryList,
                                            targetNodePubKeyHex = targetNode,
                                        )
                                    }
                                } catch (t: Throwable) {
                                    ApiResult.Err(t.message ?: "failed to remove authority key")
                                }
                            }
                            submitting = false
                            when (res) {
                                is ApiResult.Ok -> {
                                    result = res.data
                                    onKeyRemoved()
                                }

                                is ApiResult.Err -> errMsg = res.message
                            }
                        }
                    },
                ) {
                    Text(if (submitting) "Removing…" else "Remove key", fontWeight = FontWeight.Bold)
                }
            }
        },
        dismissButton = {
            TextButton(enabled = !submitting, onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}
