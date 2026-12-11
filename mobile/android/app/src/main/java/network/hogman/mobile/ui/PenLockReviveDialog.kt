package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import network.hogman.mobile.core.PenLockRevivePlan
import network.hogman.mobile.core.PenLockReviveResponse

@Composable
internal fun PenLockReviveDialog(
    zone: String,
    isConnectedToZone: Boolean,
    initialIsOwnerSigner: Boolean,
    onDismiss: () -> Unit,
    onRevived: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var loading by remember(zone) { mutableStateOf(true) }
    var plan by remember(zone) { mutableStateOf<PenLockRevivePlan?>(null) }
    var isOwnerSigner by remember(zone) { mutableStateOf(initialIsOwnerSigner) }
    var confirmed by remember(zone) { mutableStateOf(false) }
    var submitting by remember(zone) { mutableStateOf(false) }
    var errMsg by remember(zone) { mutableStateOf<String?>(null) }
    var result by remember(zone) { mutableStateOf<PenLockReviveResponse?>(null) }

    LaunchedEffect(zone) {
        loading = true
        errMsg = null
        val (planRes, statusRes) = withContext(Dispatchers.IO) {
            try {
                val dataDir = DeviceKeyStore.dataDir(context)
                DeviceKeyStore.withStateKey(context) { dek ->
                    val p = HogmanNative.planRevive(dataDir, dek, zone)
                    val s = HogmanNative.penLockStatus(dataDir, dek, zone)
                    p to s
                }
            } catch (t: Throwable) {
                ApiResult.Err(t.message ?: "failed to load revive plan") to null
            }
        }
        loading = false
        if (statusRes is ApiResult.Ok) {
            isOwnerSigner = statusRes.data.isOwnerSigner
        }
        when (planRes) {
            is ApiResult.Ok -> plan = planRes.data
            is ApiResult.Err -> errMsg = planRes.message
        }
    }

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = { if (!submitting) onDismiss() },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Revive Pen Lock roster", color = HogmanColors.Ink)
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
                Text(
                    text = "Reviving pulls the latest server revocation logs and re-signs active non-revoked members, devices, and sites under this Owner device's authority key.",
                    color = HogmanColors.InkMuted,
                    style = MaterialTheme.typography.bodySmall,
                )

                if (!isConnectedToZone) {
                    Surface(
                        color = HogmanColors.WarnBg,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, HogmanColors.Accent),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "Connect to $zone as an active Owner device to execute Revive. Offline preview shown below.",
                            color = HogmanColors.Accent,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                } else if (!isOwnerSigner) {
                    Surface(
                        color = HogmanColors.DangerBg,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, HogmanColors.Danger),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "This device is not an active Owner signing key for $zone. Connect from an Owner device to execute Revive.",
                            color = HogmanColors.Danger,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                if (loading) {
                    Text(
                        text = "Loading revive plan…",
                        color = HogmanColors.InkMuted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                plan?.let { p ->
                    val nowUnix = System.currentTimeMillis() / 1000L

                    Text(
                        text = "Members (${p.members.size})",
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    if (p.members.isEmpty()) {
                        Text("None", color = HogmanColors.InkMuted, style = MaterialTheme.typography.bodySmall)
                    } else {
                        for (m in p.members) {
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "• @${m.handle} (${m.role})",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Text(
                                    text = reviveKeyDisplay(m.memberId),
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = HogmanColors.Border)

                    Text(
                        text = "Devices (${p.devices.size})",
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    if (p.devices.isEmpty()) {
                        Text("None", color = HogmanColors.InkMuted, style = MaterialTheme.typography.bodySmall)
                    } else {
                        for (d in p.devices) {
                            val expColor = if (d.expiredAtUnix in 1..nowUnix) HogmanColors.Danger else HogmanColors.InkMuted
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "• ${d.deviceName} (@${d.handle}, ${d.kind})",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Text(
                                    text = reviveKeyDisplay(d.nodeKey),
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                                Text(
                                    text = "exp ${formatUnixDate(d.expiredAtUnix)}",
                                    color = expColor,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = HogmanColors.Border)

                    Text(
                        text = "Sites (${p.sites.size})",
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    if (p.sites.isEmpty()) {
                        Text("None", color = HogmanColors.InkMuted, style = MaterialTheme.typography.bodySmall)
                    } else {
                        for (s in p.sites) {
                            val expColor = if (s.expiredAtUnix in 1..nowUnix) HogmanColors.Danger else HogmanColors.InkMuted
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "• ${s.fqdn} (@${s.handle})",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Text(
                                    text = reviveKeyDisplay(s.nodeKey),
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                                Text(
                                    text = "exp ${formatUnixDate(s.expiredAtUnix)}",
                                    color = expColor,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                    }

                    if (isConnectedToZone && isOwnerSigner && result == null) {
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
                                text = "I have reviewed this roster and confirm re-signing all entries above.",
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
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
                                text = "Pen Lock revived",
                                color = HogmanColors.Ok,
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Text(
                                text = "Re-signed ${res.resignedMembers} member(s), ${res.resignedDevices} device(s), ${res.resignedSites} site(s).",
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (res.newExpiresAtUnix > 0L) {
                                Text(
                                    text = "New expiry: ${formatUnixDate(res.newExpiresAtUnix)}",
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
                    enabled = !loading &&
                        !submitting &&
                        plan != null &&
                        isConnectedToZone &&
                        isOwnerSigner &&
                        confirmed,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HogmanColors.AccentHot,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ),
                    onClick = {
                        submitting = true
                        errMsg = null
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    val dataDir = DeviceKeyStore.dataDir(context)
                                    DeviceKeyStore.withStateKey(context) { dek ->
                                        HogmanNative.revive(dataDir, dek, zone, confirmed = true)
                                    }
                                } catch (t: Throwable) {
                                    ApiResult.Err(t.message ?: "revive failed")
                                }
                            }
                            submitting = false
                            when (res) {
                                is ApiResult.Ok -> {
                                    result = res.data
                                    onRevived()
                                }

                                is ApiResult.Err -> errMsg = res.message
                            }
                        }
                    },
                ) {
                    Text(if (submitting) "Reviving…" else "Revive", fontWeight = FontWeight.Bold)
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
