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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.PenLockPendingDevice
import network.hogman.mobile.core.PenLockPendingSite

private enum class ApprovalTab {
    DEVICE,
    SITE,
}

/**
 * Device & Site Pen Lock approval dialog.
 *
 * Security invariant: NEVER pre-fill `expected_sas` and NEVER display any
 * expected numeric or word SAS alongside the approver's entry field. The user
 * must read the 6-digit verification code out-of-band from the target device or
 * server and enter it manually for server-side constant-time verification.
 */
@Composable
internal fun PenLockApprovalDialog(
    zone: String,
    onDismiss: () -> Unit,
    onApproved: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var activeTab by remember(zone) { mutableStateOf(ApprovalTab.DEVICE) }

    // Device approval state
    var deviceTarget by remember(zone) { mutableStateOf("") }
    var pendingDevice by remember(zone) { mutableStateOf<PenLockPendingDevice?>(null) }
    var deviceHandleOverride by remember(zone) { mutableStateOf("") }
    var deviceExpectedSas by remember(zone) { mutableStateOf("") }

    // Site approval state
    var siteFqdn by remember(zone) { mutableStateOf("") }
    var siteTarget by remember(zone) { mutableStateOf("") }
    var pendingSite by remember(zone) { mutableStateOf<PenLockPendingSite?>(null) }
    var siteOwnerOverride by remember(zone) { mutableStateOf(true) }
    var siteExpectedSas by remember(zone) { mutableStateOf("") }

    var busy by remember(zone) { mutableStateOf(false) }
    var errMsg by remember(zone) { mutableStateOf<String?>(null) }
    var successMsg by remember(zone) { mutableStateOf<String?>(null) }

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = {
            if (!busy) {
                deviceExpectedSas = ""
                siteExpectedSas = ""
                onDismiss()
            }
        },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Approve Pen Lock target", color = HogmanColors.Ink)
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
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val deviceSelected = activeTab == ApprovalTab.DEVICE
                    if (deviceSelected) {
                        Button(
                            onClick = {},
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HogmanColors.Accent,
                                contentColor = MaterialTheme.colorScheme.onSecondary,
                            ),
                        ) {
                            Text("Device", fontWeight = FontWeight.Bold)
                        }
                    } else {
                        OutlinedButton(
                            onClick = {
                                activeTab = ApprovalTab.DEVICE
                                errMsg = null
                                successMsg = null
                            },
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Device")
                        }
                    }

                    if (!deviceSelected) {
                        Button(
                            onClick = {},
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HogmanColors.Accent,
                                contentColor = MaterialTheme.colorScheme.onSecondary,
                            ),
                        ) {
                            Text("Site", fontWeight = FontWeight.Bold)
                        }
                    } else {
                        OutlinedButton(
                            onClick = {
                                activeTab = ApprovalTab.SITE
                                errMsg = null
                                successMsg = null
                            },
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Site")
                        }
                    }
                }

                if (activeTab == ApprovalTab.DEVICE) {
                    OutlinedTextField(
                        value = deviceTarget,
                        onValueChange = {
                            deviceTarget = it
                            pendingDevice = null
                            deviceExpectedSas = ""
                        },
                        label = { Text("Device name or node key") },
                        singleLine = true,
                        enabled = !busy,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        enabled = !busy && deviceTarget.isNotBlank(),
                        onClick = {
                            busy = true
                            errMsg = null
                            successMsg = null
                            pendingDevice = null
                            deviceExpectedSas = ""
                            val query = deviceTarget.trim()
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    try {
                                        val dataDir = DeviceKeyStore.dataDir(context)
                                        DeviceKeyStore.withStateKey(context) { dek ->
                                            HogmanNative.lookupApproval(dataDir, dek, zone, query)
                                        }
                                    } catch (t: Throwable) {
                                        ApiResult.Err(t.message ?: "device lookup failed")
                                    }
                                }
                                busy = false
                                when (res) {
                                    is ApiResult.Ok -> {
                                        pendingDevice = res.data
                                        deviceHandleOverride = res.data.handle
                                    }

                                    is ApiResult.Err -> errMsg = res.message
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (busy && pendingDevice == null) "Looking up…" else "Look up device")
                    }

                    pendingDevice?.let { dev ->
                        Surface(
                            color = HogmanColors.SurfaceWell,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, HogmanColors.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = dev.deviceName.ifBlank { dev.target },
                                        color = HogmanColors.Ink,
                                        fontWeight = FontWeight.Bold,
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    PenLockBadge(
                                        text = if (dev.knownMember) "Known member" else "New member",
                                        tint = if (dev.knownMember) HogmanColors.Ok else HogmanColors.Accent,
                                    )
                                }
                                if (dev.handle.isNotBlank()) {
                                    Text(
                                        text = "Member: @${dev.handle} · Kind: ${dev.kind.ifBlank { "personal" }}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                } else {
                                    Text(
                                        text = "Kind: ${dev.kind.ifBlank { "personal" }}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                Text(
                                    text = "Node key: ${formatFullKey(dev.nodeKeyText.ifBlank { dev.nodePubKeyHex })}",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                                if (dev.memberUid.isNotBlank()) {
                                    Text(
                                        text = "Member UID: ${formatFullKey(dev.memberUid)}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        softWrap = true,
                                    )
                                } else {
                                    Text(
                                        text = "Member UID was not returned by server lookup. Ensure the device finished registering before approving.",
                                        color = HogmanColors.Accent,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                if (dev.tkaStateIdHex.isNotBlank()) {
                                    Text(
                                        text = "TKA State ID: ${formatFullKey(dev.tkaStateIdHex)}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        softWrap = true,
                                    )
                                }
                            }
                        }

                        if (dev.handle.isBlank()) {
                            OutlinedTextField(
                                value = deviceHandleOverride,
                                onValueChange = { deviceHandleOverride = it.lowercase() },
                                label = { Text("Member handle") },
                                singleLine = true,
                                enabled = !busy,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }

                        OutlinedTextField(
                            value = deviceExpectedSas,
                            onValueChange = { deviceExpectedSas = it },
                            label = { Text("6-digit verification code (SAS)") },
                            supportingText = {
                                Text("Read this 6-digit code from the target device's screen and type it here.")
                            },
                            singleLine = true,
                            enabled = !busy,
                            keyboardOptions = KeyboardOptions(
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Ascii,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                } else {
                    OutlinedTextField(
                        value = siteFqdn,
                        onValueChange = {
                            siteFqdn = it
                            pendingSite = null
                            siteExpectedSas = ""
                        },
                        label = { Text("Site name or FQDN") },
                        singleLine = true,
                        enabled = !busy,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = siteTarget,
                        onValueChange = {
                            siteTarget = it
                            pendingSite = null
                            siteExpectedSas = ""
                        },
                        label = { Text("Server device name or node key") },
                        singleLine = true,
                        enabled = !busy,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        enabled = !busy && siteFqdn.isNotBlank() && siteTarget.isNotBlank(),
                        onClick = {
                            busy = true
                            errMsg = null
                            successMsg = null
                            pendingSite = null
                            siteExpectedSas = ""
                            val fqdnQuery = siteFqdn.trim()
                            val targetQuery = siteTarget.trim()
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    try {
                                        val dataDir = DeviceKeyStore.dataDir(context)
                                        DeviceKeyStore.withStateKey(context) { dek ->
                                            HogmanNative.lookupSiteApproval(
                                                dataDir = dataDir,
                                                stateKey = dek,
                                                zone = zone,
                                                fqdn = fqdnQuery,
                                                target = targetQuery,
                                            )
                                        }
                                    } catch (t: Throwable) {
                                        ApiResult.Err(t.message ?: "site lookup failed")
                                    }
                                }
                                busy = false
                                when (res) {
                                    is ApiResult.Ok -> {
                                        pendingSite = res.data
                                        siteOwnerOverride = res.data.isOwnerSigner
                                    }

                                    is ApiResult.Err -> errMsg = res.message
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (busy && pendingSite == null) "Looking up…" else "Look up site")
                    }

                    pendingSite?.let { site ->
                        Surface(
                            color = HogmanColors.SurfaceWell,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, HogmanColors.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = site.fqdn,
                                    color = HogmanColors.Ink,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.titleSmall,
                                )
                                Text(
                                    text = buildList {
                                        if (site.deviceName.isNotBlank()) add("Server: ${site.deviceName}")
                                        if (site.handle.isNotBlank()) add("@${site.handle}")
                                        add("Next seq: #${site.nextSiteSeq}")
                                    }.joinToString(" · "),
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Text(
                                    text = "Node key: ${formatFullKey(site.nodeKeyText.ifBlank { site.nodePubKeyHex })}",
                                    color = HogmanColors.InkMuted,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    softWrap = true,
                                )
                                if (site.memberUid.isNotBlank()) {
                                    Text(
                                        text = "Member UID: ${formatFullKey(site.memberUid)}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        softWrap = true,
                                    )
                                }
                                if (site.tkaStateIdHex.isNotBlank()) {
                                    Text(
                                        text = "TKA State ID: ${formatFullKey(site.tkaStateIdHex)}",
                                        color = HogmanColors.InkMuted,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        softWrap = true,
                                    )
                                }
                                PenLockBadge(
                                    text = if (site.isOwnerSigner) "Owner authority" else "Delegated member",
                                    tint = if (site.isOwnerSigner) HogmanColors.Accent else HogmanColors.Ok,
                                )
                            }
                        }

                        if (site.isOwnerSigner) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Checkbox(
                                    checked = siteOwnerOverride,
                                    onCheckedChange = { siteOwnerOverride = it },
                                    enabled = !busy,
                                )
                                Text(
                                    text = "Owner override (supersede delegated member site bindings)",
                                    color = HogmanColors.Ink,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }

                        OutlinedTextField(
                            value = siteExpectedSas,
                            onValueChange = { siteExpectedSas = it },
                            label = { Text("6-digit Site SAS code") },
                            supportingText = {
                                Text("Read the 6-digit Site SAS from the target server and type it here.")
                            },
                            singleLine = true,
                            enabled = !busy,
                            keyboardOptions = KeyboardOptions(
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Ascii,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                successMsg?.let { msg ->
                    Surface(
                        color = HogmanColors.SurfaceWell,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, HogmanColors.Ok),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = msg,
                            color = HogmanColors.Ok,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            softWrap = true,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                errMsg?.let { err ->
                    Text(
                        text = err,
                        color = HogmanColors.Danger,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            if (activeTab == ApprovalTab.DEVICE) {
                val dev = pendingDevice
                val effectiveHandle = dev?.handle?.ifBlank { deviceHandleOverride.trim() }.orEmpty()
                val canSubmit = !busy &&
                    dev != null &&
                    dev.nodePubKeyHex.isNotBlank() &&
                    dev.memberUid.isNotBlank() &&
                    effectiveHandle.isNotBlank() &&
                    deviceExpectedSas.trim().isNotEmpty()
                Button(
                    enabled = canSubmit,
                    onClick = {
                        val candidate = dev ?: return@Button
                        val sasInput = deviceExpectedSas.trim()
                        val handleInput = effectiveHandle.trim()
                        val kindInput = candidate.kind.ifBlank { "personal" }
                        busy = true
                        errMsg = null
                        successMsg = null
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    val dataDir = DeviceKeyStore.dataDir(context)
                                    DeviceKeyStore.withStateKey(context) { dek ->
                                        HogmanNative.approveDevice(
                                            dataDir = dataDir,
                                            stateKey = dek,
                                            zone = zone,
                                            target = candidate.target.ifBlank { deviceTarget.trim() },
                                            expectedSas = sasInput,
                                            nodePubKeyHex = candidate.nodePubKeyHex,
                                            memberUid = candidate.memberUid,
                                            handle = handleInput,
                                            kind = kindInput,
                                        )
                                    }
                                } catch (t: Throwable) {
                                    ApiResult.Err(t.message ?: "device approval failed")
                                }
                            }
                            busy = false
                            when (res) {
                                is ApiResult.Ok -> {
                                    deviceExpectedSas = ""
                                    pendingDevice = null
                                    val headSuffix = if (res.data.tkaHead.isNotBlank()) {
                                        "\nTKA Head: ${formatFullKey(res.data.tkaHead)}"
                                    } else {
                                        ""
                                    }
                                    successMsg = "Approved ${res.data.deviceName.ifBlank { res.data.target }} (@${res.data.handle}, ${res.data.kind}).$headSuffix"
                                    onApproved()
                                }

                                is ApiResult.Err -> {
                                    errMsg = formatApprovalError(res)
                                }
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HogmanColors.AccentHot,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ),
                ) {
                    Text(if (busy) "Approving…" else "Approve device", fontWeight = FontWeight.Bold)
                }
            } else {
                val site = pendingSite
                val canSubmit = !busy &&
                    site != null &&
                    site.fqdn.isNotBlank() &&
                    site.nodePubKeyHex.isNotBlank() &&
                    siteExpectedSas.trim().isNotEmpty()
                Button(
                    enabled = canSubmit,
                    onClick = {
                        val candidate = site ?: return@Button
                        val sasInput = siteExpectedSas.trim()
                        val overrideParam = if (candidate.isOwnerSigner) siteOwnerOverride else null
                        busy = true
                        errMsg = null
                        successMsg = null
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    val dataDir = DeviceKeyStore.dataDir(context)
                                    DeviceKeyStore.withStateKey(context) { dek ->
                                        HogmanNative.approveSite(
                                            dataDir = dataDir,
                                            stateKey = dek,
                                            zone = zone,
                                            fqdn = candidate.fqdn,
                                            nodePubKeyHex = candidate.nodePubKeyHex,
                                            expectedSas = sasInput,
                                            ownerOverride = overrideParam,
                                            memberUid = candidate.memberUid.ifBlank { null },
                                        )
                                    }
                                } catch (t: Throwable) {
                                    ApiResult.Err(t.message ?: "site approval failed")
                                }
                            }
                            busy = false
                            when (res) {
                                is ApiResult.Ok -> {
                                    siteExpectedSas = ""
                                    pendingSite = null
                                    val headSuffix = if (res.data.tkaHead.isNotBlank()) {
                                        "\nTKA Head: ${formatFullKey(res.data.tkaHead)}"
                                    } else {
                                        ""
                                    }
                                    successMsg = "Approved site ${res.data.fqdn} (seq #${res.data.siteSeq}).$headSuffix"
                                    onApproved()
                                }

                                is ApiResult.Err -> {
                                    errMsg = formatApprovalError(res)
                                }
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HogmanColors.AccentHot,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ),
                ) {
                    Text(if (busy) "Approving…" else "Approve site", fontWeight = FontWeight.Bold)
                }
            }
        },
        dismissButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    deviceExpectedSas = ""
                    siteExpectedSas = ""
                    onDismiss()
                },
            ) {
                Text("Close")
            }
        },
    )
}

private fun formatApprovalError(res: ApiResult.Err): String =
    when (res.errorCode) {
        "sas_mismatch" ->
            "Verification code did not match. Double-check the 6-digit code displayed on the target device or server and try again."

        "not_owner_signer" ->
            "This device is not an active Pen Lock Owner signing key."

        "not_authorized_signer" ->
            "This device is neither an active Owner signer nor a delegated Member signing device."

        else -> res.message
    }
