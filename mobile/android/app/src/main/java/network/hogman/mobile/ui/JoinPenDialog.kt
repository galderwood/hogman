package network.hogman.mobile.ui

import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanModels
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.ParsedLink
import network.hogman.mobile.core.PenMeta
import network.hogman.mobile.vpn.HogmanVpnService
import network.hogman.mobile.vpn.TunnelStateStore

@Composable
internal fun JoinPenDialog(
    initialLink: String,
    enrolledPens: List<PenMeta> = emptyList(),
    onOpenScanner: () -> Unit,
    onDismiss: () -> Unit,
    onJoined: (PenMeta) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var rawLink by remember(initialLink) { mutableStateOf(initialLink) }
    var parsed by remember { mutableStateOf<ParsedLink?>(null) }
    var parseErr by remember { mutableStateOf<String?>(null) }
    var handle by remember { mutableStateOf("") }
    var handleRequiredByServer by remember { mutableStateOf(false) }
    var deviceName by remember { mutableStateOf(defaultDeviceName()) }
    var submitErr by remember { mutableStateOf<String?>(null) }
    var submitting by remember { mutableStateOf(false) }

    val showsHandleField = parsed?.kind == "invite" ||
        parsed?.kind == "pen_code" ||
        ((parsed?.kind == "code" || parsed?.kind == "penlock_group") && handleRequiredByServer)

    LaunchedEffect(rawLink) {
        submitErr = null
        handleRequiredByServer = false
        val trimmed = rawLink.trim()
        if (trimmed.isEmpty()) {
            parsed = null
            parseErr = null
            handle = ""
            return@LaunchedEffect
        }
        when (val res = withContext(Dispatchers.IO) { HogmanNative.parseLink(trimmed) }) {
            is ApiResult.Ok -> {
                parsed = res.data
                parseErr = null
                if (res.data.kind != "invite" && res.data.kind != "pen_code") {
                    handle = ""
                }
            }

            is ApiResult.Err -> {
                parsed = null
                parseErr = formatJoinError(res)
            }
        }
    }

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = {
            if (!submitting) {
                if (parsed != null || rawLink.isNotBlank()) {
                    clearClipboardIfMatches(context, rawLink.trim())
                }
                rawLink = ""
                onDismiss()
            }
        },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Text("Join a pen", color = HogmanColors.Ink)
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
                    OutlinedButton(
                        onClick = onOpenScanner,
                        enabled = !submitting,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Scan QR")
                    }
                    OutlinedButton(
                        onClick = {
                            val clip = readClipboardExplicit(context)
                            if (clip.isNullOrBlank()) {
                                submitErr = "Clipboard is empty."
                            } else {
                                rawLink = clip.trim()
                            }
                        },
                        enabled = !submitting,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Paste")
                    }
                }

                OutlinedTextField(
                    value = rawLink,
                    onValueChange = { rawLink = it },
                    label = { Text("Join link, pen/code, or Pen Lock token") },
                    singleLine = true,
                    enabled = !submitting,
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Uri,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                parsed?.let { p ->
                    val summary = when (p.kind) {
                        "invite" -> "Invite link for ${p.host}"
                        "pen_code" -> "Pen join code for ${p.host}"
                        "code" -> "Join code for ${p.host}"
                        "penlock_invite" -> if (p.hasSeed) {
                            "Pen Lock invite token for ${p.host} (includes member key)"
                        } else {
                            "Pen Lock invite token for ${p.host}"
                        }

                        "penlock_group" -> "Pen Lock group token for ${p.host}"
                        else -> "One-time device link for ${p.host}"
                    }
                    Text(
                        text = summary,
                        color = HogmanColors.Ok,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                parseErr?.let { err ->
                    Text(err, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                }

                if (showsHandleField) {
                    OutlinedTextField(
                        value = handle,
                        onValueChange = { handle = it.lowercase() },
                        label = { Text("Choose your handle (e.g. alice)") },
                        singleLine = true,
                        enabled = !submitting,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it },
                    label = { Text("Device name") },
                    singleLine = true,
                    enabled = !submitting,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth(),
                )

                submitErr?.let { err ->
                    Text(err, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !submitting && parsed != null && (!showsHandleField || handle.isNotBlank()),
                onClick = {
                    submitting = true
                    submitErr = null
                    val linkCopy = rawLink.trim()
                    val handleCopy = if (showsHandleField) handle.trim().lowercase() else ""
                    val devCopy = deviceName.trim()
                    val parsedCopy = parsed
                    scope.launch {
                        // Stop the active VPN service cleanly before re-enrolling the same pen so
                        // HogmanVpnService's status poller cannot race and tear down the new tunnel.
                        if (HogmanModels.shouldStopActiveTunnelBeforeJoin(
                                status = TunnelStateStore.state.value.status,
                                enrolledPens = enrolledPens,
                                parsed = parsedCopy,
                            )
                        ) {
                            HogmanVpnService.disconnect(context)
                            val stopped = withTimeoutOrNull(8_000L) {
                                TunnelStateStore.state.first { it.status.state == "disconnected" }
                            }
                            if (stopped == null) {
                                submitting = false
                                submitErr = "Timed out waiting for the active tunnel to stop. Disconnect and try again."
                                return@launch
                            }
                        }

                        val res = withContext(Dispatchers.IO) {
                            try {
                                val dataDir = DeviceKeyStore.dataDir(context)
                                DeviceKeyStore.withStateKey(context) { dek ->
                                    HogmanNative.join(
                                        dataDir = dataDir,
                                        stateKey = dek,
                                        rawLink = linkCopy,
                                        handle = handleCopy,
                                        deviceName = devCopy,
                                    )
                                }
                            } catch (t: Throwable) {
                                ApiResult.Err(t.message ?: "failed to open device encryption key")
                            }
                        }
                        submitting = false
                        if (res is ApiResult.Err && res.errorCode == "handle_required") {
                            handleRequiredByServer = true
                            submitErr = res.message
                            return@launch
                        }
                        // Always clear the clipboard if it still holds this secret link/token
                        // (handles both Paste button and long-press paste, success or failure,
                        // without wiping anything unrelated copied afterward).
                        clearClipboardIfMatches(context, linkCopy)
                        when (res) {
                            is ApiResult.Ok -> {
                                rawLink = ""
                                onJoined(res.data)
                            }

                            is ApiResult.Err -> submitErr = formatJoinError(res)
                        }
                    }
                },
            ) {
                Text(if (submitting) "Joining…" else "Join")
            }
        },
        dismissButton = {
            TextButton(
                enabled = !submitting,
                onClick = {
                    if (parsed != null || rawLink.isNotBlank()) {
                        clearClipboardIfMatches(context, rawLink.trim())
                    }
                    rawLink = ""
                    onDismiss()
                },
            ) {
                Text("Cancel")
            }
        },
    )
}

private fun formatJoinError(res: ApiResult.Err): String =
    when (res.errorCode) {
        "disallowed_seed_url" ->
            "Pen Lock invite tokens cannot be opened as URLs (hogman:// or #m= links are blocked). Ask the pen owner for the non-URL Pen Lock token text or QR code and paste or scan it here."

        "sole_owner_signing_key" ->
            "${res.message}\n\nTo avoid permanently locking out Owner administration, enroll a second Owner device first or explicitly force-leave this pen before re-enrolling."

        "active_owner_signing_key" ->
            "${res.message}\n\nRemove this device's authority key from another Owner device first, or explicitly force-leave this pen before re-enrolling."

        else -> res.message
    }

private fun defaultDeviceName(): String {
    val raw = Build.MODEL?.trim().orEmpty()
    val clean = raw.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-')
    // Never truncate: fall back to "android" if model exceeds hostname limit.
    return if (clean.length in 1..32) clean else "android"
}

private fun readClipboardExplicit(context: Context): String? {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return null
    val clip = cm.primaryClip ?: return null
    if (clip.itemCount <= 0) return null
    return clip.getItemAt(0).coerceToText(context)?.toString()
}

private fun clearClipboardIfMatches(context: Context, expectedSecretLink: String) {
    if (expectedSecretLink.isEmpty()) return
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    try {
        val current = cm.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.coerceToText(context)
            ?.toString()
            ?.trim()
        if (current == expectedSecretLink) {
            cm.clearPrimaryClip()
        }
    } catch (_: Throwable) {
    }
}
