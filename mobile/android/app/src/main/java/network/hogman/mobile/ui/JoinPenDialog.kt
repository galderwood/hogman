package network.hogman.mobile.ui

import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.view.WindowManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.ParsedLink
import network.hogman.mobile.core.PenMeta

@Composable
internal fun JoinPenDialog(
    initialLink: String,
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
        (parsed?.kind == "code" && handleRequiredByServer)

    LaunchedEffect(rawLink) {
        submitErr = null
        handleRequiredByServer = false
        val trimmed = rawLink.trim()
        if (trimmed.isEmpty()) {
            parsed = null
            parseErr = null
            return@LaunchedEffect
        }
        when (val res = withContext(Dispatchers.IO) { HogmanNative.parseLink(trimmed) }) {
            is ApiResult.Ok -> {
                parsed = res.data
                parseErr = null
            }

            is ApiResult.Err -> {
                parsed = null
                parseErr = res.message
            }
        }
    }

    AlertDialog(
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
            // Also secure the AlertDialog's own window against screenshots and recents.
            val dialogView = LocalView.current
            DisposableEffect(dialogView) {
                val dlgWindow = (dialogView.parent as? DialogWindowProvider)?.window
                dlgWindow?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                onDispose {
                    dlgWindow?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
            Text("Join a pen", color = HogmanColors.Ink)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                        Text("Paste link")
                    }
                }

                OutlinedTextField(
                    value = rawLink,
                    onValueChange = { rawLink = it },
                    label = { Text("Join link or pen/code") },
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
                    val handleCopy = handle.trim()
                    val devCopy = deviceName.trim()
                    scope.launch {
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
                        // Always clear the clipboard if it still holds this secret link
                        // (handles both Paste button and long-press paste, success or failure,
                        // without wiping anything unrelated copied afterward).
                        clearClipboardIfMatches(context, linkCopy)
                        when (res) {
                            is ApiResult.Ok -> {
                                rawLink = ""
                                onJoined(res.data)
                            }

                            is ApiResult.Err -> submitErr = res.message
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
