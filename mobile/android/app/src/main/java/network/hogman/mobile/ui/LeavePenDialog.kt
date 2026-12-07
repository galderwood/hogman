package network.hogman.mobile.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.PenMeta

@Composable
internal fun LeavePenDialog(
    pen: PenMeta,
    isConnectedToPen: Boolean,
    onDismiss: () -> Unit,
    onComplete: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var needForceConfirm by remember { mutableStateOf(!isConnectedToPen) }
    var typedZone by remember { mutableStateOf("") }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var leaving by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { if (!leaving) onDismiss() },
        containerColor = HogmanColors.Surface,
        title = { Text("Leave ${pen.zone}?", color = HogmanColors.Ink) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = if (needForceConfirm) {
                        "Force-leaving deletes local keys on this device even if the pen cannot be reached (or if this is your last owner device). Type ${pen.zone} to confirm."
                    } else {
                        "This removes this device from ${pen.zone} and deletes its local keys."
                    },
                    color = HogmanColors.InkMuted,
                    style = MaterialTheme.typography.bodySmall,
                )

                if (needForceConfirm) {
                    OutlinedTextField(
                        value = typedZone,
                        onValueChange = { typedZone = it },
                        label = { Text("Type ${pen.zone}") },
                        singleLine = true,
                        enabled = !leaving,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                errMsg?.let {
                    Text(it, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            val canConfirm = !leaving && (!needForceConfirm || typedZone.trim() == pen.zone)
            Button(
                enabled = canConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = HogmanColors.Danger,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
                onClick = {
                    leaving = true
                    errMsg = null
                    val force = needForceConfirm
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            try {
                                val dataDir = DeviceKeyStore.dataDir(context)
                                DeviceKeyStore.withStateKey(context) { dek ->
                                    HogmanNative.leave(dataDir, dek, pen.zone, force)
                                }
                            } catch (t: Throwable) {
                                ApiResult.Err(t.message ?: "failed to open device encryption key")
                            }
                        }
                        leaving = false
                        when (res) {
                            is ApiResult.Ok -> onComplete(pen.zone)
                            is ApiResult.Err -> {
                                errMsg = res.message
                                // Surface typed-confirmation force-leave if sole-owner or offline error.
                                needForceConfirm = true
                            }
                        }
                    }
                },
            ) {
                Text(if (leaving) "Leaving…" else if (needForceConfirm) "Force leave" else "Leave")
            }
        },
        dismissButton = {
            TextButton(enabled = !leaving, onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
