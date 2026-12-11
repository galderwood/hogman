package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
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

    var ownerKeyLossWarning by remember(pen.zone) { mutableStateOf(pen.penLockIsOwner) }
    var ownerWarningCode by remember(pen.zone) { mutableStateOf("") }
    var activeKeyCount by remember(pen.zone) { mutableStateOf<Int?>(null) }
    var needForceConfirm by remember(pen.zone) { mutableStateOf(!isConnectedToPen || pen.penLockIsOwner) }
    var typedZone by remember(pen.zone) { mutableStateOf("") }
    var errMsg by remember(pen.zone) { mutableStateOf<String?>(null) }
    var leaving by remember(pen.zone) { mutableStateOf(false) }

    // Inspect local Pen Lock status when this device is an Owner signer so a
    // sole Owner always receives the permanent-lockout warning before force-leaving.
    LaunchedEffect(pen.zone, pen.penLockIsOwner) {
        if (!pen.penLockIsOwner) return@LaunchedEffect
        val res = withContext(Dispatchers.IO) {
            try {
                val dataDir = DeviceKeyStore.dataDir(context)
                DeviceKeyStore.withStateKey(context) { dek ->
                    HogmanNative.penLockStatus(dataDir, dek, pen.zone)
                }
            } catch (_: Throwable) {
                null
            }
        }
        if (res is ApiResult.Ok) {
            activeKeyCount = res.data.activeKeys.size
        }
    }

    val isSoleOrUnknownOwner = ownerWarningCode == "sole_owner_signing_key" ||
        (ownerWarningCode.isEmpty() && pen.penLockIsOwner && (activeKeyCount == null || (activeKeyCount ?: 0) <= 1))

    AlertDialog(
        properties = SecureDialogProperties,
        onDismissRequest = { if (!leaving) onDismiss() },
        containerColor = HogmanColors.Surface,
        title = {
            SecureDialogWindow()
            Text("Leave ${pen.zone}?", color = HogmanColors.Ink)
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (ownerKeyLossWarning) {
                    Surface(
                        color = HogmanColors.DangerBg,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.5.dp, HogmanColors.Danger),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "Owner Signing Key Loss Warning",
                                color = HogmanColors.Danger,
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Text(
                                text = if (isSoleOrUnknownOwner) {
                                    "This device holds the SOLE active Pen Lock Owner signing key for ${pen.zone} (or another active Owner key could not be verified). Force-leaving permanently deletes this key and will permanently lock out Pen Lock administration for the entire pen unless another Owner device is enrolled first."
                                } else {
                                    "This device holds an active Pen Lock Owner signing key for ${pen.zone}. Remove this authority key from another Owner device first, or confirm below that you accept permanent loss of this signing key."
                                },
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }

                Text(
                    text = if (needForceConfirm) {
                        "Force-leaving deletes local keys on this device even if the pen cannot be reached or if this device holds an Owner signing key. Type ${pen.zone} to confirm."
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
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                errMsg?.let {
                    Text(it, color = HogmanColors.Danger, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            val canConfirm = !leaving &&
                (!needForceConfirm || typedZone.trim().equals(pen.zone, ignoreCase = true))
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
                                if (res.errorCode == "sole_owner_signing_key" ||
                                    res.errorCode == "active_owner_signing_key"
                                ) {
                                    ownerKeyLossWarning = true
                                    ownerWarningCode = res.errorCode
                                }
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
