package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import network.hogman.mobile.core.HogmanModels
import network.hogman.mobile.core.PenMeta
import network.hogman.mobile.core.TunnelStatus

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ActiveTunnelCard(
    status: TunnelStatus,
    pens: List<PenMeta>,
    lastErrorCode: String = "",
    onConnect: (String) -> Unit,
    onDisconnect: () -> Unit,
    onOpenHome: (String) -> Unit,
    onOpenPenLock: (String) -> Unit,
    onOpenApprove: (String) -> Unit,
    onOpenRevive: (String) -> Unit,
) {
    val dotColor = when (status.state) {
        "connected" -> HogmanColors.Ok
        "connecting" -> HogmanColors.Accent
        "removed", "error" -> HogmanColors.Danger
        else -> HogmanColors.InkMuted
    }
    val statusLabel = when (status.state) {
        "connected" -> "Connected"
        "connecting" -> "Connecting…"
        "removed" -> "Removed from pen"
        "error" -> "Error"
        else -> "Disconnected"
    }
    val penLock = status.penLock
    val activePenMeta = pens.firstOrNull { it.zone == status.zone }
    val showPenLockBadge = penLock != null && (penLock.locked || penLock.state.isNotBlank())

    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.Surface),
        border = BorderStroke(
            width = if (status.state == "connected") 1.5.dp else 1.dp,
            color = when {
                lastErrorCode == "pen_lock_tampered" -> HogmanColors.Danger
                lastErrorCode == "pen_lock_error" || penLock?.state == "error" -> HogmanColors.Accent
                penLock?.state == "pending_approval" -> HogmanColors.Accent
                status.state == "connected" -> HogmanColors.Ok
                else -> HogmanColors.Border
            },
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.align(Alignment.CenterVertically),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Text(
                        text = statusLabel,
                        color = dotColor,
                        fontWeight = FontWeight.Bold,
                    )
                }

                if (penLock != null && showPenLockBadge) {
                    PenLockBadge(
                        text = penLockStateLabel(penLock.state, penLock.locked),
                        tint = penLockStateColor(penLock.state, penLock.locked),
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                    if (penLock.isOwnerSigner) {
                        PenLockBadge(
                            text = "Owner",
                            tint = HogmanColors.Accent,
                            modifier = Modifier.align(Alignment.CenterVertically),
                        )
                    }
                }
            }

            if (status.zone.isNotBlank()) {
                Text(
                    text = status.zone,
                    style = MaterialTheme.typography.titleMedium,
                    color = HogmanColors.Ink,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                )
            } else {
                Text(
                    text = if (pens.isEmpty()) "Ready to join a pen" else "Select a pen below to connect",
                    style = MaterialTheme.typography.titleMedium,
                    color = HogmanColors.Ink,
                )
            }

            if (status.state == "connected" && status.selfIpv4.isNotBlank()) {
                Text(
                    text = "Device ${status.selfIpv4} · ${status.peerRoutes.size} split /32 route(s) · Regular internet untouched",
                    style = MaterialTheme.typography.bodySmall,
                    color = HogmanColors.InkMuted,
                )
            }

            if (penLock != null && penLock.state == "pending_approval") {
                Surface(
                    color = HogmanColors.WarnBg,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.5.dp, HogmanColors.Accent),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = "Waiting for Pen Lock approval",
                            color = HogmanColors.Accent,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = "Read this verification code to an Owner device to approve this device:",
                            color = HogmanColors.Ink,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (penLock.sasNumeric.isNotBlank()) {
                            Text(
                                text = penLock.sasNumeric,
                                color = HogmanColors.Accent,
                                style = MaterialTheme.typography.headlineMedium,
                                fontWeight = FontWeight.Black,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        if (penLock.sasWords.isNotBlank()) {
                            Text(
                                text = penLock.sasWords,
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
            }

            if (lastErrorCode == "pen_lock_tampered") {
                Surface(
                    color = HogmanColors.DangerBg,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.5.dp, HogmanColors.Danger),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "Pen Lock verification failed",
                            color = HogmanColors.Danger,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = "Local Pen Lock state failed integrity verification or did not match the pinned genesis key. Connection is blocked to protect this pen. Leave the pen and re-enroll with a fresh Pen Lock token from an Owner device to recover.",
                            color = HogmanColors.Ink,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            } else if (lastErrorCode == "pen_lock_error") {
                Surface(
                    color = HogmanColors.WarnBg,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.5.dp, HogmanColors.Accent),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "Pen Lock verification interrupted",
                            color = HogmanColors.Accent,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = "The tunnel stopped before Pen Lock finished syncing or verifying state (for example due to a temporary network timeout). Do not leave this pen — reconnect once your connection is stable, or open Pen Lock status to check details.",
                            color = HogmanColors.Ink,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }

            if (penLock != null && penLock.reviveRequired) {
                Surface(
                    color = HogmanColors.DangerBg,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, HogmanColors.Danger),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "Pen Lock attestations expired — Revive required",
                            color = HogmanColors.Danger,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = if (penLock.isOwnerSigner) {
                                "One or more attestations have expired. Review the roster and revive Pen Lock as an Owner signer."
                            } else {
                                "One or more attestations have expired. An Owner device must revive the pen."
                            },
                            color = HogmanColors.Ink,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (HogmanModels.isValidZone(status.zone)) {
                            Button(
                                onClick = { onOpenRevive(status.zone) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = HogmanColors.AccentHot,
                                    contentColor = MaterialTheme.colorScheme.onPrimary,
                                ),
                            ) {
                                Text(
                                    text = if (penLock.isOwnerSigner) "Revive Pen Lock" else "Inspect revive plan",
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                        }
                    }
                }
            }

            if (penLock != null && penLock.warnings.isNotEmpty()) {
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
                            text = "Pen Lock notices",
                            color = HogmanColors.Accent,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.labelMedium,
                        )
                        for (warning in penLock.warnings) {
                            Text(
                                text = "• $warning",
                                color = HogmanColors.Ink,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (status.isActive) {
                    OutlinedButton(
                        onClick = onDisconnect,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Disconnect")
                    }
                    if (status.state == "connected" && HogmanModels.isValidZone(status.zone)) {
                        Button(
                            onClick = { onOpenHome(status.zone) },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HogmanColors.Accent,
                                contentColor = MaterialTheme.colorScheme.onSecondary,
                            ),
                        ) {
                            Text("Open Home", fontWeight = FontWeight.Bold)
                        }
                    }
                } else if (pens.size == 1) {
                    Button(
                        onClick = { onConnect(pens.first().zone) },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = HogmanColors.AccentHot,
                            contentColor = MaterialTheme.colorScheme.onPrimary,
                        ),
                    ) {
                        Text("Connect to ${pens.first().zone}", fontWeight = FontWeight.Bold)
                    }
                }
            }

            if (status.isActive &&
                HogmanModels.isValidZone(status.zone) &&
                (penLock != null || activePenMeta?.penLock == true)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = { onOpenPenLock(status.zone) },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Pen Lock")
                    }
                    if (status.state == "connected" &&
                        penLock?.locked == true &&
                        penLock.state != "pending_approval"
                    ) {
                        OutlinedButton(
                            onClick = { onOpenApprove(status.zone) },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Approve", color = HogmanColors.Accent)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun PenRowCard(
    pen: PenMeta,
    isActive: Boolean,
    isConnected: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenHome: () -> Unit,
    onOpenPenLock: () -> Unit,
    onLeave: () -> Unit,
) {
    val nowUnix = System.currentTimeMillis() / 1000L
    val expiryUnix = pen.penLockEarliestExpiryUnix
    val isExpired = pen.penLock && expiryUnix > 0L && expiryUnix <= nowUnix
    val isExpiringSoon = pen.penLock && expiryUnix > nowUnix && (expiryUnix - nowUnix) <= PEN_LOCK_EXPIRY_WARN_SECONDS

    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.SurfaceWell),
        border = BorderStroke(
            width = 1.dp,
            color = when {
                isExpired -> HogmanColors.Danger
                isConnected -> HogmanColors.Ok
                else -> HogmanColors.Border
            },
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = pen.zone,
                        style = MaterialTheme.typography.bodyMedium,
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                    )
                    if (pen.penLock || pen.penLockIsOwner) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            if (pen.penLock) {
                                PenLockBadge(text = "Pen Lock", tint = HogmanColors.Ok)
                            }
                            if (pen.penLockIsOwner) {
                                PenLockBadge(text = "Owner", tint = HogmanColors.Accent)
                            }
                        }
                    }
                    val metaLine = buildList {
                        if (pen.handle.isNotBlank()) add("@${pen.handle}")
                        if (pen.hostname.isNotBlank()) add(pen.hostname)
                    }.joinToString(" · ")
                    if (metaLine.isNotBlank()) {
                        Text(
                            text = metaLine,
                            color = HogmanColors.InkMuted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                TextButton(onClick = onLeave) {
                    Text("Leave", color = HogmanColors.Danger)
                }
            }

            if (isExpired) {
                Text(
                    text = "Pen Lock attestations expired (${formatUnixDate(expiryUnix)}) — revive required",
                    color = HogmanColors.Danger,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                )
            } else if (isExpiringSoon) {
                Text(
                    text = "Pen Lock attestations expire soon (${formatUnixDate(expiryUnix)})",
                    color = HogmanColors.Accent,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (isActive) {
                    OutlinedButton(onClick = onDisconnect) {
                        Text("Disconnect")
                    }
                } else {
                    Button(
                        onClick = onConnect,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = HogmanColors.AccentHot,
                            contentColor = MaterialTheme.colorScheme.onPrimary,
                        ),
                    ) {
                        Text("Connect")
                    }
                }
                if (isConnected) {
                    OutlinedButton(onClick = onOpenHome) {
                        Text("Open Home", color = HogmanColors.Accent)
                    }
                }
                OutlinedButton(onClick = onOpenPenLock) {
                    Text("Pen Lock")
                }
            }
        }
    }
}

@Composable
internal fun WarningBanner(
    title: String,
    body: String,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.WarnBg),
        border = BorderStroke(1.dp, HogmanColors.Accent),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(title, color = HogmanColors.Accent, fontWeight = FontWeight.Bold)
            Text(body, color = HogmanColors.Ink, style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = onAction) {
                Text(actionLabel, color = HogmanColors.Accent)
            }
        }
    }
}

@Composable
internal fun ErrorBanner(
    message: String,
    onDismiss: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.DangerBg),
        border = BorderStroke(1.dp, HogmanColors.Danger),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = message,
                color = HogmanColors.Ink,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onDismiss) {
                Text("Dismiss", color = HogmanColors.Danger)
            }
        }
    }
}
