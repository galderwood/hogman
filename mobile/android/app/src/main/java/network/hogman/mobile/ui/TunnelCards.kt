package network.hogman.mobile.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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

@Composable
internal fun ActiveTunnelCard(
    status: network.hogman.mobile.core.TunnelStatus,
    pens: List<PenMeta>,
    onConnect: (String) -> Unit,
    onDisconnect: () -> Unit,
    onOpenHome: (String) -> Unit,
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

    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.Surface),
        border = BorderStroke(
            width = if (status.state == "connected") 1.5.dp else 1.dp,
            color = if (status.state == "connected") HogmanColors.Ok else HogmanColors.Border,
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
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
        }
    }
}

@Composable
internal fun PenRowCard(
    pen: PenMeta,
    isActive: Boolean,
    isConnected: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenHome: () -> Unit,
    onLeave: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HogmanColors.SurfaceWell),
        border = BorderStroke(1.dp, if (isConnected) HogmanColors.Ok else HogmanColors.Border),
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = pen.zone,
                        style = MaterialTheme.typography.bodyMedium,
                        color = HogmanColors.Ink,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                    )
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

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
