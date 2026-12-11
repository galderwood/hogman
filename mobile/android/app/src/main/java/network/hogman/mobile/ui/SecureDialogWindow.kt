package network.hogman.mobile.ui

import android.view.View
import android.view.ViewParent
import android.view.Window
import android.view.WindowManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

internal const val PEN_LOCK_EXPIRY_WARN_SECONDS: Long = 30L * 24L * 60L * 60L

internal val SecureDialogProperties: DialogProperties =
    DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)

private val unixDateFormatter: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault())

/**
 * Reinforces [WindowManager.LayoutParams.FLAG_SECURE] on the enclosing Compose
 * dialog window alongside [SecureDialogProperties] (never clearing it on
 * recomposition; the dialog window is destroyed on dismissal).
 */
@Composable
internal fun SecureDialogWindow() {
    val dialogView = LocalView.current
    SideEffect {
        findDialogWindow(dialogView.parent)?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}

private tailrec fun findDialogWindow(parent: ViewParent?): Window? = when (parent) {
    is DialogWindowProvider -> parent.window
    is View -> findDialogWindow(parent.parent)
    else -> null
}

@Composable
internal fun PenLockBadge(
    text: String,
    tint: Color,
    background: Color = HogmanColors.SurfaceWell,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = background,
        shape = RoundedCornerShape(4.dp),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.7f)),
        modifier = modifier,
    ) {
        Text(
            text = text,
            color = tint,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

internal fun penLockStateLabel(state: String, locked: Boolean = false): String =
    when (state) {
        "locked" -> "Locked"
        "pending_approval" -> "Pending approval"
        "syncing" -> "Syncing"
        "reconciling" -> "Reconciling"
        "error" -> "Error"
        "unlocked" -> "Unlocked"
        else -> if (locked) "Locked" else "Unlocked"
    }

internal fun penLockStateColor(state: String, locked: Boolean = false): Color =
    when (state) {
        "locked" -> HogmanColors.Ok
        "pending_approval", "syncing", "reconciling" -> HogmanColors.Accent
        "error" -> HogmanColors.Danger
        else -> if (locked) HogmanColors.Ok else HogmanColors.InkMuted
    }

internal fun formatUnixDate(unixSeconds: Long): String {
    if (unixSeconds <= 0L) return "—"
    return try {
        unixDateFormatter.format(Instant.ofEpochSecond(unixSeconds))
    } catch (_: Throwable) {
        unixSeconds.toString()
    }
}

internal fun shortHex(value: String, head: Int = 8, tail: Int = 6): String {
    val clean = value.trim()
    if (clean.length <= head + tail + 3) return clean
    return "${clean.take(head)}…${clean.takeLast(tail)}"
}

internal fun shortNodeKey(nodeKeyText: String): String {
    val clean = nodeKeyText.trim()
    if (clean.isEmpty()) return "—"
    return if (clean.startsWith("nodekey:")) {
        "nodekey:${shortHex(clean.removePrefix("nodekey:"), head = 8, tail = 6)}"
    } else {
        shortHex(clean, head = 8, tail = 6)
    }
}
