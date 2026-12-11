package network.hogman.mobile.ui

/**
 * Formats a cryptographic key, hash, or identifier in full with ZERO truncation
 * and ZERO ellipsis. Preserves any `nodekey:` / `tlpub:` prefix and groups
 * contiguous hex payloads into space-separated 4-character blocks so Android
 * Compose text wraps cleanly at block boundaries.
 */
internal fun formatFullKey(raw: String): String {
    val clean = raw.trim()
    if (clean.isEmpty()) return "—"
    val prefix = when {
        clean.startsWith("nodekey:", ignoreCase = true) -> "nodekey:"
        clean.startsWith("tlpub:", ignoreCase = true) -> "tlpub:"
        else -> ""
    }
    val payload = clean.substring(prefix.length).trim()
    if (payload.isEmpty()) return prefix
    val grouped = if (payload.contains('-')) {
        payload
    } else {
        payload.chunked(4).joinToString(" ")
    }
    return if (prefix.isEmpty()) grouped else "$prefix $grouped"
}

internal fun removeKeyConfirmationText(keyId: String, reason: String): String =
    "I confirm permanent removal of key ${formatFullKey(keyId)} ($reason mode)."

internal fun reviveKeyDisplay(key: String): String = formatFullKey(key)
