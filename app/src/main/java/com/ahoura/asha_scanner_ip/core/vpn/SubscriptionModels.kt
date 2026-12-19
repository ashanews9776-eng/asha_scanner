package com.ahoura.asha_scanner_ip.core.vpn

import java.util.Base64
import java.util.Locale

/**
 * Remote proxy subscription feed (V2Ray / Xray / Clash-URI compatible).
 * Ported from ZedSecure's Subscription model.
 */
data class Subscription(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val lastUpdated: Long = 0L,
    val serverCount: Int = 0,
    val upload: Long? = null,
    val download: Long? = null,
    val total: Long? = null,
    val expireAt: Long? = null,       // Unix timestamp in seconds
    val title: String? = null,        // Profile-Title header if sent by server
    val updateIntervalHours: Int? = null,
    val userAgent: String = "",       // Optional custom User-Agent for WAF-protected panels
) {
    /** Total consumed bytes (upload + download), or null if server sent neither. */
    val used: Long?
        get() = if (upload == null && download == null) null else (upload ?: 0L) + (download ?: 0L)

    /** True when this enabled subscription's update interval has elapsed. */
    fun isDueForRefresh(nowMillis: Long = System.currentTimeMillis()): Boolean {
        if (!enabled) return false
        if (lastUpdated <= 0L) return true
        val intervalMs = (updateIntervalHours ?: 24).coerceIn(1, 720) * 3_600_000L
        return (nowMillis - lastUpdated) >= intervalMs
    }

    /** Display title preferring explicit user name, then server Profile-Title, then URL host. */
    val displayTitle: String
        get() = name.ifBlank { title.orEmpty() }.ifBlank {
            url.substringAfter("://").substringBefore('/').ifBlank { url }
        }

    /** Usage ratio in [0f, 1f] when both used and total (>0) are known. */
    val usageFraction: Float?
        get() {
            val u = used ?: return null
            val t = total ?: return null
            if (t <= 0L) return null
            return (u.toDouble() / t.toDouble()).toFloat().coerceIn(0f, 1f)
        }

    /** Remaining days until [expireAt] (Unix seconds), negative if expired, null if unlimited/unknown. */
    fun daysRemaining(nowMillis: Long = System.currentTimeMillis()): Long? {
        val exp = expireAt ?: return null
        if (exp <= 0L) return null
        val diffSec = exp - (nowMillis / 1000L)
        return if (diffSec >= 0L) (diffSec + 86_399L) / 86_400L else -((-diffSec + 86_399L) / 86_400L)
    }
}

/**
 * Parses standard V2Ray/Xray subscription response headers:
 * - `Subscription-Userinfo: upload=…; download=…; total=…; expire=…`
 * - `Profile-Title: base64:…` or plain text
 * - `Profile-Update-Interval: <hours>`
 *
 * Ported cleanly from ZedSecure's `SubscriptionHeaders.kt`.
 */
object SubscriptionHeaders {
    data class Parsed(
        val upload: Long? = null,
        val download: Long? = null,
        val total: Long? = null,
        val expireAt: Long? = null,
        val title: String? = null,
        val updateIntervalHours: Int? = null,
    )

    fun parse(headers: Map<String, List<String>>): Parsed {
        fun header(name: String): String? =
            headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }
                ?.value?.firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }

        val userInfo = parseUserInfo(header("subscription-userinfo"))
        val title = parseTitle(header("profile-title"))
        val interval = header("profile-update-interval")?.toIntOrNull()?.takeIf { it in 1..720 }

        return Parsed(
            upload = userInfo["upload"],
            download = userInfo["download"],
            total = userInfo["total"],
            expireAt = userInfo["expire"],
            title = title,
            updateIntervalHours = interval,
        )
    }

    internal fun parseUserInfo(raw: String?): Map<String, Long> {
        if (raw.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, Long>()
        for (part in raw.split(';', ',')) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            val k = part.substring(0, idx).trim().lowercase(Locale.ROOT)
            val v = part.substring(idx + 1).trim().toLongOrNull() ?: continue
            if (v >= 0L) out[k] = v
        }
        return out
    }

    internal fun parseTitle(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        if (trimmed.startsWith("base64:", ignoreCase = true)) {
            val payload = trimmed.substring(7).trim()
            val decoded = decodeBase64Utf8(payload)?.trim()
            return decoded?.takeIf { it.isNotEmpty() }
        }
        return trimmed
    }

    private fun decodeBase64Utf8(raw: String): String? {
        val cleaned = raw.trim().replace('-', '+').replace('_', '/').filterNot { it == '\n' || it == '\r' }
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return runCatching {
            android.util.Base64.decode(padded, android.util.Base64.DEFAULT).toString(Charsets.UTF_8)
        }.recoverCatching {
            Base64.getDecoder().decode(padded).toString(Charsets.UTF_8)
        }.getOrNull()
    }

    /** Formats a byte count cleanly (e.g. `12.4 GB`, `850 MB`). */
    fun formatBytes(bytes: Long): String {
        val b = bytes.coerceAtLeast(0L)
        return when {
            b >= 1_099_511_627_776L -> String.format(Locale.US, "%.2f TB", b / 1_099_511_627_776.0)
            b >= 1_073_741_824L -> String.format(Locale.US, "%.1f GB", b / 1_073_741_824.0)
            b >= 1_048_576L -> String.format(Locale.US, "%.0f MB", b / 1_048_576.0)
            b >= 1024L -> String.format(Locale.US, "%.0f KB", b / 1024.0)
            else -> "$b B"
        }
    }
}
