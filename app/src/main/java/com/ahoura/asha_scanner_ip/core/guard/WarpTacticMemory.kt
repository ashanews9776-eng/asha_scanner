package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager

/**
 * Per-carrier MASQUE tactic ladder & memory (inspired by Arman VPN's Dec 2026
 * Iranian carrier measurements).
 *
 * Ordered lightest-to-heaviest so unthrottled networks connect in 2-9 s while
 * DPI-filtered carriers step seamlessly into coarse SNI-split, fine split, and
 * finally HTTP/3 (QUIC + STUN/QUIC-v2 opener). Once a tactic succeeds on a
 * given operator (e.g. `cell-43235` Irancell, `cell-43211` IR-MCI, or `wifi`),
 * that tactic is remembered for 30 days and tried FIRST on subsequent connects.
 */
object WarpTacticMemory {

    enum class Tactic(
        val id: String,
        val transport: String,
        val h2Fragment: Boolean,
        val fragmentSize: String,
        val fragmentDelay: String,
        val scanMode: String?,
        val label: String,
    ) {
        /** Floating multi-SNI rotation without fragmentation (fastest: 2-9 s). */
        SNI(
            id = "sni",
            transport = "h2",
            h2Fragment = false,
            fragmentSize = "",
            fragmentDelay = "",
            scanMode = null,
            label = "HTTP/2 + Floating SNI",
        ),

        /**
         * Coarse ClientHello split right through the SNI (`100-200` bytes, `1-3` ms
         * delay) — defeats single-packet SNI inspectors with near-zero speed cost.
         */
        FRAGMENT_SNI(
            id = "fragment-sni",
            transport = "h2",
            h2Fragment = true,
            fragmentSize = "100-200",
            fragmentDelay = "1-3",
            scanMode = "balanced",
            label = "HTTP/2 + Fast SNI Split (100-200B)",
        ),

        /**
         * Fine ClientHello split (Aether default 8-16B chunks) — defeats stateful
         * DPI inspectors that reassemble multiple packets.
         */
        FRAGMENT_FINE(
            id = "fragment-fine",
            transport = "h2",
            h2Fragment = true,
            fragmentSize = "",
            fragmentDelay = "",
            scanMode = "balanced",
            label = "HTTP/2 + Deep Split",
        ),

        /** HTTP/3 (QUIC) with automatic STUN / QUIC-v2 opener. */
        H3(
            id = "h3",
            transport = "h3",
            h2Fragment = false,
            fragmentSize = "",
            fragmentDelay = "",
            scanMode = null,
            label = "HTTP/3 (QUIC + Opener)",
        );

        companion object {
            fun fromId(id: String?): Tactic? = entries.firstOrNull { it.id == id }
        }
    }

    private const val PREFS = "warp_tactic_memory"
    private const val TTL_MS = 30L * 24 * 60 * 60 * 1000L

    /** Stable non-PII operator key (e.g. `cell-43211`, `cell-43235`, `wifi`, `other`). */
    fun networkKey(context: Context): String {
        val cm = runCatching { context.getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val caps = runCatching {
            val net = cm?.activeNetwork
            if (net != null) cm.getNetworkCapabilities(net) else null
        }.getOrNull()
        return when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> {
                val op = runCatching {
                    context.getSystemService(TelephonyManager::class.java)?.networkOperator?.trim().orEmpty()
                }.getOrDefault("")
                if (op.length >= 5) "cell-$op" else "cell"
            }
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "eth"
            else -> "default"
        }
    }

    /** Returns the remembered winning tactic for the active operator, if fresh. */
    fun remembered(context: Context, key: String = networkKey(context)): Tactic? {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val savedAt = prefs.getLong("${key}_at", 0L)
        if (savedAt <= 0L || System.currentTimeMillis() - savedAt > TTL_MS) return null
        return Tactic.fromId(prefs.getString("${key}_tactic", null))
    }

    /** Persists [tactic] as the fastest proven path on the current operator. */
    fun recordSuccess(context: Context, tactic: Tactic, key: String = networkKey(context)) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString("${key}_tactic", tactic.id)
            .putLong("${key}_at", System.currentTimeMillis())
            .apply()
        ConnectionLog.record("WarpTacticMemory: saved ${tactic.id} for network=$key")
    }

    /**
     * Builds the ordered MASQUE tactic ladder for this attempt:
     * - Starts with the remembered winner for the current operator (when compatible
     *   with the user's explicit H2/H3 preference), followed by lightest-to-heaviest
     *   remaining tactics.
     * - For dual-hop protocols (`mim`, `wom`), stays on H2 tactics only (H3 is
     *   only appended for single-hop `masque`).
     */
    fun orderedTactics(
        preferredTransport: String,
        preferredH2Fragment: Boolean,
        allowH3Fallback: Boolean,
        rememberedTactic: Tactic?,
    ): List<Tactic> {
        val base = when {
            preferredTransport.equals("h3", ignoreCase = true) -> listOf(
                Tactic.H3,
                Tactic.SNI,
                Tactic.FRAGMENT_SNI,
                Tactic.FRAGMENT_FINE,
            )
            preferredH2Fragment -> listOf(
                Tactic.FRAGMENT_SNI,
                Tactic.FRAGMENT_FINE,
                Tactic.SNI,
            ) + if (allowH3Fallback) listOf(Tactic.H3) else emptyList()
            else -> listOf(
                Tactic.SNI,
                Tactic.FRAGMENT_SNI,
                Tactic.FRAGMENT_FINE,
            ) + if (allowH3Fallback) listOf(Tactic.H3) else emptyList()
        }
        val filtered = if (allowH3Fallback || preferredTransport.equals("h3", ignoreCase = true)) {
            base
        } else {
            base.filterNot { it == Tactic.H3 }
        }
        if (rememberedTactic == null || rememberedTactic !in filtered) return filtered
        // Respect an explicit user choice of H3; otherwise promote the proven winner first.
        if (preferredTransport.equals("h3", ignoreCase = true) && rememberedTactic != Tactic.H3) {
            return filtered
        }
        return listOf(rememberedTactic) + filtered.filterNot { it == rememberedTactic }
    }
}
