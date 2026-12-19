package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context

/**
 * Connect-time MTU auto-scan helper ported from MSN-GUARD v3.5.
 *
 * Keeps session-scoped MTU probe results so both the Android TUN interface and
 * the underlying Aether engine (`AETHER_MASQUE_MTU` / `AETHER_WG_MTU`) always
 * agree on the exact same MTU.
 *
 * Defaults to OFF so regular connects remain fast (~2s); users on restrictive
 * carriers can enable connect-time auto-scan or tap the one-tap MTU scan button
 * in VPN settings.
 */
object MtuAutoScan {

    const val PREF = "mtu_automatic_scan"
    const val DEFAULT_ON = false

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getBoolean(PREF, DEFAULT_ON)

    fun setEnabled(context: Context, on: Boolean) {
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putBoolean(PREF, on).apply()
    }

    private val session = HashMap<MtuConfig.Method, Int>()

    @Synchronized
    fun sessionValue(method: MtuConfig.Method): Int? = session[method]

    @Synchronized
    fun clearSessionValue(method: MtuConfig.Method) {
        session.remove(method)
    }

    @Synchronized
    fun markSessionStart() {
        session.clear()
    }

    @Synchronized
    fun tunMtu(context: Context, method: MtuConfig.Method, fallback: Int): Int {
        if (!enabled(context)) return fallback
        val result = runCatching { MtuProbe.measure(context, method) }
            .onFailure {
                ConnectionLog.record("MTU: auto scan for ${method.title} failed (${it.message ?: "unknown"}) — using $fallback")
            }
            .getOrNull()
        val found = result?.inner
        if (found == null) {
            ConnectionLog.record("MTU: auto scan for ${method.title} found nothing — using $fallback")
            return fallback
        }
        session[method] = found
        ConnectionLog.record(
            "MTU: auto scan ${method.title} -> $found (path ${result.outerPathMtu ?: "-"}, ${result.probes} probes)"
        )
        return found
    }
}
