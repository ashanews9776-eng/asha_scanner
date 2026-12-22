package com.ahoura.asha_scanner_ip.core.guard

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build

/**
 * Collects Android 11+ historical process exit reasons (native crashes, ANRs,
 * low-memory kills) into [ConnectionLog] so field telemetry reports capture
 * why a background VPN session disappeared.
 *
 * Normal user swipes (`REASON_USER_REQUESTED`, `REASON_USER_STOPPED`,
 * `SwipeUpClean`, `OneKeyClean`) and app updates are ignored.
 */
object AshaCrashCollector {

    private const val PREFS = "asha_exit_collector"
    private const val KEY_LAST_SEEN = "last_exit_ts"
    private val USER_CLEAN_MARKERS = listOf("SwipeUpClean", "OneKeyClean")

    fun collectExits(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        runCatching {
            val am = context.getSystemService(ActivityManager::class.java) ?: return
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val seen = prefs.getLong(KEY_LAST_SEEN, 0L)
            val exits = am.getHistoricalProcessExitReasons(context.packageName, 0, 5)
                .filter { it.timestamp > seen }
                .sortedBy { it.timestamp }
            if (exits.isEmpty()) return
            prefs.edit().putLong(KEY_LAST_SEEN, exits.last().timestamp).apply()
            for (exit in exits) {
                if (isNormalExit(exit)) continue
                val desc = exit.description?.take(180).orEmpty()
                ConnectionLog.record(
                    "PrevExit: ${reasonLabel(exit.reason)} status=${exit.status} " +
                        "rss=${exit.rss / 1024}MB sdk=${Build.VERSION.SDK_INT} " +
                        "${Build.MANUFACTURER} ${Build.MODEL}" +
                        if (desc.isNotBlank()) " ($desc)" else ""
                )
            }
        }
    }

    internal fun isNormalExit(exit: ApplicationExitInfo): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return true
        if (exit.reason == ApplicationExitInfo.REASON_USER_REQUESTED ||
            exit.reason == ApplicationExitInfo.REASON_USER_STOPPED ||
            exit.reason == ApplicationExitInfo.REASON_PACKAGE_UPDATED
        ) {
            return true
        }
        val desc = exit.description ?: return false
        return exit.reason == ApplicationExitInfo.REASON_OTHER &&
            USER_CLEAN_MARKERS.any { desc.contains(it, ignoreCase = true) }
    }

    private fun reasonLabel(reason: Int): String = when (reason) {
        ApplicationExitInfo.REASON_ANR -> "ANR"
        ApplicationExitInfo.REASON_CRASH -> "JAVA_CRASH"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> "NATIVE_CRASH"
        ApplicationExitInfo.REASON_LOW_MEMORY -> "LOW_MEMORY"
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "EXCESSIVE_RESOURCE"
        ApplicationExitInfo.REASON_SIGNALED -> "SIGNALED"
        ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> "INIT_FAILURE"
        else -> "EXIT_$reason"
    }
}
