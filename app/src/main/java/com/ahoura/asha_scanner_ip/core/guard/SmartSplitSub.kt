package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Keeps Smart Split TLS fragment profiles fresh via an ETag-cached 6-hour
 * mirror (ported from MSN-GUARD v3.5), with offline fallback to the bundled
 * `assets/smart-split-seed.json`.
 */
object SmartSplitSub {

    const val SUBSCRIPTION_URL =
        "https://raw.githubusercontent.com/mbm110/MSN-GUARD/master/remote/smart-split.json"

    private const val SEED_ASSET = "smart-split-seed.json"
    private const val CACHE_FILE = "smart-split-profiles.json"
    private const val ETAG_PREF = "smart_split_etag"
    private const val LAST_CHECK_PREF = "smart_split_last_check"
    private const val MIN_INTERVAL_MS = 6 * 60 * 60 * 1000L
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000

    private val refreshing = AtomicBoolean(false)

    private fun prefs(context: Context) =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    private fun cacheFile(context: Context): File = File(context.filesDir, CACHE_FILE)

    fun readLatestJson(context: Context): String? =
        runCatching { cacheFile(context).takeIf { it.isFile && it.length() > 0L }?.readText() }.getOrNull()
            ?: runCatching { context.assets.open(SEED_ASSET).bufferedReader().use { it.readText() } }.getOrNull()

    fun isValidPayload(body: String?): Boolean {
        if (body.isNullOrBlank()) return false
        return runCatching {
            val root = JSONObject(body)
            val arr = root.optJSONArray("profiles")
            arr != null && arr.length() > 0
        }.getOrDefault(false)
    }

    fun refreshIfDue(context: Context, force: Boolean = false) {
        val now = System.currentTimeMillis()
        val last = prefs(context).getLong(LAST_CHECK_PREF, 0L)
        if (!force && last > 0L && now - last < MIN_INTERVAL_MS) return
        if (!refreshing.compareAndSet(false, true)) return
        val app = context.applicationContext
        Thread({
            try {
                refreshBlocking(app)
            } finally {
                refreshing.set(false)
            }
        }, "smart-split-sub").apply { isDaemon = true }.start()
    }

    private fun refreshBlocking(context: Context) {
        val p = prefs(context)
        val conn = (URL(SUBSCRIPTION_URL).openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            requestMethod = "GET"
            p.getString(ETAG_PREF, null)?.takeIf { it.isNotBlank() }?.let {
                setRequestProperty("If-None-Match", it)
            }
        }
        try {
            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                p.edit().putLong(LAST_CHECK_PREF, System.currentTimeMillis()).apply()
                return
            }
            if (code != HttpURLConnection.HTTP_OK) return
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            if (!isValidPayload(body)) return
            val tmp = File(context.filesDir, "$CACHE_FILE.tmp")
            tmp.writeText(body)
            if (!tmp.renameTo(cacheFile(context))) {
                tmp.delete()
                return
            }
            p.edit()
                .putLong(LAST_CHECK_PREF, System.currentTimeMillis())
                .apply {
                    conn.getHeaderField("ETag")?.takeIf { it.isNotBlank() }?.let { putString(ETAG_PREF, it) }
                }
                .apply()
            ConnectionLog.record("SmartSplit: refreshed remote fragment profiles")
        } catch (_: Exception) {
        } finally {
            conn.disconnect()
        }
    }
}
