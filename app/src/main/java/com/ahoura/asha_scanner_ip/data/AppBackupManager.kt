package com.ahoura.asha_scanner_ip.data

import com.ahoura.asha_scanner_ip.core.config.ConfigStore
import com.ahoura.asha_scanner_ip.core.model.AppTheme
import com.ahoura.asha_scanner_ip.core.model.FontScaleOption
import com.ahoura.asha_scanner_ip.core.model.Lang
import com.ahoura.asha_scanner_ip.core.model.RoutingConfig
import com.ahoura.asha_scanner_ip.core.vpn.Subscription
import com.ahoura.asha_scanner_ip.core.vpn.VpnProfile
import org.json.JSONArray
import org.json.JSONObject

/**
 * Full-app portable JSON backup & restore (inspired by ZedSecure's AppBackup).
 * Bundles custom profiles, remote subscriptions, routing rules, and user
 * preferences into a single versioned JSON document (`asha-backup.json`).
 */
object AppBackupManager {
    const val FILE_NAME = "asha-backup.json"
    private const val MARKER_KEY = "ashaBackupVersion"
    private const val VERSION = 1

    data class PreferencesSnapshot(
        val language: String = Lang.EN.code,
        val theme: String = AppTheme.CYBER_NEON.key,
        val fontScale: String = FontScaleOption.NORMAL.key,
        val vpnBypassIr: Boolean = true,
        val vpnDnsIp: String = "1.1.1.1",
        val sniSpoofEnabled: Boolean = false,
        val sniSpoofDomain: String = "speed.cloudflare.com",
        val sniSpoofOverrideIp: String = "",
        val antiDpiEnabled: Boolean = true,
    )

    data class BackupSnapshot(
        val preferences: PreferencesSnapshot,
        val profiles: List<VpnProfile>,
        val subscriptions: List<Subscription>,
        val activeProfileId: String?,
        val routingConfig: RoutingConfig,
    )

    fun exportToJson(snapshot: BackupSnapshot): String {
        val root = JSONObject()
        root.put(MARKER_KEY, VERSION)
        root.put("exportedAt", System.currentTimeMillis())

        val prefsObj = JSONObject().apply {
            put("language", snapshot.preferences.language)
            put("theme", snapshot.preferences.theme)
            put("fontScale", snapshot.preferences.fontScale)
            put("vpnBypassIr", snapshot.preferences.vpnBypassIr)
            put("vpnDnsIp", snapshot.preferences.vpnDnsIp)
            put("sniSpoofEnabled", snapshot.preferences.sniSpoofEnabled)
            put("sniSpoofDomain", snapshot.preferences.sniSpoofDomain)
            put("sniSpoofOverrideIp", snapshot.preferences.sniSpoofOverrideIp)
            put("antiDpiEnabled", snapshot.preferences.antiDpiEnabled)
        }
        root.put("preferences", prefsObj)
        root.put("profiles", JSONArray(ConfigStore.serializeProfiles(snapshot.profiles)))
        root.put("subscriptions", JSONArray(ConfigStore.serializeSubscriptions(snapshot.subscriptions)))
        if (!snapshot.activeProfileId.isNullOrBlank()) {
            root.put("activeProfileId", snapshot.activeProfileId)
        }
        root.put("routingConfig", JSONObject(RoutingStore.serialize(snapshot.routingConfig)))
        return root.toString(2)
    }

    const val MAX_BACKUP_CHARS = 16 * 1024 * 1024

    fun parseFromJson(text: String): BackupSnapshot? {
        if (text.length > MAX_BACKUP_CHARS) return null
        val trimmed = text.trim()
        if (!trimmed.startsWith("{") || !trimmed.contains("\"$MARKER_KEY\"")) return null
        return runCatching {
            val root = JSONObject(trimmed)
            if (root.optInt(MARKER_KEY, 0) <= 0) return null

            val prefsObj = root.optJSONObject("preferences")
            val prefs = PreferencesSnapshot(
                language = prefsObj?.optString("language", Lang.EN.code) ?: Lang.EN.code,
                theme = prefsObj?.optString("theme", AppTheme.CYBER_NEON.key) ?: AppTheme.CYBER_NEON.key,
                fontScale = prefsObj?.optString("fontScale", FontScaleOption.NORMAL.key) ?: FontScaleOption.NORMAL.key,
                vpnBypassIr = prefsObj?.optBoolean("vpnBypassIr", true) ?: true,
                vpnDnsIp = prefsObj?.optString("vpnDnsIp", "1.1.1.1") ?: "1.1.1.1",
                sniSpoofEnabled = prefsObj?.optBoolean("sniSpoofEnabled", false) ?: false,
                sniSpoofDomain = prefsObj?.optString("sniSpoofDomain", "speed.cloudflare.com") ?: "speed.cloudflare.com",
                sniSpoofOverrideIp = prefsObj?.optString("sniSpoofOverrideIp", "") ?: "",
                antiDpiEnabled = prefsObj?.optBoolean("antiDpiEnabled", true) ?: true,
            )

            val profilesArr = root.optJSONArray("profiles")?.toString() ?: "[]"
            val subsArr = root.optJSONArray("subscriptions")?.toString() ?: "[]"
            val routingJson = root.optJSONObject("routingConfig")?.toString() ?: "{}"

            BackupSnapshot(
                preferences = prefs,
                profiles = ConfigStore.deserializeProfiles(profilesArr),
                subscriptions = ConfigStore.deserializeSubscriptions(subsArr),
                activeProfileId = root.optString("activeProfileId", "").ifBlank { null },
                routingConfig = RoutingStore.deserialize(routingJson),
            )
        }.getOrNull()
    }
}
