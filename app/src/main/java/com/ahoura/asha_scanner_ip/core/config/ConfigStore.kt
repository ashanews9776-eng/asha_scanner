package com.ahoura.asha_scanner_ip.core.config

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.vpn.Subscription
import com.ahoura.asha_scanner_ip.core.vpn.VpnProfile
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

private val Context.configDataStore by preferencesDataStore(name = "asha_vpn_configs")

/**
 * Manages persistence for imported VPN profiles, remote subscriptions,
 * proxy-chain links, and active selection.
 */
class ConfigStore(private val context: Context) {

    private val keyProfilesJson = stringPreferencesKey("profiles_json")
    private val keyActiveProfileId = stringPreferencesKey("active_profile_id")
    private val keySubscriptionsJson = stringPreferencesKey("subscriptions_json")

    private val safeConfigFlow = context.configDataStore.data
        .catch { exception ->
            if (exception is kotlinx.coroutines.CancellationException) throw exception
            if (exception is java.io.IOException) {
                emit(emptyPreferences())
            } else {
                throw exception
            }
        }

    val profiles: Flow<List<VpnProfile>> = safeConfigFlow.map { prefs ->
        deserializeProfiles(prefs[keyProfilesJson] ?: "[]")
    }

    val subscriptions: Flow<List<Subscription>> = safeConfigFlow.map { prefs ->
        deserializeSubscriptions(prefs[keySubscriptionsJson] ?: "[]")
    }

    val activeProfileId: Flow<String?> = safeConfigFlow.map { prefs ->
        prefs[keyActiveProfileId]
    }

    val activeProfile: Flow<VpnProfile?> = combine(profiles, activeProfileId) { list, id ->
        list.firstOrNull { it.id == id } ?: list.firstOrNull()
    }

    suspend fun addProfile(
        rawLink: String,
        customName: String? = null,
        cleanIp: String? = null,
        subscriptionId: String? = null,
    ): VpnProfile {
        val proxy = ProxyParser.parse(rawLink)
        val name = customName?.ifBlank { null }
            ?: proxy.remark.ifBlank { "${proxy.protocol.displayTag} - ${proxy.address}" }
        val profile = VpnProfile(
            id = UUID.randomUUID().toString(),
            name = name,
            raw = rawLink.trim(),
            proxy = proxy,
            cleanIp = cleanIp?.ifBlank { null },
            subscriptionId = subscriptionId,
        )
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                list.add(0, profile)
                prefs[keyProfilesJson] = serializeProfiles(list)
                if (prefs[keyActiveProfileId].isNullOrBlank()) {
                    prefs[keyActiveProfileId] = profile.id
                }
            }
        }
        return profile
    }

    /**
     * Imports multiple links/configs at once, deduplicating against both the
     * incoming batch and already saved profiles by canonical [ServerIdentity]
     * (ZedSecure adc83c4), returning how many new servers were added.
     */
    suspend fun addProfilesBatch(rawLinks: List<String>, customName: String? = null): Int {
        if (rawLinks.isEmpty()) return 0
        var addedCount = 0
        runCatching {
            context.configDataStore.edit { prefs ->
                val existing = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                val seenIds = existing.mapTo(HashSet()) {
                    com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(it.raw).ifBlank { it.raw }
                }
                val created = mutableListOf<VpnProfile>()
                rawLinks.forEachIndexed { idx, raw ->
                    val trimmed = raw.trim()
                    val identity = com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(trimmed).ifBlank { trimmed }
                    if (!seenIds.add(identity)) return@forEachIndexed
                    val proxy = runCatching { ProxyParser.parse(trimmed) }.getOrNull() ?: return@forEachIndexed
                    val baseName = if (rawLinks.size == 1 && !customName.isNullOrBlank()) {
                        customName.trim()
                    } else if (!customName.isNullOrBlank()) {
                        "${customName.trim()} #${idx + 1}"
                    } else {
                        proxy.remark.ifBlank { "${proxy.protocol.displayTag} - ${proxy.address}" }
                    }
                    created += VpnProfile(
                        id = UUID.randomUUID().toString(),
                        name = baseName,
                        raw = trimmed,
                        proxy = proxy,
                    )
                }
                if (created.isNotEmpty()) {
                    existing.addAll(0, created)
                    prefs[keyProfilesJson] = serializeProfiles(existing)
                    if (prefs[keyActiveProfileId].isNullOrBlank()) {
                        prefs[keyActiveProfileId] = created.first().id
                    }
                    addedCount = created.size
                }
            }
        }
        return addedCount
    }

    /**
     * Automatically adds 6 optimized Aether smart profiles to the store
     * (MASQUE, MASQUE with a German exit via Aether v2.5's --handshake-via,
     * WOM, WireGuard, GOOL, MIM) without requiring manual link creation.
     */
    suspend fun addAutoAetherProfiles(): List<VpnProfile> {
        val templates = listOf(
            Triple("🚀 Aether MASQUE (QUIC H3)", "masque", "aether://?protocol=masque&transport=h3&scan=balanced#Aether%20MASQUE"),
            Triple("🇩🇪 Aether MASQUE · Germany exit", "masque", "aether://?protocol=masque&transport=h3&scan=balanced&via=DE#Aether%20MASQUE%20DE"),
            Triple("🛡️ Aether WOM (WireGuard over MASQUE)", "wom", "aether://?protocol=wom&transport=h3&scan=balanced#Aether%20WOM"),
            Triple("🔑 Aether WireGuard (Anti-DPI)", "wireguard", "aether://?protocol=wg&scan=balanced#Aether%20WireGuard"),
            Triple("🔄 Aether GOOL (WARP-in-WARP)", "gool", "aether://?protocol=gool&scan=balanced#Aether%20GOOL"),
            Triple("🎭 Aether MIM (MASQUE-in-MASQUE)", "mim", "aether://?protocol=mim&transport=h3&scan=balanced#Aether%20MIM"),
        )
        val added = mutableListOf<VpnProfile>()
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                for ((title, _, uri) in templates) {
                    if (list.none { it.name == title || it.raw == uri }) {
                        val proxy = runCatching { ProxyParser.parse(uri) }.getOrNull() ?: continue
                        val prof = VpnProfile(
                            id = UUID.randomUUID().toString(),
                            name = title,
                            raw = uri,
                            proxy = proxy,
                            cleanIp = null,
                        )
                        list.add(prof)
                        added.add(prof)
                    }
                }
                if (added.isNotEmpty()) {
                    prefs[keyProfilesJson] = serializeProfiles(list)
                    if (prefs[keyActiveProfileId].isNullOrBlank()) {
                        prefs[keyActiveProfileId] = list.firstOrNull()?.id ?: ""
                    }
                }
            }
        }
        return added
    }

    suspend fun updateProfile(profile: VpnProfile) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                val idx = list.indexOfFirst { it.id == profile.id }
                if (idx >= 0) {
                    list[idx] = profile
                    prefs[keyProfilesJson] = serializeProfiles(list)
                }
            }
        }
    }

    suspend fun deleteProfile(id: String) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                list.removeAll { it.id == id }
                // Clear dangling chain references pointing at the deleted profile
                for (i in list.indices) {
                    if (list[i].chainViaProfileId == id) {
                        list[i] = list[i].copy(chainViaProfileId = null)
                    }
                }
                prefs[keyProfilesJson] = serializeProfiles(list)
                if (prefs[keyActiveProfileId] == id) {
                    prefs[keyActiveProfileId] = list.firstOrNull()?.id ?: ""
                }
            }
        }
    }

    suspend fun setActiveProfileId(id: String) {
        runCatching {
            context.configDataStore.edit { prefs ->
                prefs[keyActiveProfileId] = id
            }
        }
    }

    suspend fun setChainViaProfile(profileId: String, relayProfileId: String?) {
        val cleanRelay = relayProfileId?.takeIf { it.isNotBlank() && it != profileId }
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                val idx = list.indexOfFirst { it.id == profileId }
                if (idx >= 0) {
                    list[idx] = list[idx].copy(chainViaProfileId = cleanRelay)
                    prefs[keyProfilesJson] = serializeProfiles(list)
                }
            }
        }
    }

    suspend fun updateCleanIp(profileId: String, cleanIp: String?) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                val idx = list.indexOfFirst { it.id == profileId }
                if (idx >= 0) {
                    list[idx] = list[idx].copy(cleanIp = cleanIp?.ifBlank { null })
                    prefs[keyProfilesJson] = serializeProfiles(list)
                }
            }
        }
    }

    suspend fun updatePing(profileId: String, pingMs: Long?) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").toMutableList()
                val idx = list.indexOfFirst { it.id == profileId }
                if (idx >= 0) {
                    list[idx] = list[idx].copy(pingMs = pingMs)
                    prefs[keyProfilesJson] = serializeProfiles(list)
                }
            }
        }
    }

    /** Batch-updates measured ping latencies and optionally sorts profiles fastest-first. */
    suspend fun updatePingsBatch(results: Map<String, Long?>, sortByFastest: Boolean = true) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val list = deserializeProfiles(prefs[keyProfilesJson] ?: "[]").map { p ->
                    if (results.containsKey(p.id)) p.copy(pingMs = results[p.id]) else p
                }
                val finalList = if (sortByFastest) {
                    list.sortedWith(compareBy<VpnProfile> { it.pingMs == null || it.pingMs <= 0L }.thenBy { it.pingMs ?: Long.MAX_VALUE })
                } else {
                    list
                }
                prefs[keyProfilesJson] = serializeProfiles(finalList)
            }
        }
    }

    // ── Subscriptions ────────────────────────────────────────────────────────

    suspend fun upsertSubscription(sub: Subscription) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val subs = deserializeSubscriptions(prefs[keySubscriptionsJson] ?: "[]").toMutableList()
                val idx = subs.indexOfFirst { it.id == sub.id }
                if (idx >= 0) subs[idx] = sub else subs.add(0, sub)
                prefs[keySubscriptionsJson] = serializeSubscriptions(subs)
            }
        }
    }

    /**
     * Replaces all profiles owned by [subscriptionId] with [rawLinks], preserving
     * manually added profiles, other subscriptions, and any per-server clean IP /
     * chain selection / active selection for servers whose [ServerIdentity] stayed
     * the same across the refresh.
     */
    suspend fun replaceSubscriptionProfiles(subscriptionId: String, rawLinks: List<String>): List<VpnProfile> {
        var finalImported: List<VpnProfile> = emptyList()
        runCatching {
            context.configDataStore.edit { prefs ->
                val existing = deserializeProfiles(prefs[keyProfilesJson] ?: "[]")
                val oldActiveId = prefs[keyActiveProfileId]
                val previousOwned = existing.filter { it.subscriptionId == subscriptionId }
                val prevByIdentity = previousOwned.associateBy {
                    com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(it.raw).ifBlank { it.raw }
                }

                val seen = HashSet<String>()
                val imported = rawLinks.mapNotNull { raw ->
                    val trimmed = raw.trim()
                    val identity = com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(trimmed).ifBlank { trimmed }
                    if (!seen.add(identity)) return@mapNotNull null
                    val proxy = runCatching { ProxyParser.parse(trimmed) }.getOrNull() ?: return@mapNotNull null
                    val prev = prevByIdentity[identity]
                    VpnProfile(
                        id = prev?.id ?: UUID.randomUUID().toString(),
                        name = proxy.remark.ifBlank { "${proxy.protocol.displayTag} - ${proxy.address}" },
                        raw = trimmed,
                        proxy = proxy,
                        cleanIp = prev?.cleanIp,
                        pingMs = prev?.pingMs,
                        subscriptionId = subscriptionId,
                        chainViaProfileId = prev?.chainViaProfileId,
                    )
                }
                finalImported = imported
                val kept = existing.filterNot { it.subscriptionId == subscriptionId }
                val merged = imported + kept
                prefs[keyProfilesJson] = serializeProfiles(merged)
                if (oldActiveId.isNullOrBlank() || merged.none { it.id == oldActiveId }) {
                    prefs[keyActiveProfileId] = merged.firstOrNull()?.id ?: ""
                }
            }
        }
        return finalImported
    }

    suspend fun deleteSubscription(subscriptionId: String) {
        runCatching {
            context.configDataStore.edit { prefs ->
                val subs = deserializeSubscriptions(prefs[keySubscriptionsJson] ?: "[]").toMutableList()
                subs.removeAll { it.id == subscriptionId }
                prefs[keySubscriptionsJson] = serializeSubscriptions(subs)

                val keptProfiles = deserializeProfiles(prefs[keyProfilesJson] ?: "[]")
                    .filterNot { it.subscriptionId == subscriptionId }
                prefs[keyProfilesJson] = serializeProfiles(keptProfiles)
                val activeId = prefs[keyActiveProfileId]
                if (activeId != null && keptProfiles.none { it.id == activeId }) {
                    prefs[keyActiveProfileId] = keptProfiles.firstOrNull()?.id ?: ""
                }
            }
        }
    }

    /** Replaces profiles & subscriptions from a backup restore snapshot. */
    suspend fun restoreFromBackup(
        newProfiles: List<VpnProfile>,
        newSubscriptions: List<Subscription>,
        activeId: String?,
    ) {
        runCatching {
            context.configDataStore.edit { prefs ->
                prefs[keyProfilesJson] = serializeProfiles(newProfiles)
                prefs[keySubscriptionsJson] = serializeSubscriptions(newSubscriptions)
                val resolvedActive = activeId?.takeIf { id -> newProfiles.any { it.id == id } }
                    ?: newProfiles.firstOrNull()?.id.orEmpty()
                prefs[keyActiveProfileId] = resolvedActive
            }
        }
    }

    companion object {
        fun serializeProfiles(list: List<VpnProfile>): String {
            val array = JSONArray()
            for (p in list) {
                val obj = JSONObject()
                obj.put("id", p.id)
                obj.put("name", p.name)
                obj.put("raw", p.raw)
                if (p.cleanIp != null) obj.put("cleanIp", p.cleanIp)
                if (p.pingMs != null) obj.put("pingMs", p.pingMs)
                obj.put("timestamp", p.timestamp)
                if (p.subscriptionId != null) obj.put("subscriptionId", p.subscriptionId)
                if (p.chainViaProfileId != null) obj.put("chainViaProfileId", p.chainViaProfileId)
                array.put(obj)
            }
            return array.toString()
        }

        fun deserializeProfiles(json: String): List<VpnProfile> {
            val result = mutableListOf<VpnProfile>()
            val array = runCatching { JSONArray(json) }.getOrNull() ?: return result
            // ZedSecure f1be7a0: salvage every valid entry even if one saved
            // profile is damaged or fails to parse.
            for (i in 0 until array.length()) {
                runCatching {
                    val obj = array.optJSONObject(i) ?: return@runCatching
                    val raw = obj.optString("raw", "")
                    if (raw.isBlank()) return@runCatching
                    val proxy = ProxyParser.parse(raw)
                    val id = obj.optString("id", "").ifBlank { UUID.randomUUID().toString() }
                    result.add(
                        VpnProfile(
                            id = id,
                            name = obj.optString("name", proxy.remark).ifBlank { proxy.remark },
                            raw = raw,
                            proxy = proxy,
                            cleanIp = if (obj.has("cleanIp") && !obj.isNull("cleanIp")) obj.optString("cleanIp").ifBlank { null } else null,
                            pingMs = if (obj.has("pingMs") && !obj.isNull("pingMs")) obj.optLong("pingMs") else null,
                            timestamp = obj.optLong("timestamp", 0L),
                            subscriptionId = if (obj.has("subscriptionId") && !obj.isNull("subscriptionId")) obj.optString("subscriptionId").ifBlank { null } else null,
                            chainViaProfileId = if (obj.has("chainViaProfileId") && !obj.isNull("chainViaProfileId")) obj.optString("chainViaProfileId").ifBlank { null } else null,
                        )
                    )
                }
            }
            return result
        }

        fun serializeSubscriptions(list: List<Subscription>): String {
            val array = JSONArray()
            for (sub in list) {
                val obj = JSONObject()
                obj.put("id", sub.id)
                obj.put("name", sub.name)
                obj.put("url", sub.url)
                obj.put("enabled", sub.enabled)
                obj.put("lastUpdated", sub.lastUpdated)
                obj.put("serverCount", sub.serverCount)
                if (sub.upload != null) obj.put("upload", sub.upload)
                if (sub.download != null) obj.put("download", sub.download)
                if (sub.total != null) obj.put("total", sub.total)
                if (sub.expireAt != null) obj.put("expireAt", sub.expireAt)
                if (sub.title != null) obj.put("title", sub.title)
                if (sub.updateIntervalHours != null) obj.put("updateIntervalHours", sub.updateIntervalHours)
                if (sub.userAgent.isNotBlank()) obj.put("userAgent", sub.userAgent)
                array.put(obj)
            }
            return array.toString()
        }

        fun deserializeSubscriptions(json: String): List<Subscription> {
            val result = mutableListOf<Subscription>()
            val array = runCatching { JSONArray(json) }.getOrNull() ?: return result
            for (i in 0 until array.length()) {
                runCatching {
                    val obj = array.optJSONObject(i) ?: return@runCatching
                    val url = obj.optString("url", "")
                    if (url.isBlank()) return@runCatching
                    result.add(
                        Subscription(
                            id = obj.optString("id", "").ifBlank { UUID.randomUUID().toString() },
                            name = obj.optString("name", ""),
                            url = url,
                            enabled = obj.optBoolean("enabled", true),
                            lastUpdated = obj.optLong("lastUpdated", 0L),
                            serverCount = obj.optInt("serverCount", 0),
                            upload = if (obj.has("upload") && !obj.isNull("upload")) obj.optLong("upload") else null,
                            download = if (obj.has("download") && !obj.isNull("download")) obj.optLong("download") else null,
                            total = if (obj.has("total") && !obj.isNull("total")) obj.optLong("total") else null,
                            expireAt = if (obj.has("expireAt") && !obj.isNull("expireAt")) obj.optLong("expireAt") else null,
                            title = if (obj.has("title") && !obj.isNull("title")) obj.optString("title").ifBlank { null } else null,
                            updateIntervalHours = if (obj.has("updateIntervalHours") && !obj.isNull("updateIntervalHours")) obj.optInt("updateIntervalHours") else null,
                            userAgent = obj.optString("userAgent", ""),
                        )
                    )
                }
            }
            return result
        }
    }
}
