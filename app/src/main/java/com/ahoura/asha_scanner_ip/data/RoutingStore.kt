package com.ahoura.asha_scanner_ip.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.ahoura.asha_scanner_ip.core.model.RoutingAction
import com.ahoura.asha_scanner_ip.core.model.RoutingConfig
import com.ahoura.asha_scanner_ip.core.model.RoutingRule
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

private val Context.routingDataStore by preferencesDataStore(name = "asha_routing_rules")

/**
 * Persists user-configured Xray routing presets and custom domain/IP/port rules.
 */
class RoutingStore(private val context: Context) {

    private val keyRoutingJson = stringPreferencesKey("routing_config_json")

    private val safeFlow = context.routingDataStore.data
        .catch { ex ->
            if (ex is kotlinx.coroutines.CancellationException) throw ex
            if (ex is IOException) emit(emptyPreferences()) else throw ex
        }

    val routingConfig: Flow<RoutingConfig> = safeFlow.map { prefs ->
        val raw = prefs[keyRoutingJson]
        if (raw.isNullOrBlank()) RoutingConfig() else deserialize(raw)
    }

    suspend fun save(config: RoutingConfig) {
        runCatching {
            context.routingDataStore.edit { prefs ->
                prefs[keyRoutingJson] = serialize(config)
            }
        }
    }

    suspend fun update(transform: (RoutingConfig) -> RoutingConfig) {
        runCatching {
            context.routingDataStore.edit { prefs ->
                val cur = prefs[keyRoutingJson]?.takeIf { it.isNotBlank() }?.let(::deserialize) ?: RoutingConfig()
                prefs[keyRoutingJson] = serialize(transform(cur))
            }
        }
    }

    companion object {
        fun serialize(config: RoutingConfig): String {
            val root = JSONObject()
            root.put("bypassLan", config.bypassLan)
            root.put("blockAds", config.blockAds)
            root.put("blockBitTorrent", config.blockBitTorrent)
            root.put("blockQuic", config.blockQuic)
            val arr = JSONArray()
            for (r in config.customRules) {
                arr.put(JSONObject().apply {
                    put("id", r.id)
                    put("label", r.label)
                    put("enabled", r.enabled)
                    put("action", r.action.outboundTag)
                    put("domains", JSONArray(r.domains))
                    put("ips", JSONArray(r.ips))
                    put("port", r.port)
                    put("network", r.network)
                    put("protocols", JSONArray(r.protocols))
                })
            }
            root.put("customRules", arr)
            return root.toString()
        }

        fun deserialize(json: String): RoutingConfig {
            return runCatching {
                val root = JSONObject(json)
                val rules = mutableListOf<RoutingRule>()
                val arr = root.optJSONArray("customRules")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        rules.add(
                            RoutingRule(
                                id = o.optString("id").ifBlank { java.util.UUID.randomUUID().toString() },
                                label = o.optString("label", "Rule"),
                                enabled = o.optBoolean("enabled", true),
                                action = RoutingAction.fromTag(o.optString("action")),
                                domains = jsonArrayStrings(o.optJSONArray("domains")),
                                ips = jsonArrayStrings(o.optJSONArray("ips")),
                                port = o.optString("port", ""),
                                network = o.optString("network", ""),
                                protocols = jsonArrayStrings(o.optJSONArray("protocols")),
                            )
                        )
                    }
                }
                RoutingConfig(
                    bypassLan = root.optBoolean("bypassLan", true),
                    blockAds = root.optBoolean("blockAds", false),
                    blockBitTorrent = root.optBoolean("blockBitTorrent", false),
                    blockQuic = root.optBoolean("blockQuic", false),
                    customRules = rules,
                )
            }.getOrDefault(RoutingConfig())
        }

        private fun jsonArrayStrings(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            val out = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                val v = arr.optString(i).trim()
                if (v.isNotEmpty()) out.add(v)
            }
            return out
        }
    }
}
