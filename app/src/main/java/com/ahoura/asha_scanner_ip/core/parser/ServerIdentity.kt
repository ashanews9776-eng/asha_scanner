package com.ahoura.asha_scanner_ip.core.parser

import com.ahoura.asha_scanner_ip.core.validator.ImportedListeners
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.util.Base64

/**
 * Computes a canonical identity key for a proxy link or raw Xray JSON config
 * based on its actual connection settings rather than cosmetic remarks/names.
 *
 * Ported from ZedSecure (`ServerIdentity.kt`) so duplicate servers across
 * batch imports and subscription updates are cleanly detected even when their
 * `#remark` or `ps` label changes.
 */
object ServerIdentity {

    private val SCHEME_ALIASES = mapOf(
        "hy2" to "hysteria2",
        "socks5" to "socks",
        "socks5h" to "socks",
        "wg" to "wireguard",
    )

    private val REMARK_KEYS = setOf("remark", "remarks")

    private val DEFAULT_PARAMS = setOf(
        "encryption=none",
        "headertype=none",
        "security=none",
        "type=tcp",
    )

    private val VMESS_SKIP = setOf("ps", "remark", "remarks", "v")
    private val VMESS_HOSTS = setOf("add", "host", "sni")
    private val USERINFO_BASE64 = setOf("ss", "socks", "http", "https")
    private val BASE64_CHARS = Regex("^[A-Za-z0-9+/=_-]+$")

    fun ofRaw(raw: String): String {
        val trimmed = raw.trim().trim('\uFEFF')
        if (trimmed.isEmpty()) return ""
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return canonicalJson(trimmed, REMARK_KEYS)
        }
        if (ProxyParser.looksLikeWireguardConf(trimmed)) {
            val parsed = runCatching { ProxyParser.parseWireguardConf(trimmed) }.getOrNull()
            if (parsed != null) {
                return "wireguard://${parsed.wgPrivateKey}@${parsed.address.lowercase()}:${parsed.port}?pbk=${parsed.wgPublicKey}"
            }
        }
        return link(trimmed)
    }

    fun link(raw: String): String {
        val trimmed = raw.trim()
        val cut = trimmed.indexOf("://")
        if (cut <= 0) return trimmed
        val scheme = trimmed.substring(0, cut).lowercase().let { SCHEME_ALIASES[it] ?: it }
        val rest = trimmed.substring(cut + 3).substringBefore('#')
        if (scheme == "vmess") vmess(rest)?.let { return it }

        val params = rest.substringAfter('?', "").split('&').asSequence()
            .filter { it.isNotBlank() }
            .map {
                percentDecode(it.substringBefore('=')).lowercase() to
                    percentDecode(it.substringAfter('=', ""))
            }
            .filter { (key, value) ->
                value.isNotEmpty() && key !in REMARK_KEYS && "$key=${value.lowercase()}" !in DEFAULT_PARAMS
            }
            .sortedWith(compareBy({ it.first }, { it.second }))
            .joinToString("&") { (key, value) -> "$key=$value" }

        val authority = authority(scheme, rest.substringBefore('?').trimEnd('/'))
        return "$scheme://$authority" + if (params.isEmpty()) "" else "?$params"
    }

    private fun authority(scheme: String, value: String): String {
        val at = value.lastIndexOf('@')
        if (at < 0) {
            if (scheme == "ss") decoded(value)?.takeIf { '@' in it }?.let { return authority(scheme, it) }
            return value.lowercase()
        }
        var user = percentDecode(value.substring(0, at))
        if (scheme in USERINFO_BASE64) decoded(user)?.takeIf { ':' in it }?.let { user = it }
        return user + "@" + value.substring(at + 1).lowercase()
    }

    private fun vmess(rest: String): String? {
        val text = decoded(rest.trim()) ?: return null
        val obj = runCatching { JSONObject(text) }.getOrNull() ?: return null
        val fields = mutableListOf<Pair<String, String>>()
        val it = obj.keys()
        while (it.hasNext()) {
            val key = it.next()
            val name = key.lowercase()
            if (name in VMESS_SKIP || obj.isNull(key)) continue
            val content = obj.opt(key)?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            if (name == "aid" && content == "0") continue
            fields += name to if (name in VMESS_HOSTS) content.lowercase() else content
        }
        val sorted = fields.sortedBy { it.first }.joinToString("&") { (k, v) -> "$k=$v" }
        return "vmess://$sorted"
    }

    private fun canonicalJson(text: String, drop: Set<String>): String {
        val stripped = ImportedListeners.stripJsonComments(text)
        val root = runCatching { JSONObject(stripped) }.getOrNull() ?: return text.trim()
        return canonicalElement(root, drop)
    }

    private fun canonicalElement(value: Any?, dropTopKeys: Set<String> = emptySet()): String = when (value) {
        is JSONObject -> {
            val keys = mutableListOf<String>()
            val it = value.keys()
            while (it.hasNext()) {
                val k = it.next()
                if (k !in dropTopKeys) keys += k
            }
            keys.sort()
            keys.joinToString(",", "{", "}") { k ->
                JSONObject.quote(k) + ":" + canonicalElement(value.opt(k))
            }
        }
        is JSONArray -> {
            (0 until value.length()).joinToString(",", "[", "]") { idx ->
                canonicalElement(value.opt(idx))
            }
        }
        is String -> JSONObject.quote(value)
        else -> value?.toString() ?: "null"
    }

    private fun percentDecode(s: String): String =
        runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault(s)

    private fun decoded(value: String): String? {
        if (value.isEmpty() || !BASE64_CHARS.matches(value)) return null
        val cleaned = value.replace('-', '+').replace('_', '/')
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        val text = runCatching {
            android.util.Base64.decode(padded, android.util.Base64.DEFAULT).toString(Charsets.UTF_8)
        }.recoverCatching {
            Base64.getDecoder().decode(padded).toString(Charsets.UTF_8)
        }.getOrNull() ?: return null
        return text.takeIf { it.isNotEmpty() && it.none { c -> c.isISOControl() && c != '\n' && c != '\r' && c != '\t' } && '\uFFFD' !in it }
    }
}
