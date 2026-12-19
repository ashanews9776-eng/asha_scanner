package com.ahoura.asha_scanner_ip.core.validator

import org.json.JSONArray
import org.json.JSONObject

/**
 * Hardens imported Raw Xray JSON configs so listeners stay bound to loopback
 * (`127.0.0.1`) unless LAN sharing is explicitly enabled, and strips JSONC
 * comments (`//` and `/* */`) commonly found in shared Iranian configs.
 *
 * Ported from ZedSecure (`ImportedListeners.kt` / `Jsonc.kt`).
 */
object ImportedListeners {
    private const val LOOPBACK = "127.0.0.1"
    private const val BROWSER_DIALER = "XRAY_BROWSER_DIALER"
    private val WINDOWS_PATH = Regex("^[A-Za-z]:[\\\\/]")

    fun isLoopback(host: String): Boolean {
        val name = host.trim().removePrefix("[").removeSuffix("]").lowercase()
        if (name == "localhost" || name == "::1") return true
        val parts = name.split('.')
        return parts.size == 4 && parts[0] == "127" &&
            parts.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true }
    }

    private fun isSocketPath(value: String): Boolean =
        value.startsWith("/") || value.startsWith("@") || WINDOWS_PATH.containsMatchIn(value)

    /**
     * Strips `//` line comments and `/* ... */` block comments outside JSON strings.
     */
    fun stripJsonComments(input: String): String {
        val sb = StringBuilder(input.length)
        var i = 0
        var inString = false
        var escaped = false
        while (i < input.length) {
            val c = input[i]
            if (inString) {
                sb.append(c)
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
                i++
            } else {
                if (c == '"') {
                    inString = true
                    sb.append(c)
                    i++
                } else if (c == '/' && i + 1 < input.length && input[i + 1] == '/') {
                    i += 2
                    while (i < input.length && input[i] != '\n' && input[i] != '\r') i++
                } else if (c == '/' && i + 1 < input.length && input[i + 1] == '*') {
                    i += 2
                    while (i + 1 < input.length && !(input[i] == '*' && input[i + 1] == '/')) i++
                    i = (i + 2).coerceAtMost(input.length)
                } else {
                    sb.append(c)
                    i++
                }
            }
        }
        return sb.toString()
    }

    /**
     * Rewrites non-loopback listeners in `inbounds`, `api`, `metrics`, and
     * `env.XRAY_BROWSER_DIALER` to `127.0.0.1` so imported configs cannot expose
     * open proxies on the local network without user opt-in.
     */
    fun clampXrayToLoopback(root: JSONObject): JSONObject {
        root.optJSONArray("inbounds")?.let { inbounds ->
            for (i in 0 until inbounds.length()) {
                val inbound = inbounds.optJSONObject(i) ?: continue
                val proto = inbound.optString("protocol", "").lowercase()
                if (proto == "tun") continue
                val listen = inbound.optString("listen", "").trim()
                if (listen.isEmpty() || (!isLoopback(listen) && !isSocketPath(listen))) {
                    inbound.put("listen", LOOPBACK)
                }
            }
        }
        for (sectionKey in listOf("api", "metrics")) {
            root.optJSONObject(sectionKey)?.let { sec ->
                val listen = sec.optString("listen", "").trim()
                if (listen.isNotEmpty() && !isSocketPath(listen)) {
                    sec.put("listen", clampHostPort(listen))
                }
            }
        }
        root.optJSONObject("env")?.let { env ->
            val keys = mutableListOf<String>()
            val it = env.keys()
            while (it.hasNext()) keys += it.next()
            for (k in keys) {
                if (k.trim().uppercase().replace('.', '_') == BROWSER_DIALER) {
                    val v = env.optString(k, "").trim()
                    if (v.isNotEmpty()) env.put(k, clampHostPort(v))
                }
            }
        }
        return root
    }

    /**
     * Quiets Xray access logs when logLevel is not `debug`/`info` so background
     * sessions don't burn CPU formatting per-connection access lines.
     */
    fun quietAccessLog(root: JSONObject) {
        val logObj = root.optJSONObject("log") ?: return
        var level = ""
        val it = logObj.keys()
        while (it.hasNext()) {
            val k = it.next()
            if (k.equals("loglevel", ignoreCase = true)) {
                level = logObj.optString(k, "").trim().lowercase()
                break
            }
        }
        if (level != "debug" && level != "info") {
            logObj.put("access", "none")
        }
    }

    private fun clampHostPort(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || isSocketPath(trimmed)) return LOOPBACK
        val host: String
        val port: String
        if (trimmed.startsWith("[")) {
            host = trimmed.substringAfter('[').substringBefore(']')
            port = trimmed.substringAfter("]:", "")
        } else if (trimmed.contains(':')) {
            host = trimmed.substringBeforeLast(':')
            port = trimmed.substringAfterLast(':')
        } else {
            host = trimmed
            port = ""
        }
        if (isLoopback(host)) return trimmed
        return if (port.isNotEmpty()) "$LOOPBACK:$port" else LOOPBACK
    }
}
