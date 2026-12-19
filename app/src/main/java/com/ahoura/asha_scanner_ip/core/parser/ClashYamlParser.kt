package com.ahoura.asha_scanner_ip.core.parser

import org.json.JSONObject
import java.net.URLEncoder
import java.util.Base64

/**
 * Lightweight, zero-dependency Clash / Mihomo YAML proxy importer.
 *
 * Parses the `proxies:` (or legacy `Proxy:`) section of Clash/Mihomo YAML
 * subscriptions and pasted configs — supporting both block-style YAML lists
 * (`- name: ...`) and inline flow-mapping entries (`- {name: ..., type: ...}`)
 * — and converts supported entries (`vless`, `vmess`, `trojan`, `ss`,
 * `hysteria2`/`hy2`, `wireguard`/`wg`, `socks5`, `http`) into standard share
 * links consumable by [ProxyParser].
 *
 * Inspired by ZedSecure's `ClashYaml.kt` (`cb0ad38` + `8f7583b`), including
 * the guard that prevents plain link lists from ever being misread as YAML.
 */
object ClashYamlParser {

    private val PROXIES_HEADER = Regex("(?m)^[ \\t]*(proxies|Proxy)[ \\t]*:[ \\t]*(#.*)?$")

    fun looksLike(text: String): Boolean {
        val body = text.removePrefix("\uFEFF")
        val head = body.trimStart()
        if (head.startsWith("{") || head.startsWith("[")) return false
        if (!PROXIES_HEADER.containsMatchIn(body)) return false
        // Guard from ZedSecure 8f7583b: never misread plain share-link lists as Clash YAML.
        val hasDirectLinks = body.lineSequence()
            .take(50)
            .any { line ->
                val t = line.trim()
                t.isNotEmpty() && !t.startsWith("#") && ProxyParser.isSupported(t)
            }
        return !hasDirectLinks
    }

    fun extractLinks(text: String): List<String> {
        if (!looksLike(text)) return emptyList()
        val entries = parseProxyEntries(text.removePrefix("\uFEFF"))
        if (entries.isEmpty()) return emptyList()
        return entries.mapNotNull { entry ->
            runCatching { convertEntry(entry) }.getOrNull()
        }
    }

    /**
     * Parses YAML list items under `proxies:` / `Proxy:` into nested Map/List/String structures.
     */
    internal fun parseProxyEntries(yaml: String): List<Map<String, Any?>> {
        val lines = yaml.lines()
        val headerIdx = lines.indexOfFirst { PROXIES_HEADER.matches(it) }
        if (headerIdx < 0) return emptyList()
        val headerIndent = indentOf(lines[headerIdx])

        val items = mutableListOf<Map<String, Any?>>()
        var i = headerIdx + 1

        while (i < lines.size) {
            val raw = lines[i]
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                i++
                continue
            }
            val ind = indentOf(raw)
            // Next top-level section reached (e.g. `proxy-groups:` or `rules:`)
            if (ind <= headerIndent && !trimmed.startsWith("-")) break

            if (trimmed.startsWith("-")) {
                val afterDash = trimmed.drop(1).trim()
                if (afterDash.startsWith("{")) {
                    // Inline flow map (possibly spanning multiple lines until closing `}`)
                    val buf = StringBuilder(afterDash)
                    while (!isBalancedBraces(buf.toString()) && i + 1 < lines.size) {
                        i++
                        buf.append(' ').append(lines[i].trim())
                    }
                    parseFlowMap(buf.toString())?.let { items += it }
                    i++
                } else {
                    // Block-style YAML mapping item
                    val itemIndent = ind
                    val blockLines = mutableListOf<String>()
                    if (afterDash.isNotEmpty()) {
                        // First key/value sits on the same line as `- `
                        val fakeIndent = " ".repeat(itemIndent + 2)
                        blockLines += fakeIndent + afterDash
                    }
                    i++
                    while (i < lines.size) {
                        val nextRaw = lines[i]
                        val nextTrim = nextRaw.trim()
                        if (nextTrim.isEmpty() || nextTrim.startsWith("#")) {
                            i++
                            continue
                        }
                        val nextInd = indentOf(nextRaw)
                        if (nextInd < itemIndent) break
                        if (nextInd == itemIndent && nextTrim.startsWith("-")) break
                        if (nextInd <= headerIndent && !nextTrim.startsWith("-")) break
                        blockLines += nextRaw
                        i++
                    }
                    val parsed = parseBlockMap(blockLines)
                    if (parsed.isNotEmpty()) items += parsed
                }
            } else {
                i++
            }
        }
        return items
    }

    private fun parseBlockMap(lines: List<String>): MutableMap<String, Any?> {
        val result = LinkedHashMap<String, Any?>()
        if (lines.isEmpty()) return result
        val baseIndent = lines.minOf { indentOf(it) }
        var i = 0
        while (i < lines.size) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                i++
                continue
            }
            val ind = indentOf(line)
            if (ind > baseIndent) {
                i++
                continue
            }
            val colon = indexOfUnquotedColon(trimmed)
            if (colon <= 0) {
                i++
                continue
            }
            val key = unquote(trimmed.substring(0, colon).trim())
            val valRaw = stripInlineComment(trimmed.substring(colon + 1)).trim()
            if (valRaw.isNotEmpty()) {
                result[key] = parseScalarOrFlow(valRaw)
                i++
            } else {
                // Collect indented child block (either nested map or list)
                val children = mutableListOf<String>()
                i++
                while (i < lines.size) {
                    val child = lines[i]
                    val cTrim = child.trim()
                    if (cTrim.isEmpty() || cTrim.startsWith("#")) {
                        i++
                        continue
                    }
                    if (indentOf(child) <= ind) break
                    children += child
                    i++
                }
                if (children.isNotEmpty()) {
                    val firstChild = children.first().trim()
                    result[key] = if (firstChild.startsWith("-")) {
                        parseBlockList(children)
                    } else {
                        parseBlockMap(children)
                    }
                }
            }
        }
        return result
    }

    private fun parseBlockList(lines: List<String>): List<Any?> {
        val out = mutableListOf<Any?>()
        var i = 0
        while (i < lines.size) {
            val trimmed = lines[i].trim()
            if (trimmed.startsWith("-")) {
                val after = trimmed.drop(1).trim()
                if (after.startsWith("{")) {
                    parseFlowMap(after)?.let { out += it }
                } else if (indexOfUnquotedColon(after) > 0) {
                    // Nested list of maps (e.g. WireGuard `peers:`)
                    val itemInd = indentOf(lines[i])
                    val sub = mutableListOf(" ".repeat(itemInd + 2) + after)
                    i++
                    while (i < lines.size && indentOf(lines[i]) > itemInd) {
                        sub += lines[i]
                        i++
                    }
                    out += parseBlockMap(sub)
                    continue
                } else if (after.isNotEmpty()) {
                    out += parseScalarOrFlow(stripInlineComment(after).trim())
                }
            }
            i++
        }
        return out
    }

    private fun parseScalarOrFlow(raw: String): Any? = when {
        raw.startsWith("{") && raw.endsWith("}") -> parseFlowMap(raw) ?: raw
        raw.startsWith("[") && raw.endsWith("]") -> parseFlowList(raw)
        else -> unquote(raw)
    }

    private fun parseFlowList(raw: String): List<Any?> {
        val inner = raw.removePrefix("[").removeSuffix("]").trim()
        if (inner.isEmpty()) return emptyList()
        return splitTopLevel(inner, ',').map { parseScalarOrFlow(it.trim()) }
    }

    private fun parseFlowMap(raw: String): Map<String, Any?>? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{")) return null
        val inner = trimmed.removePrefix("{").substringBeforeLast('}').trim()
        if (inner.isEmpty()) return emptyMap()
        val map = LinkedHashMap<String, Any?>()
        for (part in splitTopLevel(inner, ',')) {
            val p = part.trim()
            if (p.isEmpty()) continue
            val colon = indexOfUnquotedColon(p)
            if (colon <= 0) continue
            val k = unquote(p.substring(0, colon).trim())
            val v = p.substring(colon + 1).trim()
            map[k] = parseScalarOrFlow(v)
        }
        return map
    }

    private fun convertEntry(p: Map<String, Any?>): String? {
        val type = p.str("type")?.lowercase() ?: return null
        val merged = if ((type == "wireguard" || type == "wg") && p.str("server") == null) {
            mergeFirstPeer(p)
        } else {
            p
        }
        val server = merged.str("server")?.removePrefix("[")?.removeSuffix("]") ?: return null
        val ports = (merged.str("ports") ?: merged.str("port-range"))?.replace(" ", "")
        val port = merged.str("port")?.toIntOrNull()
            ?: ports?.split(',', '-')?.firstNotNullOfOrNull { it.trim().toIntOrNull() }
            ?: return null
        if (port !in 1..65535) return null
        val name = merged.str("name") ?: "$server:$port"

        return when (type) {
            "vless" -> buildVless(merged, name, server, port)
            "vmess" -> buildVmess(merged, name, server, port)
            "trojan" -> buildTrojan(merged, name, server, port)
            "ss", "shadowsocks" -> buildShadowsocks(merged, name, server, port)
            "hysteria2", "hy2" -> buildHysteria2(merged, name, server, port, ports)
            "wireguard", "wg" -> buildWireguard(merged, name, server, port)
            "socks5", "socks" -> buildUserPass("socks5", merged, name, server, port)
            "http" -> buildUserPass("http", merged, name, server, port)
            else -> null
        }
    }

    private fun buildVless(p: Map<String, Any?>, name: String, server: String, port: Int): String? {
        val uuid = p.str("uuid") ?: return null
        val q = LinkedHashMap<String, String>()
        q["encryption"] = p.str("encryption") ?: "none"
        p.str("flow")?.let { q["flow"] = it }

        val reality = p.map("reality-opts")
        val tls = p.bool("tls") == true
        when {
            reality != null -> {
                q["security"] = "reality"
                reality.str("public-key")?.let { q["pbk"] = it }
                reality.str("short-id")?.let { q["sid"] = it }
                reality.str("spider-x")?.let { q["spx"] = it }
            }
            tls -> q["security"] = "tls"
            else -> q["security"] = "none"
        }

        (p.str("servername") ?: p.str("sni"))?.let { q["sni"] = it }
        (p.str("client-fingerprint") ?: p.str("fingerprint"))?.let { q["fp"] = it }
        p.strList("alpn").takeIf { it.isNotEmpty() }?.let { q["alpn"] = it.joinToString(",") }
        if (p.bool("skip-cert-verify") == true) q["allowInsecure"] = "1"
        p.str("ech")?.let { q["ech"] = it }

        appendTransportParams(p, q)
        return "vless://${enc(uuid)}@${formatHost(server)}:$port?${encodeQuery(q)}#${enc(name)}"
    }

    private fun buildVmess(p: Map<String, Any?>, name: String, server: String, port: Int): String? {
        val uuid = p.str("uuid") ?: return null
        val net = normalizeNetwork(p.str("network"))
        val wsOpts = p.map("ws-opts")
        val grpcOpts = p.map("grpc-opts")
        val h2Opts = p.map("h2-opts") ?: p.map("http-opts")
        val xhttpOpts = p.map("xhttp-opts") ?: p.map("splithttp-opts")

        val host = wsOpts?.map("headers")?.str("Host")
            ?: wsOpts?.map("headers")?.str("host")
            ?: h2Opts?.strList("host")?.firstOrNull()
            ?: xhttpOpts?.str("host")
            ?: p.str("servername")
            ?: ""
        val path = when (net) {
            "ws", "httpupgrade" -> wsOpts?.str("path") ?: "/"
            "grpc" -> grpcOpts?.str("grpc-service-name") ?: ""
            "xhttp" -> xhttpOpts?.str("path") ?: "/"
            "h2", "http" -> h2Opts?.strList("path")?.firstOrNull() ?: h2Opts?.str("path") ?: "/"
            else -> "/"
        }
        val obj = JSONObject().apply {
            put("v", "2")
            put("ps", name)
            put("add", server)
            put("port", port.toString())
            put("id", uuid)
            put("aid", (p.str("alterId") ?: p.str("alter-id") ?: "0"))
            put("scy", p.str("cipher") ?: "auto")
            put("net", net)
            put("type", "none")
            put("host", host)
            put("path", path)
            put("tls", if (p.bool("tls") == true) "tls" else "")
            put("sni", p.str("servername") ?: p.str("sni") ?: host)
            (p.str("client-fingerprint") ?: p.str("fingerprint"))?.let { put("fp", it) }
            p.strList("alpn").takeIf { it.isNotEmpty() }?.let { put("alpn", it.joinToString(",")) }
            if (p.bool("skip-cert-verify") == true) put("allowInsecure", "1")
        }
        val encoded = Base64.getEncoder().encodeToString(obj.toString().toByteArray(Charsets.UTF_8))
        return "vmess://$encoded"
    }

    private fun buildTrojan(p: Map<String, Any?>, name: String, server: String, port: Int): String? {
        val password = p.str("password") ?: return null
        val q = LinkedHashMap<String, String>()
        val reality = p.map("reality-opts")
        if (reality != null) {
            q["security"] = "reality"
            reality.str("public-key")?.let { q["pbk"] = it }
            reality.str("short-id")?.let { q["sid"] = it }
            reality.str("spider-x")?.let { q["spx"] = it }
        } else {
            q["security"] = "tls"
        }
        (p.str("sni") ?: p.str("servername"))?.let { q["sni"] = it }
        (p.str("client-fingerprint") ?: p.str("fingerprint"))?.let { q["fp"] = it }
        p.strList("alpn").takeIf { it.isNotEmpty() }?.let { q["alpn"] = it.joinToString(",") }
        if (p.bool("skip-cert-verify") == true) q["allowInsecure"] = "1"
        p.str("ech")?.let { q["ech"] = it }

        appendTransportParams(p, q)
        return "trojan://${enc(password)}@${formatHost(server)}:$port?${encodeQuery(q)}#${enc(name)}"
    }

    private fun buildShadowsocks(p: Map<String, Any?>, name: String, server: String, port: Int): String? {
        val cipher = p.str("cipher") ?: return null
        val password = p.str("password") ?: return null
        val creds = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("$cipher:$password".toByteArray(Charsets.UTF_8))
        val q = LinkedHashMap<String, String>()
        val plugin = p.str("plugin")
        val pluginOpts = p.map("plugin-opts")
        if (!plugin.isNullOrBlank()) {
            val parts = mutableListOf(plugin)
            pluginOpts?.forEach { (k, v) ->
                val sv = v?.toString()?.trim().orEmpty()
                if (sv.equals("true", ignoreCase = true)) parts += k
                else if (sv.isNotEmpty() && !sv.equals("false", ignoreCase = true)) parts += "$k=$sv"
            }
            q["plugin"] = parts.joinToString(";")
        }
        val querySuffix = if (q.isNotEmpty()) "?${encodeQuery(q)}" else ""
        return "ss://$creds@${formatHost(server)}:$port$querySuffix#${enc(name)}"
    }

    private fun buildHysteria2(p: Map<String, Any?>, name: String, server: String, port: Int, ports: String?): String? {
        val password = p.str("password") ?: p.str("auth") ?: ""
        val q = LinkedHashMap<String, String>()
        (p.str("sni") ?: p.str("servername"))?.let { q["sni"] = it }
        if (p.bool("skip-cert-verify") == true) q["insecure"] = "1"
        p.str("obfs")?.let { q["obfs"] = it }
        p.str("obfs-password")?.let { q["obfs-password"] = it }
        if (!ports.isNullOrBlank()) q["mport"] = ports
        p.str("hop-interval")?.let { q["hopInterval"] = it }
        p.strList("alpn").takeIf { it.isNotEmpty() }?.let { q["alpn"] = it.joinToString(",") }
        val querySuffix = if (q.isNotEmpty()) "?${encodeQuery(q)}" else ""
        val authPrefix = if (password.isNotEmpty()) "${enc(password)}@" else ""
        return "hy2://$authPrefix${formatHost(server)}:$port$querySuffix#${enc(name)}"
    }

    private fun buildWireguard(p: Map<String, Any?>, name: String, server: String, port: Int): String? {
        val priv = p.str("private-key") ?: return null
        val pub = p.str("public-key") ?: return null
        val q = LinkedHashMap<String, String>()
        q["publickey"] = pub
        p.str("pre-shared-key")?.let { q["presharedkey"] = it }
        val addrs = listOfNotNull(p.str("ip"), p.str("ipv6")).filter { it.isNotBlank() }
        if (addrs.isNotEmpty()) q["address"] = addrs.joinToString(",")
        p.str("mtu")?.let { q["mtu"] = it }
        p.strList("reserved").takeIf { it.size == 3 }?.let { q["reserved"] = it.joinToString(",") }
            ?: p.str("reserved")?.let { q["reserved"] = it }
        return "wireguard://${enc(priv)}@${formatHost(server)}:$port?${encodeQuery(q)}#${enc(name)}"
    }

    private fun buildUserPass(scheme: String, p: Map<String, Any?>, name: String, server: String, port: Int): String {
        val user = p.str("username").orEmpty()
        val pass = p.str("password").orEmpty()
        val auth = if (user.isNotEmpty() || pass.isNotEmpty()) "${enc(user)}:${enc(pass)}@" else ""
        val q = LinkedHashMap<String, String>()
        if (p.bool("tls") == true) q["security"] = "tls"
        if (p.bool("skip-cert-verify") == true) q["allowInsecure"] = "1"
        val querySuffix = if (q.isNotEmpty()) "?${encodeQuery(q)}" else ""
        return "$scheme://$auth${formatHost(server)}:$port$querySuffix#${enc(name)}"
    }

    private fun appendTransportParams(p: Map<String, Any?>, q: MutableMap<String, String>) {
        val net = normalizeNetwork(p.str("network"))
        q["type"] = net
        when (net) {
            "ws", "httpupgrade" -> {
                val ws = p.map("ws-opts") ?: p.map("httpupgrade-opts")
                ws?.str("path")?.let { q["path"] = it }
                val host = ws?.map("headers")?.str("Host")
                    ?: ws?.map("headers")?.str("host")
                    ?: ws?.str("host")
                if (!host.isNullOrBlank()) q["host"] = host
            }
            "grpc" -> {
                val grpc = p.map("grpc-opts")
                grpc?.str("grpc-service-name")?.let { q["serviceName"] = it }
            }
            "xhttp" -> {
                val xhttp = p.map("xhttp-opts") ?: p.map("splithttp-opts")
                xhttp?.str("path")?.let { q["path"] = it }
                xhttp?.str("host")?.let { q["host"] = it }
                xhttp?.str("mode")?.let { q["mode"] = it }
            }
            "h2", "http" -> {
                val h2 = p.map("h2-opts") ?: p.map("http-opts")
                (h2?.strList("path")?.firstOrNull() ?: h2?.str("path"))?.let { q["path"] = it }
                (h2?.strList("host")?.firstOrNull() ?: h2?.str("host"))?.let { q["host"] = it }
            }
        }
    }

    private fun normalizeNetwork(raw: String?): String = when (raw?.trim()?.lowercase()) {
        "ws", "websocket" -> "ws"
        "grpc" -> "grpc"
        "h2" -> "h2"
        "http" -> "http"
        "xhttp", "splithttp" -> "xhttp"
        "httpupgrade" -> "httpupgrade"
        else -> "tcp"
    }

    private fun mergeFirstPeer(p: Map<String, Any?>): Map<String, Any?> {
        val peers = p["peers"] as? List<*> ?: return p
        val first = peers.firstOrNull() as? Map<*, *> ?: return p
        val merged = LinkedHashMap<String, Any?>(p)
        first.forEach { (k, v) -> if (k is String && k !in merged) merged[k] = v }
        return merged
    }

    // ── YAML helpers ─────────────────────────────────────────────────────────

    private fun Map<String, Any?>.str(key: String): String? =
        this[key]?.toString()?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }

    private fun Map<String, Any?>.bool(key: String): Boolean? = when (str(key)?.lowercase()) {
        "true", "yes", "1" -> true
        "false", "no", "0" -> false
        else -> null
    }

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.map(key: String): Map<String, Any?>? = this[key] as? Map<String, Any?>

    private fun Map<String, Any?>.strList(key: String): List<String> = when (val v = this[key]) {
        is List<*> -> v.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }
        is String -> v.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        else -> emptyList()
    }

    private fun indentOf(line: String): Int {
        var n = 0
        while (n < line.length && (line[n] == ' ' || line[n] == '\t')) n++
        return n
    }

    private fun unquote(s: String): String {
        val t = s.trim()
        if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith('\'') && t.endsWith('\'')))) {
            return t.substring(1, t.length - 1)
        }
        return t
    }

    private fun stripInlineComment(s: String): String {
        var quote: Char? = null
        for (i in s.indices) {
            val c = s[i]
            if (quote != null) {
                if (c == quote && (i == 0 || s[i - 1] != '\\')) quote = null
            } else {
                if (c == '"' || c == '\'') quote = c
                else if (c == '#' && (i == 0 || s[i - 1].isWhitespace())) return s.substring(0, i)
            }
        }
        return s
    }

    private fun indexOfUnquotedColon(s: String): Int {
        var quote: Char? = null
        var depth = 0
        for (i in s.indices) {
            val c = s[i]
            if (quote != null) {
                if (c == quote && (i == 0 || s[i - 1] != '\\')) quote = null
            } else {
                when (c) {
                    '"', '\'' -> quote = c
                    '{', '[' -> depth++
                    '}', ']' -> if (depth > 0) depth--
                    ':' -> if (depth == 0 && (i + 1 == s.length || s[i + 1].isWhitespace())) return i
                }
            }
        }
        return -1
    }

    private fun isBalancedBraces(s: String): Boolean {
        var depth = 0
        var quote: Char? = null
        for (i in s.indices) {
            val c = s[i]
            if (quote != null) {
                if (c == quote && (i == 0 || s[i - 1] != '\\')) quote = null
            } else {
                when (c) {
                    '"', '\'' -> quote = c
                    '{' -> depth++
                    '}' -> depth--
                }
            }
        }
        return depth <= 0
    }

    private fun splitTopLevel(s: String, delim: Char): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var depth = 0
        var quote: Char? = null
        for (i in s.indices) {
            val c = s[i]
            if (quote != null) {
                cur.append(c)
                if (c == quote && (i == 0 || s[i - 1] != '\\')) quote = null
            } else {
                when (c) {
                    '"', '\'' -> {
                        quote = c
                        cur.append(c)
                    }
                    '{', '[' -> {
                        depth++
                        cur.append(c)
                    }
                    '}', ']' -> {
                        if (depth > 0) depth--
                        cur.append(c)
                    }
                    delim -> if (depth == 0) {
                        out += cur.toString()
                        cur.setLength(0)
                    } else {
                        cur.append(c)
                    }
                    else -> cur.append(c)
                }
            }
        }
        if (cur.isNotEmpty()) out += cur.toString()
        return out
    }

    private fun formatHost(host: String): String =
        if (host.contains(':') && !host.startsWith('[')) "[$host]" else host

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8").replace("+", "%20")

    private fun encodeQuery(q: Map<String, String>): String =
        q.entries.filter { it.value.isNotBlank() }.joinToString("&") { (k, v) -> "${enc(k)}=${enc(v)}" }
}
