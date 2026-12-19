package com.ahoura.asha_scanner_ip.core.parser

import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

/**
 * Multi-protocol proxy configuration parser supporting:
 * - `vless://` (TLS, Reality, Vision, WS, gRPC, XHTTP, HTTPUpgrade, H2)
 * - `vmess://` (classic Base64 JSON and standard URI format)
 * - `trojan://`
 * - `ss://` (SIP002, legacy Base64, and SIP003 `obfs-local` / `v2ray-plugin`)
 * - `hy2://` / `hysteria2://` (QUIC + salamander obfs + port hopping)
 * - `wireguard://` / `wg://` and WireGuard `.conf` (`[Interface]`/`[Peer]`)
 * - `socks://` / `socks5://` and `http://` / `https://` proxy links
 * - Raw Xray JSON configs (with `outbounds`)
 * - `stormdns://` / `masterdns://` / `cottendns://` DNS tunnels
 * - `aether://` / `warp://` Aether profiles (v2.5.0 core)
 */
object ProxyParser {

    class ParseException(message: String) : Exception(message)

    private val UNSUPPORTED_SS_METHODS = setOf("none", "plain")
    private val NON_PROXY_OUTBOUNDS = setOf("freedom", "direct", "blackhole", "block", "dns", "loopback")

    fun parse(rawInput: String): ProxyConfig {
        val raw = rawInput.trim().trim('\uFEFF')
        if (raw.isEmpty()) throw ParseException("Empty configuration")

        // 1. Raw Xray JSON object
        if (raw.startsWith("{") && raw.endsWith("}")) {
            return parseRawXrayJson(raw)
        }

        // 2. WireGuard .conf text ([Interface] + [Peer])
        if (looksLikeWireguardConf(raw)) {
            return parseWireguardConf(raw)
        }

        // 3. URI share link
        val scheme = raw.substringBefore("://", missingDelimiterValue = "").lowercase()
        return when (Protocol.fromScheme(scheme)) {
            Protocol.VLESS -> parseVless(raw)
            Protocol.VMESS -> parseVmess(raw)
            Protocol.TROJAN -> parseTrojan(raw)
            Protocol.SHADOWSOCKS -> parseShadowsocks(raw)
            Protocol.HYSTERIA2 -> parseHysteria2(raw)
            Protocol.WIREGUARD -> parseWireguardLink(raw)
            Protocol.SOCKS -> parseUserPassProxy(raw, Protocol.SOCKS, scheme)
            Protocol.HTTP -> parseUserPassProxy(raw, Protocol.HTTP, scheme)
            Protocol.STORMDNS -> parseStormDns(raw)
            Protocol.AETHER -> AetherFmt.parse(raw)
            else -> throw ParseException(
                "Unsupported config. Expected vless://, vmess://, trojan://, ss://, hy2://, wireguard://, socks://, stormdns://, aether://, or Xray JSON"
            )
        }
    }

    /** Quick check used by the UI to enable/disable the save/start button. */
    fun isSupported(rawInput: String): Boolean {
        val raw = rawInput.trim().trim('\uFEFF')
        if (raw.isEmpty()) return false
        if (raw.startsWith("{") && raw.endsWith("}")) {
            return runCatching { parseRawXrayJson(raw) }.isSuccess
        }
        if (looksLikeWireguardConf(raw)) {
            return runCatching { parseWireguardConf(raw) }.isSuccess
        }
        val scheme = raw.substringBefore("://", "").lowercase()
        val proto = Protocol.fromScheme(scheme) ?: return false
        if (proto == Protocol.HTTP) {
            // Distinguish HTTP proxy URIs from subscription URLs or regular web URLs.
            return runCatching { parseUserPassProxy(raw, Protocol.HTTP, scheme) }.isSuccess
        }
        return true
    }

    /**
     * Returns true when [text] looks like a remote subscription HTTP(S) URL
     * rather than a bare `http://user:pass@host:port` proxy link.
     */
    fun looksLikeSubscriptionUrl(text: String): Boolean {
        val t = text.trim()
        if (!t.startsWith("http://", ignoreCase = true) && !t.startsWith("https://", ignoreCase = true)) {
            return false
        }
        if (t.contains('\n') || t.contains(' ')) return false
        val body = t.substringAfter("://").substringBefore('#').substringBefore('?')
        val afterAt = body.substringAfterLast('@')
        val hasPath = afterAt.substringAfter('/', "").isNotEmpty()
        val hasQuery = t.substringBefore('#').contains('?')
        return hasPath || hasQuery
    }

    /**
     * Extracts one or more importable configs from arbitrary pasted or fetched text:
     * - Single raw Xray JSON document
     * - Single WireGuard `.conf` document
     * - Multiple newline-separated share links
     * - Base64-encoded subscription body containing newline-separated share links
     */
    fun extractImportableConfigs(rawBody: String): List<String> {
        val trimmed = rawBody.trim().trim('\uFEFF')
        if (trimmed.isEmpty()) return emptyList()

        if (trimmed.startsWith("{") && trimmed.endsWith("}") && runCatching { parseRawXrayJson(trimmed) }.isSuccess) {
            return listOf(trimmed)
        }
        if (looksLikeWireguardConf(trimmed) && runCatching { parseWireguardConf(trimmed) }.isSuccess) {
            return listOf(trimmed)
        }

        val direct = splitSupportedLines(trimmed)
        if (direct.isNotEmpty()) return direct

        // Clash / Mihomo YAML subscription or pasted config (ZedSecure cb0ad38 + 8f7583b)
        if (ClashYamlParser.looksLike(trimmed)) {
            val yamlLinks = deduplicateByIdentity(ClashYamlParser.extractLinks(trimmed).filter { isSupported(it) })
            if (yamlLinks.isNotEmpty()) return yamlLinks
        }

        // Try Base64 decoding (standard V2Ray/Xray subscription payload)
        val decodedBytes = decodeBase64Safe(trimmed.filterNot { it.isWhitespace() }) ?: return emptyList()
        val decoded = decodedBytes.toString(Charsets.UTF_8).trim().trim('\uFEFF')
        if (decoded.startsWith("{") && decoded.endsWith("}") && runCatching { parseRawXrayJson(decoded) }.isSuccess) {
            return listOf(decoded)
        }
        val decodedLinks = splitSupportedLines(decoded)
        if (decodedLinks.isNotEmpty()) return decodedLinks
        if (ClashYamlParser.looksLike(decoded)) {
            return deduplicateByIdentity(ClashYamlParser.extractLinks(decoded).filter { isSupported(it) })
        }
        return emptyList()
    }

    private fun splitSupportedLines(text: String): List<String> =
        deduplicateByIdentity(
            text.lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") && isSupported(it) }
                .toList()
        )

    private fun deduplicateByIdentity(links: List<String>): List<String> {
        val seen = LinkedHashSet<String>()
        val out = ArrayList<String>(links.size)
        for (link in links) {
            val key = ServerIdentity.ofRaw(link).ifBlank { link }
            if (seen.add(key)) out += link
        }
        return out
    }

    /**
     * Converts a VLESS or Trojan share link to an SNI-spoofed configuration.
     * Preserves the real backend host in the HTTP / WebSocket Host header while
     * replacing the TLS ServerName with [spoofSni] and optionally pointing the
     * outbound destination IP to [overrideAddress] (e.g. clean Anycast CDN IP).
     */
    fun convertToSpoofLink(
        rawInput: String,
        spoofSni: String = "speed.cloudflare.com",
        overrideAddress: String? = null,
    ): String {
        val proxy = parse(rawInput)
        if (proxy.protocol != Protocol.VLESS && proxy.protocol != Protocol.TROJAN) {
            throw ParseException("SNI Spoof converter only supports VLESS and Trojan TLS protocols")
        }

        val targetAddress = if (!overrideAddress.isNullOrBlank()) overrideAddress.trim() else proxy.address
        val cleanSni = spoofSni.trim().ifBlank { "speed.cloudflare.com" }
        val realHost = proxy.hostHeader.ifBlank { proxy.effectiveSni() }
        val effectiveSecurity = if (proxy.security.isBlank() || proxy.security.equals("none", ignoreCase = true)) "tls" else proxy.security
        val effectiveType = proxy.network.ifBlank { "tcp" }

        val q = mutableListOf<String>()
        if (proxy.protocol == Protocol.VLESS) {
            q.add("encryption=${java.net.URLEncoder.encode(proxy.encryption.ifBlank { "none" }, "UTF-8")}")
        }
        q.add("security=${java.net.URLEncoder.encode(effectiveSecurity, "UTF-8")}")
        q.add("type=${java.net.URLEncoder.encode(effectiveType, "UTF-8")}")
        q.add("sni=${java.net.URLEncoder.encode(cleanSni, "UTF-8")}")

        if (realHost.isNotBlank()) {
            q.add("host=${java.net.URLEncoder.encode(realHost, "UTF-8")}")
        }
        if (proxy.path.isNotBlank() && proxy.path != "/") {
            q.add("path=${java.net.URLEncoder.encode(proxy.path, "UTF-8")}")
        }
        if (proxy.flow.isNotBlank()) {
            q.add("flow=${java.net.URLEncoder.encode(proxy.flow, "UTF-8")}")
        }
        if (proxy.fingerprint.isNotBlank()) {
            q.add("fp=${java.net.URLEncoder.encode(proxy.fingerprint, "UTF-8")}")
        }
        if (proxy.alpn.isNotEmpty()) {
            q.add("alpn=${java.net.URLEncoder.encode(proxy.alpn.joinToString(","), "UTF-8")}")
        }
        if (proxy.allowInsecure) {
            q.add("allowInsecure=1")
        }
        if (proxy.publicKey.isNotBlank()) {
            q.add("pbk=${java.net.URLEncoder.encode(proxy.publicKey, "UTF-8")}")
        }
        if (proxy.shortId.isNotBlank()) {
            q.add("sid=${java.net.URLEncoder.encode(proxy.shortId, "UTF-8")}")
        }
        if (proxy.spiderX.isNotBlank()) {
            q.add("spx=${java.net.URLEncoder.encode(proxy.spiderX, "UTF-8")}")
        }

        val auth = if (proxy.protocol == Protocol.VLESS) proxy.uuid else proxy.password
        val scheme = if (proxy.protocol == Protocol.VLESS) "vless" else "trojan"
        val queryString = q.joinToString("&")
        val remarkTag = if (proxy.remark.startsWith("[SPOOF]")) proxy.remark else "[SPOOF] ${proxy.remark.ifBlank { proxy.address }}"
        val encodedRemark = java.net.URLEncoder.encode(remarkTag, "UTF-8")

        val hostFormatted = if (targetAddress.contains(":") && !targetAddress.startsWith("[")) "[$targetAddress]" else targetAddress
        return "$scheme://$auth@$hostFormatted:${proxy.port}?$queryString#$encodedRemark"
    }

    // ── VLESS ────────────────────────────────────────────────────────────────

    private fun parseVless(raw: String): ProxyConfig {
        val schemeSep = raw.indexOf("://")
        val body = if (schemeSep >= 0) raw.substring(schemeSep + 3) else raw
        val parts = splitLink(body)
        if (parts.credential.isBlank()) throw ParseException("VLESS link missing UUID")
        val q = parts.query
        val security = q["security"] ?: "none"
        val network = (q["type"] ?: "tcp").lowercase()
        val allowInsecure = isTruthy(q["allowInsecure"] ?: q["insecure"])
        return ProxyConfig(
            protocol = Protocol.VLESS,
            address = parts.host,
            port = parts.port,
            uuid = parts.credential,
            encryption = q["encryption"] ?: "none",
            flow = q["flow"] ?: "",
            security = security,
            sni = q["sni"] ?: q["peer"] ?: "",
            fingerprint = q["fp"] ?: "",
            alpn = splitAlpn(q["alpn"]),
            allowInsecure = allowInsecure,
            network = network,
            headerType = q["headerType"] ?: "",
            path = decode(q["path"]) ?: "/",
            hostHeader = decode(q["host"]) ?: "",
            serviceName = decode(q["serviceName"]) ?: "",
            mode = q["mode"] ?: "",
            publicKey = q["pbk"] ?: "",
            shortId = q["sid"] ?: "",
            spiderX = q["spx"] ?: q["spiderX"] ?: "",
            mldsa65Verify = q["pqv"] ?: q["mldsa65Verify"] ?: "",
            echConfigList = decode(q["ech"] ?: q["echConfigList"]) ?: "",
            xhttpExtra = decode(q["extra"]) ?: "",
            cipherSuites = q["cs"] ?: q["cipherSuites"] ?: "",
            dialMode = q["dialMode"] ?: "",
            remark = parts.remark,
            raw = raw,
        )
    }

    // ── VMess (Base64 JSON + standard URI) ───────────────────────────────────

    private fun parseVmess(raw: String): ProxyConfig {
        val payload = raw.substringAfter("://").trim()
        // Standard URI format: vmess://uuid@host:port?...#remark
        if (payload.contains('@') && !payload.startsWith("eyJ")) {
            return parseVmessUri(raw, payload)
        }
        val cleanB64 = payload.substringBefore('#').substringBefore('?')
        val bytes = decodeBase64Safe(cleanB64)
            ?: return parseVmessUri(raw, payload)
        val jsonStr = bytes.toString(Charsets.UTF_8).trim()
        val obj = runCatching { JSONObject(jsonStr) }.getOrNull()
            ?: return parseVmessUri(raw, payload)

        fun optStr(key: String): String =
            if (obj.has(key) && !obj.isNull(key)) obj.opt(key)?.toString()?.trim().orEmpty() else ""

        val address = optStr("add")
        val port = optStr("port").toIntOrNull() ?: 443
        val uuid = optStr("id")
        if (address.isBlank() || uuid.isBlank()) throw ParseException("Invalid VMess JSON payload")

        val net = optStr("net").lowercase().ifBlank { "tcp" }
        val tls = optStr("tls").lowercase().let { if (it == "tls" || it == "reality") it else "none" }
        val scy = optStr("scy").ifBlank { optStr("security").ifBlank { "auto" } }
        val aid = optStr("aid").toIntOrNull() ?: 0

        return ProxyConfig(
            protocol = Protocol.VMESS,
            address = address,
            port = port,
            uuid = uuid,
            alterId = aid,
            encryption = scy,
            security = tls,
            sni = optStr("sni").ifBlank { optStr("host") },
            fingerprint = optStr("fp"),
            alpn = splitAlpn(optStr("alpn")),
            allowInsecure = isTruthy(optStr("allowInsecure").ifBlank { optStr("insecure") }),
            network = net,
            headerType = optStr("type"),
            path = optStr("path").ifBlank { "/" },
            hostHeader = optStr("host"),
            serviceName = if (net == "grpc") optStr("path") else "",
            mode = optStr("mode"),
            cipherSuites = optStr("cs"),
            remark = optStr("ps").ifBlank { address },
            raw = raw,
        )
    }

    private fun parseVmessUri(raw: String, body: String): ProxyConfig {
        val parts = splitLink(body)
        if (parts.credential.isBlank()) throw ParseException("VMess link missing UUID")
        val q = parts.query
        return ProxyConfig(
            protocol = Protocol.VMESS,
            address = parts.host,
            port = parts.port,
            uuid = parts.credential,
            alterId = q["aid"]?.toIntOrNull() ?: 0,
            encryption = (q["encryption"] ?: q["scy"]).orEmpty().ifBlank { "auto" },
            security = q["security"].orEmpty().ifBlank { "none" },
            sni = q["sni"] ?: q["peer"] ?: "",
            fingerprint = q["fp"] ?: "",
            alpn = splitAlpn(q["alpn"]),
            allowInsecure = isTruthy(q["allowInsecure"] ?: q["insecure"]),
            network = (q["type"] ?: "tcp").lowercase(),
            headerType = q["headerType"] ?: "",
            path = decode(q["path"]) ?: "/",
            hostHeader = decode(q["host"]) ?: "",
            serviceName = decode(q["serviceName"]) ?: "",
            mode = q["mode"] ?: "",
            remark = parts.remark,
            raw = raw,
        )
    }

    // ── Trojan ───────────────────────────────────────────────────────────────

    private fun parseTrojan(raw: String): ProxyConfig {
        val schemeSep = raw.indexOf("://")
        val body = if (schemeSep >= 0) raw.substring(schemeSep + 3) else raw
        val parts = splitLink(body)
        if (parts.credential.isBlank()) throw ParseException("Trojan link missing password")
        val q = parts.query
        val security = q["security"] ?: "tls" // trojan defaults to TLS
        val network = (q["type"] ?: "tcp").lowercase()
        val allowInsecure = isTruthy(q["allowInsecure"] ?: q["insecure"])
        return ProxyConfig(
            protocol = Protocol.TROJAN,
            address = parts.host,
            port = parts.port,
            password = parts.credential,
            flow = q["flow"] ?: "",
            security = security,
            sni = q["sni"] ?: q["peer"] ?: "",
            fingerprint = q["fp"] ?: "",
            alpn = splitAlpn(q["alpn"]),
            allowInsecure = allowInsecure,
            network = network,
            headerType = q["headerType"] ?: "",
            path = decode(q["path"]) ?: "/",
            hostHeader = decode(q["host"]) ?: "",
            serviceName = decode(q["serviceName"]) ?: "",
            mode = q["mode"] ?: "",
            publicKey = q["pbk"] ?: "",
            shortId = q["sid"] ?: "",
            spiderX = q["spx"] ?: q["spiderX"] ?: "",
            mldsa65Verify = q["pqv"] ?: q["mldsa65Verify"] ?: "",
            echConfigList = decode(q["ech"] ?: q["echConfigList"]) ?: "",
            xhttpExtra = decode(q["extra"]) ?: "",
            cipherSuites = q["cs"] ?: q["cipherSuites"] ?: "",
            dialMode = q["dialMode"] ?: "",
            remark = parts.remark,
            raw = raw,
        )
    }

    // ── Shadowsocks (SIP002, legacy Base64, SIP003 plugins) ──────────────────

    private fun parseShadowsocks(raw: String): ProxyConfig {
        var body = raw.substringAfter("://")
        val remark = if (body.contains('#')) decode(body.substringAfter('#')) ?: "" else ""
        body = body.substringBefore('#')

        val queryPart = if (body.contains('?')) body.substringAfter('?') else ""
        val query = parseQuery(queryPart)
        val mainPart = body.substringBefore('?')

        val method: String
        val password: String
        val host: String
        val port: Int

        if (mainPart.contains('@')) {
            // SIP002: base64(method:password)@host:port or plain method:password@host:port
            val userInfoRaw = decode(mainPart.substringBeforeLast('@')) ?: mainPart.substringBeforeLast('@')
            val hostPortRaw = mainPart.substringAfterLast('@').substringBefore('/')
            val decodedCreds = if (userInfoRaw.contains(':')) {
                userInfoRaw
            } else {
                decodeBase64Safe(userInfoRaw)?.toString(Charsets.UTF_8) ?: userInfoRaw
            }
            if (!decodedCreds.contains(':')) throw ParseException("Shadowsocks link missing cipher:password")
            method = decodedCreds.substringBefore(':').trim()
            password = decodedCreds.substringAfter(':')
            val (h, p, _) = splitHostPort(hostPortRaw)
            host = h
            port = p
        } else {
            // Legacy full-Base64: base64(method:password@host:port)
            val decoded = decodeBase64Safe(mainPart)?.toString(Charsets.UTF_8)
                ?: throw ParseException("Invalid Base64 in Shadowsocks link")
            if (!decoded.contains('@')) throw ParseException("Legacy Shadowsocks link missing '@'")
            val creds = decoded.substringBeforeLast('@')
            val hostPortRaw = decoded.substringAfterLast('@').substringBefore('/')
            if (!creds.contains(':')) throw ParseException("Shadowsocks link missing cipher:password")
            method = creds.substringBefore(':').trim()
            password = creds.substringAfter(':')
            val (h, p, _) = splitHostPort(hostPortRaw)
            host = h
            port = p
        }

        if (method.isBlank()) throw ParseException("Shadowsocks link carries no cipher")
        if (method.lowercase() in UNSUPPORTED_SS_METHODS) {
            throw ParseException("Unsupported Shadowsocks cipher: $method")
        }

        // SIP003 plugin transport mapping (obfs-local HTTP, v2ray-plugin WS/TLS)
        var network = (query["type"] ?: "tcp").lowercase()
        var headerType = query["headerType"] ?: ""
        var hostHeader = decode(query["host"]) ?: ""
        var path = decode(query["path"]) ?: "/"
        var security = query["security"] ?: "none"

        val pluginRaw = query["plugin"]?.trim().orEmpty()
        if (pluginRaw.isNotEmpty()) {
            val segments = pluginRaw.split(';').map { it.trim() }.filter { it.isNotEmpty() }
            val pluginName = segments.firstOrNull()?.lowercase().orEmpty()
            val opts = HashMap<String, String>()
            val flags = HashSet<String>()
            segments.drop(1).forEach { seg ->
                val i = seg.indexOf('=')
                if (i >= 0) opts[seg.substring(0, i).lowercase()] = seg.substring(i + 1) else flags += seg.lowercase()
            }
            when (pluginName) {
                "obfs-local", "simple-obfs", "obfs" -> {
                    if (opts["obfs"]?.lowercase() == "http") {
                        network = "tcp"
                        headerType = "http"
                        hostHeader = opts["obfs-host"]?.takeIf { it.isNotBlank() } ?: hostHeader
                        path = (opts["obfs-uri"] ?: opts["path"])?.takeIf { it.isNotBlank() } ?: "/"
                    }
                }
                "v2ray-plugin" -> {
                    network = "ws"
                    hostHeader = opts["host"]?.takeIf { it.isNotBlank() } ?: hostHeader
                    path = opts["path"]?.takeIf { it.isNotBlank() } ?: "/"
                    if (flags.contains("tls")) security = "tls"
                }
            }
        }

        return ProxyConfig(
            protocol = Protocol.SHADOWSOCKS,
            address = host,
            port = port,
            password = password,
            method = method,
            security = security,
            sni = query["sni"] ?: hostHeader,
            fingerprint = query["fp"] ?: "",
            alpn = splitAlpn(query["alpn"]),
            allowInsecure = isTruthy(query["allowInsecure"] ?: query["insecure"]),
            network = network,
            headerType = headerType,
            path = path,
            hostHeader = hostHeader,
            remark = remark.ifBlank { host },
            raw = raw,
        )
    }

    // ── Hysteria2 (`hy2://` / `hysteria2://`) ────────────────────────────────

    private fun parseHysteria2(raw: String): ProxyConfig {
        val body = raw.substringAfter("://")
        val remark = if (body.contains('#')) decode(body.substringAfter('#')) ?: "" else ""
        val withoutFrag = body.substringBefore('#')
        val queryStr = if (withoutFrag.contains('?')) withoutFrag.substringAfter('?') else ""
        val q = parseQuery(queryStr)
        val authAndHost = withoutFrag.substringBefore('?')

        val auth = if (authAndHost.contains('@')) decode(authAndHost.substringBeforeLast('@')) ?: "" else ""
        val hostPortRaw = (if (authAndHost.contains('@')) authAndHost.substringAfterLast('@') else authAndHost)
            .substringBefore('/')

        val host: String
        val portSpec: String
        if (hostPortRaw.startsWith("[")) {
            host = hostPortRaw.substringAfter('[').substringBefore(']')
            portSpec = hostPortRaw.substringAfter("]:", "")
        } else if (hostPortRaw.contains(':')) {
            host = hostPortRaw.substringBeforeLast(':')
            portSpec = hostPortRaw.substringAfterLast(':')
        } else {
            host = hostPortRaw
            portSpec = ""
        }
        if (host.isBlank()) throw ParseException("Invalid Hysteria2 link: missing host")

        val multiPort = portSpec.takeIf { it.contains('-') || it.contains(',') }
        val port = portSpec.toIntOrNull()
            ?: multiPort?.split(',', '-')?.firstNotNullOfOrNull { it.trim().toIntOrNull() }
            ?: 443

        return ProxyConfig(
            protocol = Protocol.HYSTERIA2,
            address = host,
            port = port,
            password = auth,
            security = "tls",
            sni = q["sni"] ?: q["peer"] ?: "",
            alpn = splitAlpn(q["alpn"]),
            allowInsecure = isTruthy(q["insecure"] ?: q["allowInsecure"]),
            echConfigList = decode(q["ech"] ?: q["echConfigList"]) ?: "",
            obfsPassword = q["obfs-password"] ?: "",
            portHopping = q["mport"]?.takeIf { it.isNotBlank() } ?: multiPort.orEmpty(),
            hopInterval = (q["hopInterval"] ?: q["hop_interval"] ?: q["mportHopInt"]).orEmpty().trim().removeSuffix("s"),
            bandwidthUp = q["upmbps"] ?: "",
            bandwidthDown = q["downmbps"] ?: "",
            remark = remark.ifBlank { host },
            raw = raw,
        )
    }

    // ── WireGuard (`wireguard://` and `.conf`) ───────────────────────────────

    private fun parseWireguardLink(raw: String): ProxyConfig {
        val body = raw.substringAfter("://")
        val parts = splitLinkFlexiblePort(body, defaultPort = 51820)
        val q = parts.query
        fun param(vararg keys: String): String =
            keys.firstNotNullOfOrNull { k ->
                q.entries.firstOrNull { it.key.lowercase().replace("_", "").replace("-", "") == k }?.value?.trim()?.takeIf { it.isNotEmpty() }
            }.orEmpty()

        val privateKey = parts.credential.ifBlank { param("privatekey", "secretkey", "key") }
        val publicKey = param("publickey", "pbk", "peerpublickey", "serverpublickey")
        if (privateKey.isBlank() || publicKey.isBlank()) {
            throw ParseException("WireGuard link requires privateKey and publicKey")
        }
        val addresses = param("address", "ip", "localaddress", "addresses")
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }

        return ProxyConfig(
            protocol = Protocol.WIREGUARD,
            address = parts.host,
            port = parts.port,
            wgPrivateKey = privateKey,
            wgPublicKey = publicKey,
            wgPresharedKey = param("presharedkey", "psk"),
            wgAddresses = addresses,
            wgReserved = param("reserved"),
            wgMtu = param("mtu").toIntOrNull() ?: 1420,
            wgKeepalive = param("keepalive", "persistentkeepalive").substringBefore('-').toIntOrNull() ?: 0,
            remark = parts.remark.ifBlank { parts.host },
            raw = raw,
        )
    }

    fun looksLikeWireguardConf(text: String): Boolean {
        var iface = false
        var peer = false
        text.lineSequence().forEach { line ->
            when (line.trim().trim('\uFEFF').lowercase()) {
                "[interface]" -> iface = true
                "[peer]" -> peer = true
            }
        }
        return iface && peer
    }

    fun parseWireguardConf(text: String): ProxyConfig {
        var section = ""
        val iface = LinkedHashMap<String, String>()
        val peer = LinkedHashMap<String, String>()
        var commentName = ""

        text.lineSequence().forEach { rawLine ->
            val trimmed = rawLine.trim().trim('\uFEFF')
            if (commentName.isBlank() && (trimmed.startsWith("#") || trimmed.startsWith(";"))) {
                val body = trimmed.drop(1).trim()
                val sep = body.indexOfFirst { it == '=' || it == ':' }
                if (sep > 0 && body.take(sep).trim().equals("name", ignoreCase = true)) {
                    commentName = body.drop(sep + 1).trim()
                }
            }
            val line = trimmed.substringBefore('#').substringBefore(';').trim()
            when {
                line.isEmpty() -> Unit
                line.startsWith("[") && line.endsWith("]") -> section = line.trim('[', ']').lowercase()
                else -> {
                    val k = line.substringBefore('=', "").trim().lowercase()
                    val v = line.substringAfter('=', "").trim()
                    if (k.isNotEmpty() && v.isNotEmpty()) {
                        val target = if (section == "peer") peer else iface
                        val prev = target[k]
                        target[k] = if (prev != null && k == "address") "$prev, $v" else v
                    }
                }
            }
        }

        val endpoint = peer["endpoint"].orEmpty()
        if (endpoint.isBlank()) throw ParseException("WireGuard config missing [Peer] Endpoint")
        val host: String
        val port: Int
        if (endpoint.startsWith("[")) {
            host = endpoint.substringAfter('[').substringBefore(']')
            port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: 51820
        } else {
            host = endpoint.substringBeforeLast(':', endpoint)
            port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: 51820
        }

        val privateKey = iface["privatekey"].orEmpty()
        val publicKey = peer["publickey"].orEmpty()
        if (host.isBlank() || privateKey.isBlank() || publicKey.isBlank()) {
            throw ParseException("WireGuard config missing PrivateKey, PublicKey, or Endpoint")
        }

        val addresses = iface["address"].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return ProxyConfig(
            protocol = Protocol.WIREGUARD,
            address = host,
            port = port,
            wgPrivateKey = privateKey,
            wgPublicKey = publicKey,
            wgPresharedKey = peer["presharedkey"].orEmpty(),
            wgAddresses = addresses,
            wgMtu = iface["mtu"]?.toIntOrNull() ?: 1420,
            wgKeepalive = peer["persistentkeepalive"]?.toIntOrNull() ?: 0,
            remark = commentName.ifBlank { host },
            raw = text.trim(),
        )
    }

    // ── SOCKS5 / HTTP Proxy ──────────────────────────────────────────────────

    private fun parseUserPassProxy(raw: String, protocol: Protocol, scheme: String): ProxyConfig {
        val body = raw.substringAfter("://")
        val beforeQ = body.substringBefore('#').substringBefore('?')
        val hostSection = beforeQ.substringAfterLast('@')
        if (protocol == Protocol.HTTP && hostSection.substringAfter('/', "").isNotEmpty()) {
            throw ParseException("Web URL is not an HTTP proxy link")
        }
        val parts = splitLinkFlexiblePort(body, defaultPort = if (protocol == Protocol.HTTP) 80 else 1080)
        if (parts.host.isBlank()) throw ParseException("Invalid ${protocol.scheme} link")

        var user = ""
        var pass = ""
        if (parts.credential.isNotBlank()) {
            val c = parts.credential
            if (c.contains(':')) {
                user = c.substringBefore(':')
                pass = c.substringAfter(':')
            } else {
                val decoded = decodeBase64Safe(c)?.toString(Charsets.UTF_8)
                if (decoded != null && decoded.contains(':')) {
                    user = decoded.substringBefore(':')
                    pass = decoded.substringAfter(':')
                } else {
                    user = c
                }
            }
        }
        val q = parts.query
        val defaultSec = if (scheme == "https") "tls" else "none"
        return ProxyConfig(
            protocol = protocol,
            address = parts.host,
            port = parts.port,
            username = user,
            password = pass,
            security = q["security"] ?: defaultSec,
            sni = q["sni"] ?: "",
            allowInsecure = isTruthy(q["allowInsecure"] ?: q["insecure"]),
            remark = parts.remark.ifBlank { parts.host },
            raw = raw,
        )
    }

    // ── Raw Xray JSON ────────────────────────────────────────────────────────

    private fun parseRawXrayJson(raw: String): ProxyConfig {
        val cleanJson = com.ahoura.asha_scanner_ip.core.validator.ImportedListeners.stripJsonComments(raw)
        val root = runCatching { JSONObject(cleanJson) }.getOrElse {
            throw ParseException("Invalid JSON: ${it.message}")
        }
        val outbounds: JSONArray = root.optJSONArray("outbounds")
            ?: throw ParseException("Xray JSON missing 'outbounds' array")
        if (outbounds.length() == 0) throw ParseException("Xray JSON has empty 'outbounds'")

        var primary: JSONObject? = null
        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            val proto = o.optString("protocol").lowercase()
            if (proto.isNotBlank() && proto !in NON_PROXY_OUTBOUNDS) {
                primary = o
                break
            }
        }
        val ob = primary ?: outbounds.optJSONObject(0)
            ?: throw ParseException("Xray JSON has no valid outbound")

        val settings = ob.optJSONObject("settings")
        val firstVnext = settings?.optJSONArray("vnext")?.optJSONObject(0)
        val firstServer = settings?.optJSONArray("servers")?.optJSONObject(0)
        val firstPeer = settings?.optJSONArray("peers")?.optJSONObject(0)

        val address = firstVnext?.optString("address")?.takeIf { it.isNotBlank() }
            ?: firstServer?.optString("address")?.takeIf { it.isNotBlank() }
            ?: settings?.optString("address")?.takeIf { it.isNotBlank() }
            ?: firstPeer?.optString("endpoint")?.substringBeforeLast(':')?.trim('[', ']')?.takeIf { it.isNotBlank() }
            ?: "custom-json"
        val port = firstVnext?.optInt("port", 0)?.takeIf { it > 0 }
            ?: firstServer?.optInt("port", 0)?.takeIf { it > 0 }
            ?: settings?.optInt("port", 0)?.takeIf { it > 0 }
            ?: firstPeer?.optString("endpoint")?.substringAfterLast(':')?.toIntOrNull()
            ?: 443

        val remark = root.optString("remarks").ifBlank {
            ob.optString("tag").ifBlank { "Xray JSON ($address)" }
        }

        return ProxyConfig(
            protocol = Protocol.RAW_JSON,
            address = address,
            port = port,
            rawJson = raw,
            remark = remark,
            raw = raw,
        )
    }

    // --- internals ----------------------------------------------------------

    private data class LinkParts(
        val credential: String,
        val host: String,
        val port: Int,
        val query: Map<String, String>,
        val remark: String,
    )

    private fun isTruthy(v: String?): Boolean {
        val s = v.orEmpty().trim().lowercase()
        return s == "1" || s == "true"
    }

    /**
     * Splits `credential@host:port?query#remark`. Handles a missing `?` by
     * recovering trailing query params glued onto the port, and IPv6 brackets.
     */
    private fun splitLink(input: String): LinkParts {
        var s = input

        var remark = ""
        val hash = s.lastIndexOf('#')
        if (hash >= 0) {
            remark = decode(s.substring(hash + 1)) ?: ""
            s = s.substring(0, hash)
        }

        var query = emptyMap<String, String>()
        val qmark = s.indexOf('?')
        if (qmark >= 0) {
            query = parseQuery(s.substring(qmark + 1))
            s = s.substring(0, qmark)
        }

        val at = s.lastIndexOf('@')
        if (at < 0) throw ParseException("link missing '@' separator")
        val credential = decode(s.substring(0, at)) ?: ""
        val hostPort = s.substring(at + 1).substringBefore('/')

        val (host, port, recovered) = splitHostPort(hostPort)
        if (recovered.isNotEmpty()) {
            query = parseQuery(recovered) + query
        }
        return LinkParts(credential, host, port, query, remark)
    }

    /** Like [splitLink], but credential and port are optional (for WireGuard/SOCKS/HTTP). */
    private fun splitLinkFlexiblePort(input: String, defaultPort: Int): LinkParts {
        var s = input

        var remark = ""
        val hash = s.lastIndexOf('#')
        if (hash >= 0) {
            remark = decode(s.substring(hash + 1)) ?: ""
            s = s.substring(0, hash)
        }

        var query = emptyMap<String, String>()
        val qmark = s.indexOf('?')
        if (qmark >= 0) {
            query = parseQuery(s.substring(qmark + 1))
            s = s.substring(0, qmark)
        }

        val credential: String
        val hostPort: String
        val at = s.lastIndexOf('@')
        if (at >= 0) {
            credential = decode(s.substring(0, at)) ?: ""
            hostPort = s.substring(at + 1).substringBefore('/')
        } else {
            credential = ""
            hostPort = s.substringBefore('/')
        }

        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) throw ParseException("malformed IPv6 host: $hostPort")
            host = hostPort.substring(1, close)
            port = hostPort.substring(close + 1).removePrefix(":").toIntOrNull() ?: defaultPort
        } else if (hostPort.contains(':')) {
            host = hostPort.substringBeforeLast(':')
            port = hostPort.substringAfterLast(':').toIntOrNull() ?: defaultPort
        } else {
            host = hostPort
            port = defaultPort
        }
        return LinkParts(credential, host, port, query, remark)
    }

    /** Returns Triple(host, port, recoveredQueryString). */
    private fun splitHostPort(hp: String): Triple<String, Int, String> {
        val host: String
        val portPart: String
        if (hp.startsWith("[")) {
            val close = hp.indexOf(']')
            if (close < 0) throw ParseException("malformed IPv6 host: $hp")
            host = hp.substring(1, close)
            portPart = hp.substring(close + 1).removePrefix(":")
        } else {
            val colon = hp.lastIndexOf(':')
            if (colon < 0) throw ParseException("link missing port: $hp")
            host = hp.substring(0, colon)
            portPart = hp.substring(colon + 1)
        }
        val digits = portPart.takeWhile { it.isDigit() }
        if (digits.isEmpty()) throw ParseException("invalid port in: $hp")
        val recovered = portPart.substring(digits.length).removePrefix("&").removePrefix("?")
        return Triple(host, digits.toInt(), recovered)
    }

    private fun parseQuery(qs: String): Map<String, String> {
        if (qs.isBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (pair in qs.split('&')) {
            if (pair.isBlank()) continue
            val eq = pair.indexOf('=')
            if (eq < 0) {
                map[decode(pair) ?: pair] = ""
            } else {
                val k = decode(pair.substring(0, eq)) ?: continue
                val v = decode(pair.substring(eq + 1)) ?: ""
                map[k] = v
            }
        }
        return map
    }

    private fun splitAlpn(v: String?): List<String> =
        v?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()

    private fun decode(s: String?): String? =
        if (s == null) null else try {
            URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        } catch (_: Exception) {
            s
        }

    /**
     * Parses `stormdns://<payload>`, `masterdns://<payload>`, or `cottendns://<payload>`.
     * Decodes the Base64/Base64Url JSON payload matching the WhiteDNS profile specification.
     */
    fun parseStormDns(raw: String): ProxyConfig {
        val schemeSep = raw.indexOf("://")
        if (schemeSep < 0) throw ParseException("Missing scheme separator in DNS profile link")
        val rawPayload = raw.substring(schemeSep + 3).trim()
        val cleanPayload = rawPayload.substringBefore('#').substringBefore('?')
        if (cleanPayload.isBlank()) throw ParseException("DNS profile link payload is empty")

        val padded = cleanPayload.padEnd(cleanPayload.length + ((4 - cleanPayload.length % 4) % 4), '=')
        val bytes = decodeBase64Safe(padded) ?: throw ParseException("DNS profile payload is not valid Base64")

        val jsonString = bytes.toString(Charsets.UTF_8)
        val root = runCatching { JSONObject(jsonString) }.getOrElse {
            throw ParseException("Malformed JSON in DNS profile: ${it.message}")
        }

        val profileObj = root.optJSONObject("profile")
        val serverObj = profileObj?.optJSONObject("server") ?: root.optJSONObject("server")

        val domain = serverObj?.optString("domain")?.takeIf { it.isNotBlank() }
            ?: serverObj?.optJSONArray("domains")?.optString(0)?.takeIf { it.isNotBlank() }
            ?: root.optString("domain").takeIf { it.isNotBlank() }
            ?: throw ParseException("Missing server domain in DNS profile")
        val encryptionKey = serverObj?.optString("encryption_key")
            ?: root.optString("encryption_key").ifBlank { throw ParseException("Missing encryption key in DNS profile") }
        val encryptionMethod = serverObj?.optInt("encryption_method", 1)
            ?: root.optInt("encryption_method", 1)
        val name = profileObj?.optString("name")
            ?: root.optString("name", domain)

        return ProxyConfig(
            protocol = Protocol.STORMDNS,
            address = domain.trim().trimEnd('.'),
            port = 53,
            password = encryptionKey.trim(),
            encryption = encryptionMethod.toString(),
            remark = name.ifBlank { domain },
            raw = raw,
        )
    }

    /**
     * Exports a StormDNS profile into a shareable `stormdns://` URI matching WhiteDNS schema.
     */
    fun exportStormDns(
        name: String,
        domain: String,
        encryptionKey: String,
        encryptionMethod: Int = 1,
    ): String {
        val root = JSONObject().apply {
            put("schema", "whitedns.profile")
            put("version", 1)
            put("profile", JSONObject().apply {
                put("name", name.ifBlank { domain })
                put("server", JSONObject().apply {
                    put("domain", domain.trim().trimEnd('.'))
                    put("encryption_key", encryptionKey.trim())
                    put("encryption_method", encryptionMethod.coerceIn(0, 5))
                })
            })
        }
        val encoded = encodeBase64Safe(root.toString().toByteArray(Charsets.UTF_8))
        return "stormdns://$encoded"
    }

    private fun decodeBase64Safe(s: String): ByteArray? {
        val cleaned = s.trim().replace('-', '+').replace('_', '/').filterNot { it == '\n' || it == '\r' }
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return runCatching {
            android.util.Base64.decode(padded, android.util.Base64.DEFAULT)
        }.recoverCatching {
            java.util.Base64.getDecoder().decode(padded)
        }.recoverCatching {
            java.util.Base64.getUrlDecoder().decode(s.trim())
        }.getOrNull()
    }

    private fun encodeBase64Safe(bytes: ByteArray): String {
        return runCatching {
            android.util.Base64.encodeToString(
                bytes,
                android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
            ).trim()
        }.recoverCatching {
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        }.getOrDefault("")
    }
}
