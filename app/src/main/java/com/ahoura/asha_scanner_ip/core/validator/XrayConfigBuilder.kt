package com.ahoura.asha_scanner_ip.core.validator

import com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig
import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.model.RoutingConfig
import com.ahoura.asha_scanner_ip.core.model.RuleValidation
import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds an xray-core JSON config for `libxray.so` ([XrayProcessManager]).
 *
 * Supports:
 * - Protocols: VLESS, VMess, Trojan, Shadowsocks (incl. 2022 + SIP003), Hysteria2,
 *   WireGuard, SOCKS5, HTTP, Raw Xray JSON passthrough, plus local SOCKS bridge
 *   for StormDNS / Aether.
 * - Optional 2-hop proxy chaining via Xray `sockopt.dialerProxy` (`relay` -> `proxy`).
 * - Custom routing rules & 1-tap presets (Iran bypass, Block Ads, Bypass LAN,
 *   Block BitTorrent, Block QUIC UDP/443).
 * - Anti-DPI TLS fragmentation, SNI spoofing, and traffic stats counters.
 */
object XrayConfigBuilder {

    private val VALID_XRAY_FINGERPRINTS = setOf(
        "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
        "random", "randomized", "randomizednoalpn",
    )

    private val ALLOWED_VLESS_FLOWS = setOf(
        "xtls-rprx-vision",
        "xtls-rprx-vision-udp443",
    )

    /**
     * Returns a fingerprint accepted by bundled `libxray.so`'s uTLS / REALITY builder,
     * or empty string if [raw] is blank or unsupported (e.g. legacy `"unsafe"`).
     */
    internal fun sanitizeXrayFingerprint(raw: String?): String {
        val fp = raw?.trim()?.lowercase().orEmpty()
        if (fp.isEmpty()) return ""
        if (fp in VALID_XRAY_FINGERPRINTS || fp.startsWith("hello")) return fp
        return ""
    }

    private val PRIVATE_RANGES = listOf(
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )

    fun buildClientVpnConfig(
        proxy: ProxyConfig,
        candidateIp: String? = null,
        socksPort: Int = 10808,
        httpPort: Int = 10809,
        bypassIran: Boolean = false,
        dnsServers: List<String> = emptyList(),
        includeTun: Boolean = false,
        antiDpi: AntiDpiConfig? = null,
        sniSpoofDomain: String? = null,
        sniSpoofOverrideIp: String? = null,
        listenHost: String = "127.0.0.1",
        routingConfig: RoutingConfig = RoutingConfig(),
        relayProxy: ProxyConfig? = null,
        relayCandidateIp: String? = null,
    ): JSONObject {
        // Raw Xray JSON passthrough: patch inbounds, stats/policy, and missing geo tags cleanly.
        if (proxy.protocol == Protocol.RAW_JSON && proxy.rawJson.isNotBlank()) {
            return buildRawJsonConfig(
                rawJson = proxy.rawJson,
                socksPort = socksPort,
                httpPort = httpPort,
                listenHost = listenHost,
                includeTun = includeTun,
            )
        }

        val root = JSONObject()
        root.put(
            "log",
            JSONObject()
                .put("logLevel", "warning")
                .put("access", "none")
        )

        val inbounds = JSONArray()
        if (includeTun) {
            inbounds.put(buildTunInbound())
        }
        inbounds.put(buildInbound(socksPort, tag = "socks-in", listenHost = listenHost))
        inbounds.put(buildHttpInbound(httpPort, tag = "http-in", listenHost = listenHost))
        root.put("inbounds", inbounds)

        val effectiveCandidate = if (!sniSpoofOverrideIp.isNullOrBlank()) {
            sniSpoofOverrideIp.trim()
        } else {
            candidateIp?.ifBlank { null } ?: proxy.address
        }

        val useChain = relayProxy != null &&
            proxy.protocol.supportsChaining &&
            relayProxy.protocol.supportsChaining

        val useFragment = antiDpi != null && antiDpi.enabled
        val outbounds = JSONArray()

        if (useChain) {
            val relay = requireNotNull(relayProxy)
            // Exit hop dials through the entry "relay" outbound.
            outbounds.put(
                buildOutbound(
                    proxy = proxy,
                    candidateIp = effectiveCandidate,
                    antiDpi = antiDpi,
                    sniSpoofDomain = sniSpoofDomain,
                    tag = "proxy",
                    dialerProxyOverride = "relay",
                )
            )
            val relayHost = relayCandidateIp?.ifBlank { null } ?: relay.address
            outbounds.put(
                buildOutbound(
                    proxy = relay,
                    candidateIp = relayHost,
                    antiDpi = antiDpi,
                    sniSpoofDomain = null,
                    tag = "relay",
                    dialerProxyOverride = if (useFragment) "fragment" else null,
                )
            )
        } else {
            outbounds.put(
                buildOutbound(
                    proxy = proxy,
                    candidateIp = effectiveCandidate,
                    antiDpi = antiDpi,
                    sniSpoofDomain = sniSpoofDomain,
                    tag = "proxy",
                    dialerProxyOverride = if (useFragment) "fragment" else null,
                )
            )
        }

        if (useFragment) {
            val recipe = antiDpi?.parseRecipe()
            val lenSpec = if (recipe != null && recipe.firstChunk > 0 && recipe.nextChunk > 0) {
                val lo = minOf(recipe.firstChunk, recipe.nextChunk).coerceIn(10, 512)
                val hi = maxOf(recipe.firstChunk, recipe.nextChunk).coerceIn(lo, 512)
                "$lo-$hi"
            } else {
                "10-20"
            }
            val delayMs = (recipe?.delayMs ?: 10L).coerceIn(1L, 100L)
            val intervalSpec = if (delayMs <= 2L) "1-5" else "$delayMs-${(delayMs * 2).coerceAtMost(100L)}"
            outbounds.put(JSONObject().apply {
                put("tag", "fragment")
                put("protocol", "freedom")
                put("settings", JSONObject().apply {
                    put("fragment", JSONObject().apply {
                        put("packets", "tlshello")
                        put("length", lenSpec)
                        put("interval", intervalSpec)
                        if (recipe != null && recipe.maxSplit > 0) {
                            put("maxSplit", recipe.maxSplit.toString())
                        }
                    })
                })
                put("streamSettings", JSONObject().apply {
                    put("sockopt", JSONObject().apply {
                        put("domainStrategy", "UseIP")
                    })
                })
            })
        }
        outbounds.put(JSONObject().apply {
            put("tag", "direct")
            put("protocol", "freedom")
            put("streamSettings", JSONObject().apply {
                put("sockopt", JSONObject().apply {
                    put("domainStrategy", "UseIP")
                    put("happyEyeballs", JSONObject().apply {
                        put("tryDelayMs", 250)
                        put("interleave", 2)
                    })
                })
            })
        })
        outbounds.put(JSONObject().apply {
            put("tag", "block")
            put("protocol", "blackhole")
            put("settings", JSONObject())
        })
        root.put("outbounds", outbounds)

        // ── Routing Rules ────────────────────────────────────────────────────
        val routing = JSONObject()
        routing.put("domainStrategy", if (proxy.protocol == Protocol.STORMDNS) "AsIs" else "IPIfNonMatch")
        val rules = JSONArray()

        // 1. User-defined custom rules (highest priority)
        for (rule in routingConfig.customRules) {
            if (!rule.enabled) continue
            val validDomains = RuleValidation.usableDomains(rule.domains)
            val validIps = RuleValidation.usableIps(rule.ips)
            val validPort = rule.port.trim().takeIf { it.isNotEmpty() && RuleValidation.isValidPort(it) }.orEmpty()
            val validNet = rule.network.trim().lowercase().takeIf { it in setOf("tcp", "udp", "tcp,udp") }.orEmpty()
            val validProtos = rule.protocols.map { it.trim().lowercase() }.filter { it.isNotEmpty() }
            if (validDomains.isEmpty() && validIps.isEmpty() && validPort.isEmpty() && validNet.isEmpty() && validProtos.isEmpty()) {
                continue
            }
            rules.put(JSONObject().apply {
                put("type", "field")
                if (validDomains.isNotEmpty()) put("domain", JSONArray(validDomains))
                if (validIps.isNotEmpty()) put("ip", JSONArray(validIps))
                if (validPort.isNotEmpty()) put("port", validPort)
                if (validNet.isNotEmpty()) put("network", validNet)
                if (validProtos.isNotEmpty()) put("protocol", JSONArray(validProtos))
                put("outboundTag", rule.action.outboundTag)
            })
        }

        // 2. Built-in 1-tap presets
        if (routingConfig.blockBitTorrent) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("protocol", JSONArray(listOf("bittorrent")))
                put("outboundTag", "block")
            })
        }
        if (routingConfig.blockQuic) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("network", "udp")
                put("port", "443")
                put("outboundTag", "block")
            })
        }
        if (routingConfig.blockAds) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("domain", JSONArray(RuleValidation.BUILTIN_AD_DOMAINS))
                put("outboundTag", "block")
            })
        }

        if (bypassIran) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("domain", JSONArray(listOf("domain:ir", "geosite:category-ir")))
                put("outboundTag", "direct")
            })
            rules.put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray(listOf("geoip:ir")))
                put("outboundTag", "direct")
            })
        }

        if (routingConfig.bypassLan) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray(PRIVATE_RANGES))
                put("outboundTag", "direct")
            })
        }

        // Catch-all -> proxy
        rules.put(JSONObject().apply {
            put("type", "field")
            put("network", "tcp,udp")
            put("outboundTag", "proxy")
        })
        routing.put("rules", rules)
        root.put("routing", routing)

        val dns = JSONObject()
        dns.put(
            "servers",
            JSONArray(dnsServers.ifEmpty { listOf("1.1.1.1", "8.8.8.8", "https://cloudflare-dns.com/dns-query") }),
        )
        root.put("dns", dns)

        // Traffic stats counters for live upload/download telemetry
        root.put("stats", JSONObject())
        root.put("policy", buildStatsPolicy())

        return root
    }

    fun buildClientVpnJson(
        proxy: ProxyConfig,
        candidateIp: String? = null,
        socksPort: Int = 10808,
        httpPort: Int = 10809,
        bypassIran: Boolean = false,
        dnsServers: List<String> = emptyList(),
        includeTun: Boolean = false,
        antiDpi: AntiDpiConfig? = null,
        sniSpoofDomain: String? = null,
        sniSpoofOverrideIp: String? = null,
        listenHost: String = "127.0.0.1",
        routingConfig: RoutingConfig = RoutingConfig(),
        relayProxy: ProxyConfig? = null,
        relayCandidateIp: String? = null,
    ): String = buildClientVpnConfig(
        proxy = proxy,
        candidateIp = candidateIp,
        socksPort = socksPort,
        httpPort = httpPort,
        bypassIran = bypassIran,
        dnsServers = dnsServers,
        includeTun = includeTun,
        antiDpi = antiDpi,
        sniSpoofDomain = sniSpoofDomain,
        sniSpoofOverrideIp = sniSpoofOverrideIp,
        listenHost = listenHost,
        routingConfig = routingConfig,
        relayProxy = relayProxy,
        relayCandidateIp = relayCandidateIp,
    ).toString(2)

    /**
     * Patches a user-supplied raw Xray JSON config so its local SOCKS/HTTP
     * inbounds listen on the ports [AshaVpnService] bridges, stats are enabled,
     * and any geo tags absent from our trimmed assets are safely stripped.
     */
    private fun buildRawJsonConfig(
        rawJson: String,
        socksPort: Int,
        httpPort: Int,
        listenHost: String,
        includeTun: Boolean,
    ): JSONObject {
        val cleanJson = ImportedListeners.stripJsonComments(rawJson)
        val root = JSONObject(cleanJson)
        // Security hardening (ZedSecure de8ca86): never allow imported configs
        // to expose open listeners on non-loopback interfaces unless LAN sharing is on.
        if (listenHost != "0.0.0.0") {
            ImportedListeners.clampXrayToLoopback(root)
        }
        val inbounds = JSONArray()
        if (includeTun) inbounds.put(buildTunInbound())
        inbounds.put(buildInbound(socksPort, tag = "socks-in", listenHost = listenHost))
        inbounds.put(buildHttpInbound(httpPort, tag = "http-in", listenHost = listenHost))
        root.put("inbounds", inbounds)
        ImportedListeners.quietAccessLog(root)

        // Strip geo categories not present in our trimmed assets to prevent startup errors
        root.optJSONObject("routing")?.let { routing ->
            val oldRules = routing.optJSONArray("rules")
            if (oldRules != null) {
                val safeRules = JSONArray()
                for (i in 0 until oldRules.length()) {
                    val rule = oldRules.optJSONObject(i) ?: continue
                    val domains = rule.optJSONArray("domain")
                    val ips = rule.optJSONArray("ip")
                    var keep = true
                    if (domains != null) {
                        val filtered = JSONArray()
                        for (j in 0 until domains.length()) {
                            val d = domains.optString(j)
                            if (RuleValidation.checkDomainEntry(d) == null) filtered.put(d)
                        }
                        if (domains.length() > 0 && filtered.length() == 0) keep = false
                        else rule.put("domain", filtered)
                    }
                    if (keep && ips != null) {
                        val filtered = JSONArray()
                        for (j in 0 until ips.length()) {
                            val ip = ips.optString(j)
                            if (RuleValidation.checkIpEntry(ip) == null) filtered.put(ip)
                        }
                        if (ips.length() > 0 && filtered.length() == 0) keep = false
                        else rule.put("ip", filtered)
                    }
                    if (keep) safeRules.put(rule)
                }
                routing.put("rules", safeRules)
            }
        }

        if (!root.has("stats")) root.put("stats", JSONObject())
        if (!root.has("policy")) root.put("policy", buildStatsPolicy())
        return root
    }

    private fun buildStatsPolicy(): JSONObject = JSONObject().apply {
        put("levels", JSONObject().put("0", JSONObject().apply {
            put("statsUserUplink", true)
            put("statsUserDownlink", true)
        }))
        put("system", JSONObject().apply {
            put("statsOutboundUplink", true)
            put("statsOutboundDownlink", true)
        })
    }

    private fun buildTunInbound(): JSONObject = JSONObject().apply {
        put("tag", "tun")
        put("protocol", "tun")
        put("settings", JSONObject().apply {
            put("name", "xray0")
            put("MTU", 1500)
            put("userLevel", 8)
        })
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray(listOf("fakedns", "http", "tls", "quic")))
        })
    }

    private fun buildHttpInbound(httpPort: Int, tag: String = "http-in", listenHost: String = "127.0.0.1"): JSONObject = JSONObject().apply {
        put("tag", tag)
        put("listen", listenHost)
        put("port", httpPort)
        put("protocol", "http")
        put("settings", JSONObject().put("auth", "noauth"))
    }

    private fun buildInbound(socksPort: Int, tag: String = "socks-in", listenHost: String = "127.0.0.1"): JSONObject = JSONObject().apply {
        put("tag", tag)
        put("listen", listenHost)
        put("port", socksPort)
        put("protocol", "socks")
        put("settings", JSONObject().put("udp", true).put("auth", "noauth"))
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray(listOf("http", "tls", "quic")))
        })
    }

    private fun buildOutbound(
        proxy: ProxyConfig,
        candidateIp: String,
        antiDpi: AntiDpiConfig? = null,
        sniSpoofDomain: String? = null,
        tag: String = "proxy",
        dialerProxyOverride: String? = null,
    ): JSONObject {
        val outbound = JSONObject().put("tag", tag)
        val settings = JSONObject()
        when (proxy.protocol) {
            Protocol.VLESS -> {
                outbound.put("protocol", "vless")
                val user = JSONObject()
                    .put("id", proxy.uuid)
                    .put("encryption", proxy.encryption.ifBlank { "none" })
                val isTcp = proxy.network.isBlank() || proxy.network.equals("tcp", ignoreCase = true)
                val isTlsOrReality = proxy.security.equals("reality", ignoreCase = true) || proxy.security.equals("tls", ignoreCase = true)
                val normalizedFlow = proxy.flow.trim().lowercase()
                if (normalizedFlow in ALLOWED_VLESS_FLOWS && isTcp && isTlsOrReality) {
                    user.put("flow", normalizedFlow)
                }
                val vnext = JSONObject()
                    .put("address", candidateIp)
                    .put("port", proxy.port)
                    .put("users", JSONArray().put(user))
                settings.put("vnext", JSONArray().put(vnext))
            }
            Protocol.VMESS -> {
                outbound.put("protocol", "vmess")
                val user = JSONObject()
                    .put("id", proxy.uuid)
                    .put("alterId", proxy.alterId)
                    .put("security", proxy.encryption.ifBlank { "auto" })
                val vnext = JSONObject()
                    .put("address", candidateIp)
                    .put("port", proxy.port)
                    .put("users", JSONArray().put(user))
                settings.put("vnext", JSONArray().put(vnext))
            }
            Protocol.TROJAN -> {
                outbound.put("protocol", "trojan")
                val server = JSONObject()
                    .put("address", candidateIp)
                    .put("port", proxy.port)
                    .put("password", proxy.password)
                settings.put("servers", JSONArray().put(server))
            }
            Protocol.SHADOWSOCKS -> {
                outbound.put("protocol", "shadowsocks")
                val server = JSONObject()
                    .put("address", candidateIp)
                    .put("port", proxy.port)
                    .put("method", proxy.method.ifBlank { "aes-256-gcm" })
                    .put("password", proxy.password)
                settings.put("servers", JSONArray().put(server))
            }
            Protocol.HYSTERIA2 -> {
                outbound.put("protocol", "hysteria")
                settings.put("address", candidateIp)
                settings.put("port", proxy.port)
                settings.put("version", 2)
            }
            Protocol.WIREGUARD -> {
                outbound.put("protocol", "wireguard")
                settings.put("secretKey", proxy.wgPrivateKey)
                val addrs = proxy.wgAddresses.ifEmpty { listOf("172.16.0.2/32") }
                settings.put("address", JSONArray(addrs))
                val baseMtu = proxy.wgMtu.coerceIn(1280, 1500)
                // ZedSecure fada2b8: lower MTU when WireGuard is nested inside another
                // proxy hop to prevent packet blackholing on mobile carriers.
                val nestedInTunnel = !dialerProxyOverride.isNullOrBlank() && dialerProxyOverride != "fragment"
                settings.put("mtu", if (nestedInTunnel) minOf(baseMtu, 1280) else baseMtu)
                parseWireguardReserved(proxy.wgReserved)?.let { bytes ->
                    settings.put("reserved", JSONArray(bytes))
                }
                val hostFmt = if (candidateIp.contains(":") && !candidateIp.startsWith("[")) "[$candidateIp]" else candidateIp
                val peer = JSONObject().apply {
                    put("publicKey", proxy.wgPublicKey)
                    if (proxy.wgPresharedKey.isNotBlank()) put("preSharedKey", proxy.wgPresharedKey)
                    put("endpoint", "$hostFmt:${proxy.port}")
                    if (proxy.wgKeepalive > 0) put("keepAlive", proxy.wgKeepalive)
                    put("allowedIPs", JSONArray(listOf("0.0.0.0/0", "::/0")))
                }
                settings.put("peers", JSONArray().put(peer))
            }
            Protocol.SOCKS, Protocol.HTTP -> {
                outbound.put("protocol", if (proxy.protocol == Protocol.SOCKS) "socks" else "http")
                val server = JSONObject()
                    .put("address", candidateIp)
                    .put("port", proxy.port)
                if (proxy.username.isNotBlank() || proxy.password.isNotBlank()) {
                    server.put(
                        "users",
                        JSONArray().put(
                            JSONObject()
                                .put("user", proxy.username)
                                .put("pass", proxy.password)
                        )
                    )
                }
                settings.put("servers", JSONArray().put(server))
            }
            Protocol.STORMDNS -> {
                outbound.put("protocol", "socks")
                val server = JSONObject()
                    .put("address", "127.0.0.1")
                    .put("port", com.ahoura.asha_scanner_ip.core.storm.StormDnsProcessManager.SOCKS_PORT)
                settings.put("servers", JSONArray().put(server))
            }
            Protocol.AETHER -> {
                outbound.put("protocol", "socks")
                val server = JSONObject()
                    .put("address", "127.0.0.1")
                    .put("port", com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.SOCKS_PORT)
                settings.put("servers", JSONArray().put(server))
            }
            Protocol.RAW_JSON -> {
                outbound.put("protocol", "freedom")
            }
        }
        outbound.put("settings", settings)
        when (proxy.protocol) {
            Protocol.HYSTERIA2 -> outbound.put("streamSettings", buildHysteriaStreamSettings(proxy, dialerProxyOverride))
            Protocol.WIREGUARD -> {
                if (!dialerProxyOverride.isNullOrBlank() && dialerProxyOverride != "fragment") {
                    outbound.put("streamSettings", JSONObject().put("sockopt", JSONObject().put("dialerProxy", dialerProxyOverride)))
                }
            }
            else -> outbound.put("streamSettings", buildStreamSettings(proxy, antiDpi, sniSpoofDomain, dialerProxyOverride))
        }
        return outbound
    }

    private fun buildHysteriaStreamSettings(
        proxy: ProxyConfig,
        dialerProxyOverride: String?,
    ): JSONObject = JSONObject().apply {
        put("network", "hysteria")
        put("security", "tls")
        put("tlsSettings", JSONObject().apply {
            put("serverName", proxy.effectiveSni())
            put("allowInsecure", proxy.allowInsecure)
            put("alpn", JSONArray(proxy.alpn.ifEmpty { listOf("h3") }))
            if (proxy.echConfigList.isNotBlank()) put("echConfigList", proxy.echConfigList)
        })
        put("hysteriaSettings", JSONObject().apply {
            put("version", 2)
            if (proxy.password.isNotBlank()) put("auth", proxy.password)
        })
        if (proxy.obfsPassword.isNotBlank() || proxy.portHopping.isNotBlank()) {
            val udpMasks = JSONArray()
            if (proxy.obfsPassword.isNotBlank()) {
                udpMasks.put(JSONObject().apply {
                    put("type", "salamander")
                    put("settings", JSONObject().put("password", proxy.obfsPassword))
                })
            }
            if (proxy.portHopping.isNotBlank()) {
                udpMasks.put(JSONObject().apply {
                    put("type", "udphop")
                    put("settings", JSONObject().apply {
                        put("mode", "intervalLocal,intervalRemote")
                        put("interval", proxy.hopInterval.ifBlank { "30" })
                        put("remotePorts", proxy.portHopping.replace(':', '-').replace(" ", ""))
                    })
                })
            }
            put("finalmask", JSONObject().put("udp", udpMasks))
        }
        if (!dialerProxyOverride.isNullOrBlank() && dialerProxyOverride != "fragment") {
            put("sockopt", JSONObject().put("dialerProxy", dialerProxyOverride))
        }
    }

    private fun parseWireguardReserved(raw: String): List<Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val nums = trimmed.split(',').mapNotNull { it.trim().toIntOrNull() }
        if (nums.size == 3 && nums.all { it in 0..255 } && nums.any { it != 0 }) return nums
        return null
    }

    private fun buildStreamSettings(
        proxy: ProxyConfig,
        antiDpi: AntiDpiConfig? = null,
        sniSpoofDomain: String? = null,
        dialerProxyOverride: String? = null,
    ): JSONObject {
        if (proxy.protocol == Protocol.STORMDNS || proxy.protocol == Protocol.AETHER) {
            return JSONObject().apply {
                put("network", "tcp")
                put("security", "none")
            }
        }
        val stream = JSONObject()
        val normalizedNet = when (proxy.network.lowercase()) {
            "splithttp" -> "xhttp"
            else -> proxy.network.ifBlank { "tcp" }
        }
        stream.put("network", normalizedNet)
        stream.put("security", proxy.security.ifBlank { "none" })

        val proxyFp = sanitizeXrayFingerprint(proxy.fingerprint)
        val antiDpiFp = if (antiDpi != null && antiDpi.enabled) sanitizeXrayFingerprint(antiDpi.fingerprint) else ""
        val effectiveFingerprint = when {
            proxyFp.isNotEmpty() -> proxyFp
            antiDpiFp.isNotEmpty() -> antiDpiFp
            proxy.security.equals("reality", ignoreCase = true) -> "chrome"
            else -> ""
        }
        val needsH2 = normalizedNet.lowercase() in setOf("grpc", "gun", "xhttp", "http", "h2")
        val antiDpiAlpn = antiDpi?.takeIf { it.enabled }?.alpn
            ?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
            .orEmpty()
        val effectiveAlpn = when {
            proxy.alpn.isNotEmpty() -> proxy.alpn
            needsH2 -> emptyList()
            else -> antiDpiAlpn
        }
        val effectiveCipherSuites = when {
            proxy.cipherSuites.isNotBlank() -> proxy.cipherSuites
            antiDpi != null && antiDpi.enabled && antiDpi.cipherSuites.isNotBlank() -> antiDpi.cipherSuites
            else -> ""
        }

        val effectiveSni = if (!sniSpoofDomain.isNullOrBlank()) sniSpoofDomain.trim() else proxy.effectiveSni()
        val realHost = proxy.hostHeader.ifBlank { proxy.effectiveSni() }

        when (proxy.security.lowercase()) {
            "tls" -> stream.put("tlsSettings", JSONObject().apply {
                put("serverName", effectiveSni)
                put("allowInsecure", proxy.allowInsecure)
                if (effectiveFingerprint.isNotBlank()) put("fingerprint", effectiveFingerprint)
                if (effectiveAlpn.isNotEmpty()) put("alpn", JSONArray(effectiveAlpn))
                if (effectiveCipherSuites.isNotBlank()) put("cipherSuites", effectiveCipherSuites)
                if (proxy.echConfigList.isNotBlank()) put("echConfigList", proxy.echConfigList)
            })
            "reality" -> stream.put("realitySettings", JSONObject().apply {
                put("serverName", effectiveSni)
                if (effectiveFingerprint.isNotBlank()) put("fingerprint", effectiveFingerprint)
                if (proxy.publicKey.isNotBlank()) put("publicKey", proxy.publicKey)
                if (proxy.shortId.isNotBlank()) put("shortId", proxy.shortId)
                if (proxy.spiderX.isNotBlank()) put("spiderX", proxy.spiderX)
                if (proxy.mldsa65Verify.isNotBlank()) put("mldsa65Verify", proxy.mldsa65Verify)
            })
        }

        when (proxy.network.lowercase()) {
            "tcp" -> {
                if (proxy.headerType.equals("http", ignoreCase = true)) {
                    stream.put("tcpSettings", JSONObject().apply {
                        put("header", JSONObject().apply {
                            put("type", "http")
                            put("request", JSONObject().apply {
                                put("path", JSONArray(listOf(proxy.path.ifBlank { "/" })))
                                if (realHost.isNotBlank()) {
                                    put("headers", JSONObject().put("Host", JSONArray(listOf(realHost))))
                                }
                            })
                        })
                    })
                }
            }
            "ws", "websocket" -> stream.put("wsSettings", JSONObject().apply {
                put("path", proxy.path.ifBlank { "/" })
                // Xray 26+ top-level wsSettings.host (ZedSecure 15c727b)
                if (realHost.isNotBlank()) put("host", realHost)
            })
            "httpupgrade" -> stream.put("httpupgradeSettings", JSONObject().apply {
                put("path", proxy.path.ifBlank { "/" })
                if (realHost.isNotBlank()) put("host", realHost)
            })
            "grpc" -> stream.put("grpcSettings", JSONObject().apply {
                put("serviceName", proxy.serviceName)
                put("multiMode", proxy.mode.equals("multi", ignoreCase = true))
            })
            "xhttp", "splithttp" -> {
                val xhttpObj = JSONObject().apply {
                    put("path", proxy.path.ifBlank { "/" })
                    if (realHost.isNotBlank()) put("host", realHost)
                    if (proxy.mode.isNotBlank()) put("mode", proxy.mode)
                    if (proxy.xhttpExtra.isNotBlank()) {
                        runCatching { JSONObject(proxy.xhttpExtra) }.getOrNull()?.let { extraObj ->
                            put("extra", extraObj)
                        }
                    }
                }
                stream.put("xhttpSettings", xhttpObj)
            }
            "http", "h2" -> stream.put("httpSettings", JSONObject().apply {
                put("path", proxy.path.ifBlank { "/" })
                if (realHost.isNotBlank()) put("host", JSONArray(listOf(realHost)))
            })
        }

        val sockopt = JSONObject()
        if (proxy.dialMode.isNotBlank()) {
            sockopt.put("dialMode", proxy.dialMode)
        }
        val effectiveDialer = dialerProxyOverride ?: if (antiDpi != null && antiDpi.enabled) "fragment" else null
        if (!effectiveDialer.isNullOrBlank()) {
            sockopt.put("dialerProxy", effectiveDialer)
        }
        if (sockopt.length() > 0) {
            stream.put("sockopt", sockopt)
        }

        return stream
    }
}
