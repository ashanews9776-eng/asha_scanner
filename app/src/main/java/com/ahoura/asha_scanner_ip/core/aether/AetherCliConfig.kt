package com.ahoura.asha_scanner_ip.core.aether

/**
 * Builds the command line for the bundled Aether CLI
 * (`libaether_cli.so`, upstream CluvexStudio/Aether v2.5.0).
 *
 * Supports WireGuard, MASQUE, WOM (WireGuard over MASQUE — Aether's `--gool`),
 * GOOL (classic WARP-in-WARP — Aether's `--gool-classic`) and MIM
 * (MASQUE-in-MASQUE), with auto-scan (`--scan balanced`) and fast gateway
 * reconnect (`--quick-reconnect`).
 *
 * v2.5.0 additions wired here:
 *  - [AetherCliSettings.handshakeVia] → `--handshake-via`: the HTTP/3 handshake
 *    goes through a helper abroad (a country code starts the bundled Psiphon
 *    there; a socks5:// or http:// URL uses that proxy), then QUIC connection
 *    migration moves the flow to this line. The exit stays in the helper's
 *    country and traffic goes direct. MASQUE-based protocols only (it is an
 *    HTTP/3 handshake), never with HTTP/2 or IPv6-only.
 *  - [AetherCliSettings.nat64] → `--nat64`: which public NAT64 the WOM
 *    (`--gool`) inner WireGuard hop goes through, which decides the exit
 *    country (NL, GB, FI, US).
 *  - [AetherCliSettings.opener] → `--opener`: what precedes each HTTP/3
 *    handshake (auto = STUN + QUIC v2, the default that survives Iranian
 *    networks cutting unknown UDP after ~15 packets).
 *  - [AetherCliSettings.masqueSni] may now be a comma list, or blank for
 *    Aether's own rotation (`auto`).
 *  - [AetherCliSettings.insecure] → `--insecure`.
 */
data class AetherCliSettings(
    val protocol: String = "masque",             // masque | wireguard | wom | gool | mim
    val socksPort: Int = 10822,
    val identityFile: String = "",               // Optional specific file; empty = automatic from working directory
    val upstream: String = "",                   // full URI, e.g. socks5://host:port
    val peer: String = "",                       // gateway endpoint override (empty = auto gateway scan)
    val scanMode: String = "balanced",           // turbo | balanced | thorough | verified | ironclad
    val ip: String = "",                         // "" (auto) | v4 | v6 | both
    val transport: String = "auto",              // auto | h2 | h3 (MASQUE-family protocols)
    val noize: String = "",                      // "" | off | light | firewall | balanced | gfw | aggressive
    val ech: Boolean = false,                    // --ech auto
    val dns: String = "",                        // tunnel resolvers, comma separated IPs
    val keepalive: Int = 5,                      // WireGuard persistent keepalive seconds
    val quickReconnect: Boolean = false,
    val apiAddress: String = "",                 // host or host:port (--api-address)
    val apiHost: String = "",                    // SNI-less host (--api-host)
    val apiSni: String = "",                     // --api-sni
    val masqueSni: String = "",                  // --masque-sni
    val fragment: Boolean = false,               // default OFF (Aether default)
    val fragmentSize: Int = 0,
    val fragmentDelay: Int = 0,
    val team: String = "",                       // Zero Trust organization
    val tlsGroups: String = "",
    val tlsKeyShares: String = "",
    val tlsSigalgs: String = "",
    val tls13Ciphers: String = "",
    val tlsCertCompression: String = "",         // zlib | brotli | zstd (colon list)
    val tlsAlps: String = "",                    // new | old
    val enableGreaseSigalgs: Boolean = false,
    val enableEchGrease: Boolean = false,
    val tlsVerify: Boolean = false,
    val exitLoc: String = "",                    // exit country filter, e.g. "!IR,AZ,RU" or "DE,SE"
    val handshakeVia: String = "",               // v2.5: "DE" (Psiphon helper there) or socks5://… / http://… proxy
    val nat64: String = "",                      // v2.5, WOM only: auto | off | NL | GB | FI | US | "NL,GB" | own /96
    val opener: String = "",                     // v2.5: auto (default) | stun | quic-v2 | off
    val insecure: Boolean = false,               // v2.5: --insecure (skip root checks; MASQUE stays pinned)
)

object AetherCliConfig {

    val PROTOCOLS = listOf("wireguard", "wg", "masque", "wom", "wg-over-masque", "gool", "gool-classic", "mim")
    val SCAN_MODES = listOf("turbo", "balanced", "thorough", "verified", "ironclad")
    val IP_MODES = listOf("", "v4", "v6", "both")
    val TRANSPORTS = listOf("auto", "h2", "h3")
    val NOIZE_PROFILES = listOf("", "off", "light", "firewall", "balanced", "gfw", "aggressive")

    /** Countries Aether v2.5.0 has public NAT64s in, for the WOM exit picker. */
    val NAT64_COUNTRIES = listOf("NL", "GB", "FI", "US")

    val OPENERS = listOf("auto", "stun", "quic-v2", "off")

    /** Protocols whose (outer) hop is a MASQUE handshake. */
    private val MASQUE_PROTOCOLS = setOf("masque", "mim", "masque-in-masque", "wom", "wg-over-masque")

    private val COUNTRY = Regex("^[A-Za-z]{2}$")

    /**
     * A valid `--handshake-via` value, normalised, or null: a two-letter
     * region (upper-cased) or a socks5://, socks5h:// or http:// proxy URL.
     * Anything else is dropped rather than handed to the CLI, which would
     * refuse to start over it.
     */
    fun normalizeHandshakeVia(raw: String): String? {
        val v = raw.trim()
        if (v.isEmpty() || v.equals("off", ignoreCase = true)) return null
        if (COUNTRY.matches(v)) return v.uppercase()
        val lower = v.lowercase()
        return if (lower.startsWith("socks5://") || lower.startsWith("socks5h://") || lower.startsWith("http://")) v else null
    }

    /** A valid `--nat64` value, or null: auto, off, NL/GB/FI/US (or a list of them), or /96 prefixes. */
    fun normalizeNat64(raw: String): String? {
        val v = raw.trim()
        if (v.isEmpty()) return null
        val lower = v.lowercase()
        if (lower == "auto" || lower == "off") return lower
        val parts = v.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        return when {
            // Aether refuses (and exits on) a country it has no NAT64 in.
            parts.all { it.uppercase() in NAT64_COUNTRIES } -> parts.joinToString(",") { it.uppercase() }
            parts.all { it.endsWith("/96") && it.contains(':') } -> parts.joinToString(",")
            else -> null
        }
    }

    fun buildArgs(s: AetherCliSettings): List<String> {
        val protoRaw = s.protocol.trim().lowercase()
        require(protoRaw in PROTOCOLS) { "unsupported protocol: $protoRaw" }
        require(s.socksPort in 1024..65535) { "SOCKS port out of range" }

        val args = mutableListOf<String>()

        if (s.identityFile.isNotBlank()) {
            args += listOf("--config", s.identityFile)
        }

        val isGoolClassic = protoRaw in setOf("gool", "gool-classic", "warp-in-warp", "wiw")
        val isWom = protoRaw in setOf("wom", "wg-over-masque")
        val isMasqueFamily = protoRaw in MASQUE_PROTOCOLS
        val effectiveProto = when (protoRaw) {
            "wireguard", "wg" -> "wg"
            "wom", "wg-over-masque" -> "gool"
            "mim", "masque-in-masque" -> "mim"
            else -> "masque"
        }
        val effectiveScan = s.scanMode.trim().lowercase().takeIf { it in SCAN_MODES } ?: "balanced"
        val effectiveIp = s.ip.trim().lowercase().takeIf { it in setOf("v4", "v6", "both") }
        val effectiveTransport = s.transport.trim().lowercase().takeIf { it in setOf("auto", "h2", "h3") } ?: "auto"

        // Always pass --bind, --scan, and protocol so Aether v2.5.0 never
        // drops into interactive CLI prompts (matching Veloce's AetherSettings.args).
        args += listOf(
            "--bind", "127.0.0.1:${s.socksPort}",
            "--scan", effectiveScan,
            "--log-level", "info",
        )
        if (effectiveIp != null) {
            args += listOf("--ip", effectiveIp)
        }

        if (isGoolClassic) {
            args += "--gool-classic"
        } else {
            args += listOf("--protocol", effectiveProto)
        }

        if (isMasqueFamily) {
            when (effectiveTransport) {
                "h2" -> args += "--h2"
                "h3" -> args += "--h3"
            }
        }

        fun add(flag: String, value: String) {
            val v = value.trim()
            if (v.isNotEmpty()) args += listOf(flag, v)
        }

        add("--upstream", s.upstream)

        val noize = s.noize.trim().lowercase().takeIf { it in NOIZE_PROFILES && it.isNotEmpty() }
        if (noize != null) {
            args += listOf("--noize", noize)
        }
        if (s.ech) {
            args += listOf("--ech", "auto")
        }

        // Endpoint selection vs Auto Scan (exact Aether v2.5.0 peer flags:
        // --gool-peer for modern WOM, --wiw-peers for classic WoW, --mim-peers for MIM, --peer for MASQUE/WG)
        val peerStr = s.peer.trim()
        if (peerStr.isNotEmpty()) {
            val peerFlag = when {
                isWom -> "--gool-peer"
                isGoolClassic -> "--wiw-peers"
                protoRaw == "mim" || protoRaw == "masque-in-masque" -> "--mim-peers"
                else -> "--peer"
            }
            args += listOf(peerFlag, peerStr)
        } else if (s.quickReconnect) {
            args += "--quick-reconnect"
        }

        add("--exit-loc", s.exitLoc.trim().uppercase())

        // v2.5.0 MASQUE options: --handshake-via and --opener apply to HTTP/3 MASQUE (not --h2).
        if (isMasqueFamily && effectiveTransport != "h2") {
            normalizeHandshakeVia(s.handshakeVia)?.let { args += listOf("--handshake-via", it) }
            s.opener.trim().lowercase().takeIf { it in OPENERS && it != "auto" }
                ?.let { args += listOf("--opener", it) }
        }
        if (isWom) {
            normalizeNat64(s.nat64)?.takeIf { it != "auto" }?.let { args += listOf("--nat64", it) }
        }
        add("--dns", s.dns)
        if (s.keepalive in 0..3600) {
            args += listOf("--keepalive", s.keepalive.toString())
        }

        add("--api-address", s.apiAddress)
        add("--api-host", s.apiHost)
        add("--api-sni", s.apiSni)
        if (isMasqueFamily) {
            add("--masque-sni", s.masqueSni)
        }
        add("--team", s.team)

        if (s.fragment) {
            args += "--fragment"
            if (s.fragmentSize > 0) args += listOf("--fragment-size", s.fragmentSize.toString())
            if (s.fragmentDelay > 0) args += listOf("--fragment-delay", s.fragmentDelay.toString())
        }

        add("--tls-groups", s.tlsGroups)
        add("--tls-key-shares", s.tlsKeyShares)
        add("--tls-sigalgs", s.tlsSigalgs)
        add("--tls13-ciphers", s.tls13Ciphers)
        add("--tls-cert-compression", s.tlsCertCompression)
        add("--tls-alps", s.tlsAlps)

        if (s.enableGreaseSigalgs) args += "--enable-grease-sigalgs"
        if (s.enableEchGrease) args += "--enable-ech-grease"
        if (s.tlsVerify) args += "--tls-verify"
        if (s.insecure) args += "--insecure"

        return args
    }

    /**
     * Parses the selected gateway endpoint(s) logged by Aether v2.5.0 for any protocol
     * (ported directly from Veloce's `Aether.scannedEndpoint`). Last matching line wins.
     */
    fun scannedEndpoint(protocol: String, lines: List<String>): String? {
        fun cleanToken(text: String): String? {
            val tok = text.trimStart().split(Regex("\\s+")).firstOrNull()?.trim('(', ')', ',', ';')
                ?: return null
            return tok.takeIf { it.contains(':') && it.length >= 9 }
        }
        val p = protocol.trim().lowercase()
        var found: String? = null
        for (line in lines) {
            val hit = when (p) {
                "masque" ->
                    line.substringAfter("selected MASQUE gateway ", "").takeIf { it.isNotEmpty() }?.let(::cleanToken)
                        ?: line.substringAfter("using cloudflare edge ", "").takeIf { it.isNotEmpty() }?.let(::cleanToken)
                "wg", "wireguard" ->
                    line.substringAfter("selected WireGuard endpoint ", "").takeIf { it.isNotEmpty() }?.let(::cleanToken)
                        ?: line.substringAfter("using cloudflare edge ", "").takeIf { it.isNotEmpty() }?.let(::cleanToken)
                "wom", "wg-over-masque" ->
                    line.substringAfter("gool ready: masque ", "")
                        .substringAfter(" carries wireguard ", "")
                        .takeIf { it.isNotEmpty() }
                        ?.let(::cleanToken)
                "gool", "gool-classic", "warp-in-warp", "wiw" ->
                    line.substringAfter("using cloudflare edge ", "")
                        .takeIf { " (outer) and " in it }
                        ?.let {
                            val outer = cleanToken(it.substringBefore(" (outer) and "))
                            val inner = cleanToken(it.substringAfter(" (outer) and "))
                            if (outer != null && inner != null) "$outer,$inner" else null
                        }
                "mim", "masque-in-masque" ->
                    line.substringAfter("masque-in-masque ready: ", "")
                        .takeIf { " (outer) and " in it }
                        ?.let {
                            val outer = cleanToken(it.substringBefore(" (outer) and "))
                            val inner = cleanToken(it.substringAfter(" (outer) and "))
                            if (outer != null && inner != null) "$outer,$inner" else null
                        }
                else -> null
            }
            if (hit != null) found = hit
        }
        return found
    }

    // ── JSON persistence ──

    fun toJson(s: AetherCliSettings): String = org.json.JSONObject().apply {
        put("protocol", s.protocol)
        put("upstream", s.upstream)
        put("peer", s.peer)
        put("scanMode", s.scanMode)
        put("ip", s.ip)
        put("transport", s.transport)
        put("noize", s.noize)
        put("ech", s.ech)
        put("dns", s.dns)
        put("keepalive", s.keepalive)
        put("quickReconnect", s.quickReconnect)
        put("exitLoc", s.exitLoc)
        put("apiAddress", s.apiAddress)
        put("apiHost", s.apiHost)
        put("apiSni", s.apiSni)
        put("masqueSni", s.masqueSni)
        put("fragment", s.fragment)
        put("fragmentSize", s.fragmentSize)
        put("fragmentDelay", s.fragmentDelay)
        put("team", s.team)
        put("tlsGroups", s.tlsGroups)
        put("tlsKeyShares", s.tlsKeyShares)
        put("tlsSigalgs", s.tlsSigalgs)
        put("tls13Ciphers", s.tls13Ciphers)
        put("tlsCertCompression", s.tlsCertCompression)
        put("tlsAlps", s.tlsAlps)
        put("enableGreaseSigalgs", s.enableGreaseSigalgs)
        put("enableEchGrease", s.enableEchGrease)
        put("tlsVerify", s.tlsVerify)
        put("handshakeVia", s.handshakeVia)
        put("nat64", s.nat64)
        put("opener", s.opener)
        put("insecure", s.insecure)
    }.toString()

    fun fromJson(json: String, identityFile: String = "", socksPort: Int = 10822): AetherCliSettings {
        val o = runCatching { org.json.JSONObject(json) }.getOrElse {
            return AetherCliSettings(identityFile = identityFile, socksPort = socksPort)
        }
        return AetherCliSettings(
            protocol = o.optString("protocol", "masque").ifBlank { "masque" },
            socksPort = socksPort,
            identityFile = identityFile,
            upstream = o.optString("upstream"),
            peer = o.optString("peer"),
            scanMode = o.optString("scanMode", "balanced").ifBlank { "balanced" },
            ip = o.optString("ip"),
            transport = o.optString("transport", "auto").ifBlank { "auto" },
            noize = o.optString("noize"),
            ech = o.optBoolean("ech", false),
            dns = o.optString("dns"),
            keepalive = o.optInt("keepalive", 5).coerceIn(0, 3600),
            quickReconnect = o.optBoolean("quickReconnect", false),
            exitLoc = o.optString("exitLoc"),
            apiAddress = o.optString("apiAddress"),
            apiHost = o.optString("apiHost"),
            apiSni = o.optString("apiSni"),
            masqueSni = o.optString("masqueSni"),
            fragment = o.optBoolean("fragment", false),
            fragmentSize = o.optInt("fragmentSize", 0),
            fragmentDelay = o.optInt("fragmentDelay", 0),
            team = o.optString("team"),
            tlsGroups = o.optString("tlsGroups"),
            tlsKeyShares = o.optString("tlsKeyShares"),
            tlsSigalgs = o.optString("tlsSigalgs"),
            tls13Ciphers = o.optString("tls13Ciphers"),
            tlsCertCompression = o.optString("tlsCertCompression"),
            tlsAlps = o.optString("tlsAlps"),
            enableGreaseSigalgs = o.optBoolean("enableGreaseSigalgs", false),
            enableEchGrease = o.optBoolean("enableEchGrease", false),
            tlsVerify = o.optBoolean("tlsVerify", false),
            handshakeVia = o.optString("handshakeVia"),
            nat64 = o.optString("nat64"),
            opener = o.optString("opener"),
            insecure = o.optBoolean("insecure", false),
        )
    }
}
