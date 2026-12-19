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
    val protocol: String = "wireguard",          // wireguard | masque | wom | gool | mim
    val socksPort: Int = 10822,
    val identityFile: String = "",               // Optional specific file; empty = automatic from working directory
    val upstream: String = "",                   // full URI, e.g. socks5://host:port
    val peer: String = "",                       // gateway endpoint override (empty = auto gateway scan if scanMode set)
    val scanMode: String = "",                   // turbo | balanced | thorough | verified | ironclad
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

    val PROTOCOLS = listOf("wireguard", "wg", "masque", "wom", "wg-over-masque", "gool", "mim")

    /** Countries Aether v2.5.0 has public NAT64s in, for the WOM exit picker. */
    val NAT64_COUNTRIES = listOf("NL", "GB", "FI", "US")

    val OPENERS = listOf("auto", "stun", "quic-v2", "off")

    /** Protocols whose (outer) hop is an HTTP/3 MASQUE handshake. */
    private val HTTP3_PROTOCOLS = setOf("masque", "mim", "masque-in-masque", "wom", "wg-over-masque")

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

        val effectiveProto = when (protoRaw) {
            "wom", "wg-over-masque" -> "gool"
            else -> protoRaw
        }

        args += listOf(
            "--bind", "127.0.0.1:${s.socksPort}",
            "--protocol", effectiveProto,
            "--log-level", "info",
        )

        if (protoRaw == "gool" || protoRaw == "warp-in-warp" || protoRaw == "wiw") {
            args += "--gool-classic"
        }

        fun add(flag: String, value: String) {
            val v = value.trim()
            if (v.isNotEmpty()) args += listOf(flag, v)
        }

        add("--upstream", s.upstream)

        // Endpoint selection vs Auto Scan
        val peerStr = s.peer.trim()
        if (peerStr.isNotEmpty()) {
            when (protoRaw) {
                "gool", "warp-in-warp", "wiw" -> {
                    if (peerStr.contains(",")) {
                        val outer = peerStr.substringBefore(",").trim()
                        val inner = peerStr.substringAfter(",").trim()
                        if (outer.isNotEmpty()) add("--wiw-outer", outer)
                        if (inner.isNotEmpty()) add("--wiw-inner", inner)
                    } else {
                        add("--peer", peerStr)
                    }
                }
                "mim", "masque-in-masque" -> {
                    if (peerStr.contains(",")) {
                        val outer = peerStr.substringBefore(",").trim()
                        val inner = peerStr.substringAfter(",").trim()
                        if (outer.isNotEmpty()) add("--mim-outer", outer)
                        if (inner.isNotEmpty()) add("--mim-inner", inner)
                    } else {
                        add("--peer", peerStr)
                    }
                }
                else -> {
                    add("--peer", peerStr)
                }
            }
        } else if (s.scanMode.isNotBlank()) {
            add("--scan", s.scanMode)
            if (s.quickReconnect) {
                args += "--quick-reconnect"
            }
        }

        add("--exit-loc", s.exitLoc)

        // v2.5.0 options. Each is passed only where Aether accepts it, so a
        // setting left over from another protocol can never stop the CLI.
        if (protoRaw in HTTP3_PROTOCOLS) {
            normalizeHandshakeVia(s.handshakeVia)?.let { args += listOf("--handshake-via", it) }
            s.opener.trim().lowercase().takeIf { it in OPENERS && it != "auto" }
                ?.let { args += listOf("--opener", it) }
        }
        if (protoRaw == "wom" || protoRaw == "wg-over-masque") {
            normalizeNat64(s.nat64)?.takeIf { it != "auto" }?.let { args += listOf("--nat64", it) }
        }
        add("--api-address", s.apiAddress)
        add("--api-host", s.apiHost)
        add("--api-sni", s.apiSni)
        add("--masque-sni", s.masqueSni)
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

    // ── JSON persistence ──

    fun toJson(s: AetherCliSettings): String = org.json.JSONObject().apply {
        put("protocol", s.protocol)
        put("upstream", s.upstream)
        put("peer", s.peer)
        put("scanMode", s.scanMode)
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
            protocol = o.optString("protocol", "wireguard").ifBlank { "wireguard" },
            socksPort = socksPort,
            identityFile = identityFile,
            upstream = o.optString("upstream"),
            peer = o.optString("peer"),
            scanMode = o.optString("scanMode"),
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
