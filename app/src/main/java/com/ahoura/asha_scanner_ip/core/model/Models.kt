package com.ahoura.asha_scanner_ip.core.model

/**
 * Domain models for the scanner. These are a faithful Kotlin port of the data
 * structures used by SenPaiScanner (Go) — config, parsed proxy, probe modes and
 * results — adapted to Android/Kotlin idioms.
 */

/** UI / app language selection. Lives in core/model so data/settings never depend on ui. */
enum class Lang(val code: String) { FA("fa"), EN("en") }

/** UI theme options: Obsidian Dark (default), Daylight Light, Deep Slate, and AMOLED High-Contrast. */
enum class AppTheme(val key: String) {
    CYBER_NEON("cyber_neon"),
    LIGHT_CLEAN("light_clean"),
    OLED_HIGH_CONTRAST("oled_contrast"),
    DEEP_SLATE("deep_slate"),
}

/** Text scaling factor for improved legibility (e.g. for users wearing glasses). */
enum class FontScaleOption(val key: String, val multiplier: Float) {
    NORMAL("normal", 1.0f),
    LARGE("large", 1.15f),
    EXTRA_LARGE("extra_large", 1.30f),
}

/** Phase-1 probe handshake depth. Escalating levels of verification. */
enum class ProbeMode(val wire: String) {
    TCP("tcp"),   // raw TCP connect only
    TLS("tls"),   // TCP + TLS handshake (SNI)
    HTTP("http"); // TCP + TLS + HTTPS GET /cdn-cgi/trace

    companion object {
        fun from(s: String?): ProbeMode =
            entries.firstOrNull { it.wire.equals(s?.trim(), ignoreCase = true) } ?: HTTP
    }
}

/** Supported proxy protocols for the config the user pastes or imports. */
enum class Protocol(val scheme: String) {
    VLESS("vless"),
    VMESS("vmess"),
    TROJAN("trojan"),
    SHADOWSOCKS("ss"),
    HYSTERIA2("hy2"),
    WIREGUARD("wireguard"),
    SOCKS("socks"),
    HTTP("http"),
    RAW_JSON("json"),
    STORMDNS("stormdns"),
    AETHER("aether");

    /** Short uppercase badge shown in server rows and active-profile cards. */
    val displayTag: String
        get() = when (this) {
            VLESS -> "VLESS"
            VMESS -> "VMESS"
            TROJAN -> "TROJAN"
            SHADOWSOCKS -> "SS"
            HYSTERIA2 -> "HY2"
            WIREGUARD -> "WG"
            SOCKS -> "SOCKS5"
            HTTP -> "HTTP"
            RAW_JSON -> "XRAY JSON"
            STORMDNS -> "DNS TUNNEL"
            AETHER -> "AETHER"
        }

    /** True when this protocol runs natively inside bundled libxray.so. */
    val runsOnXray: Boolean
        get() = this != STORMDNS && this != AETHER

    /** True when this protocol can participate as a hop in an Xray multi-hop chain. */
    val supportsChaining: Boolean
        get() = runsOnXray && this != RAW_JSON

    companion object {
        fun fromScheme(s: String): Protocol? = when (s.lowercase()) {
            "vless" -> VLESS
            "vmess" -> VMESS
            "trojan" -> TROJAN
            "ss", "shadowsocks" -> SHADOWSOCKS
            "hy2", "hysteria2", "hysteria" -> HYSTERIA2
            "wg", "wireguard" -> WIREGUARD
            "socks", "socks5", "socks5h" -> SOCKS
            "http", "https" -> HTTP
            "stormdns", "masterdns", "cottendns" -> STORMDNS
            "aether", "warp" -> AETHER
            else -> null
        }
    }
}

/** Predefined scan profiles mirroring Aether-GUI's tiers. */
enum class ScanTier {
    TURBO,     // Fastest discovery, TCP only
    BALANCED,  // The middle ground
    THOROUGH,  // Deep handshake, more samples
    STEALTH,   // Slow and careful to avoid DPI
    IRONCLAD,  // Full HTTP verification + high stability check
    CUSTOM     // Manual tweaks
}

/**
 * A parsed proxy link or raw Xray JSON config. Covers VLESS, VMess, Trojan,
 * Shadowsocks (SIP002/legacy/SIP003), Hysteria2, WireGuard, SOCKS5, HTTP,
 * raw Xray JSON, StormDNS/CottenDNS, and Aether profiles.
 */
data class ProxyConfig(
    val protocol: Protocol,
    val address: String,          // original host (domain or IP) from the link
    val port: Int,
    val uuid: String = "",        // VLESS / VMess id
    val password: String = "",    // Trojan / SS / Hysteria2 / SOCKS / HTTP password
    val username: String = "",    // SOCKS / HTTP username
    val alterId: Int = 0,         // VMess alterId
    val method: String = "",      // Shadowsocks cipher (e.g. aes-256-gcm, 2022-blake3-aes-128-gcm)
    val encryption: String = "none", // VLESS encryption / VMess security / Aether proto
    val flow: String = "",
    val security: String = "none", // none | tls | reality
    val sni: String = "",
    val fingerprint: String = "",
    val alpn: List<String> = emptyList(),
    val allowInsecure: Boolean = false,
    val network: String = "tcp",   // tcp | ws | grpc | xhttp | splithttp | httpupgrade | http | h2 | kcp
    val headerType: String = "",   // tcp header obfuscation (e.g. "http" for SIP003 obfs-local)
    val path: String = "/",
    val hostHeader: String = "",   // ws/xhttp/http Host header
    val serviceName: String = "",  // grpc
    val mode: String = "",         // grpc/xhttp mode
    val publicKey: String = "",    // reality pbk
    val shortId: String = "",      // reality sid
    val spiderX: String = "",      // reality spx
    val mldsa65Verify: String = "", // reality PQ ML-DSA-65 verify key (pqv)
    val echConfigList: String = "", // TLS Encrypted Client Hello (ech)
    val xhttpExtra: String = "",   // XHTTP extra JSON config (extra)
    val cipherSuites: String = "", // custom TLS cipher suites (cs)
    val dialMode: String = "",     // outbound sockopt dialMode
    // Hysteria2 specific
    val obfsPassword: String = "",
    val portHopping: String = "",
    val hopInterval: String = "",
    val bandwidthUp: String = "",
    val bandwidthDown: String = "",
    // WireGuard specific
    val wgPrivateKey: String = "",
    val wgPublicKey: String = "",
    val wgPresharedKey: String = "",
    val wgAddresses: List<String> = emptyList(),
    val wgReserved: String = "",
    val wgMtu: Int = 1420,
    val wgKeepalive: Int = 0,
    // Raw Xray JSON passthrough
    val rawJson: String = "",
    val remark: String = "",
    val raw: String = "",
) {
    /** Effective SNI to present when probing/validating an edge for this config. */
    fun effectiveSni(): String = sni.ifBlank { hostHeader.ifBlank { address } }

    /** Whether this DNS tunnel profile targets the CottenDNS client engine. */
    fun isCottenDns(): Boolean =
        raw.startsWith("cottendns://", ignoreCase = true) ||
        raw.contains("cottendns", ignoreCase = true) ||
        remark.contains("cotten", ignoreCase = true)

    /** Returns "cottendns" or "stormdns" engine name. */
    fun dnsEngine(): String = if (isCottenDns()) "cottendns" else "stormdns"
}

/** User-tunable scan parameters. Defaults mirror SenPaiScanner's ScanDefaults. */
data class ScanConfig(
    val tier: ScanTier = ScanTier.BALANCED,
    val count: Int = 500,
    val concurrency: Int = 50,
    val timeoutMs: Long = 5_000,
    val tries: Int = 4,
    val ports: List<Int> = listOf(443),
    val mode: ProbeMode = ProbeMode.HTTP,
    val useV4: Boolean = true,
    val useV6: Boolean = false,
    val top: Int = 10,
    val stabilityCount: Int = 4,      // Number of re-checks in Phase 1.5
    val speedTest: Boolean = true,   // run Phase-2 throughput validation on the top results
    val smartStop: Boolean = true,   // stop Phase-1 early once plenty of healthy IPs are found
    val fragment: Boolean = false,   // attempt TLS fragmentation to dodge DPI
    val sniOverride: String = "",    // optional manual SNI; blank -> rotate/derive
    val extraCidrs: List<String> = emptyList(),
    // Precise CF IPv4 ranges loaded from the bundled asset (ircfspace list).
    // Empty -> fall back to the small official CloudflareRanges.V4 constant.
    val customV4Ranges: List<String> = emptyList(),
    // When non-empty, scan exactly these IPs instead of generating random ones
    // (Test-IPs mode).
    val explicitIps: List<String> = emptyList(),
    // Open-site fallback: if Phase-1 finds zero healthy IPs, resolve these
    // Cloudflare-fronted domains and probe their edge IPs instead. Loaded from
    // the bundled cf_domains.txt asset, optionally extended by the user.
    val fallbackToDomains: Boolean = true,
    val fallbackDomains: List<String> = emptyList(),
    // Gentle mode: max 25 workers, 6s timeout, 40 probes/s rate limiter for sensitive ISPs
    val gentle: Boolean = false,
    // Skip reachability scan and test targets directly via Phase-2 speed test
    val phase2Only: Boolean = false,
    // Anti-DPI TLS ClientHello fragmentation recipe
    val antiDpi: AntiDpiConfig = AntiDpiConfig(),
    // Pasted custom target list text (IPs, CIDRs, ranges, domains)
    val pastedTargets: String = "",
) {
    companion object {
        /** Common Cloudflare-friendly TLS ports, as offered by the original UI. */
        val COMMON_PORTS = listOf(443, 8443, 2053, 2083, 2087, 2096)
        val COUNT_PRESETS = listOf(100, 500, 1000, 5000, 10000, 20000)
    }
}

/**
 * Per-IP scan outcome. Aggregates the [tries] latency samples plus optional
 * Phase-2 throughput. [healthy] is computed by the engine.
 */
data class ScanResult(
    val ip: String,
    val port: Int,
    val mode: ProbeMode,
    val latenciesMs: List<Long> = emptyList(),
    val attempts: Int = 0,
    val tlsOk: Boolean = false,
    val httpStatus: Int = 0,
    val colo: String = "",
    val throughputBytesPerSec: Double = 0.0,
    val speedTested: Boolean = false,
    val healthy: Boolean = false,
    val passRate: Double = 1.0,  // Fraction of successful handshakes in stability phase
    val timestamp: Long = 0L,
) {
    val endpoint: String get() = if (ip.contains(":") && !ip.startsWith("[")) "[$ip]:$port" else "$ip:$port"

    /** Average latency of successful samples, in ms. 0 if none. */
    val avgLatencyMs: Double
        get() = if (latenciesMs.isEmpty()) 0.0 else latenciesMs.average()

    /** Min latency, ms. */
    val minLatencyMs: Long get() = latenciesMs.minOrNull() ?: 0L

    /** Jitter = max-min of latency samples, ms. */
    val jitterMs: Long
        get() = if (latenciesMs.size < 2) 0L else (latenciesMs.max() - latenciesMs.min())

    /** Packet loss fraction in [0,1] given the number of attempts. */
    val loss: Double
        get() = if (attempts <= 0) 0.0 else (1.0 - (latenciesMs.size.toDouble() / attempts)).coerceIn(0.0, 1.0)

    /** Throughput in Mbps for display. */
    val throughputMbps: Double get() = throughputBytesPerSec * 8.0 / 1_000_000.0
}

/** Lifecycle of a scan run. */
enum class ScanPhase { IDLE, PROBING, RESOLVING, STABILITY, VALIDATING, DONE, CANCELLED, ERROR }

/** Streamed progress snapshot emitted by the engine while scanning. */
data class ScanProgress(
    val phase: ScanPhase = ScanPhase.IDLE,
    val tested: Int = 0,
    val total: Int = 0,
    val found: Int = 0,
    val validated: Int = 0,
    val validateTotal: Int = 0,
    val elapsedMs: Long = 0L,
    val best: List<ScanResult> = emptyList(),
    val error: String? = null,
    // True once the engine has switched to the open-site fallback (probing IPs
    // resolved from Cloudflare-fronted domains because the range scan found none).
    val usingFallback: Boolean = false,
    // Rolling window of the most recent probe latencies (ms) for the live
    // oscilloscope. A value of 0 marks a miss/timeout (drawn as a dropout spike).
    // Bounded by the engine, oldest-first, so the UI just plots it left→right.
    val latencyTrace: List<Int> = emptyList(),
    // Live logs for the hacker-terminal view
    val logs: List<String> = emptyList(),
)
