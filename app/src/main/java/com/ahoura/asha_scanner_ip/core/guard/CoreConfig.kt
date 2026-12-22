package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import com.msnguard.vpn.NativeCore
import org.json.JSONObject
import java.io.File

object CoreConfig {
    /**
     * The one SOCKS port the app uses, everywhere.
     *
     * Was user-configurable, which served no purpose once proxy mode was removed:
     * in VPN mode nothing binds this port except Psiphon's own Go controller, and
     * the TUN is created *before* Psiphon starts, so the port has to be known up
     * front anyway. Hardcoding it removes a setting that could only break things.
     */
    const val SOCKS_PORT = 1819

    /**
     * Where the Rust core publishes its SOCKS5 listener in Psiphon-over-WARP mode.
     *
     * Must differ from [SOCKS_PORT]: in that mode both listeners exist at once —
     * the core's (WARP, the outer leg) and Psiphon's (the inner leg, which
     * tun2socks dials). Reusing one port would make the second bind fail and the
     * chain would silently collapse to whichever came up first.
     */
    const val CHAIN_SOCKS_PORT = 1820

    /**
     * Which outer transport last carried the chain on this device.
     *
     * An index into [CHAIN_OUTER_LADDER]. The next connect starts there instead of
     * walking the whole ladder again, so a SIM that needs WireGuard pays the MASQUE
     * timeout only once, ever.
     */
    const val CHAIN_OUTER_PREF = "chain_outer_index"

    /**
     * Which transport last carried a PLAIN (unchained) tunnel far enough to move
     * real bytes, as a `CHAIN_OUTER_LADDER` entry — or absent if none ever has.
     *
     * Separate key from [CHAIN_OUTER_PREF] because they are different measurements
     * and must not overwrite each other:
     *
     *  - [CHAIN_OUTER_PREF] = "this transport carried Psiphon **inside** it". Direct
     *    evidence about the chain.
     *  - this key = "this transport reached the internet on this carrier **on its
     *    own**". Weaker evidence for the chain — carrying Psiphon is a harder job
     *    than carrying ordinary traffic — but far better than the static ladder
     *    order when the chain has no history yet.
     *
     * So the chain's own memory always wins; this is only consulted when it is
     * absent. See [GuardVpnService.raiseOuterLeg].
     *
     * Written only after the byte threshold in
     * [GuardVpnService.recordWorkingPlainTransport] — a handshake is not
     * evidence, which is the whole lesson of the fake-connected bugs.
     */
    const val PLAIN_WORKING_TRANSPORT_PREF = "plain_working_transport"

    const val MIM_ARMED_PREF = "mim_armed"
    const val MIM_ARMED_DEFAULT = false
    const val MIM_PROTOCOL = "mim"

    /**
     * Floating MASQUE SNI (ported from MSN-GUARD v3.5).
     *
     * `www.cloudflare.com` is blocked for MASQUE HTTP/2 on Iranian carriers
     * (especially IR-MCI / Hamrah-e Aval). Defaulting to `chatgpt.com` — with
     * 30 curated Cloudflare-fronted presets and custom domain support — lets
     * MASQUE/MIM/WOM connect cleanly across Iranian ISPs.
     */
    const val MASQUE_SNI_PREF = "masque_sni"
    // Dec 2026 field measurements on Irancell/Iranian carriers: `android.chat.openai.com`
    // passed 100% of TLS handshakes even when `chatgpt.com` started getting cut.
    const val MASQUE_SNI_DEFAULT = "android.chat.openai.com"

    val MASQUE_SNI_PRESETS: List<String> = listOf(
        "android.chat.openai.com",
        "openai.com",
        "chatgpt.com",
        "grok.com",
        "nodejs.org",
        "hubspot.com",
        "www.chatgpt.com",
        "chat.openai.com",
        "ws.chatgpt.com",
        "tcr9i.chat.openai.com",
        "chess.com",
        "cloudflareinsights.com",
        "elsevier.com",
        "qaraati.ir",
        "iranva.ir",
        "app.hubspot.com",
        "masterwow.ir",
        "ilovepdf.com",
        "tgju.org",
        "hcaptcha.com",
        "github.com",
        "sciencedirect.com",
        "researchgate.net",
        "hyundai.com",
        "verizon.com",
        "scopus.com",
        "sourceforge.net",
        "speedtest.net",
        "npmjs.com",
        "tandfonline.com",
        "speedtest.org",
        "yahoo.com",
        "www.cloudflare.com",
    )

    /**
     * Validates and normalizes a MASQUE TLS SNI domain name matching Aether's
     * `masque_sni_of`: trims whitespace, drops a single trailing dot, rejects
     * empty values, IPv4/IPv6 literals, or invalid DNS labels.
     */
    fun masqueSniOf(raw: String): String? {
        val value = raw.trim()
        if (value.isEmpty()) return null
        val name = value.removeSuffix(".")
        if (name.endsWith('.') || isIpv4Literal(name) || !isValidDomainName(name)) return null
        return name
    }

    private fun isIpv4Literal(value: String): Boolean {
        val parts = value.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' }
        }
    }

    private fun isValidDomainName(value: String): Boolean {
        if (value.isEmpty() || value.length > 253) return false
        return value.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 && label.all { ch ->
                ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' || ch == '_'
            }
        }
    }

    val MASQUE_SNI_FALLBACK_ROTATION: List<String> = listOf(
        "android.chat.openai.com",
        "openai.com",
        "chatgpt.com",
        "grok.com",
        "nodejs.org",
        "hubspot.com",
        "chess.com",
        "cloudflareinsights.com",
        "github.com",
        "www.cloudflare.com",
    )

    fun masqueSni(context: Context): String =
        masqueSniOf(
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                .getString(MASQUE_SNI_PREF, MASQUE_SNI_DEFAULT).orEmpty()
        ) ?: MASQUE_SNI_DEFAULT

    /**
     * Returns the `--masque-sni` argument for Aether v2.5.0:
     * - When [includeFallbacks] is true (default for unset/default SNI and automatic retry rungs),
     *   puts the user's chosen SNI first and appends curated fallback SNIs so Aether's prober
     *   automatically rotates past per-carrier SNI blocks in a single scan.
     * - When the user explicitly selected a non-default SNI and [includeFallbacks] is false,
     *   honors that exact single SNI on pass 1.
     */
    fun masqueSniListArg(context: Context, includeFallbacks: Boolean = false): String {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val hasExplicit = prefs.contains(MASQUE_SNI_PREF)
        val primary = masqueSni(context)
        if (!includeFallbacks && hasExplicit && !primary.equals(MASQUE_SNI_DEFAULT, ignoreCase = true)) {
            return primary
        }
        return (listOf(primary) + MASQUE_SNI_FALLBACK_ROTATION)
            .distinctBy { it.lowercase() }
            .joinToString(",")
    }

    fun setMasqueSni(context: Context, raw: String): Boolean {
        val valid = masqueSniOf(raw) ?: return false
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(MASQUE_SNI_PREF, valid).apply()
        return true
    }

    const val IRAN_BYPASS_PREF = "iran_bypass"

    fun iranBypassEnabled(context: Context): Boolean =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getBoolean(IRAN_BYPASS_PREF, false)

    fun setIranBypassEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putBoolean(IRAN_BYPASS_PREF, enabled).apply()
    }

    // ── Psiphon CDN Fronting (ported from MSN-GUARD v3.5) ──
    const val PSIPHON_MODE_PREF = "psiphon_connection_mode"
    const val PSIPHON_MODE_AUTO = "auto"
    const val PSIPHON_MODE_CDN = "cdn_fronting"
    const val PSIPHON_CDN_IPS_PREF = "psiphon_cdn_edge_ips"
    const val PSIPHON_CDN_SNI_PREF = "psiphon_cdn_sni_hostnames"

    val CDN_EDGE_IPS: List<String> = listOf(
        "23.215.0.206", "23.215.0.203", "23.212.250.91", "23.212.250.78",
        "23.12.147.13", "23.12.147.29", "23.73.207.8", "23.73.207.15",
        "92.123.102.43",
    )

    val CDN_DEFAULT_VERIFY_NAMES: List<String> = listOf(
        "a248.e.akamai.net", "a.akamaized.net", "a.akamaized-staging.net",
        "a.akamaihd.net", "a.akamaihd-staging.net", "www.akamai.com",
    )

    fun psiphonConnectionMode(context: Context): String {
        val stored = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(PSIPHON_MODE_PREF, PSIPHON_MODE_AUTO)
            ?.trim().orEmpty().lowercase()
        return if (stored == PSIPHON_MODE_CDN) PSIPHON_MODE_CDN else PSIPHON_MODE_AUTO
    }

    fun setPsiphonConnectionMode(context: Context, mode: String) {
        val normalized = if (mode.trim().equals(PSIPHON_MODE_CDN, ignoreCase = true)) PSIPHON_MODE_CDN else PSIPHON_MODE_AUTO
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(PSIPHON_MODE_PREF, normalized).apply()
    }

    fun isCdnFronting(context: Context): Boolean =
        psiphonConnectionMode(context) == PSIPHON_MODE_CDN

    fun cdnEdgeIps(context: Context): String =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(PSIPHON_CDN_IPS_PREF, "").orEmpty()

    fun setCdnEdgeIps(context: Context, raw: String) {
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(PSIPHON_CDN_IPS_PREF, raw.trim()).apply()
    }

    fun cdnSniHostnames(context: Context): String =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(PSIPHON_CDN_SNI_PREF, "").orEmpty()

    fun setCdnSniHostnames(context: Context, raw: String) {
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(PSIPHON_CDN_SNI_PREF, raw.trim()).apply()
    }

    fun parseCdnIpList(raw: String): List<String> {
        val seen = HashSet<String>()
        return raw.split("[\\s,;]+".toRegex())
            .map { it.trim() }
            .filter { it.isNotEmpty() && (isValidIpv4(it) || isValidIpv4Cidr(it)) }
            .filter { seen.add(it) }
    }

    fun parseCdnSniList(raw: String): List<String> {
        val seen = HashSet<String>()
        return raw.split("[\\s,;]+".toRegex())
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && it.contains('.') && !isIpv4Literal(it) && isValidDomainName(it) }
            .filter { seen.add(it) }
    }

    private fun isValidIpv4Cidr(value: String): Boolean {
        val slash = value.indexOf('/')
        if (slash <= 0) return false
        val prefix = value.substring(0, slash)
        val bits = value.substring(slash + 1)
        return isValidIpv4(prefix) &&
            bits.isNotEmpty() && bits.length <= 2 &&
            bits.all { it.isDigit() } && bits.toIntOrNull()?.let { it in 0..32 } == true
    }

    // ── Lantern (Radiance) settings (ported from MSN-GUARD v3.5) ──
    const val LANTERN_POOL_PREF = "lantern_server_pool"
    const val LANTERN_DNS_REGION_PREF = "lantern_dns_region"

    fun lanternPool(context: Context): String {
        val v = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(LANTERN_POOL_PREF, "iran")?.trim()?.lowercase().orEmpty()
        return if (v == "global") "global" else "iran"
    }

    fun setLanternPool(context: Context, pool: String) {
        val v = if (pool.trim().equals("global", ignoreCase = true)) "global" else "iran"
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(LANTERN_POOL_PREF, v).apply()
    }

    fun lanternDnsRegion(context: Context): String {
        val v = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(LANTERN_DNS_REGION_PREF, "iran")?.trim()?.lowercase().orEmpty()
        return if (v in setOf("iran", "auto", "russia", "international")) v else "iran"
    }

    fun setLanternDnsRegion(context: Context, region: String) {
        val v = region.trim().lowercase().takeIf { it in setOf("iran", "auto", "russia", "international") } ?: "iran"
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(LANTERN_DNS_REGION_PREF, v).apply()
    }

    /**
     * Resolves the effective aethernoize obfuscation profile for [protocol]
     * (MSN-GUARD v3.5 commit `5c53ce96`: WireGuard/WoW default to `aggressive`,
     * while MASQUE H2 uses no UDP obfuscation).
     */
    fun obfuscationProfileForProtocol(context: Context, protocol: String): String? {
        val p = protocol.trim().lowercase()
        if (p in setOf("masque", "mim", "masque-in-masque", "wom", "wg-over-masque")) {
            return null
        }
        val stored = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString("obfuscation_profile", "")?.trim()?.lowercase().orEmpty()
        if (stored in setOf("off", "light", "balanced", "aggressive", "firewall", "gfw")) {
            return stored
        }
        return "aggressive"
    }

    fun mimArmed(context: Context): Boolean =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getBoolean(MIM_ARMED_PREF, MIM_ARMED_DEFAULT)

    fun vpnMtu(context: Context, default: Int = 1280): Int {
        return context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getInt("vpn_mtu", default)
    }

    fun setVpnMtu(context: Context, mtu: Int) {
        val clamped = mtu.coerceIn(1280, 1500)
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit()
            .putInt("vpn_mtu", clamped)
            .putInt(MtuConfig.KEY_MASQUE, clamped)
            .putInt(MtuConfig.KEY_WIREGUARD, clamped)
            .putInt(MtuConfig.KEY_WOW, clamped)
            .apply()
    }


    /**
     * Parses [raw] into `(host, port, isIpv6)` without breaking IPv6 colons.
     * Supports `[2606:4700::1]:443`, `[2606:4700::1]`, bare `2606:4700::1`,
     * `162.159.192.1:2408`, and `162.159.192.1`.
     */
    fun splitHostPort(raw: String?): Triple<String, Int?, Boolean>? {
        val clean = raw?.trim().orEmpty()
        if (clean.isEmpty()) return null

        val host: String
        val port: Int?
        val isIpv6: Boolean

        if (clean.startsWith("[") && clean.contains("]:")) {
            host = clean.substringBeforeLast("]:").removePrefix("[").trim()
            port = clean.substringAfterLast("]:").toIntOrNull()
            isIpv6 = true
        } else if (clean.startsWith("[") && clean.endsWith("]")) {
            host = clean.removeSurrounding("[", "]").trim()
            port = null
            isIpv6 = true
        } else if (clean.count { it == ':' } >= 2) {
            // Unbracketed IPv6 without explicit port
            host = clean
            port = null
            isIpv6 = true
        } else if (clean.contains(":")) {
            // IPv4 or hostname with port
            host = clean.substringBeforeLast(":").trim()
            port = clean.substringAfterLast(":").toIntOrNull()
            isIpv6 = false
        } else {
            host = clean
            port = null
            isIpv6 = false
        }

        if (host.isEmpty()) return null
        return Triple(host, port, isIpv6)
    }

    /** Returns the bare IPv4/IPv6/hostname portion of [raw], or null if empty. */
    fun extractEndpointHost(raw: String?): String? = splitHostPort(raw)?.first

    /** True when [raw] represents an IPv6 address (with or without brackets/port). */
    fun isIpv6Address(raw: String?): Boolean = splitHostPort(raw)?.third == true

    /**
     * Formats an endpoint for `AETHER_ENROLL_ADDRESS` (WARP account API uses HTTPS/443).
     * Properly brackets IPv6 addresses and strips WireGuard UDP ports (e.g. `:2408`).
     */
    fun formatEnrollAddress(rawEndpoint: String?, fallback: String = "162.159.192.1:443"): String {
        val (host, _, isIpv6) = splitHostPort(rawEndpoint) ?: return fallback
        return if (isIpv6) "[$host]:443" else "$host:443"
    }

    /**
     * Formats an endpoint or clean IP to ensure the port matches protocol expectations.
     * MASQUE / MIM run over HTTPS/QUIC (port 443). WireGuard / WoW run over port 2408.
     * Port 2408 is NEVER valid for MASQUE (Cloudflare does not listen for TLS/QUIC on 2408).
     */
    fun formatPeerForProtocol(rawPeer: String?, protocol: String): String? {
        val (host, port, isIpv6) = splitHostPort(rawPeer) ?: return null

        val isMasque = protocol.lowercase() in listOf(
            "pow", "masque", "mim", "wom", "chain", "psiphon-over-warp", "tor-over-warp", "wg-over-masque"
        )
        val targetPort = if (isMasque) {
            if (port == 2408 || port == null) 443 else port
        } else {
            if (port == 443 || port == null) 2408 else port
        }

        return if (isIpv6) "[$host]:$targetPort" else "$host:$targetPort"
    }

    private val WARP_PREFIXES = listOf(
        "162.159.192.", "162.159.193.", "162.159.195.", "162.159.204.",
        "162.159.196.", "162.159.197.", "162.159.198.", "162.159.199.",
        "2606:4700:d0:", "2606:4700:d1:", "2606:4700:"
    )

    /**
     * WARP WireGuard-only endpoints (UDP). They are also ordinary Cloudflare
     * CDN edges — among the most common results of a clean-IP scan in Iran —
     * and are not MASQUE gateways, so they are accepted only for WireGuard.
     * Accepting them for every protocol made CDN scan results become the
     * first MASQUE peers dialled (and the pinned --peer of Aether profiles),
     * which turned every MASQUE connect into a wait for dead peers.
     */
    private val WARP_WIREGUARD_ONLY_PREFIXES = listOf(
        "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
    )

    private val WIREGUARD_PROTOCOLS = setOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")

    /**
     * Checks whether an IP or endpoint belongs to known Cloudflare WARP/MASQUE
     * Anycast ranges. With a WireGuard [protocol], the WireGuard-only ranges
     * count too; with none (or any other protocol) they do not.
     */
    fun isWarpEndpoint(raw: String?, protocol: String? = null): Boolean {
        val host = extractEndpointHost(raw) ?: return false
        if (WARP_PREFIXES.any { host.startsWith(it) }) return true
        return protocol?.lowercase() in WIREGUARD_PROTOCOLS &&
            WARP_WIREGUARD_ONLY_PREFIXES.any { host.startsWith(it) }
    }

    /**
     * Points to uac-pow-clean-h2.json in filesDir, where native Aether directly looks for
     * pre-validated clean HTTP/2 endpoints to bypass prober scanning failures.
     */
    val DEFAULT_CLEAN_H2_PEERS = listOf(
        "162.159.199.238:443",
        "162.159.197.250:443",
        "162.159.192.1:443",
        "162.159.193.1:443",
        "162.159.195.1:443",
        "162.159.204.1:443",
        "162.159.198.1:443",
        "162.159.199.1:443",
        "162.159.192.2:443",
        "162.159.193.2:443",
        "162.159.195.2:443",
        "162.159.204.2:443",
        "162.159.198.2:443",
        "162.159.199.2:443",
        "[2606:4700:d0::a29f:c001]:443",
        "[2606:4700:d1::a29f:c101]:443",
    )

    fun ensureCleanH2Peers(context: Context, extraPeers: List<String> = emptyList()) {
        val existing = cleanH2Peers(context).filter { isWarpEndpoint(it) }
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val savedCleanIp = prefs.getString("clean_ip", null)?.trim()?.takeIf { isWarpEndpoint(it) }?.let { listOf(it) } ?: emptyList()
        val savedH2Peer = prefs.getString("clean_h2_peer", null)?.trim()?.takeIf { isWarpEndpoint(it) }?.let { listOf(it) } ?: emptyList()
        val manual = prefs.getString("manual_endpoint", null)?.trim()?.takeIf { isWarpEndpoint(it) }?.let { listOf(it) } ?: emptyList()
        val all = (manual + savedH2Peer + extraPeers.filter { isWarpEndpoint(it) } + savedCleanIp + existing + DEFAULT_CLEAN_H2_PEERS)
            .filter { isWarpEndpoint(it) }
            .mapNotNull { formatPeerForProtocol(it, "masque") }
            .distinct()
        syncCleanH2Peers(context, all)
    }

    /**
     * Purges cached MASQUE endpoints from native Aether if a bad endpoint was cached.
     */
    fun purgeMasqueCache(context: Context) {
        runCatching {
            File(context.filesDir, "uac-pow-masque-cache.json").takeIf { it.exists() }?.delete()
            File(context.filesDir, "masque-gateway-cache.json").takeIf { it.exists() }?.delete()
        }
    }

    /**
     * Points to uac-pow-clean-h2.json in filesDir, where native Aether directly looks for
     * pre-validated clean HTTP/2 endpoints to bypass prober scanning failures.
     */
    fun cleanH2File(context: Context): File = File(context.filesDir, "uac-pow-clean-h2.json")

    /**
     * Synchronizes a list of clean endpoints into uac-pow-clean-h2.json.
     * When this file exists, Aether dials saved clean peers immediately without running
     * the native prober against blocked endpoints.
     */
    fun syncCleanH2Peers(context: Context, peers: List<String>) {
        val validPeers = peers.filter { isWarpEndpoint(it) }
            .mapNotNull { formatPeerForProtocol(it, "masque") }
            .distinct()
        val finalPeers = if (validPeers.isNotEmpty()) validPeers else DEFAULT_CLEAN_H2_PEERS
        runCatching {
            val file = cleanH2File(context)
            val json = JSONObject().apply {
                put("peers", org.json.JSONArray(finalPeers))
            }
            file.writeText(json.toString())
        }
    }

    fun cleanH2Peers(context: Context): List<String> {
        val file = cleanH2File(context)
        if (!file.isFile) return emptyList()
        return runCatching {
            val text = file.readText()
            val json = JSONObject(text)
            val arr = json.optJSONArray("peers") ?: return emptyList()
            (0 until arr.length()).map { arr.getString(it) }
        }.getOrDefault(emptyList())
    }

    /**
     * Resolves the effective MASQUE transport (`"h2"` or `"h3"`) for [protocol].
     *
     * - WOM (`wom` / `wg-over-masque`) always runs over HTTP/2 (`"h2"`).
     * - If the user explicitly chose `"h2"` or `"h3"`, honor that preference.
     * - When unset: non-MCI networks default to fast QUIC HTTP/3 (`"h3"`), while
     *   Hamrah-e-Aval (IR-MCI) automatically selects HTTP/2 (`"h2"`) because MCI
     *   allows UDP/1701 handshakes through and then silently blackholes data frames.
     */
    /**
     * Resolves the effective MASQUE transport ("h2" or "h3").
     *
     * Matches MSN-GUARD v3.5's proven Iran rule: default to HTTP/2 over TCP ("h2")
     * across all Iranian mobile & fixed carriers (MCI, Irancell, Rightel, TCI, Shatel,
     * Wi-Fi), where QUIC/HTTP3 UDP is frequently dropped or throttled after a few packets.
     * Respects an explicit user override (`h2` or `h3`) when saved in settings.
     */
    fun resolveMasqueTransport(context: Context, protocol: String): String {
        val lower = protocol.lowercase()
        if (lower in listOf("wom", "wg-over-masque")) return "h2"
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        if (prefs.contains("default_masque_transport")) {
            val explicit = prefs.getString("default_masque_transport", "h2")?.trim()?.lowercase()
            if (explicit == "h2" || explicit == "h3") return explicit
        }
        return "h2"
    }

    /**
     * Resolves whether HTTP/2 TLS ClientHello fragmentation should be enabled.
     *
     * Matches MSN-GUARD v3.5 (`AETHER_MASQUE_H2_FRAGMENT = "0"`): OFF by default
     * when using Floating MASQUE SNI (`chatgpt.com`), because fragmenting tiny
     * ClientHello chunks causes TLS handshake drops on MCI and several other ISPs.
     * Users can still toggle it explicitly, and the connect ladder automatically
     * retries with fragmentation enabled if plain H2 fails.
     */
    fun resolveH2Fragmentation(context: Context): Boolean {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        if (prefs.contains("h2_fragmentation")) {
            return prefs.getString("h2_fragmentation", "off")?.trim()?.equals("on", ignoreCase = true) == true
        }
        return false
    }

    fun json(context: Context, protocol: String? = null, cleanIpOverride: String? = null): String =
        json(context, protocol, listenOverride = null, socksProxyForCore = "", cleanIpOverride = cleanIpOverride)

    /**
     * @param listenOverride binds the core's SOCKS listener somewhere other than
     *   [SOCKS_PORT]. Only the outer leg of Psiphon-over-WARP uses this: Psiphon
     *   owns [SOCKS_PORT] in that mode, so the core has to move aside.
     * @param socksProxyForCore route the account API through a SOCKS5 listener,
     *   so a fresh install can register an identity on a carrier that blocked
     *   api.cloudflareclient.com. See [IdentityProvisioner].
     * @param cleanIpOverride optional tested clean Cloudflare IP to pin as forced_peer.
     */
    fun json(
        context: Context,
        protocol: String?,
        listenOverride: Int?,
        socksProxyForCore: String = "",
        cleanIpOverride: String? = null,
    ): String {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        fun text(key: String, fallback: String = "") =
            prefs.getString(key, fallback)?.trim().orEmpty()
        val manualObfuscation = JSONObject().apply {
            text("obfuscation_jc").toIntOrNull()?.let { put("jc", it) }
            text("obfuscation_jmin").toIntOrNull()?.let { put("jmin", it) }
            text("obfuscation_jmax").toIntOrNull()?.let { put("jmax", it) }
            putOpt("i1", text("obfuscation_i1").ifBlank { null })
            putOpt("i2", text("obfuscation_i2").ifBlank { null })
        }

        return JSONObject().apply {
            val powIdentity = File(context.filesDir, "uac-pow.toml")
            val legacyIdentity = File(context.filesDir, "aether.toml")
            if (!powIdentity.exists() && legacyIdentity.exists()) {
                runCatching { legacyIdentity.copyTo(powIdentity, overwrite = false) }
            }
            put("config_path", powIdentity.absolutePath)
            // Identity provisioning through SHARD: when the carrier has blocked
            // the account API, this points the core's registration at a SOCKS
            // Identity provisioning through SHARD: when the carrier has blocked
            // the account API, this points the core's registration at a SOCKS
            // listener that is already on the open internet, so a fresh install
            // can obtain an identity it could not get from its own link.
            // Set by GuardVpnService for one connect only (see
            // IdentityProvisioner); absent on a normal connect.
            takeIf { socksProxyForCore.isNotBlank() }?.put(
                "upstream_proxy",
                if (socksProxyForCore.startsWith("socks5")) socksProxyForCore else "socks5h://$socksProxyForCore"
            )
            // Fallback must match MainActivity's `savedProtocol()` and the tile's
            // default. This is the value used before the user has ever picked
            // anything, i.e. on a first connect — and WireGuard now leads the rail,
            // so a disagreement here would build a MASQUE config under a UI showing
            // WireGuard selected.
            val effectiveProtocol = if ((protocol ?: text("default_protocol", "wireguard")) == "masque" && mimArmed(context)) {
                MIM_PROTOCOL
            } else {
                protocol ?: text("default_protocol", "wireguard")
            }
            put("protocol", effectiveProtocol)
            // Where the core's own SOCKS listener goes.
            //
            // Three cases, and the first two are why this is not a constant any more:
            //
            //  - CHAINED OUTER LEG (listenOverride set): always loopback. It is an
            //    internal pipe between the core and Psiphon/Tor inside this process,
            //    and publishing it on the LAN would hand strangers the raw WARP leg.
            //  - SOCKS TUNNEL TYPE on a WARP transport: the listener IS the product,
            //    so it binds the user's port, and 0.0.0.0 when they asked to share it.
            //    MASQUE/WireGuard/WoW reach `socks::serve` through the no-tun_fd
            //    branch in main.rs, which is the same code path the chain's outer leg
            //    has been using in the field.
            //  - VPN mode: unused. The core takes the tun_fd branch and never binds,
            //    but the field is still required by the deserializer.
            if (listenOverride != null) {
                // Internal pipe: loopback ALWAYS, whatever the sharing preference
                // says. Publishing the chain's outer leg would hand anyone on the
                // network the bare WARP tunnel with no Psiphon or Tor above it.
                put("listen", "127.0.0.1:$listenOverride")
            } else {
                put("listen", "${proxyBindHost(context)}:${sharedSocksPort(context)}")
            }
            // HTTP CONNECT proxy, only when sharing is on and this session actually
            // publishes a listener. Windows takes an HTTP proxy system-wide while
            // SOCKS has to be set per application, so a shared tunnel needs both.
            // Never on the chained outer leg, for the same reason its SOCKS stays on
            // loopback.
            if (listenOverride == null && proxyOnly(context) && lanSharingEnabled(context)) {
                put("http_proxy", "0.0.0.0:$HTTP_PROXY_PORT")
            }
            put("scan_mode", text("default_scan_mode", "balanced"))
            put("ip_scan", text("default_scan", "v4"))
            put("endpoint_cache_path", File(context.filesDir, "uac-pow-masque-cache.json").absolutePath)
            put("endpoint_discovery", text("endpoint_discovery", "cache"))
            put("masque_transport", resolveMasqueTransport(context, effectiveProtocol))
            // A manual peer pins ONE address, and it belongs to whichever transport
            // the user entered it for. If no manual endpoint is entered, prefer
            // any scanned/cached clean IP ONLY if it is actually a known WARP/MASQUE endpoint,
            // so the core dials directly without scanning. Web CDN IPs (104.16.x.x etc.)
            // scanned for VLESS/Trojan must not be forced on native WARP/MASQUE transports.
            val manual = text("manual_endpoint").takeIf { it.isNotBlank() && isWarpEndpoint(it, effectiveProtocol) }
            val clean = cleanIpOverride?.trim()?.takeIf { it.isNotBlank() && isWarpEndpoint(it, effectiveProtocol) }
                ?: text("clean_ip").takeIf { it.isNotBlank() && isWarpEndpoint(it, effectiveProtocol) }
            val isMasqueFamily = effectiveProtocol.lowercase() in listOf("wom", "wg-over-masque", "masque", "mim")
            if (isMasqueFamily) {
                val candidateClean = listOfNotNull(manual, clean)
                ensureCleanH2Peers(context, candidateClean)
            }
            val effectivePeer = if (manual != null) {
                formatPeerForProtocol(manual, effectiveProtocol)
            } else if (!isMasqueFamily && clean != null) {
                formatPeerForProtocol(clean, effectiveProtocol)
            } else {
                null
            }
            putOpt("forced_peer", effectivePeer)
            put("obfuscation_profile", text("obfuscation_profile", "balanced"))
            putOpt("obfuscation_parameters", manualObfuscation.takeIf { it.length() > 0 }?.toString())
            put("retry_obfuscation_profiles", prefs.getBoolean("retry_obfuscation_profiles", true))
            put("tls_curve_preset", text("tls_curve_preset", "chrome"))
            put("wireguard_data_check", prefs.getBoolean("wireguard_data_check", true))
            put("log_level", text("log_level", "info"))
            put("perf_profile", text("perf_profile", "auto"))
            put("h2_fragmentation", resolveH2Fragmentation(context))
            put("h2_large_windows", true)
            put("h2_socket_tuning", true)
            put("h2_speed_pick", true)
            put("quic_tuned", true)
            put("api_camo", "auto")
            val customUdp = prefs.getString("dns_servers_udp", null)?.ifBlank { null }
            putOpt("dns_servers", customUdp ?: text("dns_servers").ifBlank { null })
            putOpt("route_block", text("route_block").ifBlank { null })
            putOpt("route_direct", text("route_direct").ifBlank { null })
            putOpt("team", SecureStore.getSecret(context, "zero_trust_team").ifBlank { null })
            putOpt("access_client_id", SecureStore.getSecret(context, "zero_trust_client_id").ifBlank { null })
            putOpt("access_client_secret", SecureStore.getSecret(context, "zero_trust_client_secret").ifBlank { null })
            putOpt("access_token", SecureStore.getSecret(context, "zero_trust_token").ifBlank { null })
            putOpt("access_email", SecureStore.getSecret(context, "zero_trust_email").ifBlank { null })
            put("gateway", prefs.getBoolean("zero_trust_gateway", false))
            // Psiphon-over-WARP: the core's SOCKS listener is the upstream proxy
            // Psiphon dials, so the core itself needs no upstream. Left unset.
        }.toString()
    }

    /**
     * Config for the OUTER leg of Psiphon-over-WARP.
     *
     * Only fields present in Rust NativeStartOptions are included to satisfy
     * serde deny_unknown_fields.
     */
    fun chainOuterJson(context: Context, protocol: String, cleanIpOverride: String? = null): String {
        val mci = AshaCarrier.isMci(context)
        val proto = if (protocol.lowercase() == "pow") "masque" else protocol.lowercase()
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val manual = prefs.getString("manual_endpoint", null)?.trim()?.takeIf { isWarpEndpoint(it, proto) }
        val cleanCandidate = cleanIpOverride?.trim()?.takeIf { isWarpEndpoint(it, proto) }
            ?: prefs.getString("clean_ip", null)?.trim()?.takeIf { isWarpEndpoint(it, proto) }
        val candidateList = listOfNotNull(manual, cleanCandidate)

        if (proto in listOf("masque", "mim")) {
            ensureCleanH2Peers(context, candidateList)
        }
        return JSONObject().apply {
            put("config_path", File(context.filesDir, "uac-pow.toml").absolutePath)
            put("protocol", proto)
            put("listen", "127.0.0.1:$CHAIN_SOCKS_PORT")
            put("scan_mode", "balanced")
            put("ip_scan", if (mci) "both" else "v4")
            put("endpoint_cache_path", File(context.filesDir, "uac-pow-masque-cache.json").absolutePath)
            put("endpoint_discovery", "cache")
            put("masque_transport", if (proto in listOf("masque", "mim")) "h2" else "h3")
            put("obfuscation_profile", "balanced")
            put("retry_obfuscation_profiles", true)
            put("tls_curve_preset", "chrome")
            put("wireguard_data_check", true)
            put("log_level", "info")
            put("perf_profile", "high")
            put("h2_fragmentation", resolveH2Fragmentation(context))
            put("quic_tuned", true)
            put("h2_large_windows", true)
            put("h2_socket_tuning", true)
            put("h2_speed_pick", true)
            put("api_camo", "auto")
            put("gateway", false)
            if (manual != null) {
                val peer = formatPeerForProtocol(manual, proto)
                if (peer != null) put("forced_peer", peer)
            } else if (proto in listOf("wireguard", "gool")) {
                val effectiveCleanIp = cleanCandidate ?: DEFAULT_CLEAN_H2_PEERS.first()
                val peer = formatPeerForProtocol(effectiveCleanIp, proto)
                if (peer != null) put("forced_peer", peer)
            }
        }.toString()
    }

    /**
     * The outer transports tried, in order, until one carries Psiphon.
     * MASQUE leads because it uses HTTP/2 over TCP/443 with TLS fragmentation.
     * WOM (the whiteaesther engine) closes the ladder as the last resort: it is
     * the newest engine, so it gets the final word when every libaether rung
     * has been rejected by the carrier.
     */
    val CHAIN_OUTER_LADDER = listOf("masque", "wireguard", "gool", "wom")

    /**
     * Which transport the user pinned for the chain's outer leg, or "auto".
     *
     * Separate from [CHAIN_OUTER_PREF]: this is a choice, that is a measurement.
     * Pinning is for the case where the user already knows what their carrier
     * allows and does not want to sit through the search — the automatic ladder
     * remains the default because it is right without being told anything.
     */
    const val CHAIN_OUTER_MODE_PREF = "chain_outer_mode"

    /**
     * Tor's own outer-transport pin. Separate key from [CHAIN_OUTER_MODE_PREF].
     *
     * The two inner tunnels have genuinely different outer needs, so one shared pin
     * would be wrong in both directions. Tor bootstraps through a SOCKS proxy and
     * cares only that it is reachable; Psiphon runs its own protocol ladder inside
     * and is far more sensitive to the outer leg's latency. A user who pins WoW to
     * get Psiphon through a hostile carrier should not thereby force every Tor
     * bootstrap through three stacked tunnels.
     *
     * Absent means auto, exactly as for Psiphon, so nothing changes for anyone who
     * never opens the row.
     */
    const val CHAIN_OUTER_MODE_TOR_PREF = "chain_outer_mode_tor"

    /** Value of [CHAIN_OUTER_MODE_PREF] meaning "try them all, in order". */
    const val CHAIN_OUTER_AUTO = "auto"

    /**
     * Which egress country the user asked Psiphon to try first, or "auto".
     *
     * A *preference*, not a constraint. Psiphon's own `EgressRegion` key is a hard
     * filter — set it and every server outside that country disappears from the
     * candidate pool — and pinning it for the whole session would break the one
     * path that works on the worst domestic operator: of the 430 embedded server
     * entries only 5 advertise FRONTED-MEEK, and all 5 are US/GB. So the country is
     * used for a single short attempt in front of the ladder, then dropped.
     *
     * Shared by both Psiphon paths (plain and chained) on purpose: the question
     * "which country do you want to come out in" has the same answer either way.
     *
     * Read only on the chained path, though — see
     * [GuardVpnService.armRegionPhase]. A plain Psiphon connect always takes
     * whichever server answers first, which is the fastest path and the behaviour
     * that predates this setting.
     */
    const val EGRESS_REGION_PREF = "psiphon_egress_region"

    /** Value of [EGRESS_REGION_PREF] meaning "let Psiphon choose". */
    const val EGRESS_REGION_AUTO = "auto"

    /**
     * Whether Psiphon's local proxies listen on 0.0.0.0 instead of 127.0.0.1.
     *
     * Off by default, and deliberately so: binding to 0.0.0.0 exposes an OPEN,
     * UNAUTHENTICATED proxy to every device that can reach the phone. On a hotspot
     * that is only the tethered clients, but on a public Wi-Fi it is everyone on
     * the network, and psiphon-tunnel-core has no authentication for its local
     * proxies. It is a real exposure, not a theoretical one, so it stays an
     * explicit opt-in with the risk stated in the UI rather than a silent default.
     *
     * Applies to every transport now, by a different mechanism for each:
     *
     *  - PSIPHON: `ListenInterface: "any"` + `LocalHttpProxyPort`, in its own config.
     *  - MASQUE / WireGuard / WoW: only in SOCKS tunnel type, where the core takes
     *    the no-`tun_fd` branch and binds `listen` — moved to 0.0.0.0 by
     *    [proxyBindHost], with `http_proxy` alongside it. In VPN mode these bind
     *    nothing at all, so there is still nothing to share.
     *  - TOR: a second `SocksPort`/`HTTPTunnelPort` on 0.0.0.0 in the torrc, guarded
     *    by a `SocksPolicy` that accepts private ranges only. tor's own listener,
     *    not TorSocksFront — that one is a udpgw-speaking bridge for tun2socks and
     *    stays on loopback where only tun2socks can reach it.
     */
    const val LAN_SHARING_PREF = "psiphon_lan_sharing"

    /**
     * HTTP proxy port for LAN sharing, alongside SOCKS on [SOCKS_PORT].
     *
     * Both are offered because they are not interchangeable to the client: Windows
     * takes an HTTP proxy system-wide from Internet Options, while SOCKS has to be
     * configured per-application. 8080 is the conventional choice and does not
     * collide with anything else this app binds.
     */
    const val HTTP_PROXY_PORT = 8080

    const val DNS_PINNED_IPS_PREF = "dns_pinned_ips"
    private const val PIN_REFRESH_TIMEOUT_MS = 800L
    private const val TAG_DNS = "DnsPin"

    /**
     * Computed pins on launch when absent. See [precomputePinnedIps].
     */
    fun ensurePinnedIps(context: Context) {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val lists = listOf("dns_servers_dot", "dns_servers_doh")
        val hasEncrypted = lists.any { key ->
            prefs.getString(key, null)?.ifBlank { null } != null
        }
        if (!hasEncrypted) return
        if (prefs.getString(DNS_PINNED_IPS_PREF, null) != null) return
        precomputePinnedIps(context)
    }

    /**
     * Refresh the pins on the connect path and block until they land.
     */
    fun refreshPinnedIpsBlocking(context: Context, timeoutMs: Long = PIN_REFRESH_TIMEOUT_MS) {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val lists = listOf("dns_servers_dot", "dns_servers_doh")
        val hosts = LinkedHashSet<String>()
        lists.forEach { key ->
            val raw = prefs.getString(key, null) ?: return@forEach
            raw.split(',', ';', ' ', '\n', '\r').forEach { entry ->
                extractHost(entry.trim())?.let { if (it.isNotEmpty()) hosts.add(it) }
            }
        }
        if (hosts.isEmpty()) {
            prefs.edit().remove(DNS_PINNED_IPS_PREF).apply()
            return
        }
        val latch = java.util.concurrent.CountDownLatch(1)
        Thread({
            try {
                val pinned = resolveHostsToIps(hosts)
                if (pinned.isEmpty()) {
                    prefs.edit().remove(DNS_PINNED_IPS_PREF).apply()
                } else {
                    prefs.edit().putString(DNS_PINNED_IPS_PREF, pinned).apply()
                    android.util.Log.i(TAG_DNS, "refreshed ${pinned.split(',').size} resolver pin(s)")
                }
            } finally {
                latch.countDown()
            }
        }, "dns-pin-refresh").start()
        latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
    }

    /**
     * Resolve the DoT/DoH hostnames once, off the UI thread, and cache the result.
     */
    fun precomputePinnedIps(context: Context) {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val lists = listOf("dns_servers_dot", "dns_servers_doh")
        val hosts = LinkedHashSet<String>()
        lists.forEach { key ->
            val raw = prefs.getString(key, null) ?: return@forEach
            raw.split(',', ';', ' ', '\n', '\r').forEach { entry ->
                extractHost(entry.trim())?.let { if (it.isNotEmpty()) hosts.add(it) }
            }
        }
        if (hosts.isEmpty()) {
            prefs.edit().remove(DNS_PINNED_IPS_PREF).apply()
            return
        }
        Thread({
            val pinned = resolveHostsToIps(hosts)
            if (pinned.isEmpty()) {
                prefs.edit().remove(DNS_PINNED_IPS_PREF).apply()
            } else {
                prefs.edit().putString(DNS_PINNED_IPS_PREF, pinned).apply()
                android.util.Log.i(TAG_DNS, "pre-resolved ${pinned.split(',').size} resolver IP(s)")
            }
        }, "dns-pin").start()
    }

    private fun resolveHostsToIps(hosts: LinkedHashSet<String>): String {
        val out = StringBuilder()
        hosts.forEach { host ->
            if (host.matches(Regex("^[0-9a-fA-F:.]+$"))) {
                if (out.isNotEmpty()) out.append(',')
                out.append(host).append('=').append(host)
                return@forEach
            }
            try {
                val addrs = java.net.InetAddress.getAllByName(host)
                val ordered = addrs.sortedBy { it is java.net.Inet6Address }
                val ips = ordered.map { it.hostAddress }
                if (ips.isEmpty()) return@forEach
                if (out.isNotEmpty()) out.append(',')
                out.append(host).append('=').append(ips.joinToString("+"))
            } catch (e: Exception) {
                android.util.Log.w(TAG_DNS, "could not pre-resolve $host: ${e.message}")
            }
        }
        return out.toString()
    }

    private fun extractHost(entry: String): String? {
        if (entry.isEmpty()) return null
        var s = entry
        arrayOf("https://", "http://", "dot://", "tls://", "doh://").forEach {
            if (s.startsWith(it, ignoreCase = true)) s = s.substring(it.length)
        }
        s = s.substringBefore('/')
        s = s.substringBefore('?')
        s = s.substringBeforeLast(':')
        if (s.startsWith('[') && s.endsWith(']')) s = s.substring(1, s.length - 1)
        if (s.isEmpty()) return null
        return s
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split(".", limit = 4)
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } && part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    private fun isValidHostname(value: String): Boolean {
        if (value.isEmpty() || value.length > 253) return false
        return value.split(".")
            .all { label ->
                label.isNotEmpty() && label.length <= 63 &&
                    label.all { it.isLetterOrDigit() || it == '-' } &&
                    !label.startsWith('-') && !label.endsWith('-')
            }
    }

    fun validateDnsEntry(transport: String, entry: String): String? {
        val raw = entry.trim()
        if (raw.isEmpty()) return "empty entry"

        when (transport) {
            "dot" -> {
                val body = raw.removePrefix("tls://").removePrefix("dot://")
                    .removePrefix("TLS://").removePrefix("DOT://").trim()
                if (body == raw.trim()) {
                    return "DoT entries need the tls:// prefix, e.g. tls://dns.google"
                }
                val (host, port) = splitDnsHostPort(body, 853)
                if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                if (port !in 1..65535) return "port $port is out of range"
            }
            "doh" -> {
                val body = raw.removePrefix("doh:").removePrefix("DOH:").trim()
                val isHttps = body.startsWith("https://", ignoreCase = true)
                if (body == raw.trim() && !isHttps) {
                    return "DoH entries need https:// or the doh: prefix, e.g. https://cloudflare-dns.com/dns-query"
                }
                if (isHttps) {
                    val after = body.substring(8)
                    val hostPart = after.substringBefore('/').substringBefore('?')
                    val host = hostPortHost(hostPart)
                    if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                } else {
                    val host = hostPortHost(body.substringBefore('/'))
                    if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                }
            }
            else -> {
                for (prefix in listOf("tls://", "dot://", "https://", "doh:")) {
                    if (raw.startsWith(prefix, ignoreCase = true)) {
                        return "this is a $prefix entry — it belongs in the field above for that transport"
                    }
                }
                val (host, port) = splitDnsHostPort(raw, 53)
                if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                if (port !in 1..65535) return "port $port is out of range"
            }
        }
        return null
    }

    private fun isValidDnsHost(host: String): Boolean =
        isValidIpv4(host) || host.contains(':') || isValidHostname(host)

    private fun splitDnsHostPort(entry: String, defaultPort: Int): Pair<String, Int> {
        if (entry.startsWith('[')) {
            val close = entry.indexOf(']')
            if (close <= 0) return entry.substring(1) to defaultPort
            val host = entry.substring(1, close)
            val rest = entry.substring(close + 1)
            val port = rest.removePrefix(":").toIntOrNull() ?: defaultPort
            return host to port
        }
        val colon = entry.lastIndexOf(':')
        if (colon <= 0) return entry to defaultPort
        val maybePort = entry.substring(colon + 1).toIntOrNull()
        if (maybePort == null) return entry to defaultPort
        return entry.substring(0, colon) to maybePort
    }

    private fun hostPortHost(entry: String): String = splitDnsHostPort(entry, 443).first

    /** Whether the user has opted into exposing the local proxies on the LAN. */
    fun lanSharingEnabled(context: Context): Boolean =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getBoolean(LAN_SHARING_PREF, false)

    // ---------------------------------------------------------------------
    // Tunnel type: whole-device VPN, or a local SOCKS proxy only
    // ---------------------------------------------------------------------

    /**
     * How the tunnel is exposed to the device: [TUNNEL_MODE_VPN] (default) or
     * [TUNNEL_MODE_PROXY].
     *
     * This is a restoration, not a new feature. The app used to offer both and the
     * proxy half was dropped when badvpn tun2socks took over whole-device routing —
     * the dead `if (!psiphonVpnMode)` arm in `GuardVpnService.onConnected` is what
     * was left of it. The two modes are mutually exclusive by construction:
     *
     *  - VPN: `Builder().establish()` creates a TUN, tun2socks bridges it to the
     *    tunnel's SOCKS listener, every app on the phone is routed. Untouched by
     *    this setting being *present* — see [proxyOnly], which is the only thing
     *    the service branches on.
     *  - PROXY: no TUN is created at all, so no VPN consent is needed and nothing
     *    is routed implicitly. The tunnel publishes a SOCKS5 listener on
     *    [proxyListenPort] and only apps configured to use it go through.
     */
    const val TUNNEL_MODE_PREF = "tunnel_mode"

    const val TUNNEL_MODE_VPN = "vpn"
    const val TUNNEL_MODE_PROXY = "socks"

    /** User-chosen port for [TUNNEL_MODE_PROXY]. */
    const val PROXY_PORT_PREF = "proxy_listen_port"

    /**
     * Default SOCKS port offered in the UI.
     *
     * 10808 by convention — it is what v2rayNG/Nekobox use on Android, so a user who
     * has ever configured a proxy in Telegram has probably typed it before. It also
     * sits well clear of everything this app binds internally ([SOCKS_PORT],
     * [CHAIN_SOCKS_PORT], Tor's 1822/1823, udpgw 7300, [HTTP_PROXY_PORT]).
     */
    const val DEFAULT_PROXY_PORT = 10808

    /**
     * Ports the app binds for its own internal plumbing.
     *
     * Refused for the user's listener because a collision does not fail loudly: the
     * second bind loses, and the symptom is a tunnel that connects and carries
     * nothing. Note [SOCKS_PORT] (1819) is NOT here — in proxy mode Psiphon takes
     * the user's port instead of 1819, so 1819 is genuinely free then.
     */
    /**
     * Ports the user's proxy-mode port box must refuse.
     *
     * 1822 and 1823 are Tor's; 1824 is xray's under SHARD and 1825 is the SHARD
     * front-end tun2socks dials — both were missing, so a user could type either
     * into the port box and get a SHARD session whose listener collides with the
     * one the tunnel needs. 7300 is udpgw, and [HTTP_PROXY_PORT] is the LAN HTTP
     * listener.
     */
    private val RESERVED_PORTS = setOf(CHAIN_SOCKS_PORT, 1822, 1823, 1824, 1825, 7300, HTTP_PROXY_PORT)

    /** The stored tunnel mode, defaulting to VPN. */
    fun tunnelMode(context: Context): String =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(TUNNEL_MODE_PREF, TUNNEL_MODE_VPN)
            ?.takeIf { it == TUNNEL_MODE_PROXY } ?: TUNNEL_MODE_VPN

    /**
     * True when the user asked for a local proxy instead of a device-wide VPN.
     *
     * The ONE question the service asks. Every proxy-mode branch is gated on this
     * and nothing else, so with it false the whole-device path is byte-for-byte the
     * code that shipped in 1.6.2.
     */
    fun proxyOnly(context: Context): Boolean = tunnelMode(context) == TUNNEL_MODE_PROXY

    /**
     * The port the local SOCKS5 listener binds in proxy mode.
     *
     * Falls back to [DEFAULT_PROXY_PORT] for anything unusable, so a corrupt or
     * hand-edited preference cannot leave the tunnel with no listener.
     */
    fun proxyListenPort(context: Context): Int {
        val stored = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getInt(PROXY_PORT_PREF, DEFAULT_PROXY_PORT)
        return if (portRejection(stored) == null) stored else DEFAULT_PROXY_PORT
    }

    /**
     * Host the core's SOCKS listener binds, for a session that publishes one.
     *
     * Loopback unless the user opted into LAN sharing AND this is a proxy-mode
     * session. Both conditions matter: sharing is meaningless without a listener,
     * and a listener must not silently appear on the LAN because a preference was
     * left on from a Psiphon session.
     */
    fun proxyBindHost(context: Context): String =
        if (proxyOnly(context) && lanSharingEnabled(context)) "0.0.0.0" else "127.0.0.1"

    /**
     * The port this session publishes — what [json] binds, and what the user types
     * on the other device.
     *
     * One function for both so the config, the settings subtitle and the connected
     * line cannot disagree about a number the user has to copy by hand. In SOCKS
     * mode it is the port they chose; in VPN mode it stays [SOCKS_PORT], which is
     * both what Psiphon publishes (its LocalSocksProxyPort) and an inert value in
     * the core's config, since the `tun_fd` branch never binds `listen` at all.
     * VPN-mode configs therefore stay byte-identical to the shipped whole-device
     * path.
     */
    fun sharedSocksPort(context: Context): Int =
        if (proxyOnly(context)) proxyListenPort(context) else SOCKS_PORT

    /**
     * Why [port] cannot be used, or null when it is fine.
     *
     * Returns the message the UI shows, so the rule lives in one place instead of
     * being restated (and drifting) in the settings screen.
     */
    fun portRejection(port: Int): String? = when {
        port < 1024 -> "Ports below 1024 need root"
        port > 65535 -> "Highest port is 65535"
        port in RESERVED_PORTS -> "$port is used internally by Asha Guard"
        else -> null
    }

    /**
     * The phone's own address on the LOCAL network, or null when it has none.
     *
     * Used to show the user the address to type on the other device, so the only
     * acceptable answer is an address a second device can actually open a socket to.
     *
     * Three rules, in this order, because each of the two previous single-rule
     * versions of this function got a field report wrong in the OPPOSITE
     * direction:
     *
     *  1. POSITIVE, from the OS: if ConnectivityManager says an interface belongs
     *     to a WIFI or ETHERNET network, any site-local IPv4 on it is the answer.
     *     This is authoritative and needs no guessing at all. It covers the normal
     *     case — phone joined to the same Wi-Fi router as the laptop.
     *
     *  2. RANGE, for tethering: 192.168/16, 172.16/12 and 169.254/16 are accepted
     *     on any non-cellular, non-virtual interface even with NO broadcast
     *     address. This is the rule the broadcast-only build was missing: Android
     *     configures the softap/rndis address over netlink WITHOUT IFA_BROADCAST
     *     on many devices, so `getBroadcast()` is null on a perfectly working
     *     hotspot and the row reported "no local network" while clients were
     *     already associated. Those three ranges are never handed out by a
     *     carrier, so accepting them without the broadcast test is safe.
     *
     *  3. BROADCAST, for everything else: 10/8 is the one private range Iranian
     *     carriers DO assign (10.100.144.206 on an Irancell CGNAT link is
     *     site-local and lives on an interface whose name I did not predict), so a
     *     10.x address is only trusted when the kernel also gave the address a
     *     broadcast address — which a point-to-point modem link never has.
     *
     * The name blocklist and the CM cellular/VPN exclusion stay in front of all
     * three as belt and braces, but nothing rests on them alone.
     */
    fun localNetworkAddress(context: Context? = null): String? {
        val interfaces = try {
            java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
        } catch (_: java.net.SocketException) {
            return null
        }
        val survey = surveyNetworks(context)
        val excluded = survey.excludedNames
        // Rule 1. The OS named the interface itself, so there is nothing to infer.
        // Checked before the scan below because it is the only source that cannot
        // be wrong, and on a phone joined to a router it is always available.
        for (name in survey.lanNames) {
            val nic = interfaces.firstOrNull { it.name == name } ?: continue
            for (ifAddr in nic.interfaceAddresses) {
                val address = ifAddr.address
                if (address !is java.net.Inet4Address) continue
                if (address.isLoopbackAddress) continue
                if (!address.isSiteLocalAddress) continue
                return address.hostAddress ?: continue
            }
        }
        // Tethering first: when a user shares their VPN the client is almost always
        // on the hotspot, so that address is the one that works. Wi-Fi next. Anything
        // unrecognised still ranks last but is NOT rejected — that is what keeps an
        // unknown hotspot spelling working.
        val rank = { name: String ->
            when {
                name.startsWith("ap") || name.startsWith("swlan") || name.startsWith("softap") -> 0
                name.startsWith("rndis") || name.startsWith("usb") -> 1
                name.startsWith("wlan") -> 2
                name.startsWith("eth") -> 3
                else -> 4
            }
        }
        val candidates = interfaces
            .filter { nic ->
                val name = nic.name.orEmpty()
                name.isNotEmpty() &&
                    name !in excluded &&
                    !isNeverReachablePrefix(name) &&
                    runCatching { nic.isUp }.getOrDefault(false) &&
                    !runCatching { nic.isLoopback }.getOrDefault(true)
            }
            .sortedBy { rank(it.name.orEmpty()) }
        for (nic in candidates) {
            // interfaceAddresses, not inetAddresses, because only the former carries
            // the broadcast address, which rule 3 needs.
            for (ifAddr in nic.interfaceAddresses) {
                val address = ifAddr.address
                if (address !is java.net.Inet4Address) continue
                if (address.isLoopbackAddress) continue
                val text = address.hostAddress ?: continue
                // Rule 2: ranges no carrier ever hands out. Accepted with or
                // without a broadcast address, because Android brings the
                // hotspot/rndis address up without IFA_BROADCAST on many devices
                // and the broadcast-only build therefore reported "no local
                // network" on a working hotspot. 169.254 is here for a USB-tethered
                // laptop that never got a DHCP lease.
                if (isDefinitelyLocalRange(text)) return text
                // Rule 3: everything else — in practice 10/8, which Iranian
                // carriers do assign on CGNAT links — needs the structural proof
                // that this is a broadcast domain and not a point-to-point modem.
                if (ifAddr.broadcast == null) continue
                if (!address.isSiteLocalAddress) continue
                return text
            }
        }
        return null
    }

    /**
     * Ranges that can only be a local network, never a carrier link.
     *
     * 192.168/16 is every consumer router and every Android hotspot; 172.16/12 is
     * the other RFC1918 block used by tethering on some vendors; 169.254/16 is
     * link-local, which a USB-tethered client reaches with no DHCP at all.
     * Deliberately excludes 10/8 — that is exactly what an Irancell CGNAT link
     * hands out, and trusting it by range is the bug this whole function keeps
     * relapsing into.
     */
    private fun isDefinitelyLocalRange(text: String): Boolean {
        if (text.startsWith("192.168.")) return true
        if (text.startsWith("169.254.")) return true
        if (text.startsWith("172.")) {
            val second = text.split('.').getOrNull(1)?.toIntOrNull() ?: return false
            return second in 16..31
        }
        return false
    }

    /**
     * What the OS says about the current networks.
     *
     * [excludedNames] are interface names behind a cellular or VPN network.
     * [lanNames] are interface names behind a Wi-Fi or Ethernet network — the
     * positive half, and the only fully authoritative signal available: when the OS
     * itself says "this interface is the Wi-Fi network", no range or broadcast
     * heuristic can improve on it.
     * [describe] is a one-line, log-safe summary used by the diagnostic line, so a
     * repeat failure in the field names the interfaces instead of making me guess
     * a third time.
     */
    private class NetworkSurvey(
        val excludedNames: Set<String>,
        val lanNames: Set<String>,
        val describe: String,
    )

    private fun surveyNetworks(context: Context?): NetworkSurvey {
        if (context == null) return NetworkSurvey(emptySet(), emptySet(), "no context")
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
            as? android.net.ConnectivityManager
            ?: return NetworkSurvey(emptySet(), emptySet(), "no ConnectivityManager")
        val names = mutableSetOf<String>()
        val lan = mutableSetOf<String>()
        val notes = mutableListOf<String>()
        try {
            // getAllNetworks() is deprecated but is the only one-shot enumeration;
            // the callback API would mean holding state for a value read once per
            // repaint. Both cellular and VPN are excluded: the VPN entry is our own
            // tun, whose address is no more reachable from the LAN than the modem's.
            @Suppress("DEPRECATION")
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                val iface = cm.getLinkProperties(network)?.interfaceName ?: continue
                val transports = mutableListOf<String>()
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) {
                    transports.add("cell")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                    transports.add("vpn")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) {
                    transports.add("wifi")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) {
                    transports.add("eth")
                }
                notes.add("$iface=${transports.joinToString("+").ifEmpty { "other" }}")
                if (transports.contains("cell") || transports.contains("vpn")) {
                    names.add(iface)
                } else if (transports.contains("wifi") || transports.contains("eth")) {
                    // Never both: a VPN network can also report wifi in its
                    // transport set, and that entry must stay excluded.
                    lan.add(iface)
                }
            }
        } catch (_: SecurityException) {
            // ACCESS_NETWORK_STATE missing. The range and broadcast rules stand
            // alone in that case.
            return NetworkSurvey(emptySet(), emptySet(), "ACCESS_NETWORK_STATE denied")
        }
        return NetworkSurvey(
            names,
            lan,
            notes.joinToString(" ").ifEmpty { "no networks" },
        )
    }

    /**
     * One log-safe line describing why [localNetworkAddress] answered as it did.
     *
     * Exists because the first two attempts at this picked the wrong address and I
     * had no way to tell which interface it came from — only the user's screenshot.
     * Lists every interface with its broadcast flag, which is the deciding test, and
     * the ConnectivityManager verdict. Addresses are private LAN addresses by
     * definition here, and the tunnel's public exit IP is already logged elsewhere,
     * so this leaks nothing new.
     */
    fun describeLocalNetworks(context: Context? = null): String {
        val survey = surveyNetworks(context)
        val rows = mutableListOf<String>()
        try {
            for (nic in java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()) {
                val name = nic.name.orEmpty()
                if (name.isEmpty()) continue
                if (!runCatching { nic.isUp }.getOrDefault(false)) continue
                if (runCatching { nic.isLoopback }.getOrDefault(false)) continue
                for (ifAddr in nic.interfaceAddresses) {
                    val a = ifAddr.address
                    if (a !is java.net.Inet4Address) continue
                    val bcast = if (ifAddr.broadcast != null) "bcast" else "p2p"
                    rows.add("$name:${a.hostAddress}/$bcast")
                }
            }
        } catch (_: java.net.SocketException) {
            return "interface scan failed"
        }
        val picked = localNetworkAddress(context) ?: "none"
        return "ifaces[${rows.joinToString(" ")}] cm[${survey.describe}] picked=$picked"
    }

    /**
     * Names that can never carry LAN traffic, as a fallback for when
     * ConnectivityManager tells us nothing.
     *
     * Cellular spellings collected from the wild plus this app's own tun and the
     * kernel's virtual interfaces. Deliberately narrow: anything not listed here is
     * accepted, because a false rejection hides a working hotspot.
     */
    private fun isNeverReachablePrefix(name: String): Boolean =
        name.startsWith("rmnet") ||
            name.startsWith("rev_rmnet") ||
            name.startsWith("ccmni") ||
            name.startsWith("pdp") ||
            name.startsWith("clat") ||
            name.startsWith("v4-") ||
            name.startsWith("tun") ||
            name.startsWith("ppp") ||
            name.startsWith("dummy") ||
            name.startsWith("sit") ||
            name.startsWith("p2p")

    /**
     * The preferred egress country, or null when the user has not picked one.
     *
     * Anything that is not two ASCII letters is treated as "auto" rather than
     * passed through: an invalid region would silently empty Psiphon's candidate
     * pool and every rung would then fail for a reason that looks like censorship.
     */
    fun egressRegion(context: Context): String? {
        val stored = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(EGRESS_REGION_PREF, EGRESS_REGION_AUTO)
            ?.trim()
            ?.uppercase()
            .orEmpty()
        if (stored.isEmpty() || stored.equals(EGRESS_REGION_AUTO, ignoreCase = true)) return null
        return if (PsiphonRegions.isCode(stored)) stored else null
    }


    /**
     * The transports this connect may use for the outer leg.
     *
     * Auto returns the whole ladder. A pinned transport returns only itself — no
     * silent fallback, because a pin exists precisely to stop the app spending time
     * on transports the user knows are blocked. A stale or unknown pin falls back
     * to auto rather than producing an empty ladder.
     *
     * [forTor] selects Tor's pin instead of Psiphon's. The caller has to say which
     * inner tunnel it is raising the leg for, since the two keys are independent.
     */
    fun chainOuterCandidates(context: Context, forTor: Boolean = false): List<String> {
        val key = if (forTor) CHAIN_OUTER_MODE_TOR_PREF else CHAIN_OUTER_MODE_PREF
        val mode = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(key, CHAIN_OUTER_AUTO)
            ?.trim()
            .orEmpty()
        return when {
            mode.isEmpty() || mode == CHAIN_OUTER_AUTO -> CHAIN_OUTER_LADDER
            CHAIN_OUTER_LADDER.contains(mode) -> listOf(mode)
            else -> CHAIN_OUTER_LADDER
        }
    }

    /** Whether the outer transport is being chosen automatically. */
    fun chainOuterIsAuto(context: Context, forTor: Boolean = false): Boolean =
        chainOuterCandidates(context, forTor).size > 1

    /** Human-readable name for a rung of [CHAIN_OUTER_LADDER]. */
    fun chainOuterLabel(protocol: String): String = when (protocol.lowercase()) {
        "masque" -> "MASQUE"
        "wom" -> "WOM (WG/MASQUE)"
        "wireguard" -> "WireGuard"
        "gool" -> "WoW"
        else -> protocol.uppercase()
    }

    const val TLS_OPTIONS_PREF = "tls_options_json"

    fun getTlsOptions(context: Context): TlsOptions {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val raw = prefs.getString(TLS_OPTIONS_PREF, null)
        return TlsOptions.decode(raw)
    }

    fun setTlsOptions(context: Context, options: TlsOptions) {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        prefs.edit().putString(TLS_OPTIONS_PREF, options.encode()).apply()
    }

    /**
     * Builds the JSON configuration accepted by libwhiteaesther_core (BridgeConfig).
     */
    fun toBridgeConfig(
        context: Context,
        protocol: String,
        mode: String = "tun", // "tun" or "proxy"
        cleanIpOverride: String? = null,
        listenPort: Int = SOCKS_PORT,
    ): String {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        fun text(key: String, fallback: String = "") =
            prefs.getString(key, fallback)?.trim().orEmpty()

        val wireTransport = when (protocol.lowercase()) {
            "wom", "wg-over-masque" -> "wom"
            "wireguard", "wg" -> "wg"
            "gool", "wow", "warp-in-warp", "wiw" -> "wiw"
            "mim", "masque-in-masque" -> "mim"
            "masque" -> resolveMasqueTransport(context, "masque")
            else -> "wom"
        }

        val manual = text("manual_endpoint").takeIf { it.isNotBlank() && isWarpEndpoint(it, protocol) }
        val clean = cleanIpOverride?.trim()?.takeIf { it.isNotBlank() && isWarpEndpoint(it, protocol) }
            ?: text("clean_ip").takeIf { it.isNotBlank() && isWarpEndpoint(it, protocol) }
        val isMasqueFamily = protocol.lowercase() in listOf("wom", "wg-over-masque", "masque", "mim")
        if (isMasqueFamily) {
            val candidateClean = listOfNotNull(manual, clean)
            ensureCleanH2Peers(context, candidateClean)
        }
        val effectivePeer = if (manual != null) {
            formatPeerForProtocol(manual, protocol)
        } else if (!isMasqueFamily && clean != null) {
            formatPeerForProtocol(clean, protocol)
        } else {
            null
        }

        val tlsOptions = getTlsOptions(context)

        val wireMode = if (mode == "vpn") "tun" else mode
        val json = JSONObject().apply {
            put("mode", wireMode)
            put("configPath", File(context.filesDir, "aether.toml").absolutePath)
            put("listenPort", listenPort)
            put("lanSharing", lanSharingEnabled(context) && mode == "proxy")
            put("lanUsername", "")
            put("lanPassword", "")
            put("wgKeepalive", 25)
            put("upstreamProxy", text("upstream_proxy"))
            put("dnsServers", prefs.getString("dns_servers_udp", null)?.ifBlank { null } ?: text("dns_servers"))
            put("routeSniff", true)
            put("routeBlock", text("route_block"))
            put("routeDirect", text("route_direct"))
            put("autoReprovision", true)
            put("logLevel", text("log_level", "info"))
            put("tlsGroups", text("tls_curve_preset", "chrome"))
            put("scanMode", text("default_scan_mode", "balanced"))
            put("ipScan", text("default_scan", "v4"))
            put("endpointCachePath", File(context.filesDir, "masque-gateway-cache.json").absolutePath)
            put("endpointDiscovery", text("endpoint_discovery", "cache"))
            put("transport", wireTransport)
            put("noize", text("obfuscation_profile", "firewall"))
            put("validationEnabled", prefs.getBoolean("wireguard_data_check", true))
            if (effectivePeer != null) {
                put("peer", effectivePeer)
            }
            put("peerFallback", true)
            put("fragmentTls", resolveH2Fragmentation(context))
            put("encryptedHello", prefs.getBoolean("encrypted_hello", false))
            put("fastConnect", false)
        }
        tlsOptions.applyTo(json)
        return json.toString()
    }
}
