package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import java.io.File

/**
 * Builds the exact CLI arguments and environment map for `libaether_cli.so`
 * (Aether v2.5.0) to run all WARP-family protocols (`masque`, `wireguard`,
 * `gool`/`wow`, `wom`/`wg-over-masque`, `mim`) with MSN-GUARD v3.5 Iran
 * connectivity rules:
 *
 *  - **Floating MASQUE SNI** (`--masque-sni`, default `chatgpt.com` instead of
 *    carrier-blocked `www.cloudflare.com`).
 *  - **MASQUE HTTP/2 (`--h2 -4`)** on IR-MCI or when selected/falling back,
 *    with optional TLS ClientHello fragmentation; **HTTP/3 (`--h3 --opener auto -4`)**
 *    with STUN + QUIC v2 opener when H3 is requested.
 *  - **WireGuard & Classic WoW (`--gool-classic`)**: default `aggressive`
 *    aethernoize obfuscation (MSN-GUARD v3.5 commit `5c53ce96`).
 *  - **WOM (`--protocol gool`)**: WireGuard carried inside MASQUE with NAT64
 *    foreign exit and Floating MASQUE SNI.
 *  - **TUN/Engine MTU agreement**: passes `AETHER_MASQUE_MTU` / `AETHER_WG_MTU`
 *    matching the established TUN interface MTU.
 */
object AetherWarpArgsBuilder {

    data class Spec(
        val protocol: String,
        val configPath: String,
        val bindAddress: String,
        val httpProxyAddress: String = "",
        val masqueTransport: String = "h2",       // "h2" | "h3"
        val masqueSni: String = CoreConfig.MASQUE_SNI_DEFAULT,
        val h2Fragment: Boolean = false,
        val fragmentSize: String = "",
        val fragmentDelay: String = "",
        val fragmentSni: Boolean = true,
        val scanMode: String = "turbo",           // turbo | balanced | thorough | verified | ironclad
        val ipFamily: String = "v4",              // v4 | v6 | both
        val quickReconnect: Boolean = true,
        val obfuscationProfile: String? = null,   // off | light | balanced | aggressive | firewall | gfw
        val manualPeer: String = "",
        val upstreamProxy: String = "",           // socks5://127.0.0.1:port
        val dnsServers: String = "",
        val mtu: Int = 1280,
        val customMtu: Boolean = false,
        val echConfig: String = "",
        val team: String = "",
        val accessClientId: String = "",
        val accessClientSecret: String = "",
        val accessToken: String = "",
        val accessEmail: String = "",
        val tlsGroups: String = "",
        val nat64: String = "auto",
        val opener: String = "auto",
        val keepalive: Int = 5,
        val exitLoc: String = "",
        val startupSecs: Int = 60,
        val validateSecs: Int = 15,
    )

    data class BuiltCommand(
        val args: List<String>,
        val env: Map<String, String>,
    )

    fun isMasqueBased(protocol: String): Boolean {
        val p = protocol.trim().lowercase()
        return p in setOf("masque", "mim", "masque-in-masque", "wom", "wg-over-masque")
    }

    fun isWireGuardClassic(protocol: String): Boolean {
        val p = protocol.trim().lowercase()
        return p in setOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")
    }

    fun build(spec: Spec): BuiltCommand {
        val protoLower = spec.protocol.trim().lowercase()
        val effectiveProto = when (protoLower) {
            "wg", "wireguard" -> "wg"
            "masque" -> "masque"
            "mim", "masque-in-masque" -> "mim"
            "wom", "wg-over-masque" -> "gool"
            "gool", "wow", "warp-in-warp", "wiw" -> "gool"
            else -> "masque"
        }
        val isGoolClassic = protoLower in setOf("gool", "wow", "warp-in-warp", "wiw")
        val isWom = protoLower in setOf("wom", "wg-over-masque")
        val masqueBased = isMasqueBased(protoLower)
        val useH2 = masqueBased && spec.masqueTransport.equals("h2", ignoreCase = true)

        val args = mutableListOf<String>()
        val env = LinkedHashMap<String, String>()

        if (spec.configPath.isNotBlank()) {
            args += listOf("--config", spec.configPath)
        }
        args += listOf(
            "--bind", spec.bindAddress,
            "--protocol", effectiveProto,
            "--log-level", "info",
        )
        if (spec.httpProxyAddress.isNotBlank()) {
            args += listOf("--http-proxy", spec.httpProxyAddress)
        }
        if (isGoolClassic) {
            args += "--gool-classic"
            env["AETHER_GOOL_MODE"] = "classic"
        }

        // IP family: MSN-GUARD v3.5 keeps MASQUE/MIM/WOM on IPv4 in Iran;
        // WireGuard/classic WoW respect the configured scan family.
        val ipMode = if (masqueBased) "v4" else spec.ipFamily.trim().lowercase().ifBlank { "v4" }
        when (ipMode) {
            "v6", "ipv6", "6" -> args += "-6"
            "both", "dual", "all" -> args += "--dual"
            else -> args += "-4"
        }
        env["AETHER_IP"] = ipMode

        // MASQUE transport, Floating SNI (single or comma-separated rotation list),
        // H2 fragmentation, or H3 opener.
        if (masqueBased) {
            val sniList = spec.masqueSni
                .split(',')
                .mapNotNull { CoreConfig.masqueSniOf(it) }
                .distinctBy { it.lowercase() }
            val sni = if (sniList.isNotEmpty()) sniList.joinToString(",") else CoreConfig.MASQUE_SNI_DEFAULT
            args += listOf("--masque-sni", sni)
            env["AETHER_MASQUE_SNI"] = sni

            if (useH2) {
                args += "--h2"
                env["AETHER_MASQUE_HTTP2"] = "1"
                if (spec.h2Fragment) {
                    args += "--fragment"
                    env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
                    if (spec.fragmentSize.isNotBlank()) {
                        args += listOf("--fragment-size", spec.fragmentSize.trim())
                        env["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = spec.fragmentSize.trim()
                    }
                    if (spec.fragmentDelay.isNotBlank()) {
                        args += listOf("--fragment-delay", spec.fragmentDelay.trim())
                        env["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = spec.fragmentDelay.trim()
                    }
                    env["AETHER_MASQUE_H2_FRAGMENT_SNI"] = if (spec.fragmentSni) "1" else "0"
                } else {
                    env["AETHER_MASQUE_H2_FRAGMENT"] = "0"
                }
            } else {
                args += "--h3"
                env["AETHER_MASQUE_HTTP2"] = "0"
                val opener = spec.opener.trim().lowercase().ifBlank { "auto" }
                if (opener in setOf("auto", "stun", "quic-v2", "off")) {
                    args += listOf("--opener", opener)
                    env["AETHER_OPENER"] = opener
                }
            }

            if (isWom && spec.nat64.isNotBlank() && spec.nat64.lowercase() != "auto") {
                args += listOf("--nat64", spec.nat64.trim())
            }
            if (spec.echConfig.isNotBlank() && !useH2) {
                args += listOf("--ech", spec.echConfig.trim())
            }
        } else {
            // WireGuard & classic WoW: apply aethernoize obfuscation (default aggressive per MSN-GUARD v3.5).
            val noize = spec.obfuscationProfile?.trim()?.lowercase()?.takeIf {
                it in setOf("off", "light", "balanced", "aggressive", "firewall", "gfw")
            } ?: "aggressive"
            args += listOf("--noize", noize)
            env["AETHER_NOIZE"] = noize
        }

        // Endpoint pinning vs gateway scanning + quick-reconnect.
        val peer = spec.manualPeer.trim()
        if (peer.isNotEmpty()) {
            if (useH2) {
                args += listOf("--h2-peer", peer)
                env["AETHER_MASQUE_H2_PEER"] = peer
            } else if (effectiveProto == "wg" || isGoolClassic) {
                args += listOf("--wg-peer", peer)
                env["AETHER_WG_PEER"] = peer
            } else {
                args += listOf("--peer", peer)
                env["AETHER_PEER"] = peer
            }
        } else {
            val scan = spec.scanMode.trim().lowercase().takeIf {
                it in setOf("turbo", "balanced", "thorough", "verified", "ironclad")
            } ?: "turbo"
            args += listOf("--scan", scan)
            env["AETHER_SCAN"] = scan
            if (spec.quickReconnect) {
                args += "--quick-reconnect"
                env["AETHER_QUICK_RECONNECT"] = "1"
            } else {
                args += "--no-quick-reconnect"
                env["AETHER_QUICK_RECONNECT"] = "0"
            }
        }

        // Always keep end-to-end data-plane validation and 5s persistent keepalive
        // (matching Veloce's AetherSettings.args so mobile carrier NAT never drops idle tunnels).
        args += listOf(
            "--keepalive", spec.keepalive.coerceIn(0, 3600).toString(),
            "--startup-secs", spec.startupSecs.coerceIn(10, 120).toString(),
            "--validate-secs", spec.validateSecs.coerceIn(5, 60).toString(),
        )
        if (spec.exitLoc.isNotBlank()) {
            args += listOf("--exit-loc", spec.exitLoc.trim().uppercase())
        }

        // Upstream SOCKS5 proxy (e.g. SHARD identity provisioning when Cloudflare API is blocked).
        if (spec.upstreamProxy.isNotBlank()) {
            val url = if (spec.upstreamProxy.contains("://")) spec.upstreamProxy
            else "socks5://${spec.upstreamProxy}"
            args += listOf("--upstream", url)
            env["AETHER_UPSTREAM"] = url
        }

        if (spec.dnsServers.isNotBlank()) {
            args += listOf("--dns", spec.dnsServers.trim())
            env["AETHER_DNS"] = spec.dnsServers.trim()
        }

        // Keep engine netstack MTU synchronized with Android TUN MTU when customized
        // or measured by Auto-MTU; otherwise let Aether keep its optimal built-in MTU
        // (e.g. 1500 inner MTU on MASQUE H2, matching MSN-GUARD v3.5).
        if (spec.customMtu) {
            val clampedMtu = spec.mtu.coerceIn(MtuConfig.MIN_MTU, MtuConfig.MAX_MTU)
            if (masqueBased) {
                env["AETHER_MASQUE_MTU"] = clampedMtu.toString()
            }
            if (effectiveProto == "wg" || isGoolClassic || isWom) {
                env["AETHER_WG_MTU"] = clampedMtu.toString()
            }
        }
        // Enable internal stats counters (matching MSN-GUARD v3.5).
        env["AETHER_STATS"] = "1"
        env["AETHER_STATS_SECS"] = "86400"

        // Zero Trust / Teams credentials.
        if (spec.team.isNotBlank()) {
            args += listOf("--team", spec.team.trim())
            env["AETHER_TEAM"] = spec.team.trim()
        }
        if (spec.accessClientId.isNotBlank()) env["AETHER_ACCESS_CLIENT_ID"] = spec.accessClientId.trim()
        if (spec.accessClientSecret.isNotBlank()) env["AETHER_ACCESS_CLIENT_SECRET"] = spec.accessClientSecret.trim()
        if (spec.accessToken.isNotBlank()) env["AETHER_ACCESS_TOKEN"] = spec.accessToken.trim()
        if (spec.accessEmail.isNotBlank()) env["AETHER_ACCESS_EMAIL"] = spec.accessEmail.trim()

        if (spec.tlsGroups.isNotBlank() && !spec.tlsGroups.equals("chrome", ignoreCase = true)) {
            args += listOf("--tls-groups", spec.tlsGroups.trim())
        }

        return BuiltCommand(args, env)
    }

    /**
     * Builds a [Spec] directly from Asha Scanner's shared preferences for the
     * given [protocol], honoring MSN-GUARD v3.5 defaults and carrier awareness.
     */
    fun fromContext(
        context: Context,
        protocol: String,
        bindAddress: String,
        httpProxyAddress: String = "",
        transportOverride: String? = null,
        upstreamProxy: String = "",
        mtu: Int = MtuConfig.forWarpProtocol(context, protocol.uppercase()),
        allowManualPeer: Boolean = true,
        h2FragmentOverride: Boolean? = null,
        fragmentSizeOverride: String? = null,
        fragmentDelayOverride: String? = null,
        scanModeOverride: String? = null,
        quickReconnectOverride: Boolean? = null,
        noizeOverride: String? = null,
        expandSniFallbacks: Boolean = false,
        startupSecsOverride: Int? = null,
    ): Spec {
        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        fun text(key: String, fallback: String = "") =
            prefs.getString(key, fallback)?.trim().orEmpty()

        // Ensure ALL 5 legacy v0.9.0 `uac-pow*.toml` identities are migrated to `aether*.toml`.
        com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.migrateLegacyIdentities(context)
        val identityFile = File(context.filesDir, "aether.toml")

        val transport = transportOverride?.lowercase()
            ?: CoreConfig.resolveMasqueTransport(context, protocol)
        val tlsOptions = CoreConfig.getTlsOptions(context)
        val h2Frag = h2FragmentOverride ?: if (tlsOptions.fragmentMode == TlsFragmentMode.CUSTOM) true
        else CoreConfig.resolveH2Fragmentation(context)

        val manualEndpoint = if (allowManualPeer) {
            text("manual_endpoint").takeIf { it.isNotBlank() && CoreConfig.isWarpEndpoint(it, protocol) }
                ?.let { CoreConfig.formatPeerForProtocol(it, protocol) }
                .orEmpty()
        } else {
            ""
        }

        val scanMode = scanModeOverride?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
            ?: text("default_scan_mode", "turbo").ifBlank { "turbo" }
        val ipFamily = text("default_scan", "v4").ifBlank { "v4" }
        val quickReconnect = quickReconnectOverride
            ?: !text("endpoint_discovery", "cache").equals("fresh", ignoreCase = true)

        val method = MtuConfig.methodForProtocol(protocol.uppercase())
        val hasCustomMtu = method != null && (
            MtuConfig.isCustom(context, method) || MtuAutoScan.sessionValue(method) != null
        )
        val isDualHop = protocol.trim().lowercase() in setOf("gool", "wow", "warp-in-warp", "wiw", "wom", "wg-over-masque", "mim", "masque-in-masque")
        val effectiveStartupSecs = startupSecsOverride ?: if (isDualHop) 90 else 60
        // Only pass a user-configured manual upstream_proxy — NEVER a temporary SHARD provisioning proxy!
        val effectiveUpstream = upstreamProxy.ifBlank { text("upstream_proxy") }

        return Spec(
            protocol = protocol,
            configPath = identityFile.absolutePath,
            bindAddress = bindAddress,
            httpProxyAddress = httpProxyAddress,
            masqueTransport = transport,
            masqueSni = CoreConfig.masqueSniListArg(context, includeFallbacks = expandSniFallbacks),
            h2Fragment = h2Frag,
            fragmentSize = fragmentSizeOverride
                ?: if (tlsOptions.fragmentMode == TlsFragmentMode.CUSTOM) tlsOptions.fragmentSize else "",
            fragmentDelay = fragmentDelayOverride
                ?: if (tlsOptions.fragmentMode == TlsFragmentMode.CUSTOM) tlsOptions.fragmentDelay else "",
            fragmentSni = if (fragmentSizeOverride != null || h2FragmentOverride == true) true else tlsOptions.splitSni,
            scanMode = scanMode,
            ipFamily = ipFamily,
            quickReconnect = quickReconnect,
            obfuscationProfile = noizeOverride ?: CoreConfig.obfuscationProfileForProtocol(context, protocol),
            manualPeer = manualEndpoint,
            upstreamProxy = effectiveUpstream,
            dnsServers = text("dns_servers"),
            mtu = mtu,
            customMtu = hasCustomMtu,
            echConfig = if (tlsOptions.customEch) tlsOptions.echConfigList else "",
            team = text("zero_trust_team").ifBlank { SecureStore.getSecret(context, "zero_trust_team") },
            accessClientId = SecureStore.getSecret(context, "zero_trust_client_id"),
            accessClientSecret = SecureStore.getSecret(context, "zero_trust_client_secret"),
            accessToken = SecureStore.getSecret(context, "zero_trust_token"),
            accessEmail = SecureStore.getSecret(context, "zero_trust_email"),
            tlsGroups = text("tls_curve_preset", "chrome"),
            startupSecs = effectiveStartupSecs,
        )
    }
}
