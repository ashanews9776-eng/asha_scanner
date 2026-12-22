package com.ahoura.asha_scanner_ip.core.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.storm.StormDnsProcessManager
import com.ahoura.asha_scanner_ip.core.validator.XrayConfigBuilder
import com.ahoura.asha_scanner_ip.core.validator.XrayProcessManager
import com.ahoura.asha_scanner_ip.data.SettingsStore
import com.ahoura.asha_scanner_ip.core.guard.AshaCarrier
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.GuardVpnService
import com.ahoura.asha_scanner_ip.core.guard.MtuConfig
import com.ahoura.asha_scanner_ip.core.guard.SplitTunnelSettings
import com.ahoura.asha_scanner_ip.core.guard.TorManager
import com.ahoura.asha_scanner_ip.core.guard.Tun2SocksManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Unified VPN Service: inherits all anti-censorship transports from [GuardVpnService]
 * (WireGuard, MASQUE, WARP-on-WARP, Psiphon, Tor, SHARD), while providing full support
 * for scanned custom proxy profiles (VLESS, Trojan, StormDNS, CottenDNS) via standalone
 * Xray core and badvpn tun2socks.
 */
class AshaVpnService : GuardVpnService() {

    companion object {
        const val ACTION_START = "com.ahoura.asha_scanner_ip.vpn.START"
        const val ACTION_STOP = "com.ahoura.asha_scanner_ip.vpn.STOP"
        const val EXTRA_RAW_CONFIG = "extra_raw_config"
        const val EXTRA_CLEAN_IP = "extra_clean_ip"
        const val EXTRA_PROFILE_NAME = "extra_profile_name"
        const val EXTRA_TRANSPORT = "extra_transport"
        const val EXTRA_CHAINED = "extra_chained"
        const val EXTRA_RELAY_RAW_CONFIG = "extra_relay_raw_config"
        const val EXTRA_RELAY_CLEAN_IP = "extra_relay_clean_ip"
    }

    private var customVpnInterface: ParcelFileDescriptor? = null
    private val stormDnsManager by lazy { StormDnsProcessManager(applicationContext) }
    private val customScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var customConnectJob: Job? = null
    private var customTimerJob: Job? = null
    private var customPingJob: Job? = null
    private var customConnectedStartMs: Long = 0L

    @Volatile
    private var isCustomActive = false

    @Volatile
    private var isConnectedAndBridged = false

    /** True while a custom/Aether session runs as a bare SOCKS proxy (no TUN). */
    @Volatile
    private var customProxyMode = false

    // Underlying physical network watcher for custom Xray sessions (ZedSecure 9326309):
    // when Wi-Fi <-> 4G/5G switches mid-session, Xray's existing sockets stall;
    // restarting Xray on the same SOCKS port after a 1.5s settle restores traffic seamlessly.
    @Volatile
    private var activeXrayConfigJson: String? = null
    @Volatile
    private var activeXraySocksPort: Int = XrayProcessManager.DEFAULT_SOCKS_PORT
    @Volatile
    private var underlyingNetworkCallback: android.net.ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastUnderlyingNetwork: android.net.Network? = null
    private var networkSwapJob: Job? = null

    private fun startUnderlyingNetworkWatch(configJson: String, socksPort: Int) {
        stopUnderlyingNetworkWatch()
        activeXrayConfigJson = configJson
        activeXraySocksPort = socksPort
        lastUnderlyingNetwork = null

        val cb = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                val prev = lastUnderlyingNetwork
                lastUnderlyingNetwork = network
                if (prev == null || prev == network) return
                if (!isCustomActive || !isConnectedAndBridged) return
                networkSwapJob?.cancel()
                networkSwapJob = customScope.launch {
                    delay(1_500L)
                    if (!isCustomActive || !isConnectedAndBridged) return@launch
                    val cfg = activeXrayConfigJson ?: return@launch
                    val port = activeXraySocksPort
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionLog.record(
                        "Underlying network changed; refreshing Xray sockets on port $port"
                    )
                    val ok = XrayProcessManager.start(applicationContext, cfg, port) || run {
                        delay(1_000L)
                        if (!isCustomActive) return@launch
                        XrayProcessManager.start(applicationContext, cfg, port)
                    }
                    if (!ok && isCustomActive) {
                        com.ahoura.asha_scanner_ip.core.guard.ConnectionLog.record(
                            "Xray network-change refresh failed: ${XrayProcessManager.lastError}"
                        )
                    }
                }
            }
        }
        com.ahoura.asha_scanner_ip.core.net.UnderlyingNetwork.watch(this, cb)
            .onSuccess { underlyingNetworkCallback = cb }
    }

    private fun stopUnderlyingNetworkWatch() {
        networkSwapJob?.cancel()
        networkSwapJob = null
        underlyingNetworkCallback?.let {
            com.ahoura.asha_scanner_ip.core.net.UnderlyingNetwork.unwatch(this, it)
        }
        underlyingNetworkCallback = null
        lastUnderlyingNetwork = null
        activeXrayConfigJson = null
    }

    /**
     * Completes a SOCKS-proxy-mode session: the engine is up and its listener
     * is the whole product, so report CONNECTED without building a TUN.
     */
    private fun finishProxyOnlySession(profileName: String, port: Int, host: String, isAetherEngine: Boolean) {
        if (!isCustomActive) return
        customProxyMode = true
        com.ahoura.asha_scanner_ip.core.guard.TunnelStatus.isProxyMode = true
        customConnectedStartMs = System.currentTimeMillis()
        isConnectedAndBridged = true
        val where = if (host == "0.0.0.0") {
            "${CoreConfig.localNetworkAddress(this) ?: host}:$port"
        } else {
            "127.0.0.1:$port"
        }
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
            com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.CONNECTED,
            progressPercent = 100,
            detail = "SOCKS5 proxy ready on $where",
            outerLabel = profileName,
        )
        sendStatus(STATUS_CONNECTED, profileName)
        VpnManager.updateStats {
            it.copy(
                status = VpnStatus.CONNECTED,
                connectedDurationSeconds = 0L,
                errorMessage = null,
                detailMessage = "SOCKS5 proxy on $where",
            )
        }
        startCustomTimer(isAetherEngine = isAetherEngine, requireTun = false)
    }

    private fun isValidIpAddress(ip: String): Boolean {
        if (ip.isBlank()) return false
        return if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            android.net.InetAddresses.isNumericAddress(ip)
        } else {
            android.util.Patterns.IP_ADDRESS.matcher(ip).matches() ||
                (ip.contains(":") && runCatching { java.net.InetAddress.getByName(ip) is java.net.Inet6Address }.getOrDefault(false))
        }
    }

    private fun clearAetherEnv() {
        val envs = listOf(
            "AETHER_ENROLL_ADDRESS", "AETHER_API_ADDRESS", "AETHER_ECH",
            "AETHER_MASQUE_HTTP2", "AETHER_MASQUE_DATA_CHECK", "AETHER_MASQUE_NO_DATA_CHECK",
            "AETHER_MASQUE_H2_FRAGMENT", "AETHER_API_FRAGMENT",
            "AETHER_SOCKS_PROXY", "AETHER_UPSTREAM", "AETHER_PEER",
            "AETHER_MASQUE_H2_PEER", "AETHER_WG_PEER", "AETHER_MASQUE_MTU",
            "AETHER_WG_MTU", "AETHER_WOM_MTU", "AETHER_WIW_OUTER_PEER",
            "AETHER_WIW_INNER_PEER", "AETHER_MASQUE_STARTUP_SECS",
            "AETHER_MASQUE_VALIDATE_SECS", "AETHER_WG_VALIDATE_SECS",
            "AETHER_API_CAMO", "AETHER_MASQUE_H2_LARGE_WINDOWS",
            "AETHER_MASQUE_H2_SOCKET_TUNING", "AETHER_MASQUE_H2_SPEED_PICK",
            "AETHER_QUIC_TUNED"
        )
        for (key in envs) {
            runCatching { android.system.Os.unsetenv(key) }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                ACTION_START -> {
                    // Immediately satisfy Android's foreground service start requirement
                    runCatching { startAsForeground() }
                    System.setProperty("java.net.preferIPv4Stack", "true")
                    System.setProperty("java.net.preferIPv6Addresses", "false")

                    val transport = intent.getStringExtra(EXTRA_TRANSPORT)?.trim()?.lowercase() ?: "custom"
                    val rawConfig = intent.getStringExtra(EXTRA_RAW_CONFIG) ?: ""
                    val cleanIp = intent.getStringExtra(EXTRA_CLEAN_IP)
                    val profileName = intent.getStringExtra(EXTRA_PROFILE_NAME)?.takeIf { it.isNotBlank() }
                        ?: if (transport == "aether24") "Aether" else "VPN"
                    val relayRawConfig = intent.getStringExtra(EXTRA_RELAY_RAW_CONFIG)
                    val relayCleanIp = intent.getStringExtra(EXTRA_RELAY_CLEAN_IP)
                    val explicitChained = if (intent.hasExtra(EXTRA_CHAINED)) intent.getBooleanExtra(EXTRA_CHAINED, false) else null

                    if (transport == "aether24") {
                        // Aether CLI transport (v2.5.0; id "aether24" kept for saved settings): its own process engine,
                        // TUN bridged via tun2socks — tear down any active Guard
                        // tunnel quietly (keeping this service alive and clearing
                        // stop latches so STATUS_CONNECTED is not suppressed).
                        stopCustomVpn()
                        stopGuardTunnelQuietly()
                        resetStopFlagsForSubclassSession()
                        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
                        prefs.edit().putString("default_protocol", transport).apply()
                        startAetherCliVpn(profileName)
                        return START_NOT_STICKY
                    }

                    if (transport != "custom" && rawConfig.isBlank()) {
                        // Asha Guard transport: wireguard, masque, gool, psiphon, tor, shard
                        stopCustomVpn()
                        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
                        prefs.edit().putString("default_protocol", transport).apply()

                        if (!cleanIp.isNullOrBlank()) {
                            if (CoreConfig.isWarpEndpoint(cleanIp, transport) && !cleanIp.contains("192.0.54.") && !cleanIp.contains("192.0.63.")) {
                                prefs.edit().putString("clean_ip", cleanIp.trim()).apply()
                            }
                        }

                        val isPow = transport == "pow"
                        val armed = if (explicitChained != null) {
                            // Persist only when the user made an explicit
                            // choice, and only for transports whose chain flag
                            // actually means the same thing next time.
                            if (transport == "psiphon") prefs.edit().putBoolean("chain_armed", explicitChained).apply()
                            if (transport == "tor") prefs.edit().putBoolean("tor_chain_armed", explicitChained).apply()
                            explicitChained
                        } else {
                            when {
                                // pow is a chain BY CONSTRUCTION, but that must
                                // not leak into the user's psiphon preference:
                                // forcing chain_armed=true here made a later
                                // plain-Psiphon connect start chained.
                                isPow -> true
                                transport == "tor" -> TorManager.chainArmed(this)
                                else -> prefs.getBoolean("chain_armed", false)
                            }
                        }

                        val effectiveProto = if (isPow || (transport == "psiphon" && armed)) {
                            GuardVpnService.CHAIN_PROTOCOL_MARKER.lowercase()
                        } else {
                            transport
                        }

                        // Configure Aether environment variables (Upstream Proxy & WARP-on-WARP hops)
                        val upstream = prefs.getString("upstream_proxy", null)?.trim().orEmpty()
                        if (upstream.isNotBlank()) {
                            runCatching { android.system.Os.setenv("AETHER_UPSTREAM", upstream, true) }
                        } else {
                            runCatching { android.system.Os.unsetenv("AETHER_UPSTREAM") }
                        }

                        val wiwOuter = prefs.getString("wiw_outer", null)?.trim().orEmpty()
                        val wiwInner = prefs.getString("wiw_inner", null)?.trim().orEmpty()
                        if (wiwOuter.isNotBlank()) {
                            runCatching { android.system.Os.setenv("AETHER_WIW_OUTER_PEER", wiwOuter, true) }
                        } else {
                            runCatching { android.system.Os.unsetenv("AETHER_WIW_OUTER_PEER") }
                        }
                        if (wiwInner.isNotBlank()) {
                            runCatching { android.system.Os.setenv("AETHER_WIW_INNER_PEER", wiwInner, true) }
                        } else {
                            runCatching { android.system.Os.unsetenv("AETHER_WIW_INNER_PEER") }
                        }

                        // Aether v2.3.0: Configure AETHER_ENROLL_ADDRESS for direct WARP API key acquisition & registration
                        val manualEndpoint = prefs.getString("manual_endpoint", null)?.trim().orEmpty()
                        val storedCleanIp = prefs.getString("clean_ip", null)?.trim().orEmpty()
                        val rawCleanCandidate = manualEndpoint.takeIf { it.isNotBlank() }
                            ?: cleanIp?.trim()?.takeIf { it.isNotBlank() }
                            ?: storedCleanIp.takeIf { it.isNotBlank() }
                        val rawCleanIp = if (!rawCleanCandidate.isNullOrBlank() &&
                            CoreConfig.isWarpEndpoint(rawCleanCandidate) &&
                            !rawCleanCandidate.contains("192.0.54.") &&
                            !rawCleanCandidate.contains("192.0.63.")) {
                            rawCleanCandidate
                        } else {
                            CoreConfig.DEFAULT_CLEAN_H2_PEERS.first()
                        }

                        val isChained = (transport == "psiphon" && armed) ||
                            (transport == "tor" && TorManager.chainArmed(this)) ||
                            effectiveProto.contains("chain") ||
                            effectiveProto.contains("psiphon-over-warp")

                        val isManual = manualEndpoint.isNotBlank() && CoreConfig.isWarpEndpoint(manualEndpoint, effectiveProto)
                        val targetCleanOverride = if (isManual) manualEndpoint else rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it, effectiveProto) }
                        val chosenEnrollIp = targetCleanOverride?.let { CoreConfig.formatPeerForProtocol(it, effectiveProto) }
                        val extraPeers = listOfNotNull(
                            rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it, "masque") }?.let { CoreConfig.formatPeerForProtocol(it, "masque") }
                        )
                        CoreConfig.ensureCleanH2Peers(this, extraPeers)

                        val rawEnrollSource = when {
                            isManual -> manualEndpoint
                            !rawCleanCandidate.isNullOrBlank() && CoreConfig.isWarpEndpoint(rawCleanCandidate, effectiveProto) -> rawCleanCandidate
                            else -> null
                        }
                        val enrollAddress = CoreConfig.formatEnrollAddress(rawEnrollSource)
                        runCatching { android.system.Os.setenv("AETHER_ENROLL_ADDRESS", enrollAddress, true) }

                        val echEnabled = prefs.getBoolean("ech_enabled", false)
                        if (echEnabled) {
                            runCatching { android.system.Os.setenv("AETHER_ECH", "auto", true) }
                        } else {
                            runCatching { android.system.Os.unsetenv("AETHER_ECH") }
                        }

                        val protoLower = effectiveProto.lowercase()
                        val isMasqueFamily = protoLower in listOf("masque", "mim", "wom", "wg-over-masque") || isChained
                        val isWgFamily = !isChained && protoLower in listOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")

                        if (isMasqueFamily) {
                            runCatching {
                                val masqueTransport = if (isChained) "h2" else CoreConfig.resolveMasqueTransport(this, effectiveProto)
                                if (masqueTransport == "h2") {
                                    android.system.Os.setenv("AETHER_MASQUE_HTTP2", "1", true)
                                } else {
                                    android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                                }
                                android.system.Os.setenv("AETHER_MASQUE_DATA_CHECK", "1", true)
                                android.system.Os.unsetenv("AETHER_MASQUE_NO_DATA_CHECK")
                                val h2Frag = CoreConfig.resolveH2Fragmentation(this)
                                android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT", if (h2Frag) "1" else "0", true)
                                android.system.Os.setenv("AETHER_API_FRAGMENT", if (h2Frag) "1" else "0", true)
                                android.system.Os.setenv("AETHER_MASQUE_STARTUP_SECS", "35", true)
                                android.system.Os.setenv("AETHER_MASQUE_VALIDATE_SECS", "15", true)
                                android.system.Os.setenv("AETHER_WG_VALIDATE_SECS", "15", true)
                                android.system.Os.setenv("AETHER_API_CAMO", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_LARGE_WINDOWS", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_SOCKET_TUNING", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_SPEED_PICK", "1", true)
                                android.system.Os.setenv("AETHER_QUIC_TUNED", "1", true)
                                android.system.Os.unsetenv("AETHER_WG_PEER")
                                if (isManual) {
                                    val manualPeer = CoreConfig.formatPeerForProtocol(manualEndpoint, "masque")
                                    if (manualPeer != null) {
                                        android.system.Os.setenv("AETHER_MASQUE_H2_PEER", manualPeer, true)
                                        android.system.Os.setenv("AETHER_PEER", manualPeer, true)
                                    }
                                } else {
                                    android.system.Os.unsetenv("AETHER_PEER")
                                    android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                                }
                            }
                        } else if (isWgFamily) {
                            runCatching {
                                android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                                android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                                android.system.Os.unsetenv("AETHER_MASQUE_DATA_CHECK")
                                android.system.Os.setenv("AETHER_WG_VALIDATE_SECS", "15", true)
                                val targetWg = if (isManual) manualEndpoint else rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it, "wireguard") }
                                val wgPeer = targetWg?.let { CoreConfig.formatPeerForProtocol(it, "wireguard") }
                                if (wgPeer != null) {
                                    android.system.Os.setenv("AETHER_PEER", wgPeer, true)
                                    android.system.Os.setenv("AETHER_WG_PEER", wgPeer, true)
                                } else {
                                    android.system.Os.unsetenv("AETHER_PEER")
                                    android.system.Os.unsetenv("AETHER_WG_PEER")
                                }
                            }
                        } else {
                            // Plain direct Psiphon, Tor, SHARD, custom proxy
                            runCatching {
                                android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                                android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                                android.system.Os.unsetenv("AETHER_MASQUE_DATA_CHECK")
                                android.system.Os.unsetenv("AETHER_WG_PEER")
                                android.system.Os.unsetenv("AETHER_PEER")
                            }
                        }
                        if (MtuConfig.isCustom(this, MtuConfig.Method.WOM)) {
                            val mtu = MtuConfig.get(this, MtuConfig.Method.WOM).toString()
                            runCatching {
                                android.system.Os.setenv("AETHER_WOM_MTU", mtu, true)
                                android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true)
                            }
                        }
                        if (MtuConfig.isCustom(this, MtuConfig.Method.MASQUE)) {
                            val mtu = MtuConfig.get(this, MtuConfig.Method.MASQUE).toString()
                            runCatching { android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true) }
                        }
                        if (MtuConfig.isCustom(this, MtuConfig.Method.WIREGUARD)) {
                            val mtu = MtuConfig.get(this, MtuConfig.Method.WIREGUARD).toString()
                            runCatching { android.system.Os.setenv("AETHER_WG_MTU", mtu, true) }
                        }
                        if (effectiveProto.lowercase() == "wow" && MtuConfig.isCustom(this, MtuConfig.Method.WOW)) {
                            val mtu = MtuConfig.get(this, MtuConfig.Method.WOW).toString()
                            runCatching {
                                android.system.Os.setenv("AETHER_WG_MTU", mtu, true)
                                android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true)
                            }
                        }
                        runCatching {
                            // Let Go use Android APEX (/apex/com.android.conscrypt/cacerts) & system certs natively
                            android.system.Os.unsetenv("SSL_CERT_DIR")
                        }

                        customConnectJob?.cancel()
                        customConnectJob = customScope.launch(Dispatchers.IO) {
                            CoreConfig.refreshPinnedIpsBlocking(this@AshaVpnService, timeoutMs = 800L)
                            val config = CoreConfig.json(this@AshaVpnService, effectiveProto, cleanIpOverride = chosenEnrollIp)
                            val tunnelIntent = Intent(this@AshaVpnService, AshaVpnService::class.java).apply {
                                action = ACTION_CONNECT
                                putExtra(EXTRA_CONFIG, config)
                            }
                            kotlinx.coroutines.withContext(Dispatchers.Main) {
                                startService(tunnelIntent)
                            }
                        }
                        return START_NOT_STICKY
                    } else {
                        // Custom scanned profile (VLESS/Trojan/StormDNS/Aether).
                        // Tear down any previous custom OR guard tunnel quietly
                        // without stopping the service or leaving stop latches set
                        // (otherwise GuardVpnService.sendStatus suppresses CONNECTED).
                        stopCustomVpn()
                        stopGuardTunnelQuietly()
                        resetStopFlagsForSubclassSession()
                        startCustomVpn(rawConfig, cleanIp, profileName, relayRawConfig, relayCleanIp)
                        return START_NOT_STICKY
                    }
                }
                ACTION_STOP -> {
                    stopCustomVpn()
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()
                    clearAetherEnv()
                    val stopTunnelIntent = Intent(this, AshaVpnService::class.java).apply {
                        action = ACTION_DISCONNECT
                    }
                    super.onStartCommand(stopTunnelIntent, flags, startId)
                    runCatching {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        getSystemService(android.app.NotificationManager::class.java)?.cancel(1)
                        stopSelf()
                    }
                    return START_NOT_STICKY
                }
                ACTION_CONNECT -> {
                    stopCustomVpn()
                    return super.onStartCommand(intent, flags, startId)
                }
                ACTION_DISCONNECT -> {
                    stopCustomVpn()
                    return super.onStartCommand(intent, flags, startId)
                }
                else -> {
                    return super.onStartCommand(intent, flags, startId)
                }
            }
        } catch (t: Throwable) {
            android.util.Log.e("AshaVpnService", "Fatal error in onStartCommand", t)
            VpnManager.updateStats {
                it.copy(
                    status = VpnStatus.ERROR,
                    errorMessage = "Error: ${t.javaClass.simpleName}: ${t.message ?: "Unknown error"}",
                    detailMessage = t.stackTraceToString()
                )
            }
            return START_NOT_STICKY
        }
    }

    private fun startCustomVpn(
        rawConfig: String,
        cleanIp: String?,
        profileName: String,
        relayRawConfig: String? = null,
        relayCleanIp: String? = null,
    ) {
        isCustomActive = true
        isConnectedAndBridged = false
        customConnectedStartMs = System.currentTimeMillis()

        // Fresh steps: the store is global, so a previous PoW/chain session's
        // rows must not survive into a custom-profile connect.
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
            com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.STARTING,
            progressPercent = 10,
            detail = "Starting $profileName…",
            outerLabel = "Custom",
        )
        if (rawConfig.isBlank()) {
            stopCustomVpn()
            return
        }

        val proxy = runCatching { ProxyParser.parse(rawConfig) }.getOrNull()
        if (proxy == null) {
            VpnManager.updateStats {
                it.copy(status = VpnStatus.ERROR, errorMessage = "Failed to parse proxy configuration")
            }
            stopCustomVpn()
            return
        }

        sendStatus(STATUS_CONNECTING, "Connecting $profileName...")
        VpnManager.updateStats {
            it.copy(
                status = VpnStatus.CONNECTING,
                activeProfile = VpnProfile(
                    id = "active",
                    name = profileName,
                    raw = rawConfig,
                    proxy = proxy,
                    cleanIp = cleanIp,
                )
            )
        }

        customConnectJob?.cancel()
        customConnectJob = customScope.launch {
            try {
                val settings = SettingsStore(applicationContext)
                // If StormDNS or CottenDNS, start the native DNS tunnel client
                if (proxy.protocol == Protocol.STORMDNS) {
                    val isCotten = proxy.isCottenDns()
                    val engine = proxy.dnsEngine()
                    val engineName = if (isCotten) "CottenDNS" else "StormDNS"

                    val customText = runCatching { settings.customDnsResolvers.first() }.getOrDefault("")
                    val defaultLines = runCatching {
                        applicationContext.assets.open("default_resolvers.txt").bufferedReader().useLines { it.toList() }
                    }.getOrDefault(emptyList())
                    val curatedLines = runCatching {
                        applicationContext.assets.open("dns_resolvers.txt").bufferedReader().useLines { it.toList() }
                    }.getOrDefault(emptyList())
                    val allLines = defaultLines + curatedLines + customText.lines()
                    val resolverIps = allLines.mapNotNull { com.ahoura.asha_scanner_ip.core.dns.DnsProbe.parseResolverLine(it)?.ip }.distinct()

                    // The auto-tuned MTU profile — falls back to the balanced
                    // default when the stored id no longer matches a preset.
                    val tunePreset = runCatching {
                        settings.stormPresetId.first()
                    }.getOrDefault("iran-average")
                        .let { com.ahoura.asha_scanner_ip.core.storm.StormAutoTunePresets.byId(it) }

                    stormDnsManager.start(
                        domain = proxy.address,
                        encryptionKey = proxy.password,
                        encryptionMethod = proxy.encryption.toIntOrNull() ?: 1,
                        resolverIps = resolverIps,
                        engine = engine,
                        tune = tunePreset,
                    )
                    val ready = stormDnsManager.waitForPort(timeoutMillis = 35_000)
                    if (!ready) {
                        val reason = stormDnsManager.lastError ?: "failed to connect to resolvers (check server domain & key)"
                        throw IllegalStateException("$engineName: $reason")
                    }
                }

                val bypassIran = runCatching {
                    settings.vpnBypassIr.first()
                }.getOrDefault(true)
                val rawDns = runCatching {
                    settings.vpnDnsIp.first().trim()
                }.getOrDefault("1.1.1.1")
                val dnsIp = if (isValidIpAddress(rawDns)) rawDns else "1.1.1.1"

                // SOCKS-proxy tunnel mode: no TUN, the engine's own listener
                // IS the product, on the port the user chose. This path used to
                // ignore the setting and always build a full VPN.
                val proxyOnly = CoreConfig.proxyOnly(this@AshaVpnService)
                configureSubclassSession(profileName, proxyOnly)
                val socksPort = when {
                    proxyOnly -> CoreConfig.proxyListenPort(this@AshaVpnService)
                    proxy.protocol == Protocol.AETHER ->
                        com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.allocateFreeLoopbackPort()
                    else -> XrayProcessManager.DEFAULT_SOCKS_PORT
                }
                val httpPort = if (socksPort == XrayProcessManager.DEFAULT_HTTP_PORT) {
                    socksPort + 1
                } else {
                    XrayProcessManager.DEFAULT_HTTP_PORT
                }
                val listenHost = if (proxyOnly) CoreConfig.proxyBindHost(this@AshaVpnService) else "127.0.0.1"

                var effectivePingTarget = cleanIp?.ifBlank { null } ?: proxy.address
                var effectivePingSni = proxy.effectiveSni()

                if (proxy.protocol == Protocol.AETHER) {
                    val aetherProto = proxy.encryption.ifBlank { "masque" }
                    val protoLabel = aetherProto.uppercase()
                    ensureAetherKeysOrThrow(aetherProto, protoLabel)

                    val explicitPeer = if (!cleanIp.isNullOrBlank()) {
                        cleanIp
                    } else if (proxy.address.isNotBlank()) {
                        val hostFmt = if (proxy.address.contains(":") && !proxy.address.startsWith("[")) {
                            "[${proxy.address}]"
                        } else {
                            proxy.address
                        }
                        "$hostFmt:${if (proxy.port > 0) proxy.port else 443}"
                    } else {
                        ""
                    }
                    val baseSettings = com.ahoura.asha_scanner_ip.core.aether.AetherCliSettings(
                        protocol = aetherProto,
                        socksPort = socksPort,
                        peer = explicitPeer,
                        scanMode = if (explicitPeer.isBlank()) proxy.path.ifBlank { "balanced" } else "",
                        // Only a name the link actually states is pinned. Left
                        // blank, Aether v2.5 rotates through Cloudflare's own
                        // names when the first is refused; forcing the default
                        // here switched that off.
                        masqueSni = com.ahoura.asha_scanner_ip.core.parser.AetherFmt.queryParam(proxy.raw, "sni"),
                        fragment = proxy.raw.contains("fragment=1"),
                        quickReconnect = true,
                        handshakeVia = com.ahoura.asha_scanner_ip.core.parser.AetherFmt.queryParam(proxy.raw, "via"),
                        nat64 = com.ahoura.asha_scanner_ip.core.parser.AetherFmt.queryParam(proxy.raw, "nat64"),
                    )
                    startAetherCliWithFallback(baseSettings, protoLabel)
                    com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.onProcessExited = { detail ->
                        if (isCustomActive) {
                            val err = detail.ifBlank { "Aether process exited unexpectedly" }
                            sendStatus(STATUS_FAILED, err)
                            VpnManager.updateStats {
                                it.copy(status = VpnStatus.ERROR, errorMessage = err, detailMessage = err)
                            }
                            com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                                com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.FAILED,
                                progressPercent = 0,
                                detail = err,
                                outerLabel = "Error",
                            )
                            stopCustomVpn()
                        }
                    }
                } else {
                    val antiDpiEnabled = runCatching { settings.antiDpiEnabled.first() }.getOrDefault(false)
                    val antiDpiFinalmask = runCatching { settings.antiDpiFinalmask.first() }.getOrDefault("")
                    val antiDpiFp = runCatching { settings.antiDpiFingerprint.first() }.getOrDefault("chrome")
                    val antiDpiAlpn = runCatching { settings.antiDpiAlpn.first() }.getOrDefault("h2,http/1.1")
                    val antiDpiCiphers = runCatching { settings.antiDpiCipherSuites.first() }.getOrDefault("")

                    val sniSpoofEnabled = runCatching { settings.sniSpoofEnabled.first() }.getOrDefault(false)
                    val sniSpoofDomain = runCatching { settings.sniSpoofDomain.first() }.getOrDefault("")
                    val sniSpoofOverrideIp = runCatching { settings.sniSpoofOverrideIp.first() }.getOrDefault("")

                    val spoofDomainArg = if (sniSpoofEnabled) sniSpoofDomain.ifBlank { "speed.cloudflare.com" } else null
                    val spoofIpArg = if (sniSpoofEnabled) sniSpoofOverrideIp.trim().ifBlank { null } else null
                    if (spoofIpArg != null) effectivePingTarget = spoofIpArg
                    if (spoofDomainArg != null) effectivePingSni = spoofDomainArg

                    val antiDpiCfg = if (antiDpiEnabled) {
                        com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig(
                            enabled = true,
                            finalmask = antiDpiFinalmask.ifBlank { com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig.DEFAULT_FINALMASK },
                            fingerprint = antiDpiFp,
                            alpn = antiDpiAlpn,
                            cipherSuites = antiDpiCiphers,
                        )
                    } else null

                    val routingCfg = runCatching {
                        com.ahoura.asha_scanner_ip.data.RoutingStore(applicationContext).routingConfig.first()
                    }.getOrDefault(com.ahoura.asha_scanner_ip.core.model.RoutingConfig())

                    val relayProxy = relayRawConfig?.takeIf { it.isNotBlank() }?.let { raw ->
                        runCatching { ProxyParser.parse(raw) }.getOrNull()
                    }

                    val configJson = XrayConfigBuilder.buildClientVpnJson(
                        proxy = proxy,
                        candidateIp = cleanIp,
                        socksPort = socksPort,
                        httpPort = httpPort,
                        bypassIran = bypassIran,
                        dnsServers = listOf(dnsIp, "8.8.8.8"),
                        includeTun = false,
                        antiDpi = antiDpiCfg,
                        sniSpoofDomain = spoofDomainArg,
                        sniSpoofOverrideIp = spoofIpArg,
                        listenHost = listenHost,
                        routingConfig = routingCfg,
                        relayProxy = relayProxy,
                        relayCandidateIp = relayCleanIp,
                    )

                    val started = XrayProcessManager.start(applicationContext, configJson, socksPort)
                    if (!started) {
                        throw IllegalStateException("Failed to start Xray core: ${XrayProcessManager.lastError}")
                    }
                    startUnderlyingNetworkWatch(configJson, socksPort)
                }

                VpnManager.sessionSocksPort = socksPort
                if (proxyOnly) {
                    finishProxyOnlySession(profileName, socksPort, listenHost, isAetherEngine = proxy.protocol == Protocol.AETHER)
                    if (proxy.protocol != Protocol.AETHER) {
                        startCustomPing(effectivePingTarget, proxy.port, effectivePingSni)
                    } else {
                        startAetherPing()
                    }
                    return@launch
                }

                val useHev = com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.isHev(this@AshaVpnService)
                val isAetherProxy = proxy.protocol == Protocol.AETHER
                val customMtu = if (isAetherProxy) {
                    com.ahoura.asha_scanner_ip.core.guard.MtuConfig.forWarpProtocol(
                        this@AshaVpnService,
                        proxy.encryption.ifBlank { "masque" }.uppercase(),
                    )
                } else {
                    Tun2SocksManager.SHARD_TUNNEL_MTU
                }

                // For Aether + HevEngine/ZeptunEngine, bridge TUN straight to Aether's SOCKS5
                // (matching Veloce's TunnelService) with zero intermediate ShardSocksFront hop.
                runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.stop() }
                val tunSocksPort = if (isAetherProxy && useHev) {
                    socksPort
                } else {
                    val frontStarted = com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.start(
                        socksPort,
                        listOf(dnsIp, "8.8.8.8"),
                        // A real xray/Aether upstream relays full-size UDP; the
                        // 500-byte ceiling exists for SHARD's WebSocket nodes only.
                        maxUdpPayload = com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.FULL_UDP_PAYLOAD,
                    )
                    if (!frontStarted) {
                        throw IllegalStateException("Failed to start UDP front-end on port ${com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.LISTEN_PORT}")
                    }
                    com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.LISTEN_PORT
                }

                // Establish TUN interface with exact matching MTU
                val builder = Builder()
                    .setSession("Asha VPN - $profileName")
                    .setMtu(customMtu)

                val privateAddr = Tun2SocksManager.selectPrivateAddress()
                builder.addAddress(privateAddr.ipAddress, privateAddr.prefixLength)
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute(privateAddr.subnet, privateAddr.prefixLength)
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                val ipv6Block = runCatching { settings.ipv6Block.first() }.getOrDefault(false)
                if (ipv6Block) {
                    runCatching {
                        builder.addAddress("fd00::1", 64)
                        builder.addRoute("::", 0)
                    }.onFailure { e ->
                        android.util.Log.w("AshaVpnService", "Failed to bind IPv6 blackhole address to TUN: ${e.message}")
                    }
                }

                // When HevEngine is active, publish its in-process mapdns (198.18.0.2)
                // so DNS resolves at the SOCKS5 exit with zero carrier poisoning;
                // under Legacy BadVPN, use lwIP's router address.
                builder.addDnsServer(
                    if (useHev) com.ahoura.asha_scanner_ip.core.guard.HevEngine.MAP_DNS_ADDRESS
                    else privateAddr.router
                )
                com.ahoura.asha_scanner_ip.core.guard.IranBypassHelper.applyTo(builder, this@AshaVpnService)
                SplitTunnelSettings(this@AshaVpnService).applyTo(builder, this@AshaVpnService)

                val pfd = builder.establish() ?: throw IllegalStateException("VPN Builder.establish() returned null")
                customVpnInterface = pfd

                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.BRIDGING,
                    progressPercent = 85,
                    detail = "Routing device traffic via tun2socks…",
                    outerLabel = profileName,
                )

                val targetPfd = if (useHev) {
                    pfd
                } else {
                    val quicBlock = runCatching { settings.quicBlock.first() }.getOrDefault(false)
                    val webrtcBlock = runCatching { settings.webRtcBlock.first() }.getOrDefault(false)
                    val dnsSinkhole = runCatching { settings.dnsSinkhole.first() }.getOrDefault(false)
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.applyFlags(
                        sinkhole = dnsSinkhole,
                        webRtc = webrtcBlock,
                        quic = quicBlock,
                        ipv6 = ipv6Block,
                    )
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.attach(pfd, customMtu)
                }

                // Bridge TUN to tunSocksPort via TunEngineManager
                // (HevEngine default with mapdns 198.18.0.2, Zeptun, or BadVPN Legacy fallback).
                val bridged = com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.start(
                    this@AshaVpnService,
                    targetPfd,
                    tunSocksPort,
                    mtu = customMtu,
                )
                if (targetPfd !== pfd) runCatching { targetPfd.close() }
                if (!bridged) {
                    val detail = Tun2SocksManager.lastError.ifBlank { "Failed to bridge TUN to SOCKS5 via TunEngine" }
                    throw IllegalStateException(detail)
                }

                // A stop that raced the establish must win, or TunEngine would
                // re-arm after stopCustomVpn() tore it down.
                if (!isCustomActive) {
                    com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.stopAll()
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.stop()
                    runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.stop() }
                    runCatching { pfd.close() }
                    customVpnInterface = null
                    return@launch
                }
                customConnectedStartMs = System.currentTimeMillis()
                isConnectedAndBridged = true

                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.CONNECTED,
                    progressPercent = 100,
                    detail = "Connection established (secure tunnel active)",
                    outerLabel = profileName,
                )

                sendStatus(STATUS_CONNECTED, "Connected ✓")
                VpnManager.updateStats {
                    it.copy(
                        status = VpnStatus.CONNECTED,
                        connectedDurationSeconds = 0L,
                        errorMessage = null,
                        detailMessage = "Connected ✓",
                    )
                }

                startCustomTimer(isAetherEngine = proxy.protocol == Protocol.AETHER)
                if (proxy.protocol == Protocol.AETHER) {
                    startAetherPing()
                } else {
                    startCustomPing(effectivePingTarget, proxy.port, effectivePingSni)
                }

            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!isCustomActive) return@launch
                val err = e.message ?: "Connection failed"
                sendStatus(STATUS_FAILED, err)
                VpnManager.updateStats {
                    it.copy(status = VpnStatus.ERROR, errorMessage = err, detailMessage = err)
                }
                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.FAILED,
                    progressPercent = 0,
                    detail = err,
                    outerLabel = "Error",
                )
                stopCustomVpn()
            }
        }
    }

    private fun startCustomTimer(isAetherEngine: Boolean = false, requireTun: Boolean = true) {
        customTimerJob?.cancel()
        customTimerJob = customScope.launch {
            fun readTrafficBytes(): Pair<Long, Long> {
                val hevStats = com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.activeEngineStats()
                return if (hevStats != null && hevStats.size >= 4) {
                    // TProxyGetStats returns [txPackets, txBytes, rxPackets, rxBytes]
                    hevStats[3] to hevStats[1]
                } else {
                    com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.sessionRx to
                        com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.sessionTx
                }
            }
            var (lastRx, lastTx) = readTrafficBytes()
            var lastTime = System.currentTimeMillis()

            while (isActive && isCustomActive) {
                delay(1000)
                val engineRunning = if (isAetherEngine) {
                    com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.isRunning
                } else {
                    XrayProcessManager.isRunning
                }
                if (!engineRunning || (requireTun && !com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.isRunningAny)) {
                    val err = when {
                        engineRunning && requireTun && !com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.isRunningAny ->
                            Tun2SocksManager.lastError.ifBlank { "TUN routing stopped unexpectedly" }
                        isAetherEngine ->
                            com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.lastError.ifBlank { "Aether process exited unexpectedly" }
                        else ->
                            XrayProcessManager.lastError.ifBlank { "VPN engine process exited unexpectedly" }
                    }
                    sendStatus(STATUS_FAILED, err)
                    VpnManager.updateStats {
                        it.copy(status = VpnStatus.ERROR, errorMessage = err)
                    }
                    stopCustomVpn()
                    break
                }
                // Battery saving: throttle UI duration ticks when screen is off
                if (!isScreenInteractive()) {
                    delay(4000)
                }
                val now = System.currentTimeMillis()
                val duration = (now - customConnectedStartMs) / 1000

                val (curRx, curTx) = readTrafficBytes()
                val dt = ((now - lastTime) / 1000.0).coerceAtLeast(0.001)
                val rxBps = ((curRx - lastRx) / dt).toLong().coerceAtLeast(0L)
                val txBps = ((curTx - lastTx) / dt).toLong().coerceAtLeast(0L)
                lastRx = curRx
                lastTx = curTx
                lastTime = now

                VpnManager.updateStats {
                    if (it.status == VpnStatus.CONNECTED) {
                        it.copy(
                            connectedDurationSeconds = duration,
                            downloadBps = rxBps,
                            uploadBps = txBps,
                        )
                    } else it
                }
            }
        }
    }

    private fun startCustomPing(target: String, port: Int, sni: String) {
        customPingJob?.cancel()
        customPingJob = customScope.launch {
            while (isActive && isCustomActive) {
                // Battery saving: if screen is off, suspend ping measurement completely
                // to allow cellular modem / Wi-Fi to enter low-power sleep state.
                if (!isScreenInteractive()) {
                    delay(30_000)
                    continue
                }
                val ping = VpnManager.measurePingDirect(target, port, sni)
                VpnManager.updateStats {
                    if (it.status == VpnStatus.CONNECTED) {
                        it.copy(pingMs = ping)
                    } else it
                }
                delay(12_000) // 12s interval allows mobile radio tail state to drop to idle
            }
        }
    }

    private fun stopCustomVpn() {
        val wasRunningCustom = isCustomActive
        isCustomActive = false
        isConnectedAndBridged = false
        com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.onProcessExited = null
        stopUnderlyingNetworkWatch()
        VpnManager.sessionSocksPort = null
        if (customProxyMode) {
            customProxyMode = false
            com.ahoura.asha_scanner_ip.core.guard.TunnelStatus.isProxyMode = false
        }
        customConnectJob?.cancel()
        customConnectJob = null
        customTimerJob?.cancel()
        customPingJob?.cancel()
        customTimerJob = null
        customPingJob = null

        // Signal TunEngine (Hev/BadVPN) to stop BEFORE closing TunPacketFilter/TUN so the
        // native reactor begins unwinding immediately.
        com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.stopAll()
        com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.stop()
        runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.stop() }
        XrayProcessManager.stop()
        runCatching { stormDnsManager.stop() }
        runCatching {
            com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.stop()
        }

        runCatching { customVpnInterface?.close() }
        customVpnInterface = null
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()

        // Only a session this service was ACTUALLY running may report
        // DISCONNECTED. On a guard-transport connect this runs BEFORE the new
        // session starts — VpnManager.startTransport has just written
        // CONNECTING, and broadcasting DISCONNECTED here announced a teardown
        // of a tunnel that never existed, racing the new session's own status.
        if (!wasRunningCustom) return

        VpnManager.updateStats {
            // Preserve a failure reason: the catch paths set ERROR before calling
            // here, and overwriting it with DISCONNECTED hid why custom connect
            // died. Only a clean teardown reports DISCONNECTED.
            if (it.status != VpnStatus.ERROR) {
                sendStatus(STATUS_DISCONNECTED)
                it.copy(status = VpnStatus.DISCONNECTED, connectedDurationSeconds = 0L)
            } else {
                it.copy(connectedDurationSeconds = 0L)
            }
        }
    }

    private suspend fun ensureAetherKeysOrThrow(protocol: String, protoLabel: String) {
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
            com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.STARTING,
            progressPercent = 25,
            detail = "Verifying Cloudflare credentials ($protoLabel)…",
            outerLabel = protoLabel,
        )
        sendStatus(STATUS_CONNECTING, "Checking Cloudflare credentials…")

        val keysReady = com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.ensureKeysFor(
            applicationContext,
            protocol,
        ) { msg ->
            sendStatus(STATUS_CONNECTING, msg)
            VpnManager.updateStats { s -> s.copy(detailMessage = msg) }
            com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.STARTING,
                progressPercent = 40,
                detail = msg,
                outerLabel = protoLabel,
            )
        }
        if (!keysReady) {
            val detail = com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.lastError.trim()
            val reason = if (detail.isNotBlank()) "Failed to provision Cloudflare WARP keys: $detail"
            else "Failed to provision Cloudflare WARP keys"
            throw IllegalStateException(reason)
        }
    }

    private fun startAetherCliWithFallback(
        baseSettings: com.ahoura.asha_scanner_ip.core.aether.AetherCliSettings,
        protoLabel: String,
    ) {
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        val storedClean = prefs.getString("clean_ip", null)?.trim().orEmpty()
        val autoCleanPeer = if (baseSettings.peer.isBlank() &&
            storedClean.isNotBlank() &&
            CoreConfig.isWarpEndpoint(storedClean)
        ) {
            CoreConfig.formatPeerForProtocol(storedClean, baseSettings.protocol).orEmpty()
        } else {
            ""
        }

        val isMasqueFamily = com.ahoura.asha_scanner_ip.core.guard.AetherWarpArgsBuilder.isMasqueBased(baseSettings.protocol)
        val requiresH3 = baseSettings.handshakeVia.isNotBlank() ||
            (baseSettings.opener.isNotBlank() && !baseSettings.opener.equals("auto", ignoreCase = true))
        val preferredTransport = when {
            !isMasqueFamily -> baseSettings.transport
            requiresH3 -> "h3"
            baseSettings.transport.equals("h3", ignoreCase = true) -> "h3"
            else -> "h2" // Veloce default: HTTP/2 over TCP/443 survives UDP/QUIC throttling
        }
        val alternateTransport = when {
            !isMasqueFamily || requiresH3 -> null
            preferredTransport == "h2" -> "h3"
            else -> "h2"
        }

        val initial = if (autoCleanPeer.isNotEmpty()) {
            baseSettings.copy(peer = autoCleanPeer, scanMode = "", transport = preferredTransport)
        } else {
            baseSettings.copy(transport = preferredTransport)
        }

        val candidates = mutableListOf<Pair<com.ahoura.asha_scanner_ip.core.aether.AetherCliSettings, String>>()
        candidates += initial to ""

        // If we auto-injected a cached clean_ip and it fails on the current carrier,
        // fall back to built-in gateway auto-scan instead of hard failing.
        if (autoCleanPeer.isNotEmpty()) {
            candidates += baseSettings.copy(
                peer = "",
                scanMode = baseSettings.scanMode.ifBlank { "balanced" },
                transport = preferredTransport,
                quickReconnect = false,
            ) to "Auto-scan"
        }

        // For MASQUE-family over H2, try TLS ClientHello SNI fragmentation (100-200B / 1-3ms)
        // when plain H2 fails or gets blackholed by carrier DPI.
        if (isMasqueFamily && !requiresH3 && !initial.fragment) {
            candidates += baseSettings.copy(
                peer = if (autoCleanPeer.isEmpty()) baseSettings.peer else "",
                scanMode = baseSettings.scanMode.ifBlank { "balanced" },
                transport = "h2",
                fragment = true,
                quickReconnect = false,
            ) to "H2 + Fragment"
        }

        // Adaptive MASQUE transport fallback (H2 <-> H3): if HTTP/2 fails or zombies on a carrier,
        // fall back to HTTP/3 (with STUN + QUICv2 opener) and vice versa.
        if (alternateTransport != null) {
            candidates += baseSettings.copy(
                peer = if (autoCleanPeer.isEmpty()) baseSettings.peer else "",
                scanMode = baseSettings.scanMode.ifBlank { "balanced" },
                transport = alternateTransport,
                quickReconnect = false,
            ) to alternateTransport.uppercase()
        }

        // Ultimate Iran-ISP rescue: if ALL direct MASQUE handshakes failed or were blackholed
        // on this carrier (and user left Foreign Exit = OFF), automatically migrate the initial
        // HTTP/3 handshake through the bundled DE helper — then QUIC connection migration moves
        // traffic straight back to the user's own line at full direct speed.
        val canAutoMigrateViaDe = isMasqueFamily &&
            baseSettings.handshakeVia.isBlank() &&
            !baseSettings.ip.equals("v6", ignoreCase = true) &&
            com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.isHandshakeHelperAvailable(applicationContext)
        if (canAutoMigrateViaDe) {
            candidates += baseSettings.copy(
                peer = "",
                scanMode = baseSettings.scanMode.ifBlank { "balanced" },
                transport = "h3",
                handshakeVia = "DE",
                quickReconnect = false,
            ) to "H3 via DE migration"
        }

        // Non-MASQUE fragmentation fallback on non-MCI carriers.
        if (!isMasqueFamily && !initial.fragment && !AshaCarrier.isMci(applicationContext)) {
            candidates += baseSettings.copy(
                peer = if (autoCleanPeer.isEmpty()) baseSettings.peer else "",
                scanMode = if (baseSettings.peer.isBlank() || autoCleanPeer.isNotEmpty()) {
                    baseSettings.scanMode.ifBlank { "balanced" }
                } else "",
                transport = preferredTransport,
                fragment = true,
                quickReconnect = false,
            ) to "Fragment"
        }

        val seenSettings = LinkedHashSet<com.ahoura.asha_scanner_ip.core.aether.AetherCliSettings>()
        val uniqueCandidates = candidates.filter { seenSettings.add(it.first) }

        val logCallback: (String) -> Unit = { line ->
            if (!isConnectedAndBridged && isCustomActive) {
                val userMsg = when {
                    line.contains("selected") || line.contains("candidate ok") -> "Candidate gateway selected"
                    line.contains("connecting") || line.contains("probing") -> "Testing Cloudflare routes…"
                    line.contains("ready") || line.contains("connected") -> "Secure tunnel established"
                    else -> null
                }
                if (userMsg != null) {
                    VpnManager.updateStats { s -> s.copy(detailMessage = userMsg) }
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                        com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.INNER,
                        progressPercent = 70,
                        detail = userMsg,
                        outerLabel = protoLabel,
                    )
                }
            }
        }

        for ((idx, entry) in uniqueCandidates.withIndex()) {
            if (!isCustomActive) return
            val (attempt, rungTag) = entry
            val isViaAttempt = attempt.handshakeVia.isNotBlank()
            val modeTag = when {
                isViaAttempt -> "$protoLabel/H3·${attempt.handshakeVia}"
                isMasqueFamily && attempt.transport.isNotBlank() -> "$protoLabel/${attempt.transport.uppercase()}"
                else -> protoLabel
            }
            val stepDetail = when {
                isViaAttempt && idx > 0 -> "Direct handshake blocked — migrating via ${attempt.handshakeVia}…"
                idx > 0 && rungTag.isNotBlank() -> "Retrying with $rungTag ($modeTag)…"
                idx > 0 -> "Retrying Cloudflare gateway scan ($modeTag)…"
                attempt.peer.isNotBlank() -> "Connecting to clean endpoint: ${attempt.peer}"
                else -> "Scanning Cloudflare gateways ($modeTag)…"
            }
            VpnManager.updateStats { s -> s.copy(detailMessage = stepDetail) }
            com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.OUTER,
                progressPercent = (50 + idx * 8).coerceAtMost(78),
                detail = stepDetail,
                outerLabel = modeTag,
            )

            // Iran-grade Aether runtime env: always enable internal data check + H2 tuning,
            // and apply 100-200B / 1-3ms SNI-targeted fragmentation when H2 fragment is active.
            val env = LinkedHashMap<String, String>()
            if (isMasqueFamily) {
                env["AETHER_MASQUE_DATA_CHECK"] = "1"
                env["AETHER_MASQUE_H2_SPEED_PICK"] = "1"
                env["AETHER_MASQUE_H2_SOCKET_TUNING"] = "1"
                env["AETHER_MASQUE_H2_LARGE_WINDOWS"] = "1"
                if (attempt.transport.equals("h2", ignoreCase = true) && attempt.fragment) {
                    env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
                    env["AETHER_MASQUE_H2_FRAGMENT_SNI"] = "1"
                    if (attempt.fragmentSize <= 0) env["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = "100-200"
                    if (attempt.fragmentDelay <= 0) env["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = "1-3"
                }
            }

            // Keep direct fallback rungs snappy (28s) so carrier-blocked handshakes quickly
            // advance to H2+Fragment / H3 / DE-migration instead of stalling for minutes.
            val hasMoreRungs = idx < uniqueCandidates.lastIndex
            val attemptWaitMs = when {
                isViaAttempt -> 85_000L
                hasMoreRungs -> 28_000L
                else -> 45_000L
            }

            val args = com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.buildArgs(attempt)
            if (com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.start(
                    context = applicationContext,
                    args = args,
                    socksPort = attempt.socksPort,
                    onOutput = logCallback,
                    extraEnv = env,
                    waitTimeoutMs = attemptWaitMs,
                    verifyDataFlow = true,
                )
            ) {
                return
            }
        }

        throw IllegalStateException(
            com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.lastError
                .ifBlank { "Aether engine failed to start" }
        )
    }

    /**
     * Aether CLI transport (v2.5.0): run the bundled core as a SOCKS
     * process and bridge the device TUN through tun2socks pointed straight at
     * its listener — the same data path the WOM VPN mode proved. The
     * feature set (multi-domain WARP API with fallbacks, API ClientHello
     * fragmentation, MASQUE SNI override, Zero Trust cert fix, upstream
     * fail-fast, TLS fingerprint flags) lives entirely inside this process.
     * Identity lives in its own file so the CLI and the JNI cores never
     * clobber each other.
     */
    private fun startAetherCliVpn(profileName: String) {
        isCustomActive = true
        isConnectedAndBridged = false
        customConnectedStartMs = System.currentTimeMillis()

        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
            com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.STARTING,
            progressPercent = 10,
            detail = "Starting Aether…",
            outerLabel = "Aether",
        )

        VpnManager.updateStats {
            it.copy(
                status = VpnStatus.CONNECTING,
                transport = "aether24",
                activeProfile = null,
                errorMessage = null,
                detailMessage = "Checking Cloudflare credentials…",
                progress = 10,
            )
        }

        customConnectJob?.cancel()
        customConnectJob = customScope.launch {
            try {
                val settings = SettingsStore(applicationContext)
                val proxyOnly = CoreConfig.proxyOnly(this@AshaVpnService)
                configureSubclassSession("AETHER", proxyOnly)
                val cliSettings = com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.fromJson(
                    json = runCatching { settings.aether24Json.first() }.getOrDefault("{}"),
                    identityFile = "",
                    socksPort = if (proxyOnly) {
                        CoreConfig.proxyListenPort(this@AshaVpnService)
                    } else {
                        // Veloce pattern: allocate an ephemeral free loopback port to avoid
                        // EADDRINUSE collisions across rapid reconnects.
                        com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.allocateFreeLoopbackPort()
                    },
                )

                val protoLabel = cliSettings.protocol.uppercase()
                ensureAetherKeysOrThrow(cliSettings.protocol, protoLabel)

                val defaultMasqueSni = if (
                    com.ahoura.asha_scanner_ip.core.guard.AetherWarpArgsBuilder.isMasqueBased(cliSettings.protocol) &&
                    cliSettings.masqueSni.isBlank()
                ) {
                    // Use multi-SNI rotation list instead of pinning a single SNI so Aether
                    // automatically rotates past carrier-blocked SNIs on the first scan.
                    CoreConfig.masqueSniListArg(this@AshaVpnService, includeFallbacks = true)
                } else {
                    cliSettings.masqueSni
                }
                val baseSettings = cliSettings.copy(
                    scanMode = if (cliSettings.peer.isBlank()) cliSettings.scanMode.ifBlank { "balanced" } else cliSettings.scanMode,
                    quickReconnect = true,
                    masqueSni = defaultMasqueSni,
                )
                startAetherCliWithFallback(baseSettings, protoLabel)
                VpnManager.sessionSocksPort = cliSettings.socksPort
                // Veloce-style live process exit watchdog: immediately tear down TUN if Aether dies.
                com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.onProcessExited = { detail ->
                    if (isCustomActive) {
                        val err = detail.ifBlank { "Aether process exited unexpectedly" }
                        sendStatus(STATUS_FAILED, err)
                        VpnManager.updateStats {
                            it.copy(status = VpnStatus.ERROR, errorMessage = err, detailMessage = err)
                        }
                        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                            com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.FAILED,
                            progressPercent = 0,
                            detail = err,
                            outerLabel = "Error",
                        )
                        stopCustomVpn()
                    }
                }
                if (proxyOnly) {
                    // The CLI binds loopback only, so LAN sharing is not offered here.
                    finishProxyOnlySession(profileName, cliSettings.socksPort, "127.0.0.1", isAetherEngine = true)
                    startAetherPing()
                    return@launch
                }

                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.BRIDGING,
                    progressPercent = 85,
                    detail = "Routing device traffic via tun2socks…",
                    outerLabel = protoLabel,
                )

                val rawDns = runCatching { settings.vpnDnsIp.first().trim() }.getOrDefault("1.1.1.1")
                val dnsIp = if (isValidIpAddress(rawDns)) rawDns else "1.1.1.1"

                val aetherSocksPort = cliSettings.socksPort
                val useHevAether = com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.isHev(this@AshaVpnService)
                val aetherMtu = com.ahoura.asha_scanner_ip.core.guard.MtuConfig.forWarpProtocol(
                    this@AshaVpnService,
                    cliSettings.protocol.uppercase(),
                )
                runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.stop() }
                // Direct TUN-to-SOCKS5 bridging (matching Veloce's TunnelService): HevEngine/ZeptunEngine
                // speak SOCKS5 TCP + UDP ASSOCIATE directly to Aether with zero intermediate proxy hop.
                // Only Legacy BadVPN needs ShardSocksFront for udpgw translation.
                val tunSocksPort = if (useHevAether) {
                    aetherSocksPort
                } else {
                    val frontStarted = com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.start(
                        aetherSocksPort,
                        listOf(dnsIp, "8.8.8.8"),
                        maxUdpPayload = com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.FULL_UDP_PAYLOAD,
                    )
                    if (!frontStarted) {
                        throw IllegalStateException("Failed to start UDP front-end on port ${com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.LISTEN_PORT}")
                    }
                    com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.LISTEN_PORT
                }

                val privateAddr = Tun2SocksManager.selectPrivateAddress()
                val builder = Builder()
                    .setSession("Asha VPN — Aether")
                    .setMtu(aetherMtu)

                builder.addAddress(privateAddr.ipAddress, privateAddr.prefixLength)
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute(privateAddr.subnet, privateAddr.prefixLength)
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                val ipv6Block = runCatching { settings.ipv6Block.first() }.getOrDefault(false)
                if (ipv6Block) {
                    runCatching {
                        builder.addAddress("fd00::1", 64)
                        builder.addRoute("::", 0)
                    }.onFailure { e ->
                        android.util.Log.w("AshaVpnService", "Failed to bind IPv6 blackhole address to TUN: ${e.message}")
                    }
                }

                builder.addDnsServer(
                    if (useHevAether) com.ahoura.asha_scanner_ip.core.guard.HevEngine.MAP_DNS_ADDRESS
                    else privateAddr.router
                )
                com.ahoura.asha_scanner_ip.core.guard.IranBypassHelper.applyTo(builder, this@AshaVpnService)
                SplitTunnelSettings(this@AshaVpnService).applyTo(builder, this@AshaVpnService)

                val pfd = builder.establish() ?: throw IllegalStateException("VPN Builder.establish() returned null")
                customVpnInterface = pfd

                val targetAetherPfd = if (useHevAether) {
                    pfd
                } else {
                    val quicBlock = runCatching { settings.quicBlock.first() }.getOrDefault(false)
                    val webrtcBlock = runCatching { settings.webRtcBlock.first() }.getOrDefault(false)
                    val dnsSinkhole = runCatching { settings.dnsSinkhole.first() }.getOrDefault(false)
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.applyFlags(
                        sinkhole = dnsSinkhole,
                        webRtc = webrtcBlock,
                        quic = quicBlock,
                        ipv6 = ipv6Block,
                    )
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.attach(pfd, aetherMtu)
                }

                val bridged = com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.start(
                    this@AshaVpnService,
                    targetAetherPfd,
                    tunSocksPort,
                    mtu = aetherMtu,
                )
                if (targetAetherPfd !== pfd) runCatching { targetAetherPfd.close() }
                if (!bridged) {
                    val detail = Tun2SocksManager.lastError.ifBlank { "Failed to bridge TUN to SOCKS5 via TunEngine" }
                    throw IllegalStateException(detail)
                }

                if (!isCustomActive) {
                    com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.stopAll()
                    com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.stop()
                    runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.stop() }
                    runCatching { pfd.close() }
                    customVpnInterface = null
                    return@launch
                }
                customConnectedStartMs = System.currentTimeMillis()
                isConnectedAndBridged = true

                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.CONNECTED,
                    progressPercent = 100,
                    detail = "Connection established (secure tunnel active)",
                    outerLabel = protoLabel,
                )

                sendStatus(STATUS_CONNECTED, "Connected ✓")
                VpnManager.updateStats {
                    it.copy(
                        status = VpnStatus.CONNECTED,
                        connectedDurationSeconds = 0L,
                        errorMessage = null,
                        detailMessage = "Connected ✓",
                    )
                }
                startCustomTimer(isAetherEngine = true)
                startAetherPing()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!isCustomActive) return@launch
                val err = e.message ?: "Connection to Aether failed"
                sendStatus(STATUS_FAILED, err)
                VpnManager.updateStats {
                    it.copy(status = VpnStatus.ERROR, errorMessage = err, detailMessage = err)
                }
                com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.update(
                    com.ahoura.asha_scanner_ip.core.guard.ConnectionPhase.FAILED,
                    progressPercent = 0,
                    detail = err,
                    outerLabel = "Error",
                )
                stopCustomVpn()
            }
        }
    }

    private fun startAetherPing() {
        customPingJob?.cancel()
        customPingJob = customScope.launch {
            while (isActive && isCustomActive) {
                if (!isScreenInteractive()) {
                    delay(30_000)
                    continue
                }
                val ep = com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.lastSelectedEndpoint
                val parsed = CoreConfig.splitHostPort(ep)
                val target = parsed?.first ?: "1.1.1.1"
                val port = parsed?.second ?: 443
                val ping = VpnManager.measurePingDirect(target, port, "www.cloudflare.com")
                VpnManager.updateStats {
                    if (it.status == VpnStatus.CONNECTED) {
                        it.copy(pingMs = ping)
                    } else it
                }
                delay(12_000)
            }
        }
    }

    override fun onRevoke() {
        stopCustomVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCustomVpn()
        customConnectJob?.cancel()
        customScope.cancel()
        clearAetherEnv()
        runCatching {
            getSystemService(android.app.NotificationManager::class.java)?.cancel(1)
        }
        super.onDestroy()
    }
}
