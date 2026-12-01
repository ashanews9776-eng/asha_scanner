package com.ahoura.asha_scanner_ip.core.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig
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
import com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront
import com.ahoura.asha_scanner_ip.core.guard.SplitTunnelSettings
import com.ahoura.asha_scanner_ip.core.guard.TorManager
import com.ahoura.asha_scanner_ip.core.guard.Tun2SocksManager
import kotlinx.coroutines.CancellationException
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
    }

    private var customVpnInterface: ParcelFileDescriptor? = null
    private val stormDnsManager by lazy { StormDnsProcessManager(applicationContext) }
    private val customScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var customConnectJob: Job? = null
    private var customTimerJob: Job? = null
    private var customPingJob: Job? = null
    private var customConnectedStartMs: Long = 0L
    private var lastCustomArgs: Triple<String, String?, String>? = null

    @Volatile
    private var isCustomActive = false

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
                    val profileName = intent.getStringExtra(EXTRA_PROFILE_NAME) ?: "Proxy"
                    val explicitChained = if (intent.hasExtra(EXTRA_CHAINED)) intent.getBooleanExtra(EXTRA_CHAINED, false) else null

                    if (transport != "custom" && rawConfig.isBlank()) {
                        // Asha Guard transport: wireguard, masque, gool, psiphon, tor, shard
                        stopCustomVpn()
                        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
                        prefs.edit().putString("default_protocol", transport).apply()

                        if (!cleanIp.isNullOrBlank()) {
                            if (CoreConfig.isWarpEndpoint(cleanIp) && !cleanIp.contains("192.0.54.") && !cleanIp.contains("192.0.63.")) {
                                prefs.edit().putString("clean_ip", cleanIp.trim()).apply()
                            }
                        }

                        val isPow = transport == "pow"
                        val armed = if (explicitChained != null) {
                            if (transport == "psiphon" || isPow) prefs.edit().putBoolean("chain_armed", explicitChained).apply()
                            if (transport == "tor") prefs.edit().putBoolean("tor_chain_armed", explicitChained).apply()
                            explicitChained
                        } else {
                            if (isPow) {
                                prefs.edit().putBoolean("chain_armed", true).apply()
                                true
                            } else if (transport == "tor") {
                                TorManager.chainArmed(this)
                            } else {
                                prefs.getBoolean("chain_armed", false)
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

                        val isManual = manualEndpoint.isNotBlank() && CoreConfig.isWarpEndpoint(manualEndpoint)
                        val targetCleanOverride = if (isManual) manualEndpoint else rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it) }
                        val chosenEnrollIp = targetCleanOverride?.let { CoreConfig.formatPeerForProtocol(it, effectiveProto) }
                        val extraPeers = listOfNotNull(
                            rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it) }?.let { CoreConfig.formatPeerForProtocol(it, "masque") }
                        )
                        CoreConfig.ensureCleanH2Peers(this, extraPeers)

                        val enrollHost = if (isManual) {
                            manualEndpoint.removeSurrounding("[", "]").substringBefore(":")
                        } else if (!rawCleanCandidate.isNullOrBlank() && CoreConfig.isWarpEndpoint(rawCleanCandidate)) {
                            rawCleanCandidate.removeSurrounding("[", "]").substringBefore(":")
                        } else {
                            "162.159.192.1"
                        }
                        val enrollAddress = if (enrollHost.contains(":")) "[$enrollHost]:443" else "$enrollHost:443"
                        runCatching { android.system.Os.setenv("AETHER_ENROLL_ADDRESS", enrollAddress, true) }

                        val echEnabled = prefs.getBoolean("ech_enabled", false)
                        if (echEnabled) {
                            runCatching { android.system.Os.setenv("AETHER_ECH", "auto", true) }
                        } else {
                            runCatching { android.system.Os.unsetenv("AETHER_ECH") }
                        }

                        val isOuterWarp = effectiveProto.lowercase() in listOf("masque", "mim", "gool", "warp-in-warp", "wom", "wg-over-masque") || isChained

                        if (isOuterWarp) {
                            runCatching {
                                val masqueTransport = prefs.getString("default_masque_transport", "h3")?.lowercase() ?: "h3"
                                if (masqueTransport == "h2" || isChained || effectiveProto.lowercase() in listOf("wom", "wg-over-masque")) {
                                    android.system.Os.setenv("AETHER_MASQUE_HTTP2", "1", true)
                                } else {
                                    android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                                }
                                val isMci = AshaCarrier.isMci(this)
                                if (isMci) {
                                    android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT")
                                    android.system.Os.unsetenv("AETHER_API_FRAGMENT")
                                } else {
                                    android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT", "1", true)
                                    android.system.Os.setenv("AETHER_API_FRAGMENT", "1", true)
                                }
                                android.system.Os.setenv("AETHER_MASQUE_STARTUP_SECS", "35", true)
                                android.system.Os.setenv("AETHER_MASQUE_VALIDATE_SECS", "15", true)
                                android.system.Os.setenv("AETHER_WG_VALIDATE_SECS", "15", true)
                                android.system.Os.setenv("AETHER_API_CAMO", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_LARGE_WINDOWS", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_SOCKET_TUNING", "1", true)
                                android.system.Os.setenv("AETHER_MASQUE_H2_SPEED_PICK", "1", true)
                                android.system.Os.setenv("AETHER_QUIC_TUNED", "1", true)
                                if (isManual) {
                                    val manualPeer = CoreConfig.formatPeerForProtocol(manualEndpoint, "masque")
                                    if (manualPeer != null) {
                                        android.system.Os.setenv("AETHER_MASQUE_H2_PEER", manualPeer, true)
                                        android.system.Os.setenv("AETHER_PEER", manualPeer, true)
                                    }
                                } else {
                                    android.system.Os.unsetenv("AETHER_PEER")
                                    android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                                    android.system.Os.unsetenv("AETHER_WG_PEER")
                                }
                            }
                        } else if (effectiveProto.lowercase() in listOf("wireguard", "wg")) {
                            runCatching {
                                android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                                android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                                val targetWg = if (isManual) manualEndpoint else rawCleanCandidate?.takeIf { CoreConfig.isWarpEndpoint(it) }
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
                        if (MtuConfig.isCustom(this, MtuConfig.Method.WOW)) {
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

                        // Refresh pinned IPs asynchronously on IO instead of blocking the Main Thread.
                        customScope.launch {
                            runCatching { CoreConfig.refreshPinnedIpsBlocking(this@AshaVpnService, timeoutMs = 800L) }
                        }
                        val tunnelIntent = Intent(this, AshaVpnService::class.java).apply {
                            action = ACTION_CONNECT
                            val config = CoreConfig.json(this@AshaVpnService, effectiveProto, cleanIpOverride = chosenEnrollIp)
                            putExtra(EXTRA_CONFIG, config)
                        }
                        return super.onStartCommand(tunnelIntent, flags, startId)
                    } else {
                        // Custom scanned profile (VLESS/Trojan/StormDNS). The
                        // disconnect must NOT stopSelf the service — a custom
                        // session starts immediately after and would be killed
                        // with it (the "connects then instantly disconnects" bug).
                        val stopTunnelIntent = Intent(this, AshaVpnService::class.java).apply {
                            action = ACTION_DISCONNECT
                            putExtra(EXTRA_KEEP_SERVICE, true)
                        }
                        super.onStartCommand(stopTunnelIntent, flags, startId)
                        startCustomVpn(rawConfig, cleanIp, profileName)
                        return START_NOT_STICKY
                    }
                }
                ACTION_STOP -> {
                    stopCustomVpn()
                    clearAetherEnv()
                    val stopTunnelIntent = Intent(this, AshaVpnService::class.java).apply {
                        action = ACTION_DISCONNECT
                    }
                    super.onStartCommand(stopTunnelIntent, flags, startId)
                    return START_NOT_STICKY
                }
                ACTION_CONNECT -> {
                    stopCustomVpn()
                    return super.onStartCommand(intent, flags, startId)
                }
                ACTION_DISCONNECT -> {
                    stopCustomVpn()
                    clearAetherEnv()
                    return super.onStartCommand(intent, flags, startId)
                }
                ACTION_PAUSE -> {
                    if (isCustomActive || customConnectJob?.isActive == true) {
                        stopCustomVpn()
                        return START_NOT_STICKY
                    }
                    return super.onStartCommand(intent, flags, startId)
                }
                ACTION_RECONNECT -> {
                    val savedCustom = lastCustomArgs
                    if (isCustomActive || customConnectJob?.isActive == true) {
                        stopCustomVpn()
                        if (savedCustom != null) {
                            startCustomVpn(savedCustom.first, savedCustom.second, savedCustom.third)
                            return START_NOT_STICKY
                        }
                    }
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

    private fun startCustomVpn(rawConfig: String, cleanIp: String?, profileName: String) {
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

        lastCustomArgs = Triple(rawConfig, cleanIp, profileName)
        customConnectJob?.cancel()
        customConnectJob = customScope.launch {
            try {
                val store = SettingsStore(applicationContext)
                // If StormDNS or CottenDNS, start the native DNS tunnel client
                if (proxy.protocol == Protocol.STORMDNS) {
                    val isCotten = proxy.isCottenDns()
                    val engine = proxy.dnsEngine()
                    val engineName = if (isCotten) "CottenDNS" else "StormDNS"

                    val customText = runCatching { store.customDnsResolvers.first() }.getOrDefault("")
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
                        store.stormPresetId.first()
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

                val bypassIran = runCatching { store.vpnBypassIr.first() }.getOrDefault(true)
                val dnsIp = runCatching {
                    store.vpnDnsIp.first().trim()
                }.getOrDefault("1.1.1.1").let { raw ->
                    if (raw.matches(Regex("[0-9.]+")) || raw.matches(Regex("[0-9a-fA-F:]+"))) raw else "1.1.1.1"
                }
                val antiDpi = runCatching {
                    val enabled = store.antiDpiEnabled.first()
                    if (enabled) {
                        AntiDpiConfig(
                            enabled = true,
                            finalmask = store.antiDpiFinalmask.first(),
                            fingerprint = store.antiDpiFingerprint.first(),
                            alpn = store.antiDpiAlpn.first(),
                            cipherSuites = store.antiDpiCipherSuites.first(),
                        )
                    } else null
                }.getOrNull()

                val dnsList = listOf(dnsIp, "8.8.8.8").distinct()
                val socksPort = XrayProcessManager.DEFAULT_SOCKS_PORT
                val httpPort = XrayProcessManager.DEFAULT_HTTP_PORT
                val configJson = XrayConfigBuilder.buildClientVpnJson(
                    proxy = proxy,
                    candidateIp = cleanIp,
                    socksPort = socksPort,
                    httpPort = httpPort,
                    bypassIran = bypassIran,
                    dnsServers = dnsList,
                    includeTun = false,
                    antiDpi = antiDpi,
                )

                val started = XrayProcessManager.start(applicationContext, configJson, socksPort)
                if (!started) {
                    throw IllegalStateException("Failed to start Xray core: ${XrayProcessManager.lastError}")
                }

                // Front Xray's SOCKS5 inbound with ShardSocksFront so badvpn tun2socks
                // udpgw (127.0.0.1:7300) translates transparent DNS and UDP datagrams
                // into proper SOCKS5 UDP ASSOCIATE flows instead of dialing loopback.
                val frontStarted = ShardSocksFront.start(socksPort = socksPort, dnsUpstreams = dnsList)
                val effectiveSocksPort = if (frontStarted) ShardSocksFront.LISTEN_PORT else socksPort

                // Establish TUN interface
                val builder = Builder()
                    .setSession("Asha VPN - $profileName")
                    .setMtu(1500)

                val privateAddr = Tun2SocksManager.selectPrivateAddress()
                builder.addAddress(privateAddr.ipAddress, privateAddr.prefixLength)
                if (frontStarted) {
                    builder.addDnsServer(privateAddr.router)
                } else {
                    builder.addDnsServer(dnsIp)
                    builder.addDnsServer("8.8.8.8")
                }
                builder.addRoute("0.0.0.0", 0)
                builder.setBlocking(false)
                SplitTunnelSettings(this@AshaVpnService).applyTo(builder, this@AshaVpnService)

                val pfd = builder.establish() ?: throw IllegalStateException("VPN Builder.establish() returned null")
                customVpnInterface = pfd

                val prefs = getSharedPreferences("settings", Context.MODE_PRIVATE)
                val quicBlock = prefs.getBoolean("guard_quic_block", true)
                val webRtcBlock = prefs.getBoolean("guard_webrtc_block", true)
                val ipv6Block = prefs.getBoolean("guard_ipv6_block", true)
                val dnsSinkhole = prefs.getBoolean("guard_dns_sinkhole", true)
                com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.applyFlags(
                    sinkhole = dnsSinkhole,
                    webRtc = webRtcBlock,
                    quic = quicBlock,
                    ipv6 = ipv6Block,
                )
                val filteredPfd = com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.attach(pfd, 1500)

                // Bridge TUN to SOCKS5 via badvpn tun2socks
                val bridged = Tun2SocksManager.start(filteredPfd, effectiveSocksPort)
                if (!bridged) {
                    throw IllegalStateException("Failed to bridge TUN to SOCKS5 via tun2socks")
                }

                isCustomActive = true
                customConnectedStartMs = System.currentTimeMillis()
                sendStatus(STATUS_CONNECTED, profileName)
                VpnManager.updateStats {
                    it.copy(
                        status = VpnStatus.CONNECTED,
                        connectedDurationSeconds = 0L,
                        errorMessage = null,
                    )
                }

                startCustomTimer()
                startCustomPing(proxy, cleanIp)

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val err = e.message ?: "Connection failed"
                sendStatus(STATUS_FAILED, err)
                VpnManager.updateStats {
                    it.copy(status = VpnStatus.ERROR, errorMessage = err)
                }
                stopCustomVpn()
            }
        }
    }

    private fun startCustomTimer() {
        customTimerJob?.cancel()
        customTimerJob = customScope.launch {
            while (isActive && isCustomActive) {
                delay(1000)
                if (!XrayProcessManager.isRunning || !Tun2SocksManager.isRunning) {
                    val err = XrayProcessManager.lastError.ifBlank { "VPN engine process exited unexpectedly" }
                    sendStatus(STATUS_FAILED, err)
                    VpnManager.updateStats {
                        it.copy(status = VpnStatus.ERROR, errorMessage = err)
                    }
                    stopCustomVpn()
                    break
                }
                val duration = (System.currentTimeMillis() - customConnectedStartMs) / 1000
                VpnManager.updateStats {
                    if (it.status == VpnStatus.CONNECTED) {
                        it.copy(connectedDurationSeconds = duration)
                    } else it
                }
            }
        }
    }

    private fun startCustomPing(proxy: ProxyConfig, cleanIp: String?) {
        customPingJob?.cancel()
        customPingJob = customScope.launch {
            val target = cleanIp?.ifBlank { null } ?: proxy.address
            val port = proxy.port
            val sni = proxy.effectiveSni()
            while (isActive && isCustomActive) {
                val ping = VpnManager.measurePingDirect(target, port, sni)
                VpnManager.updateStats {
                    if (it.status == VpnStatus.CONNECTED) {
                        it.copy(pingMs = ping)
                    } else it
                }
                delay(5000)
            }
        }
    }

    private fun stopCustomVpn() {
        val wasRunningCustom = isCustomActive || customConnectJob?.isActive == true
        isCustomActive = false
        customConnectJob?.cancel()
        customConnectJob = null
        customTimerJob?.cancel()
        customPingJob?.cancel()
        customTimerJob = null
        customPingJob = null

        com.ahoura.asha_scanner_ip.core.guard.TunPacketFilter.stop()
        Tun2SocksManager.stop()
        ShardSocksFront.stop()
        XrayProcessManager.stop()
        runCatching { stormDnsManager.stop() }

        runCatching { customVpnInterface?.close() }
        customVpnInterface = null

        // Only a session this service was ACTUALLY running may report
        // DISCONNECTED. On a guard-transport connect this runs BEFORE the new
        // session starts — VpnManager.startTransport has just written
        // CONNECTING, and broadcasting DISCONNECTED here announced a teardown
        // of a tunnel that never existed, racing the new session's own status.
        if (!wasRunningCustom) return

        var notifyDisconnected = false
        VpnManager.updateStats {
            // Preserve a failure reason: the catch paths set ERROR before calling
            // here, and overwriting it with DISCONNECTED hid why custom connect
            // died. Only a clean teardown reports DISCONNECTED.
            if (it.status != VpnStatus.ERROR) {
                notifyDisconnected = true
                it.copy(status = VpnStatus.DISCONNECTED, connectedDurationSeconds = 0L)
            } else {
                notifyDisconnected = false
                it.copy(connectedDurationSeconds = 0L)
            }
        }
        if (notifyDisconnected) {
            sendStatus(STATUS_DISCONNECTED)
        }
    }

    private fun clearAetherEnv() {
        val keys = listOf(
            "AETHER_ENROLL_ADDRESS",
            "AETHER_ECH",
            "AETHER_MASQUE_HTTP2",
            "AETHER_MASQUE_H2_FRAGMENT",
            "AETHER_API_FRAGMENT",
            "AETHER_SOCKS_PROXY",
            "AETHER_UPSTREAM",
            "AETHER_WIW_OUTER_PEER",
            "AETHER_WIW_INNER_PEER",
            "AETHER_PEER",
            "AETHER_MASQUE_H2_PEER",
            "AETHER_WG_PEER",
            "AETHER_MASQUE_MTU",
            "AETHER_WG_MTU",
            "AETHER_WOM_MTU",
            "AETHER_MASQUE_STARTUP_SECS",
            "AETHER_MASQUE_VALIDATE_SECS",
            "AETHER_WG_VALIDATE_SECS",
            "AETHER_API_CAMO",
            "AETHER_MASQUE_H2_LARGE_WINDOWS",
            "AETHER_MASQUE_H2_SOCKET_TUNING",
            "AETHER_MASQUE_H2_SPEED_PICK",
            "AETHER_QUIC_TUNED",
        )
        for (k in keys) {
            runCatching { android.system.Os.unsetenv(k) }
        }
    }

    override fun onDestroy() {
        stopCustomVpn()
        customScope.cancel()
        clearAetherEnv()
        super.onDestroy()
    }
}
