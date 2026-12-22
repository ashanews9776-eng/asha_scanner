package com.ahoura.asha_scanner_ip.core.vpn

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.ahoura.asha_scanner_ip.core.net.Tls
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.GuardVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.Socket
import javax.net.ssl.SSLSocket

/**
 * Singleton controller managing VPN state, connection intents, ping measurement,
 * and status synchronization with [GuardVpnService] / [AshaVpnService].
 */
object VpnManager {

    private val _stats = MutableStateFlow(VpnStats())
    val stats: StateFlow<VpnStats> = _stats.asStateFlow()

    private val scope = CoroutineScope(Dispatchers.Default + Job())
    private var durationJob: Job? = null
    private var connectedSinceMs: Long = 0L
    private var receiverRegistered = false
    private var appContext: Context? = null

    const val ACTION_STATUS = "com.ahoura.asha_scanner_ip.core.guard.STATUS"

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent == null) return
            val action = intent.action ?: return
            if (action == ACTION_STATUS) {
                val statusStr = intent.getStringExtra(GuardVpnService.EXTRA_STATUS)
                val detail = intent.getStringExtra(GuardVpnService.EXTRA_DETAIL)
                val progress = intent.getIntExtra(GuardVpnService.EXTRA_PROGRESS, -1)
                val exitIp = intent.getStringExtra(GuardVpnService.EXTRA_EXIT_IP)
                val country = intent.getStringExtra(GuardVpnService.EXTRA_NOTIFICATION_COUNTRY)
                val pingStr = intent.getStringExtra(GuardVpnService.EXTRA_NOTIFICATION_PING)
                val speedTx = intent.getLongExtra(GuardVpnService.EXTRA_TRAFFIC_SPEED_TX, -1L)
                val speedRx = intent.getLongExtra(GuardVpnService.EXTRA_TRAFFIC_SPEED_RX, -1L)

                _stats.update { current ->
                    val next = reduceStatusBroadcast(
                        current = current,
                        statusStr = statusStr,
                        detail = detail,
                        progress = progress,
                        exitIp = exitIp,
                        country = country,
                        pingStr = pingStr,
                        speedTx = speedTx,
                        speedRx = speedRx,
                    )
                    when (statusStr) {
                        GuardVpnService.STATUS_CONNECTED -> {
                            if (connectedSinceMs == 0L) {
                                connectedSinceMs = System.currentTimeMillis()
                                startDurationTicker()
                            }
                        }
                        GuardVpnService.STATUS_DISCONNECTED -> {
                            connectedSinceMs = 0L
                            stopDurationTicker()
                            com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()
                        }
                        GuardVpnService.STATUS_FAILED -> {
                            connectedSinceMs = 0L
                            stopDurationTicker()
                        }
                    }
                    next
                }
                context?.let {
                    com.ahoura.asha_scanner_ip.core.guard.AshaConnectWidget.updateAll(it)
                }
            }
        }
    }

    internal fun reduceStatusBroadcast(
        current: VpnStats,
        statusStr: String?,
        detail: String?,
        progress: Int,
        exitIp: String?,
        country: String?,
        pingStr: String?,
        speedTx: Long,
        speedRx: Long,
    ): VpnStats {
        var newStatus = current.status
        var newError = current.errorMessage
        var newDetail = detail ?: current.detailMessage
        var newProgress = if (progress >= 0) progress else current.progress
        var newExitIp = exitIp ?: current.exitIp
        var newCountry = country ?: current.country
        var newPingMs = pingStr?.filter { it.isDigit() }?.toLongOrNull() ?: current.pingMs
        var tx = if (speedTx >= 0) speedTx else current.uploadBps
        var rx = if (speedRx >= 0) speedRx else current.downloadBps
        var duration = current.connectedDurationSeconds

        if (statusStr != null) {
            when (statusStr) {
                GuardVpnService.STATUS_CONNECTED -> {
                    newStatus = VpnStatus.CONNECTED
                    newError = null
                    newDetail = detail
                    newProgress = -1
                }
                GuardVpnService.STATUS_CONNECTING,
                GuardVpnService.STATUS_STARTING,
                GuardVpnService.STATUS_SCANNING -> {
                    newStatus = VpnStatus.CONNECTING
                    newError = null
                    // Clear stale progress when entering CONNECTING or when the
                    // service explicitly resets progress to -1 (e.g. reconnect).
                    if (progress < 0 && (current.status != VpnStatus.CONNECTING || detail?.contains("Reconnecting", ignoreCase = true) == true)) {
                        newProgress = -1
                    }
                }
                GuardVpnService.STATUS_DISCONNECTED -> {
                    newStatus = VpnStatus.DISCONNECTED
                    newError = null
                    newDetail = detail
                    newProgress = -1
                    newExitIp = null
                    newCountry = null
                    newPingMs = null
                    tx = 0L
                    rx = 0L
                    duration = 0L
                }
                GuardVpnService.STATUS_FAILED -> {
                    newStatus = VpnStatus.ERROR
                    newError = detail ?: "Connection failed"
                    newProgress = -1
                    newExitIp = null
                    newCountry = null
                    newPingMs = null
                    tx = 0L
                    rx = 0L
                    duration = 0L
                }
            }
        }

        return current.copy(
            status = newStatus,
            detailMessage = newDetail,
            progress = newProgress,
            errorMessage = newError,
            exitIp = newExitIp,
            country = newCountry,
            pingMs = newPingMs,
            uploadBps = tx,
            downloadBps = rx,
            connectedDurationSeconds = duration,
        )
    }

    /**
     * Initializes the status receiver for background and tile events.
     */
    fun init(context: Context) {
        appContext = context.applicationContext
        if (receiverRegistered) return
        runCatching {
            val filter = IntentFilter(ACTION_STATUS)
            ContextCompat.registerReceiver(
                context.applicationContext,
                statusReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            receiverRegistered = true
        }.onFailure {
            android.util.Log.e("VpnManager", "Failed to register statusReceiver", it)
        }
    }

    private fun isScreenInteractive(): Boolean = try {
        appContext?.getSystemService(android.os.PowerManager::class.java)?.isInteractive ?: true
    } catch (_: Exception) {
        true
    }

    /**
     * The port a custom/Aether session's own engine listens on, set by
     * [AshaVpnService] for the session's lifetime (it differs from the
     * defaults in SOCKS-proxy mode).
     */
    @Volatile
    var sessionSocksPort: Int? = null

    /**
     * The loopback SOCKS5 port that carries traffic through the CURRENT tunnel,
     * or null when the session has none (WARP in VPN mode: the native core
     * drives the TUN directly and opens no listener).
     *
     * This app is excluded from its own VPN, so anything it fetches "through
     * the tunnel" (exit-IP check, speed test) must go through this port — a
     * direct request reports the carrier link instead. Previously both callers
     * hardcoded 1821, Tor's front port, so they failed for every other
     * transport.
     */
    fun activeSocksPort(context: Context): Int? {
        if (com.ahoura.asha_scanner_ip.core.guard.LanternEngine.isSessionActive) {
            return com.ahoura.asha_scanner_ip.core.guard.LanternEngine.SOCKS_PORT
        }
        if (com.ahoura.asha_scanner_ip.core.guard.TorManager.isTorActive &&
            com.ahoura.asha_scanner_ip.core.guard.TorSocksFront.isRunning
        ) {
            return com.ahoura.asha_scanner_ip.core.guard.TorManager.FRONT_SOCKS_PORT
        }
        if (com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.isRunning) {
            return com.ahoura.asha_scanner_ip.core.guard.ShardSocksFront.LISTEN_PORT
        }
        if (com.ahoura.asha_scanner_ip.core.guard.ShardManager.isRunning) {
            return com.ahoura.asha_scanner_ip.core.guard.ShardManager.listenPort
        }
        sessionSocksPort?.let { port ->
            if (com.ahoura.asha_scanner_ip.core.validator.XrayProcessManager.isRunning ||
                com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.isRunning
            ) return port
        }
        if (com.ahoura.asha_scanner_ip.core.guard.TunnelStatus.isProxyMode) {
            return CoreConfig.sharedSocksPort(context)
        }
        // Hev/BadVPN TunEngine with none of the fronts above is WARP/Aether or Psiphon in VPN mode.
        if (com.ahoura.asha_scanner_ip.core.guard.TunEngineManager.isRunningAny) {
            return CoreConfig.SOCKS_PORT
        }
        return null
    }

    fun updateStats(transform: (VpnStats) -> VpnStats) {
        _stats.update(transform)
        appContext?.let { com.ahoura.asha_scanner_ip.core.guard.AshaConnectWidget.updateAll(it) }
    }

    /**
     * Checks if VPN permission is required. Returns an Intent if permission dialog must be shown,
     * or null if already granted or if running in SOCKS-only proxy mode (unless forced).
     */
    fun prepareVpn(activity: Activity, forceVpn: Boolean = false): Intent? {
        if (!forceVpn && CoreConfig.proxyOnly(activity)) return null
        return VpnService.prepare(activity)
    }

    /**
     * Starts an Asha Guard transport (wireguard, masque, gool, psiphon, tor, shard).
     */
    fun startTransport(context: Context, transport: String, cleanIp: String? = null, chained: Boolean? = null) {
        init(context)
        val intent = Intent(context, AshaVpnService::class.java).apply {
            action = AshaVpnService.ACTION_START
            putExtra(AshaVpnService.EXTRA_TRANSPORT, transport)
            if (!cleanIp.isNullOrBlank()) {
                putExtra(AshaVpnService.EXTRA_CLEAN_IP, cleanIp)
            }
            if (chained != null) {
                putExtra(AshaVpnService.EXTRA_CHAINED, chained)
            }
        }
        val displayTransport = when (transport.lowercase()) {
            "aether24" -> "Aether"
            "pow" -> "Asha PoW"
            "masque" -> "MASQUE"
            "wom" -> "WOM"
            "gool" -> "WARP-on-WARP"
            "wireguard" -> "WireGuard"
            "psiphon" -> "Psiphon"
            "tor" -> "Tor"
            "shard" -> "SHARD"
            "lantern" -> "Lantern"
            else -> transport
        }
        _stats.update {
            it.copy(
                status = VpnStatus.CONNECTING,
                transport = transport,
                activeProfile = null,
                errorMessage = null,
                detailMessage = "Starting $displayTransport…",
                progress = -1,
                exitIp = null,
                country = null,
                pingMs = null,
                uploadBps = 0L,
                downloadBps = 0L,
                connectedDurationSeconds = 0L,
                tunnelMode = CoreConfig.tunnelMode(context),
                localLanIp = CoreConfig.localNetworkAddress(context),
            )
        }
        ContextCompat.startForegroundService(context, intent)
    }

    /**
     * Starts the AshaVpnService with a custom proxy profile (and optional relay profile for 2-hop chaining).
     */
    fun start(context: Context, profile: VpnProfile, relayProfile: VpnProfile? = null) {
        init(context)
        val intent = Intent(context, AshaVpnService::class.java).apply {
            action = AshaVpnService.ACTION_START
            putExtra(AshaVpnService.EXTRA_TRANSPORT, "custom")
            putExtra(AshaVpnService.EXTRA_RAW_CONFIG, profile.raw)
            putExtra(AshaVpnService.EXTRA_CLEAN_IP, profile.cleanIp)
            putExtra(AshaVpnService.EXTRA_PROFILE_NAME, profile.name)
            if (relayProfile != null && relayProfile.id != profile.id) {
                putExtra(AshaVpnService.EXTRA_RELAY_RAW_CONFIG, relayProfile.raw)
                putExtra(AshaVpnService.EXTRA_RELAY_CLEAN_IP, relayProfile.cleanIp)
            }
        }
        _stats.update {
            it.copy(
                status = VpnStatus.CONNECTING,
                transport = "custom",
                activeProfile = profile,
                errorMessage = null,
                detailMessage = "Connecting ${profile.name}...",
                progress = -1,
                exitIp = null,
                country = null,
                pingMs = null,
                uploadBps = 0L,
                downloadBps = 0L,
                connectedDurationSeconds = 0L,
                tunnelMode = CoreConfig.tunnelMode(context),
                localLanIp = CoreConfig.localNetworkAddress(context),
            )
        }
        ContextCompat.startForegroundService(context, intent)
    }

    /**
     * Stops the running VPN service.
     */
    fun stop(context: Context) {
        val intent = Intent(context, AshaVpnService::class.java).apply {
            action = AshaVpnService.ACTION_STOP
        }
        _stats.update { it.copy(status = VpnStatus.DISCONNECTING, detailMessage = "Disconnecting...") }
        val started = runCatching { context.startService(intent) }.isSuccess
        if (!started) {
            runCatching { ContextCompat.startForegroundService(context, intent) }
        }
        runCatching {
            context.getSystemService(android.app.NotificationManager::class.java)?.cancel(1)
        }
        stopDurationTicker()
        com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore.reset()
    }

    private fun startDurationTicker() {
        durationJob?.cancel()
        durationJob = scope.launch {
            while (isActive) {
                delay(1000)
                if (connectedSinceMs > 0L) {
                    // Battery saving: when screen is non-interactive, back off updates to avoid CPU wakeups
                    if (!isScreenInteractive()) {
                        delay(4000)
                    }
                    val sec = (System.currentTimeMillis() - connectedSinceMs) / 1000
                    _stats.update {
                        if (it.status == VpnStatus.CONNECTED) it.copy(connectedDurationSeconds = sec)
                        else it
                    }
                }
            }
        }
    }

    private fun stopDurationTicker() {
        durationJob?.cancel()
        durationJob = null
        connectedSinceMs = 0L
    }

    /**
     * Measures TCP (+ optional TLS) handshake delay in ms for a given profile.
     */
    suspend fun measurePing(profile: VpnProfile): Long? = withContext(Dispatchers.IO) {
        val proto = profile.proxy.protocol
        val target = if (proto == com.ahoura.asha_scanner_ip.core.model.Protocol.AETHER) {
            profile.targetAddress.ifBlank { "162.159.192.1" }
        } else {
            profile.targetAddress
        }
        if (target.isBlank() || target == "custom-json") return@withContext null
        val port = if (profile.proxy.port > 0) profile.proxy.port else 443
        val useTls = when (proto) {
            com.ahoura.asha_scanner_ip.core.model.Protocol.AETHER -> true
            com.ahoura.asha_scanner_ip.core.model.Protocol.WIREGUARD,
            com.ahoura.asha_scanner_ip.core.model.Protocol.STORMDNS,
            com.ahoura.asha_scanner_ip.core.model.Protocol.RAW_JSON -> false
            else -> profile.proxy.security.equals("tls", ignoreCase = true) ||
                profile.proxy.security.equals("reality", ignoreCase = true)
        }
        val sni = when {
            !useTls -> ""
            proto == com.ahoura.asha_scanner_ip.core.model.Protocol.AETHER ->
                profile.proxy.sni.ifBlank { "www.cloudflare.com" }
            else -> profile.proxy.effectiveSni()
        }
        measurePingDirect(target, port, sni)
    }

    /**
     * Probes multiple profiles in parallel (bounded concurrency) and returns a map of
     * `profileId -> latencyMs` (null if unreachable). Used by One-Tap Auto-Select Fastest.
     */
    suspend fun measurePingsParallel(
        profiles: List<VpnProfile>,
        maxConcurrency: Int = 10,
    ): Map<String, Long?> = withContext(Dispatchers.IO) {
        if (profiles.isEmpty()) return@withContext emptyMap()
        val sem = kotlinx.coroutines.sync.Semaphore(maxConcurrency.coerceIn(1, 20))
        val results = java.util.concurrent.ConcurrentHashMap<String, Long>()
        kotlinx.coroutines.coroutineScope {
            profiles.map { p ->
                launch {
                    sem.acquire()
                    try {
                        val ms = measurePing(p)
                        if (ms != null) results[p.id] = ms
                    } finally {
                        sem.release()
                    }
                }
            }.forEach { it.join() }
        }
        profiles.associate { it.id to results[it.id] }
    }

    /**
     * Measures direct TCP/TLS connect latency to an endpoint.
     */
    suspend fun measurePingDirect(target: String, port: Int, sni: String): Long? = withContext(Dispatchers.IO) {
        val start = System.nanoTime()
        var socket: Socket? = null
        var ssl: SSLSocket? = null
        try {
            socket = Tls.dial(target, port, 4000)
            if (sni.isNotBlank()) {
                ssl = Tls.handshake(socket, target, port, sni, emptyList(), insecure = true, 4000)
            }
            val elapsed = (System.nanoTime() - start) / 1_000_000
            elapsed.coerceAtLeast(1)
        } catch (_: Exception) {
            null
        } finally {
            runCatching { ssl?.close() }
            runCatching { socket?.close() }
        }
    }
}
