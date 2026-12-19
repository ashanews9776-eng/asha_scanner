package com.ahoura.asha_scanner_ip.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.ahoura.asha_scanner_ip.core.engine.ScanEngine
import com.ahoura.asha_scanner_ip.core.engine.SortKey
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.model.ScanConfig
import com.ahoura.asha_scanner_ip.core.model.ScanPhase
import com.ahoura.asha_scanner_ip.core.model.ScanProgress
import com.ahoura.asha_scanner_ip.core.net.SubServer
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.data.SettingsStore
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.core.dns.DnsProbe
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.SecureStore
import com.ahoura.asha_scanner_ip.core.guard.TlsFragmentMode
import com.ahoura.asha_scanner_ip.core.guard.TlsOptions
import com.msnguard.vpn.NativeCore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class UpdateInfo(
    val version: String,
    val url: String,
    val downloadUrl: String? = null,
    val changelog: String? = null,
)

data class UiState(
    val configText: String = "",
    val parsedProxy: ProxyConfig? = null,
    val parseError: Boolean = false,
    val scanConfig: ScanConfig = ScanConfig(),
    val progress: ScanProgress = ScanProgress(),
    val isScanning: Boolean = false,
    val sortKey: SortKey = SortKey.SPEED,
    val customRangesText: String = "",
    val testIpsText: String = "",
    val fallbackDomainsText: String = "",
    val updateInfo: UpdateInfo? = null,
    val subUrl: String? = null,
    val ispInfo: String = "Detecting ISP...",
    val targetPreview: com.ahoura.asha_scanner_ip.core.ipsrc.TargetPreview? = null,
    val resumeSnapshot: com.ahoura.asha_scanner_ip.core.engine.ScanSnapshot? = null,
    val isResolvingTargets: Boolean = false,
)

class ScanViewModel(app: Application) : AndroidViewModel(app) {

    private val engine = ScanEngine()
    private val settings = SettingsStore(app)
    private val subServer = SubServer()
    val configStore = com.ahoura.asha_scanner_ip.core.config.ConfigStore(app)
    val routingStore = com.ahoura.asha_scanner_ip.data.RoutingStore(app)

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    val language: StateFlow<Lang> = settings.language
        .stateIn(viewModelScope, SharingStarted.Eagerly, Lang.EN)

    val fontScale: StateFlow<com.ahoura.asha_scanner_ip.core.model.FontScaleOption> = settings.fontScale
        .stateIn(viewModelScope, SharingStarted.Eagerly, com.ahoura.asha_scanner_ip.core.model.FontScaleOption.NORMAL)

    val appTheme: StateFlow<com.ahoura.asha_scanner_ip.core.model.AppTheme> = settings.appTheme
        .stateIn(viewModelScope, SharingStarted.Eagerly, com.ahoura.asha_scanner_ip.core.model.AppTheme.CYBER_NEON)

    val vpnStats: StateFlow<com.ahoura.asha_scanner_ip.core.vpn.VpnStats> = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.stats
    val savedProfiles: StateFlow<List<com.ahoura.asha_scanner_ip.core.vpn.VpnProfile>> = configStore.profiles
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())
    val activeProfile: StateFlow<com.ahoura.asha_scanner_ip.core.vpn.VpnProfile?> = configStore.activeProfile
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)
    val subscriptions: StateFlow<List<com.ahoura.asha_scanner_ip.core.vpn.Subscription>> = configStore.subscriptions
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())
    val routingConfig: StateFlow<com.ahoura.asha_scanner_ip.core.model.RoutingConfig> = routingStore.routingConfig
        .stateIn(viewModelScope, SharingStarted.Eagerly, com.ahoura.asha_scanner_ip.core.model.RoutingConfig())

    private val _isRefreshingSubs = MutableStateFlow(false)
    val isRefreshingSubs: StateFlow<Boolean> = _isRefreshingSubs.asStateFlow()

    private val _subStatusMessage = MutableStateFlow<String?>(null)
    val subStatusMessage: StateFlow<String?> = _subStatusMessage.asStateFlow()

    private val _isTestingAllProfiles = MutableStateFlow(false)
    val isTestingAllProfiles: StateFlow<Boolean> = _isTestingAllProfiles.asStateFlow()

    private val _autoSelectMessage = MutableStateFlow<String?>(null)
    val autoSelectMessage: StateFlow<String?> = _autoSelectMessage.asStateFlow()

    private val _torManualBridges = MutableStateFlow(
        com.ahoura.asha_scanner_ip.core.guard.TorManualBridges.raw(app)
    )
    val torManualBridges: StateFlow<String> = _torManualBridges.asStateFlow()

    private val _torManualBridgeError = MutableStateFlow<String?>(null)
    val torManualBridgeError: StateFlow<String?> = _torManualBridgeError.asStateFlow()

    private val _warpKeysStatus = MutableStateFlow<List<com.ahoura.asha_scanner_ip.core.aether.AetherKeyInfo>>(emptyList())
    val warpKeysStatus: StateFlow<List<com.ahoura.asha_scanner_ip.core.aether.AetherKeyInfo>> = _warpKeysStatus.asStateFlow()

    private val _isRenewingWarpKeys = MutableStateFlow(false)
    val isRenewingWarpKeys: StateFlow<Boolean> = _isRenewingWarpKeys.asStateFlow()

    private val _warpKeyRenewalMessage = MutableStateFlow("")
    val warpKeyRenewalMessage: StateFlow<String> = _warpKeyRenewalMessage.asStateFlow()

    val vpnBypassIr: StateFlow<Boolean> = settings.vpnBypassIr
        .stateIn(viewModelScope, SharingStarted.Eagerly, true)

    val vpnDnsIp: StateFlow<String> = settings.vpnDnsIp
        .stateIn(viewModelScope, SharingStarted.Eagerly, "1.1.1.1")

    // ── SNI Spoofing & CDN IP Camouflage (Ported and enhanced from Soldier-Client) ──
    // Backed by immediate MutableStateFlows hydrated from DataStore so typing
    // in text fields never experiences cursor jumps or dropped keystrokes.
    private val _sniSpoofEnabled = MutableStateFlow(false)
    val sniSpoofEnabled: StateFlow<Boolean> = _sniSpoofEnabled.asStateFlow()

    private val _sniSpoofDomain = MutableStateFlow("speed.cloudflare.com")
    val sniSpoofDomain: StateFlow<String> = _sniSpoofDomain.asStateFlow()

    private val _sniSpoofOverrideIp = MutableStateFlow("")
    val sniSpoofOverrideIp: StateFlow<String> = _sniSpoofOverrideIp.asStateFlow()

    private val _domainResolveResult = MutableStateFlow<com.ahoura.asha_scanner_ip.core.net.DomainResolveResult?>(null)
    val domainResolveResult: StateFlow<com.ahoura.asha_scanner_ip.core.net.DomainResolveResult?> = _domainResolveResult.asStateFlow()

    private val _isResolvingDomain = MutableStateFlow(false)
    val isResolvingDomain: StateFlow<Boolean> = _isResolvingDomain.asStateFlow()

    // ---- Asha Guard Transports & Settings State ----

    private val guardPrefs: android.content.SharedPreferences =
        app.getSharedPreferences("settings", android.content.Context.MODE_PRIVATE)

    private fun getPrefString(key: String, def: String = ""): String =
        runCatching { guardPrefs.getString(key, def) ?: def }.getOrDefault(def)

    private fun getPrefBool(key: String, def: Boolean = false): Boolean =
        runCatching { guardPrefs.getBoolean(key, def) }.getOrDefault(def)

    private fun getPrefInt(key: String, def: Int = 0): Int =
        runCatching { guardPrefs.getInt(key, def) }.getOrDefault(def)

    val selectedTransport = MutableStateFlow(
        getPrefString("default_protocol", "pow")
    )
    val tunnelMode = MutableStateFlow(
        getPrefString("tunnel_mode", "vpn")
    )
    val lanSharing = MutableStateFlow(
        getPrefBool("psiphon_lan_sharing", false)
    )
    val psiphonRegion = MutableStateFlow(
        getPrefString("psiphon_egress_region", "auto")
    )
    val psiphonChained = MutableStateFlow(
        getPrefBool("chain_armed", false)
    )
    val torMode = MutableStateFlow(
        getPrefString("tor_mode", "auto")
    )
    val torRegion = MutableStateFlow(
        getPrefString("tor_exit_region", "auto")
    )
    val torChained = MutableStateFlow(
        getPrefBool("tor_chain_armed", com.ahoura.asha_scanner_ip.core.guard.TorManager.CHAIN_ARMED_DEFAULT)
    )
    val chainOuterMode = MutableStateFlow(
        getPrefString("chain_outer_mode", "auto")
    )
    val chainOuterModeTor = MutableStateFlow(
        getPrefString("chain_outer_mode_tor", "auto")
    )
    val killSwitch = MutableStateFlow(
        getPrefBool("kill_switch", false)
    )
    val proxyPort = MutableStateFlow(
        getPrefInt("proxy_listen_port", 10808)
    )
    val masqueTransport = MutableStateFlow(
        getPrefString("default_masque_transport", "h2")
    )
    val masqueSni = MutableStateFlow(
        CoreConfig.masqueSni(getApplication())
    )
    val tunEngine = MutableStateFlow(
        com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.get(getApplication())
    )
    val iranBypass = MutableStateFlow(
        CoreConfig.iranBypassEnabled(getApplication())
    )
    val mtuAutoScan = MutableStateFlow(
        com.ahoura.asha_scanner_ip.core.guard.MtuAutoScan.enabled(getApplication())
    )
    val psiphonMode = MutableStateFlow(
        CoreConfig.psiphonConnectionMode(getApplication())
    )
    val psiphonCdnIps = MutableStateFlow(
        CoreConfig.cdnEdgeIps(getApplication())
    )
    val psiphonCdnSni = MutableStateFlow(
        CoreConfig.cdnSniHostnames(getApplication())
    )
    val lanternPool = MutableStateFlow(
        CoreConfig.lanternPool(getApplication())
    )
    val lanternDnsRegion = MutableStateFlow(
        CoreConfig.lanternDnsRegion(getApplication())
    )
    val shardDelayTesting = MutableStateFlow(false)
    val shardDelayProgress = MutableStateFlow<Pair<Int, Int>?>(null)
    val shardDelaySummary = MutableStateFlow<Triple<Int, Int, Long>?>(null) // alive, total, fastestMs
    val guardQuicBlock = MutableStateFlow(
        getPrefBool("guard_quic_block", false)
    )
    val guardWebRtcBlock = MutableStateFlow(
        getPrefBool("guard_webrtc_block", false)
    )
    val guardIpv6Block = MutableStateFlow(
        getPrefBool("guard_ipv6_block", false)
    )
    val guardDnsSinkhole = MutableStateFlow(
        getPrefBool("guard_dns_sinkhole", false)
    )

    fun setGuardQuicBlock(value: Boolean) {
        guardQuicBlock.value = value
        guardPrefs.edit().putBoolean("guard_quic_block", value).apply()
        viewModelScope.launch { settings.setQuicBlock(value) }
    }

    fun setGuardWebRtcBlock(value: Boolean) {
        guardWebRtcBlock.value = value
        guardPrefs.edit().putBoolean("guard_webrtc_block", value).apply()
        viewModelScope.launch { settings.setWebRtcBlock(value) }
    }

    fun setGuardIpv6Block(value: Boolean) {
        guardIpv6Block.value = value
        guardPrefs.edit().putBoolean("guard_ipv6_block", value).apply()
        viewModelScope.launch { settings.setIpv6Block(value) }
    }

    fun setGuardDnsSinkhole(value: Boolean) {
        guardDnsSinkhole.value = value
        guardPrefs.edit().putBoolean("guard_dns_sinkhole", value).apply()
        viewModelScope.launch { settings.setDnsSinkhole(value) }
    }

    fun setSelectedTransport(proto: String) {
        selectedTransport.value = proto
        guardPrefs.edit().putString("default_protocol", proto).apply()
    }

    fun setTunnelMode(mode: String) {
        tunnelMode.value = mode
        guardPrefs.edit().putString("tunnel_mode", mode).apply()
    }

    fun setLanSharing(enabled: Boolean) {
        lanSharing.value = enabled
        guardPrefs.edit().putBoolean("psiphon_lan_sharing", enabled).apply()
    }

    fun setPsiphonRegion(region: String) {
        psiphonRegion.value = region
        guardPrefs.edit().putString("psiphon_egress_region", region).apply()
    }

    fun setPsiphonChained(chained: Boolean) {
        psiphonChained.value = chained
        guardPrefs.edit().putBoolean("chain_armed", chained).apply()
    }

    fun setTorMode(mode: String) {
        torMode.value = mode
        guardPrefs.edit().putString("tor_mode", mode).apply()
    }

    fun setTorRegion(region: String) {
        torRegion.value = region
        guardPrefs.edit().putString("tor_exit_region", region).apply()
    }

    fun setTorChained(chained: Boolean) {
        torChained.value = chained
        guardPrefs.edit().putBoolean("tor_chain_armed", chained).apply()
    }

    fun setChainOuterMode(mode: String) {
        chainOuterMode.value = mode
        guardPrefs.edit().putString("chain_outer_mode", mode).apply()
    }

    fun setChainOuterModeTor(mode: String) {
        chainOuterModeTor.value = mode
        guardPrefs.edit().putString("chain_outer_mode_tor", mode).apply()
    }

    fun setKillSwitch(enabled: Boolean) {
        killSwitch.value = enabled
        guardPrefs.edit().putBoolean("kill_switch", enabled).apply()
    }

    fun setProxyPort(port: Int) {
        proxyPort.value = port
        guardPrefs.edit().putInt("proxy_listen_port", port).apply()
    }

    fun setMasqueTransport(t: String) {
        masqueTransport.value = t
        guardPrefs.edit().putString("default_masque_transport", t).apply()
    }

    fun setMasqueSni(raw: String): Boolean {
        val ok = CoreConfig.setMasqueSni(getApplication(), raw)
        if (ok) {
            masqueSni.value = CoreConfig.masqueSni(getApplication())
        }
        return ok
    }

    fun setTunEngine(engine: String) {
        com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.set(getApplication(), engine)
        tunEngine.value = com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.get(getApplication())
    }

    fun setIranBypass(enabled: Boolean) {
        CoreConfig.setIranBypassEnabled(getApplication(), enabled)
        iranBypass.value = enabled
    }

    fun setMtuAutoScan(enabled: Boolean) {
        com.ahoura.asha_scanner_ip.core.guard.MtuAutoScan.setEnabled(getApplication(), enabled)
        mtuAutoScan.value = enabled
    }

    fun setPsiphonMode(mode: String) {
        CoreConfig.setPsiphonConnectionMode(getApplication(), mode)
        psiphonMode.value = CoreConfig.psiphonConnectionMode(getApplication())
    }

    fun setPsiphonCdnIps(raw: String) {
        CoreConfig.setCdnEdgeIps(getApplication(), raw)
        psiphonCdnIps.value = CoreConfig.cdnEdgeIps(getApplication())
    }

    fun setPsiphonCdnSni(raw: String) {
        CoreConfig.setCdnSniHostnames(getApplication(), raw)
        psiphonCdnSni.value = CoreConfig.cdnSniHostnames(getApplication())
    }

    fun setLanternPool(pool: String) {
        CoreConfig.setLanternPool(getApplication(), pool)
        lanternPool.value = CoreConfig.lanternPool(getApplication())
    }

    fun setLanternDnsRegion(region: String) {
        CoreConfig.setLanternDnsRegion(getApplication(), region)
        lanternDnsRegion.value = CoreConfig.lanternDnsRegion(getApplication())
    }

    private var shardDelayJob: kotlinx.coroutines.Job? = null

    fun testShardRealDelay() {
        if (shardDelayTesting.value) {
            shardDelayJob?.cancel()
            shardDelayTesting.value = false
            return
        }
        shardDelayJob = viewModelScope.launch(Dispatchers.IO) {
            shardDelayTesting.value = true
            shardDelaySummary.value = null
            try {
                val app = getApplication<Application>()
                val pool = com.ahoura.asha_scanner_ip.core.guard.ShardSubscription.nodes(app).take(24)
                if (pool.isEmpty()) {
                    shardDelaySummary.value = Triple(0, 0, -1L)
                    return@launch
                }
                shardDelayProgress.value = 0 to pool.size
                val results = com.ahoura.asha_scanner_ip.core.guard.ShardRealDelayTester.measureAll(
                    context = app,
                    nodes = pool,
                    cancelFlag = { !shardDelayTesting.value },
                    onProgress = { done, total -> shardDelayProgress.value = done to total },
                )
                val alive = results.filter { it.delayMs > 0 }
                val fastest = alive.minOfOrNull { it.delayMs } ?: -1L
                shardDelaySummary.value = Triple(alive.size, pool.size, fastest)
            } finally {
                shardDelayTesting.value = false
                shardDelayProgress.value = null
            }
        }
    }

    val tlsOptions = MutableStateFlow(
        CoreConfig.getTlsOptions(getApplication())
    )

    fun setTlsOptions(options: TlsOptions) {
        tlsOptions.value = options
        CoreConfig.setTlsOptions(getApplication(), options)
    }

    fun setTlsFragmentMode(mode: TlsFragmentMode) {
        setTlsOptions(tlsOptions.value.copy(fragmentMode = mode))
    }

    fun setTlsFragmentSize(size: String) {
        setTlsOptions(tlsOptions.value.copy(fragmentSize = size))
    }

    fun setTlsFragmentDelay(delay: String) {
        setTlsOptions(tlsOptions.value.copy(fragmentDelay = delay))
    }

    fun setTlsSplitSni(split: Boolean) {
        setTlsOptions(tlsOptions.value.copy(splitSni = split))
    }

    fun setTlsCustomEch(custom: Boolean) {
        setTlsOptions(tlsOptions.value.copy(customEch = custom))
    }

    fun setTlsEchConfigList(list: String) {
        setTlsOptions(tlsOptions.value.copy(echConfigList = list))
    }

    val upstreamProxy = MutableStateFlow(
        getPrefString("upstream_proxy", "")
    )
    val wiwOuter = MutableStateFlow(
        getPrefString("wiw_outer", "")
    )
    val wiwInner = MutableStateFlow(
        getPrefString("wiw_inner", "")
    )
    val manualEndpoint = MutableStateFlow(
        getPrefString("manual_endpoint", "")
    )

    // Cloudflare Zero Trust states (loaded asynchronously off main thread)
    val zeroTrustTeam = MutableStateFlow("")
    val zeroTrustEmail = MutableStateFlow("")
    val zeroTrustToken = MutableStateFlow("")
    val zeroTrustClientId = MutableStateFlow("")
    val zeroTrustClientSecret = MutableStateFlow("")
    val zeroTrustGateway = MutableStateFlow(
        getPrefBool("zero_trust_gateway", false)
    )
    val zeroTrustOtpSent = MutableStateFlow(false)
    val zeroTrustBusy = MutableStateFlow(false)
    val zeroTrustMessage = MutableStateFlow<String?>(null)

    fun setUpstreamProxy(value: String) {
        upstreamProxy.value = value.trim()
        guardPrefs.edit().putString("upstream_proxy", value.trim()).apply()
    }

    fun setWiwEndpoints(outer: String, inner: String) {
        wiwOuter.value = outer.trim()
        wiwInner.value = inner.trim()
        guardPrefs.edit()
            .putString("wiw_outer", outer.trim())
            .putString("wiw_inner", inner.trim())
            .apply()
    }

    fun setWiwOuter(outer: String) {
        wiwOuter.value = outer.trim()
        guardPrefs.edit().putString("wiw_outer", outer.trim()).apply()
    }

    fun setWiwInner(inner: String) {
        wiwInner.value = inner.trim()
        guardPrefs.edit().putString("wiw_inner", inner.trim()).apply()
    }

    fun setManualEndpoint(endpoint: String) {
        manualEndpoint.value = endpoint.trim()
        guardPrefs.edit().putString("manual_endpoint", endpoint.trim()).apply()
    }

    fun requestZeroTrustCode(team: String, email: String) {
        viewModelScope.launch(Dispatchers.IO) {
            zeroTrustBusy.value = true
            zeroTrustMessage.value = null
            try {
                NativeCore.requestEmailCode(team.trim(), email.trim())
                SecureStore.putSecret(getApplication(), "zero_trust_team", team.trim())
                SecureStore.putSecret(getApplication(), "zero_trust_email", email.trim())
                zeroTrustTeam.value = team.trim()
                zeroTrustEmail.value = email.trim()
                zeroTrustOtpSent.value = true
                zeroTrustMessage.value = "Code sent to ${email.trim()}"
            } catch (e: Exception) {
                zeroTrustMessage.value = "Error: ${e.message ?: "Failed to send code"}"
            } finally {
                zeroTrustBusy.value = false
            }
        }
    }

    fun confirmZeroTrustCode(code: String) {
        viewModelScope.launch(Dispatchers.IO) {
            zeroTrustBusy.value = true
            zeroTrustMessage.value = null
            try {
                val token = NativeCore.confirmEmailCode(code.trim())
                SecureStore.putSecret(getApplication(), "zero_trust_token", token)
                zeroTrustToken.value = token
                zeroTrustOtpSent.value = false
                zeroTrustMessage.value = "Zero Trust enrollment successful!"
            } catch (e: Exception) {
                zeroTrustMessage.value = "Verification failed: ${e.message ?: "Invalid code"}"
            } finally {
                zeroTrustBusy.value = false
            }
        }
    }

    fun setZeroTrustServiceToken(team: String, clientId: String, clientSecret: String) {
        viewModelScope.launch(Dispatchers.IO) {
            SecureStore.putSecret(getApplication(), "zero_trust_team", team.trim())
            SecureStore.putSecret(getApplication(), "zero_trust_client_id", clientId.trim())
            SecureStore.putSecret(getApplication(), "zero_trust_client_secret", clientSecret.trim())
            zeroTrustTeam.value = team.trim()
            zeroTrustClientId.value = clientId.trim()
            zeroTrustClientSecret.value = clientSecret.trim()
            zeroTrustMessage.value = "Service token saved!"
        }
    }

    fun setZeroTrustGateway(enabled: Boolean) {
        zeroTrustGateway.value = enabled
        guardPrefs.edit().putBoolean("zero_trust_gateway", enabled).apply()
    }

    fun clearZeroTrust() {
        viewModelScope.launch(Dispatchers.IO) {
            SecureStore.removeSecret(getApplication(), "zero_trust_team")
            SecureStore.removeSecret(getApplication(), "zero_trust_email")
            SecureStore.removeSecret(getApplication(), "zero_trust_token")
            SecureStore.removeSecret(getApplication(), "zero_trust_client_id")
            SecureStore.removeSecret(getApplication(), "zero_trust_client_secret")
            guardPrefs.edit().remove("zero_trust_gateway").apply()
            zeroTrustTeam.value = ""
            zeroTrustEmail.value = ""
            zeroTrustToken.value = ""
            zeroTrustClientId.value = ""
            zeroTrustClientSecret.value = ""
            zeroTrustGateway.value = false
            zeroTrustOtpSent.value = false
            zeroTrustMessage.value = "Zero Trust credentials cleared"
        }
    }

    fun connectWithScannedIpAsWarp(
        context: android.content.Context,
        cleanIp: String,
        port: Int = 443,
        transport: String = "wireguard"
    ) {
        // Only WARP gateway addresses mean anything to the WARP cores; storing a
        // CDN edge as the manual endpoint was a silent no-op that also lingered
        // in settings. The UI only offers this for WARP addresses.
        if (!com.ahoura.asha_scanner_ip.core.guard.CoreConfig.isWarpEndpoint(cleanIp, transport)) return
        viewModelScope.launch {
            val formatted = com.ahoura.asha_scanner_ip.core.guard.CoreConfig.formatPeerForProtocol(cleanIp, transport)
                ?: if (cleanIp.contains(":")) cleanIp else "$cleanIp:$port"
            setManualEndpoint(formatted)
            context.getSharedPreferences("settings", android.content.Context.MODE_PRIVATE)
                .edit().putString("clean_ip", cleanIp.trim()).apply()
            com.ahoura.asha_scanner_ip.core.guard.CoreConfig.ensureCleanH2Peers(context, listOf(formatted))
            setSelectedTransport(transport)
            startVpnTransport(context, transport)
        }
    }

    // ---- DNS Tuner state (WhiteDNS-inspired architecture) ----

    enum class DnsScanStatus {
        IDLE,
        RUNNING,
        PAUSED,
        COMPLETED,
    }

    enum class DnsSortMode {
        LATENCY,
        NAME,
        STATUS,
    }

    data class DnsUiState(
        val resolvers: List<DnsProbe.ResolverDef> = emptyList(),
        val results: Map<String, DnsProbe.ProbeResult> = emptyMap(),
        val status: DnsScanStatus = DnsScanStatus.IDLE,
        val sortMode: DnsSortMode = DnsSortMode.LATENCY,
        val workerCount: Int = 8,
        val selectedCategory: DnsProbe.ResolverCategory? = null,
        val targetDomain: String = "digikala.com",
        val done: Int = 0,
        val valid: Int = 0,
        val rejected: Int = 0,
        val total: Int = 0,
        val searchQuery: String = "",
    ) {
        val fraction: Float
            get() = if (total > 0) (done.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f

        val isRunning: Boolean
            get() = status == DnsScanStatus.RUNNING

        val canResume: Boolean
            get() = !isRunning && (status == DnsScanStatus.PAUSED || status == DnsScanStatus.IDLE) && done > 0 && done < total

        val filteredResolvers: List<DnsProbe.ResolverDef>
            get() {
                val byCategory = when (selectedCategory) {
                    null -> resolvers
                    DnsProbe.ResolverCategory.SECURE_DOH -> resolvers.filter { it.dohUrl != null || it.category == DnsProbe.ResolverCategory.SECURE_DOH }
                    else -> resolvers.filter { it.category == selectedCategory }
                }
                val filtered = if (searchQuery.isBlank()) byCategory else {
                    val q = searchQuery.trim().lowercase()
                    byCategory.filter {
                        it.name.lowercase().contains(q) ||
                            it.ip.contains(q) ||
                            it.secondaryIp?.contains(q) == true ||
                            it.description?.lowercase()?.contains(q) == true
                    }
                }
                return when (sortMode) {
                    DnsSortMode.NAME -> filtered.sortedBy { it.name.lowercase() }
                    DnsSortMode.LATENCY -> filtered.sortedWith(
                        compareBy<DnsProbe.ResolverDef> { r -> results[r.ip]?.latencyMs ?: Long.MAX_VALUE }
                            .thenBy { r -> r.name }
                    )
                    DnsSortMode.STATUS -> filtered.sortedWith(
                        compareByDescending<DnsProbe.ResolverDef> { r -> results[r.ip]?.latencyMs != null }
                            .thenBy { r -> results[r.ip]?.latencyMs ?: Long.MAX_VALUE }
                            .thenBy { r -> r.name }
                    )
                }
            }
    }

    enum class HunterScopeMode {
        CURATED_RESOLVERS,
        IRANIAN_ISPS,
        CUSTOM_CIDR,
    }

    enum class HunterFilterMode {
        ALL,
        CLEAN_ONLY,
        SECURE_ONLY,
        POISONED_ONLY,
    }

    data class DnsHunterUiState(
        val isRunning: Boolean = false,
        val target: com.ahoura.asha_scanner_ip.core.dns.DnsHunter.Target = com.ahoura.asha_scanner_ip.core.dns.DnsHunter.Target.TWITTER,
        val customDomain: String = "",
        val scopeMode: HunterScopeMode = HunterScopeMode.CURATED_RESOLVERS,
        val selectedIspNames: Set<String> = com.ahoura.asha_scanner_ip.core.dns.DnsHunterRanges.allProviders.take(4).map { it.name }.toSet(),
        val customCidrText: String = "",
        val results: List<com.ahoura.asha_scanner_ip.core.dns.DnsHunter.HunterResult> = emptyList(),
        val scannedCount: Int = 0,
        val totalCount: Int = 0,
        val cleanCount: Int = 0,
        val poisonedCount: Int = 0,
        val secureCount: Int = 0,
        val filterMode: HunterFilterMode = HunterFilterMode.ALL,
    ) {
        val fraction: Float
            get() = if (totalCount > 0) (scannedCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f) else 0f

        val filteredResults: List<com.ahoura.asha_scanner_ip.core.dns.DnsHunter.HunterResult>
            get() {
                val list = when (filterMode) {
                    HunterFilterMode.ALL -> results
                    HunterFilterMode.CLEAN_ONLY -> results.filter { it.isClean }
                    HunterFilterMode.SECURE_ONLY -> results.filter { it.supportsSecureDns }
                    HunterFilterMode.POISONED_ONLY -> results.filter { it.isPoisoned }
                }
                return list.sortedWith(
                    compareByDescending<com.ahoura.asha_scanner_ip.core.dns.DnsHunter.HunterResult> { it.isClean }
                        .thenByDescending { it.supportsSecureDns }
                        .thenBy { it.latencyMs ?: Long.MAX_VALUE }
                )
            }
    }

    private val _dnsHunterState = MutableStateFlow(DnsHunterUiState())
    val dnsHunterState: StateFlow<DnsHunterUiState> = _dnsHunterState.asStateFlow()

    private var hunterJob: Job? = null

    private val _dnsState = MutableStateFlow(DnsUiState())
    val dnsState: StateFlow<DnsUiState> = _dnsState.asStateFlow()

    private var scanJob: Job? = null
    private var dnsResolversLoaded = false
    private var dnsTestJob: Job? = null

    /** Native WD_SCAN handle while the WhiteDNS-style engine scan runs. */
    private var nativeScanHandle: com.ahoura.asha_scanner_ip.core.storm.StormResolverScan.ScanHandle? = null

    /** The big WhiteDNS pool (default_resolvers.txt) merged into the Tuner? */
    private var bigPoolLoaded = false

    /** Persisted native-scan valid set (ScannerResultStore), lazily loaded. */
    private var persistedValid: Set<String> = emptySet()

    /** Load bundled and user-saved custom resolver lists. */
    fun loadDnsResolvers() {
        if (dnsResolversLoaded) return
        dnsResolversLoaded = true
        viewModelScope.launch(Dispatchers.IO) {
            val curatedFromAsset = readAssetLines("dns_resolvers.txt").mapNotNull { DnsProbe.parseResolverLine(it) }
            val curated = (com.ahoura.asha_scanner_ip.core.dns.DnsDatabase.defaultProviders + curatedFromAsset).distinctBy { it.ip }
            val savedCustomText = settings.customDnsResolvers.first()
            val custom = savedCustomText.lines().mapNotNull { DnsProbe.parseResolverLine(it) }.map {
                it.copy(category = DnsProbe.ResolverCategory.CUSTOM)
            }
            val workers = settings.dnsWorkerCount.first()

            // Big WhiteDNS pool, loaded once per process and tagged with the
            // Iran ranges from geoip.dat so the category filter covers it.
            var irTable: com.ahoura.asha_scanner_ip.core.ipsrc.IrRangeTable? = null
            val bigPool: List<DnsProbe.ResolverDef> = if (bigPoolLoaded) {
                emptyList()
            } else {
                bigPoolLoaded = true
                irTable = runCatching {
                    getApplication<Application>().assets.open("geoip.dat")
                        .use { com.ahoura.asha_scanner_ip.core.ipsrc.IrRangeTable.load(it) }
                }.getOrNull()
                readAssetLines("default_resolvers.txt").mapNotNull { line ->
                    DnsProbe.parseResolverLine(line)?.let { def ->
                        val isIr = irTable?.containsIpv4(def.ip) == true
                        def.copy(
                            category = if (isIr) DnsProbe.ResolverCategory.ANTI_SANCTION
                            else DnsProbe.ResolverCategory.GLOBAL,
                        )
                    }
                }
            }

            // Restore previously scan-validated resolvers so resume spans
            // process restarts (upstream ScannerResultStore semantics).
            persistedValid = com.ahoura.asha_scanner_ip.core.storm.StormResolverScan
                .ScannerResultStore(java.io.File(getApplication<Application>().filesDir, "dns_scan_valid.txt"))
                .load()

            val all = (curated + bigPool + custom).distinctBy { it.ip }
            val restoredResults = persistedValid.associateWith { ip ->
                DnsProbe.ProbeResult(
                    ip = ip,
                    name = ip,
                    nativeValid = true,
                )
            }
            _dnsState.update {
                it.copy(
                    resolvers = all,
                    results = restoredResults,
                    workerCount = workers,
                    total = all.size,
                    done = restoredResults.size,
                    valid = restoredResults.size,
                )
            }
        }
    }

    /** Start or resume resolver scanning. Prefers the WhiteDNS-ported native
     *  engine (proves each resolver carries the real DNS tunnel) when a
     *  StormDNS profile is available; falls back to the UDP prober otherwise. */
    fun startDnsScan(resume: Boolean = false) {
        val allResolvers = _dnsState.value.resolvers
        if (allResolvers.isEmpty() || _dnsState.value.isRunning) return

        val resolversToProbe = if (resume) {
            allResolvers.filterNot { _dnsState.value.results.containsKey(it.ip) }
        } else {
            allResolvers
        }

        if (resolversToProbe.isEmpty()) {
            _dnsState.update { it.copy(status = DnsScanStatus.COMPLETED) }
            return
        }

        val profile = activeProfile.value?.proxy
        val nativeEligible = profile != null &&
            profile.protocol == com.ahoura.asha_scanner_ip.core.model.Protocol.STORMDNS &&
            !com.ahoura.asha_scanner_ip.core.vpn.VpnManager.stats.value.status.isActive

        dnsTestJob?.cancel()
        dnsTestJob = viewModelScope.launch {
            if (!resume) {
                _dnsState.update {
                    it.copy(
                        status = DnsScanStatus.RUNNING,
                        results = emptyMap(),
                        done = 0,
                        valid = 0,
                        rejected = 0,
                        total = allResolvers.size,
                    )
                }
            } else {
                _dnsState.update {
                    it.copy(
                        status = DnsScanStatus.RUNNING,
                        total = allResolvers.size,
                    )
                }
            }

            try {
                if (nativeEligible) {
                    runNativeScan(profile, resolversToProbe.map { it.ip })
                } else {
                    DnsProbe.probeAll(
                        resolvers = resolversToProbe,
                        domain = _dnsState.value.targetDomain,
                        concurrency = _dnsState.value.workerCount,
                    ) { result ->
                        _dnsState.update { curr ->
                            val isValid = result.latencyMs != null
                            curr.copy(
                                results = curr.results + (result.ip to result),
                                done = curr.done + 1,
                                valid = if (isValid) curr.valid + 1 else curr.valid,
                                rejected = if (!isValid) curr.rejected + 1 else curr.rejected,
                            )
                        }
                    }
                }
                if (nativeEligible) persistScanResults(completedFullRun = !resume)
                _dnsState.update { it.copy(status = DnsScanStatus.COMPLETED) }
            } catch (e: CancellationException) {
                if (nativeEligible) persistScanResults(completedFullRun = false)
                _dnsState.update { it.copy(status = DnsScanStatus.PAUSED) }
                throw e
            }
        }
    }

    /** Native WD_SCAN scan over the real DNS tunnel; events feed dnsState. */
    private suspend fun runNativeScan(
        profile: com.ahoura.asha_scanner_ip.core.model.ProxyConfig,
        ips: List<String>,
    ) {
        val store = com.ahoura.asha_scanner_ip.core.storm.StormResolverScan
            .ScannerResultStore(java.io.File(getApplication<Application>().filesDir, "dns_scan_valid.txt"))
        val validSoFar = java.util.Collections.synchronizedSet(HashSet(persistedValid))
        val handle = com.ahoura.asha_scanner_ip.core.storm.StormResolverScan.start(
            context = getApplication(),
            domain = profile.address,
            encryptionKey = profile.password,
            encryptionMethod = profile.encryption.toIntOrNull() ?: 1,
            engine = profile.dnsEngine(),
            resolvers = ips,
            workerCount = _dnsState.value.workerCount,
        ) { telemetry ->
            when (telemetry) {
                is com.ahoura.asha_scanner_ip.core.storm.StormResolverScan.ScanTelemetry.Valid -> {
                    validSoFar.add(telemetry.resolver)
                    _dnsState.update { curr ->
                        curr.copy(
                            results = curr.results + (telemetry.resolver to DnsProbe.ProbeResult(
                                ip = telemetry.resolver,
                                name = telemetry.resolver,
                                nativeValid = true,
                            )),
                            done = curr.done + 1,
                            valid = curr.valid + 1,
                        )
                    }
                }
                is com.ahoura.asha_scanner_ip.core.storm.StormResolverScan.ScanTelemetry.Rejected -> {
                    _dnsState.update { curr ->
                        curr.copy(
                            results = curr.results + (telemetry.resolver to DnsProbe.ProbeResult(
                                ip = telemetry.resolver,
                                name = telemetry.resolver,
                            )),
                            done = curr.done + 1,
                            rejected = curr.rejected + 1,
                        )
                    }
                }
                else -> Unit
            }
        } ?: run {
            // No binary / nothing to scan — surface as completed fallback.
            return
        }
        nativeScanHandle = handle
        try {
            // The runner threads exit on their own once every chunk process
            // ends (the engine exits after the complete event).
            while (handle.isAlive() && _dnsState.value.isRunning) {
                kotlinx.coroutines.delay(500)
            }
        } finally {
            handle.cancel()
            nativeScanHandle = null
            persistedValid = validSoFar.toSet()
        }
    }

    /** Persists the native-scan valid set for resume across restarts. */
    /**
     * Persists the resolvers the NATIVE scan proved can carry the DNS tunnel.
     *
     * Only those: on the next launch every stored IP is restored as
     * `nativeValid = true`, so saving plain UDP-probe successes here (as this
     * used to) promoted "answered an A query" to "carries the tunnel" after a
     * restart. A completed full run is saved even when it found nothing, so a
     * fresh scan replaces stale results instead of leaving them in place.
     */
    private fun persistScanResults(completedFullRun: Boolean) {
        val validIps = _dnsState.value.results
            .filter { it.value.nativeValid }
            .keys
        if (validIps.isEmpty() && !completedFullRun) return
        com.ahoura.asha_scanner_ip.core.storm.StormResolverScan
            .ScannerResultStore(java.io.File(getApplication<Application>().filesDir, "dns_scan_valid.txt"))
            .save(validIps)
    }

    /** Gracefully stops an active DNS scan. */
    fun stopDnsScan() {
        dnsTestJob?.cancel()
        nativeScanHandle?.cancel()
        _dnsState.update { it.copy(status = DnsScanStatus.PAUSED) }
    }

    fun setDnsWorkerCount(count: Int) {
        val safe = count.coerceIn(1, 32)
        _dnsState.update { it.copy(workerCount = safe) }
        viewModelScope.launch { settings.setDnsWorkerCount(safe) }
    }

    fun setDnsCategoryFilter(category: DnsProbe.ResolverCategory?) {
        _dnsState.update { it.copy(selectedCategory = category) }
    }

    fun setDnsSearchQuery(query: String) {
        _dnsState.update { it.copy(searchQuery = query) }
    }

    fun setDnsTargetDomain(domain: String) {
        val d = domain.trim().ifBlank { "digikala.com" }
        _dnsState.update { it.copy(targetDomain = d) }
    }

    fun addCustomResolver(name: String, ip: String): Boolean {
        val trimmedIp = ip.trim()
        if (!DnsProbe.isValidIp(trimmedIp)) return false
        val trimmedName = name.trim().ifBlank { trimmedIp }
        val newDef = DnsProbe.ResolverDef(name = trimmedName, ip = trimmedIp, category = DnsProbe.ResolverCategory.CUSTOM)
        val updatedList = (_dnsState.value.resolvers.filterNot { it.ip == trimmedIp } + newDef)
        _dnsState.update { it.copy(resolvers = updatedList, total = updatedList.size) }
        persistCustomResolvers(updatedList)
        return true
    }

    fun deleteCustomResolver(ip: String) {
        val updatedList = _dnsState.value.resolvers.filterNot { it.ip == ip && it.category == DnsProbe.ResolverCategory.CUSTOM }
        _dnsState.update {
            it.copy(
                resolvers = updatedList,
                results = it.results - ip,
                total = updatedList.size,
            )
        }
        persistCustomResolvers(updatedList)
    }

    fun importResolvers(text: String): Int {
        val newItems = text.lines().mapNotNull { DnsProbe.parseResolverLine(it) }.map {
            it.copy(category = DnsProbe.ResolverCategory.CUSTOM)
        }
        if (newItems.isEmpty()) return 0
        val existingIps = _dnsState.value.resolvers.map { it.ip }.toSet()
        val toAdd = newItems.filter { !existingIps.contains(it.ip) }.distinctBy { it.ip }
        if (toAdd.isNotEmpty()) {
            val updated = _dnsState.value.resolvers + toAdd
            _dnsState.update { it.copy(resolvers = updated, total = updated.size) }
            persistCustomResolvers(updated)
        }
        return toAdd.size
    }

    fun exportWorkingResolversText(): String {
        return _dnsState.value.results.values
            .filter { it.latencyMs != null }
            .sortedBy { it.latencyMs }
            .joinToString("\n") { "${it.name}|${it.ip}" }
    }

    private fun persistCustomResolvers(list: List<DnsProbe.ResolverDef>) {
        val customDefs = list.filter { it.category == DnsProbe.ResolverCategory.CUSTOM }
        val serialized = customDefs.joinToString("\n") { "CUSTOM|${it.name}|${it.ip}" }
        viewModelScope.launch { settings.setCustomDnsResolvers(serialized) }
    }

    /** Fastest answered resolver from the last test run, if any. */
    fun fastestDns(): DnsProbe.ProbeResult? =
        _dnsState.value.results.values.filter { it.latencyMs != null }.minByOrNull { it.latencyMs!! }

    fun applyDns(ip: String) {
        viewModelScope.launch { settings.setVpnDnsIp(ip) }
    }

    fun setDnsSortMode(mode: DnsSortMode) {
        _dnsState.update { it.copy(sortMode = mode) }
    }

    // ---- DNS Hunter Controller (Anti-Poisoning & Censorship Verification) ----

    fun setHunterTarget(target: com.ahoura.asha_scanner_ip.core.dns.DnsHunter.Target) {
        _dnsHunterState.update { it.copy(target = target) }
    }

    fun setHunterCustomDomain(domain: String) {
        _dnsHunterState.update { it.copy(customDomain = domain.trim()) }
    }

    fun setHunterScopeMode(mode: HunterScopeMode) {
        _dnsHunterState.update { it.copy(scopeMode = mode) }
    }

    fun toggleHunterIsp(ispName: String) {
        _dnsHunterState.update { curr ->
            val set = curr.selectedIspNames.toMutableSet()
            if (set.contains(ispName)) set.remove(ispName) else set.add(ispName)
            curr.copy(selectedIspNames = set)
        }
    }

    fun selectAllHunterIsps() {
        _dnsHunterState.update {
            it.copy(selectedIspNames = com.ahoura.asha_scanner_ip.core.dns.DnsHunterRanges.allProviders.map { p -> p.name }.toSet())
        }
    }

    fun clearHunterIsps() {
        _dnsHunterState.update { it.copy(selectedIspNames = emptySet()) }
    }

    fun setHunterCustomCidr(text: String) {
        _dnsHunterState.update { it.copy(customCidrText = text) }
    }

    fun setHunterFilterMode(mode: HunterFilterMode) {
        _dnsHunterState.update { it.copy(filterMode = mode) }
    }

    fun startDnsHunter() {
        if (_dnsHunterState.value.isRunning) return
        val state = _dnsHunterState.value

        val ipsToScan = mutableListOf<String>()
        when (state.scopeMode) {
            HunterScopeMode.CURATED_RESOLVERS -> {
                ipsToScan.addAll(_dnsState.value.resolvers.map { it.ip }.distinct())
            }
            HunterScopeMode.IRANIAN_ISPS -> {
                val selectedProviders = com.ahoura.asha_scanner_ip.core.dns.DnsHunterRanges.allProviders
                    .filter { state.selectedIspNames.contains(it.name) }
                for (provider in selectedProviders) {
                    for (cidr in provider.ranges) {
                        ipsToScan.addAll(com.ahoura.asha_scanner_ip.core.dns.DnsHunter.expandCidr(cidr, maxHosts = 32))
                        if (ipsToScan.size >= 500) break
                    }
                    if (ipsToScan.size >= 500) break
                }
            }
            HunterScopeMode.CUSTOM_CIDR -> {
                for (line in state.customCidrText.lines()) {
                    val trimmed = line.trim()
                    if (trimmed.isNotBlank()) {
                        if (trimmed.contains('/')) {
                            ipsToScan.addAll(com.ahoura.asha_scanner_ip.core.dns.DnsHunter.expandCidr(trimmed, maxHosts = 64))
                        } else if (com.ahoura.asha_scanner_ip.core.dns.DnsProbe.isValidIp(trimmed)) {
                            ipsToScan.add(trimmed)
                        }
                    }
                }
            }
        }

        val targets = ipsToScan.distinct()
        if (targets.isEmpty()) return

        _dnsHunterState.update {
            it.copy(
                isRunning = true,
                totalCount = targets.size,
                scannedCount = 0,
                cleanCount = 0,
                poisonedCount = 0,
                secureCount = 0,
                results = emptyList(),
            )
        }

        hunterJob?.cancel()
        hunterJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                com.ahoura.asha_scanner_ip.core.dns.DnsHunter.hunt(
                    ips = targets,
                    target = state.target,
                    customDomain = state.customDomain,
                    concurrency = 24,
                ).collect { res ->
                    _dnsHunterState.update { curr ->
                        curr.copy(
                            results = curr.results + res,
                            scannedCount = curr.scannedCount + 1,
                            cleanCount = if (res.isClean) curr.cleanCount + 1 else curr.cleanCount,
                            poisonedCount = if (res.isPoisoned) curr.poisonedCount + 1 else curr.poisonedCount,
                            secureCount = if (res.supportsSecureDns) curr.secureCount + 1 else curr.secureCount,
                        )
                    }
                }
            } finally {
                _dnsHunterState.update { it.copy(isRunning = false) }
            }
        }
    }

    fun stopDnsHunter() {
        hunterJob?.cancel()
        _dnsHunterState.update { it.copy(isRunning = false) }
    }

    // ---- StormDNS Auto-Tune (ported from WhiteDNS) ----

    data class StormTuneState(
        val running: Boolean = false,
        val includeAggressive: Boolean = false,
        /** presetId -> measured KB/s (null = the profile failed to carry data). */
        val results: Map<String, Long?> = emptyMap(),
        val errors: Map<String, String> = emptyMap(),
        val done: Int = 0,
        val total: Int = 0,
        val winnerId: String? = null,
        val appliedId: String? = null,
        val error: String? = null,
    )

    private val _stormTune = MutableStateFlow(StormTuneState())
    val stormTune: StateFlow<StormTuneState> = _stormTune.asStateFlow()

    val stormPresetId: StateFlow<String> = settings.stormPresetId
        .stateIn(viewModelScope, SharingStarted.Eagerly, "iran-average")

    private var stormTuneJob: Job? = null

    fun setStormAggressive(include: Boolean) {
        if (!_stormTune.value.running) {
            _stormTune.update { it.copy(includeAggressive = include) }
        }
    }

    fun applyStormPreset(id: String) {
        viewModelScope.launch {
            settings.setStormPresetId(id)
            _stormTune.update { it.copy(appliedId = id) }
        }
    }

    // ---- Aether CLI transport settings (v2.5.0; "aether24" ids kept) ----

    val aether24Json: StateFlow<String> = settings.aether24Json
        .stateIn(viewModelScope, SharingStarted.Eagerly, "{}")

    fun setAether24Json(json: String) {
        viewModelScope.launch { settings.setAether24Json(json) }
    }

    fun startStormAutoTune() {
        val s = _stormTune.value
        if (s.running) return
        if (com.ahoura.asha_scanner_ip.core.vpn.VpnManager.stats.value.status.isActive) {
            _stormTune.update { it.copy(error = "tune_needs_idle") }
            return
        }
        val profile = activeProfile.value
        val proxy = profile?.proxy
        if (proxy == null || proxy.protocol != com.ahoura.asha_scanner_ip.core.model.Protocol.STORMDNS) {
            _stormTune.update { it.copy(error = "tune_needs_profile") }
            return
        }

        stormTuneJob = viewModelScope.launch(Dispatchers.IO) {
            val presets = if (s.includeAggressive) {
                com.ahoura.asha_scanner_ip.core.storm.StormAutoTunePresets.all
            } else {
                com.ahoura.asha_scanner_ip.core.storm.StormAutoTunePresets.stable
            }
            _stormTune.update {
                it.copy(
                    running = true, error = null, winnerId = null,
                    results = emptyMap(), errors = emptyMap(),
                    done = 0, total = presets.size,
                )
            }

            // Same resolver merge the connect path uses: bundled WhiteDNS list +
            // curated shortlist + the user's own entries.
            val customText = runCatching { settings.customDnsResolvers.first() }.getOrDefault("")
            val defaultLines = runCatching { readAssetLines("default_resolvers.txt") }.getOrDefault(emptyList())
            val curatedLines = runCatching { readAssetLines("dns_resolvers.txt") }.getOrDefault(emptyList())
            val resolverIps = (defaultLines + curatedLines + customText.lines())
                .mapNotNull { DnsProbe.parseResolverLine(it)?.ip }
                .distinct()

            val manager = com.ahoura.asha_scanner_ip.core.storm.StormDnsProcessManager(getApplication())
            val winner = com.ahoura.asha_scanner_ip.core.storm.StormAutoTune.runTune(
                manager = manager,
                domain = proxy.address,
                encryptionKey = proxy.password,
                encryptionMethod = proxy.encryption.toIntOrNull() ?: 1,
                resolverIps = resolverIps,
                engine = proxy.dnsEngine(),
                presets = presets,
                isCancelled = { !_stormTune.value.running },
            ) { preset, kbps, error ->
                _stormTune.update {
                    it.copy(
                        results = it.results + (preset.id to kbps),
                        errors = if (error != null) it.errors + (preset.id to error) else it.errors,
                        done = it.done + 1,
                    )
                }
            }

            val applied = winner?.id ?: _stormTune.value.appliedId
            if (winner != null) {
                settings.setStormPresetId(winner.id)
            }
            _stormTune.update { it.copy(running = false, winnerId = winner?.id, appliedId = applied) }
        }
    }

    fun stopStormAutoTune() {
        _stormTune.update { it.copy(running = false) }
    }

    // Built-in open-site fallback domains from assets/cf_domains.txt. Kept apart
    // from the user's custom additions so the two can be merged on every edit.
    private var bundledDomains: List<String> = emptyList()

    init {
        com.ahoura.asha_scanner_ip.core.vpn.VpnManager.init(app)
        com.ahoura.asha_scanner_ip.core.engine.ScanStateStore.init(app.filesDir)
        val existingSnapshot = com.ahoura.asha_scanner_ip.core.engine.ScanStateStore.load()
        if (existingSnapshot != null) {
            _state.update { it.copy(resumeSnapshot = existingSnapshot) }
        }
        refreshWarpKeys()

        // Load the precise Cloudflare IPv4 ranges and settings off the main thread.
        viewModelScope.launch(Dispatchers.IO) {
            val ztTeam = SecureStore.getSecret(app, "zero_trust_team")
            val ztEmail = SecureStore.getSecret(app, "zero_trust_email")
            val ztToken = SecureStore.getSecret(app, "zero_trust_token")
            val ztClientId = SecureStore.getSecret(app, "zero_trust_client_id")
            val ztClientSec = SecureStore.getSecret(app, "zero_trust_client_secret")
            zeroTrustTeam.value = ztTeam
            zeroTrustEmail.value = ztEmail
            zeroTrustToken.value = ztToken
            zeroTrustClientId.value = ztClientId
            zeroTrustClientSecret.value = ztClientSec

            val ranges = readAssetLines("cf_ipv4.txt")
            val domains = readAssetLines("cf_domains.txt")
            bundledDomains = domains

            val gentle = runCatching { settings.scanGentle.first() }.getOrDefault(false)
            val phase2Only = runCatching { settings.scanPhase2Only.first() }.getOrDefault(false)
            val pasted = runCatching { settings.scanPastedTargets.first() }.getOrDefault("")
            val adEnabled = runCatching { settings.antiDpiEnabled.first() }.getOrDefault(true)
            val adFinalmask = runCatching { settings.antiDpiFinalmask.first() }.getOrDefault(com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig.DEFAULT_FINALMASK)
            val adFp = runCatching { settings.antiDpiFingerprint.first() }.getOrDefault("chrome")
            val adAlpn = runCatching { settings.antiDpiAlpn.first() }.getOrDefault("http/1.1")
            val adCiphers = runCatching { settings.antiDpiCipherSuites.first() }.getOrDefault(com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig.DEFAULT_CIPHERS)

            _sniSpoofEnabled.value = runCatching { settings.sniSpoofEnabled.first() }.getOrDefault(false)
            _sniSpoofDomain.value = runCatching { settings.sniSpoofDomain.first() }.getOrDefault("speed.cloudflare.com")
            _sniSpoofOverrideIp.value = runCatching { settings.sniSpoofOverrideIp.first() }.getOrDefault("")

            val antiDpi = com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig(
                enabled = adEnabled,
                finalmask = adFinalmask,
                fingerprint = adFp,
                alpn = adAlpn,
                cipherSuites = adCiphers,
            )

            _state.update {
                it.copy(
                    scanConfig = it.scanConfig.copy(
                        customV4Ranges = if (ranges.isNotEmpty()) ranges else it.scanConfig.customV4Ranges,
                        fallbackDomains = mergeDomains(domains, it.fallbackDomainsText),
                        gentle = gentle,
                        phase2Only = phase2Only,
                        pastedTargets = pasted,
                        antiDpi = antiDpi,
                    )
                )
            }
            if (pasted.isNotBlank()) {
                onPastedTargetsChange(pasted)
            }
            viewModelScope.launch(Dispatchers.IO) { checkUpdate() }
            detectIpInfo()
            refreshDueSubscriptionsIfNeeded()
        }
        // ZedSecure 94dadbd: in Iran, subscription links and GitHub releases often fail
        // while disconnected and only become reachable right after the VPN connects.
        // Retry due feeds and any uncompleted startup update check once VPN connects.
        viewModelScope.launch {
            var wasConnected = false
            vpnStats.collect { stats ->
                val isNowConnected = stats.status == com.ahoura.asha_scanner_ip.core.vpn.VpnStatus.CONNECTED
                if (isNowConnected && !wasConnected) {
                    kotlinx.coroutines.delay(2_500L)
                    if (!updateCheckSucceeded.get()) {
                        viewModelScope.launch(Dispatchers.IO) { checkUpdate() }
                    }
                    refreshDueSubscriptionsIfNeeded()
                }
                wasConnected = isNowConnected
            }
        }
    }

    private fun detectIpInfo() {
        viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(ispInfo = "Analyzing Network...") }
            
            // 1. Get Cloudflare Trace info (most reliable way)
            val cfInfo = fetchCloudflareTrace()
            
            // 2. Try to get a more descriptive ISP name from APIs if possible
            val apiIsp = if (cfInfo == null || cfInfo.isp.isEmpty()) fetchIspFromMultipleApis() else null
            
            val finalIsp = apiIsp ?: cfInfo?.isp ?: "Unknown Provider"
            val finalLoc = cfInfo?.loc ?: "??"
            val finalColo = cfInfo?.colo ?: "???"
            
            val finalInfo = if (cfInfo != null || apiIsp != null) {
                "$finalIsp ($finalLoc · $finalColo)"
            } else {
                "Offline / Unknown"
            }
            
            _state.update { it.copy(ispInfo = finalInfo) }
        }
    }

    private fun fetchCloudflareTrace(): TraceBasic? {
        val endpoints = listOf(
            "https://1.1.1.1/cdn-cgi/trace"
        )
        
        for (urlStr in endpoints) {
            var conn: java.net.HttpURLConnection? = null
            try {
                val url = java.net.URL(urlStr)
                conn = url.openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 3000
                conn.readTimeout = 3000
                if (conn.responseCode == 200) {
                    val lines = conn.inputStream.bufferedReader().readLines()
                    val colo = lines.find { it.startsWith("colo=") }?.split("=")?.getOrNull(1) ?: "???"
                    val loc = lines.find { it.startsWith("loc=") }?.split("=")?.getOrNull(1) ?: "??"
                    return TraceBasic(colo, loc, "")
                }
            } catch (_: Exception) { continue } finally { conn?.disconnect() }
        }
        return null
    }

    private fun fetchIspFromMultipleApis(): String? {
        val apis = listOf(
            "https://ipwho.is/?fields=connection.isp,connection.asn_org",
            "https://api.ip.sb/geoip",
            "https://api.db-ip.com/v2/free/self/organization"
        )
        for (apiUrl in apis) {
            var conn: java.net.HttpURLConnection? = null
            try {
                val url = java.net.URL(apiUrl)
                conn = url.openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 2500
                conn.readTimeout = 2500
                if (conn.responseCode == 200) {
                    val res = conn.inputStream.bufferedReader().readText().trim()
                    val found = when {
                        res.startsWith("{") -> {
                            val json = org.json.JSONObject(res)
                            val connObj = json.optJSONObject("connection")
                            connObj?.optString("isp")?.takeIf { it.isNotBlank() }
                                ?: connObj?.optString("asn_org")?.takeIf { it.isNotBlank() }
                                ?: json.optString("isp").takeIf { it.isNotBlank() }
                                ?: json.optString("organization").takeIf { it.isNotBlank() }
                        }
                        res.startsWith("\"") -> {
                            (org.json.JSONTokener(res).nextValue() as? String)?.trim()?.takeIf { it.isNotBlank() }
                        }
                        else -> res.takeIf { it.isNotBlank() && !it.contains("<") }
                    }
                    if (found != null && found.length < 64) return found
                }
            } catch (_: Exception) {
                continue
            } finally {
                conn?.disconnect()
            }
        }
        return null
    }

    private data class TraceBasic(val colo: String, val loc: String, val isp: String)

    sealed class ManualUpdateState {
        object Idle : ManualUpdateState()
        object Checking : ManualUpdateState()
        data class Available(
            val version: String,
            val url: String,
            val downloadUrl: String? = null,
            val body: String? = null,
        ) : ManualUpdateState()
        object UpToDate : ManualUpdateState()
        data class Error(val message: String) : ManualUpdateState()
    }

    private val _manualUpdateState = MutableStateFlow<ManualUpdateState>(ManualUpdateState.Idle)
    val manualUpdateState: StateFlow<ManualUpdateState> = _manualUpdateState.asStateFlow()
    private val updateCheckSucceeded = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile
    private var dismissedUpdateVersion: String? = null

    private data class ReleaseCheckResult(
        val tagName: String?,
        val htmlUrl: String?,
        val downloadUrl: String?,
        val body: String?,
        val httpCode: Int,
    )

    private fun fetchLatestRelease(timeoutMs: Int): ReleaseCheckResult {
        val socksPort = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.activeSocksPort(getApplication())
        val supportedAbis = android.os.Build.SUPPORTED_ABIS?.toList().orEmpty()
        val apiUrls = listOf(
            "https://api.github.com/repos/$UPDATE_REPO/releases/latest",
            "https://api.github.com/repos/$UPDATE_REPO/releases?per_page=10",
        )
        var lastCode = 0

        // Tier 1 & 2: GitHub REST API (gives rich changelog body + exact asset list).
        for (target in apiUrls) {
            val res = runCatching {
                if (socksPort != null) {
                    runCatching { fetchReleaseApiUrl(target, timeoutMs, socksPort, supportedAbis) }.getOrNull()
                        ?.takeIf { it.httpCode == 200 && !it.tagName.isNullOrBlank() }
                        ?: fetchReleaseApiUrl(target, timeoutMs, null, supportedAbis)
                } else {
                    fetchReleaseApiUrl(target, timeoutMs, null, supportedAbis)
                }
            }.getOrNull() ?: continue
            lastCode = res.httpCode
            if (res.httpCode == 200 && !res.tagName.isNullOrBlank()) {
                return res
            }
            // On 403/429 (rate-limited shared VPN/carrier IP) or 404, continue to fallback tiers.
        }

        // Tier 3: Rate-limit-free HTML redirect fallback (`github.com/.../releases/latest` -> 302 Location).
        // Crucial in Iran and behind shared WARP/Psiphon exit IPs where api.github.com returns 403.
        val redirectRes = runCatching {
            if (socksPort != null) {
                runCatching { fetchReleaseRedirect(timeoutMs, socksPort, supportedAbis) }.getOrNull()
                    ?.takeIf { !it.tagName.isNullOrBlank() }
                    ?: fetchReleaseRedirect(timeoutMs, null, supportedAbis)
            } else {
                fetchReleaseRedirect(timeoutMs, null, supportedAbis)
            }
        }.getOrNull()
        if (redirectRes != null && !redirectRes.tagName.isNullOrBlank()) {
            return redirectRes
        }

        return ReleaseCheckResult(null, null, null, null, redirectRes?.httpCode?.takeIf { it > 0 } ?: lastCode)
    }

    private fun openGitHubConnection(urlStr: String, timeoutMs: Int, socksPort: Int?): java.net.HttpURLConnection {
        val proxy = if (socksPort != null) {
            java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", socksPort))
        } else {
            java.net.Proxy.NO_PROXY
        }
        return (java.net.URL(urlStr).openConnection(proxy) as java.net.HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("User-Agent", "AshaScanner/${com.ahoura.asha_scanner_ip.BuildConfig.VERSION_NAME}")
        }
    }

    private fun fetchReleaseApiUrl(
        urlStr: String,
        timeoutMs: Int,
        socksPort: Int?,
        supportedAbis: List<String>,
    ): ReleaseCheckResult {
        var conn: java.net.HttpURLConnection? = null
        try {
            conn = openGitHubConnection(urlStr, timeoutMs, socksPort).apply {
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            val code = conn.responseCode
            if (code != 200) return ReleaseCheckResult(null, null, null, null, code)
            val response = conn.inputStream.bufferedReader().use { it.readText() }.trim()
            val obj = if (response.startsWith("[")) {
                val arr = org.json.JSONArray(response)
                var chosen: org.json.JSONObject? = null
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    if (item.optBoolean("draft", false)) continue
                    if (!item.optBoolean("prerelease", false)) {
                        chosen = item
                        break
                    }
                    if (chosen == null) chosen = item
                }
                chosen
            } else {
                org.json.JSONObject(response)
            }
            val tagName = obj?.optString("tag_name")?.takeIf { it.isNotBlank() }
            val htmlUrl = obj?.optString("html_url")?.takeIf { it.isNotBlank() }
                ?: tagName?.let { "https://github.com/$UPDATE_REPO/releases/tag/$it" }
            val assets = mutableListOf<Pair<String, String>>()
            val assetsArr = obj?.optJSONArray("assets")
            if (assetsArr != null) {
                for (i in 0 until assetsArr.length()) {
                    val asset = assetsArr.optJSONObject(i) ?: continue
                    val name = asset.optString("name")
                    val dl = asset.optString("browser_download_url")
                    if (name.isNotBlank() && dl.isNotBlank()) {
                        assets.add(name to dl)
                    }
                }
            }
            val downloadUrl = selectBestApkAssetUrl(assets, supportedAbis)
                ?: tagName?.let { buildDirectApkUrl(it, supportedAbis) }
            return ReleaseCheckResult(
                tagName = tagName,
                htmlUrl = htmlUrl,
                downloadUrl = downloadUrl,
                body = obj?.optString("body")?.takeIf { it.isNotBlank() },
                httpCode = code,
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun fetchReleaseRedirect(
        timeoutMs: Int,
        socksPort: Int?,
        supportedAbis: List<String>,
    ): ReleaseCheckResult {
        var conn: java.net.HttpURLConnection? = null
        try {
            val latestWebUrl = "https://github.com/$UPDATE_REPO/releases/latest"
            conn = openGitHubConnection(latestWebUrl, timeoutMs, socksPort).apply {
                instanceFollowRedirects = false
                setRequestProperty("Accept", "text/html")
            }
            val code = conn.responseCode
            val location = conn.getHeaderField("Location").orEmpty()
            val tag = extractTagFromRedirectLocation(location)
            if (tag != null) {
                val htmlUrl = if (location.startsWith("http")) {
                    location
                } else {
                    "https://github.com/$UPDATE_REPO/releases/tag/$tag"
                }
                return ReleaseCheckResult(
                    tagName = tag,
                    htmlUrl = htmlUrl,
                    downloadUrl = buildDirectApkUrl(tag, supportedAbis),
                    body = null,
                    httpCode = 200,
                )
            }
            return ReleaseCheckResult(null, null, null, null, code)
        } finally {
            conn?.disconnect()
        }
    }

    private fun currentAppVersion(): String = runCatching {
        val app = getApplication<Application>()
        app.packageManager.getPackageInfo(app.packageName, 0).versionName
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: com.ahoura.asha_scanner_ip.BuildConfig.VERSION_NAME

    fun checkForUpdateManual() {
        if (_manualUpdateState.value is ManualUpdateState.Checking) return
        _manualUpdateState.value = ManualUpdateState.Checking
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val res = fetchLatestRelease(timeoutMs = 10_000)
                if (res.httpCode == 200 && res.tagName != null && res.htmlUrl != null) {
                    updateCheckSucceeded.set(true)
                    val currentVersion = currentAppVersion()

                    if (isNewerVersion(res.tagName, currentVersion)) {
                        dismissedUpdateVersion = null
                        _manualUpdateState.value = ManualUpdateState.Available(
                            version = res.tagName,
                            url = res.htmlUrl,
                            downloadUrl = res.downloadUrl,
                            body = res.body,
                        )
                        _state.update {
                            it.copy(
                                updateInfo = UpdateInfo(
                                    version = res.tagName,
                                    url = res.htmlUrl,
                                    downloadUrl = res.downloadUrl,
                                    changelog = res.body,
                                )
                            )
                        }
                    } else {
                        _manualUpdateState.value = ManualUpdateState.UpToDate
                    }
                } else {
                    val err = if (res.httpCode > 0) "HTTP ${res.httpCode}" else "Network error"
                    _manualUpdateState.value = ManualUpdateState.Error(err)
                }
            } catch (e: Exception) {
                _manualUpdateState.value = ManualUpdateState.Error(e.message ?: "Network error")
            }
        }
    }

    fun showPendingUpdateDialog() {
        val avail = _manualUpdateState.value as? ManualUpdateState.Available ?: return
        _state.update {
            it.copy(
                updateInfo = UpdateInfo(
                    version = avail.version,
                    url = avail.url,
                    downloadUrl = avail.downloadUrl,
                    changelog = avail.body,
                )
            )
        }
    }

    private fun checkUpdate() {
        try {
            val res = fetchLatestRelease(timeoutMs = 8_000)
            if (res.httpCode == 200 && res.tagName != null && res.htmlUrl != null) {
                updateCheckSucceeded.set(true)
                val currentVersion = currentAppVersion()

                if (isNewerVersion(res.tagName, currentVersion)) {
                    _manualUpdateState.value = ManualUpdateState.Available(
                        version = res.tagName,
                        url = res.htmlUrl,
                        downloadUrl = res.downloadUrl,
                        body = res.body,
                    )
                    if (dismissedUpdateVersion != res.tagName) {
                        _state.update {
                            it.copy(
                                updateInfo = UpdateInfo(
                                    version = res.tagName,
                                    url = res.htmlUrl,
                                    downloadUrl = res.downloadUrl,
                                    changelog = res.body,
                                )
                            )
                        }
                    }
                } else {
                    if (_manualUpdateState.value is ManualUpdateState.Idle) {
                        _manualUpdateState.value = ManualUpdateState.UpToDate
                    }
                }
            }
        } catch (_: Exception) {
            // Silent on background check; will automatically retry when VPN connects.
        }
    }

    internal companion object {
        const val UPDATE_REPO = "ashanews9776-eng/asha_scanner"

        fun isNewerVersion(remoteTag: String, currentVersionName: String): Boolean {
            fun parseParts(raw: String): Pair<List<Int>, Boolean> {
                val cleaned = raw.trim().removePrefix("v").removePrefix("V")
                val hasPreRelease = cleaned.contains('-')
                val core = cleaned.substringBefore('-').substringBefore('+')
                val nums = core.split('.').map { it.toIntOrNull() ?: 0 }
                return nums to hasPreRelease
            }

            val (remoteParts, remotePre) = parseParts(remoteTag)
            val (currentParts, currentPre) = parseParts(currentVersionName)
            val maxLen = maxOf(remoteParts.size, currentParts.size)

            for (i in 0 until maxLen) {
                val r = remoteParts.getOrElse(i) { 0 }
                val c = currentParts.getOrElse(i) { 0 }
                if (r != c) return r > c
            }
            // If numeric versions match (e.g. 1.0.0 vs 1.0.0-rc1), stable release > pre-release
            return !remotePre && currentPre
        }

        fun extractTagFromRedirectLocation(location: String): String? {
            if (location.isBlank()) return null
            val marker = "/releases/tag/"
            val idx = location.indexOf(marker)
            if (idx < 0) return null
            val raw = location.substring(idx + marker.length)
                .substringBefore('?')
                .substringBefore('#')
                .trimEnd('/')
                .trim()
            return raw.takeIf { it.isNotBlank() && !it.contains('/') }
        }

        fun selectBestApkAssetUrl(
            assets: List<Pair<String, String>>,
            supportedAbis: List<String>,
        ): String? {
            val apks = assets.filter { it.first.endsWith(".apk", ignoreCase = true) }
            if (apks.isEmpty()) return null
            for (abi in supportedAbis) {
                val matched = apks.firstOrNull { (name, _) ->
                    name.contains(abi, ignoreCase = true)
                }
                if (matched != null) return matched.second
            }
            return apks.firstOrNull { it.first.equals("asha_scanner.apk", ignoreCase = true) }?.second
                ?: apks.firstOrNull { it.first.contains("universal", ignoreCase = true) }?.second
                ?: apks.first().second
        }

        fun buildDirectApkUrl(tagName: String, supportedAbis: List<String>): String {
            val apkName = when {
                supportedAbis.any { it.equals("arm64-v8a", ignoreCase = true) } -> "asha_scanner_arm64-v8a.apk"
                supportedAbis.any { it.equals("armeabi-v7a", ignoreCase = true) } -> "asha_scanner_armeabi-v7a.apk"
                else -> "asha_scanner_universal.apk"
            }
            return "https://github.com/$UPDATE_REPO/releases/download/$tagName/$apkName"
        }
    }

    fun dismissUpdate() {
        dismissedUpdateVersion = _state.value.updateInfo?.version
        _state.update { it.copy(updateInfo = null) }
    }

    private fun readAssetLines(name: String): List<String> = runCatching {
        getApplication<Application>().assets.open(name).bufferedReader().useLines { lines ->
            lines.map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toList()
        }
    }.getOrDefault(emptyList())

    private fun parseDomains(text: String): List<String> =
        text.split('\n', ',', ' ', '\t', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    private fun mergeDomains(bundled: List<String>, userText: String): List<String> =
        (bundled + parseDomains(userText)).distinct()

    fun onConfigChange(text: String) {
        val trimmed = text.trim()
        val parsed = if (trimmed.isEmpty()) null else runCatching { ProxyParser.parse(trimmed) }.getOrNull()
        _state.update {
            it.copy(
                configText = text,
                parsedProxy = parsed,
                parseError = trimmed.isNotEmpty() && parsed == null,
                scanConfig = if (parsed != null) it.scanConfig.copy(
                    ports = listOf(parsed.port),
                    sniOverride = parsed.effectiveSni()
                ) else it.scanConfig
            )
        }
    }

    fun updateScanConfig(transform: (ScanConfig) -> ScanConfig) {
        _state.update { it.copy(scanConfig = transform(it.scanConfig)) }
    }

    fun setTier(tier: com.ahoura.asha_scanner_ip.core.model.ScanTier) {
        if (tier == com.ahoura.asha_scanner_ip.core.model.ScanTier.CUSTOM) {
            updateScanConfig { it.copy(tier = tier) }
            return
        }
        updateScanConfig {
            when (tier) {
                com.ahoura.asha_scanner_ip.core.model.ScanTier.TURBO -> it.copy(
                    tier = tier, count = 1000, concurrency = 128, timeoutMs = 3000,
                    mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.TCP, speedTest = false
                )
                com.ahoura.asha_scanner_ip.core.model.ScanTier.BALANCED -> it.copy(
                    tier = tier, count = 500, concurrency = 64, timeoutMs = 5000,
                    mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.HTTP, speedTest = true
                )
                com.ahoura.asha_scanner_ip.core.model.ScanTier.THOROUGH -> it.copy(
                    tier = tier, count = 1500, concurrency = 96, timeoutMs = 7000,
                    mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.HTTP, speedTest = true
                )
                com.ahoura.asha_scanner_ip.core.model.ScanTier.STEALTH -> it.copy(
                    tier = tier, count = 300, concurrency = 20, timeoutMs = 10000,
                    mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.TLS, speedTest = true
                )
                com.ahoura.asha_scanner_ip.core.model.ScanTier.IRONCLAD -> it.copy(
                    tier = tier, count = 2000, concurrency = 128, timeoutMs = 15000,
                    mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.HTTP, speedTest = true,
                    top = 20, stabilityCount = 10
                )
                com.ahoura.asha_scanner_ip.core.model.ScanTier.CUSTOM -> it.copy(tier = tier)
            }
        }
    }

    fun setSortKey(key: SortKey) {
        _state.update { it.copy(sortKey = key) }
    }

    fun onCustomRangesChange(text: String) {
        val cidrs = text.split(',', '\n', ' ', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        _state.update {
            it.copy(customRangesText = text, scanConfig = it.scanConfig.copy(extraCidrs = cidrs))
        }
    }

    /** Append the user's own Cloudflare-fronted domains to the fallback list. */
    fun onFallbackDomainsChange(text: String) {
        _state.update {
            it.copy(
                fallbackDomainsText = text,
                scanConfig = it.scanConfig.copy(fallbackDomains = mergeDomains(bundledDomains, text)),
            )
        }
    }

    fun setLanguage(lang: Lang) {
        viewModelScope.launch { settings.setLanguage(lang) }
    }

    fun toggleLanguage() {
        setLanguage(if (language.value == Lang.FA) Lang.EN else Lang.FA)
    }

    fun setFontScale(scale: com.ahoura.asha_scanner_ip.core.model.FontScaleOption) {
        viewModelScope.launch { settings.setFontScale(scale) }
    }

    fun setAppTheme(theme: com.ahoura.asha_scanner_ip.core.model.AppTheme) {
        viewModelScope.launch { settings.setAppTheme(theme) }
    }

    /** Parse a paste/CSV blob of IPs into the explicit-IP scan list (Test mode). */
    fun onTestIpsChange(text: String) {
        val ips = text.split('\n', ',', ' ', '\t', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        _state.update {
            it.copy(testIpsText = text, scanConfig = it.scanConfig.copy(explicitIps = ips))
        }
    }

    private var targetParseJob: Job? = null

    fun onPastedTargetsChange(text: String) {
        _state.update {
            it.copy(
                scanConfig = it.scanConfig.copy(pastedTargets = text),
                isResolvingTargets = text.isNotBlank(),
            )
        }
        viewModelScope.launch { settings.setScanPastedTargets(text) }

        targetParseJob?.cancel()
        targetParseJob = viewModelScope.launch(Dispatchers.IO) {
            if (text.isBlank()) {
                _state.update {
                    it.copy(
                        targetPreview = null,
                        isResolvingTargets = false,
                        scanConfig = it.scanConfig.copy(explicitIps = emptyList()),
                    )
                }
                return@launch
            }
            val preview = com.ahoura.asha_scanner_ip.core.ipsrc.TargetParser.parse(text, resolveDomains = true)
            _state.update {
                it.copy(
                    targetPreview = preview,
                    isResolvingTargets = false,
                    scanConfig = it.scanConfig.copy(explicitIps = preview.ips),
                )
            }
        }
    }

    fun setSniSpoofEnabled(enabled: Boolean) {
        _sniSpoofEnabled.value = enabled
        viewModelScope.launch { settings.setSniSpoofEnabled(enabled) }
    }

    fun setSniSpoofDomain(domain: String) {
        _sniSpoofDomain.value = domain
        viewModelScope.launch { settings.setSniSpoofDomain(domain) }
    }

    fun setSniSpoofOverrideIp(ip: String) {
        _sniSpoofOverrideIp.value = ip
        viewModelScope.launch { settings.setSniSpoofOverrideIp(ip) }
    }

    fun convertProfileToSpoof(rawLink: String, spoofSni: String = "speed.cloudflare.com", overrideIp: String? = null): String {
        return com.ahoura.asha_scanner_ip.core.parser.ProxyParser.convertToSpoofLink(rawLink, spoofSni, overrideIp)
    }

    fun resolveDomain(domain: String) {
        viewModelScope.launch {
            _isResolvingDomain.value = true
            try {
                val res = com.ahoura.asha_scanner_ip.core.net.DomainResolver.resolve(domain)
                _domainResolveResult.value = res
            } finally {
                _isResolvingDomain.value = false
            }
        }
    }

    fun clearDomainResolveResult() {
        _domainResolveResult.value = null
    }

    fun selectCdnProvider(provider: com.ahoura.asha_scanner_ip.core.ipsrc.CdnProvider) {
        onCustomRangesChange(provider.ranges.joinToString("\n"))
        // Non-Cloudflare CDNs do not serve /cdn-cgi/trace, so switch from HTTP
        // trace mode to real TLS+SNI handshake probing automatically.
        val nextMode = if (provider == com.ahoura.asha_scanner_ip.core.ipsrc.CdnProvider.CLOUDFLARE) {
            com.ahoura.asha_scanner_ip.core.model.ProbeMode.HTTP
        } else {
            com.ahoura.asha_scanner_ip.core.model.ProbeMode.TLS
        }
        updateScanConfig { it.copy(sniOverride = provider.defaultSni, mode = nextMode) }
    }

    fun setGentle(enabled: Boolean) {
        updateScanConfig { it.copy(gentle = enabled) }
        viewModelScope.launch { settings.setScanGentle(enabled) }
    }

    fun setPhase2Only(enabled: Boolean) {
        updateScanConfig { it.copy(phase2Only = enabled) }
        viewModelScope.launch { settings.setScanPhase2Only(enabled) }
    }

    fun setAntiDpiEnabled(enabled: Boolean) {
        updateScanConfig { it.copy(antiDpi = it.antiDpi.copy(enabled = enabled)) }
        viewModelScope.launch { settings.setAntiDpiEnabled(enabled) }
    }

    fun onAntiDpiRecipeChange(recipe: String) {
        updateScanConfig { it.copy(antiDpi = it.antiDpi.copy(finalmask = recipe)) }
        viewModelScope.launch { settings.setAntiDpiFinalmask(recipe) }
    }

    fun resetAntiDpiToDefaults() {
        val suggested = com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig.suggestedValues()
        updateScanConfig { it.copy(antiDpi = suggested) }
        viewModelScope.launch {
            settings.setAntiDpiEnabled(suggested.enabled)
            settings.setAntiDpiFinalmask(suggested.finalmask)
            settings.setAntiDpiFingerprint(suggested.fingerprint)
            settings.setAntiDpiAlpn(suggested.alpn)
            settings.setAntiDpiCipherSuites(suggested.cipherSuites)
        }
    }

    fun resumeScan() {
        start(resume = true)
    }

    fun discardResume() {
        com.ahoura.asha_scanner_ip.core.engine.ScanStateStore.clear()
        _state.update { it.copy(resumeSnapshot = null) }
    }

    fun start(resume: Boolean = false) {
        val s = _state.value
        val proxy = s.parsedProxy   // may be null — modes that scan random/explicit IPs
        if (s.isScanning) return
        val snapshotToResume = if (resume) s.resumeSnapshot else null
        _state.update {
            it.copy(
                isScanning = true,
                resumeSnapshot = null,
                progress = ScanProgress(phase = ScanPhase.PROBING),
            )
        }
        
        // Start sub server
        viewModelScope.launch { subServer.start() }

        scanJob = viewModelScope.launch {
            var lastPersistedTopIp: String? = null
            var lastPersistedWarpPeers: List<String>? = null
            try {
                engine.scan(proxy, s.scanConfig, snapshotToResume).collect { p ->
                    val url = if (subServer.isListening) subServer.getUrl() else null
                    _state.update { it.copy(progress = p, subUrl = url) }
                    subServer.updateResults(p.best, proxy)
                    if (p.best.isNotEmpty()) {
                        val topIp = p.best.first().ip
                        if (topIp != lastPersistedTopIp) {
                            lastPersistedTopIp = topIp
                            val isWarp = com.ahoura.asha_scanner_ip.core.guard.CoreConfig.isWarpEndpoint(topIp)
                            if (isWarp) {
                                getApplication<android.app.Application>()
                                    .getSharedPreferences("settings", android.content.Context.MODE_PRIVATE)
                                    .edit().putString("clean_ip", topIp).apply()
                            }
                        }
                        val warpPeers = p.best.map { it.ip }.filter {
                            com.ahoura.asha_scanner_ip.core.guard.CoreConfig.isWarpEndpoint(it)
                        }.take(5)
                        if (warpPeers != lastPersistedWarpPeers && warpPeers.isNotEmpty()) {
                            lastPersistedWarpPeers = warpPeers
                            com.ahoura.asha_scanner_ip.core.guard.CoreConfig.ensureCleanH2Peers(
                                getApplication(),
                                warpPeers
                            )
                        }
                    }
                }
            } catch (_: Throwable) {
                // cancellation or unexpected error — handled by stop()/final state
            } finally {
                _state.update { st ->
                    if (st.progress.phase == ScanPhase.PROBING || st.progress.phase == ScanPhase.VALIDATING)
                        st.copy(isScanning = false, progress = st.progress.copy(phase = ScanPhase.DONE))
                    else st.copy(isScanning = false)
                }
            }
        }
    }

    fun stop() {
        scanJob?.cancel()
        scanJob = null
        subServer.stop()
        val snapshot = com.ahoura.asha_scanner_ip.core.engine.ScanStateStore.load()
        _state.update {
            it.copy(
                isScanning = false,
                subUrl = null,
                resumeSnapshot = snapshot,
                progress = it.progress.copy(phase = ScanPhase.CANCELLED),
            )
        }
    }

    override fun onCleared() {
        subServer.stop()
    }

    fun reset() {
        stop()
        _state.update {
            it.copy(
                progress = ScanProgress(),
                testIpsText = "",
                scanConfig = it.scanConfig.copy(explicitIps = emptyList()),
            )
        }
    }

    /** Configure defaults for Quick Scan (ensures explicit test IPs and custom CDN overrides are cleared). */
    fun prepareQuickScan() = updateScanConfig {
        it.copy(explicitIps = emptyList(), extraCidrs = emptyList(), sniOverride = "")
    }.also {
        _state.update { it.copy(testIpsText = "", customRangesText = "") }
    }

    /** Configure defaults for the Discover-Colos preset. */
    fun prepareDiscover() = updateScanConfig {
        it.copy(
            explicitIps = emptyList(), extraCidrs = emptyList(), sniOverride = "",
            count = 300, tries = 2, timeoutMs = 5_000,
            mode = com.ahoura.asha_scanner_ip.core.model.ProbeMode.HTTP,
            speedTest = false, top = 50, ports = listOf(443),
        )
    }.also {
        _state.update { it.copy(testIpsText = "", customRangesText = "") }
    }

    // ---- VPN Client Controller ----

    fun startVpn(context: android.content.Context) {
        val transport = selectedTransport.value
        if (transport == "custom") {
            val profile = activeProfile.value
            if (profile != null) {
                startVpn(context, profile)
            }
        } else {
            startVpnTransport(context, transport)
        }
    }

    fun startVpnTransport(context: android.content.Context, transport: String) {
        setSelectedTransport(transport)
        val isWarpTransport = transport.lowercase() in listOf("pow", "masque", "mim", "gool", "wireguard", "wom")
        val rawCandidate = _state.value.progress.best.firstOrNull()?.ip
            ?: context.getSharedPreferences("settings", android.content.Context.MODE_PRIVATE).getString("clean_ip", null)?.trim()
        val cleanIp = if (isWarpTransport) {
            rawCandidate?.takeIf { com.ahoura.asha_scanner_ip.core.guard.CoreConfig.isWarpEndpoint(it) }
        } else {
            rawCandidate
        }
        val isChained = when (transport.lowercase()) {
            "pow" -> true
            "psiphon" -> psiphonChained.value
            "tor" -> torChained.value
            else -> false
        }
        com.ahoura.asha_scanner_ip.core.vpn.VpnManager.startTransport(
            context,
            transport,
            cleanIp = cleanIp,
            chained = isChained,
        )
    }

    fun startVpn(context: android.content.Context, profile: com.ahoura.asha_scanner_ip.core.vpn.VpnProfile) {
        setSelectedTransport("custom")
        val relay = profile.chainViaProfileId?.let { relayId ->
            savedProfiles.value.firstOrNull { it.id == relayId }
        }
        com.ahoura.asha_scanner_ip.core.vpn.VpnManager.start(context, profile, relayProfile = relay)
    }

    fun stopVpn(context: android.content.Context) {
        com.ahoura.asha_scanner_ip.core.vpn.VpnManager.stop(context)
    }

    fun addProfile(rawLink: String, customName: String? = null, cleanIp: String? = null) {
        viewModelScope.launch {
            runCatching { configStore.addProfile(rawLink, customName, cleanIp) }
        }
    }

    /**
     * Smart importer: handles a single share link, multiple newline links,
     * Base64 link bundle, WireGuard `.conf`, raw Xray JSON, OR a remote subscription URL.
     */
    fun importFromPastedText(
        rawText: String,
        customName: String? = null,
        onComplete: (Int, Boolean) -> Unit = { _, _ -> },
    ) {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            onComplete(0, false)
            return
        }
        if (ProxyParser.looksLikeSubscriptionUrl(trimmed)) {
            addAndFetchSubscription(trimmed, customName) { count ->
                onComplete(count, true)
            }
            return
        }
        viewModelScope.launch {
            val links = ProxyParser.extractImportableConfigs(trimmed)
            val count = configStore.addProfilesBatch(links, customName)
            onComplete(count, false)
        }
    }

    fun setChainViaProfile(profileId: String, relayProfileId: String?) {
        viewModelScope.launch {
            configStore.setChainViaProfile(profileId, relayProfileId)
        }
    }

    // ── Subscriptions (ZedSecure-grade header, multi-UA & auto-sync support) ─

    fun addAndFetchSubscription(
        url: String,
        customName: String? = null,
        customUserAgent: String? = null,
        onDone: (Int) -> Unit = {},
    ) {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("http://", ignoreCase = true) && !cleanUrl.startsWith("https://", ignoreCase = true)) {
            _subStatusMessage.value = "Invalid URL (must start with http:// or https://)"
            onDone(0)
            return
        }
        val cleanUa = customUserAgent?.trim().orEmpty()
        val existing = subscriptions.value.firstOrNull { it.url.equals(cleanUrl, ignoreCase = true) }
        val sub = existing?.copy(
            name = customName?.ifBlank { null } ?: existing.name,
            userAgent = cleanUa.ifBlank { existing.userAgent },
        ) ?: com.ahoura.asha_scanner_ip.core.vpn.Subscription(
            id = java.util.UUID.randomUUID().toString(),
            name = customName?.trim().orEmpty(),
            url = cleanUrl,
            userAgent = cleanUa,
        )
        refreshSubscription(sub, onDone)
    }

    fun refreshDueSubscriptionsIfNeeded() {
        val due = subscriptions.value.filter { it.isDueForRefresh() }
        if (due.isEmpty() || _isRefreshingSubs.value) return
        viewModelScope.launch {
            _isRefreshingSubs.value = true
            val activeSocks = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.activeSocksPort(getApplication())
            val newlyImported = mutableListOf<com.ahoura.asha_scanner_ip.core.vpn.VpnProfile>()
            for (sub in due) {
                runCatching {
                    val fetched = com.ahoura.asha_scanner_ip.core.vpn.SubscriptionFetcher.fetch(
                        url = sub.url,
                        socksProxyPort = activeSocks,
                        userAgent = sub.userAgent.ifBlank { null },
                    )
                    if (fetched.links.isNotEmpty()) {
                        val imported = configStore.replaceSubscriptionProfiles(sub.id, fetched.links)
                        newlyImported += imported
                        configStore.upsertSubscription(
                            sub.copy(
                                name = sub.name.ifBlank { fetched.headers.title.orEmpty() },
                                title = fetched.headers.title ?: sub.title,
                                lastUpdated = System.currentTimeMillis(),
                                serverCount = imported.size,
                                upload = fetched.headers.upload ?: sub.upload,
                                download = fetched.headers.download ?: sub.download,
                                total = fetched.headers.total ?: sub.total,
                                expireAt = fetched.headers.expireAt ?: sub.expireAt,
                                updateIntervalHours = fetched.headers.updateIntervalHours ?: sub.updateIntervalHours,
                            )
                        )
                    }
                }
            }
            _isRefreshingSubs.value = false
            if (newlyImported.isNotEmpty()) {
                pingProfilesQuietly(newlyImported)
            }
        }
    }

    fun refreshSubscription(
        sub: com.ahoura.asha_scanner_ip.core.vpn.Subscription,
        onDone: (Int) -> Unit = {},
    ) {
        viewModelScope.launch {
            _isRefreshingSubs.value = true
            _subStatusMessage.value = null
            try {
                val activeSocks = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.activeSocksPort(getApplication())
                val fetched = com.ahoura.asha_scanner_ip.core.vpn.SubscriptionFetcher.fetch(
                    url = sub.url,
                    socksProxyPort = activeSocks,
                    userAgent = sub.userAgent.ifBlank { null },
                )
                val imported = configStore.replaceSubscriptionProfiles(sub.id, fetched.links)
                val updated = sub.copy(
                    name = sub.name.ifBlank { fetched.headers.title.orEmpty() },
                    title = fetched.headers.title ?: sub.title,
                    lastUpdated = System.currentTimeMillis(),
                    serverCount = imported.size,
                    upload = fetched.headers.upload ?: sub.upload,
                    download = fetched.headers.download ?: sub.download,
                    total = fetched.headers.total ?: sub.total,
                    expireAt = fetched.headers.expireAt ?: sub.expireAt,
                    updateIntervalHours = fetched.headers.updateIntervalHours ?: sub.updateIntervalHours,
                )
                configStore.upsertSubscription(updated)
                _subStatusMessage.value = if (imported.isEmpty()) {
                    "0 servers found in subscription"
                } else {
                    "✓ ${imported.size} servers synced"
                }
                onDone(imported.size)
                // ZedSecure f642bd2: probe synced subscription servers in background
                if (imported.isNotEmpty()) {
                    viewModelScope.launch { pingProfilesQuietly(imported) }
                }
            } catch (e: Exception) {
                _subStatusMessage.value = "Fetch failed: ${e.message ?: "Network error"}"
                onDone(0)
            } finally {
                _isRefreshingSubs.value = false
            }
        }
    }

    fun refreshAllSubscriptions() {
        val list = subscriptions.value
        if (list.isEmpty() || _isRefreshingSubs.value) return
        viewModelScope.launch {
            _isRefreshingSubs.value = true
            var totalImported = 0
            var failures = 0
            val allImported = mutableListOf<com.ahoura.asha_scanner_ip.core.vpn.VpnProfile>()
            val activeSocks = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.activeSocksPort(getApplication())
            for (sub in list) {
                if (!sub.enabled) continue
                runCatching {
                    val fetched = com.ahoura.asha_scanner_ip.core.vpn.SubscriptionFetcher.fetch(
                        url = sub.url,
                        socksProxyPort = activeSocks,
                        userAgent = sub.userAgent.ifBlank { null },
                    )
                    val imported = configStore.replaceSubscriptionProfiles(sub.id, fetched.links)
                    totalImported += imported.size
                    allImported += imported
                    configStore.upsertSubscription(
                        sub.copy(
                            name = sub.name.ifBlank { fetched.headers.title.orEmpty() },
                            title = fetched.headers.title ?: sub.title,
                            lastUpdated = System.currentTimeMillis(),
                            serverCount = imported.size,
                            upload = fetched.headers.upload ?: sub.upload,
                            download = fetched.headers.download ?: sub.download,
                            total = fetched.headers.total ?: sub.total,
                            expireAt = fetched.headers.expireAt ?: sub.expireAt,
                            updateIntervalHours = fetched.headers.updateIntervalHours ?: sub.updateIntervalHours,
                        )
                    )
                }.onFailure { failures++ }
            }
            _subStatusMessage.value = if (failures > 0) {
                "✓ $totalImported servers synced ($failures failed)"
            } else {
                "✓ $totalImported servers synced"
            }
            _isRefreshingSubs.value = false
            if (allImported.isNotEmpty()) {
                viewModelScope.launch { pingProfilesQuietly(allImported) }
            }
        }
    }

    private suspend fun pingProfilesQuietly(profiles: List<com.ahoura.asha_scanner_ip.core.vpn.VpnProfile>) {
        val candidates = profiles.filter(::isProfileBuildable).take(40)
        if (candidates.isEmpty()) return
        runCatching {
            val results = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.measurePingsParallel(candidates)
            configStore.updatePingsBatch(results, sortByFastest = false)
        }
    }

    /** ZedSecure 90c5bc3: verify an Xray profile builds cleanly before Auto-Select picks it. */
    private fun isProfileBuildable(profile: com.ahoura.asha_scanner_ip.core.vpn.VpnProfile): Boolean {
        if (!profile.proxy.protocol.runsOnXray) return true
        return runCatching {
            com.ahoura.asha_scanner_ip.core.validator.XrayConfigBuilder.buildClientVpnConfig(
                proxy = profile.proxy,
                candidateIp = profile.cleanIp,
            )
        }.isSuccess
    }

    fun deleteSubscription(id: String) {
        viewModelScope.launch { configStore.deleteSubscription(id) }
    }

    fun clearSubStatus() {
        _subStatusMessage.value = null
    }

    // ── One-Tap Auto-Select Fastest Server ───────────────────────────────────

    fun testAllProfilesAndPickFastest(
        connectFastest: Boolean = false,
        context: android.content.Context? = null,
    ) {
        if (_isTestingAllProfiles.value) return
        val current = savedProfiles.value.filter(::isProfileBuildable)
        if (current.isEmpty()) {
            _autoSelectMessage.value = "No valid buildable servers found"
            return
        }
        viewModelScope.launch {
            _isTestingAllProfiles.value = true
            _autoSelectMessage.value = null
            try {
                val results = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.measurePingsParallel(current)
                configStore.updatePingsBatch(results, sortByFastest = true)
                val bestEntry = results.entries
                    .filter { it.value != null && it.value!! > 0L }
                    .minByOrNull { it.value!! }
                if (bestEntry != null) {
                    val bestProfile = current.firstOrNull { it.id == bestEntry.key }
                    if (bestProfile != null) {
                        configStore.setActiveProfileId(bestProfile.id)
                        _autoSelectMessage.value = "⚡ ${bestProfile.name} (${bestEntry.value} ms)"
                        if (connectFastest && context != null) {
                            startVpn(context, bestProfile.copy(pingMs = bestEntry.value))
                        }
                    }
                } else {
                    _autoSelectMessage.value = "No reachable servers responded"
                }
            } finally {
                _isTestingAllProfiles.value = false
            }
        }
    }

    // ── Custom Routing Rules Engine ──────────────────────────────────────────

    fun setRoutingBypassLan(enabled: Boolean) {
        viewModelScope.launch { routingStore.update { it.copy(bypassLan = enabled) } }
    }

    fun setRoutingBlockAds(enabled: Boolean) {
        viewModelScope.launch { routingStore.update { it.copy(blockAds = enabled) } }
    }

    fun setRoutingBlockBitTorrent(enabled: Boolean) {
        viewModelScope.launch { routingStore.update { it.copy(blockBitTorrent = enabled) } }
    }

    fun setRoutingBlockQuic(enabled: Boolean) {
        viewModelScope.launch { routingStore.update { it.copy(blockQuic = enabled) } }
    }

    fun addRoutingRule(rule: com.ahoura.asha_scanner_ip.core.model.RoutingRule) {
        viewModelScope.launch {
            routingStore.update { it.copy(customRules = listOf(rule) + it.customRules) }
        }
    }

    fun toggleRoutingRule(ruleId: String) {
        viewModelScope.launch {
            routingStore.update { cfg ->
                cfg.copy(customRules = cfg.customRules.map { r ->
                    if (r.id == ruleId) r.copy(enabled = !r.enabled) else r
                })
            }
        }
    }

    fun deleteRoutingRule(ruleId: String) {
        viewModelScope.launch {
            routingStore.update { cfg ->
                cfg.copy(customRules = cfg.customRules.filterNot { it.id == ruleId })
            }
        }
    }

    // ── Full App Backup & Restore ────────────────────────────────────────────

    suspend fun exportBackupJson(): String {
        val snap = com.ahoura.asha_scanner_ip.data.AppBackupManager.BackupSnapshot(
            preferences = com.ahoura.asha_scanner_ip.data.AppBackupManager.PreferencesSnapshot(
                language = language.value.code,
                theme = appTheme.value.key,
                fontScale = fontScale.value.key,
                vpnBypassIr = vpnBypassIr.value,
                vpnDnsIp = vpnDnsIp.value,
                sniSpoofEnabled = _sniSpoofEnabled.value,
                sniSpoofDomain = _sniSpoofDomain.value,
                sniSpoofOverrideIp = _sniSpoofOverrideIp.value,
                antiDpiEnabled = _state.value.scanConfig.antiDpi.enabled,
            ),
            profiles = savedProfiles.value,
            subscriptions = subscriptions.value,
            activeProfileId = activeProfile.value?.id,
            routingConfig = routingConfig.value,
        )
        return com.ahoura.asha_scanner_ip.data.AppBackupManager.exportToJson(snap)
    }

    suspend fun importBackupJson(rawJson: String): Boolean {
        val snap = com.ahoura.asha_scanner_ip.data.AppBackupManager.parseFromJson(rawJson) ?: return false
        configStore.restoreFromBackup(snap.profiles, snap.subscriptions, snap.activeProfileId)
        routingStore.save(snap.routingConfig)

        val p = snap.preferences
        settings.setLanguage(if (p.language == Lang.FA.code) Lang.FA else Lang.EN)
        val restoredTheme = com.ahoura.asha_scanner_ip.core.model.AppTheme.entries
            .firstOrNull { it.key == p.theme } ?: com.ahoura.asha_scanner_ip.core.model.AppTheme.CYBER_NEON
        settings.setAppTheme(restoredTheme)
        val restoredFont = com.ahoura.asha_scanner_ip.core.model.FontScaleOption.entries
            .firstOrNull { it.key == p.fontScale } ?: com.ahoura.asha_scanner_ip.core.model.FontScaleOption.NORMAL
        settings.setFontScale(restoredFont)
        settings.setVpnBypassIr(p.vpnBypassIr)
        settings.setVpnDnsIp(p.vpnDnsIp)
        setSniSpoofEnabled(p.sniSpoofEnabled)
        setSniSpoofDomain(p.sniSpoofDomain)
        setSniSpoofOverrideIp(p.sniSpoofOverrideIp)
        setAntiDpiEnabled(p.antiDpiEnabled)
        return true
    }

    // ── Tor Manual Bridges ───────────────────────────────────────────────────

    fun saveTorManualBridges(text: String): Boolean {
        val err = com.ahoura.asha_scanner_ip.core.guard.TorManualBridges.validate(text)
        _torManualBridgeError.value = err
        if (err != null) return false
        com.ahoura.asha_scanner_ip.core.guard.TorManualBridges.save(getApplication(), text)
        _torManualBridges.value = text.trim()
        setTorMode("manual")
        return true
    }

    fun clearTorManualBridges() {
        com.ahoura.asha_scanner_ip.core.guard.TorManualBridges.save(getApplication(), "")
        _torManualBridges.value = ""
        _torManualBridgeError.value = null
        if (torMode.value == "manual") setTorMode("auto")
    }

    fun updateProfile(profile: com.ahoura.asha_scanner_ip.core.vpn.VpnProfile) {
        viewModelScope.launch { configStore.updateProfile(profile) }
    }

    fun deleteProfile(id: String) {
        viewModelScope.launch { configStore.deleteProfile(id) }
    }

    fun setActiveProfile(id: String) {
        viewModelScope.launch { configStore.setActiveProfileId(id) }
    }

    fun updateCleanIp(profileId: String, cleanIp: String?) {
        viewModelScope.launch { configStore.updateCleanIp(profileId, cleanIp) }
    }

    fun measurePing(profile: com.ahoura.asha_scanner_ip.core.vpn.VpnProfile) {
        viewModelScope.launch {
            val ms = com.ahoura.asha_scanner_ip.core.vpn.VpnManager.measurePing(profile)
            configStore.updatePing(profile.id, ms)
        }
    }

    fun setVpnBypassIr(value: Boolean) {
        viewModelScope.launch { settings.setVpnBypassIr(value) }
    }

    fun connectWithScannedIp(context: android.content.Context, cleanIp: String, proxy: ProxyConfig?) {
        viewModelScope.launch {
            val p = proxy ?: _state.value.parsedProxy ?: return@launch
            val profile = configStore.addProfile(
                rawLink = p.raw,
                customName = "${p.protocol.scheme.uppercase()} - $cleanIp",
                cleanIp = cleanIp,
            )
            startVpn(context, profile)
        }
    }

    fun refreshWarpKeys() {
        viewModelScope.launch(Dispatchers.IO) {
            _warpKeysStatus.value = com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.getAllKeysStatus(getApplication())
        }
    }

    fun renewAllWarpKeys() {
        if (_isRenewingWarpKeys.value) return
        viewModelScope.launch {
            _isRenewingWarpKeys.value = true
            _warpKeyRenewalMessage.value = "Provisioning Cloudflare WARP credentials…"
            val ok = com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.renewAllKeys(getApplication()) { msg ->
                _warpKeyRenewalMessage.value = msg
            }
            refreshWarpKeys()
            _isRenewingWarpKeys.value = false
            if (ok) {
                _warpKeyRenewalMessage.value = "Cloudflare WARP credentials verified ✓"
            }
        }
    }

    fun autoGenerateAetherConfigs() {
        viewModelScope.launch {
            configStore.addAutoAetherProfiles()
            refreshWarpKeys()
            // If any WARP key is missing, auto-provision in background
            if (_warpKeysStatus.value.any { !it.isPresent }) {
                renewAllWarpKeys()
            }
        }
    }
}
