package com.ahoura.asha_scanner_ip.ui.i18n

import androidx.compose.runtime.staticCompositionLocalOf

typealias Lang = com.ahoura.asha_scanner_ip.core.model.Lang

/**
 * All user-facing prose for the current terminal UI, resolved per language so the
 * in-app FA/EN toggle is instant. Short technical tokens (HTTP/TLS/TCP, port
 * numbers, metric column codes like MS/DL/COLO, units) are intentionally kept
 * identical across languages — they read the same to Persian proxy users and
 * keep the cyberpunk look consistent.
 */
interface AppStrings {
    // Home
    val homeSubtitle: String
    val quickScan: String
    val quickScanDesc: String
    val customScan: String
    val customScanDesc: String
    val testIps: String
    val testIpsDesc: String
    val discoverColos: String
    val discoverColosDesc: String
    val telegramChannel: String
    val join: String
    val cfRanges: String
    val cidrs: String
    val license: String
    // Scan settings
    val count: String
    val workers: String
    val timeout: String
    val port: String
    val advancedOptions: String
    val mode: String
    val speedTest: String
    val openSiteFallback: String
    val openSiteFallbackHint: String
    val configOptional: String
    val configPlaceholder: String
    val configParsed: String
    val configUnrecognized: String
    val startScan: String
    // Live scan
    val measuringSpeed: String
    val stabilityCheck: String
    val resolvingOpenSites: String
    val probing: String
    val cancel: String
    val fallbackBanner: String
    val healthy: String
    val probed: String
    val done: String
    val tested: String
    val elapsed: String
    val phaseHandshake: String
    val phaseThroughConfig: String
    val phaseEdgesMeasured: String
    val phaseDnsLookup: String
    val phaseFallbackEdges: String
    val radar: String
    val copyIp: String
    // Update
    val updateAvailable: String
    val updateDesc: String
    val downloadNow: String
    val later: String
    val localSub: String
    val localSubDesc: String
    val smartStop: String
    val smartStopDesc: String
    val fragment: String
    val fragmentDesc: String
    val loadIsp: String
    val mci: String
    val irancell: String
    val mokhaberat: String
    val rightel: String
    val gaming: String
    val streaming: String
    val stability: String
    val gradeS: String
    val gradeA: String
    val gradeB: String
    val gradeC: String
    val gradeLegend: String
    val gamingDesc: String
    val streamingDesc: String
    val stabilityDesc: String
    // Tiers
    val tierTurbo: String
    val tierTurboDesc: String
    val tierBalanced: String
    val tierBalancedDesc: String
    val tierThorough: String
    val tierThoroughDesc: String
    val tierStealth: String
    val tierStealthDesc: String
    val tierIronclad: String
    val tierIroncladDesc: String
    val tierCustom: String
    val tierCustomDesc: String
    // Results
    val results: String
    val healthyIpsTopShown: String
    val bestMs: String
    val copyConfigs: String
    val share: String
    val copy: String
    val scanAgain: String
    val noResults: String
    val noResultsHint: String
    val copiedConfigs: String
    val copiedIps: String
    val copiedConfigFor: String
    val copiedIp: String
    // Test IPs
    val pasteIps: String
    val loadFile: String
    val fixedSettings: String
    val startTest: String
    val ipsSuffix: String
    // Discover
    val popDiscovery: String
    val popDiscoveryDesc: String
    val specs: String
    val startDiscovery: String
    // About
    val about: String
    val aboutBlurb: String
    val telegram: String
    // Donations
    val supportTitle: String
    val supportHint: String
    val donateCopied: String
    // VPN Mode
    val vpnMode: String
    val vpnModeDesc: String
    val connect: String
    val disconnect: String
    val connecting: String
    val connected: String
    val disconnected: String
    val activeConfig: String
    val noActiveConfig: String
    val tapToSelect: String
    val testDelay: String
    val testingDelay: String
    val delayMs: String
    val cleanIpActive: String
    val directHost: String
    val cleanIpOption: String
    val cleanIpOptionDesc: String
    val manageConfigs: String
    val importConfig: String
    val pasteConfigPrompt: String
    val saveConfig: String
    val deleteConfig: String
    val select: String
    val connectWithCleanIp: String
    val vpnPermissionRequired: String
    val connectedDuration: String
    val vpnBypassIr: String
    val vpnBypassIrDesc: String
    val dnsTool: String
    val dnsToolDesc: String
    val dnsInfo: String
    val dnsTestAll: String
    val dnsTesting: String
    val dnsFastest: String
    val dnsUseFastest: String
    val dnsApplied: String
    val dnsNoAnswer: String
    val dnsStart: String
    val dnsStop: String
    val dnsResume: String
    val dnsWorkers: String
    val dnsTotal: String
    val dnsValid: String
    val dnsRejected: String
    val dnsProgress: String
    val dnsCatAll: String
    val dnsCatAntiSanction: String
    val dnsCatGlobal: String
    val dnsCatCustom: String
    val dnsAddCustom: String
    val dnsCustomName: String
    val dnsCustomIp: String
    val dnsSave: String
    val dnsImport: String
    val dnsExport: String
    val dnsImportPrompt: String
    val dnsCopiedValid: String
    val dnsDelete: String
    val dnsTargetDomain: String
    val dnsWarningHighWorkers: String
    val dnsSearchHint: String
    val dnsTabTuner: String
    val dnsTabHunter: String
    val dnsHunterTitle: String
    val dnsHunterSubtitle: String
    val dnsTargetTwitter: String
    val dnsTargetYoutube: String
    val dnsTargetCustom: String
    val dnsScopeCurated: String
    val dnsScopeIsps: String
    val dnsScopeCustom: String
    val dnsCleanNodes: String
    val dnsPoisonedNodes: String
    val dnsSecureNodes: String
    val dnsScannedNodes: String
    val dnsStartHunt: String
    val dnsStopHunt: String
    val dnsFilterAll: String
    val dnsFilterClean: String
    val dnsFilterSecure: String
    val dnsFilterPoisoned: String
    val dnsSortLatency: String
    val dnsSortName: String
    val dnsSortStatus: String
    val dnsCatSecure: String
    val dnsDohUrl: String
    val dnsSecondaryIp: String
    val dnsWebsite: String
    val dnsCopyIp: String
    val dnsCopyDoh: String
    val dnsApplyVpn: String
    val dnsSelectAll: String
    val dnsClearAll: String
    val dnsCustomCidrPrompt: String
    val dnsPoisonedWarning: String
    val dnsVerifiedClean: String
    // Appearance, Font Scaling & Theme Settings
    val secAppearanceSettings: String
    val settingsLanguage: String
    val settingsFontSize: String
    val settingsFontNormal: String
    val settingsFontLarge: String
    val settingsFontExtraLarge: String
    val settingsFontHint: String
    val settingsTheme: String
    val settingsThemeCyber: String
    val settingsThemeLight: String
    val settingsThemeOled: String
    val settingsThemeSlate: String
    val settingsThemeHint: String
    val settingsCheckUpdate: String
    val settingsCheckingUpdate: String
    val settingsUpdateAvailable: String
    val settingsUpdateLatest: String
    val settingsDownloadUpdate: String
    // StormDNS Auto-Tune (measured MTU profiles)
    val stormTune: String
    val stormTuneDesc: String
    val stormTuneRun: String
    val stormTuneStop: String
    val stormTuneAggressive: String
    val stormTuneApplied: String
    val stormTuneNeedProfile: String
    val stormTuneNeedsIdle: String
    val stormTuneActive: String
    // Asha Guard Anti-Censorship Transports & Modes
    val transportWireguard: String
    val transportWireguardDesc: String
    val transportMasque: String
    val transportMasqueDesc: String
    val transportWom: String
    val transportWomDesc: String
    val transportGool: String
    val transportGoolDesc: String
    val tlsHandshakeFragment: String
    val tlsPresetAuto: String
    val tlsPresetRecords: String
    val tlsPresetCompact: String
    val tlsPresetCustom: String
    val tlsFragmentSize: String
    val tlsFragmentDelay: String
    val tlsSplitSni: String
    val tlsEncryptedHello: String
    val tlsEchConfigList: String
    val transportPow: String
    val transportPowDesc: String
    val transportPsiphon: String
    val transportPsiphonDesc: String
    val transportTor: String
    val transportTorDesc: String
    val transportShard: String
    val transportShardDesc: String
    val transportCustom: String
    val transportCustomDesc: String
    val transportAether24: String
    val transportAether24Desc: String
    val aether24Protocol: String
    val aether24Fragment: String
    val aether24TlsFingerprint: String
    val aether24ExitVia: String
    val aether24ExitViaDesc: String
    val aether24Nat64: String
    val aether24Nat64Desc: String
    val aether24Opener: String
    val aether24Insecure: String
    val aether24Off: String
    val aether24Transport: String
    val aether24ScanMode: String
    val aether24IpVersion: String
    val aether24Noize: String
    val aether24Ech: String
    val aether24ScanGateway: String
    val aether24ScanningGateway: String
    val aether24StopScan: String
    val aether24GatewayFound: String
    val aether24DisconnectToScan: String
    val aether24AdvancedTls: String
    val aetherKeysTitle: String
    val aetherKeysDesc: String
    val aetherRenewKeys: String
    val aetherRenewing: String
    val aetherAutoConfigs: String
    val aetherAutoConfigsAdded: String
    val aetherKeyReady: String
    val aetherKeyMissing: String
    val connectionSteps: String
    val scanningAddress: String
    val rejectedNotMasque: String
    val rejectedCertRefused: String
    val rejectedCertUnknown: String
    val rejectedTimeout: String
    val rejectedReset: String
    val rejectedEof: String
    val rejectedGeneral: String
    val tryingSavedAddress: String
    val savedAddressAnswered: String
    val newCleanAddressSaved: String
    val keySaved: String
    val startingSecureTunnel: String
    val creatingDeviceVpn: String
    val routingDeviceTraffic: String
    val connectionEstablished: String
    val psiphonOverWarp: String
    val psiphonOverWarpDesc: String
    val torOverWarp: String
    val torOverWarpDesc: String
    val exitCountry: String
    val autoCountry: String
    val torBridgeMode: String
    val torBridgeAuto: String
    val torBridgeDirect: String
    val torBridgeMeek: String
    val torBridgeObfs4: String
    val torBridgeSnowflake: String
    val outerTransport: String
    val outerTransportDesc: String
    val outerAuto: String
    val tunnelType: String
    val tunnelTypeVpn: String
    val tunnelTypeVpnDesc: String
    val tunnelTypeProxy: String
    val tunnelTypeProxyDesc: String
    val lanSharing: String
    val lanSharingDesc: String
    val proxyPort: String
    val httpProxyPort: String
    val localIpAddress: String
    val killSwitch: String
    val killSwitchDesc: String
    val smartSplit: String
    val smartSplitDesc: String
    val exitIpLabel: String
    val countryLabel: String
    val bootstrapLabel: String
    val speedLabel: String
    val connectWarp: String
    val connectMasque: String
    val connectCustom: String
    val useBestCleanIpWarp: String
    val zeroTrustTitle: String
    val zeroTrustDesc: String
    val zeroTrustTeam: String
    val zeroTrustEmail: String
    val zeroTrustCode: String
    val zeroTrustSendCode: String
    val zeroTrustVerify: String
    val zeroTrustServiceToken: String
    val zeroTrustClientId: String
    val zeroTrustClientSecret: String
    val zeroTrustGateway: String
    val zeroTrustGatewayDesc: String
    val zeroTrustEnrolled: String
    val zeroTrustClear: String
    val zeroTrustOtpMode: String
    val upstreamProxy: String
    val upstreamProxyDesc: String
    val upstreamProxyPlaceholder: String
    val wiwOuter: String
    val wiwInner: String
    val wiwDesc: String
    val pinAsWarpEndpoint: String
    val endpointPinnedSuccess: String
    val cipherSuites: String
    val cipherSuitesPlaceholder: String
    val dialMode: String
    val dialModeAuto: String
    val dialModeIpv4: String
    val dialModeIpv6: String
    val unsafeFingerprint: String

    // Network Guard & Live Path
    val livePath: String
    val livePathDesc: String
    val networkGuard: String
    val quicBlocker: String
    val quicBlockerDesc: String
    val webrtcBlocker: String
    val webrtcBlockerDesc: String
    val ipv6Blocker: String
    val ipv6BlockerDesc: String
    val dnsSinkhole: String
    val dnsSinkholeDesc: String

    // Per-App Split Tunneling
    val splitTunnelTitle: String
    val splitTunnelSubtitle: String
    val splitModeAll: String
    val splitModeInclude: String
    val splitModeExclude: String
    val searchApps: String
    val showSystemApps: String
    val selectAll: String
    val deselectAll: String
    val autoSelectDomestic: String
    val appsSelected: String
    val noAppsFound: String
    val splitTunnelNoAppsWarning: String
    val perAppRouting: String
    val perAppRoutingDesc: String

    // MTU Optimizer
    val mtuOptimizerTitle: String
    val mtuOptimizerDesc: String
    val measureMtu: String
    val measuringMtu: String
    val pathMtuFound: String
    val recommendedMtu: String
    val applyMtu: String
    val mtuApplied: String
    val mtuVpnActiveWarning: String

    // Speed Test
    val speedTestTitle: String
    val speedTestSubtitle: String
    val startSpeedTest: String
    val stopSpeedTest: String
    val pingLatency: String
    val jitter: String
    val downloadSpeed: String
    val uploadSpeed: String
    val loadedPing: String
    val dataUsed: String
    val speedTesting: String
    val speedTestDone: String

    // Exit IP & Geo Lookup
    val ipLeakTitle: String
    val checkIpLocation: String
    val checkingIp: String
    val exitCheckUnavailable: String
    val warpActionsNeedWarpIp: String
    val speedTestDirectNote: String
    val ipSecure: String
    val ipLeakWarning: String
    val city: String
    val isp: String

    // SenPai v1.1 features
    val scanProfile: String
    val scanProfileFast: String
    val scanProfileFastDesc: String
    val scanProfileGentle: String
    val scanProfileGentleDesc: String
    val antiDpiTitle: String
    val antiDpiSubtitle: String
    val antiDpiRecipeLabel: String
    val suggestedValues: String
    val antiDpiValidationError: String
    val pastedTargetsTitle: String
    val pastedTargetsPlaceholder: String
    val targetPreviewCount: String
    val resolvingTargets: String
    val skippedTargets: String
    val skipReachability: String
    val skipReachabilityDesc: String
    val resumeScanBanner: String
    val resumeScanBtn: String
    val discardResumeBtn: String
    val secEssentials: String
    val secTargets: String
    val secAntiDpi: String
    val secProfile: String
    val secResults: String

    // New Simplified UI & Home Strings
    val smartVpnCardTitle: String
    val smartVpnCardSubtitle: String
    val cleanIpScanTitle: String
    val cleanIpScanSubtitle: String
    val homeToolsTitle: String
    val operatorDetected: String
    val quickConnect: String
    val quickDisconnect: String
    val vpnModeSmart: String
    val vpnModeManual: String
    val vpnSmartDesc: String
    val advancedTunnelSettings: String
    val advancedTunnelSettingsDesc: String
    val exitLocation: String
    val domesticBypassDescShort: String
    val protocolSelectorTitle: String

    // Enhanced UI & Tactical UX strings
    val dockVpn: String
    val dockHome: String
    val dockScanner: String
    val dockTools: String
    val dockSettings: String
    val latencyUltra: String
    val latencyFast: String
    val latencyNormal: String
    val latencyHigh: String
    val bestMatchForYou: String
    val trafficPathTitle: String
    val trafficPathAntiDpi: String
    val trafficPathCloudflare: String
    val trafficPathFreeWeb: String
    val tapForInspection: String
    val liveTrafficMonitor: String
    val liveSpeedRx: String
    val liveSpeedTx: String
    val liveTelemetry: String
    val copyTelemetry: String
    val telemetryTitle: String
    val telemetrySubtitle: String
    val stepRetryingTag: String
    val smartModePresetPow: String
    val smartModePresetPowDesc: String
    val smartModePresetMasque: String
    val smartModePresetMasqueDesc: String
    val smartModePresetShard: String
    val smartModePresetShardDesc: String
    val latencyQualityUltra: String
    val latencyQualityGood: String
    val latencyQualityFair: String
    val arcReactorReady: String
    val arcReactorConnecting: String
    val arcReactorSecured: String

    // SNI & CDN IP Spoofing
    val sniSpoofTitle: String
    val sniSpoofDesc: String
    val sniSpoofDomainLabel: String
    val sniSpoofDomainHint: String
    val sniSpoofOverrideIpLabel: String
    val sniSpoofOverrideIpHint: String
    val useFastestCleanIp: String
    val convertToSpoofBtn: String
    val configConvertedSuccess: String

    // Multi-CDN Scanner
    val cdnProviderTitle: String
    val cdnProviderDesc: String

    // Domain IP Resolver
    val domainResolverTitle: String
    val domainResolverSubtitle: String
    val domainInputLabel: String
    val domainInputPlaceholder: String
    val resolveDomainBtn: String
    val resolvingDomainStatus: String
    val resolvedAddressesCount: String
    val copyAllAddresses: String
    val scanResolvedIps: String
    val applyAsCleanIp: String
    val noIpsFoundForDomain: String

    // Subscriptions, Multi-Protocol, Auto-Select, Chaining, Routing & Backup
    val tabServers: String
    val tabSubscriptions: String
    val tabAddImport: String
    val autoSelectFastest: String
    val testingAllServers: String
    val supportedProtocolsHint: String
    val pasteAnythingPlaceholder: String
    val subscriptionUrlLabel: String
    val subscriptionUrlPlaceholder: String
    val subscriptionNamePlaceholder: String
    val subscriptionUserAgentPlaceholder: String
    val addSubscriptionBtn: String
    val refreshAllSubs: String
    val noSubscriptionsYet: String
    val noSubscriptionsHint: String
    val subServersCount: String
    val subExpiresInDays: String
    val subExpired: String
    val subUnlimited: String
    val chainRelayTitle: String
    val chainRelayNone: String
    val chainRelayHint: String
    val chainViaLabel: String
    val routingRulesTitle: String
    val routingRulesSubtitle: String
    val routingQuickPresets: String
    val routingBypassLan: String
    val routingBypassLanDesc: String
    val routingBlockAds: String
    val routingBlockAdsDesc: String
    val routingBlockTorrent: String
    val routingBlockTorrentDesc: String
    val routingBlockQuic: String
    val routingBlockQuicDesc: String
    val routingCustomRules: String
    val routingAddRule: String
    val routingRuleName: String
    val routingRuleTarget: String
    val routingRuleTargetHint: String
    val routingActionProxy: String
    val routingActionDirect: String
    val routingActionBlock: String
    val routingNoCustomRules: String
    val routingInvalidTarget: String
    val backupSectionTitle: String
    val backupCardDesc: String
    val backupExportBtn: String
    val backupImportBtn: String
    val backupExportSuccess: String
    val backupImportSuccess: String
    val backupImportFailed: String
    val torBridgeManual: String
    val torManualBridgesTitle: String
    val torManualBridgesHint: String
    val torManualBridgesSave: String
    val torManualBridgesClear: String
    val torManualBridgesSaved: String
    val masqueSniTitle: String
    val masqueSniSubtitle: String
    val masqueSniLabel: String
    val masqueSniCustomHint: String
    val masqueSniTestAll: String
    val masqueSniTesting: String
    val masqueSniUseFastest: String
    val masqueSniHealthy: String
    val masqueSniBlocked: String
    val masqueSniInvalid: String
    val masqueSniApply: String
    val tunEngineTitle: String
    val tunEngineDesc: String
    val tunEngineHev: String
    val tunEngineLegacy: String
    val iranBypassTitle: String
    val iranBypassDesc: String
    val mtuAutoScanTitle: String
    val mtuAutoScanDesc: String
    val shardTestDelayBtn: String
    val shardTestingDelay: String
    val shardTestDelayResult: String
    val transportLantern: String
    val lanternDesc: String
    val lanternPoolTitle: String
    val lanternPoolIran: String
    val lanternPoolGlobal: String
    val lanternDnsTitle: String
    val lanternDnsIran: String
    val lanternDnsAuto: String
    val lanternDnsGlobal: String
    val lanternArm64Only: String
    val psiphonModeTitle: String
    val psiphonModeAuto: String
    val psiphonModeCdn: String
    val psiphonCdnIpsHint: String
    val psiphonCdnSniHint: String
    val tunEngineZeptun: String
    val dnsActiveVpnDns: String
    val dnsUseBtn: String
    val dnsActiveBadge: String
    val dnsReadyState: String
    val dnsDoneState: String
    val dnsNoMatches: String
    val dnsClearFilter: String
    val dnsCancel: String
    val dnsStormLabTitle: String
    val dnsStormLabSubtitle: String
}


internal object EN : AppStrings {
    override val homeSubtitle: String = "CLOUDFLARE IP SCANNER"
    override val quickScan: String = "Quick Scan"
    override val quickScanDesc: String = "Scan random CF IPs"
    override val customScan: String = "Custom Scan"
    override val customScanDesc: String = "Configure details"
    override val testIps: String = "Test IPs"
    override val testIpsDesc: String = "Validate a list"
    override val discoverColos: String = "Discover Colos"
    override val discoverColosDesc: String = "Find reachable DCs"
    override val telegramChannel: String = "TELEGRAM CHANNEL"
    override val join: String = "JOIN →"
    override val cfRanges: String = "CF RANGES:"
    override val cidrs: String = "CIDRs"
    override val license: String = "MIT LICENSE"
    override val count: String = "Count"
    override val workers: String = "Workers"
    override val timeout: String = "Timeout"
    override val port: String = "Port"
    override val advancedOptions: String = "Advanced options"
    override val mode: String = "Mode"
    override val speedTest: String = "Speed test"
    override val openSiteFallback: String = "Open-site fallback"
    override val openSiteFallbackHint: String = "If no range IP responds, resolve open Cloudflare sites and probe their IPs"
    override val configOptional: String = "Config (optional)"
    override val configPlaceholder: String = "vless:// or trojan:// for ready configs"
    override val configParsed: String = "PARSED · SPEED TEST RUNS THROUGH THIS CONFIG"
    override val configUnrecognized: String = "✕ UNRECOGNIZED LINK · EXPECTED vless:// OR trojan://"
    override val startScan: String = "Start Scan"
    override val measuringSpeed: String = "MEASURING SPEED"
    override val stabilityCheck: String = "STABILITY RE-CHECK"
    override val resolvingOpenSites: String = "RESOLVING OPEN SITES"
    override val probing: String = "PROBING"
    override val cancel: String = "CANCEL"
    override val fallbackBanner: String = "No range IP responded — trying IPs of open Cloudflare sites"
    override val healthy: String = "HEALTHY"
    override val probed: String = "PROBED"
    override val done: String = "DONE"
    override val tested: String = "TESTED"
    override val elapsed: String = "ELAPSED"
    override val phaseHandshake: String = "PHASE 1/2 · HANDSHAKE PROBE"
    override val phaseThroughConfig: String = "THROUGH YOUR CONFIG"
    override val phaseEdgesMeasured: String = "EDGES MEASURED"
    override val phaseDnsLookup: String = "FALLBACK · DNS LOOKUP OF OPEN CF SITES"
    override val phaseFallbackEdges: String = "FALLBACK · PROBING OPEN CF SITE EDGES"
    override val radar: String = "RADAR"
    override val copyIp: String = "COPY IP"
    override val updateAvailable: String = "Update Available"
    override val updateDesc: String = "A new version (%s) is available on GitHub. Would you like to download it now?"
    override val downloadNow: String = "DOWNLOAD NOW"
    override val later: String = "LATER"
    override val localSub: String = "LOCAL SUB LINK"
    override val localSubDesc: String = "Copy this link to v2rayNG/NekoBox to auto-sync results."
    override val smartStop: String = "SMART STOP"
    override val smartStopDesc: String = "Stop scanning once enough healthy IPs are found."
    override val fragment: String = "TLS FRAGMENTATION"
    override val fragmentDesc: String = "Split packets to bypass strict SNI blocking."
    override val loadIsp: String = "LOAD ISP RANGES"
    override val mci: String = "MCI (Hamrah-e Aval)"
    override val irancell: String = "Irancell"
    override val mokhaberat: String = "Mokhaberat"
    override val rightel: String = "Rightel"
    override val gaming: String = "GAMING"
    override val streaming: String = "STREAMING"
    override val stability: String = "STABILITY"
    override val gradeS: String = "Excellent (Ping < 80ms, Speed > 20Mbps)"
    override val gradeA: String = "Great (Ping < 120ms, Speed > 10Mbps)"
    override val gradeB: String = "Good (Ping < 180ms, Speed > 3Mbps)"
    override val gradeC: String = "Fair (Other healthy IPs)"
    override val results: String = "Results"
    override val healthyIpsTopShown: String = "HEALTHY IPs · TOP %d SHOWN"
    override val bestMs: String = "BEST MS"
    override val copyConfigs: String = "COPY %d CONFIGS"
    override val share: String = "SHARE"
    override val copy: String = "COPY"
    override val scanAgain: String = "Scan Again"
    override val noResults: String = "NO WORKING IPs FOUND"
    override val noResultsHint: String = "Try more IPs, another port, or a longer timeout"
    override val copiedConfigs: String = "Copied %d ready configs"
    override val copiedIps: String = "Copied %d IPs"
    override val copiedConfigFor: String = "Copied config for %s"
    override val copiedIp: String = "Copied: %s"
    override val pasteIps: String = "Paste IPs — one per line or CSV"
    override val loadFile: String = "Load .txt / .csv"
    override val fixedSettings: String = "Fixed settings"
    override val startTest: String = "Start Test"
    override val ipsSuffix: String = "IPs"
    override val popDiscovery: String = "POP DISCOVERY"
    override val popDiscoveryDesc: String = "Probes 300 random IPv4 IPs via HTTP and groups results by Cloudflare PoP (colo). " +
        "Useful to see which data centers are reachable from your network right now."
    override val specs: String = "Specs"
    override val startDiscovery: String = "Start Discovery"
    override val about: String = "About"
    override val aboutBlurb: String = "A native Cloudflare clean-IP scanner for restricted networks — finds fast, " +
        "reachable CF edges for VLESS / Trojan configs."
    override val telegram: String = "Telegram channel"
    override val supportTitle: String = "SUPPORT THE PROJECT"
    override val supportHint: String = "Tap a wallet to copy its address"
    override val donateCopied: String = "Wallet address copied"
    override val gradeLegend: String = "QUALITY RANKING GUIDE"
    override val gamingDesc: String = "Low jitter & 0% packet loss"
    override val streamingDesc: String = "High bandwidth (15Mbps+)"
    override val stabilityDesc: String = "Reliable for long sessions"
    override val tierTurbo: String = "TURBO"
    override val tierTurboDesc: String = "Fastest discovery, TCP only"
    override val tierBalanced: String = "BALANCED"
    override val tierBalancedDesc: String = "Default optimized profile"
    override val tierThorough: String = "THOROUGH"
    override val tierThoroughDesc: String = "Deeper TLS verification"
    override val tierStealth: String = "STEALTH"
    override val tierStealthDesc: String = "Slow and careful for strict DPI"
    override val tierIronclad: String = "IRONCLAD"
    override val tierIroncladDesc: String = "Maximum reliability, full HTTP"
    override val tierCustom: String = "CUSTOM"
    override val tierCustomDesc: String = "Manual adjustments"
    // VPN Mode
    override val vpnMode: String = "VPN Client"
    override val vpnModeDesc: String = "Connect directly with proxy"
    override val connect: String = "CONNECT"
    override val disconnect: String = "DISCONNECT"
    override val connecting: String = "CONNECTING..."
    override val connected: String = "CONNECTED"
    override val disconnected: String = "DISCONNECTED"
    override val activeConfig: String = "ACTIVE PROFILE"
    override val noActiveConfig: String = "No active proxy profile"
    override val tapToSelect: String = "Tap to select or import config"
    override val testDelay: String = "PING"
    override val testingDelay: String = "..."
    override val delayMs: String = "ms"
    override val cleanIpActive: String = "CLEAN IP ATTACHED"
    override val directHost: String = "ORIGINAL HOST"
    override val cleanIpOption: String = "Attach Clean IP"
    override val cleanIpOptionDesc: String = "Tunnel through a fast Cloudflare edge IP"
    override val manageConfigs: String = "Config Profiles"
    override val importConfig: String = "IMPORT CONFIG"
    override val pasteConfigPrompt: String = "Paste vless://, trojan://, or stormdns:// share link"
    override val saveConfig: String = "SAVE CONFIG"
    override val deleteConfig: String = "Delete"
    override val select: String = "Select"
    override val connectWithCleanIp: String = "Connect with this Clean IP"
    override val vpnPermissionRequired: String = "VPN permission is required to start the tunnel"
    override val connectedDuration: String = "DURATION"
    override val vpnBypassIr: String = "Bypass Iranian Sites"
    override val vpnBypassIrDesc: String = "Local banks, government and .ir services connect directly instead of through the tunnel"
    override val dnsTool: String = "DNS Tuner"
    override val dnsToolDesc: String = "Find & apply fastest DNS"
    override val dnsInfo: String = "Probe DNS resolvers on your network and apply the fastest one to the VPN tunnel. Anti-sanction resolvers also unblock sanctioned sites for direct traffic. Takes effect on next connect."
    override val dnsTestAll: String = "TEST ALL RESOLVERS"
    override val dnsTesting: String = "TESTING"
    override val dnsFastest: String = "FASTEST"
    override val dnsUseFastest: String = "USE FASTEST"
    override val dnsApplied: String = "DNS set. Reconnect the VPN to switch."
    override val dnsNoAnswer: String = "no answer"
    override val dnsStart: String = "START"
    override val dnsStop: String = "STOP"
    override val dnsResume: String = "RESUME"
    override val dnsWorkers: String = "Workers"
    override val dnsTotal: String = "Total"
    override val dnsValid: String = "Valid"
    override val dnsRejected: String = "Rejected"
    override val dnsProgress: String = "Progress"
    override val dnsCatAll: String = "ALL"
    override val dnsCatAntiSanction: String = "ANTI-SANCTION"
    override val dnsCatGlobal: String = "GLOBAL"
    override val dnsCatCustom: String = "CUSTOM"
    override val dnsAddCustom: String = "Add Custom DNS"
    override val dnsCustomName: String = "Resolver Name"
    override val dnsCustomIp: String = "IP Address"
    override val dnsSave: String = "Save Resolver"
    override val dnsImport: String = "Import List"
    override val dnsExport: String = "Export Valid"
    override val dnsImportPrompt: String = "Paste lines of Category|Name|IP, Name|IP, or bare IP"
    override val dnsCopiedValid: String = "Working resolvers copied to clipboard"
    override val dnsDelete: String = "Delete"
    override val dnsTargetDomain: String = "Probe Target"
    override val dnsWarningHighWorkers: String = "High worker count may increase network jitter."
    override val dnsSearchHint: String = "Search name or IP..."
    override val dnsTabTuner: String = "DNS Tuner"
    override val dnsTabHunter: String = "DNS Hunter"
    override val dnsHunterTitle: String = "Clean DNS Hunter & Anti-Poisoning"
    override val dnsHunterSubtitle: String = "Hunts unpoisoned DNS cache nodes & verifies authentic IP signatures"
    override val dnsTargetTwitter: String = "X / Twitter"
    override val dnsTargetYoutube: String = "YouTube"
    override val dnsTargetCustom: String = "Custom Domain"
    override val dnsScopeCurated: String = "Curated DNS"
    override val dnsScopeIsps: String = "Iran ISPs"
    override val dnsScopeCustom: String = "Custom CIDR"
    override val dnsCleanNodes: String = "Clean Nodes"
    override val dnsPoisonedNodes: String = "Poisoned"
    override val dnsSecureNodes: String = "Secure DoH"
    override val dnsScannedNodes: String = "Scanned"
    override val dnsStartHunt: String = "START HUNTING"
    override val dnsStopHunt: String = "STOP HUNTING"
    override val dnsFilterAll: String = "All"
    override val dnsFilterClean: String = "Clean"
    override val dnsFilterSecure: String = "DoH"
    override val dnsFilterPoisoned: String = "Poisoned"
    override val dnsSortLatency: String = "Sort by Latency"
    override val dnsSortName: String = "Sort by Name"
    override val dnsSortStatus: String = "Sort by Status"
    override val dnsCatSecure: String = "Secure (DoH)"
    override val dnsDohUrl: String = "DoH Endpoint"
    override val dnsSecondaryIp: String = "Secondary IP"
    override val dnsWebsite: String = "Website"
    override val dnsCopyIp: String = "Copy IP"
    override val dnsCopyDoh: String = "Copy DoH URL"
    override val dnsApplyVpn: String = "Apply as Tunnel DNS"
    override val dnsSelectAll: String = "Select All"
    override val dnsClearAll: String = "Clear"
    override val dnsCustomCidrPrompt: String = "Enter CIDR ranges (e.g. 178.22.122.0/24), one per line:"
    override val dnsPoisonedWarning: String = "Poisoned / Hijacked IP detected"
    override val dnsVerifiedClean: String = "Authentic IP Signature Verified"
    // Appearance, Font Scaling & Theme Settings
    override val secAppearanceSettings: String = "Settings & Appearance"
    override val settingsLanguage: String = "App Language"
    override val settingsFontSize: String = "Font & Text Size"
    override val settingsFontNormal: String = "Normal (100%)"
    override val settingsFontLarge: String = "Large (115%)"
    override val settingsFontExtraLarge: String = "Extra Large (130%)"
    override val settingsFontHint: String = "Improves legibility for users wearing glasses"
    override val settingsTheme: String = "Theme & Colors"
    override val settingsThemeCyber: String = "Obsidian Dark"
    override val settingsThemeLight: String = "Daylight Light"
    override val settingsThemeOled: String = "AMOLED Contrast"
    override val settingsThemeSlate: String = "Deep Slate"
    override val settingsThemeHint: String = "Switch between dark, daylight light, eye-care slate, and high-contrast AMOLED"
    override val settingsCheckUpdate: String = "Check for Updates"
    override val settingsCheckingUpdate: String = "Checking for new version..."
    override val settingsUpdateAvailable: String = "New version available"
    override val settingsUpdateLatest: String = "You are on the latest version"
    override val settingsDownloadUpdate: String = "Download Update"
    override val stormTune: String = "StormDNS Auto-Tune"
    override val stormTuneDesc: String = "Tests measured MTU profiles on your carrier and keeps the fastest one for the DNS tunnel. Needs an active StormDNS profile; run while the VPN is off."
    override val stormTuneRun: String = "RUN AUTO-TUNE"
    override val stormTuneStop: String = "STOP"
    override val stormTuneAggressive: String = "Include aggressive"
    override val stormTuneApplied: String = "Applied. Reconnect the DNS tunnel to switch."
    override val stormTuneNeedProfile: String = "Select a StormDNS / CottenDNS profile first"
    override val stormTuneNeedsIdle: String = "Disconnect the VPN before running auto-tune"
    override val stormTuneActive: String = "ACTIVE PRESET"
    // Asha Guard Anti-Censorship Transports & Modes
    override val transportWireguard: String = "WireGuard"
    override val transportWireguardDesc: String = "Fast direct UDP Noise protocol"
    override val transportMasque: String = "MASQUE"
    override val transportMasqueDesc: String = "CONNECT-IP over HTTP/3 & HTTP/2"
    override val transportWom: String = "WOM"
    override val transportWomDesc: String = "WARP WireGuard over MASQUE H2/TCP — bypasses UDP blocking"
    override val transportGool: String = "WARP-on-WARP"
    override val transportGoolDesc: String = "Double-layer WireGuard tunnel"
    override val tlsHandshakeFragment: String = "TLS Handshake Fragmentation"
    override val tlsPresetAuto: String = "Auto"
    override val tlsPresetRecords: String = "Records"
    override val tlsPresetCompact: String = "Compact"
    override val tlsPresetCustom: String = "Custom"
    override val tlsFragmentSize: String = "Fragment Size (Bytes)"
    override val tlsFragmentDelay: String = "Fragment Delay (ms)"
    override val tlsSplitSni: String = "Split Server Name (SNI)"
    override val tlsEncryptedHello: String = "Encrypted Client Hello (ECH)"
    override val tlsEchConfigList: String = "Custom Base64 ECHConfigList"
    override val transportPow: String = "Asha PoW"
    override val transportPowDesc: String = "Dual-layer stealth cloud shield with dynamic clean gateway scanning"
    override val transportPsiphon: String = "Psiphon"
    override val transportPsiphonDesc: String = "Multi-protocol ladder · 25 countries"
    override val transportTor: String = "Tor"
    override val transportTorDesc: String = "Onion routing & Lyrebird bridges"
    override val transportShard: String = "SHARD"
    override val transportShardDesc: String = "Cloudflare edge pool & TLS fragment"
    override val transportCustom: String = "Custom Proxy"
    override val transportCustomDesc: String = "VLESS / Trojan / StormDNS + Clean IP"
    override val transportAether24: String = "Aether"
    override val transportAether24Desc: String = "High-speed Aether core: foreign exit over HTTP/3, WOM exit country via NAT64, STUN opener against UDP cut-offs, multiple MASQUE SNIs, fast gateway scan and TLS fingerprint controls"
    override val aether24Protocol: String = "PROTOCOL"
    override val aether24Fragment: String = "Fragment API ClientHellos"
    override val aether24TlsFingerprint: String = "TLS FINGERPRINT (optional — blank = core default)"
    override val aether24ExitVia: String = "FOREIGN EXIT (HANDSHAKE VIA)"
    override val aether24ExitViaDesc: String = "The HTTP/3 handshake goes through Psiphon in that country, then the connection moves to your own line: the exit stays there and traffic goes direct at full speed. HTTP/3 only — not with HTTP/2 or IPv6-only. A socks5:// or http:// URL uses your own proxy instead."
    override val aether24Nat64: String = "WOM EXIT COUNTRY (NAT64)"
    override val aether24Nat64Desc: String = "The inner WireGuard hop reaches Cloudflare through a public NAT64, so the exit is in that NAT64's country. AUTO picks one; OFF dials directly."
    override val aether24Opener: String = "HTTP/3 OPENER"
    override val aether24Insecure: String = "Skip certificate checks (insecure)"
    override val aether24Off: String = "OFF"
    override val aether24Transport: String = "MASQUE TRANSPORT"
    override val aether24ScanMode: String = "GATEWAY SCAN DEPTH"
    override val aether24IpVersion: String = "IP FAMILY"
    override val aether24Noize: String = "NOIZE OBFUSCATION"
    override val aether24Ech: String = "Encrypted ClientHello (ECH auto)"
    override val aether24ScanGateway: String = "⚡ Scan Fast Gateway"
    override val aether24ScanningGateway: String = "Scanning verified gateway…"
    override val aether24StopScan: String = "Cancel"
    override val aether24GatewayFound: String = "Verified gateway saved ✓"
    override val aether24DisconnectToScan: String = "Disconnect VPN before scanning a gateway"
    override val aether24AdvancedTls: String = "Advanced TLS & API Options"
    override val aetherKeysTitle: String = "Cloudflare WARP Identities"
    override val aetherKeysDesc: String = "Cryptographic identities for WireGuard, MASQUE & WOM"
    override val aetherRenewKeys: String = "Renew Keys"
    override val aetherRenewing: String = "Provisioning WARP keys…"
    override val aetherAutoConfigs: String = "⚡ Auto-Setup Aether Profiles"
    override val aetherAutoConfigsAdded: String = "5 Aether profiles auto-generated and added ✓"
    override val aetherKeyReady: String = "Ready ✓"
    override val aetherKeyMissing: String = "Auto on connect"
    override val connectionSteps: String = "Connection steps"
    override val scanningAddress: String = "Scanning address"
    override val rejectedNotMasque: String = "Rejected: Not a MASQUE gateway"
    override val rejectedCertRefused: String = "Rejected: Device certificate refused"
    override val rejectedCertUnknown: String = "Rejected: Certificate unknown"
    override val rejectedTimeout: String = "Rejected: Timeout"
    override val rejectedReset: String = "Rejected: Connection reset"
    override val rejectedEof: String = "Rejected: Handshake incomplete"
    override val rejectedGeneral: String = "Rejected: Address declined"
    override val tryingSavedAddress: String = "Trying saved address"
    override val savedAddressAnswered: String = "Saved address answered"
    override val newCleanAddressSaved: String = "New clean address saved"
    override val keySaved: String = "Key acquired"
    override val startingSecureTunnel: String = "Starting secure tunnel"
    override val creatingDeviceVpn: String = "Creating device VPN interface"
    override val routingDeviceTraffic: String = "Routing device traffic through tunnel"
    override val connectionEstablished: String = "Connection established"
    override val psiphonOverWarp: String = "Psiphon over WARP"
    override val psiphonOverWarpDesc: String = "Tunnel Psiphon through Cloudflare WARP to bypass carrier blocks"
    override val torOverWarp: String = "Tor over WARP"
    override val torOverWarpDesc: String = "Tunnel Tor bootstrap through Cloudflare WARP"
    override val exitCountry: String = "Exit Country"
    override val autoCountry: String = "Auto (Fastest)"
    override val torBridgeMode: String = "Tor Bridge"
    override val torBridgeAuto: String = "Auto (Direct → Meek → obfs4 → Snowflake)"
    override val torBridgeDirect: String = "Direct (No bridge)"
    override val torBridgeMeek: String = "Meek (CDN-fronted)"
    override val torBridgeObfs4: String = "obfs4 (Scrambled)"
    override val torBridgeSnowflake: String = "Snowflake (WebRTC)"
    override val outerTransport: String = "WARP Outer Transport"
    override val outerTransportDesc: String = "Underlying transport for chained tunnels"
    override val outerAuto: String = "Auto (MASQUE → WireGuard → WoW)"
    override val tunnelType: String = "Tunnel Mode"
    override val tunnelTypeVpn: String = "Whole-Device VPN"
    override val tunnelTypeVpnDesc: String = "Routes all device traffic through tunnel"
    override val tunnelTypeProxy: String = "Local SOCKS5 / HTTP Proxy"
    override val tunnelTypeProxyDesc: String = "No VPN permission required. Point Telegram, browser, or PC to local port."
    override val lanSharing: String = "Share over LAN / Hotspot"
    override val lanSharingDesc: String = "Listen on 0.0.0.0 so other devices on Wi-Fi/Hotspot can use this tunnel"
    override val proxyPort: String = "SOCKS5 Port"
    override val httpProxyPort: String = "HTTP Proxy Port"
    override val localIpAddress: String = "Local Endpoint"
    override val killSwitch: String = "Kill Switch"
    override val killSwitchDesc: String = "Block all traffic if VPN disconnects unexpectedly"
    override val smartSplit: String = "Smart Split"
    override val smartSplitDesc: String = "Route Iranian sites directly with TLS fragmentation"
    override val exitIpLabel: String = "EXIT IP"
    override val countryLabel: String = "COUNTRY"
    override val bootstrapLabel: String = "BOOTSTRAP"
    override val speedLabel: String = "SPEED"
    override val connectWarp: String = "Connect via WARP"
    override val connectMasque: String = "Connect via MASQUE"
    override val connectCustom: String = "Connect Custom Proxy"
    override val useBestCleanIpWarp: String = "FASTEST CLEAN IP → WARP"
    override val zeroTrustTitle: String = "Cloudflare Zero Trust"
    override val zeroTrustDesc: String = "Authenticate with your organization team domain for dedicated, unblocked access"
    override val zeroTrustTeam: String = "Team Domain"
    override val zeroTrustEmail: String = "Email Address"
    override val zeroTrustCode: String = "6-Digit Code"
    override val zeroTrustSendCode: String = "Send Code"
    override val zeroTrustVerify: String = "Verify & Enroll"
    override val zeroTrustServiceToken: String = "Service Token"
    override val zeroTrustClientId: String = "Client ID"
    override val zeroTrustClientSecret: String = "Client Secret"
    override val zeroTrustGateway: String = "Gateway Routing"
    override val zeroTrustGatewayDesc: String = "Route DNS & HTTP through Cloudflare Gateway security policies"
    override val zeroTrustEnrolled: String = "ENROLLED"
    override val zeroTrustClear: String = "Disconnect Team"
    override val zeroTrustOtpMode: String = "Email Code (OTP)"
    override val upstreamProxy: String = "Upstream Proxy"
    override val upstreamProxyDesc: String = "Route outer tunnel through an upstream SOCKS5 or HTTP proxy"
    override val upstreamProxyPlaceholder: String = "e.g. socks5://127.0.0.1:10808 or http://127.0.0.1:8080"
    override val wiwOuter: String = "Outer Hop (IP:Port)"
    override val wiwInner: String = "Inner Hop (IP:Port)"
    override val wiwDesc: String = "Manually pin outer and inner endpoints for WARP-on-WARP double tunnel"
    override val pinAsWarpEndpoint: String = "Pin as WARP Endpoint"
    override val endpointPinnedSuccess: String = "Clean IP pinned as manual endpoint!"
    override val cipherSuites: String = "Cipher Suites"
    override val cipherSuitesPlaceholder: String = "e.g. TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
    override val dialMode: String = "Dial Mode"
    override val dialModeAuto: String = "Auto (Dual-Stack)"
    override val dialModeIpv4: String = "IPv4 Only"
    override val dialModeIpv6: String = "IPv6 Only"
    override val unsafeFingerprint: String = "Unsafe (Custom TLS)"

    // Network Guard & Live Path
    override val livePath: String = "Live Path"
    override val livePathDesc: String = "Inspect real-time traffic flow hop-by-hop"
    override val networkGuard: String = "Network Guard & Privacy"
    override val quicBlocker: String = "QUIC Blocker"
    override val quicBlockerDesc: String = "Instantly reject UDP 443 with ICMP unreachable for zero-delay TCP fallback"
    override val webrtcBlocker: String = "Anti-WebRTC Leak"
    override val webrtcBlockerDesc: String = "Drop STUN and TURN packets to prevent browser IP leaks"
    override val ipv6Blocker: String = "IPv6 Leak Shield"
    override val ipv6BlockerDesc: String = "Drop unroutable IPv6 packets on IPv4 tunnels"
    override val dnsSinkhole: String = "DNS Ad & Tracker Sinkhole"
    override val dnsSinkholeDesc: String = "Sinkhole ad and tracker queries on the TUN interface"

    // Per-App Split Tunneling
    override val splitTunnelTitle: String = "Per-App Routing"
    override val splitTunnelSubtitle: String = "Choose which apps tunnel through VPN or bypass directly"
    override val splitModeAll: String = "All Apps"
    override val splitModeInclude: String = "Only Selected Apps"
    override val splitModeExclude: String = "Exclude Selected Apps"
    override val searchApps: String = "Search apps..."
    override val showSystemApps: String = "Show system apps"
    override val selectAll: String = "Select All"
    override val deselectAll: String = "Clear"
    override val autoSelectDomestic: String = "⚡ Auto-Select Banking & Domestic Apps"
    override val appsSelected: String = "apps selected"
    override val noAppsFound: String = "No applications found"
    override val splitTunnelNoAppsWarning: String = "Select at least one app for traffic to route through VPN."
    override val perAppRouting: String = "Per-App Proxy"
    override val perAppRoutingDesc: String = "Route or exclude specific applications from the VPN tunnel"

    // MTU Optimizer
    override val mtuOptimizerTitle: String = "MTU Optimizer"
    override val mtuOptimizerDesc: String = "Discover the exact unfragmented Path MTU of your network to eliminate packet loss"
    override val measureMtu: String = "Optimize MTU"
    override val measuringMtu: String = "Probing Path MTU..."
    override val pathMtuFound: String = "Path MTU"
    override val recommendedMtu: String = "Recommended MTU"
    override val applyMtu: String = "Apply to VPN"
    override val mtuApplied: String = "Optimal MTU applied successfully!"
    override val mtuVpnActiveWarning: String = "Disconnect VPN to measure carrier link MTU accurately."

    // Speed Test
    override val speedTestTitle: String = "Speed Test"
    override val speedTestSubtitle: String = "Multi-stream throughput test via Cloudflare infrastructure"
    override val startSpeedTest: String = "Start Test"
    override val stopSpeedTest: String = "Stop"
    override val pingLatency: String = "Ping"
    override val jitter: String = "Jitter"
    override val downloadSpeed: String = "Download"
    override val uploadSpeed: String = "Upload"
    override val loadedPing: String = "Loaded Ping"
    override val dataUsed: String = "Data Used"
    override val speedTesting: String = "Testing..."
    override val speedTestDone: String = "Test Complete"

    // Exit IP & Geo Lookup
    override val ipLeakTitle: String = "Exit IP & Location"
    override val checkIpLocation: String = "Check IP"
    override val checkingIp: String = "Checking..."
    override val exitCheckUnavailable: String = "This transport has no local proxy port, so the app cannot look up the exit IP from inside the tunnel. The exit shown above comes from the tunnel itself."
    override val warpActionsNeedWarpIp: String = "WARP / MASQUE connect needs a WARP gateway address (162.159.19x.x). This is a Cloudflare CDN edge — use it with your own VLESS/Trojan config instead."
    override val speedTestDirectNote: String = "This transport has no local proxy port — the test below measures your direct connection, not the tunnel."
    override val ipSecure: String = "SECURE (Outside Iran)"
    override val ipLeakWarning: String = "DIRECT / LEAK (Inside Iran)"
    override val city: String = "City"
    override val isp: String = "ISP"

    // SenPai v1.1 features
    override val scanProfile: String = "Scan Profile"
    override val scanProfileFast: String = "Fast (Default)"
    override val scanProfileFastDesc: String = "Standard concurrency & speed for normal networks"
    override val scanProfileGentle: String = "Gentle (Safe)"
    override val scanProfileGentleDesc: String = "25 workers max, 40 probes/s, 6s timeout to prevent ISP throttling"
    override val antiDpiTitle: String = "Anti-DPI Fragmentation"
    override val antiDpiSubtitle: String = "Slices TLS ClientHello packets into fragments to bypass deep packet inspection (SNI block)"
    override val antiDpiRecipeLabel: String = "Fragmentation Recipe (JSON)"
    override val suggestedValues: String = "Suggested values"
    override val antiDpiValidationError: String = "Invalid recipe JSON syntax"
    override val pastedTargetsTitle: String = "Target List / Custom Targets"
    override val pastedTargetsPlaceholder: String = "Paste IPs, CIDRs (e.g. 104.16.0.0/24), ranges (104.16.1.1-50), or domains..."
    override val targetPreviewCount: String = "{0} targets ready ({1} domains resolved)"
    override val resolvingTargets: String = "Resolving domain targets..."
    override val skippedTargets: String = "{0} skipped / invalid"
    override val skipReachability: String = "Skip Reachability Scan"
    override val skipReachabilityDesc: String = "Bypass Phase 1 probe and test throughput on targets directly"
    override val resumeScanBanner: String = "Paused scan: {0}/{1} tested, {2} healthy found"
    override val resumeScanBtn: String = "Resume Scan"
    override val discardResumeBtn: String = "Discard"
    override val secEssentials: String = "01 / ESSENTIALS & CONFIG"
    override val secTargets: String = "02 / TARGETS & IP POOL"
    override val secAntiDpi: String = "03 / ANTI-DPI & EVASION"
    override val secProfile: String = "04 / SCAN PROFILE & PARAMS"
    override val secResults: String = "05 / RESULTS & METRICS"

    // New Simplified UI & Home Strings
    override val smartVpnCardTitle: String = "Smart VPN"
    override val smartVpnCardSubtitle: String = "Resilient anti-censorship tunnel"
    override val cleanIpScanTitle: String = "Clean IP Scanner"
    override val cleanIpScanSubtitle: String = "Find fast Cloudflare IPs for your ISP"
    override val homeToolsTitle: String = "Tools & Diagnostics"
    override val operatorDetected: String = "Network"
    override val quickConnect: String = "CONNECT"
    override val quickDisconnect: String = "DISCONNECT"
    override val vpnModeSmart: String = "Smart Auto"
    override val vpnModeManual: String = "Manual Protocols"
    override val vpnSmartDesc: String = "Asha Smart Engine automatically selects the most resilient path and protocol for your network."
    override val advancedTunnelSettings: String = "Advanced Anti-DPI & Network"
    override val advancedTunnelSettingsDesc: String = "Packet fragmentation, MTU optimizer, exit mode & security"
    override val exitLocation: String = "Exit Location"
    override val domesticBypassDescShort: String = "Direct routing for domestic banking & local sites"
    override val protocolSelectorTitle: String = "Select Communication Protocol"

    // Enhanced UI & Tactical UX strings
    override val dockVpn: String = "VPN"
    override val dockHome: String = "Dashboard"
    override val dockScanner: String = "Scanner"
    override val dockTools: String = "Tools"
    override val dockSettings: String = "Settings"
    override val latencyUltra: String = "Ultra Fast · Gaming & Stream"
    override val latencyFast: String = "High Speed · Calls & Social"
    override val latencyNormal: String = "Stable · Web Browsing"
    override val latencyHigh: String = "High Latency"
    override val bestMatchForYou: String = "Best match for your network"
    override val trafficPathTitle: String = "Live Tunnel Path"
    override val trafficPathAntiDpi: String = "Anti-DPI Shield"
    override val trafficPathCloudflare: String = "Cloudflare Edge"
    override val trafficPathFreeWeb: String = "Free Internet"
    override val tapForInspection: String = "Tap for hop-by-hop packet inspection"
    override val liveTrafficMonitor: String = "Live Traffic Wave"
    override val liveSpeedRx: String = "Download"
    override val liveSpeedTx: String = "Upload"
    override val liveTelemetry: String = "LIVE TELEMETRY"
    override val copyTelemetry: String = "Copy Telemetry Report"
    override val telemetryTitle: String = "DIAGNOSTIC TELEMETRY CONSOLE"
    override val telemetrySubtitle: String = "Real-time engine telemetry, tunnel diagnostics & packet flow"
    override val stepRetryingTag: String = "Fallback"
    override val smartModePresetPow: String = "Asha PoW (Smart)"
    override val smartModePresetPowDesc: String = "Dual-layer WARP + Psiphon; highest resilience across all carriers."
    override val smartModePresetMasque: String = "MASQUE (Ultra Fast)"
    override val smartModePresetMasqueDesc: String = "Reliable HTTP/2 (TCP) tunnel with instant HTTP/3 (QUIC) switch; low latency for browsing, YouTube & gaming."
    override val smartModePresetShard: String = "SHARD (Anti-Censorship)"
    override val smartModePresetShardDesc: String = "Distributed nodes for severe national internet disruptions."
    override val latencyQualityUltra: String = "🟢 Low Latency · Gaming & Streams"
    override val latencyQualityGood: String = "🟡 Good · Calls & Social Apps"
    override val latencyQualityFair: String = "🟠 High Latency"
    override val arcReactorReady: String = "READY TO CONNECT"
    override val arcReactorConnecting: String = "SECURING TUNNEL…"
    override val arcReactorSecured: String = "SECURE & ENCRYPTED"

    // SNI & CDN IP Spoofing
    override val sniSpoofTitle: String = "SNI & CDN IP Camouflage"
    override val sniSpoofDesc: String = "Masks TLS handshake with an unblocked domain to bypass DPI censorship while routing through CDN"
    override val sniSpoofDomainLabel: String = "Spoofed SNI Domain"
    override val sniSpoofDomainHint: String = "e.g. speed.cloudflare.com"
    override val sniSpoofOverrideIpLabel: String = "Clean CDN IP Override"
    override val sniSpoofOverrideIpHint: String = "Direct connect IP (optional)"
    override val useFastestCleanIp: String = "⚡ Use Fastest Clean IP"
    override val convertToSpoofBtn: String = "Convert to Spoof Link"
    override val configConvertedSuccess: String = "Config converted to SNI Spoof and copied!"

    // Multi-CDN Scanner
    override val cdnProviderTitle: String = "Target CDN Provider"
    override val cdnProviderDesc: String = "Select CDN to scan clean Anycast edge IPs"

    // Domain IP Resolver
    override val domainResolverTitle: String = "Domain IP Resolver"
    override val domainResolverSubtitle: String = "Resolve all Anycast IPs behind any domain & measure live latency"
    override val domainInputLabel: String = "Target Domain"
    override val domainInputPlaceholder: String = "speed.cloudflare.com, zoom.us, etc."
    override val resolveDomainBtn: String = "RESOLVE"
    override val resolvingDomainStatus: String = "Resolving DNS records and measuring latency..."
    override val resolvedAddressesCount: String = "Resolved IPs"
    override val copyAllAddresses: String = "Copy All IPs"
    override val scanResolvedIps: String = "Scan These IPs"
    override val applyAsCleanIp: String = "Apply as Clean IP"
    override val noIpsFoundForDomain: String = "No IP records found for this domain"

    // Subscriptions, Multi-Protocol, Auto-Select, Chaining, Routing & Backup
    override val tabServers: String = "Servers"
    override val tabSubscriptions: String = "Subscriptions"
    override val tabAddImport: String = "Add / Import"
    override val autoSelectFastest: String = "Auto-Select Fastest"
    override val testingAllServers: String = "Testing servers…"
    override val supportedProtocolsHint: String = "VLESS · VMess · Trojan · SS · Hysteria2 · WireGuard · Clash YAML · JSON · Sub URL"
    override val pasteAnythingPlaceholder: String = "Paste links, Clash/Mihomo YAML, Xray JSON, WireGuard .conf, or a subscription URL"
    override val subscriptionUrlLabel: String = "Subscription URL"
    override val subscriptionUrlPlaceholder: String = "https://example.com/sub/..."
    override val subscriptionNamePlaceholder: String = "Label (optional)"
    override val subscriptionUserAgentPlaceholder: String = "Custom User-Agent (optional, e.g. clash-verge/v2.2.0)"
    override val addSubscriptionBtn: String = "Add & Sync Subscription"
    override val refreshAllSubs: String = "Sync All"
    override val noSubscriptionsYet: String = "No subscriptions added"
    override val noSubscriptionsHint: String = "Add a V2Ray/Xray subscription link to sync servers and track quota & expiry."
    override val subServersCount: String = "%d servers"
    override val subExpiresInDays: String = "%d days left"
    override val subExpired: String = "Expired"
    override val subUnlimited: String = "Unlimited"
    override val chainRelayTitle: String = "2-Hop Proxy Chain (Entry Relay)"
    override val chainRelayNone: String = "Direct (No Relay)"
    override val chainRelayHint: String = "Route this server through another saved server first (e.g. Iran/CF Relay → Foreign Exit)."
    override val chainViaLabel: String = "via"
    override val routingRulesTitle: String = "Routing Rules"
    override val routingRulesSubtitle: String = "Control which traffic goes Direct, through VPN, or is Blocked"
    override val routingQuickPresets: String = "Quick Rules (1-Tap)"
    override val routingBypassLan: String = "Bypass Local Network (LAN)"
    override val routingBypassLanDesc: String = "Keep routers, printers, and local devices direct"
    override val routingBlockAds: String = "Block Ads & Trackers"
    override val routingBlockAdsDesc: String = "Block common mobile ad networks and trackers"
    override val routingBlockTorrent: String = "Block BitTorrent (P2P)"
    override val routingBlockTorrentDesc: String = "Prevent P2P traffic from leaking or tripping server limits"
    override val routingBlockQuic: String = "Block QUIC (UDP 443)"
    override val routingBlockQuicDesc: String = "Force browsers onto stable TCP/TLS when UDP is throttled"
    override val routingCustomRules: String = "Custom Domain / IP Rules"
    override val routingAddRule: String = "Add Rule"
    override val routingRuleName: String = "Rule Label"
    override val routingRuleTarget: String = "Domain, IP/CIDR, or Port"
    override val routingRuleTargetHint: String = "e.g. example.com, full:site.ir, 192.168.1.0/24, geosite:telegram"
    override val routingActionProxy: String = "Proxy"
    override val routingActionDirect: String = "Direct"
    override val routingActionBlock: String = "Block"
    override val routingNoCustomRules: String = "No custom rules yet. Tap Add Rule to route a specific site or IP."
    override val routingInvalidTarget: String = "Enter a valid domain, IP/CIDR, or supported geosite/geoip tag"
    override val backupSectionTitle: String = "Backup & Restore"
    override val backupCardDesc: String = "Save all your servers, subscriptions, routing rules, and preferences to one JSON file."
    override val backupExportBtn: String = "Export Backup"
    override val backupImportBtn: String = "Restore Backup"
    override val backupExportSuccess: String = "Backup saved successfully ✓"
    override val backupImportSuccess: String = "Backup restored successfully ✓"
    override val backupImportFailed: String = "Invalid or unreadable backup file"
    override val torBridgeManual: String = "Manual"
    override val torManualBridgesTitle: String = "Custom Tor Bridges"
    override val torManualBridgesHint: String = "Paste obfs4 / webtunnel / snowflake bridge lines (one per line)"
    override val torManualBridgesSave: String = "Save Bridges"
    override val torManualBridgesClear: String = "Clear"
    override val torManualBridgesSaved: String = "Manual bridges saved ✓"
    override val masqueSniTitle: String = "MASQUE TLS SNI"
    override val masqueSniSubtitle: String = "Floating Cloudflare-fronted SNI for MASQUE/WOM. Default chatgpt.com bypasses carrier SNI blocks."
    override val masqueSniLabel: String = "Active SNI"
    override val masqueSniCustomHint: String = "Custom domain (e.g. chatgpt.com)"
    override val masqueSniTestAll: String = "Test All 30 SNIs"
    override val masqueSniTesting: String = "Testing %d/%d…"
    override val masqueSniUseFastest: String = "Use Fastest (%s)"
    override val masqueSniHealthy: String = "%d ms"
    override val masqueSniBlocked: String = "Blocked"
    override val masqueSniInvalid: String = "Enter a valid domain name (no IP or spaces)"
    override val masqueSniApply: String = "Apply"
    override val tunEngineTitle: String = "TUN Routing Engine"
    override val tunEngineDesc: String = "Hev Tun2Socks resolves DNS locally via mapdns for instant Telegram & web loading; BadVPN is compatibility fallback."
    override val tunEngineHev: String = "Hev (Recommended)"
    override val tunEngineLegacy: String = "BadVPN Legacy"
    override val iranBypassTitle: String = "Iran Direct Bypass"
    override val iranBypassDesc: String = "Exclude Iranian IPv4 & IPv6 ranges from VPN tunnel (Android 13+)."
    override val mtuAutoScanTitle: String = "Auto-Scan MTU on Connect"
    override val mtuAutoScanDesc: String = "Measure path MTU via ICMP before each connect (adds ~5s)."
    override val shardTestDelayBtn: String = "Test SHARD Real Delay"
    override val shardTestingDelay: String = "Testing nodes %d/%d…"
    override val shardTestDelayResult: String = "%d/%d alive · fastest %d ms"
    override val transportLantern: String = "Lantern"
    override val lanternDesc: String = "Official Lantern Radiance engine with dedicated Iran server pool & AliDNS anti-DPI resolution."
    override val lanternPoolTitle: String = "Server Pool"
    override val lanternPoolIran: String = "Iran Pool"
    override val lanternPoolGlobal: String = "Global"
    override val lanternDnsTitle: String = "Direct DNS Region"
    override val lanternDnsIran: String = "Iran (AliDNS)"
    override val lanternDnsAuto: String = "Auto"
    override val lanternDnsGlobal: String = "Global"
    override val lanternArm64Only: String = "Lantern engine is available on 64-bit ARM (arm64-v8a) devices."
    override val psiphonModeTitle: String = "Psiphon Mode"
    override val psiphonModeAuto: String = "Auto Ladder"
    override val psiphonModeCdn: String = "CDN Fronting"
    override val psiphonCdnIpsHint: String = "Custom CDN Edge IPs (optional, comma-separated)"
    override val psiphonCdnSniHint: String = "Custom CDN SNI hostnames (optional)"
    override val tunEngineZeptun: String = "Zeptun"
    override val dnsActiveVpnDns: String = "Active VPN DNS"
    override val dnsUseBtn: String = "Use"
    override val dnsActiveBadge: String = "Active"
    override val dnsReadyState: String = "Ready to benchmark"
    override val dnsDoneState: String = "Benchmark complete"
    override val dnsNoMatches: String = "No resolvers match your filter"
    override val dnsClearFilter: String = "Clear filters"
    override val dnsCancel: String = "Cancel"
    override val dnsStormLabTitle: String = "StormDNS Tunnel & Auto-Tune"
    override val dnsStormLabSubtitle: String = "UDP:53 tunnel & automatic MTU profile optimizer"
}


internal object FA : AppStrings {
    override val homeSubtitle: String = "اسکنر آی‌پی کلودفلر"
    override val quickScan: String = "اسکن سریع"
    override val quickScanDesc: String = "اسکن آی‌پی‌های تصادفی کلودفلر"
    override val customScan: String = "اسکن سفارشی"
    override val customScanDesc: String = "تنظیم جزئیات"
    override val testIps: String = "تست آی‌پی"
    override val testIpsDesc: String = "بررسی یک لیست"
    override val discoverColos: String = "کشف دیتاسنترها"
    override val discoverColosDesc: String = "یافتن دیتاسنترهای در دسترس"
    override val telegramChannel: String = "کانال تلگرام"
    override val join: String = "عضویت →"
    override val cfRanges: String = "رنج‌های کلودفلر:"
    override val cidrs: String = "بلوک"
    override val license: String = "مجوز MIT"
    override val count: String = "تعداد"
    override val workers: String = "نخ‌ها"
    override val timeout: String = "مهلت زمانی"
    override val port: String = "پورت"
    override val advancedOptions: String = "تنظیمات پیشرفته"
    override val mode: String = "حالت"
    override val speedTest: String = "تست سرعت"
    override val openSiteFallback: String = "آی‌پی از سایت‌های باز"
    override val openSiteFallbackHint: String = "اگر هیچ آی‌پی از رنج جواب نداد، سایت‌های باز کلودفلر را resolve کرده و آی‌پی‌هایشان بررسی می‌شود"
    override val configOptional: String = "کانفیگ (اختیاری)"
    override val configPlaceholder: String = "vless:// یا trojan:// برای کانفیگ آماده"
    override val configParsed: String = "شناسایی شد · تست سرعت از طریق این کانفیگ انجام می‌شود"
    override val configUnrecognized: String = "✕ لینک ناشناخته · vless:// یا trojan:// انتظار می‌رفت"
    override val startScan: String = "شروع اسکن"
    override val measuringSpeed: String = "اندازه‌گیری سرعت"
    override val stabilityCheck: String = "بررسی پایداری"
    override val resolvingOpenSites: String = "یافتن سایت‌های باز"
    override val probing: String = "در حال بررسی"
    override val cancel: String = "لغو"
    override val fallbackBanner: String = "هیچ آی‌پی از رنج جواب نداد — آی‌پی سایت‌های باز کلودفلر در حال بررسی است"
    override val healthy: String = "سالم"
    override val probed: String = "بررسی‌شده"
    override val done: String = "انجام‌شده"
    override val tested: String = "تست‌شده"
    override val elapsed: String = "زمان"
    override val phaseHandshake: String = "مرحله ۱/۲ · بررسی هندشیک"
    override val phaseThroughConfig: String = "از طریق کانفیگ شما"
    override val phaseEdgesMeasured: String = "آی‌پی اندازه‌گیری‌شده"
    override val phaseDnsLookup: String = "جایگزین · جست‌وجوی DNS سایت‌های باز کلودفلر"
    override val phaseFallbackEdges: String = "جایگزین · بررسی آی‌پی سایت‌های باز کلودفلر"
    override val radar: String = "رادار"
    override val copyIp: String = "کپی آی‌پی"
    override val updateAvailable: String = "نسخه جدید در دسترس است"
    override val updateDesc: String = "نسخه جدید (%s) در گیت‌هاب در دسترس است. آیا می‌خواهید آن را دانلود کنید؟"
    override val downloadNow: String = "دانلود نسخه جدید"
    override val later: String = "بعداً"
    override val localSub: String = "لینک ساب محلی"
    override val localSubDesc: String = "این لینک را در v2rayNG یا NekoBox کپی کنید تا نتایج خودکار همگام شوند."
    override val smartStop: String = "توقف هوشمند"
    override val smartStopDesc: String = "توقف اسکن به محض پیدا شدن تعداد کافی آی‌پی سالم."
    override val fragment: String = "تکه تکه کردن (Fragment)"
    override val fragmentDesc: String = "تکه تکه کردن بسته‌ها برای دور زدن فیلترینگ شدید SNI."
    override val loadIsp: String = "بارگذاری رنج اپراتور"
    override val mci: String = "همراه اول"
    override val irancell: String = "ایرانسل"
    override val mokhaberat: String = "مخابرات"
    override val rightel: String = "رایتل"
    override val gaming: String = "گیمینگ"
    override val streaming: String = "استریم"
    override val stability: String = "پایداری"
    override val gradeS: String = "عالی (پینگ < ۸۰ms، سرعت > ۲۰Mbps)"
    override val gradeA: String = "خیلی خوب (پینگ < ۱۲۰ms، سرعت > ۱۰Mbps)"
    override val gradeB: String = "خوب (پینگ < ۱۸۰ms، سرعت > ۳Mbps)"
    override val gradeC: String = "متوسط (سایر آی‌پی‌های سالم)"
    override val results: String = "نتایج"
    override val healthyIpsTopShown: String = "آی‌پی سالم · نمایش %d مورد برتر"
    override val bestMs: String = "بهترین (ms)"
    override val copyConfigs: String = "کپی %d کانفیگ"
    override val share: String = "اشتراک"
    override val copy: String = "کپی"
    override val scanAgain: String = "اسکن دوباره"
    override val noResults: String = "هیچ آی‌پی سالمی پیدا نشد"
    override val noResultsHint: String = "آی‌پی بیشتر، پورت دیگر یا مهلت بیشتری امتحان کنید"
    override val copiedConfigs: String = "%d کانفیگ آماده کپی شد"
    override val copiedIps: String = "%d آی‌پی کپی شد"
    override val copiedConfigFor: String = "کانفیگ %s کپی شد"
    override val copiedIp: String = "کپی شد: %s"
    override val pasteIps: String = "آی‌پی‌ها را بچسبانید — هر خط یکی یا CSV"
    override val loadFile: String = "بارگذاری .txt / .csv"
    override val fixedSettings: String = "تنظیمات ثابت"
    override val startTest: String = "شروع تست"
    override val ipsSuffix: String = "آی‌پی"
    override val popDiscovery: String = "کشف دیتاسنتر"
    override val popDiscoveryDesc: String = "۳۰۰ آی‌پی تصادفی IPv4 را با HTTP بررسی می‌کند و نتایج را بر اساس دیتاسنتر کلودفلر (colo) " +
        "گروه‌بندی می‌کند. برای دیدن اینکه کدام دیتاسنترها از شبکه شما در دسترس‌اند مفید است."
    override val specs: String = "مشخصات"
    override val startDiscovery: String = "شروع کشف"
    override val about: String = "درباره"
    override val aboutBlurb: String = "یک اسکنر بومی آی‌پی تمیز کلودفلر برای شبکه‌های محدود — آی‌پی‌های سریع و در دسترس کلودفلر " +
        "را برای کانفیگ‌های VLESS / Trojan پیدا می‌کند."
    override val telegram: String = "کانال تلگرام"
    override val supportTitle: String = "حمایت از پروژه"
    override val supportHint: String = "برای کپی آدرس، روی کیف پول بزنید"
    override val donateCopied: String = "آدرس کیف پول کپی شد"
    override val gradeLegend: String = "راهنمای رتبه‌بندی کیفیت"
    override val gamingDesc: String = "پینگ پایدار و بدون پکت‌لاس"
    override val streamingDesc: String = "پهنای باند بالا (بیش از ۱۵Mbps)"
    override val stabilityDesc: String = "مناسب برای اتصال طولانی‌مدت"
    override val tierTurbo: String = "توربو"
    override val tierTurboDesc: String = "سریع‌ترین حالت، بررسی TCP"
    override val tierBalanced: String = "متعادل"
    override val tierBalancedDesc: String = "پروفایل بهینه پیش‌فرض"
    override val tierThorough: String = "دقیق"
    override val tierThoroughDesc: String = "بررسی عمیق TLS"
    override val tierStealth: String = "نامرئی"
    override val tierStealthDesc: String = "آهسته و محتاط برای فیلترینگ شدید"
    override val tierIronclad: String = "آهنین"
    override val tierIroncladDesc: String = "بیشترین پایداری، بررسی کامل HTTP"
    override val tierCustom: String = "سفارشی"
    override val tierCustomDesc: String = "تنظیمات دستی"
    // VPN Mode
    override val vpnMode: String = "اتصال وی‌پی‌ان"
    override val vpnModeDesc: String = "اتصال مستقیم و تانل پروکسی"
    override val connect: String = "اتصال"
    override val disconnect: String = "قطع اتصال"
    override val connecting: String = "در حال اتصال..."
    override val connected: String = "متصل شد"
    override val disconnected: String = "قطع شده"
    override val activeConfig: String = "پروفایل فعال"
    override val noActiveConfig: String = "هیچ کانفیگی انتخاب نشده"
    override val tapToSelect: String = "برای انتخاب یا وارد کردن کانفیگ کلیک کنید"
    override val testDelay: String = "تست پینگ"
    override val testingDelay: String = "..."
    override val delayMs: String = "میلی‌ثانیه"
    override val cleanIpActive: String = "آی‌پی تمیز فعال است"
    override val directHost: String = "هاست اصلی سرور"
    override val cleanIpOption: String = "اتصال با آی‌پی تمیز"
    override val cleanIpOptionDesc: String = "هدایت این کانفیگ از طریق لبه سریع کلودفلر"
    override val manageConfigs: String = "مدیریت کانفیگ‌ها"
    override val importConfig: String = "افزودن کانفیگ"
    override val pasteConfigPrompt: String = "لینک vless://، trojan:// یا stormdns:// را وارد کنید"
    override val saveConfig: String = "ذخیره کانفیگ"
    override val deleteConfig: String = "حذف"
    override val select: String = "انتخاب"
    override val connectWithCleanIp: String = "اتصال با این آی‌پی تمیز"
    override val vpnPermissionRequired: String = "برای برقراری تانل، مجوز وی‌پی‌ان لازم است"
    override val connectedDuration: String = "مدت اتصال"
    override val vpnBypassIr: String = "دور زدن سایت‌های ایرانی"
    override val vpnBypassIrDesc: String = "سرویس‌های داخلی مثل بانک‌ها و سایت‌های .ir مستقیم و بدون تانل وصل می‌شوند"
    override val dnsTool: String = "تنظیم‌کننده DNS"
    override val dnsToolDesc: String = "یافتن و اعمال سریع‌ترین DNS"
    override val dnsInfo: String = "رزالورهای DNS را روی شبکه‌ی خودت اندازه بگیر و سریع‌ترین را به تانل VPN اعمال کن. DNSهای تحریم‌شکن سایت‌های تحریمی را هم برای ترافیک مستقیم باز می‌کنند. با اتصال بعدی اعمال می‌شود."
    override val dnsTestAll: String = "تست همه رزالورها"
    override val dnsTesting: String = "در حال تست"
    override val dnsFastest: String = "سریع‌ترین"
    override val dnsUseFastest: String = "استفاده از سریع‌ترین"
    override val dnsApplied: String = "DNS ثبت شد. برای اعمال، VPN را دوباره وصل کنید."
    override val dnsNoAnswer: String = "بدون پاسخ"
    override val dnsStart: String = "شروع"
    override val dnsStop: String = "توقف"
    override val dnsResume: String = "ادامه"
    override val dnsWorkers: String = "ورکرها"
    override val dnsTotal: String = "کل"
    override val dnsValid: String = "معتبر"
    override val dnsRejected: String = "رد شده"
    override val dnsProgress: String = "پیشرفت"
    override val dnsCatAll: String = "همه"
    override val dnsCatAntiSanction: String = "تحریم‌شکن"
    override val dnsCatGlobal: String = "بین‌المللی"
    override val dnsCatCustom: String = "سفارشی"
    override val dnsAddCustom: String = "افزودن DNS سفارشی"
    override val dnsCustomName: String = "نام رزالور"
    override val dnsCustomIp: String = "آدرس آی‌پی"
    override val dnsSave: String = "ذخیره رزالور"
    override val dnsImport: String = "ایمپورت لیست"
    override val dnsExport: String = "کپی معتبرها"
    override val dnsImportPrompt: String = "خطوط را به صورت Name|IP یا آی‌پی تکی بچسبانید"
    override val dnsCopiedValid: String = "رزالورهای پاسخ‌دهنده در کلیپ‌بورد کپی شدند"
    override val dnsDelete: String = "حذف"
    override val dnsTargetDomain: String = "دامنه تست"
    override val dnsWarningHighWorkers: String = "تعداد زیاد ورکر ممکن است جیتر شبکه را افزایش دهد."
    override val dnsSearchHint: String = "جستجوی نام یا آی‌پی..."
    override val dnsTabTuner: String = "اسکنر و بنچمارک"
    override val dnsTabHunter: String = "شکارچی دی‌ان‌اس تمیز"
    override val dnsHunterTitle: String = "شکارچی دی‌ان‌اس ضد مسمومیت"
    override val dnsHunterSubtitle: String = "یافتن سرورهای دی‌ان‌اس بدون مسمومیت و بررسی امضای معتبر آی‌پی"
    override val dnsTargetTwitter: String = "توییتر / X"
    override val dnsTargetYoutube: String = "یوتیوب"
    override val dnsTargetCustom: String = "دامنه دلخواه"
    override val dnsScopeCurated: String = "سرورهای منتخب"
    override val dnsScopeIsps: String = "اپراتورهای ایران"
    override val dnsScopeCustom: String = "ساب‌نت دلخواه"
    override val dnsCleanNodes: String = "تمیز (بدون فیلتر)"
    override val dnsPoisonedNodes: String = "مسموم (فیلتر)"
    override val dnsSecureNodes: String = "پشتیبانی DoH"
    override val dnsScannedNodes: String = "اسکن شده"
    override val dnsStartHunt: String = "شروع شکار دی‌ان‌اس"
    override val dnsStopHunt: String = "توقف اسکن"
    override val dnsFilterAll: String = "همه"
    override val dnsFilterClean: String = "تمیز"
    override val dnsFilterSecure: String = "DoH"
    override val dnsFilterPoisoned: String = "مسموم"
    override val dnsSortLatency: String = "مرتب‌سازی بر اساس پینگ"
    override val dnsSortName: String = "مرتب‌سازی بر اساس نام"
    override val dnsSortStatus: String = "مرتب‌سازی بر اساس وضعیت"
    override val dnsCatSecure: String = "امن (DoH)"
    override val dnsDohUrl: String = "آدرس DoH"
    override val dnsSecondaryIp: String = "آی‌پی دوم"
    override val dnsWebsite: String = "وب‌سایت"
    override val dnsCopyIp: String = "کپی آی‌پی"
    override val dnsCopyDoh: String = "کپی آدرس DoH"
    override val dnsApplyVpn: String = "اعمال به عنوان DNS تونل"
    override val dnsSelectAll: String = "انتخاب همه"
    override val dnsClearAll: String = "پاک کردن"
    override val dnsCustomCidrPrompt: String = "محدوده‌های CIDR را وارد کنید (یک مورد در هر خط):"
    override val dnsPoisonedWarning: String = "پاسخ مسموم / فیلترشده توسط ISP شناسایی شد"
    override val dnsVerifiedClean: String = "امضای آی‌پی واقعی تأیید شد"
    // Appearance, Font Scaling & Theme Settings
    override val secAppearanceSettings: String = "تنظیمات و ظاهر برنامه"
    override val settingsLanguage: String = "زبان برنامه"
    override val settingsFontSize: String = "اندازه فونت و نوشته‌ها"
    override val settingsFontNormal: String = "عادی (۱۰۰٪)"
    override val settingsFontLarge: String = "بزرگ (۱۱۵٪)"
    override val settingsFontExtraLarge: String = "خیلی بزرگ (۱۳۰٪)"
    override val settingsFontHint: String = "افزایش خوانایی و وضوح متن برای افراد عینکی"
    override val settingsTheme: String = "پوسته و رنگ‌بندی"
    override val settingsThemeCyber: String = "تاریک مدرن"
    override val settingsThemeLight: String = "روشن (روز)"
    override val settingsThemeOled: String = "AMOLED کنتراست بالا"
    override val settingsThemeSlate: String = "خاکستری ملایم"
    override val settingsThemeHint: String = "انتخاب بین تم تاریک مدرن، روشن روز، خاکستری مراقبت چشم و مشکی خالص"
    override val settingsCheckUpdate: String = "بررسی به‌روزرسانی"
    override val settingsCheckingUpdate: String = "در حال بررسی نسخه جدید..."
    override val settingsUpdateAvailable: String = "نسخه جدید موجود است"
    override val settingsUpdateLatest: String = "شما از آخرین نسخه استفاده می‌کنید"
    override val settingsDownloadUpdate: String = "دانلود نسخه جدید"
    override val stormTune: String = "تنظیم خودکار StormDNS"
    override val stormTuneDesc: String = "پروفایل‌های MTU اندازه‌گیری‌شده را روی اپراتور تو تست می‌کند و سریع‌ترین را برای تونل DNS نگه می‌دارد. به یک پروفایل StormDNS فعال نیاز دارد و باید VPN خاموش باشد."
    override val stormTuneRun: String = "اجرای تنظیم خودکار"
    override val stormTuneStop: String = "توقف"
    override val stormTuneAggressive: String = "شامل حالت تهاجمی"
    override val stormTuneApplied: String = "اعمال شد. برای تغییر، تونل DNS را دوباره وصل کنید."
    override val stormTuneNeedProfile: String = "اول یک پروفایل StormDNS / CottenDNS انتخاب کنید"
    override val stormTuneNeedsIdle: String = "قبل از اجرای تنظیم خودکار، VPN را قطع کنید"
    override val stormTuneActive: String = "پروفایل فعال"
    // Asha Guard Anti-Censorship Transports & Modes
    override val transportWireguard: String = "وایرگارد"
    override val transportWireguardDesc: String = "پروتکل پرسرعت مستقیم UDP بر پایه Noise"
    override val transportMasque: String = "ماسک (MASQUE)"
    override val transportMasqueDesc: String = "دور زدن اختلال با CONNECT-IP روی HTTP/3 و HTTP/2"
    override val transportWom: String = "وایرگارد روی ماسک (WOM)"
    override val transportWomDesc: String = "حمل وایرگارد درون استریم TCP/H2 — عبور قطعی از فیلترینگ UDP"
    override val transportGool: String = "وارپ دوگانه"
    override val transportGoolDesc: String = "دو لایه تانل وایرگارد تو در تو برای فیلترینگ شدید"
    override val tlsHandshakeFragment: String = "تکه‌تکه کردن دست‌دهی TLS"
    override val tlsPresetAuto: String = "خودکار"
    override val tlsPresetRecords: String = "Records"
    override val tlsPresetCompact: String = "Compact"
    override val tlsPresetCustom: String = "سفارشی"
    override val tlsFragmentSize: String = "اندازه قطعه (بایت)"
    override val tlsFragmentDelay: String = "تأخیر ارسال (میلی‌ثانیه)"
    override val tlsSplitSni: String = "تقسیم نام سرور (SNI)"
    override val tlsEncryptedHello: String = "سلام اولیه رمزگذاری‌شده (ECH)"
    override val tlsEchConfigList: String = "لیست کانفیگ ECH (فرمت Base64)"
    override val transportPow: String = "سپر ابری PoW"
    override val transportPowDesc: String = "سپر دو لایه نامرئی با اسکن زنده و پویای سرورهای کلودفلر"
    override val transportPsiphon: String = "سایفون"
    override val transportPsiphonDesc: String = "سیستم نردبانی چند پروتکلی با ۲۵ کشور خروجی"
    override val transportTor: String = "تور (Tor)"
    override val transportTorDesc: String = "مسیریابی پیازی امن با پل‌های Lyrebird"
    override val transportShard: String = "شارد (SHARD)"
    override val transportShardDesc: String = "استخر لبه کلودفلر همراه با فرگمنت TLS"
    override val transportCustom: String = "پروکسی سفارشی"
    override val transportCustomDesc: String = "کانفیگ‌های VLESS / تروجان / StormDNS با آی‌پی تمیز"
    override val transportAether24: String = "ایتر"
    override val transportAether24Desc: String = "هسته‌ی پرسرعت Aether: آی‌پی خارجی با سرعت کامل روی HTTP/3، انتخاب کشور خروجی WOM با NAT64، شروع اتصال STUN برای دور زدن قطعی UDP، چند SNI برای MASQUE، اسکن سریع درگاه و تنظیمات فینگرپرینت TLS"
    override val aether24Protocol: String = "پروتکل"
    override val aether24Fragment: String = "فرگمنت روی درخواست‌های API"
    override val aether24TlsFingerprint: String = "فینگرپرینت TLS (اختیاری — خالی = پیش‌فرض هسته)"
    override val aether24ExitVia: String = "آی‌پی خارجی (هندشیک از طریق)"
    override val aether24ExitViaDesc: String = "هندشیک اولیه‌ی h3 از طریق سایفون در آن کشور انجام می‌شود و بعد از اتصال، مسیر به اینترنت خودتان منتقل می‌شود؛ خروجی همان کشور می‌ماند و ترافیک مستقیم و با سرعت کامل رد می‌شود. فقط روی h3 — نه h2 و نه فقط IPv6. به‌جای کد کشور می‌توانید آدرس پروکسی socks5:// یا http:// خودتان را وارد کنید."
    override val aether24Nat64: String = "کشور خروجی WOM (NAT64)"
    override val aether24Nat64Desc: String = "اتصال وایرگارد داخلی از طریق NAT64 به کلودفلر می‌رسد و آی‌پی خروجی مربوط به کشور همان NAT64 می‌شود. AUTO خودکار انتخاب می‌کند؛ OFF مستقیم وصل می‌شود."
    override val aether24Opener: String = "شروع اتصال h3 (opener)"
    override val aether24Insecure: String = "رد کردن بررسی گواهی (ناامن)"
    override val aether24Off: String = "خاموش"
    override val aether24Transport: String = "حالت انتقال MASQUE"
    override val aether24ScanMode: String = "عمق اسکن درگاه"
    override val aether24IpVersion: String = "نسخه IP"
    override val aether24Noize: String = "نویز و مبهم‌سازی (Noize)"
    override val aether24Ech: String = "رمزنگاری SNI با ECH خودکار"
    override val aether24ScanGateway: String = "⚡ اسکن سریع درگاه تمیز"
    override val aether24ScanningGateway: String = "در حال پیدا کردن و تست درگاه…"
    override val aether24StopScan: String = "توقف"
    override val aether24GatewayFound: String = "درگاه تاییدشده ذخیره شد ✓"
    override val aether24DisconnectToScan: String = "برای اسکن درگاه ابتدا VPN را قطع کنید"
    override val aether24AdvancedTls: String = "تنظیمات پیشرفته TLS و API"
    override val aetherKeysTitle: String = "کلیدهای اختصاصی کلودفلر (WARP & MASQUE)"
    override val aetherKeysDesc: String = "هویت‌های رمزنگاری برای عبور از فیلترینگ"
    override val aetherRenewKeys: String = "دریافت مجدد"
    override val aetherRenewing: String = "در حال دریافت و تایید کلیدهای کلودفلر…"
    override val aetherAutoConfigs: String = "⚡ ایجاد خودکار کانفیگ‌های Aether"
    override val aetherAutoConfigsAdded: String = "۵ کانفیگ هوشمند Aether به‌صورت خودکار اضافه شد ✓"
    override val aetherKeyReady: String = "فعال و آماده ✓"
    override val aetherKeyMissing: String = "خودکار هنگام اتصال"
    override val connectionSteps: String = "مراحل اتصال"
    override val scanningAddress: String = "اسکن آدرس"
    override val rejectedNotMasque: String = "این آدرس دروازه MASQUE نیست"
    override val rejectedCertRefused: String = "گواهی دستگاه پذیرفته نشد"
    override val rejectedCertUnknown: String = "گواهی ناشناخته"
    override val rejectedTimeout: String = "پاسخی نیامد"
    override val rejectedReset: String = "اتصال وسط دست‌دهی قطع شد"
    override val rejectedEof: String = "دست‌دهی TLS نیمه‌کاره ماند"
    override val rejectedGeneral: String = "آدرس رد شد"
    override val tryingSavedAddress: String = "امتحان آی‌پی ذخیره‌شده"
    override val savedAddressAnswered: String = "آی‌پی ذخیره‌شده پاسخ داد"
    override val newCleanAddressSaved: String = "آی‌پی تمیز جدید ذخیره شد"
    override val keySaved: String = "کلید گرفته شد"
    override val startingSecureTunnel: String = "راه‌اندازی تونل امن"
    override val creatingDeviceVpn: String = "ساخت VPN دستگاه"
    override val routingDeviceTraffic: String = "هدایت ترافیک به تونل"
    override val connectionEstablished: String = "اتصال برقرار شد"
    override val psiphonOverWarp: String = "سایفون از روی وارپ"
    override val psiphonOverWarpDesc: String = "هدایت تانل سایفون از درون کلودفلر وارپ جهت عبور از مسدودی اپراتور"
    override val torOverWarp: String = "تور از روی وارپ"
    override val torOverWarpDesc: String = "هدایت اتصال اولیه تور از درون وارپ جهت اتصال قطعی"
    override val exitCountry: String = "کشور خروجی"
    override val autoCountry: String = "خودکار (سریع‌ترین)"
    override val torBridgeMode: String = "نوع پل ارتباطی تور"
    override val torBridgeAuto: String = "خودکار (مستقیم → Meek → obfs4 → Snowflake)"
    override val torBridgeDirect: String = "مستقیم (بدون پل)"
    override val torBridgeMeek: String = "پل Meek (پشت CDN)"
    override val torBridgeObfs4: String = "پل obfs4 (تغییر الگو)"
    override val torBridgeSnowflake: String = "پل Snowflake (وب‌ارتی‌سی)"
    override val outerTransport: String = "لایه بیرونی وارپ"
    override val outerTransportDesc: String = "پروتکل لایه زیرین تانل‌های ترکیبی"
    override val outerAuto: String = "خودکار (ماسک → وایرگارد → وارپ دوگانه)"
    override val tunnelType: String = "نوع تانل"
    override val tunnelTypeVpn: String = "وی‌پی‌ان کل دستگاه"
    override val tunnelTypeVpnDesc: String = "هدایت تمام برنامه‌های گوشی از داخل تانل"
    override val tunnelTypeProxy: String = "پروکسی محلی SOCKS5 / HTTP"
    override val tunnelTypeProxyDesc: String = "بدون نیاز به مجوز وی‌پی‌ان. مناسب تلگرام، مرورگر یا اشتراک با سایر دستگاه‌ها."
    override val lanSharing: String = "اشتراک‌گذاری روی شبکه محلی و هات‌اسپات"
    override val lanSharingDesc: String = "گوش دادن روی 0.0.0.0 تا لپ‌تاپ، تلویزیون یا سایر دستگاه‌ها متصل شوند"
    override val proxyPort: String = "پورت SOCKS5"
    override val httpProxyPort: String = "پورت HTTP"
    override val localIpAddress: String = "آدرس محلی اتصال"
    override val killSwitch: String = "کیل سوییچ (Kill Switch)"
    override val killSwitchDesc: String = "قطع کامل اینترنت در صورت قطع ناگهانی وی‌پی‌ان برای حفظ امنیت"
    override val smartSplit: String = "اسپلیت هوشمند"
    override val smartSplitDesc: String = "عبور مستقیم سایت‌های داخلی با فرگمنت هوشمند TLS برای سرعت بالا"
    override val exitIpLabel: String = "آی‌پی خروجی"
    override val countryLabel: String = "کشور"
    override val bootstrapLabel: String = "پیشرفت اتصال"
    override val speedLabel: String = "سرعت"
    override val connectWarp: String = "اتصال با وارپ (WireGuard)"
    override val connectMasque: String = "اتصال با مسک (MASQUE)"
    override val connectCustom: String = "اتصال با پروکسی سفارشی"
    override val useBestCleanIpWarp: String = "سریع‌ترین آی‌پی تمیز → وارپ"
    override val zeroTrustTitle: String = "کلودفلر زیروتراست (سازمانی)"
    override val zeroTrustDesc: String = "اتصال به شبکه اختصاصی سازمان شما در کلودفلر با احراز هویت مستقیم"
    override val zeroTrustTeam: String = "دامنه تیم (Team Domain)"
    override val zeroTrustEmail: String = "آدرس ایمیل"
    override val zeroTrustCode: String = "کد ۶ رقمی ایمیل"
    override val zeroTrustSendCode: String = "ارسال کد"
    override val zeroTrustVerify: String = "تایید و ثبت‌نام"
    override val zeroTrustServiceToken: String = "توکن سرویس (Service Token)"
    override val zeroTrustClientId: String = "شناسه کلاینت (Client ID)"
    override val zeroTrustClientSecret: String = "رمز کلاینت (Client Secret)"
    override val zeroTrustGateway: String = "مسیریابی از گیت‌وی (Gateway)"
    override val zeroTrustGatewayDesc: String = "هدایت ترافیک DNS و وب از سیاست‌های امنیتی گیت‌وی کلودفلر"
    override val zeroTrustEnrolled: String = "متصل به سازمان"
    override val zeroTrustClear: String = "خروج از حساب سازمانی"
    override val zeroTrustOtpMode: String = "کد یکبارمصرف ایمیل (OTP)"
    override val upstreamProxy: String = "پروکسی بالادست (Upstream Proxy)"
    override val upstreamProxyDesc: String = "هدایت تانل بیرونی از داخل یک پروکسی محلی یا ریموت SOCKS5 / HTTP"
    override val upstreamProxyPlaceholder: String = "مثال: socks5://127.0.0.1:10808 یا http://127.0.0.1:8080"
    override val wiwOuter: String = "هاپ بیرونی (IP:Port)"
    override val wiwInner: String = "هاپ درونی (IP:Port)"
    override val wiwDesc: String = "تنظیم دستی هاپ‌های بیرونی و درونی برای تانل دوگانه WARP-on-WARP"
    override val pinAsWarpEndpoint: String = "تنظیم به عنوان اندپوینت وارپ"
    override val endpointPinnedSuccess: String = "آی‌پی تمیز به عنوان نقطه اتصال دستی ست شد!"
    override val cipherSuites: String = "مجموعه رمزنگاری (Cipher Suites)"
    override val cipherSuitesPlaceholder: String = "مثال: TLS_AES_128_GCM_SHA256:..."
    override val dialMode: String = "حالت شماره‌گیری شبکه (Dial Mode)"
    override val dialModeAuto: String = "خودکار (دوگانه)"
    override val dialModeIpv4: String = "فقط IPv4"
    override val dialModeIpv6: String = "فقط IPv6"
    override val unsafeFingerprint: String = "نامطمئن (سفارشی بدون شبیه‌سازی)"

    // Network Guard & Live Path
    override val livePath: String = "مسیر زنده شبکه"
    override val livePathDesc: String = "مشاهده جریان ترافیک و گره‌های ارتباطی به صورت گام‌به‌گام"
    override val networkGuard: String = "سپر شبکه و حریم خصوصی"
    override val quicBlocker: String = "مسدودساز هوشمند QUIC"
    override val quicBlockerDesc: String = "پاسخ فوری ICMP به UDP 443 جهت سوییچ آنی برنامه‌ها به TCP بدون معطلی"
    override val webrtcBlocker: String = "ضد نشت WebRTC"
    override val webrtcBlockerDesc: String = "مسدودسازی بسته‌های STUN و TURN جهت جلوگیری از لو رفتن آی‌پی واقعی"
    override val ipv6Blocker: String = "محافظ نشت IPv6"
    override val ipv6BlockerDesc: String = "مسدودسازی بسته‌های بدون مسیر IPv6 روی تانل‌های IPv4"
    override val dnsSinkhole: String = "حفره فیلتر تبلیغات و ردیاب‌ها"
    override val dnsSinkholeDesc: String = "پاسخ محلی 0.0.0.0 به دامنه‌های تبلیغاتی و ردیابی در رابط TUN"

    // Per-App Split Tunneling
    override val splitTunnelTitle: String = "تفکیک برنامه‌ها (Per-App)"
    override val splitTunnelSubtitle: String = "انتخاب برنامه‌هایی که از فیلترشکن عبور می‌کنند یا مستقیم متصل می‌شوند"
    override val splitModeAll: String = "کل برنامه‌ها"
    override val splitModeInclude: String = "فقط برنامه‌های انتخاب‌شده"
    override val splitModeExclude: String = "دور زدن برنامه‌های انتخاب‌شده"
    override val searchApps: String = "جستجوی برنامه..."
    override val showSystemApps: String = "نمایش برنامه‌های سیستمی"
    override val selectAll: String = "انتخاب همه"
    override val deselectAll: String = "پاک کردن"
    override val autoSelectDomestic: String = "⚡ انتخاب هوشمند بانک‌ها و برنامه‌های ایرانی"
    override val appsSelected: String = "برنامه انتخاب‌شده"
    override val noAppsFound: String = "برنامه‌ای یافت نشد"
    override val splitTunnelNoAppsWarning: String = "حداقل یک برنامه را برای عبور از فیلترشکن انتخاب کنید."
    override val perAppRouting: String = "تفکیک برنامه‌ها"
    override val perAppRoutingDesc: String = "تعیین برنامه‌های متصل به فیلترشکن یا اتصال مستقیم برنامه‌های داخلی"

    // MTU Optimizer
    override val mtuOptimizerTitle: String = "بهینه‌ساز هوشمند MTU"
    override val mtuOptimizerDesc: String = "محاسبه دقیق حداکثر اندازه پکت (Path MTU) بدون شکستگی جهت جلوگیری از افت سرعت و قطعی تانل"
    override val measureMtu: String = "محاسبه خودکار MTU"
    override val measuringMtu: String = "در حال تست بسته‌های شبکه..."
    override val pathMtuFound: String = "اندازه پکت مسیر (Path MTU)"
    override val recommendedMtu: String = "مقدار پیشنهادی"
    override val applyMtu: String = "اعمال روی فیلترشکن"
    override val mtuApplied: String = "مقدار بهینه MTU با موفقیت اعمال شد!"
    override val mtuVpnActiveWarning: String = "برای محاسبه دقیق MTU، ابتدا فیلترشکن را قطع کنید."

    // Speed Test
    override val speedTestTitle: String = "تست سرعت اینترنت"
    override val speedTestSubtitle: String = "تست چندمسیره سرعت دانلود، آپلود، پینگ و جیتر از زیرساخت کلودفلر"
    override val startSpeedTest: String = "شروع تست سرعت"
    override val stopSpeedTest: String = "توقف"
    override val pingLatency: String = "پینگ"
    override val jitter: String = "جیتر"
    override val downloadSpeed: String = "دانلود"
    override val uploadSpeed: String = "آپلود"
    override val loadedPing: String = "پینگ زیر بار"
    override val dataUsed: String = "حجم مصرفی"
    override val speedTesting: String = "در حال تست..."
    override val speedTestDone: String = "تست تکمیل شد"

    // Exit IP & Geo Lookup
    override val ipLeakTitle: String = "آی‌پی و لوکیشن خروجی"
    override val checkIpLocation: String = "بررسی آی‌پی"
    override val checkingIp: String = "در حال استعلام..."
    override val exitCheckUnavailable: String = "این روش اتصال پورت پراکسی محلی ندارد، بنابراین برنامه نمی‌تواند آی‌پی خروجی را از داخل تونل استعلام کند. آی‌پی خروجی نمایش‌داده‌شده از خود تونل گزارش شده است."
    override val warpActionsNeedWarpIp: String = "اتصال WARP / MASQUE به آدرس درگاه WARP (مثل 162.159.19x.x) نیاز دارد. این آی‌پی یک لبه‌ی CDN کلودفلر است؛ آن را با کانفیگ VLESS/Trojan خودتان استفاده کنید."
    override val speedTestDirectNote: String = "این روش اتصال پورت پراکسی محلی ندارد؛ تست زیر سرعت اتصال مستقیم شما را می‌سنجد، نه تونل را."
    override val ipSecure: String = "امن (خارج از ایران)"
    override val ipLeakWarning: String = "مستقیم / بدون محافظت (داخل ایران)"
    override val city: String = "شهر"
    override val isp: String = "ارائه‌دهنده اینترنت"

    // SenPai v1.1 features
    override val scanProfile: String = "پروفایل اسکن"
    override val scanProfileFast: String = "سریع (پیش‌فرض)"
    override val scanProfileFastDesc: String = "همزمانی و سرعت استاندارد برای شبکه‌های عادی"
    override val scanProfileGentle: String = "آرام و ملایم (ایمن)"
    override val scanProfileGentleDesc: String = "حداکثر ۲۵ ورکر، محدودیت ۴۰ پروب در ثانیه و مهلت ۶ ثانیه برای جلوگیری از اختلال و قطع ارتباط توسط اپراتور"
    override val antiDpiTitle: String = "تکه‌تکه‌سازی ضد فیلترینگ (Anti-DPI)"
    override val antiDpiSubtitle: String = "برش پکت‌های TLS ClientHello به قطعات ریز برای دور زدن فیلترینگ SNI و DPI اپراتورها"
    override val antiDpiRecipeLabel: String = "دستورالعمل قطعه‌بندی (JSON)"
    override val suggestedValues: String = "مقادیر پیشنهادی"
    override val antiDpiValidationError: String = "فرمت جیسون دستورالعمل نامعتبر است"
    override val pastedTargetsTitle: String = "لیست اهداف / آی‌پی و دامنه‌های دلخواه"
    override val pastedTargetsPlaceholder: String = "آی‌پی، رنج CIDR (مانند 104.16.0.0/24)، بازه (104.16.1.1-50) یا دامنه‌ها را وارد کنید..."
    override val targetPreviewCount: String = "{0} آدرس آماده ({1} دامنه تبدیل شد)"
    override val resolvingTargets: String = "در حال تبدیل دامنه‌ها به آی‌پی..."
    override val skippedTargets: String = "{0} مورد نامعتبر / رد شد"
    override val skipReachability: String = "رد کردن اسکن اولیه در دسترس بودن"
    override val skipReachabilityDesc: String = "پرش مستقیم به تست سرعت و دانلود بر روی اهداف وارد شده"
    override val resumeScanBanner: String = "اسکن قبلی متوقف‌شده: {0} از {1} بررسی شده، {2} سالم یافت شد"
    override val resumeScanBtn: String = "ادامه اسکن"
    override val discardResumeBtn: String = "انصراف و حذف"
    override val secEssentials: String = "۰۱ / تنظیمات اصلی و کانفیگ"
    override val secTargets: String = "۰۲ / اهداف و منبع آی‌پی"
    override val secAntiDpi: String = "۰۳ / ضد فیلترینگ و دور زدن DPI"
    override val secProfile: String = "۰۴ / پروفایل و سرعت اسکن"
    override val secResults: String = "۰۵ / نتایج و خروجی‌ها"

    // New Simplified UI & Home Strings
    override val smartVpnCardTitle: String = "وی‌پی‌ان هوشمند اَشا"
    override val smartVpnCardSubtitle: String = "اتصال پایدار و ضد فیلترینگ قدرتمند"
    override val cleanIpScanTitle: String = "اسکن هوشمند آی‌پی تمیز"
    override val cleanIpScanSubtitle: String = "یافتن سریع‌ترین آی‌پی‌های بدون فیلتر کلودفلر برای اینترنت شما"
    override val homeToolsTitle: String = "ابزارها و قابلیت‌ها"
    override val operatorDetected: String = "شبکه اینترنت"
    override val quickConnect: String = "اتصال سریع"
    override val quickDisconnect: String = "قطع اتصال"
    override val vpnModeSmart: String = "اتصال هوشمند"
    override val vpnModeManual: String = "انتخاب دستی"
    override val vpnSmartDesc: String = "سیستم هوشمند اَشا پایدارترین پروتکل و مسیر را متناسب با اپراتور شما (همراه اول، ایرانسل، مخابرات و...) به صورت خودکار انتخاب می‌کند."
    override val advancedTunnelSettings: String = "تنظیمات پیشرفته و ضد فیلترینگ"
    override val advancedTunnelSettingsDesc: String = "تکه‌تکه‌کردن بسته، بهینه‌ساز MTU، پروتکل خروجی و گارد امنیتی"
    override val exitLocation: String = "موقعیت سرور خروجی"
    override val domesticBypassDescShort: String = "سایت‌های بانکی، دولتی و داخلی بدون فیلترشکن باز شوند"
    override val protocolSelectorTitle: String = "انتخاب پروتکل ارتباطی"

    // Enhanced UI & Tactical UX strings
    override val dockVpn: String = "وی‌پی‌ان"
    override val dockHome: String = "داشبورد"
    override val dockScanner: String = "اسکنر"
    override val dockTools: String = "ابزارها"
    override val dockSettings: String = "تنظیمات"
    override val latencyUltra: String = "🚀 عالی برای گیمینگ و اینستاگرام"
    override val latencyFast: String = "⚡ پرسرعت برای تماس و تلگرام"
    override val latencyNormal: String = "🌐 پایدار و مناسب وب‌گردی"
    override val latencyHigh: String = "⚠️ تاخیر بالا"
    override val bestMatchForYou: String = "⚡ بهترین انتخاب برای شبکه شما"
    override val trafficPathTitle: String = "مسیر زنده پرواز ترافیک"
    override val trafficPathAntiDpi: String = "شیلد ضد فیلتر"
    override val trafficPathCloudflare: String = "شبکه کلودفلر"
    override val trafficPathFreeWeb: String = "اینترنت آزاد"
    override val tapForInspection: String = "لمس برای بازرسی جزء‌به‌جزء پکت‌ها"
    override val liveTrafficMonitor: String = "امواج زنده ترافیک شبکه"
    override val liveSpeedRx: String = "دانلود"
    override val liveSpeedTx: String = "آپلود"
    override val liveTelemetry: String = "تله‌متری زنده"
    override val copyTelemetry: String = "کپی گزارش عیب‌یابی"
    override val telemetryTitle: String = "کنسول تله‌متری زنده شبکه"
    override val telemetrySubtitle: String = "گزارش زنده رویدادهای هسته نیتیو، مسیر بسته‌ها و عیب‌یابی تونل"
    override val stepRetryingTag: String = "تست جایگزین"
    override val smartModePresetPow: String = "Asha PoW (هوشمند)"
    override val smartModePresetPowDesc: String = "ترکیب دو لایه وارپ و سایفون؛ بیشترین پایداری در همراه اول، ایرانسل و رایتل."
    override val smartModePresetMasque: String = "MASQUE (فوق سریع)"
    override val smartModePresetMasqueDesc: String = "اتصال پایدار HTTP/2 (TCP) با امکان تغییر به HTTP/3 (QUIC)؛ سریع و مناسب وب‌گردی، یوتیوب و گیم."
    override val smartModePresetShard: String = "SHARD (ضد اختلال)"
    override val smartModePresetShardDesc: String = "پل عبور از فیلترینگ شدید برای شرایط قطعی و اختلال سراسری اینترنت."
    override val latencyQualityUltra: String = "🟢 پینگ عالی · مناسب گیم و استریم"
    override val latencyQualityGood: String = "🟡 پینگ مناسب · وب‌گردی و پیام‌رسان"
    override val latencyQualityFair: String = "🟠 پینگ نسبتاً بالا"
    override val arcReactorReady: String = "آماده اتصال امن"
    override val arcReactorConnecting: String = "در حال برقراری امنیت…"
    override val arcReactorSecured: String = "تونل ایمن و فعال"

    // SNI & CDN IP Spoofing
    override val sniSpoofTitle: String = "استتار و تغییر SNI و CDN"
    override val sniSpoofDesc: String = "تغییر SNI در هندشیک TLS به یک دامنه مجاز و سفید جهت فریب DPI و دور زدن کامل فیلترینگ"
    override val sniSpoofDomainLabel: String = "دامنه استتار SNI"
    override val sniSpoofDomainHint: String = "مثلاً speed.cloudflare.com"
    override val sniSpoofOverrideIpLabel: String = "جایگزینی آی‌پی تمیز CDN"
    override val sniSpoofOverrideIpHint: String = "آی‌پی اتصال مستقیم (اختیاری)"
    override val useFastestCleanIp: String = "⚡ استفاده از سریع‌ترین آی‌پی تمیز"
    override val convertToSpoofBtn: String = "تبدیل به لینک اسپوف"
    override val configConvertedSuccess: String = "کانفیگ با استتار SNI آماده و در کلیپ‌بورد کپی شد!"

    // Multi-CDN Scanner
    override val cdnProviderTitle: String = "انتخاب شبکه توزیع محتوا (CDN)"
    override val cdnProviderDesc: String = "انتخاب شبکه CDN جهت اسکن آی‌پی‌های تمیز لبه"

    // Domain IP Resolver
    override val domainResolverTitle: String = "جستجو و تفکیک آی‌پی دامنه"
    override val domainResolverSubtitle: String = "یافتن تمام آی‌پی‌های Anycast پشت دامنه و بررسی پینگ مستقیم"
    override val domainInputLabel: String = "دامنه مورد نظر"
    override val domainInputPlaceholder: String = "مثلاً speed.cloudflare.com یا zoom.us"
    override val resolveDomainBtn: String = "جستجو و بررسی آی‌پی‌ها"
    override val resolvingDomainStatus: String = "در حال دریافت رکوردهای DNS و بررسی پینگ..."
    override val resolvedAddressesCount: String = "آی‌پی‌های شناسایی شده"
    override val copyAllAddresses: String = "کپی همه آی‌پی‌ها"
    override val scanResolvedIps: String = "اسکن این آی‌پی‌ها"
    override val applyAsCleanIp: String = "تنظیم به عنوان آی‌پی تمیز"
    override val noIpsFoundForDomain: String = "هیچ آی‌پی برای این دامنه یافت نشد"

    // Subscriptions, Multi-Protocol, Auto-Select, Chaining, Routing & Backup
    override val tabServers: String = "سرورها"
    override val tabSubscriptions: String = "اشتراک‌ها"
    override val tabAddImport: String = "افزودن"
    override val autoSelectFastest: String = "انتخاب خودکار سریع‌ترین"
    override val testingAllServers: String = "در حال تست سرورها…"
    override val supportedProtocolsHint: String = "پشتیبانی از VLESS · VMess · Trojan · SS · Hysteria2 · WireGuard · Clash YAML · JSON · لینک ساب"
    override val pasteAnythingPlaceholder: String = "لینک کانفیگ، فایل Clash/Mihomo YAML، Xray JSON، WireGuard یا لینک اشتراک را اینجا بچسبانید"
    override val subscriptionUrlLabel: String = "لینک اشتراک (Subscription)"
    override val subscriptionUrlPlaceholder: String = "https://example.com/sub/..."
    override val subscriptionNamePlaceholder: String = "نام دلخواه اشتراک (اختیاری)"
    override val subscriptionUserAgentPlaceholder: String = "User-Agent دلخواه (اختیاری — برای پنل‌های حساس)"
    override val addSubscriptionBtn: String = "افزودن و دریافت سرورها"
    override val refreshAllSubs: String = "بروزرسانی همه"
    override val noSubscriptionsYet: String = "هنوز اشتراکی اضافه نشده"
    override val noSubscriptionsHint: String = "لینک اشتراک V2Ray/Xray خود را اضافه کنید تا سرورها، حجم باقی‌مانده و تاریخ انقضا خودکار نمایش داده شوند."
    override val subServersCount: String = "%d سرور"
    override val subExpiresInDays: String = "%d روز باقی‌مانده"
    override val subExpired: String = "منقضی شده"
    override val subUnlimited: String = "نامحدود"
    override val chainRelayTitle: String = "زنجیره دوپله‌ای (سرور واسط)"
    override val chainRelayNone: String = "مستقیم (بدون سرور واسط)"
    override val chainRelayHint: String = "ترافیک این سرور ابتدا از طریق یک سرور دیگر عبور کند (مثلاً سرور واسط ایران/کلودفلر ← سرور خارج)."
    override val chainViaLabel: String = "از طریق"
    override val routingRulesTitle: String = "قوانین مسیریابی"
    override val routingRulesSubtitle: String = "تعیین کنید کدام سایت‌ها مستقیم، از طریق VPN یا مسدود شوند"
    override val routingQuickPresets: String = "قوانین آماده (تک‌لمسی)"
    override val routingBypassLan: String = "عبور مستقیم شبکه محلی (LAN)"
    override val routingBypassLanDesc: String = "مودم، پرینتر و دستگاه‌های شبکه داخلی بدون VPN باز شوند"
    override val routingBlockAds: String = "مسدودسازی تبلیغات و ردیاب‌ها"
    override val routingBlockAdsDesc: String = "مسدود کردن شبکه‌های رایج تبلیغات و ردیاب موبایل"
    override val routingBlockTorrent: String = "مسدودسازی تورنت (BitTorrent)"
    override val routingBlockTorrentDesc: String = "جلوگیری از عبور ترافیک P2P و محدود شدن سرور"
    override val routingBlockQuic: String = "مسدودسازی QUIC (پورت 443 UDP)"
    override val routingBlockQuicDesc: String = "اجبار مرورگر به اتصال پایدار TCP/TLS در شبکه‌های دارای اختلال UDP"
    override val routingCustomRules: String = "قوانین دلخواه دامنه و آی‌پی"
    override val routingAddRule: String = "قانون جدید"
    override val routingRuleName: String = "عنوان قانون"
    override val routingRuleTarget: String = "دامنه، آی‌پی یا رنج CIDR"
    override val routingRuleTargetHint: String = "مثلاً example.com یا full:site.ir یا 192.168.1.0/24 یا geosite:telegram"
    override val routingActionProxy: String = "از VPN"
    override val routingActionDirect: String = "مستقیم"
    override val routingActionBlock: String = "مسدود"
    override val routingNoCustomRules: String = "هنوز قانون دلخواهی ثبت نشده. با «قانون جدید» سایت یا آی‌پی دلخواه را مدیریت کنید."
    override val routingInvalidTarget: String = "یک دامنه، آی‌پی/CIDR یا تگ معتبر geosite/geoip وارد کنید"
    override val backupSectionTitle: String = "پشتیبان‌گیری و بازیابی"
    override val backupCardDesc: String = "ذخیره تمام سرورها، اشتراک‌ها، قوانین مسیریابی و تنظیمات برنامه در یک فایل JSON."
    override val backupExportBtn: String = "ذخیره بکاپ"
    override val backupImportBtn: String = "بازیابی بکاپ"
    override val backupExportSuccess: String = "فایل پشتیبان با موفقیت ذخیره شد ✓"
    override val backupImportSuccess: String = "اطلاعات با موفقیت بازیابی شد ✓"
    override val backupImportFailed: String = "فایل پشتیبان معتبر نیست"
    override val torBridgeManual: String = "دستی"
    override val torManualBridgesTitle: String = "پل‌های دستی تور (Manual Bridges)"
    override val torManualBridgesHint: String = "خطوط پل obfs4 / webtunnel / snowflake را اینجا وارد کنید (هر پل در یک خط)"
    override val torManualBridgesSave: String = "ذخیره پل‌ها"
    override val torManualBridgesClear: String = "پاک کردن"
    override val torManualBridgesSaved: String = "پل‌های دستی ذخیره شدند ✓"
    override val masqueSniTitle: String = "انتخاب SNI شناور MASQUE"
    override val masqueSniSubtitle: String = "نام دامنه TLS برای اتصال MASQUE و WOM. پیش‌فرض chatgpt.com محدودیت SNI اپراتورهای ایران را دور می‌زند."
    override val masqueSniLabel: String = "SNI فعال"
    override val masqueSniCustomHint: String = "دامنه دلخواه (مثلاً chatgpt.com)"
    override val masqueSniTestAll: String = "تست همه ۳۰ دامنه"
    override val masqueSniTesting: String = "در حال تست %d از %d…"
    override val masqueSniUseFastest: String = "انتخاب سریع‌ترین (%s)"
    override val masqueSniHealthy: String = "%d ms"
    override val masqueSniBlocked: String = "مسدود"
    override val masqueSniInvalid: String = "یک نام دامنه معتبر وارد کنید (نه آی‌پی یا فاصله)"
    override val masqueSniApply: String = "اعمال"
    override val tunEngineTitle: String = "موتور مسیریابی TUN"
    override val tunEngineDesc: String = "موتور Hev با mapdns داخلی باعث باز شدن فوری تلگرام و وب می‌شود؛ BadVPN حالت سازگاری است."
    override val tunEngineHev: String = "Hev (پیشنهادی)"
    override val tunEngineLegacy: String = "BadVPN کلاسیک"
    override val iranBypassTitle: String = "عبور مستقیم ترافیک ایران"
    override val iranBypassDesc: String = "خارج کردن رنج‌های IPv4 و IPv6 ایران از تونل VPN (اندروید ۱۳ به بالا)."
    override val mtuAutoScanTitle: String = "اسکن خودکار MTU هنگام اتصال"
    override val mtuAutoScanDesc: String = "اندازه‌گیری خودکار بهترین MTU قبل از هر اتصال (حدود ۵ ثانیه زمان می‌برد)."
    override val shardTestDelayBtn: String = "تست پینگ واقعی نودهای SHARD"
    override val shardTestingDelay: String = "تست نود %d از %d…"
    override val shardTestDelayResult: String = "%d از %d سالم · سریع‌ترین %d ms"
    override val transportLantern: String = "لنترن (Lantern)"
    override val lanternDesc: String = "موتور رسمی Lantern Radiance با استخر اختصاصی سرورهای ایران و DNS ضد فیلتر AliDNS."
    override val lanternPoolTitle: String = "استخر سرورها"
    override val lanternPoolIran: String = "سرورهای ایران"
    override val lanternPoolGlobal: String = "جهانی"
    override val lanternDnsTitle: String = "منطقه DNS مستقیم"
    override val lanternDnsIran: String = "ایران (AliDNS)"
    override val lanternDnsAuto: String = "خودکار"
    override val lanternDnsGlobal: String = "جهانی"
    override val lanternArm64Only: String = "موتور لنترن فقط روی دستگاه‌های ۶۴ بیتی ARM (arm64-v8a) در دسترس است."
    override val psiphonModeTitle: String = "حالت اتصال سایفون"
    override val psiphonModeAuto: String = "خودکار (نردبانی)"
    override val psiphonModeCdn: String = "CDN Fronting"
    override val psiphonCdnIpsHint: String = "آی‌پی‌های لبه CDN دلخواه (اختیاری، با ویرگول جدا کنید)"
    override val psiphonCdnSniHint: String = "دامنه SNI دلخواه برای CDN (اختیاری)"
    override val tunEngineZeptun: String = "Zeptun"
    override val dnsActiveVpnDns: String = "DNS فعال VPN"
    override val dnsUseBtn: String = "اعمال"
    override val dnsActiveBadge: String = "فعال"
    override val dnsReadyState: String = "آماده برای تست سرعت"
    override val dnsDoneState: String = "تست با موفقیت تکمیل شد"
    override val dnsNoMatches: String = "هیچ سرور DNS با این فیلتر پیدا نشد"
    override val dnsClearFilter: String = "پاک کردن فیلترها"
    override val dnsCancel: String = "انصراف"
    override val dnsStormLabTitle: String = "تونل StormDNS و تنظیم خودکار"
    override val dnsStormLabSubtitle: String = "تونل پورت ۵۳ و بهینه‌ساز خودکار پروفایل MTU"
}


fun stringsFor(lang: Lang): AppStrings = if (lang == Lang.FA) FA else EN

val LocalStrings = staticCompositionLocalOf<AppStrings> { EN }
val LocalLang = staticCompositionLocalOf { Lang.EN }

/** Convert ASCII digits to Persian digits for display when in Persian mode. */
fun String.localizeDigits(lang: Lang): String {
    if (lang != Lang.FA) return this
    val fa = charArrayOf('۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹')
    return buildString(length) {
        for (c in this@localizeDigits) append(if (c in '0'..'9') fa[c - '0'] else c)
    }
}
