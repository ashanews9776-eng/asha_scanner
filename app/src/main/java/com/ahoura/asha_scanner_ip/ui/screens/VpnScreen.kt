package com.ahoura.asha_scanner_ip.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Place
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.content.ContextCompat
import com.ahoura.asha_scanner_ip.core.guard.SplitTunnelSettings
import com.ahoura.asha_scanner_ip.core.vpn.VpnManager
import com.ahoura.asha_scanner_ip.core.vpn.VpnProfile
import com.ahoura.asha_scanner_ip.core.vpn.VpnStatus
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.runtime.CompositionLocalProvider
import com.ahoura.asha_scanner_ip.core.guard.ConnectionStepsStore
import com.ahoura.asha_scanner_ip.core.guard.ConnectionStep
import com.ahoura.asha_scanner_ip.core.guard.StepState
import com.ahoura.asha_scanner_ip.ui.i18n.AppStrings
import androidx.compose.foundation.layout.PaddingValues
import com.ahoura.asha_scanner_ip.ui.components.AshaVaultSheet
import com.ahoura.asha_scanner_ip.ui.components.ConfigManagerBottomSheet
import com.ahoura.asha_scanner_ip.ui.components.CyberAppBar
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.CyberToggle
import com.ahoura.asha_scanner_ip.ui.components.ExpandableCyberCard
import com.ahoura.asha_scanner_ip.ui.components.KvInput
import com.ahoura.asha_scanner_ip.ui.components.LivePathButton
import com.ahoura.asha_scanner_ip.ui.components.LivePathDialog
import com.ahoura.asha_scanner_ip.ui.components.QrScannerSheet
import com.ahoura.asha_scanner_ip.ui.components.LiveTelemetryBottomSheet
import com.ahoura.asha_scanner_ip.ui.components.MasqueSniBottomSheet
import com.ahoura.asha_scanner_ip.ui.components.CyberHaptics
import com.ahoura.asha_scanner_ip.ui.components.CyberTrafficHopHud
import com.ahoura.asha_scanner_ip.ui.components.CyberTrafficOscilloscope
import com.ahoura.asha_scanner_ip.ui.components.HumanLatencyPill
import com.ahoura.asha_scanner_ip.ui.components.LottieSonar
import com.ahoura.asha_scanner_ip.ui.components.Pill
import com.ahoura.asha_scanner_ip.ui.components.SectionLabel
import com.ahoura.asha_scanner_ip.ui.components.SegmentedModeSelector
import com.ahoura.asha_scanner_ip.ui.components.ZeroTrustBottomSheet
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalHapticFeedback
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.i18n.localizeDigits
import com.ahoura.asha_scanner_ip.ui.i18n.stringsFor
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentDim
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import com.ahoura.asha_scanner_ip.ui.theme.isLightTheme
import com.ahoura.asha_scanner_ip.ui.theme.monoFamily
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.IpFormatter
import com.ahoura.asha_scanner_ip.core.guard.PsiphonRegions
import com.ahoura.asha_scanner_ip.core.guard.TorManager
import com.ahoura.asha_scanner_ip.core.guard.TorRegions
import com.ahoura.asha_scanner_ip.core.guard.TlsFragmentMode

import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import com.ahoura.asha_scanner_ip.core.net.GeoInfo
import com.ahoura.asha_scanner_ip.core.net.GeoLookup
import com.ahoura.asha_scanner_ip.core.net.MtuOptimizer
import com.ahoura.asha_scanner_ip.core.net.MtuResult
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope

private fun Context.findActivity(): Activity? {
    var ctx = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
}

@Composable
fun VpnScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
    onSplitTunnel: () -> Unit = {},
    onSpeedTest: () -> Unit = {},
    onRoutingRules: () -> Unit = {},
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current

    var showMtuOptimizerDialog by remember { mutableStateOf(false) }
    var mtuTesting by remember { mutableStateOf(false) }
    var mtuResult by remember { mutableStateOf<MtuResult?>(null) }
    var currentMtu by remember { mutableStateOf(CoreConfig.vpnMtu(context)) }

    var checkingGeo by remember { mutableStateOf(false) }
    var geoInfo by remember { mutableStateOf<GeoInfo?>(null) }

    val vpnStats by vm.vpnStats.collectAsStateWithLifecycle()

    // ZedSecure e11b67e + 2c99f0b: clear stale exit flag on state transitions and
    // automatically refresh exit location through the active tunnel SOCKS port once connected.
    LaunchedEffect(vpnStats.status, vpnStats.transport, vpnStats.activeProfile?.id) {
        if (vpnStats.status == VpnStatus.DISCONNECTED ||
            vpnStats.status == VpnStatus.CONNECTING ||
            vpnStats.status == VpnStatus.ERROR
        ) {
            geoInfo = null
            checkingGeo = false
        } else if (vpnStats.status == VpnStatus.CONNECTED) {
            geoInfo = null
            val socks = VpnManager.activeSocksPort(context)
            if (socks != null) {
                checkingGeo = true
                kotlinx.coroutines.delay(900L)
                geoInfo = GeoLookup.lookup(socks)
                checkingGeo = false
            }
        }
    }
    val activeProfile by vm.activeProfile.collectAsStateWithLifecycle(initialValue = null)
    val bypassIr by vm.vpnBypassIr.collectAsStateWithLifecycle(initialValue = true)
    val bestScannedIps = vm.state.collectAsStateWithLifecycle().value.progress.best.filter { it.healthy }

    val selectedTransport by vm.selectedTransport.collectAsStateWithLifecycle()
    val tunnelMode by vm.tunnelMode.collectAsStateWithLifecycle()
    val lanSharing by vm.lanSharing.collectAsStateWithLifecycle()
    val psiphonRegion by vm.psiphonRegion.collectAsStateWithLifecycle()
    val psiphonChained by vm.psiphonChained.collectAsStateWithLifecycle()
    val torMode by vm.torMode.collectAsStateWithLifecycle()
    val torRegion by vm.torRegion.collectAsStateWithLifecycle()
    val torChained by vm.torChained.collectAsStateWithLifecycle()
    val chainOuterMode by vm.chainOuterMode.collectAsStateWithLifecycle()
    val chainOuterModeTor by vm.chainOuterModeTor.collectAsStateWithLifecycle()
    val killSwitch by vm.killSwitch.collectAsStateWithLifecycle()
    val masqueTransport by vm.masqueTransport.collectAsStateWithLifecycle()
    val masqueSni by vm.masqueSni.collectAsStateWithLifecycle()
    val tunEngine by vm.tunEngine.collectAsStateWithLifecycle()
    val iranBypass by vm.iranBypass.collectAsStateWithLifecycle()
    val mtuAutoScan by vm.mtuAutoScan.collectAsStateWithLifecycle()
    val psiphonMode by vm.psiphonMode.collectAsStateWithLifecycle()
    val psiphonCdnIps by vm.psiphonCdnIps.collectAsStateWithLifecycle()
    val psiphonCdnSni by vm.psiphonCdnSni.collectAsStateWithLifecycle()
    val lanternPool by vm.lanternPool.collectAsStateWithLifecycle()
    val lanternDnsRegion by vm.lanternDnsRegion.collectAsStateWithLifecycle()
    val shardDelayTesting by vm.shardDelayTesting.collectAsStateWithLifecycle()
    val shardDelayProgress by vm.shardDelayProgress.collectAsStateWithLifecycle()
    val shardDelaySummary by vm.shardDelaySummary.collectAsStateWithLifecycle()
    val upstreamProxy by vm.upstreamProxy.collectAsStateWithLifecycle()

    val sniSpoofEnabled by vm.sniSpoofEnabled.collectAsStateWithLifecycle()
    val sniSpoofDomain by vm.sniSpoofDomain.collectAsStateWithLifecycle()
    val sniSpoofOverrideIp by vm.sniSpoofOverrideIp.collectAsStateWithLifecycle()
    val wiwOuter by vm.wiwOuter.collectAsStateWithLifecycle()
    val wiwInner by vm.wiwInner.collectAsStateWithLifecycle()
    val manualEndpoint by vm.manualEndpoint.collectAsStateWithLifecycle()
    val zeroTrustToken by vm.zeroTrustToken.collectAsStateWithLifecycle()
    val zeroTrustTeam by vm.zeroTrustTeam.collectAsStateWithLifecycle()
    val zeroTrustClientId by vm.zeroTrustClientId.collectAsStateWithLifecycle()
    val tlsOptions by vm.tlsOptions.collectAsStateWithLifecycle()

    var showConfigManager by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }
    var showVaultSheet by remember { mutableStateOf(false) }
    var scannedSealKey by remember { mutableStateOf("") }
    var showZeroTrustSheet by remember { mutableStateOf(false) }
    var showPsiphonCountryDialog by remember { mutableStateOf(false) }
    var showTorCountryDialog by remember { mutableStateOf(false) }
    var showLivePathDialog by remember { mutableStateOf(false) }
    var showTelemetrySheet by remember { mutableStateOf(false) }
    var showMasqueSniSheet by remember { mutableStateOf(false) }
    var pendingConnect by remember { mutableStateOf(false) }

    val quicBlock by vm.guardQuicBlock.collectAsStateWithLifecycle()
    val webRtcBlock by vm.guardWebRtcBlock.collectAsStateWithLifecycle()
    val ipv6Block by vm.guardIpv6Block.collectAsStateWithLifecycle()
    val dnsSinkhole by vm.guardDnsSinkhole.collectAsStateWithLifecycle()

    fun needsNotificationPermission() =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED

    // VPN Permission Launcher
    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            if (selectedTransport == "custom") {
                activeProfile?.let { vm.startVpn(context, it) }
            } else {
                vm.startVpnTransport(context, selectedTransport)
            }
        }
    }

    fun beginConnect() {
        if (selectedTransport == "custom") {
            val profile = activeProfile
            if (profile == null) {
                showConfigManager = true
                return
            }
            val activity = context.findActivity()
            if (activity != null) {
                val prepIntent = VpnManager.prepareVpn(activity)
                if (prepIntent != null) {
                    vpnLauncher.launch(prepIntent)
                } else {
                    vm.startVpn(context, profile)
                }
            } else {
                vm.startVpn(context, profile)
            }
        } else {
            val activity = context.findActivity()
            if (activity != null) {
                val prepIntent = VpnManager.prepareVpn(activity)
                if (prepIntent != null) {
                    vpnLauncher.launch(prepIntent)
                } else {
                    vm.startVpnTransport(context, selectedTransport)
                }
            } else {
                vm.startVpnTransport(context, selectedTransport)
            }
        }
    }

    // Notification permission (Android 13+)
    val notifPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        if (pendingConnect) {
            pendingConnect = false
            beginConnect()
        }
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && needsNotificationPermission()) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    fun toggleVpn() {
        if (vpnStats.status.isActive) {
            vm.stopVpn(context)
        } else {
            if (selectedTransport == "custom" && activeProfile == null) {
                showConfigManager = true
                return
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && needsNotificationPermission()) {
                pendingConnect = true
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                beginConnect()
            }
        }
    }

    val ambientAccent by animateColorAsState(
        targetValue = when (vpnStats.status) {
            VpnStatus.CONNECTED -> Accent
            VpnStatus.CONNECTING, VpnStatus.DISCONNECTING -> OrangeC
            VpnStatus.ERROR -> RedC
            VpnStatus.DISCONNECTED -> BlueC
        },
        animationSpec = tween(550),
        label = "vpn_ambient_accent",
    )

    Box(Modifier.fillMaxSize()) {
        // Arman VPN-inspired soft luminous ambient backdrop that reflects live tunnel state
        Box(
            Modifier
                .fillMaxWidth()
                .height(340.dp)
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            ambientAccent.copy(alpha = if (isLightTheme) 0.11f else 0.14f),
                            ambientAccent.copy(alpha = if (isLightTheme) 0.03f else 0.04f),
                            Color.Transparent,
                        ),
                        radius = 780f,
                    ),
                ),
        )
    Column(Modifier.fillMaxSize()) {
        CyberAppBar(
            title = s.vpnMode,
            onBack = onBack,
            trailing = {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    // Vault Button
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(SurfaceC)
                            .border(1.dp, BorderC, RoundedCornerShape(10.dp))
                            .clickable { showVaultSheet = true }
                            .padding(horizontal = 8.dp, vertical = 7.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Lock, null, tint = OrangeC, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(
                                if (fa) "گاوصندوق" else "Vault",
                                color = TextPrimaryC,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 11.sp,
                                maxLines = 1,
                            )
                        }
                    }

                    // QR Scan Button
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(SurfaceC)
                            .border(1.dp, BorderC, RoundedCornerShape(10.dp))
                            .clickable { showQrScanner = true }
                            .padding(horizontal = 8.dp, vertical = 7.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.QrCodeScanner, null, tint = BlueC, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.size(4.dp))
                            Text("QR", color = TextPrimaryC, fontFamily = bodyFamily(lang), fontWeight = FontWeight.SemiBold, fontSize = 11.sp)
                        }
                    }

                    // Profiles Button
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(AccentMuted)
                            .border(1.dp, AccentBorder, RoundedCornerShape(10.dp))
                            .clickable { showConfigManager = true }
                            .padding(horizontal = 9.dp, vertical = 7.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.AutoMirrored.Filled.List, null, tint = Accent, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(
                                if (fa) "پروفایل" else "Profiles",
                                color = Accent,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.sp,
                            )
                        }
                    }
                }
            },
        )

        Column(
            Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(Modifier.size(2.dp))

            // ---- Mode Selector (Smart Auto vs Manual Protocols) ----
            var isSmartMode by remember { mutableStateOf(selectedTransport in listOf("pow", "masque", "shard")) }
            LaunchedEffect(selectedTransport) {
                if (selectedTransport !in listOf("pow", "masque", "shard")) {
                    isSmartMode = false
                }
            }

            SegmentedModeSelector(
                options = listOf(
                    true to "⚡ ${s.vpnModeSmart}",
                    false to "🛠 ${s.vpnModeManual}",
                ),
                selected = isSmartMode,
                onSelect = { smart ->
                    isSmartMode = smart
                    if (smart && selectedTransport !in listOf("pow", "masque", "shard")) {
                        vm.setSelectedTransport("pow")
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            if (isSmartMode) {
                // 3 Quick 1-Tap Smart Presets
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val presets = listOf(
                        "pow" to "⚡ PoW",
                        "masque" to "🚀 MASQUE",
                        "shard" to "🛡️ SHARD",
                    )
                    presets.forEach { (proto, label) ->
                        val isSelected = selectedTransport == proto
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (isSelected) AccentMuted else SurfaceC)
                                .border(
                                    if (isSelected) 1.5.dp else 1.dp,
                                    if (isSelected) Accent else BorderC,
                                    RoundedCornerShape(12.dp),
                                )
                                .clickable {
                                    CyberHaptics.click(haptic)
                                    vm.setSelectedTransport(proto)
                                }
                                .padding(vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = label,
                                color = if (isSelected) Accent else TextSecondaryC,
                                fontFamily = displayFamily(lang),
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }

                // Preset Description Card
                val presetIcon = when (selectedTransport) {
                    "masque" -> Icons.Filled.Bolt
                    "shard" -> Icons.Filled.Hub
                    else -> Icons.Filled.Shield
                }
                val presetColor = when (selectedTransport) {
                    "masque" -> BlueC
                    "shard" -> OrangeC
                    else -> Accent
                }
                val presetTitle = when (selectedTransport) {
                    "masque" -> s.smartModePresetMasque
                    "shard" -> s.smartModePresetShard
                    else -> s.smartModePresetPow
                }
                val presetDesc = when (selectedTransport) {
                    "masque" -> s.smartModePresetMasqueDesc
                    "shard" -> s.smartModePresetShardDesc
                    else -> s.smartModePresetPowDesc
                }

                Box(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(presetColor.copy(alpha = 0.08f))
                        .border(1.dp, presetColor.copy(alpha = 0.30f), RoundedCornerShape(14.dp))
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(presetColor.copy(alpha = 0.14f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(presetIcon, null, tint = presetColor, modifier = Modifier.size(20.dp))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = presetTitle,
                                color = presetColor,
                                fontFamily = displayFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = presetDesc,
                                color = TextSecondaryC,
                                fontFamily = bodyFamily(lang),
                                fontSize = 12.sp,
                                lineHeight = 17.sp,
                            )
                            if (selectedTransport == "masque") {
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("h2" to "HTTP/2 (TCP)", "h3" to "HTTP/3 (QUIC)").forEach { (mode, lbl) ->
                                        val sel = masqueTransport == mode
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(if (sel) BlueC.copy(alpha = 0.18f) else SurfaceC)
                                                .border(1.dp, if (sel) BlueC else BorderC, RoundedCornerShape(8.dp))
                                                .clickable { vm.setMasqueTransport(mode) }
                                                .padding(horizontal = 10.dp, vertical = 5.dp),
                                        ) {
                                            Text(
                                                text = lbl,
                                                color = if (sel) BlueC else TextSecondaryC,
                                                fontFamily = ShareTechMono,
                                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                                fontSize = 10.sp,
                                            )
                                        }
                                    }
                                }
                                Spacer(Modifier.height(6.dp))
                                Box(
                                    Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(AccentMuted)
                                        .border(1.dp, AccentBorder, RoundedCornerShape(8.dp))
                                        .clickable { showMasqueSniSheet = true }
                                        .padding(horizontal = 10.dp, vertical = 5.dp),
                                ) {
                                    Text(
                                        text = "SNI: $masqueSni ▾",
                                        color = Accent,
                                        fontFamily = ShareTechMono,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 10.sp,
                                    )
                                }
                            }
                        }
                    }
                }
            } else {
                // ---- Manual Transport Rail Chips ----
                val transports = listOf(
                    "pow" to s.transportPow,
                    "aether24" to s.transportAether24,
                    "masque" to s.transportMasque,
                    "wom" to s.transportWom,
                    "lantern" to s.transportLantern,
                    "wireguard" to s.transportWireguard,
                    "gool" to s.transportGool,
                    "psiphon" to s.transportPsiphon,
                    "tor" to s.transportTor,
                    "shard" to s.transportShard,
                    "custom" to s.transportCustom,
                )

                Row(
                    Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    transports.forEach { (proto, label) ->
                        val isSelected = selectedTransport == proto
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (isSelected) AccentMuted else SurfaceC)
                                .border(
                                    if (isSelected) 1.5.dp else 1.dp,
                                    if (isSelected) Accent else BorderC,
                                    RoundedCornerShape(12.dp),
                                )
                                .clickable {
                                    CyberHaptics.click(haptic)
                                    vm.setSelectedTransport(proto)
                                }
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                label,
                                color = if (isSelected) Accent else TextSecondaryC,
                                fontFamily = bodyFamily(lang),
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }

                // Quick Active Profile Banner when Custom Proxy is selected
                if (selectedTransport == "custom") {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(SurfaceC)
                            .border(1.dp, if (activeProfile != null) AccentBorder else OrangeC.copy(alpha = 0.4f), RoundedCornerShape(14.dp))
                            .clickable { showConfigManager = true }
                            .padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            Modifier
                                .size(36.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background((if (activeProfile != null) Accent else OrangeC).copy(alpha = 0.13f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.List,
                                null,
                                tint = if (activeProfile != null) Accent else OrangeC,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = activeProfile?.name ?: (if (fa) "پروفایلی انتخاب نشده" else "No Profile Selected"),
                                color = TextPrimaryC,
                                fontFamily = displayFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                maxLines = 1,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                            )
                            val savedList by vm.savedProfiles.collectAsStateWithLifecycle(initialValue = emptyList())
                            val activeRelay = activeProfile?.chainViaProfileId?.let { rid ->
                                savedList.firstOrNull { it.id == rid }?.name
                            }
                            Text(
                                text = activeProfile?.let {
                                    val addr = it.displayAddress.ifBlank { it.targetAddress }
                                    val base = if (addr.isNotBlank()) "${it.proxy.protocol.displayTag} · $addr" else it.proxy.protocol.displayTag
                                    if (!activeRelay.isNullOrBlank()) "$base  ⛓ $activeRelay" else base
                                } ?: (if (fa) "برای افزودن یا انتخاب کانفیگ ضربه بزنید" else "Tap to add or select a proxy config"),
                                color = TextSecondaryC,
                                fontFamily = if (activeProfile != null) ShareTechMono else bodyFamily(lang),
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                            )
                        }
                        Pill(
                            text = if (fa) "تغییر" else "Switch",
                            textColor = Accent,
                            borderColor = AccentBorder,
                            bgColor = AccentMuted,
                        )
                    }
                }
            }

            // ---- Center Power Button ----
            VpnPowerButton(
                status = vpnStats.status,
                onClick = ::toggleVpn,
            )

            // ---- Status Readout ----
            val statusColor = when (vpnStats.status) {
                VpnStatus.CONNECTED -> Accent
                VpnStatus.CONNECTING -> OrangeC
                VpnStatus.ERROR -> RedC
                else -> TextMutedC
            }
            val statusText = when (vpnStats.status) {
                VpnStatus.CONNECTED -> s.connected
                VpnStatus.CONNECTING -> s.connecting
                VpnStatus.DISCONNECTING -> s.connecting
                VpnStatus.ERROR -> vpnStats.errorMessage?.let { humanizeConnectionError(it, fa) } ?: "ERROR"
                VpnStatus.DISCONNECTED -> s.disconnected
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                if (vpnStats.status == VpnStatus.ERROR) {
                    CyberCard(
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        padding = androidx.compose.foundation.layout.PaddingValues(14.dp),
                        bgColor = RedC.copy(alpha = 0.08f),
                        borderColor = RedC.copy(alpha = 0.35f),
                    ) {
                        Column {
                            Text(
                                if (fa) "خطای اتصال" else "Connection Error",
                                color = RedC,
                                fontFamily = displayFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                            )
                            Spacer(Modifier.size(4.dp))
                            Text(
                                vpnStats.errorMessage?.let { humanizeConnectionError(it, fa) } ?: "Unknown error",
                                color = TextPrimaryC,
                                fontFamily = bodyFamily(lang),
                                fontSize = 13.sp,
                                lineHeight = 19.sp,
                            )
                            Spacer(Modifier.size(12.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                // 1-Tap Retry button directly inside error card (Arman VPN recovery pattern)
                                Row(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(Accent)
                                        .clickable {
                                            CyberHaptics.click(haptic)
                                            toggleVpn()
                                        }
                                        .padding(horizontal = 14.dp, vertical = 7.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Icon(Icons.Filled.Bolt, null, tint = OnAccent, modifier = Modifier.size(14.dp))
                                    Text(
                                        if (fa) "تلاش مجدد" else "Retry",
                                        color = OnAccent,
                                        fontFamily = bodyFamily(lang),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.5.sp,
                                    )
                                }

                                Row(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(RedC.copy(alpha = 0.14f))
                                        .border(1.dp, RedC.copy(alpha = 0.35f), RoundedCornerShape(999.dp))
                                        .clickable { showTelemetrySheet = true }
                                        .padding(horizontal = 12.dp, vertical = 7.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Icon(Icons.Filled.Terminal, null, tint = RedC, modifier = Modifier.size(14.dp))
                                    Text(
                                        if (fa) "گزارش فنی" else "Technical Trace",
                                        color = RedC,
                                        fontFamily = bodyFamily(lang),
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 11.5.sp,
                                    )
                                }

                                if (selectedTransport in listOf("masque", "wom", "pow")) {
                                    Row(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(999.dp))
                                            .background(BlueC.copy(alpha = 0.12f))
                                            .border(1.dp, BlueC.copy(alpha = 0.32f), RoundedCornerShape(999.dp))
                                            .clickable { showMasqueSniSheet = true }
                                            .padding(horizontal = 11.dp, vertical = 7.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            "SNI",
                                            color = BlueC,
                                            fontFamily = ShareTechMono,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 11.sp,
                                        )
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Text(
                        statusText,
                        color = statusColor,
                        fontFamily = displayFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 20.sp,
                        letterSpacing = if (fa) 0.sp else 0.6.sp,
                    )

                    // Detail status line from native engine or Tor poller
                    vpnStats.detailMessage?.let { detail ->
                        if (detail.isNotBlank() && vpnStats.status != VpnStatus.DISCONNECTED) {
                            val localizedDetail = humanizeConnectionDetail(detail, fa)
                            Spacer(Modifier.size(4.dp))
                            Text(
                                localizedDetail,
                                color = TextSecondaryC,
                                fontFamily = bodyFamily(lang),
                                fontSize = 12.sp,
                                maxLines = 2,
                            )
                        }
                    }

                    // Progress bar for bootstrap (Tor/SHARD)
                    if (vpnStats.status == VpnStatus.CONNECTING && vpnStats.progress in 0..100) {
                        Spacer(Modifier.size(8.dp))
                        Column(
                            Modifier.fillMaxWidth(0.75f),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            LinearProgressIndicator(
                                progress = { vpnStats.progress / 100f },
                                modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(999.dp)),
                                color = Accent,
                                trackColor = SurfaceAltC,
                            )
                            Spacer(Modifier.size(4.dp))
                            Text(
                                "${vpnStats.progress}%".localizeDigits(lang),
                                color = Accent,
                                fontFamily = ShareTechMono,
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.sp,
                            )
                        }
                    }

                    VpnConnectedDurationBadge(vm, lang, s.connectedDuration)

                    if (tunnelMode == CoreConfig.TUNNEL_MODE_PROXY) {
                        Spacer(Modifier.size(8.dp))
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(OrangeC.copy(alpha = 0.14f))
                                .border(1.dp, OrangeC.copy(alpha = 0.42f), RoundedCornerShape(999.dp))
                                .clickable {
                                    CyberHaptics.click(haptic)
                                    vm.setTunnelMode(CoreConfig.TUNNEL_MODE_VPN)
                                }
                                .padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(Icons.Filled.Router, null, tint = OrangeC, modifier = Modifier.size(13.dp))
                            Text(
                                text = if (fa) "حالت پروکسی محلی · لمس برای VPN کل گوشی" else "Local Proxy Mode · Tap for Full-Device VPN",
                                color = OrangeC,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 11.sp,
                            )
                        }
                    }
                }
            }

            // ---- Connection Steps Live Card ("مراحل اتصال") ----
            ConnectionStepsCard(
                s = s,
                lang = lang,
                vpnStatus = vpnStats.status,
                transportLabel = selectedTransport,
            )

            // ---- Telemetry Stats Panel (Ping, Speed, Exit IP) ----
            VpnTelemetryStatsPanel(
                vm = vm,
                activeProfile = activeProfile,
                selectedTransport = selectedTransport,
                s = s,
                lang = lang,
                onSpeedTest = onSpeedTest,
                onCheckingGeoChange = { checkingGeo = it },
                onGeoInfoChange = { geoInfo = it },
            )

            // Cyber Traffic Hop-by-Hop Telemetry HUD
            CyberTrafficHopHud(
                isConnected = vpnStats.status.isConnected,
                carrierName = vm.state.collectAsStateWithLifecycle().value.ispInfo.ifBlank { "Carrier" },
                exitLocation = vpnStats.country?.let { IpFormatter.flag(it) + " " + it } ?: "—", // unknown is shown as unknown, not as Germany
                onClick = { showLivePathDialog = true },
                modifier = Modifier.fillMaxWidth()
            )

            // Live Telemetry Console Launcher Button
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(SurfaceC)
                    .border(1.dp, BorderC, RoundedCornerShape(14.dp))
                    .clickable {
                        CyberHaptics.click(haptic)
                        showTelemetrySheet = true
                    }
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                contentAlignment = Alignment.Center,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Filled.Terminal,
                        contentDescription = null,
                        tint = Accent,
                        modifier = Modifier.size(16.dp),
                    )
                    Text(
                        text = s.liveTelemetry,
                        color = TextPrimaryC,
                        fontFamily = bodyFamily(lang),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp,
                    )
                }
            }

            // Live Geo & IP Leak Status Display
            if (checkingGeo) {
                Spacer(Modifier.size(4.dp))
                CyberCard(Modifier.fillMaxWidth()) {
                    Row(
                        Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        CircularProgressIndicator(color = Accent, modifier = Modifier.size(16.dp))
                        Text(s.checkingIp, color = TextMutedC, fontSize = 11.sp)
                    }
                }
            } else if (geoInfo != null) {
                val geo = geoInfo!!
                Spacer(Modifier.size(4.dp))
                CyberCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(geo.flagEmoji, fontSize = 16.sp)
                                Spacer(Modifier.width(6.dp))
                                Text(geo.ip, color = Accent, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            }
                            Pill(if (geo.isIran) s.ipLeakWarning else s.ipSecure)
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("${s.city}: ${geo.city ?: "—"}, ${geo.countryName}", color = TextSecondaryC, fontSize = 10.sp)
                            Text(geo.isp ?: "", color = TextMutedC, fontFamily = ShareTechMono, fontSize = 10.sp)
                        }
                    }
                }
            }

            // ---- Everyday Essential Controls: Exit Location (where applicable), Domestic Bypass & Routing Rules ----
            CyberCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // Exit Country Picker — only shown for transports that support egress country selection (PoW, Psiphon, Tor)
                    if (selectedTransport in listOf("pow", "psiphon", "tor")) {
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable {
                                    if (selectedTransport == "tor") showTorCountryDialog = true
                                    else showPsiphonCountryDialog = true
                                },
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    Modifier
                                        .size(36.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(BlueC.copy(alpha = 0.12f)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(Icons.Filled.Place, null, tint = BlueC, modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(s.exitLocation, color = TextPrimaryC, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                    val currentRegion = if (selectedTransport == "tor") torRegion else psiphonRegion
                                    val regionName = if (currentRegion == "auto") s.autoCountry else if (selectedTransport == "tor") TorRegions.label(currentRegion) else PsiphonRegions.label(currentRegion)
                                    Text(regionName, color = BlueC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                            Pill((if (selectedTransport == "tor") torRegion else psiphonRegion).uppercase())
                        }

                        HorizontalDivider(color = BorderC.copy(alpha = 0.5f), thickness = 0.5.dp)
                    }

                    // Domestic Iran Bypass Toggle
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(Accent.copy(alpha = 0.12f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Filled.Shield, null, tint = Accent, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(s.smartSplit, color = TextPrimaryC, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                Text(s.domesticBypassDescShort, color = TextMutedC, fontFamily = Vazirmatn, fontSize = 10.sp, lineHeight = 13.sp)
                            }
                        }
                        CyberToggle(checked = bypassIr, onChange = { vm.setVpnBypassIr(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.5f), thickness = 0.5.dp)

                    // Routing Rules Screen Launcher
                    val routingCfg by vm.routingConfig.collectAsStateWithLifecycle()
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .clickable(onClick = onRoutingRules),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(BlueC.copy(alpha = 0.12f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Filled.Tune, null, tint = BlueC, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(s.routingRulesTitle, color = TextPrimaryC, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                Text(
                                    s.routingRulesSubtitle,
                                    color = TextMutedC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 10.sp,
                                    lineHeight = 14.sp,
                                    maxLines = 2,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                )
                            }
                        }
                        val activeRulesCount = routingCfg.customRules.count { it.enabled } +
                            listOf(routingCfg.blockAds, routingCfg.blockBitTorrent, routingCfg.blockQuic).count { it }
                        Pill(if (activeRulesCount > 0) "$activeRulesCount" else "→")
                    }
                }
            }

            Spacer(Modifier.size(4.dp))

            // ---- Expandable Advanced Tunnel & Anti-DPI Settings ----
            ExpandableCyberCard(
                title = s.advancedTunnelSettings,
                subtitle = s.advancedTunnelSettingsDesc,
                icon = Icons.Filled.Tune,
                iconTint = Accent,
                badgeText = "PRO",
                initiallyExpanded = false,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    // ---- Contextual Transport Settings Card ----
            when (selectedTransport) {
                "wireguard" -> {
                    SectionLabel(s.transportWireguard)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Bolt, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(s.transportWireguardDesc, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 12.sp)
                            }
                            Spacer(Modifier.size(4.dp))
                            Text(
                                "Direct UDP tunnel to Cloudflare Edge using modern Noise protocol handshakes.",
                                color = TextSecondaryC,
                                fontFamily = ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp
                            )
                        }
                    }
                }

                "masque" -> {
                    SectionLabel(s.transportMasque)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Filled.Hub, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Column {
                                    Text(
                                        s.transportMasque,
                                        color = TextPrimaryC,
                                        fontFamily = displayFamily(lang),
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "CONNECT-IP (HTTP/3 & HTTP/2)",
                                        color = TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 10.sp,
                                    )
                                }
                            }
                            Text(
                                if (fa) "تونل پرسرعت MASQUE بر پایه پروتکل QUIC/HTTP-3 با امکان جابجایی به حالت TCP/HTTP-2 جهت عبور از فیلترینگ شدید UDP."
                                else "High-speed MASQUE CONNECT-IP tunnel over QUIC with seamless HTTP/2 TCP fallback for strict UDP-censored networks.",
                                color = TextMutedC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp,
                            )
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                val isH3 = masqueTransport == "h3"
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(if (isH3) AccentMuted else SurfaceC)
                                        .border(0.5.dp, if (isH3) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                        .clickable { vm.setMasqueTransport("h3") }
                                        .padding(vertical = 8.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        "HTTP/3 (QUIC)",
                                        color = if (isH3) Accent else TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 11.sp,
                                        fontWeight = if (isH3) FontWeight.Bold else FontWeight.Normal,
                                    )
                                }
                                val isH2 = masqueTransport == "h2"
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(if (isH2) AccentMuted else SurfaceC)
                                        .border(0.5.dp, if (isH2) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                        .clickable { vm.setMasqueTransport("h2") }
                                        .padding(vertical = 8.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        "HTTP/2 (TCP)",
                                        color = if (isH2) Accent else TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 11.sp,
                                        fontWeight = if (isH2) FontWeight.Bold else FontWeight.Normal,
                                    )
                                }
                            }
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(AccentMuted)
                                    .border(0.5.dp, AccentBorder, RoundedCornerShape(6.dp))
                                    .clickable { showMasqueSniSheet = true }
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = "${s.masqueSniLabel}: $masqueSni",
                                    color = Accent,
                                    fontFamily = ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = if (fa) "تغییر / تست ▾" else "Change / Test ▾",
                                    color = TextSecondaryC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                )
                            }
                        }
                    }
                }

                "wom" -> {
                    SectionLabel(s.transportWom)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Bolt, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Column {
                                    Text(
                                        s.transportWom,
                                        color = TextPrimaryC,
                                        fontFamily = displayFamily(lang),
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "WireGuard over MASQUE H2/TCP",
                                        color = TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 10.sp,
                                    )
                                }
                            }
                            Text(
                                if (fa) "تونل وایرگاردِ WARP درون یک جریان TCP/H2 از پروتکل MASQUE حمل می‌شود تا از مسدودسازی و افت بسته‌های UDP جلوگیری کند."
                                else "Carries WARP WireGuard inside outer MASQUE HTTP/2 TCP stream to bypass UDP filtering and packet drops.",
                                color = TextMutedC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp,
                            )
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(AccentMuted)
                                    .border(0.5.dp, AccentBorder, RoundedCornerShape(6.dp))
                                    .clickable { showMasqueSniSheet = true }
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = "${s.masqueSniLabel}: $masqueSni",
                                    color = Accent,
                                    fontFamily = ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = if (fa) "تغییر / تست ▾" else "Change / Test ▾",
                                    color = TextSecondaryC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                )
                            }
                        }
                    }
                }

                "gool" -> {
                    SectionLabel(s.transportGool)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Shield, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(s.transportGoolDesc, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 12.sp)
                            }
                            Text(
                                s.wiwDesc,
                                color = TextSecondaryC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp
                            )
                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                            KvInput(
                                label = s.wiwOuter,
                                value = wiwOuter,
                                onValueChange = { vm.setWiwOuter(it) },
                                placeholder = "IP:Port (auto fallback)",
                            )
                            KvInput(
                                label = s.wiwInner,
                                value = wiwInner,
                                onValueChange = { vm.setWiwInner(it) },
                                placeholder = "IP:Port (auto fallback)",
                            )
                        }
                    }
                }

                "pow" -> {
                    SectionLabel(s.transportPow)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(s.transportPow, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    Spacer(Modifier.size(2.dp))
                                    Text(s.transportPowDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                                }
                                Pill("ACTIVE")
                            }
                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                            // Outer transport ladder selector (stacked cleanly so chips never crush vertically)
                            Column(
                                Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    s.outerTransport,
                                    color = TextPrimaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Row(
                                    Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    listOf("auto" to "Auto", "masque" to "MASQUE", "wom" to "WOM", "wireguard" to "WG", "gool" to "WoW").forEach { (mode, label) ->
                                        val isCur = chainOuterMode == mode
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(if (isCur) AccentMuted else SurfaceAltC)
                                                .border(
                                                    if (isCur) 1.dp else 0.7.dp,
                                                    if (isCur) Accent else BorderC,
                                                    RoundedCornerShape(8.dp),
                                                )
                                                .clickable { vm.setChainOuterMode(mode) }
                                                .padding(horizontal = 11.dp, vertical = 7.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Text(
                                                text = label,
                                                color = if (isCur) Accent else TextSecondaryC,
                                                fontFamily = ShareTechMono,
                                                fontSize = 10.5.sp,
                                                fontWeight = if (isCur) FontWeight.Bold else FontWeight.Medium,
                                                maxLines = 1,
                                                softWrap = false,
                                            )
                                        }
                                    }
                                }
                            }
                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                            // Egress region
                            Row(
                                Modifier.fillMaxWidth().clickable { showPsiphonCountryDialog = true },
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column {
                                    Text(s.exitCountry, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp)
                                    val regionName = if (psiphonRegion == "auto") s.autoCountry else PsiphonRegions.label(psiphonRegion)
                                    Text(regionName, color = BlueC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                Pill(if (psiphonRegion == "auto") "AUTO" else psiphonRegion)
                            }
                        }
                    }
                }

                "lantern" -> {
                    SectionLabel(s.transportLantern)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Shield, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Column {
                                    Text(
                                        s.transportLantern,
                                        color = TextPrimaryC,
                                        fontFamily = displayFamily(lang),
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "Radiance Official Engine",
                                        color = TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 10.sp,
                                    )
                                }
                            }
                            Text(
                                s.lanternDesc,
                                color = TextMutedC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp,
                            )
                            val lanternAvail = remember {
                                com.ahoura.asha_scanner_ip.core.guard.LanternEngine.isAvailable(context)
                            }
                            if (!lanternAvail) {
                                Text(
                                    s.lanternArm64Only,
                                    color = OrangeC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                )
                            } else {
                                // Server Pool: Iran vs Global
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(s.lanternPoolTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        listOf("iran" to s.lanternPoolIran, "global" to s.lanternPoolGlobal).forEach { (key, label) ->
                                            val sel = lanternPool == key
                                            Box(
                                                Modifier
                                                    .weight(1f)
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(if (sel) AccentMuted else SurfaceC)
                                                    .border(0.5.dp, if (sel) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                                    .clickable { vm.setLanternPool(key) }
                                                    .padding(vertical = 8.dp),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(
                                                    label,
                                                    color = if (sel) Accent else TextSecondaryC,
                                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                                    fontSize = 10.sp,
                                                    fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                                                )
                                            }
                                        }
                                    }
                                }

                                // Direct DNS Region: Iran (AliDNS) / Auto / Global
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(s.lanternDnsTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            "iran" to s.lanternDnsIran,
                                            "auto" to s.lanternDnsAuto,
                                            "international" to s.lanternDnsGlobal,
                                        ).forEach { (key, label) ->
                                            val sel = lanternDnsRegion == key
                                            Box(
                                                Modifier
                                                    .weight(1f)
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(if (sel) AccentMuted else SurfaceC)
                                                    .border(0.5.dp, if (sel) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                                    .clickable { vm.setLanternDnsRegion(key) }
                                                    .padding(vertical = 7.dp),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(
                                                    label,
                                                    color = if (sel) Accent else TextSecondaryC,
                                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                                    fontSize = 10.sp,
                                                    fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                "psiphon" -> {
                    SectionLabel(s.transportPsiphon)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            // Psiphon Connection Mode: Auto Ladder vs CDN Fronting (MSN-GUARD v3.5)
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(s.psiphonModeTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    listOf(
                                        CoreConfig.PSIPHON_MODE_AUTO to s.psiphonModeAuto,
                                        CoreConfig.PSIPHON_MODE_CDN to s.psiphonModeCdn,
                                    ).forEach { (key, label) ->
                                        val sel = psiphonMode == key
                                        Box(
                                            Modifier
                                                .weight(1f)
                                                .clip(RoundedCornerShape(6.dp))
                                                .background(if (sel) AccentMuted else SurfaceC)
                                                .border(0.5.dp, if (sel) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                                .clickable { vm.setPsiphonMode(key) }
                                                .padding(vertical = 8.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Text(
                                                label,
                                                color = if (sel) Accent else TextSecondaryC,
                                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                                fontSize = 10.sp,
                                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                                            )
                                        }
                                    }
                                }
                                if (psiphonMode == CoreConfig.PSIPHON_MODE_CDN) {
                                    androidx.compose.material3.OutlinedTextField(
                                        value = psiphonCdnIps,
                                        onValueChange = { vm.setPsiphonCdnIps(it) },
                                        singleLine = true,
                                        placeholder = { Text(s.psiphonCdnIpsHint, color = TextMutedC, fontSize = 10.sp) },
                                        modifier = Modifier.fillMaxWidth(),
                                        textStyle = androidx.compose.ui.text.TextStyle(
                                            color = TextPrimaryC,
                                            fontFamily = ShareTechMono,
                                            fontSize = 11.sp,
                                        ),
                                    )
                                    androidx.compose.material3.OutlinedTextField(
                                        value = psiphonCdnSni,
                                        onValueChange = { vm.setPsiphonCdnSni(it) },
                                        singleLine = true,
                                        placeholder = { Text(s.psiphonCdnSniHint, color = TextMutedC, fontSize = 10.sp) },
                                        modifier = Modifier.fillMaxWidth(),
                                        textStyle = androidx.compose.ui.text.TextStyle(
                                            color = TextPrimaryC,
                                            fontFamily = ShareTechMono,
                                            fontSize = 11.sp,
                                        ),
                                    )
                                }
                            }

                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                            // Chained toggle
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(s.psiphonOverWarp, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    Text(s.psiphonOverWarpDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                                }
                                CyberToggle(checked = psiphonChained, onChange = { vm.setPsiphonChained(it) })
                            }

                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                            // Outer transport ladder selector (if chained)
                            if (psiphonChained) {
                                Column(
                                    Modifier.fillMaxWidth(),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        s.outerTransport,
                                        color = TextPrimaryC,
                                        fontFamily = bodyFamily(lang),
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Row(
                                        Modifier
                                            .fillMaxWidth()
                                            .horizontalScroll(rememberScrollState()),
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        listOf("auto" to "Auto", "masque" to "MASQUE", "wom" to "WOM", "wireguard" to "WG", "gool" to "WoW").forEach { (mode, label) ->
                                            val isCur = chainOuterMode == mode
                                            Box(
                                                Modifier
                                                    .clip(RoundedCornerShape(8.dp))
                                                    .background(if (isCur) AccentMuted else SurfaceAltC)
                                                    .border(
                                                        if (isCur) 1.dp else 0.7.dp,
                                                        if (isCur) Accent else BorderC,
                                                        RoundedCornerShape(8.dp),
                                                    )
                                                    .clickable { vm.setChainOuterMode(mode) }
                                                    .padding(horizontal = 11.dp, vertical = 7.dp),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(
                                                    text = label,
                                                    color = if (isCur) Accent else TextSecondaryC,
                                                    fontFamily = ShareTechMono,
                                                    fontSize = 10.5.sp,
                                                    fontWeight = if (isCur) FontWeight.Bold else FontWeight.Medium,
                                                    maxLines = 1,
                                                    softWrap = false,
                                                )
                                            }
                                        }
                                    }
                                }
                                HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                            }

                            // Egress Country Picker
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .clickable { showPsiphonCountryDialog = true },
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column {
                                    Text(s.exitCountry, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp)
                                    val regionName = if (psiphonRegion == "auto") s.autoCountry else PsiphonRegions.label(psiphonRegion)
                                    Text(regionName, color = BlueC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                Pill(if (psiphonRegion == "auto") "AUTO" else psiphonRegion)
                            }
                        }
                    }
                }

                "tor" -> {
                    SectionLabel(s.transportTor)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            // Chained toggle
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(s.torOverWarp, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    Text(s.torOverWarpDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                                }
                                CyberToggle(checked = torChained, onChange = { vm.setTorChained(it) })
                            }

                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                            // Bridge mode chips
                            Column {
                                Text(s.torBridgeMode, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp)
                                Spacer(Modifier.size(6.dp))
                                Row(
                                    Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    listOf(
                                        "auto" to "Auto",
                                        "direct" to "Direct",
                                        "webtunnel" to "WebTunnel",
                                        "meek" to "Meek",
                                        "obfs4" to "obfs4",
                                        "snowflake" to "Snowflake",
                                        "manual" to s.torBridgeManual,
                                    ).forEach { (mode, label) ->
                                        val isCur = torMode == mode
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(6.dp))
                                                .background(if (isCur) AccentMuted else SurfaceC)
                                                .border(0.5.dp, if (isCur) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                                                .clickable { vm.setTorMode(mode) }
                                                .padding(horizontal = 8.dp, vertical = 5.dp)
                                        ) {
                                            Text(label, color = if (isCur) Accent else TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 10.sp, fontWeight = if (isCur) FontWeight.Bold else FontWeight.Medium)
                                        }
                                    }
                                }
                            }

                            if (torMode == "manual") {
                                val savedManualBridges by vm.torManualBridges.collectAsStateWithLifecycle()
                                val manualErr by vm.torManualBridgeError.collectAsStateWithLifecycle()
                                var draftBridges by remember(savedManualBridges) { mutableStateOf(savedManualBridges) }
                                var savedToast by remember { mutableStateOf(false) }

                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        s.torManualBridgesTitle,
                                        color = Accent,
                                        fontFamily = displayFamily(lang),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.sp,
                                    )
                                    KvInput(
                                        label = "bridges",
                                        value = draftBridges,
                                        onValueChange = {
                                            draftBridges = it
                                            savedToast = false
                                        },
                                        placeholder = s.torManualBridgesHint,
                                    )
                                    if (!manualErr.isNullOrBlank()) {
                                        Text(manualErr!!, color = RedC, fontFamily = bodyFamily(lang), fontSize = 10.sp)
                                    } else if (savedToast) {
                                        Text(s.torManualBridgesSaved, color = Accent, fontFamily = bodyFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Box(
                                            Modifier
                                                .weight(1f)
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(AccentMuted)
                                                .border(1.dp, AccentBorder, RoundedCornerShape(8.dp))
                                                .clickable {
                                                    if (vm.saveTorManualBridges(draftBridges)) {
                                                        savedToast = true
                                                    }
                                                }
                                                .padding(vertical = 7.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Text(s.torManualBridgesSave, color = Accent, fontFamily = bodyFamily(lang), fontWeight = FontWeight.Bold, fontSize = 11.sp)
                                        }
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(SurfaceAltC)
                                                .border(1.dp, BorderC, RoundedCornerShape(8.dp))
                                                .clickable {
                                                    draftBridges = ""
                                                    savedToast = false
                                                    vm.clearTorManualBridges()
                                                }
                                                .padding(horizontal = 12.dp, vertical = 7.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Text(s.torManualBridgesClear, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp)
                                        }
                                    }
                                }
                            }

                            HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                            // Exit Country Picker
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .clickable { showTorCountryDialog = true },
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column {
                                    Text(s.exitCountry, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp)
                                    val regionName = if (torRegion == "auto") s.autoCountry else TorRegions.label(torRegion)
                                    Text(regionName, color = BlueC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                Pill(if (torRegion == "auto") "AUTO" else torRegion)
                            }
                        }
                    }
                }

                "aether24" -> {
                    Aether24SettingsCard(vm = vm, fa = fa, s = s, lang = lang)
                }

                "shard" -> {
                    SectionLabel(s.transportShard)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Hub, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(s.transportShardDesc, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 12.sp)
                            }
                            Spacer(Modifier.size(4.dp))
                            Text(
                                "Managed pool of resilient Cloudflare nodes running over Xray with client TLS packet fragmentation to defeat strict SNI filtering.",
                                color = TextSecondaryC,
                                fontFamily = ShareTechMono,
                                fontSize = 10.sp,
                                lineHeight = 14.sp
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(
                                onClick = { vm.testShardRealDelay() },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (shardDelayTesting) RedC.copy(alpha = 0.2f) else BlueC.copy(alpha = 0.2f),
                                ),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.fillMaxWidth().height(36.dp),
                            ) {
                                Text(
                                    text = if (shardDelayTesting) {
                                        val prog = shardDelayProgress
                                        if (prog != null) String.format(s.shardTestingDelay, prog.first, prog.second)
                                        else s.shardTestDelayBtn
                                    } else {
                                        s.shardTestDelayBtn
                                    },
                                    color = if (shardDelayTesting) RedC else BlueC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                            shardDelaySummary?.let { (alive, total, fastest) ->
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = if (alive > 0 && fastest > 0) {
                                        String.format(s.shardTestDelayResult, alive, total, fastest)
                                    } else {
                                        if (fa) "۰ از $total نود پاسخ داد" else "0/$total nodes responded"
                                    },
                                    color = if (alive > 0) Accent else RedC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                )
                            }
                        }
                    }
                }

                "custom" -> {
                    // Custom scanned profile card
                    SectionLabel(s.activeConfig)
                    CyberCard(
                        Modifier
                            .fillMaxWidth()
                            .clickable { showConfigManager = true },
                        padding = androidx.compose.foundation.layout.PaddingValues(12.dp)
                    ) {
                        if (activeProfile != null) {
                            val p = activeProfile!!
                            Column {
                                Row(
                                    Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        p.name,
                                        color = Accent,
                                        fontFamily = ShareTechMono,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 14.sp,
                                    )
                                    Pill(p.proxy.protocol.displayTag)
                                }
                                Spacer(Modifier.size(6.dp))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        if (p.cleanIp != null) "⚡ ${s.cleanIpActive}: ${p.cleanIp}"
                                        else "• ${s.directHost}: ${p.proxy.address}",
                                        color = if (p.cleanIp != null) BlueC else TextSecondaryC,
                                        fontFamily = ShareTechMono,
                                        fontSize = 11.sp,
                                    )
                                }
                            }
                        } else {
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column {
                                    Text(s.noActiveConfig, color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 13.sp)
                                    Text(s.tapToSelect, color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                                }
                                Pill("+ ADD")
                            }
                        }
                    }

                    // Fast Clean IP Quick Switcher (if scan results available)
                    if (activeProfile != null && bestScannedIps.isNotEmpty()) {
                        Spacer(Modifier.size(2.dp))
                        SectionLabel(s.cleanIpOption)
                        CyberCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(10.dp)) {
                                Text(
                                    s.cleanIpOptionDesc,
                                    color = TextSecondaryC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                    lineHeight = 14.sp
                                )
                                Spacer(Modifier.size(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    val isDirect = activeProfile?.cleanIp == null
                                    Box(
                                        Modifier
                                            .clip(RoundedCornerShape(4.dp))
                                            .background(if (isDirect) AccentMuted else SurfaceC)
                                            .border(0.5.dp, if (isDirect) AccentBorder else BorderC, RoundedCornerShape(4.dp))
                                            .clickable { activeProfile?.let { vm.updateCleanIp(it.id, null) } }
                                            .padding(horizontal = 10.dp, vertical = 6.dp)
                                    ) {
                                        Text("DIRECT", color = if (isDirect) Accent else TextMutedC, fontFamily = ShareTechMono, fontSize = 10.sp)
                                    }

                                    bestScannedIps.take(3).forEach { clean ->
                                        val isCurrent = activeProfile?.cleanIp == clean.ip
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(4.dp))
                                                .background(if (isCurrent) BlueC.copy(alpha = 0.15f) else SurfaceC)
                                                .border(0.5.dp, if (isCurrent) BlueC else BorderC, RoundedCornerShape(4.dp))
                                            .clickable { activeProfile?.let { vm.updateCleanIp(it.id, clean.ip) } }
                                            .padding(horizontal = 8.dp, vertical = 6.dp)
                                        ) {
                                            Text(
                                                "⚡ ${clean.ip} (${clean.avgLatencyMs.toInt()}ms)",
                                                color = if (isCurrent) BlueC else TextSecondaryC,
                                                fontFamily = ShareTechMono,
                                                fontSize = 10.sp
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ---- SNI Spoofing & CDN IP Camouflage Card (Soldier-Client) ----
                    Spacer(Modifier.size(4.dp))
                    SectionLabel(s.sniSpoofTitle)
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    Modifier.weight(1f),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(Icons.Filled.Shield, null, tint = Accent, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Column {
                                        Text(
                                            s.sniSpoofTitle,
                                            color = TextPrimaryC,
                                            fontFamily = displayFamily(lang),
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            s.sniSpoofDesc,
                                            color = TextMutedC,
                                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                            fontSize = 10.sp,
                                            lineHeight = 14.sp,
                                        )
                                    }
                                }
                                CyberToggle(checked = sniSpoofEnabled, onChange = { vm.setSniSpoofEnabled(it) })
                            }

                            if (sniSpoofEnabled) {
                                HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                                // Quick Preset Chips
                                Text(
                                    s.sniSpoofDomainLabel,
                                    color = TextSecondaryC,
                                    fontFamily = displayFamily(lang),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                )

                                val sniSuggestions = listOf(
                                    "speed.cloudflare.com",
                                    "www.cloudflare.com",
                                    "hcaptcha.com",
                                    "time.cloudflare.com",
                                    "sentry.io",
                                    "cdnjs.cloudflare.com"
                                )

                                Row(
                                    Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    sniSuggestions.forEach { sug ->
                                        val isSel = sniSpoofDomain.trim().equals(sug, ignoreCase = true)
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(4.dp))
                                                .background(if (isSel) AccentMuted else SurfaceC)
                                                .border(0.5.dp, if (isSel) AccentBorder else BorderC, RoundedCornerShape(4.dp))
                                                .clickable { vm.setSniSpoofDomain(sug) }
                                                .padding(horizontal = 8.dp, vertical = 5.dp)
                                        ) {
                                            Text(
                                                sug,
                                                color = if (isSel) Accent else TextSecondaryC,
                                                fontFamily = ShareTechMono,
                                                fontSize = 9.sp
                                            )
                                        }
                                    }
                                }

                                KvInput(
                                    label = "sni",
                                    value = sniSpoofDomain,
                                    onValueChange = { vm.setSniSpoofDomain(it) },
                                    placeholder = s.sniSpoofDomainHint,
                                )

                                HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(
                                        s.sniSpoofOverrideIpLabel,
                                        color = TextSecondaryC,
                                        fontFamily = displayFamily(lang),
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        s.sniSpoofOverrideIpHint,
                                        color = TextMutedC,
                                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                        fontSize = 9.sp,
                                    )
                                }

                                KvInput(
                                    label = "ip",
                                    value = sniSpoofOverrideIp,
                                    onValueChange = { vm.setSniSpoofOverrideIp(it) },
                                    placeholder = activeProfile?.cleanIp ?: "104.21.x.x",
                                )

                                if (bestScannedIps.isNotEmpty()) {
                                    Box(
                                        Modifier
                                            .clip(RoundedCornerShape(4.dp))
                                            .background(BlueC.copy(alpha = 0.1f))
                                            .border(0.5.dp, BlueC.copy(alpha = 0.4f), RoundedCornerShape(4.dp))
                                            .clickable { vm.setSniSpoofOverrideIp(bestScannedIps.first().ip) }
                                            .padding(horizontal = 10.dp, vertical = 6.dp)
                                    ) {
                                        Text(
                                            s.useFastestCleanIp + ": ${bestScannedIps.first().ip}",
                                            color = BlueC,
                                            fontFamily = ShareTechMono,
                                            fontSize = 10.sp,
                                        )
                                    }
                                }

                                // Convert link & copy button
                                if (activeProfile != null) {
                                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                                    Box(
                                        Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(AccentMuted)
                                            .border(0.5.dp, AccentBorder, RoundedCornerShape(6.dp))
                                            .clickable {
                                                runCatching {
                                                    val converted = vm.convertProfileToSpoof(
                                                        rawLink = activeProfile!!.raw,
                                                        spoofSni = sniSpoofDomain,
                                                        overrideIp = sniSpoofOverrideIp.ifBlank { activeProfile?.cleanIp }
                                                    )
                                                    clipboard.setText(AnnotatedString(converted))
                                                    android.widget.Toast.makeText(context, s.configConvertedSuccess, android.widget.Toast.LENGTH_SHORT).show()
                                                }.onFailure { err ->
                                                    android.widget.Toast.makeText(context, "Error: ${err.message}", android.widget.Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                            .padding(vertical = 9.dp),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Filled.ContentCopy, null, tint = Accent, modifier = Modifier.size(14.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text(
                                                s.convertToSpoofBtn,
                                                color = Accent,
                                                fontFamily = displayFamily(lang),
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // ---- TLS Handshake Fragmentation & ECH Card (MASQUE & WOM) ----
            if (selectedTransport in listOf("masque", "wom")) {
                SectionLabel(s.tlsHandshakeFragment)
                CyberCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Tune, null, tint = BlueC, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    s.tlsHandshakeFragment,
                                    color = TextPrimaryC,
                                    fontFamily = displayFamily(lang),
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    if (fa) "تکه‌تکه‌کردن پیام آغاز اتصال برای دور زدن فیلترینگ SNI"
                                    else "Splits ClientHello packet into fragments to bypass SNI inspection",
                                    color = TextMutedC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 10.sp,
                                )
                            }
                        }

                        // Presets row: Dedicated row with equal weights, ensuring NO line breaks!
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            listOf(
                                TlsFragmentMode.AUTOMATIC to s.tlsPresetAuto,
                                TlsFragmentMode.RECORDS to s.tlsPresetRecords,
                                TlsFragmentMode.COMPACT to s.tlsPresetCompact,
                                TlsFragmentMode.CUSTOM to s.tlsPresetCustom,
                            ).forEach { (mode, label) ->
                                val isCur = tlsOptions.fragmentMode == mode
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(if (isCur) AccentMuted else SurfaceC)
                                        .border(
                                            0.5.dp,
                                            if (isCur) AccentBorder else BorderC,
                                            RoundedCornerShape(6.dp)
                                        )
                                        .clickable { vm.setTlsFragmentMode(mode) }
                                        .padding(vertical = 7.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        label,
                                        color = if (isCur) Accent else TextSecondaryC,
                                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                        fontSize = 10.sp,
                                        fontWeight = if (isCur) FontWeight.Bold else FontWeight.Normal,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }

                        if (tlsOptions.fragmentMode == TlsFragmentMode.CUSTOM) {
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(SurfaceC.copy(alpha = 0.5f))
                                    .border(0.5.dp, BorderC, RoundedCornerShape(6.dp))
                                    .padding(8.dp)
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    KvInput(
                                        label = s.tlsFragmentSize,
                                        value = tlsOptions.fragmentSize,
                                        onValueChange = { vm.setTlsFragmentSize(it) },
                                        placeholder = "16-32",
                                    )
                                    KvInput(
                                        label = s.tlsFragmentDelay,
                                        value = tlsOptions.fragmentDelay,
                                        onValueChange = { vm.setTlsFragmentDelay(it) },
                                        placeholder = "0-1",
                                    )
                                }
                            }
                        }

                        HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    s.tlsSplitSni,
                                    color = TextPrimaryC,
                                    fontFamily = displayFamily(lang),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    if (fa) "تقسیم نام سرور بین قطعات"
                                    else "Split server name across TLS fragments",
                                    color = TextMutedC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 9.sp,
                                )
                            }
                            CyberToggle(checked = tlsOptions.splitSni, onChange = { vm.setTlsSplitSni(it) })
                        }

                        HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    s.tlsEncryptedHello,
                                    color = TextPrimaryC,
                                    fontFamily = displayFamily(lang),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    if (fa) "رمزگذاری نام سرور در ClientHello (مخصوص H3)"
                                    else "Encrypt SNI in ClientHello (HTTP/3 only)",
                                    color = TextMutedC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 9.sp,
                                )
                            }
                            CyberToggle(checked = tlsOptions.customEch, onChange = { vm.setTlsCustomEch(it) })
                        }

                        if (tlsOptions.customEch) {
                            KvInput(
                                label = s.tlsEchConfigList,
                                value = tlsOptions.echConfigList,
                                onValueChange = { vm.setTlsEchConfigList(it) },
                                placeholder = "Base64 ECHConfigList (not domain)",
                            )
                        }
                    }
                }
            }

            // ---- Cloudflare Zero Trust Enrollment Card ----
            val isEnrolledZt = zeroTrustToken.isNotBlank() || zeroTrustClientId.isNotBlank()
            SectionLabel(s.zeroTrustTitle)
            CyberCard(
                Modifier
                    .fillMaxWidth()
                    .clickable { showZeroTrustSheet = true },
                padding = PaddingValues(10.dp)
            ) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Filled.Shield,
                            null,
                            tint = if (isEnrolledZt) Accent else BlueC,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.size(8.dp))
                        Column {
                            Text(
                                s.zeroTrustTitle,
                                color = if (isEnrolledZt) Accent else TextPrimaryC,
                                fontFamily = displayFamily(lang),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                if (isEnrolledZt) "${s.zeroTrustEnrolled} (${zeroTrustTeam.ifBlank { "Team" }})" else s.zeroTrustDesc,
                                color = TextSecondaryC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 10.sp,
                                maxLines = 1,
                            )
                        }
                    }
                    Pill(if (isEnrolledZt) "ACTIVE" else "SETUP")
                }
            }

            // ---- Tunnel Mode & LAN Sharing ----
            SectionLabel(s.tunnelType)
            CyberCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // Mode selector row
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val isVpn = tunnelMode == CoreConfig.TUNNEL_MODE_VPN
                        Box(
                            Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isVpn) AccentMuted else SurfaceAltC)
                                .border(if (isVpn) 1.dp else 0.7.dp, if (isVpn) Accent else BorderC, RoundedCornerShape(10.dp))
                                .clickable { vm.setTunnelMode(CoreConfig.TUNNEL_MODE_VPN) }
                                .padding(horizontal = 8.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                                Icon(Icons.Filled.VpnKey, null, tint = if (isVpn) Accent else TextMutedC, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.size(5.dp))
                                Text(
                                    s.tunnelTypeVpn,
                                    color = if (isVpn) Accent else TextSecondaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                )
                            }
                        }

                        val isProxy = tunnelMode == CoreConfig.TUNNEL_MODE_PROXY
                        Box(
                            Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isProxy) AccentMuted else SurfaceAltC)
                                .border(if (isProxy) 1.dp else 0.7.dp, if (isProxy) Accent else BorderC, RoundedCornerShape(10.dp))
                                .clickable { vm.setTunnelMode(CoreConfig.TUNNEL_MODE_PROXY) }
                                .padding(horizontal = 8.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                                Icon(Icons.Filled.Router, null, tint = if (isProxy) Accent else TextMutedC, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.size(5.dp))
                                Text(
                                    s.tunnelTypeProxy,
                                    color = if (isProxy) Accent else TextSecondaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                )
                            }
                        }
                    }

                    Text(
                        if (tunnelMode == CoreConfig.TUNNEL_MODE_VPN) s.tunnelTypeVpnDesc else s.tunnelTypeProxyDesc,
                        color = TextSecondaryC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                        lineHeight = 14.sp
                    )

                    // LAN Sharing & Hotspot options
                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(s.lanSharing, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.lanSharingDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        CyberToggle(checked = lanSharing, onChange = { vm.setLanSharing(it) })
                    }

                    // If LAN sharing enabled, show local IP & copy endpoint
                    if (lanSharing) {
                        val localIp = vpnStats.localLanIp ?: CoreConfig.localNetworkAddress(context) ?: "127.0.0.1"
                        val socksPort = CoreConfig.proxyListenPort(context)
                        val httpPort = CoreConfig.HTTP_PROXY_PORT
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(BlueC.copy(alpha = 0.08f))
                                .border(0.5.dp, BlueC.copy(alpha = 0.3f), RoundedCornerShape(6.dp))
                                .padding(8.dp)
                        ) {
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column {
                                    Text("SOCKS5: $localIp:$socksPort", color = BlueC, fontFamily = ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    Text("HTTP:   $localIp:$httpPort", color = BlueC, fontFamily = ShareTechMono, fontSize = 11.sp)
                                }
                                Box(
                                    Modifier
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(SurfaceC)
                                        .border(0.5.dp, BorderC, RoundedCornerShape(4.dp))
                                        .clickable {
                                            clipboard.setText(AnnotatedString("$localIp:$socksPort"))
                                        }
                                        .padding(6.dp)
                                ) {
                                    Icon(Icons.Filled.ContentCopy, null, tint = BlueC, modifier = Modifier.size(14.dp))
                                }
                            }
                        }
                    }
                }
            }

            // ---- Routing & Security Settings (Smart Split & Kill Switch) ----
            SectionLabel(s.advancedOptions)
            CyberCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // Bypass Iran sites (Smart Split)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(s.smartSplit, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.smartSplitDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        CyberToggle(checked = bypassIr, onChange = { vm.setVpnBypassIr(it) })
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // Kill Switch
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(s.killSwitch, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.killSwitchDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        CyberToggle(checked = killSwitch, onChange = { vm.setKillSwitch(it) })
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // Upstream Proxy (Chaining)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(s.upstreamProxy, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text(s.upstreamProxyDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        Spacer(Modifier.size(2.dp))
                        KvInput(
                            label = "proxy",
                            value = upstreamProxy,
                            onValueChange = { vm.setUpstreamProxy(it) },
                            placeholder = s.upstreamProxyPlaceholder,
                        )
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // Manual Cloudflare Endpoint (WARP / MASQUE override)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(s.pinAsWarpEndpoint, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text("Custom IP:Port for Cloudflare tunnels", color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        Spacer(Modifier.size(2.dp))
                        KvInput(
                            label = "endpoint",
                            value = manualEndpoint,
                            onValueChange = { vm.setManualEndpoint(it) },
                            placeholder = "e.g. 162.159.192.1:2408 (optional)",
                        )
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // Per-App Routing (Split Tunneling)
                    val splitSettings = remember { SplitTunnelSettings(context) }
                    val currentSplitMode = splitSettings.mode()
                    val currentSplitCount = splitSettings.packages().size
                    val splitPillText = when (currentSplitMode) {
                        SplitTunnelSettings.Mode.ALL -> null
                        SplitTunnelSettings.Mode.INCLUDE -> "$currentSplitCount"
                        SplitTunnelSettings.Mode.EXCLUDE -> "-$currentSplitCount"
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSplitTunnel() },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(s.perAppRouting, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.perAppRoutingDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        if (splitPillText != null) {
                            Pill(splitPillText)
                            Spacer(Modifier.width(8.dp))
                        }
                        Icon(Icons.AutoMirrored.Filled.ArrowForward, null, tint = Accent, modifier = Modifier.size(16.dp))
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // MTU Optimizer
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showMtuOptimizerDialog = true },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(s.mtuOptimizerTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.mtuOptimizerDesc, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        Pill("${currentMtu} B")
                    }

                    HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                    // Speed Test Shortcut
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSpeedTest() },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(s.speedTestTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.speedTestSubtitle, color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp)
                        }
                        Icon(Icons.AutoMirrored.Filled.ArrowForward, null, tint = Accent, modifier = Modifier.size(16.dp))
                    }
                }
            }

            // ---- Network Guard & Privacy Shields ----
            SectionLabel(s.networkGuard)
            CyberCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    // QUIC / UDP Blocker
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.quicBlocker, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.quicBlockerDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = quicBlock, onChange = { vm.setGuardQuicBlock(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // WebRTC Leak Protection
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.webrtcBlocker, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.webrtcBlockerDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = webRtcBlock, onChange = { vm.setGuardWebRtcBlock(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // IPv6 Leak Shield
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.ipv6Blocker, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.ipv6BlockerDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = ipv6Block, onChange = { vm.setGuardIpv6Block(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // DNS Tracker Sinkhole
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.dnsSinkhole, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.dnsSinkholeDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = dnsSinkhole, onChange = { vm.setGuardDnsSinkhole(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // TUN Routing Engine (uniform equal-height 3-segment selector)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.tunEngineTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.tunEngineDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .height(IntrinsicSize.Min),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            listOf(
                                Triple(
                                    com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.HEV,
                                    "Hev",
                                    if (fa) "پیشنهادی" else "Recommended",
                                ),
                                Triple(
                                    com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.ZEPTUN,
                                    "Zeptun",
                                    if (fa) "سریع" else "Next-Gen",
                                ),
                                Triple(
                                    com.ahoura.asha_scanner_ip.core.guard.TunEnginePref.LEGACY,
                                    "BadVPN",
                                    if (fa) "کلاسیک" else "Legacy",
                                ),
                            ).forEach { (key, title, subtitle) ->
                                val sel = tunEngine == key
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .fillMaxHeight()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(if (sel) AccentMuted else SurfaceAltC)
                                        .border(
                                            if (sel) 1.2.dp else 0.7.dp,
                                            if (sel) Accent else BorderC,
                                            RoundedCornerShape(10.dp),
                                        )
                                        .clickable { vm.setTunEngine(key) }
                                        .padding(horizontal = 6.dp, vertical = 10.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Column(
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(2.dp),
                                    ) {
                                        Text(
                                            text = title,
                                            color = if (sel) Accent else TextPrimaryC,
                                            fontFamily = ShareTechMono,
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            softWrap = false,
                                        )
                                        Text(
                                            text = subtitle,
                                            color = if (sel) Accent.copy(alpha = 0.85f) else TextMutedC,
                                            fontFamily = bodyFamily(lang),
                                            fontSize = 9.5.sp,
                                            maxLines = 1,
                                            softWrap = false,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // Direct Iran Bypass (Android 13+ IPv4 + IPv6 CIDRs)
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.iranBypassTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.iranBypassDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = iranBypass, onChange = { vm.setIranBypass(it) })
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 0.5.dp)

                    // Auto-Scan MTU on Connect
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(s.mtuAutoScanTitle, color = Accent, fontFamily = displayFamily(lang), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(s.mtuAutoScanDesc, color = TextSecondaryC, fontFamily = bodyFamily(lang), fontSize = 11.sp, lineHeight = 16.sp)
                        }
                        CyberToggle(checked = mtuAutoScan, onChange = { vm.setMtuAutoScan(it) })
                    }
                }
            }
                }
            }

            Spacer(Modifier.size(16.dp))
        }

        // MTU Optimizer Dialog
        if (showMtuOptimizerDialog) {
            Dialog(onDismissRequest = { showMtuOptimizerDialog = false }) {
                CyberCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(s.mtuOptimizerTitle, color = Accent, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(s.mtuOptimizerDesc, color = TextSecondaryC, fontSize = 11.sp)

                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("Current VPN MTU:", color = TextMutedC, fontSize = 11.sp)
                            Text("$currentMtu B", color = Accent, fontFamily = ShareTechMono, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }

                        if (mtuTesting) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                CircularProgressIndicator(color = Accent, modifier = Modifier.size(16.dp))
                                Text(s.measuringMtu, color = AccentDim, fontSize = 11.sp)
                            }
                        }

                        mtuResult?.let { res ->
                            when (res) {
                                is MtuResult.VpnActive -> {
                                    Text(s.mtuVpnActiveWarning, color = OrangeC, fontSize = 11.sp)
                                }
                                is MtuResult.NotMeasurable -> {
                                    Text("Carrier ICMP probe not answering. Default 1280 is safe.", color = TextMutedC, fontSize = 11.sp)
                                }
                                is MtuResult.Measured -> {
                                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text("${s.pathMtuFound}: ${res.pathMtu} B", color = BlueC, fontFamily = ShareTechMono, fontSize = 12.sp)
                                        Text("Protocol Overhead: ${res.overhead.total} B (${res.overhead.explain()})", color = TextMutedC, fontSize = 10.sp)
                                        Text("${s.recommendedMtu}: ${res.recommended} B", color = Accent, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                    }
                                    Spacer(Modifier.size(4.dp))
                                    Button(
                                        onClick = {
                                            CoreConfig.setVpnMtu(context, res.recommended)
                                            currentMtu = res.recommended
                                            showMtuOptimizerDialog = false
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Accent),
                                        shape = RoundedCornerShape(8.dp),
                                        modifier = Modifier.fillMaxWidth().height(40.dp)
                                    ) {
                                        Text(s.applyMtu, color = OnAccent, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                    }
                                }
                            }
                        }

                        if (!mtuTesting) {
                            Button(
                                onClick = {
                                    scope.launch {
                                        mtuTesting = true
                                        mtuResult = null
                                        mtuResult = MtuOptimizer.optimize(context)
                                        mtuTesting = false
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = BlueC.copy(alpha = 0.2f)),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.fillMaxWidth().height(40.dp)
                            ) {
                                Text(s.measureMtu, color = BlueC, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
        }

        // Config Manager Bottom Sheet
        if (showConfigManager) {
            ConfigManagerBottomSheet(
                vm = vm,
                onDismiss = { showConfigManager = false },
            )
        }

        // QR Scanner Bottom Sheet
        if (showQrScanner) {
            QrScannerSheet(
                onDismiss = { showQrScanner = false },
                onResult = { scannedText ->
                    if (scannedText.startsWith("asha://seal/")) {
                        scannedSealKey = scannedText
                        showVaultSheet = true
                    } else {
                        vm.addProfile(scannedText)
                        vm.setSelectedTransport("custom")
                    }
                }
            )
        }

        // Asha Vault Bottom Sheet
        if (showVaultSheet) {
            AshaVaultSheet(
                initialRawConfig = activeProfile?.raw ?: "",
                initialSealedKey = scannedSealKey,
                onDismiss = { showVaultSheet = false; scannedSealKey = "" },
                onImportDecrypted = { decrypted ->
                    vm.addProfile(decrypted)
                    vm.setSelectedTransport("custom")
                }
            )
        }

        // Zero Trust Bottom Sheet
        if (showZeroTrustSheet) {
            ZeroTrustBottomSheet(
                vm = vm,
                onDismiss = { showZeroTrustSheet = false },
            )
        }

        // Psiphon Country Dialog
        if (showPsiphonCountryDialog) {
            val countries = PsiphonRegions.options(context)
            CountryPickerDialog(
                title = "${s.transportPsiphon} - ${s.exitCountry}",
                autoLabel = s.autoCountry,
                currentCode = psiphonRegion,
                countryCodes = countries,
                labelFor = { PsiphonRegions.label(it) },
                detailFor = { PsiphonRegions.detail(it) },
                onSelect = {
                    vm.setPsiphonRegion(it)
                    showPsiphonCountryDialog = false
                },
                onDismiss = { showPsiphonCountryDialog = false }
            )
        }

        // Tor Country Dialog
        if (showTorCountryDialog) {
            val countries = TorRegions.options()
            CountryPickerDialog(
                title = "${s.transportTor} - ${s.exitCountry}",
                autoLabel = s.autoCountry,
                currentCode = torRegion,
                countryCodes = countries,
                labelFor = { TorRegions.label(it) },
                detailFor = { TorRegions.detail(it) },
                onSelect = {
                    vm.setTorRegion(it)
                    showTorCountryDialog = false
                },
                onDismiss = { showTorCountryDialog = false }
            )
        }

        // Live Path Dialog
        val cleanCandidate = manualEndpoint.takeIf { it.isNotBlank() }
            ?: bestScannedIps.firstOrNull()?.ip
        LivePathDialog(
            visible = showLivePathDialog,
            vpnStats = vpnStats,
            lang = lang,
            cleanIp = cleanCandidate,
            onDismissRequest = { showLivePathDialog = false },
        )

        // Live Telemetry Console BottomSheet
        if (showTelemetrySheet) {
            LiveTelemetryBottomSheet(
                vpnStats = vpnStats,
                selectedTransport = selectedTransport,
                onDismiss = { showTelemetrySheet = false }
            )
        }

        // Floating MASQUE SNI Picker & Tester BottomSheet
        if (showMasqueSniSheet) {
            MasqueSniBottomSheet(
                currentSni = masqueSni,
                onSelectSni = { vm.setMasqueSni(it) },
                onDismiss = { showMasqueSniSheet = false },
            )
        }
    }
    }
}

@Composable
private fun CountryPickerDialog(
    title: String,
    autoLabel: String,
    currentCode: String,
    countryCodes: List<String>,
    labelFor: (String) -> String,
    detailFor: (String) -> String,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    Dialog(onDismissRequest = onDismiss) {
        Box(
            Modifier
                .fillMaxWidth()
                .heightIn(max = 500.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(SurfaceC)
                .border(1.dp, BorderC, RoundedCornerShape(8.dp))
                .padding(16.dp)
        ) {
            Column {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(title, color = Accent, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Icon(
                        Icons.Filled.Close,
                        null,
                        tint = TextMutedC,
                        modifier = Modifier.size(20.dp).clickable { onDismiss() }
                    )
                }

                Spacer(Modifier.size(12.dp))

                LazyColumn(
                    Modifier.fillMaxWidth().weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    // Auto option
                    item {
                        val isAuto = currentCode == "auto"
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(if (isAuto) AccentMuted else Color.Transparent)
                                .clickable { onSelect("auto") }
                                .padding(horizontal = 10.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(autoLabel, color = if (isAuto) Accent else TextPrimaryC, fontFamily = ShareTechMono, fontSize = 13.sp)
                            if (isAuto) Icon(Icons.Filled.Check, null, tint = Accent, modifier = Modifier.size(16.dp))
                        }
                    }

                    // Country options
                    items(countryCodes) { code ->
                        val isSel = currentCode.equals(code, ignoreCase = true)
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(if (isSel) AccentMuted else Color.Transparent)
                                .clickable { onSelect(code) }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column {
                                Text(labelFor(code), color = if (isSel) Accent else TextPrimaryC, fontFamily = ShareTechMono, fontSize = 13.sp)
                                Text(detailFor(code), color = TextMutedC, fontFamily = ShareTechMono, fontSize = 9.sp)
                            }
                            if (isSel) Icon(Icons.Filled.Check, null, tint = Accent, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
        }
    }
}

/** Live per-second rate in compact human units; — when idle. */
private fun formatSpeed(bps: Long): String = when {
    bps >= 1_000_000 -> "%.1f MB/s".format(bps / 1_000_000.0)
    bps >= 1_000 -> "${bps / 1_000} KB/s"
    bps > 0 -> "$bps B/s"
    else -> "—"
}

@Composable
private fun VpnPowerButton(
    status: VpnStatus,
    onClick: () -> Unit,
) {
    val isConnected = status == VpnStatus.CONNECTED
    val isConnecting = status == VpnStatus.CONNECTING || status == VpnStatus.DISCONNECTING

    if (isConnected || isConnecting) {
        ActiveVpnPowerButton(
            status = status,
            isConnecting = isConnecting,
            isConnected = isConnected,
            onClick = onClick,
        )
    } else {
        VpnPowerButtonContent(
            status = status,
            isConnecting = false,
            isConnected = false,
            dialAngle = 0f,
            orbitAngle = 0f,
            pulse = 1f,
            onClick = onClick,
        )
    }
}

@Composable
private fun ActiveVpnPowerButton(
    status: VpnStatus,
    isConnecting: Boolean,
    isConnected: Boolean,
    onClick: () -> Unit,
) {
    val transition = rememberInfiniteTransition(label = "arc_reactor")
    val dialAngle by transition.animateFloat(
        initialValue = 0f, targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(if (isConnecting) 2400 else 12000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "dial_spin"
    )
    val orbitAngle by transition.animateFloat(
        initialValue = 0f, targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(if (isConnecting) 1500 else 4500, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "orbit_spin"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.90f, targetValue = 1.12f,
        animationSpec = infiniteRepeatable(
            animation = tween(if (isConnecting) 800 else 1600, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse"
    )

    VpnPowerButtonContent(
        status = status,
        isConnecting = isConnecting,
        isConnected = isConnected,
        dialAngle = dialAngle,
        orbitAngle = orbitAngle,
        pulse = pulse,
        onClick = onClick,
    )
}

@Composable
private fun VpnPowerButtonContent(
    status: VpnStatus,
    isConnecting: Boolean,
    isConnected: Boolean,
    dialAngle: Float,
    orbitAngle: Float,
    pulse: Float,
    onClick: () -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val s = stringsFor(lang)

    val primaryColor = when {
        isConnected -> Accent
        isConnecting -> OrangeC
        status == VpnStatus.ERROR -> RedC
        else -> TextSecondaryC
    }

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (isPressed) 0.92f else 1.0f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow),
        label = "press_scale"
    )

    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            Modifier
                .size(196.dp)
                .padding(4.dp),
            contentAlignment = Alignment.Center,
        ) {
            // Soft ambient halo glow when connecting or connected
            if (isConnected || isConnecting) {
                Box(
                    Modifier
                        .size(188.dp)
                        .graphicsLayer { scaleX = pulse; scaleY = pulse }
                        .clip(CircleShape)
                        .background(
                            Brush.radialGradient(
                                listOf(
                                    primaryColor.copy(alpha = if (isConnected) 0.24f else 0.16f),
                                    primaryColor.copy(alpha = 0.05f),
                                    Color.Transparent,
                                ),
                            ),
                        ),
                )
            }

            // Precision concentric glass track + smooth luminous sweep arc
            Canvas(modifier = Modifier.fillMaxSize()) {
                val c = Offset(size.width / 2f, size.height / 2f)
                val ringRadius = size.minDimension / 2f - 10.dp.toPx()
                val ringStroke = 3.dp.toPx()

                // Subtle outer ring track
                drawCircle(
                    color = if (isConnected) primaryColor.copy(alpha = 0.25f) else BorderC.copy(alpha = 0.65f),
                    radius = ringRadius,
                    center = c,
                    style = Stroke(width = 1.5.dp.toPx()),
                )

                // Connecting sweep arc or Connected radiant ring
                if (isConnecting) {
                    val topLeft = Offset(c.x - ringRadius, c.y - ringRadius)
                    val arcSize = Size(ringRadius * 2f, ringRadius * 2f)
                    drawArc(
                        color = primaryColor,
                        startAngle = orbitAngle,
                        sweepAngle = 110f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = ringStroke, cap = StrokeCap.Round),
                    )
                    drawArc(
                        color = primaryColor.copy(alpha = 0.35f),
                        startAngle = orbitAngle + 180f,
                        sweepAngle = 55f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = ringStroke, cap = StrokeCap.Round),
                    )
                } else if (isConnected) {
                    drawCircle(
                        color = primaryColor.copy(alpha = 0.65f),
                        radius = ringRadius,
                        center = c,
                        style = Stroke(width = 2.5.dp.toPx()),
                    )
                }
            }

            // Soft middle cushion ring
            Box(
                Modifier
                    .size(144.dp)
                    .clip(CircleShape)
                    .background(primaryColor.copy(alpha = if (isConnected) 0.10f else 0.05f))
                    .border(
                        1.dp,
                        primaryColor.copy(alpha = if (isConnected) 0.35f else 0.16f),
                        CircleShape,
                    ),
            )

            // Sculpted Center Power Orb
            val coreBrush = when {
                isConnected -> Brush.verticalGradient(listOf(Accent, AccentDim))
                isConnecting -> Brush.verticalGradient(listOf(OrangeC.copy(alpha = 0.24f), SurfaceC))
                else -> Brush.verticalGradient(
                    listOf(
                        if (isLightTheme) SurfaceC else SurfaceAltC,
                        SurfaceC,
                    ),
                )
            }
            val coreBorder = when {
                isConnected -> Accent
                isConnecting -> OrangeC
                status == VpnStatus.ERROR -> RedC
                else -> BorderC
            }
            val iconTint = when {
                isConnected -> OnAccent
                isConnecting -> OrangeC
                status == VpnStatus.ERROR -> RedC
                else -> TextPrimaryC
            }

            Box(
                Modifier
                    .size(112.dp)
                    .scale(pressScale)
                    .clip(CircleShape)
                    .background(coreBrush)
                    .border(2.dp, coreBorder, CircleShape)
                    .clickable(
                        interactionSource = interactionSource,
                        indication = null,
                        onClick = {
                            CyberHaptics.click(haptic)
                            onClick()
                        },
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Filled.PowerSettingsNew,
                    contentDescription = "VPN Power",
                    tint = iconTint,
                    modifier = Modifier.size(48.dp),
                )
            }
        }

        Spacer(Modifier.height(6.dp))

        // Clean capsule status pill
        val reactorText = when {
            isConnected -> s.arcReactorSecured
            isConnecting -> s.arcReactorConnecting
            else -> s.arcReactorReady
        }
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(999.dp))
                .background(primaryColor.copy(alpha = 0.10f))
                .border(1.dp, primaryColor.copy(alpha = 0.28f), RoundedCornerShape(999.dp))
                .padding(horizontal = 12.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Box(
                Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(primaryColor),
            )
            Text(
                text = reactorText,
                color = primaryColor,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

private fun humanizeConnectionDetail(detail: String, fa: Boolean): String {
    val lower = detail.lowercase()
    return when {
        lower.contains("verifying cloudflare credentials") ||
        lower.contains("checking cloudflare credentials") ||
        lower.contains("retrieving identity") ||
        lower.contains("retrieving key") ||
        lower.contains("بررسی و اعتبارسنجی کلیدهای کلودفلر") ||
        lower.contains("بررسی کلیدهای کلودفلر") ->
            if (fa) "در حال بررسی و اعتبارسنجی کلیدهای کلودفلر…" else "Verifying Cloudflare credentials…"
        lower.contains("candidate gateway selected") ||
        lower.contains("gateway selected") ||
        lower.contains("درگاه مناسب کلودفلر انتخاب شد") ||
        lower.contains("درگاه پرسرعت کلودفلر انتخاب شد") ->
            if (fa) "درگاه پرسرعت کلودفلر انتخاب شد ✓" else "Fast Cloudflare gateway selected ✓"
        lower.contains("testing cloudflare routes") ||
        lower.contains("آزمایش مسیرهای پرسرعت کلودفلر") ->
            if (fa) "در حال آزمایش مسیرهای پرسرعت کلودفلر…" else "Testing high-speed Cloudflare routes…"
        lower.contains("secure tunnel established") ||
        lower.contains("tunnel established") ||
        lower.contains("تانل امن برقرار شد") ->
            if (fa) "تانل امن برقرار شد ✓" else "Secure tunnel established ✓"
        lower.contains("routing device traffic") ||
        lower.contains("tun2socks") ||
        lower.contains("هدایت ترافیک دستگاه به تانل") ->
            if (fa) "هدایت ترافیک دستگاه به تانل امن (tun2socks)…" else "Routing device traffic via tun2socks…"
        lower.contains("connection established") ||
        lower.contains("connected ✓") ||
        lower.contains("متصل شد") ->
            if (fa) "اتصال امن برقرار شد ✓" else "Connection established ✓"
        lower.contains("migrating via") || lower.contains("migrating handshake") ->
            if (fa) "اتصال مستقیم مسدود بود؛ در حال عبور هوشمند از مسیر کمکی DE…" else detail
        lower.contains("retrying with") ->
            if (fa) "در حال تست روش جایگزین ضد فیلتر…" else detail
        lower.contains("scanning gateways") ||
        lower.contains("scanning cloudflare gateways") ||
        lower.contains("finding clean") ||
        lower.contains("اسکن خودکار درگاه‌های کلودفلر") ->
            if (fa) "در حال اسکن و یافتن سریع‌ترین درگاه کلودفلر…" else "Scanning for cleanest Cloudflare gateway…"
        lower.contains("connecting to clean endpoint") ||
        lower.contains("اتصال به ip تمیز") ->
            if (fa) "در حال اتصال به سرور تمیز انتخاب‌شده…" else detail
        lower.contains("masque tunnel ended") || lower.contains("reconnecting") ->
            if (fa) "اتصال قطع شد؛ در حال اتصال دوباره…" else "Connection dropped; reconnecting…"
        lower.contains("h2 connect-ip status 400") || lower.contains("connect-ip status") ->
            if (fa) "در حال تغییر پروتکل متناسب با اپراتور اینترنت..." else "Adapting protocol for current carrier…"
        lower.contains("udp/1701 did not answer") || lower.contains("trying tcp") ->
            if (fa) "پورت UDP مسدود است؛ تغییر خودکار به کانال ضد فیلتر TCP..." else "UDP blocked; auto-switching to anti-censorship TCP…"
        lower.contains("new certificate") ->
            if (fa) "صدور کلید امن جدید و برقراری ارتباط مجدد..." else "New secure cert issued; re-verifying gateway…"
        lower.contains("starting") && lower.contains("…") ->
            if (fa) "در حال راه‌اندازی تونل امن..." else detail
        lower.contains("finding a fast node") ->
            if (fa) "یافتن سریع‌ترین سرور خروجی..." else "Selecting fastest exit node…"
        lower.contains("no clean endpoint") || lower.contains("clean list empty") ->
            if (fa) "در حال اسکن فرکانس‌های جایگزین کلودفلر..." else "Scanning alternative Cloudflare IP ranges…"
        lower.contains("timeout") || lower.contains("timed out") ->
            if (fa) "پاسخی در زمان مقرر دریافت نشد؛ تلاش ادامه دارد…" else "No response in time; still trying…"
        lower.contains("connection reset") || lower.contains("broken pipe") ->
            if (fa) "اتصال توسط شبکه قطع شد؛ تلاش ادامه دارد…" else "Connection reset by the network; still trying…"
        else -> detail
    }
}

private fun humanizeConnectionError(error: String, fa: Boolean): String {
    val lower = error.lowercase()
    return when {
        lower.contains("failed to bridge tun to socks5") ||
        lower.contains("خطا در اتصال رابط شبکه") ->
            if (fa) "خطا در اتصال رابط شبکه به تونل (tun2socks). لطفاً مجدداً امتحان کنید."
            else "Failed to bridge TUN interface to internal proxy via tun2socks. Please retry."
        lower.contains("previous tun2socks instance is still shutting down") ||
        lower.contains("موتور قبلی tun2socks") ->
            if (fa) "موتور قبلی شبکه هنوز در حال بسته شدن است (لطفاً ۲ ثانیه بعد مجدداً تلاش کنید)."
            else "Previous network engine is still shutting down. Please retry in 2 seconds."
        lower.contains("failed to provision cloudflare warp keys") ||
        lower.contains("failed to provision") ->
            if (fa) "عدم امکان دریافت خودکار کلیدهای کلودفلر. لطفاً وضعیت اتصال را بررسی کرده یا مجدداً تلاش کنید."
            else "Failed to provision Cloudflare WARP credentials. Please check your network or retry."
        lower.contains("aether engine failed to start") ||
        lower.contains("موتور aether اجرا نشد") ->
            if (fa) "خطا در اجرای فرایند Aether. لطفاً مجدداً اتصال را برقرار کنید."
            else "Aether engine process failed to start. Please try connecting again."
        lower.contains("no clean endpoint") ->
            if (fa) "ارتباط با درگاه‌های کلودفلر به دلیل اختلال شدید اینترنت برقرار نشد. حالت Asha PoW را امتحان کنید یا مجدداً دکمه اتصال را بزنید."
            else "Could not reach clean Cloudflare endpoints due to network censorship. Please retry or switch to Asha PoW mode."
        lower.contains("timeout") || lower.contains("timed out") ->
            if (fa) "زمان پاسخگویی شبکه به پایان رسید. لطفاً اتصال اینترنت گوشی خود را بررسی کنید یا مجدداً تلاش کنید."
            else "Connection timed out. Please check your network or try connecting again."
        lower.contains("refused") || lower.contains("reset") ->
            if (fa) "درگاه توسط اپراتور مسدود شد. در تلاش بعدی درگاه جایگزین انتخاب خواهد شد."
            else "Connection refused by carrier. An alternative gateway will be chosen on retry."
        else -> error
    }
}

private data class StepDisplayRow(
    val title: String,
    val detail: String,
    val state: StepState,
    val repeats: Int = 1,
)

private fun mapStepToCopy(raw: String, s: AppStrings, fa: Boolean): Pair<String, String> {
    val text = raw.trim()
    if (text.startsWith("Scan ") && !text.startsWith("Scan finished")) {
        val parts = text.removePrefix("Scan ").split(' ')
        val address = parts.firstOrNull().orEmpty()
        val reason = parts.getOrNull(1).orEmpty()
        val title = when (reason) {
            "trying" -> s.scanningAddress
            "400" -> s.rejectedNotMasque
            "access-denied" -> s.rejectedCertRefused
            "certificate" -> s.rejectedCertUnknown
            "timeout" -> s.rejectedTimeout
            "reset" -> s.rejectedReset
            "eof" -> s.rejectedEof
            else -> s.rejectedGeneral
        }
        return title to address
    }

    return when {
        text.startsWith("Starting ") -> {
            val proto = text.removePrefix("Starting ").trim().trimEnd('…', '.')
            (if (fa) "راه‌اندازی تانل امن" else "Starting secure tunnel") to proto
        }
        text.contains("Verifying Cloudflare credentials") ||
        text.contains("Checking Cloudflare credentials") ||
        text.contains("بررسی و اعتبارسنجی کلیدهای کلودفلر") ||
        text.contains("بررسی کلیدهای کلودفلر") -> {
            val proto = if (text.contains("(")) text.substringAfter("(").substringBefore(")").trim() else ""
            (if (fa) "بررسی کلیدهای کلودفلر" else "Verifying Cloudflare credentials") to proto
        }
        text.startsWith("Connecting to clean endpoint:") || text.startsWith("اتصال به IP تمیز:") -> {
            val ep = text.substringAfter(":").trim()
            (if (fa) "اتصال به آی‌پی تمیز" else "Connecting to clean endpoint") to ep
        }
        text.contains("Scanning Cloudflare gateways") || text.contains("اسکن خودکار درگاه‌های کلودفلر") -> {
            val proto = if (text.contains("(")) text.substringAfter("(").substringBefore(")").trim() else ""
            (if (fa) "اسکن خودکار درگاه‌های کلودفلر" else "Scanning Cloudflare gateways") to proto
        }
        text.contains("Candidate gateway selected") || text.contains("درگاه مناسب کلودفلر انتخاب شد") -> {
            (if (fa) "انتخاب درگاه پایدار کلودفلر" else "Selected Cloudflare gateway") to ""
        }
        text.contains("Testing Cloudflare routes") || text.contains("آزمایش مسیرهای پرسرعت کلودفلر") -> {
            (if (fa) "آزمایش مسیرهای پرسرعت کلودفلر" else "Testing Cloudflare routes") to ""
        }
        text.contains("Secure tunnel established") || text.contains("تانل امن برقرار شد") -> {
            (if (fa) "برقراری تانل رمزگذاری‌شده" else "Secure tunnel established") to ""
        }
        text.contains("Routing device traffic") || text.contains("هدایت ترافیک دستگاه به تانل") -> {
            s.routingDeviceTraffic to ""
        }
        text.contains("Connection established") || text.contains("متصل شد (تانل رمزگذاری‌شده فعال است)") -> {
            s.connectionEstablished to ""
        }
        text.contains("Enrolling MASQUE") || text.contains("تولید گواهی امن MASQUE") -> {
            (if (fa) "ثبت و صدور گواهی MASQUE" else "Enrolling MASQUE certificate") to ""
        }
        text.contains("Provisioning dedicated WireGuard") || text.contains("تولید هویت اختصاصی WireGuard") -> {
            (if (fa) "تولید هویت امن WireGuard" else "Provisioning WireGuard identity") to ""
        }
        text.contains("Enabling WARP service") || text.contains("فعال‌سازی سرویس WARP") -> {
            (if (fa) "فعال‌سازی سرویس WARP" else "Enabling WARP service") to ""
        }
        text.contains("WireGuard identity ready") || text.contains("کلید WireGuard آماده شد") -> {
            (if (fa) "کلید WireGuard آماده شد" else "WireGuard identity ready") to "✓"
        }
        text.contains("MASQUE identity ready") || text.contains("کلید MASQUE آماده شد") -> {
            (if (fa) "کلید MASQUE آماده شد" else "MASQUE identity ready") to "✓"
        }
        text.contains("WireGuard-over-MASQUE identity ready") || text.contains("کلید WireGuard-over-MASQUE آماده شد") -> {
            (if (fa) "کلید WOM آماده شد" else "WOM identity ready") to "✓"
        }
        text.contains("Cloudflare WARP identities ready") ||
        text.contains("Cloudflare WARP credentials verified") ||
        text.contains("تمامی کلیدها با موفقیت دریافت") ||
        text.contains("کلیدها با موفقیت تولید") -> {
            (if (fa) "هویت‌های کلودفلر آماده شد" else "WARP credentials verified") to "✓"
        }
        text.startsWith("Trying saved clean address") -> {
            s.tryingSavedAddress to text.substringAfterLast(" ").trimEnd('.')
        }
        text.startsWith("Saved clean address accepted") -> {
            s.savedAddressAnswered to text.substringAfterLast(" ").trimEnd('.')
        }
        text.startsWith("Saved clean HTTP/2 address") -> {
            s.newCleanAddressSaved to text.substringAfterLast(" ").trimEnd('.')
        }
        text.startsWith("Key ") || text.startsWith("Key:") -> {
            val raw = text.removePrefix("Key:").removePrefix("Key ").trim()
            when {
                raw.contains("handshake failed") -> {
                    val addr = raw.substringBefore(" ").trim()
                    (if (fa) "تلاش ناموفق کلید" else "Key edge failed") to addr
                }
                raw.contains("handshake ready") -> {
                    val addr = raw.substringBefore(" ").trim()
                    (if (fa) "تأیید سرور کلید" else "Key edge verified") to addr
                }
                raw.contains("trying ") -> {
                    val addr = raw.substringAfter("trying ").substringBefore(" ").trim()
                    (if (fa) "بررسی سرور کلید" else "Probing key edge") to addr
                }
                raw.contains("acquired") || raw.contains("via ") || raw.contains("ready") -> {
                    val route = text.substringAfter(" via ", "").substringBefore(" ").trim().trimEnd(')')
                    val label = if (route.isNotBlank()) route.uppercase() else raw.take(30)
                    s.keySaved to label
                }
                else -> {
                    val label = raw.take(30)
                    s.keySaved to label
                }
            }
        }
        text.startsWith("Starting Psiphon through") -> {
            val outer = text.removePrefix("Starting Psiphon through ").trim().trimEnd('…', '.')
            s.startingSecureTunnel to "Psiphon · $outer"
        }
        text.startsWith("Starting Psiphon") -> {
            s.startingSecureTunnel to "Psiphon"
        }
        text.startsWith("Creating device") -> {
            s.creatingDeviceVpn to ""
        }
        text.startsWith("Routing device") -> {
            s.routingDeviceTraffic to ""
        }
        text.startsWith("Asha PoW ready") || text.startsWith("Connection established") -> {
            s.connectionEstablished to ""
        }
        text.startsWith("Starting Asha PoW") -> {
            (if (fa) "راه‌اندازی Asha PoW…" else "Starting Asha PoW…") to ""
        }
        text.startsWith("Tunnel did not stay up") -> {
            val addr = text.substringAfter(" on ", "")
                .substringBefore(" That address")
                .substringBefore(". That")
                .trim()
                .trimEnd('.')
            (if (fa) "تغییر آدرس سرور به دلیل اختلال" else "Switching gateway address") to addr
        }
        text.startsWith("Every saved address failed") -> {
            (if (fa) "تلاش برای یافتن سرور جایگزین…" else "Searching for alternative gateway…") to ""
        }
        text.startsWith("UDP/1701 did not") -> {
            (if (fa) "عدم پاسخگویی پورت UDP" else "UDP port not responding") to ""
        }
        text.contains("did not connect") -> {
            val proto = text.substringBefore(" did not connect").trim()
            (if (fa) "عدم پاسخگویی لایه $proto" else "$proto did not respond") to ""
        }
        text.startsWith("No WARP transport could carry") -> {
            (if (fa) "عدم اتصال به لایه‌های ارتباطی؛ تلاش مجدد…" else "No transport reachable; retrying…") to ""
        }
        text.startsWith("Connecting ") -> {
            (if (fa) "اتصال به لایه " else "Connecting ") + text.removePrefix("Connecting ").trim().trimEnd('…') to ""
        }
        else -> text to ""
    }
}

private fun foldSteps(steps: List<ConnectionStep>, s: AppStrings, fa: Boolean): List<StepDisplayRow> {
    val rows = mutableListOf<StepDisplayRow>()
    for (step in steps) {
        val (title, detail) = mapStepToCopy(step.text, s, fa)
        val last = rows.lastOrNull()
        if (last != null && last.title == title && last.detail == detail) {
            rows[rows.lastIndex] = last.copy(state = step.state, repeats = last.repeats + 1)
        } else {
            rows += StepDisplayRow(title = title, detail = detail, state = step.state)
        }
    }
    return rows
}

@Composable
fun ConnectionStepsCard(
    s: AppStrings,
    lang: Lang,
    vpnStatus: VpnStatus,
    transportLabel: String = "",
    modifier: Modifier = Modifier,
) {
    val fa = lang == Lang.FA
    val stepsStatus by ConnectionStepsStore.status.collectAsStateWithLifecycle()

    // Badge label for the card header: the chain names its outer leg through
    // outerLabel; every other transport falls back to its rail name here.
    val badgeLabel = stepsStatus.outerLabel.ifBlank {
        when (transportLabel.ifBlank { "pow" }) {
            "pow" -> "PoW"
            "aether24" -> "Aether"
            "masque" -> "MASQUE"
            "wom" -> "WOM"
            "lantern" -> "Lantern"
            "wireguard" -> "WireGuard"
            "gool" -> "WARP-on-WARP"
            "psiphon" -> "Psiphon"
            "tor" -> "Tor"
            "shard" -> "SHARD"
            "custom" -> "Custom"
            else -> transportLabel
        }
    }
    val isVisible = (vpnStatus == VpnStatus.CONNECTING ||
        vpnStatus == VpnStatus.CONNECTED ||
        vpnStatus == VpnStatus.ERROR) && stepsStatus.steps.isNotEmpty()

    if (!isVisible) return

    val rows = remember(stepsStatus.steps, fa, vpnStatus) {
        val folded = foldSteps(stepsStatus.steps, s, fa)
        if (vpnStatus != VpnStatus.CONNECTING) {
            folded.map { if (it.state == StepState.RUNNING) it.copy(state = StepState.DONE) else it }
        } else folded
    }

    val scrollState = rememberScrollState()
    LaunchedEffect(rows.size, rows.lastOrNull()?.repeats) {
        scrollState.animateScrollTo(scrollState.maxValue)
    }

    CompositionLocalProvider(
        LocalLayoutDirection provides if (fa) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        Box(
            modifier = modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .background(SurfaceC)
                .border(0.5.dp, BorderC, RoundedCornerShape(8.dp))
                .padding(14.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.List,
                            contentDescription = null,
                            tint = Accent,
                            modifier = Modifier.size(14.dp),
                        )
                        Text(
                            text = s.connectionSteps,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }

                    if (vpnStatus == VpnStatus.CONNECTING) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            CircularProgressIndicator(
                                color = Accent,
                                strokeWidth = 1.5.dp,
                                modifier = Modifier.size(10.dp),
                            )
                            Text(
                                // outerLabel is set by the chain; every other
                                // transport must show ITS OWN name — the old
                                // hardcoded "PoW" fallback mislabelled a manual
                                // WireGuard connect as PoW.
                                text = badgeLabel.uppercase(),
                                color = Accent,
                                fontFamily = ShareTechMono,
                                fontSize = 9.sp,
                            )
                        }
                    }
                }

                HorizontalDivider(color = BorderC, thickness = 0.5.dp)

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 190.dp)
                        .verticalScroll(scrollState),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    rows.forEach { row ->
                        ConnectionStepRow(row, fa, lang)
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionStepRow(row: StepDisplayRow, fa: Boolean, lang: Lang) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .padding(top = 2.dp)
                .size(16.dp)
                .clip(CircleShape)
                .background(
                    when (row.state) {
                        StepState.DONE -> Accent.copy(alpha = 0.12f)
                        StepState.FAILED -> RedC.copy(alpha = 0.12f)
                        StepState.RETRYING -> OrangeC.copy(alpha = 0.15f)
                        StepState.RUNNING -> Color.Transparent
                    }
                ),
            contentAlignment = Alignment.Center,
        ) {
            when (row.state) {
                StepState.DONE -> Icon(
                    Icons.Default.Check,
                    contentDescription = null,
                    tint = Accent,
                    modifier = Modifier.size(11.dp),
                )
                StepState.FAILED -> Icon(
                    Icons.Default.Close,
                    contentDescription = null,
                    tint = RedC,
                    modifier = Modifier.size(11.dp),
                )
                StepState.RETRYING -> {
                    val spinTransition = rememberInfiniteTransition(label = "retry_spin")
                    val spinAngle by spinTransition.animateFloat(
                        initialValue = 0f, targetValue = 360f,
                        animationSpec = infiniteRepeatable(tween(2000, easing = LinearEasing), RepeatMode.Restart),
                        label = "spin_retry"
                    )
                    Icon(
                        Icons.Default.Tune,
                        contentDescription = null,
                        tint = OrangeC,
                        modifier = Modifier.size(11.dp).rotate(spinAngle),
                    )
                }
                StepState.RUNNING -> CircularProgressIndicator(
                    color = Accent,
                    trackColor = AccentMuted,
                    strokeWidth = 1.5.dp,
                    modifier = Modifier.size(11.dp),
                )
            }
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            val titleText = if (row.repeats > 1) {
                "${row.title} ×${row.repeats}"
            } else {
                row.title
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = titleText.localizeDigits(lang),
                    color = when (row.state) {
                        StepState.DONE -> TextPrimaryC
                        StepState.FAILED -> TextSecondaryC
                        StepState.RETRYING -> OrangeC
                        StepState.RUNNING -> Accent
                    },
                    fontFamily = displayFamily(lang),
                    fontSize = 11.sp,
                    fontWeight = if (row.state == StepState.RUNNING || row.state == StepState.RETRYING) FontWeight.SemiBold else FontWeight.Normal,
                    maxLines = 2,
                    modifier = Modifier.weight(1f, fill = false)
                )

                if (row.state == StepState.RETRYING) {
                    val s = stringsFor(lang)
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(3.dp))
                            .background(OrangeC.copy(alpha = 0.12f))
                            .border(0.5.dp, OrangeC.copy(alpha = 0.45f), RoundedCornerShape(3.dp))
                            .padding(horizontal = 4.dp, vertical = 1.dp)
                    ) {
                        Text(
                            text = s.stepRetryingTag,
                            color = OrangeC,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontSize = 8.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
            if (row.detail.isNotBlank()) {
                Text(
                    text = row.detail,
                    color = when (row.state) {
                        StepState.FAILED -> RedC.copy(alpha = 0.8f)
                        StepState.RETRYING -> OrangeC.copy(alpha = 0.85f)
                        else -> TextMutedC
                    },
                    fontFamily = ShareTechMono,
                    fontSize = 10.sp,
                    maxLines = 1,
                )
            }
        }
    }
}

/**
 * Settings card for the Aether CLI transport (v2.5.0). Every field round-trips
 * through one JSON blob in SettingsStore; empty optional fields emit no CLI
 * flag at all (see AetherCliConfig).
 */
@Composable
private fun Aether24SettingsCard(
    vm: ScanViewModel,
    fa: Boolean,
    s: AppStrings,
    lang: Lang,
) {
    val context = LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val json by vm.aether24Json.collectAsStateWithLifecycle()
    val vpnStats by VpnManager.stats.collectAsStateWithLifecycle()
    val parsed = remember(json) {
        runCatching { org.json.JSONObject(json) }.getOrElse { org.json.JSONObject() }
    }

    var scanningGateway by remember { mutableStateOf(false) }
    var scanStatusMsg by remember { mutableStateOf<String?>(null) }
    var scanErrorMsg by remember { mutableStateOf<String?>(null) }
    var showAdvancedTls by remember { mutableStateOf(false) }

    fun field(key: String): String =
        parsed.optString(key).takeIf { it != "null" }.orEmpty()

    fun update(key: String, value: String) {
        val next = runCatching { org.json.JSONObject(json) }.getOrElse { org.json.JSONObject() }
        next.put(key, value)
        vm.setAether24Json(next.toString())
    }

    fun updateInt(key: String, value: Int) {
        val next = runCatching { org.json.JSONObject(json) }.getOrElse { org.json.JSONObject() }
        next.put(key, value)
        vm.setAether24Json(next.toString())
    }

    fun updateBool(key: String, value: Boolean) {
        val next = runCatching { org.json.JSONObject(json) }.getOrElse { org.json.JSONObject() }
        next.put(key, value)
        vm.setAether24Json(next.toString())
    }

    val isVpnBusy = vpnStats.status == VpnStatus.CONNECTED || vpnStats.status == VpnStatus.CONNECTING
    val proto = field("protocol").ifBlank { "masque" }
    val http3Family = proto in listOf("masque", "wom", "mim")
    val wgFamily = proto in listOf("wireguard", "wg", "wom", "gool")
    val currentTransport = field("transport").ifBlank { "auto" }

    SectionLabel(s.transportAether24)
    CyberCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Text(
                s.transportAether24Desc,
                color = TextSecondaryC,
                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                fontSize = 10.sp,
                lineHeight = 14.sp,
            )

            // ── Protocol ──
            Text(
                s.aether24Protocol,
                color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
            )
            AetherChipRow(
                options = listOf(
                    "masque" to "MASQUE",
                    "wireguard" to "WIREGUARD",
                    "wom" to "WOM",
                    "gool" to "GOOL",
                    "mim" to "MIM",
                ),
                current = proto,
                onPick = { update("protocol", it) },
            )

            // ── MASQUE Transport (Veloce pattern: Auto / H2 / H3) ──
            if (http3Family) {
                Text(
                    s.aether24Transport,
                    color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
                )
                AetherChipRow(
                    options = listOf(
                        "auto" to "AUTO (H2→H3)",
                        "h2" to "HTTP/2 (TCP)",
                        "h3" to "HTTP/3 (QUIC)",
                    ),
                    current = currentTransport,
                    onPick = { update("transport", it) },
                )
            }

            // ── Gateway Scan Depth & IP Family (Veloce v2.5.0 parity) ──
            Text(
                s.aether24ScanMode,
                color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
            )
            AetherChipRow(
                options = com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.SCAN_MODES.map { it to it.uppercase() },
                current = field("scanMode").ifBlank { "balanced" },
                onPick = { update("scanMode", it) },
            )

            Text(
                s.aether24IpVersion,
                color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
            )
            AetherChipRow(
                options = listOf("" to "AUTO", "v4" to "IPv4", "v6" to "IPv6", "both" to "DUAL"),
                current = field("ip"),
                onPick = { update("ip", it) },
            )

            // ── Noize Obfuscation (WireGuard / GOOL / WOM) ──
            if (wgFamily) {
                Text(
                    s.aether24Noize,
                    color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
                )
                AetherChipRow(
                    options = listOf(
                        "" to "AUTO",
                        "off" to s.aether24Off,
                        "light" to "LIGHT",
                        "balanced" to "BALANCED",
                        "gfw" to "GFW",
                        "aggressive" to "MAX",
                    ),
                    current = field("noize"),
                    onPick = { update("noize", it) },
                )
            }

            // ── Gateway Peer + 1-Tap Veloce Gateway Scanner ──
            KvInput("Gateway peer", field("peer"), { update("peer", it) }, placeholder = "162.159.199.238:443")
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(
                            when {
                                scanningGateway -> OrangeC.copy(alpha = 0.14f)
                                isVpnBusy -> SurfaceC.copy(alpha = 0.6f)
                                else -> Accent.copy(alpha = 0.14f)
                            }
                        )
                        .border(
                            0.8.dp,
                            when {
                                scanningGateway -> OrangeC.copy(alpha = 0.6f)
                                isVpnBusy -> BorderC
                                else -> Accent.copy(alpha = 0.65f)
                            },
                            RoundedCornerShape(8.dp),
                        )
                        .clickable(enabled = !isVpnBusy || scanningGateway) {
                            if (scanningGateway) {
                                com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.stop()
                                scanningGateway = false
                                scanStatusMsg = null
                                return@clickable
                            }
                            scanningGateway = true
                            scanStatusMsg = s.aether24ScanningGateway
                            scanErrorMsg = null
                            scope.launch {
                                val currentCfg = com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.fromJson(
                                    json = json,
                                )
                                val result = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                    com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager.scanEndpoint(
                                        context = context,
                                        settings = currentCfg,
                                        onLog = { line ->
                                            if (line.contains("selected") || line.contains("ready") || line.contains("probing")) {
                                                scanStatusMsg = line.take(64)
                                            }
                                        },
                                    )
                                }
                                scanningGateway = false
                                result.onSuccess { ep ->
                                    update("peer", ep)
                                    scanStatusMsg = "${s.aether24GatewayFound} ($ep)"
                                    scanErrorMsg = null
                                }.onFailure { err ->
                                    scanStatusMsg = null
                                    scanErrorMsg = err.message ?: "Gateway scan failed"
                                }
                            }
                        }
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = when {
                            scanningGateway -> s.aether24StopScan
                            isVpnBusy -> s.aether24DisconnectToScan
                            else -> s.aether24ScanGateway
                        },
                        color = when {
                            scanningGateway -> OrangeC
                            isVpnBusy -> TextMutedC
                            else -> Accent
                        },
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                if (field("peer").isNotBlank() && !scanningGateway) {
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(SurfaceC)
                            .border(0.6.dp, BorderC, RoundedCornerShape(8.dp))
                            .clickable {
                                update("peer", "")
                                scanStatusMsg = null
                            }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text(
                            "AUTO",
                            color = TextSecondaryC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                        )
                    }
                }
            }
            scanStatusMsg?.let { msg ->
                Text(
                    msg,
                    color = Accent,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 10.sp,
                )
            }
            scanErrorMsg?.let { err ->
                Text(
                    err,
                    color = RedC,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 10.sp,
                )
            }

            // ── Aether v2.5.0: exit country, NAT64, opener ──
            if (http3Family && currentTransport != "h2") {
                val via = field("handshakeVia")
                Text(s.aether24ExitVia, color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp)
                AetherChipRow(
                    options = listOf("" to s.aether24Off, "DE" to "🇩🇪 DE"),
                    current = if (via.equals("DE", ignoreCase = true)) "DE" else if (via.isBlank()) "" else "custom",
                    onPick = { update("handshakeVia", it) },
                )
                KvInput("via", via, { update("handshakeVia", it.trim()) }, placeholder = "DE · socks5://host:port")
                Text(
                    s.aether24ExitViaDesc,
                    color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 9.sp, lineHeight = 13.sp,
                )
            }
            if (proto == "wom") {
                val nat64 = field("nat64").ifBlank { "auto" }
                Text(s.aether24Nat64, color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp)
                AetherChipRow(
                    options = listOf("auto" to "AUTO") +
                        com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.NAT64_COUNTRIES.map { it to it } +
                        listOf("off" to s.aether24Off),
                    current = nat64.uppercase().let { u -> if (u == "AUTO" || u == "OFF") u.lowercase() else u },
                    onPick = { update("nat64", it) },
                )
                Text(
                    s.aether24Nat64Desc,
                    color = TextSecondaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 9.sp, lineHeight = 13.sp,
                )
            }
            if (http3Family && currentTransport != "h2") {
                Text(s.aether24Opener, color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp)
                AetherChipRow(
                    options = com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig.OPENERS.map { it to it.uppercase() },
                    current = field("opener").ifBlank { "auto" },
                    onPick = { update("opener", it) },
                )
            }

            // ── Core Veloce Tunnel Controls: Exit Location, DNS, Keepalive, ECH, Fragment ──
            KvInput("Exit location", field("exitLoc"), { update("exitLoc", it.uppercase()) }, placeholder = "DE,SE · !IR,AZ")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(Modifier.weight(1.4f)) {
                    KvInput("Tunnel DNS", field("dns"), { update("dns", it) }, placeholder = "1.1.1.1,1.0.0.1")
                }
                Box(Modifier.weight(0.8f)) {
                    KvInput(
                        "Keepalive",
                        parsed.optInt("keepalive", 5).toString(),
                        { v -> updateInt("keepalive", v.filter { c -> c.isDigit() }.toIntOrNull()?.coerceIn(0, 3600) ?: 5) },
                        placeholder = "5",
                    )
                }
            }
            if (http3Family) {
                KvInput("MASQUE SNI", field("masqueSni"), { update("masqueSni", it) }, placeholder = "auto · a.com, b.com")
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    s.aether24Ech,
                    color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 11.sp, modifier = Modifier.weight(1f),
                )
                CyberToggle(checked = parsed.optBoolean("ech", false), onChange = { updateBool("ech", it) })
            }

            // ── Fragmentation (Aether default: off) ──
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    s.aether24Fragment,
                    color = TextPrimaryC, fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 11.sp, modifier = Modifier.weight(1f),
                )
                CyberToggle(checked = parsed.optBoolean("fragment", false), onChange = { updateBool("fragment", it) })
            }
            if (parsed.optBoolean("fragment", false)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Box(Modifier.weight(1f)) {
                        KvInput("size", field("fragmentSize"), { v -> update("fragmentSize", v.filter { c -> c.isDigit() }) })
                    }
                    Box(Modifier.weight(1f)) {
                        KvInput("delay", field("fragmentDelay"), { v -> update("fragmentDelay", v.filter { c -> c.isDigit() }) })
                    }
                }
            }

            // ── Collapsible Advanced API, Zero Trust & TLS Fingerprint Section ──
            Row(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(6.dp))
                    .background(SurfaceC)
                    .border(0.5.dp, BorderC, RoundedCornerShape(6.dp))
                    .clickable { showAdvancedTls = !showAdvancedTls }
                    .padding(horizontal = 10.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    s.aether24AdvancedTls,
                    color = TextSecondaryC,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 10.sp,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    if (showAdvancedTls) "▲" else "▼",
                    color = Accent,
                    fontFamily = ShareTechMono,
                    fontSize = 10.sp,
                )
            }

            if (showAdvancedTls) {
                KvInput("API address", field("apiAddress"), { update("apiAddress", it) }, placeholder = "api.devices.cloudflare.com")
                KvInput("API host", field("apiHost"), { update("apiHost", it) })
                KvInput("API SNI", field("apiSni"), { update("apiSni", it) })
                KvInput("Upstream proxy", field("upstream"), { update("upstream", it) }, placeholder = "socks5://host:port")
                KvInput("Team", field("team"), { update("team", it) }, placeholder = "organization")

                Text(
                    s.aether24TlsFingerprint,
                    color = TextMutedC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 9.sp,
                )
                KvInput("tls-groups", field("tlsGroups"), { update("tlsGroups", it) }, placeholder = "x25519:P-256")
                KvInput("tls-key-shares", field("tlsKeyShares"), { update("tlsKeyShares", it) })
                KvInput("tls-sigalgs", field("tlsSigalgs"), { update("tlsSigalgs", it) })
                KvInput("tls13-ciphers", field("tls13Ciphers"), { update("tls13Ciphers", it) })
                KvInput("tls-cert-compression", field("tlsCertCompression"), { update("tlsCertCompression", it) }, placeholder = "brotli")
                KvInput("tls-alps", field("tlsAlps"), { update("tlsAlps", it) }, placeholder = "new | old")

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "GREASE sigalgs", color = TextSecondaryC,
                        fontFamily = ShareTechMono, fontSize = 10.sp, modifier = Modifier.weight(1f),
                    )
                    CyberToggle(checked = parsed.optBoolean("enableGreaseSigalgs", false), onChange = { updateBool("enableGreaseSigalgs", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "ECH GREASE", color = TextSecondaryC,
                        fontFamily = ShareTechMono, fontSize = 10.sp, modifier = Modifier.weight(1f),
                    )
                    CyberToggle(checked = parsed.optBoolean("enableEchGrease", false), onChange = { updateBool("enableEchGrease", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "TLS verify", color = TextSecondaryC,
                        fontFamily = ShareTechMono, fontSize = 10.sp, modifier = Modifier.weight(1f),
                    )
                    CyberToggle(checked = parsed.optBoolean("tlsVerify", false), onChange = { updateBool("tlsVerify", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        s.aether24Insecure, color = TextSecondaryC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 10.sp, modifier = Modifier.weight(1f),
                    )
                    CyberToggle(checked = parsed.optBoolean("insecure", false), onChange = { updateBool("insecure", it) })
                }
            }
        }
    }
}

/** A single-choice chip row for the Aether card. [current] "custom" selects nothing. */
@Composable
private fun AetherChipRow(
    options: List<Pair<String, String>>,
    current: String,
    onPick: (String) -> Unit,
) {
    Row(
        Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        options.forEach { (value, label) ->
            val selected = current == value
            Box(
                Modifier
                    .clip(RoundedCornerShape(4.dp))
                    .background(if (selected) Accent.copy(alpha = 0.15f) else SurfaceC)
                    .border(0.5.dp, if (selected) Accent else BorderC, RoundedCornerShape(4.dp))
                    .clickable { onPick(value) }
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                Text(
                    label, color = if (selected) Accent else TextSecondaryC,
                    fontFamily = ShareTechMono, fontSize = 10.sp,
                )
            }
        }
    }
}

@Composable
private fun VpnConnectedDurationBadge(
    vm: ScanViewModel,
    lang: Lang,
    label: String,
) {
    val vpnStats by vm.vpnStats.collectAsStateWithLifecycle()
    if (vpnStats.status.isConnected) {
        val sec = vpnStats.connectedDurationSeconds
        val timeStr = "%02d:%02d:%02d".format(sec / 3600, (sec % 3600) / 60, sec % 60)
        Spacer(Modifier.size(4.dp))
        Text(
            "$label: $timeStr".localizeDigits(lang),
            color = TextSecondaryC,
            fontFamily = ShareTechMono,
            fontSize = 12.sp,
        )
    }
}

@Composable
private fun VpnTelemetryStatsPanel(
    vm: ScanViewModel,
    activeProfile: VpnProfile?,
    selectedTransport: String,
    s: AppStrings,
    lang: Lang,
    onSpeedTest: () -> Unit,
    onCheckingGeoChange: (Boolean) -> Unit,
    onGeoInfoChange: (GeoInfo?) -> Unit,
) {
    val context = LocalContext.current
    val vpnStats by vm.vpnStats.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val fa = lang == Lang.FA
    val dlColor = Color(0xFF00B8B8)
    val ulColor = Color(0xFFF59E0B)

    Row(
        Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Ping card
        Box(
            Modifier
                .weight(0.95f)
                .fillMaxHeight()
                .clip(RoundedCornerShape(16.dp))
                .background(SurfaceC)
                .border(1.dp, BorderC, RoundedCornerShape(16.dp))
                .padding(horizontal = 10.dp, vertical = 12.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                val ping = vpnStats.pingMs ?: activeProfile?.pingMs
                val pingColor = when {
                    ping == null -> TextMutedC
                    ping < 220 -> Accent
                    ping < 900 -> OrangeC
                    else -> RedC
                }
                Text(
                    if (ping != null) "${ping}ms".localizeDigits(lang) else "—",
                    color = pingColor,
                    fontFamily = ShareTechMono,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                )
                Spacer(Modifier.size(4.dp))
                Text(
                    if (fa) "پینگ" else "Ping",
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }

        // Speed + Exit IP dual-clarity card (Arman VPN teal download / amber upload)
        Box(
            Modifier
                .weight(1.55f)
                .fillMaxHeight()
                .clip(RoundedCornerShape(16.dp))
                .background(SurfaceC)
                .border(1.dp, BorderC, RoundedCornerShape(16.dp))
                .clickable { onSpeedTest() }
                .padding(horizontal = 10.dp, vertical = 12.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val exit = vpnStats.exitIp
                val country = vpnStats.country
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "↓ ${formatSpeed(vpnStats.downloadBps)}",
                        color = if (vpnStats.downloadBps > 0) dlColor else TextSecondaryC,
                        fontFamily = ShareTechMono,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                    )
                    Text(
                        "↑ ${formatSpeed(vpnStats.uploadBps)}",
                        color = if (vpnStats.uploadBps > 0) ulColor else TextSecondaryC,
                        fontFamily = ShareTechMono,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                    )
                }
                if (exit != null) {
                    val flag = if (country != null) IpFormatter.flag(country) + " " else ""
                    Text(
                        "$flag$exit",
                        color = BlueC,
                        fontFamily = ShareTechMono,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                } else {
                    Text(
                        s.speedLabel,
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }

        // 1-Tap Check IP & Delay action card
        Box(
            Modifier
                .weight(0.95f)
                .fillMaxHeight()
                .clip(RoundedCornerShape(16.dp))
                .background(BlueC.copy(alpha = 0.10f))
                .border(1.dp, BlueC.copy(alpha = 0.34f), RoundedCornerShape(16.dp))
                .clickable {
                    if (selectedTransport == "custom") {
                        activeProfile?.let { vm.measurePing(it) }
                    }
                    scope.launch {
                        val socks = VpnManager.activeSocksPort(context)
                        if (vpnStats.status.isConnected && socks == null) {
                            onGeoInfoChange(null)
                            android.widget.Toast.makeText(context, s.exitCheckUnavailable, android.widget.Toast.LENGTH_LONG).show()
                            return@launch
                        }
                        onCheckingGeoChange(true)
                        val geo = GeoLookup.lookup(if (vpnStats.status.isConnected) socks else null)
                        onGeoInfoChange(geo)
                        onCheckingGeoChange(false)
                    }
                }
                .padding(horizontal = 8.dp, vertical = 12.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Filled.Speed, null, tint = BlueC, modifier = Modifier.size(19.dp))
                Spacer(Modifier.size(4.dp))
                Text(
                    if (fa) "تست مسیر" else "Check IP",
                    color = BlueC,
                    fontFamily = bodyFamily(lang),
                    fontWeight = FontWeight.Bold,
                    fontSize = 11.sp,
                    maxLines = 1,
                )
            }
        }
    }

    val currentPing = vpnStats.pingMs ?: activeProfile?.pingMs
    if (currentPing != null && currentPing > 0) {
        HumanLatencyPill(
            latencyMs = currentPing,
            modifier = Modifier.fillMaxWidth()
        )
    }

    // Show live traffic waveform only when active so idle VPN screen stays serene and uncluttered
    if (vpnStats.status.isActive) {
        CyberTrafficOscilloscope(
            isConnected = vpnStats.status.isConnected,
            downloadBytesPerSec = vpnStats.downloadBps,
            uploadBytesPerSec = vpnStats.uploadBps,
            modifier = Modifier.fillMaxWidth()
        )
    }
}
