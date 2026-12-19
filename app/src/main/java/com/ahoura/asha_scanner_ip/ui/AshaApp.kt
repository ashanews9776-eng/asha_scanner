package com.ahoura.asha_scanner_ip.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.runtime.toMutableStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.ahoura.asha_scanner_ip.ui.components.CyberBackground
import com.ahoura.asha_scanner_ip.ui.components.CyberNavBar
import com.ahoura.asha_scanner_ip.ui.components.UpdateDialog
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.i18n.stringsFor
import com.ahoura.asha_scanner_ip.ui.theme.Asha_scanner_ipTheme
import com.ahoura.asha_scanner_ip.ui.screens.AboutScreen
import com.ahoura.asha_scanner_ip.ui.screens.CustomScanScreen
import com.ahoura.asha_scanner_ip.ui.screens.DiscoverScreen
import com.ahoura.asha_scanner_ip.ui.screens.HomeScreen
import com.ahoura.asha_scanner_ip.ui.screens.QuickScanScreen
import com.ahoura.asha_scanner_ip.ui.screens.ResultsScreen
import com.ahoura.asha_scanner_ip.ui.screens.ScanLiveScreen
import com.ahoura.asha_scanner_ip.ui.screens.TestIpsScreen

enum class Route { HOME, QUICK, CUSTOM, TEST, DISCOVER, LIVE, RESULTS, VPN, DNS, ABOUT, SPLIT_TUNNEL, SPEEDTEST, DOMAIN_RESOLVER, ROUTING }

const val TELEGRAM_HANDLE = "@asha_news2"
const val TELEGRAM_URL = "https://t.me/asha_news2"

@Composable
fun AshaApp(vm: ScanViewModel) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val stack = rememberSaveable(
        saver = listSaver<SnapshotStateList<Route>, String>(
            save = { list -> list.map { it.name } },
            restore = { saved ->
                val routes = saved.mapNotNull { name ->
                    runCatching { Route.valueOf(name) }.getOrNull()
                }
                if (routes.isEmpty()) mutableStateListOf(Route.HOME)
                else routes.toMutableStateList()
            }
        )
    ) {
        mutableStateListOf(Route.HOME)
    }
    val current = stack.last()

    fun push(r: Route) { stack.add(r) }
    fun replaceTop(r: Route) { stack[stack.lastIndex] = r }
    fun back() { if (stack.size > 1) stack.removeAt(stack.lastIndex) }
    fun home() { stack.clear(); stack.add(Route.HOME) }

    val lang by vm.language.collectAsStateWithLifecycle(initialValue = Lang.EN)
    val appTheme by vm.appTheme.collectAsStateWithLifecycle(initialValue = com.ahoura.asha_scanner_ip.core.model.AppTheme.CYBER_NEON)
    val fontScale by vm.fontScale.collectAsStateWithLifecycle(initialValue = com.ahoura.asha_scanner_ip.core.model.FontScaleOption.NORMAL)
    val state by vm.state.collectAsStateWithLifecycle()
    val direction = if (lang == Lang.FA) LayoutDirection.Rtl else LayoutDirection.Ltr

    LaunchedEffect(appTheme) {
        com.ahoura.asha_scanner_ip.ui.theme.currentAppTheme = appTheme
    }

    val currentDensity = androidx.compose.ui.platform.LocalDensity.current
    val scaledDensity = androidx.compose.ui.unit.Density(
        density = currentDensity.density,
        fontScale = currentDensity.fontScale * fontScale.multiplier,
    )

    val vpnStats by com.ahoura.asha_scanner_ip.core.vpn.VpnManager.stats.collectAsStateWithLifecycle()
    val isVpnActive = vpnStats.status == com.ahoura.asha_scanner_ip.core.vpn.VpnStatus.CONNECTING ||
                      vpnStats.status == com.ahoura.asha_scanner_ip.core.vpn.VpnStatus.CONNECTED

    // Battery optimization: animate the full backdrop only during active workload (scanning or active VPN session).
    // Idle screens freeze at a crisp static cyberpunk frame to eliminate 60fps frame loop battery drain.
    val animatedBg = state.isScanning || current == Route.LIVE || (current == Route.VPN && isVpnActive)

    CompositionLocalProvider(
        LocalLayoutDirection provides direction,
        LocalLang provides lang,
        LocalStrings provides stringsFor(lang),
        androidx.compose.ui.platform.LocalDensity provides scaledDensity,
    ) {
        Asha_scanner_ipTheme(lang = lang) {
            CyberBackground(animated = animatedBg) {
                val isNavBarVisible = current != Route.LIVE && current != Route.RESULTS

                Scaffold(
                    modifier = Modifier.fillMaxSize(),
                    containerColor = Color.Transparent,
                    bottomBar = {
                        CyberNavBar(
                            currentRoute = current,
                            visible = isNavBarVisible,
                            vpnConnected = vpnStats.status.isConnected,
                            onNavigate = { targetRoute ->
                                if (targetRoute == current) return@CyberNavBar
                                if (targetRoute == Route.HOME) {
                                    home()
                                } else {
                                    if (targetRoute == Route.QUICK) {
                                        vm.prepareQuickScan()
                                    }
                                    if (current == Route.HOME) {
                                        push(targetRoute)
                                    } else {
                                        replaceTop(targetRoute)
                                    }
                                }
                            }
                        )
                    }
                ) { inner ->
                    Box(Modifier.fillMaxSize().padding(inner)) {
                        AnimatedContent(
                            targetState = current,
                            transitionSpec = {
                                (fadeIn(tween(220)) + slideInVertically(tween(220)) { it / 20 })
                                    .togetherWith(fadeOut(tween(160)))
                            },
                            modifier = Modifier.fillMaxSize(),
                            label = "route",
                        ) { route ->
                            when (route) {
                                Route.HOME -> HomeScreen(
                                    vm = vm,
                                    onQuick = { vm.prepareQuickScan(); push(Route.QUICK) },
                                    onCustom = { push(Route.CUSTOM) },
                                    onTest = { push(Route.TEST) },
                                    onDiscover = { vm.prepareDiscover(); push(Route.DISCOVER) },
                                    onVpn = { push(Route.VPN) },
                                    onDns = { push(Route.DNS) },
                                    onSpeedTest = { push(Route.SPEEDTEST) },
                                    onAbout = { push(Route.ABOUT) },
                                    onToggleLang = { vm.toggleLanguage() },
                                    onDomainResolver = { push(Route.DOMAIN_RESOLVER) },
                                )
                                Route.QUICK -> QuickScanScreen(
                                    vm = vm, onBack = ::back,
                                    onStart = { vm.start(); replaceTop(Route.LIVE) },
                                )
                                Route.CUSTOM -> CustomScanScreen(
                                    vm = vm, onBack = ::back,
                                    onStart = { vm.start(); replaceTop(Route.LIVE) },
                                )
                                Route.TEST -> TestIpsScreen(
                                    vm = vm, onBack = ::back,
                                    onStart = { vm.start(); replaceTop(Route.LIVE) },
                                )
                                Route.DISCOVER -> DiscoverScreen(
                                    vm = vm, onBack = ::back,
                                    onStart = { vm.start(); replaceTop(Route.LIVE) },
                                )
                                Route.LIVE -> ScanLiveScreen(
                                    vm = vm,
                                    onCancel = { vm.stop() },
                                    onFinished = { replaceTop(Route.RESULTS) },
                                )
                                Route.RESULTS -> ResultsScreen(
                                    vm = vm,
                                    onAgain = { vm.reset(); home() },
                                    onBack = { vm.reset(); home() },
                                    onConnectVpn = { cleanIp ->
                                        vm.connectWithScannedIp(context, cleanIp, state.parsedProxy)
                                        push(Route.VPN)
                                    },
                                    onOpenVpn = { push(Route.VPN) },
                                )
                                Route.VPN -> com.ahoura.asha_scanner_ip.ui.screens.VpnScreen(
                                    vm = vm,
                                    onBack = ::back,
                                    onSplitTunnel = { push(Route.SPLIT_TUNNEL) },
                                    onSpeedTest = { push(Route.SPEEDTEST) },
                                    onRoutingRules = { push(Route.ROUTING) },
                                )
                                Route.DNS -> com.ahoura.asha_scanner_ip.ui.screens.DnsScreen(
                                    vm = vm,
                                    onBack = ::back,
                                    onOpenVpn = { push(Route.VPN) },
                                )
                                Route.SPLIT_TUNNEL -> com.ahoura.asha_scanner_ip.ui.screens.SplitTunnelScreen(
                                    onBack = ::back,
                                )
                                Route.SPEEDTEST -> com.ahoura.asha_scanner_ip.ui.screens.SpeedTestScreen(
                                    onBack = ::back,
                                )
                                Route.ABOUT -> AboutScreen(
                                    vm = vm,
                                    onBack = ::back,
                                    onRoutingRules = { push(Route.ROUTING) },
                                )
                                Route.DOMAIN_RESOLVER -> com.ahoura.asha_scanner_ip.ui.screens.DomainResolverScreen(
                                    vm = vm,
                                    onBack = ::back,
                                    onScanIps = { push(Route.TEST) },
                                )
                                Route.ROUTING -> com.ahoura.asha_scanner_ip.ui.screens.RoutingRulesScreen(
                                    vm = vm,
                                    onBack = ::back,
                                )
                            }
                        }

                        // Show update dialog if available
                        state.updateInfo?.let { info ->
                            UpdateDialog(
                                version = info.version,
                                url = info.url,
                                downloadUrl = info.downloadUrl,
                                changelog = info.changelog,
                                onDismiss = { vm.dismissUpdate() }
                            )
                        }
                    }
                }
            }
        }
    }

    BackHandler(enabled = current != Route.HOME) {
        if (current == Route.RESULTS || current == Route.LIVE) { vm.reset(); home() } else back()
    }
}
