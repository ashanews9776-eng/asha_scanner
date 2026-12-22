package com.ahoura.asha_scanner_ip.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.animateColorAsState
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Place
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ahoura.asha_scanner_ip.BuildConfig
import com.ahoura.asha_scanner_ip.core.guard.IpFormatter
import com.ahoura.asha_scanner_ip.core.ipsrc.CloudflareRanges
import com.ahoura.asha_scanner_ip.core.model.AppTheme
import com.ahoura.asha_scanner_ip.core.vpn.VpnStatus
import com.ahoura.asha_scanner_ip.ui.TELEGRAM_HANDLE
import com.ahoura.asha_scanner_ip.ui.TELEGRAM_URL
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.CyberTrafficHopHud
import com.ahoura.asha_scanner_ip.ui.components.HumanLatencyPill
import com.ahoura.asha_scanner_ip.ui.components.Pill
import com.ahoura.asha_scanner_ip.ui.components.SectionLabel
import com.ahoura.asha_scanner_ip.ui.components.StaggerIn
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.i18n.localizeDigits
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentDim
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.GoldC
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextFadedC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import com.ahoura.asha_scanner_ip.ui.theme.isLightTheme

private val Teal = Color(0xFF14B8A6)

@Composable
fun HomeScreen(
    vm: com.ahoura.asha_scanner_ip.ui.ScanViewModel,
    onQuick: () -> Unit,
    onCustom: () -> Unit,
    onTest: () -> Unit,
    onDiscover: () -> Unit,
    onVpn: () -> Unit,
    onDns: () -> Unit,
    onSpeedTest: () -> Unit,
    onAbout: () -> Unit,
    onToggleLang: () -> Unit,
    onDomainResolver: () -> Unit = {},
) {
    val context = LocalContext.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val state by vm.state.collectAsStateWithLifecycle()
    val vpnStats by vm.vpnStats.collectAsStateWithLifecycle()
    val appTheme by vm.appTheme.collectAsStateWithLifecycle()
    val manualUpdateState by vm.manualUpdateState.collectAsStateWithLifecycle()
    val scrollState = rememberScrollState()

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(16.dp))

        // ── Clean Brand Header + Quick Controls ───────────────────────────────
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = if (fa) "اَشا اسکنر" else "Asha Scanner",
                    color = TextPrimaryC,
                    fontFamily = displayFamily(lang),
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = s.homeSubtitle,
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 12.sp,
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                // Quick Light / Dark switch
                HeaderIconButton(
                    icon = if (isLightTheme) Icons.Filled.DarkMode else Icons.Filled.LightMode,
                    tint = if (isLightTheme) BlueC else OrangeC,
                    contentDescription = "Theme",
                    onClick = {
                        val next = if (appTheme == AppTheme.LIGHT_CLEAN) AppTheme.CYBER_NEON else AppTheme.LIGHT_CLEAN
                        vm.setAppTheme(next)
                    },
                )
                LangChip(lang, onToggleLang)
                HeaderIconButton(
                    icon = Icons.Default.Settings,
                    tint = TextPrimaryC,
                    contentDescription = "Settings",
                    onClick = onAbout,
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // ── Persistent Update Banner (shows whenever a newer GitHub release is found) ──
        val pendingUpdate = manualUpdateState as? com.ahoura.asha_scanner_ip.ui.ScanViewModel.ManualUpdateState.Available
        if (pendingUpdate != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(AccentMuted)
                    .border(1.dp, AccentBorder.copy(alpha = 0.7f), RoundedCornerShape(12.dp))
                    .clickable { vm.showPendingUpdateDialog() }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(Accent.copy(alpha = 0.18f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Default.Download, contentDescription = null, tint = Accent, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "${s.settingsUpdateAvailable} (${pendingUpdate.version})",
                        color = Accent,
                        fontFamily = displayFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = s.settingsDownloadUpdate,
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = Accent,
                    modifier = Modifier.size(18.dp),
                )
            }
            Spacer(Modifier.height(10.dp))
        }

        // ── Live Carrier / Status Strip ───────────────────────────────────────
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(SurfaceC)
                    .border(1.dp, BorderC, RoundedCornerShape(999.dp))
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (vpnStats.status.isConnected) Accent else BlueC),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = state.ispInfo.take(26),
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Pill("v${BuildConfig.VERSION_NAME}")
        }

        Spacer(Modifier.height(16.dp))

        // ── Resume Scan Banner (if interrupted scan exists) ───────────────────
        if (state.resumeSnapshot != null) {
            val snap = state.resumeSnapshot!!
            val bannerText = s.resumeScanBanner
                .replace("{0}", snap.testedCount.toString().localizeDigits(lang))
                .replace("{1}", snap.totalCount.toString().localizeDigits(lang))
                .replace("{2}", snap.healthyResults.size.toString().localizeDigits(lang))

            CyberCard(
                modifier = Modifier.fillMaxWidth(),
                bgColor = AccentMuted,
                borderColor = AccentBorder,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(Accent),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = bannerText,
                            color = TextPrimaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .background(Accent)
                                .clickable {
                                    vm.resumeScan()
                                    onQuick()
                                }
                                .padding(vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = s.resumeScanBtn,
                                color = OnAccent,
                                fontFamily = bodyFamily(lang),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(SurfaceC)
                                .border(1.dp, BorderC, RoundedCornerShape(10.dp))
                                .clickable { vm.discardResume() }
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = s.discardResumeBtn,
                                color = TextSecondaryC,
                                fontFamily = bodyFamily(lang),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
        }

        // ── HERO CARD: ASHA SMART VPN ─────────────────────────────────────────
        StaggerIn(0) {
            val isConnected = vpnStats.status.isConnected
            val isConnecting = vpnStats.status == VpnStatus.CONNECTING || vpnStats.status == VpnStatus.DISCONNECTING
            val statusColor by animateColorAsState(
                targetValue = when (vpnStats.status) {
                    VpnStatus.CONNECTED -> Accent
                    VpnStatus.CONNECTING, VpnStatus.DISCONNECTING -> OrangeC
                    VpnStatus.ERROR -> RedC
                    VpnStatus.DISCONNECTED -> TextMutedC
                },
                animationSpec = tween(420),
                label = "home_hero_status_color",
            )
            val statusLabel = when (vpnStats.status) {
                VpnStatus.CONNECTED -> s.connected
                VpnStatus.CONNECTING, VpnStatus.DISCONNECTING -> s.connecting
                VpnStatus.ERROR -> if (fa) "خطا" else "ERROR"
                VpnStatus.DISCONNECTED -> s.disconnected
            }
            val heroShape = RoundedCornerShape(22.dp)
            val heroBrush = when {
                isConnected -> Brush.linearGradient(
                    listOf(Accent.copy(alpha = if (isLightTheme) 0.16f else 0.22f), SurfaceC),
                )
                isConnecting -> Brush.linearGradient(
                    listOf(OrangeC.copy(alpha = if (isLightTheme) 0.16f else 0.20f), SurfaceC),
                )
                else -> Brush.linearGradient(
                    listOf(BlueC.copy(alpha = if (isLightTheme) 0.06f else 0.09f), SurfaceC),
                )
            }

            Box(
                Modifier
                    .fillMaxWidth()
                    .clip(heroShape)
                    .background(heroBrush)
                    .border(
                        width = if (isConnected || isConnecting) 1.5.dp else 1.dp,
                        color = if (isConnected || isConnecting) statusColor.copy(alpha = 0.55f) else BorderC,
                        shape = heroShape,
                    )
                    .clickable(onClick = onVpn)
                    .padding(18.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(52.dp)
                                .clip(RoundedCornerShape(16.dp))
                                .background(
                                    when {
                                        isConnected -> Accent.copy(alpha = 0.20f)
                                        isConnecting -> OrangeC.copy(alpha = 0.20f)
                                        else -> AccentMuted
                                    },
                                )
                                .border(
                                    1.dp,
                                    (if (isConnecting) OrangeC else Accent).copy(alpha = 0.28f),
                                    RoundedCornerShape(16.dp),
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = if (isConnected) Icons.Filled.Shield else Icons.Filled.Bolt,
                                contentDescription = null,
                                tint = if (isConnecting) OrangeC else Accent,
                                modifier = Modifier.size(26.dp),
                            )
                        }

                        Spacer(Modifier.width(14.dp))

                        Column(Modifier.weight(1f)) {
                            Text(
                                text = s.smartVpnCardTitle,
                                color = TextPrimaryC,
                                fontFamily = displayFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 17.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.height(5.dp))
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Pill(
                                    text = statusLabel,
                                    textColor = statusColor,
                                    borderColor = statusColor.copy(alpha = 0.35f),
                                    bgColor = statusColor.copy(alpha = 0.12f),
                                )
                                val transportTag = vm.selectedTransport.collectAsStateWithLifecycle().value.uppercase()
                                Pill(
                                    text = transportTag,
                                    textColor = TextSecondaryC,
                                    borderColor = BorderC,
                                    bgColor = SurfaceAltC,
                                )
                            }
                        }

                        // Direct 1-tap Quick-Toggle button (Arman VPN-inspired instant power switch)
                        val quickBtnBg = when {
                            isConnected -> Accent
                            isConnecting -> OrangeC
                            else -> SurfaceAltC
                        }
                        val quickBtnTint = if (isConnected || isConnecting) OnAccent else TextPrimaryC
                        Box(
                            Modifier
                                .size(46.dp)
                                .clip(CircleShape)
                                .background(quickBtnBg)
                                .border(
                                    1.5.dp,
                                    if (isConnected || isConnecting) quickBtnBg else AccentBorder,
                                    CircleShape,
                                )
                                .clickable {
                                    if (vpnStats.status.isActive) {
                                        vm.stopVpn(context)
                                    } else {
                                        val prep = android.net.VpnService.prepare(context)
                                        val selected = vm.selectedTransport.value
                                        if (prep != null || selected == "custom") {
                                            onVpn()
                                        } else {
                                            vm.startVpnTransport(context, selected)
                                        }
                                    }
                                },
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Filled.PowerSettingsNew,
                                contentDescription = if (isConnected) s.disconnected else s.connected,
                                tint = quickBtnTint,
                                modifier = Modifier.size(22.dp),
                            )
                        }
                    }

                    if (isConnected) {
                        val sec = vpnStats.connectedDurationSeconds
                        val timeStr = "%02d:%02d:%02d".format(sec / 3600, (sec % 3600) / 60, sec % 60)
                        val ping = vpnStats.pingMs
                        val dlColor = Color(0xFF00B8B8)
                        val ulColor = Color(0xFFF59E0B)
                        fun fmtRate(bps: Long): String = when {
                            bps >= 1024 * 1024 -> "%.1f MB/s".format(bps / 1048576.0)
                            bps >= 1024 -> "${bps / 1024} KB/s"
                            else -> "$bps B/s"
                        }
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(SurfaceC.copy(alpha = 0.72f))
                                .border(1.dp, BorderC.copy(alpha = 0.7f), RoundedCornerShape(12.dp))
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = timeStr.localizeDigits(lang) + (if (ping != null) " · ${ping}ms" else ""),
                                color = AccentDim,
                                fontFamily = ShareTechMono,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                            )
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "↓ ${fmtRate(vpnStats.downloadBps)}",
                                    color = dlColor,
                                    fontFamily = ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "↑ ${fmtRate(vpnStats.uploadBps)}",
                                    color = ulColor,
                                    fontFamily = ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                        }
                    } else {
                        Text(
                            text = s.smartVpnCardSubtitle,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 12.5.sp,
                            lineHeight = 19.sp,
                        )
                    }
                }
            }

            if (isConnected) {
                Spacer(Modifier.height(10.dp))
                CyberTrafficHopHud(
                    isConnected = true,
                    carrierName = state.ispInfo.ifBlank { "Mobile Network" },
                    exitLocation = vpnStats.country?.let { IpFormatter.flag(it) + " " + it } ?: "—",
                    onClick = onVpn,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Spacer(Modifier.height(18.dp))

        // ── PRIMARY TOOLS: 2×2 BENTO GRID ─────────────────────────────────────
        SectionLabel(label = s.homeToolsTitle)
        Spacer(Modifier.height(10.dp))

        StaggerIn(1) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    BentoToolTile(
                        icon = Icons.Filled.Radar,
                        tint = BlueC,
                        title = s.cleanIpScanTitle,
                        subtitle = s.cleanIpScanSubtitle,
                        badge = "1-TAP",
                        onClick = onQuick,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                    BentoToolTile(
                        icon = Icons.Filled.Dns,
                        tint = GoldC,
                        title = s.dnsTool,
                        subtitle = s.dnsToolDesc,
                        onClick = onDns,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                }

                Row(
                    Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    BentoToolTile(
                        icon = Icons.Filled.Speed,
                        tint = Accent,
                        title = s.speedTestTitle,
                        subtitle = s.speedTestSubtitle,
                        onClick = onSpeedTest,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                    BentoToolTile(
                        icon = Icons.Filled.Tune,
                        tint = Teal,
                        title = s.customScan,
                        subtitle = s.customScanDesc,
                        onClick = onCustom,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // ── SECONDARY DIAGNOSTICS GROUPED CARD ────────────────────────────────
        StaggerIn(2) {
            CyberCard(
                modifier = Modifier.fillMaxWidth(),
                padding = androidx.compose.foundation.layout.PaddingValues(0.dp),
            ) {
                Column {
                    UtilityListRow(
                        icon = Icons.Filled.CheckCircle,
                        tint = OrangeC,
                        title = s.testIps,
                        subtitle = s.testIpsDesc,
                        onClick = onTest,
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp, modifier = Modifier.padding(horizontal = 16.dp))
                    UtilityListRow(
                        icon = Icons.Filled.Place,
                        tint = Teal,
                        title = s.discoverColos,
                        subtitle = s.discoverColosDesc,
                        onClick = onDiscover,
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp, modifier = Modifier.padding(horizontal = 16.dp))
                    UtilityListRow(
                        icon = Icons.Filled.Language,
                        tint = Accent,
                        title = s.domainResolverTitle,
                        subtitle = s.domainResolverSubtitle,
                        onClick = onDomainResolver,
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        // ── TELEGRAM COMMUNITY CARD ───────────────────────────────────────────
        Row(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(BlueC.copy(alpha = 0.08f))
                .border(1.dp, BlueC.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                .clickable { openUrl(context, TELEGRAM_URL) }
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(BlueC.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.AutoMirrored.Filled.Send, null, tint = BlueC, modifier = Modifier.size(20.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = s.telegramChannel,
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 11.sp,
                )
                Text(
                    text = TELEGRAM_HANDLE,
                    color = BlueC,
                    fontFamily = ShareTechMono,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                )
            }
            Pill(
                text = s.join,
                textColor = BlueC,
                borderColor = BlueC.copy(alpha = 0.35f),
                bgColor = BlueC.copy(alpha = 0.12f),
            )
        }

        Spacer(Modifier.height(16.dp))

        // ── Compact Footer ────────────────────────────────────────────────────
        Row(
            Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp, horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${s.cfRanges} ", color = TextFadedC, fontFamily = bodyFamily(lang), fontSize = 11.sp)
                Text("${CloudflareRanges.V4.size}", color = Accent, fontFamily = ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text(" ${s.cidrs}", color = TextFadedC, fontFamily = bodyFamily(lang), fontSize = 11.sp)
            }
            Text(
                text = s.license,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                modifier = Modifier.clickable(onClick = onAbout),
            )
        }

        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun HeaderIconButton(
    icon: ImageVector,
    tint: Color,
    contentDescription: String,
    onClick: () -> Unit,
) {
    Box(
        Modifier
            .size(38.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(SurfaceC)
            .border(1.dp, BorderC, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = contentDescription, tint = tint, modifier = Modifier.size(18.dp))
    }
}

@Composable
private fun BentoToolTile(
    icon: ImageVector,
    tint: Color,
    title: String,
    subtitle: String,
    badge: String? = null,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(18.dp)
    Box(
        modifier
            .clip(shape)
            .background(SurfaceC)
            .border(1.dp, BorderC, shape)
            .clickable(onClick = onClick)
            .padding(14.dp),
    ) {
        Column(verticalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxHeight()) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Box(
                    Modifier
                        .size(42.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(tint.copy(alpha = 0.13f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(icon, null, tint = tint, modifier = Modifier.size(21.dp))
                }
                if (badge != null) {
                    Pill(
                        text = badge,
                        textColor = tint,
                        borderColor = tint.copy(alpha = 0.35f),
                        bgColor = tint.copy(alpha = 0.12f),
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Column {
                Text(
                    text = title,
                    color = TextPrimaryC,
                    fontFamily = displayFamily(lang),
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = subtitle,
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun UtilityListRow(
    icon: ImageVector,
    tint: Color,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(tint.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                color = TextPrimaryC,
                fontFamily = displayFamily(lang),
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                lineHeight = 15.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(8.dp))
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = TextMutedC, modifier = Modifier.size(20.dp))
    }
}

/** Crisp pill that switches between FA and EN. */
@Composable
private fun LangChip(lang: Lang, onToggle: () -> Unit) {
    val label = if (lang == Lang.EN) "فارسی" else "EN"
    val font = if (lang == Lang.EN) Vazirmatn else ShareTechMono
    Box(
        Modifier
            .height(38.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(SurfaceC)
            .border(1.dp, BorderC, RoundedCornerShape(12.dp))
            .clickable(onClick = onToggle)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(label, color = BlueC, fontFamily = font, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
    }
}

private fun openUrl(context: android.content.Context, url: String) {
    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
}
