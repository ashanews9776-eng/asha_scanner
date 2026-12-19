package com.ahoura.asha_scanner_ip.ui.components

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.vpn.Subscription
import com.ahoura.asha_scanner_ip.core.vpn.SubscriptionHeaders
import com.ahoura.asha_scanner_ip.core.vpn.VpnProfile
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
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
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SuccessGreen
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import com.ahoura.asha_scanner_ip.ui.theme.monoFamily

/**
 * Clean 3-tab Server & Subscription Manager:
 * - Tab 0: Servers (auto-select fastest, latency badges, 2-hop relay chaining, Aether tools)
 * - Tab 1: Subscriptions (URL sync, quota progress bar, expiry countdown)
 * - Tab 2: Add / Import (auto-detects single/multi links, Xray JSON, WireGuard .conf, sub URL, or StormDNS)
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConfigManagerBottomSheet(
    vm: ScanViewModel,
    onDismiss: () -> Unit,
) {
    val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val clipboard = LocalClipboardManager.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val context = LocalContext.current

    val profiles by vm.savedProfiles.collectAsStateWithLifecycle(initialValue = emptyList())
    val activeProfile by vm.activeProfile.collectAsStateWithLifecycle(initialValue = null)
    val subscriptions by vm.subscriptions.collectAsStateWithLifecycle(initialValue = emptyList())
    val isRefreshingSubs by vm.isRefreshingSubs.collectAsStateWithLifecycle()
    val subStatus by vm.subStatusMessage.collectAsStateWithLifecycle()
    val isTestingAll by vm.isTestingAllProfiles.collectAsStateWithLifecycle()
    val autoSelectMsg by vm.autoSelectMessage.collectAsStateWithLifecycle()
    val warpKeys by vm.warpKeysStatus.collectAsStateWithLifecycle()
    val isRenewingKeys by vm.isRenewingWarpKeys.collectAsStateWithLifecycle()
    val renewalMessage by vm.warpKeyRenewalMessage.collectAsStateWithLifecycle()

    // 0 = Servers, 1 = Subscriptions, 2 = Add / Import
    var selectedTab by remember { mutableIntStateOf(0) }
    var showQrScanner by remember { mutableStateOf(false) }
    var qrShowingProfile by remember { mutableStateOf<VpnProfile?>(null) }
    var vaultSealingProfile by remember { mutableStateOf<VpnProfile?>(null) }
    var chainingProfile by remember { mutableStateOf<VpnProfile?>(null) }
    var showKeysCard by remember { mutableStateOf(false) }
    var autoAddedNotification by remember { mutableStateOf(false) }

    // Add / Import states
    var addMode by remember { mutableIntStateOf(0) } // 0 = Smart Paste, 1 = StormDNS Manual
    var inputLink by remember { mutableStateOf("") }
    var inputName by remember { mutableStateOf("") }
    var importFeedback by remember { mutableStateOf<String?>(null) }
    var stormDomain by remember { mutableStateOf("") }
    var stormKey by remember { mutableStateOf("") }
    var stormMethod by remember { mutableStateOf("1") }

    // Subscription add states
    var subUrlInput by remember { mutableStateOf("") }
    var subNameInput by remember { mutableStateOf("") }
    var subUaInput by remember { mutableStateOf("") }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheet,
        containerColor = SurfaceC,
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .padding(bottom = 28.dp),
        ) {
            // ── Header ───────────────────────────────────────────────────────
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    s.manageConfigs,
                    color = TextPrimaryC,
                    fontFamily = displayFamily(lang),
                    fontWeight = FontWeight.Bold,
                    fontSize = 17.sp,
                )
                Box(
                    Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(BlueC.copy(alpha = 0.12f))
                        .border(1.dp, BlueC.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                        .clickable { showQrScanner = true }
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        Icon(Icons.Filled.QrCodeScanner, null, tint = BlueC, modifier = Modifier.size(15.dp))
                        Text("QR", color = BlueC, fontFamily = ShareTechMono, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            // ── 3-Tab Segmented Switcher ─────────────────────────────────────
            Row(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(SurfaceAltC)
                    .border(1.dp, BorderC, RoundedCornerShape(14.dp))
                    .padding(4.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                listOf(
                    Triple(0, "${s.tabServers} (${profiles.size})".localizeDigits(lang), selectedTab == 0),
                    Triple(1, "${s.tabSubscriptions} (${subscriptions.size})".localizeDigits(lang), selectedTab == 1),
                    Triple(2, "+ ${s.tabAddImport}", selectedTab == 2),
                ).forEach { (idx, label, active) ->
                    Box(
                        Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (active) Accent else Color.Transparent)
                            .clickable {
                                selectedTab = idx
                                importFeedback = null
                            }
                            .padding(vertical = 9.dp, horizontal = 4.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            label,
                            color = if (active) OnAccent else TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            when (selectedTab) {
                // ── TAB 0: SERVERS ───────────────────────────────────────────
                0 -> {
                    // Top action row: Auto-Select Fastest + Aether 5x + Keys
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        // One-Tap Auto-Select Fastest
                        Box(
                            Modifier
                                .weight(1.3f)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isTestingAll) SurfaceAltC else AccentMuted)
                                .border(1.dp, if (isTestingAll) BorderC else AccentBorder, RoundedCornerShape(10.dp))
                                .clickable(enabled = !isTestingAll && profiles.isNotEmpty()) {
                                    vm.testAllProfilesAndPickFastest(connectFastest = false)
                                }
                                .padding(horizontal = 10.dp, vertical = 9.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                if (isTestingAll) {
                                    CircularProgressIndicator(Modifier.size(13.dp), strokeWidth = 2.dp, color = Accent)
                                } else {
                                    Icon(Icons.Filled.Speed, null, tint = Accent, modifier = Modifier.size(14.dp))
                                }
                                Text(
                                    if (isTestingAll) s.testingAllServers else s.autoSelectFastest,
                                    color = Accent,
                                    fontFamily = bodyFamily(lang),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        // Auto-Generate Aether 5x
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(SurfaceAltC)
                                .border(1.dp, BorderC, RoundedCornerShape(10.dp))
                                .clickable {
                                    vm.autoGenerateAetherConfigs()
                                    autoAddedNotification = true
                                }
                                .padding(horizontal = 9.dp, vertical = 9.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                Icon(Icons.Filled.Bolt, null, tint = Accent, modifier = Modifier.size(14.dp))
                                Text("Aether", color = TextPrimaryC, fontFamily = ShareTechMono, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }

                        // WARP Keys Toggle
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (showKeysCard) AccentMuted else SurfaceAltC)
                                .border(1.dp, if (showKeysCard) AccentBorder else BorderC, RoundedCornerShape(10.dp))
                                .clickable {
                                    showKeysCard = !showKeysCard
                                    if (showKeysCard) vm.refreshWarpKeys()
                                }
                                .padding(horizontal = 8.dp, vertical = 9.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                                Icon(Icons.Filled.VpnKey, null, tint = if (showKeysCard) Accent else BlueC, modifier = Modifier.size(13.dp))
                                Icon(
                                    if (showKeysCard) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
                                    null,
                                    tint = if (showKeysCard) Accent else TextSecondaryC,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                        }
                    }

                    if (!autoSelectMsg.isNullOrBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            autoSelectMsg!!,
                            color = SuccessGreen,
                            fontFamily = bodyFamily(lang),
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 11.sp,
                        )
                    }

                    if (autoAddedNotification) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            s.aetherAutoConfigsAdded,
                            color = Accent,
                            fontFamily = bodyFamily(lang),
                            fontSize = 11.sp,
                        )
                    }

                    if (showKeysCard) {
                        Spacer(Modifier.height(8.dp))
                        WarpKeysStatusPanel(
                            warpKeys = warpKeys,
                            isRenewing = isRenewingKeys,
                            renewalMessage = renewalMessage,
                            onRenew = { vm.renewAllWarpKeys() },
                        )
                    }

                    Spacer(Modifier.height(10.dp))

                    if (profiles.isEmpty()) {
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .height(150.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("∅", color = TextMutedC, fontFamily = ShareTechMono, fontSize = 28.sp)
                                Text(
                                    s.noActiveConfig,
                                    color = TextSecondaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 12.sp,
                                )
                            }
                        }
                    } else {
                        val profileById = remember(profiles) { profiles.associateBy { it.id } }
                        LazyColumn(
                            Modifier
                                .fillMaxWidth()
                                .weight(1f, fill = false),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(profiles, key = { it.id }) { p ->
                                val isSelected = p.id == activeProfile?.id
                                val relayName = p.chainViaProfileId?.let { profileById[it]?.name }
                                ProfileRow(
                                    profile = p,
                                    isSelected = isSelected,
                                    relayName = relayName,
                                    onSelect = { vm.setActiveProfile(p.id) },
                                    onDelete = { vm.deleteProfile(p.id) },
                                    onTestPing = { vm.measurePing(p) },
                                    onShowQr = { qrShowingProfile = p },
                                    onSealVault = { vaultSealingProfile = p },
                                    onConfigureChain = if (p.proxy.protocol.supportsChaining && profiles.size > 1) {
                                        { chainingProfile = p }
                                    } else null,
                                )
                            }
                        }
                    }
                }

                // ── TAB 1: SUBSCRIPTIONS ─────────────────────────────────────
                1 -> {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        // Add new subscription card
                        CyberCard(Modifier.fillMaxWidth()) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(
                                    Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        s.subscriptionUrlLabel,
                                        color = TextPrimaryC,
                                        fontFamily = displayFamily(lang),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 13.sp,
                                    )
                                    Row(
                                        Modifier
                                            .clip(RoundedCornerShape(8.dp))
                                            .background(BlueC.copy(alpha = 0.12f))
                                            .clickable { clipboard.getText()?.text?.let { subUrlInput = it.trim() } }
                                            .padding(horizontal = 8.dp, vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Icon(Icons.Filled.ContentPaste, null, tint = BlueC, modifier = Modifier.size(12.dp))
                                        Text(if (fa) "چسباندن" else "PASTE", color = BlueC, fontFamily = bodyFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                    }
                                }
                                KvInput(
                                    label = "url",
                                    value = subUrlInput,
                                    onValueChange = { subUrlInput = it },
                                    placeholder = s.subscriptionUrlPlaceholder,
                                )
                                KvInput(
                                    label = "name",
                                    value = subNameInput,
                                    onValueChange = { subNameInput = it },
                                    placeholder = s.subscriptionNamePlaceholder,
                                )
                                KvInput(
                                    label = "ua",
                                    value = subUaInput,
                                    onValueChange = { subUaInput = it },
                                    placeholder = s.subscriptionUserAgentPlaceholder,
                                )
                                val canAddSub = subUrlInput.trim().startsWith("http://", true) ||
                                    subUrlInput.trim().startsWith("https://", true)
                                ScanButton(
                                    text = if (isRefreshingSubs) s.testingAllServers else s.addSubscriptionBtn,
                                    icon = Icons.Filled.Refresh,
                                    active = canAddSub && !isRefreshingSubs,
                                    onClick = {
                                        if (canAddSub && !isRefreshingSubs) {
                                            vm.addAndFetchSubscription(
                                                url = subUrlInput,
                                                customName = subNameInput.ifBlank { null },
                                                customUserAgent = subUaInput.ifBlank { null },
                                            ) { count ->
                                                if (count > 0) {
                                                    subUrlInput = ""
                                                    subNameInput = ""
                                                    subUaInput = ""
                                                }
                                            }
                                        }
                                    },
                                )
                            }
                        }

                        if (!subStatus.isNullOrBlank()) {
                            val isErr = subStatus!!.contains("failed", true) || subStatus!!.contains("invalid", true)
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background((if (isErr) RedC else SuccessGreen).copy(alpha = 0.12f))
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                            ) {
                                Text(
                                    subStatus!!,
                                    color = if (isErr) RedC else SuccessGreen,
                                    fontFamily = bodyFamily(lang),
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.sp,
                                )
                            }
                        }

                        if (subscriptions.isEmpty()) {
                            CyberCard(Modifier.fillMaxWidth()) {
                                Column(
                                    Modifier.fillMaxWidth().padding(vertical = 12.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        s.noSubscriptionsYet,
                                        color = TextPrimaryC,
                                        fontFamily = displayFamily(lang),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 13.sp,
                                    )
                                    Text(
                                        s.noSubscriptionsHint,
                                        color = TextSecondaryC,
                                        fontFamily = bodyFamily(lang),
                                        fontSize = 11.sp,
                                        lineHeight = 16.sp,
                                    )
                                }
                            }
                        } else {
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    "${subscriptions.size} ${s.tabSubscriptions}".localizeDigits(lang),
                                    color = TextSecondaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Box(
                                    Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(AccentMuted)
                                        .border(1.dp, AccentBorder, RoundedCornerShape(8.dp))
                                        .clickable(enabled = !isRefreshingSubs) { vm.refreshAllSubscriptions() }
                                        .padding(horizontal = 10.dp, vertical = 5.dp),
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        if (isRefreshingSubs) {
                                            CircularProgressIndicator(Modifier.size(11.dp), strokeWidth = 1.5.dp, color = Accent)
                                        } else {
                                            Icon(Icons.Filled.Refresh, null, tint = Accent, modifier = Modifier.size(13.dp))
                                        }
                                        Text(s.refreshAllSubs, color = Accent, fontFamily = bodyFamily(lang), fontWeight = FontWeight.Bold, fontSize = 11.sp)
                                    }
                                }
                            }

                            subscriptions.forEach { sub ->
                                SubscriptionCard(
                                    sub = sub,
                                    busy = isRefreshingSubs,
                                    onRefresh = { vm.refreshSubscription(sub) },
                                    onDelete = { vm.deleteSubscription(sub.id) },
                                )
                            }
                        }
                    }
                }

                // ── TAB 2: ADD / IMPORT ──────────────────────────────────────
                else -> {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        // Sub-mode toggle: Smart Paste vs StormDNS Manual
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                0 to (if (fa) "لینک / JSON / ساب" else "Link / JSON / Sub"),
                                1 to (if (fa) "تنظیم دستی StormDNS" else "StormDNS Manual"),
                            ).forEach { (idx, label) ->
                                val active = addMode == idx
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(if (active) AccentMuted else SurfaceAltC)
                                        .border(1.dp, if (active) AccentBorder else BorderC, RoundedCornerShape(10.dp))
                                        .clickable { addMode = idx }
                                        .padding(vertical = 8.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        label,
                                        color = if (active) Accent else TextSecondaryC,
                                        fontFamily = bodyFamily(lang),
                                        fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                        fontSize = 11.sp,
                                    )
                                }
                            }
                        }

                        if (addMode == 0) {
                            CyberCard(Modifier.fillMaxWidth()) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(
                                        Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(
                                            s.supportedProtocolsHint,
                                            color = TextSecondaryC,
                                            fontFamily = bodyFamily(lang),
                                            fontSize = 10.sp,
                                            lineHeight = 14.sp,
                                            modifier = Modifier.weight(1f),
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Row(
                                            Modifier
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(BlueC.copy(alpha = 0.12f))
                                                .clickable {
                                                    clipboard.getText()?.text?.let { inputLink = it }
                                                }
                                                .padding(horizontal = 8.dp, vertical = 4.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Icon(Icons.Filled.ContentPaste, null, tint = BlueC, modifier = Modifier.size(12.dp))
                                            Text(if (fa) "چسباندن" else "PASTE", color = BlueC, fontFamily = bodyFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }

                                    KvInput(
                                        label = "config",
                                        value = inputLink,
                                        onValueChange = {
                                            inputLink = it
                                            importFeedback = null
                                        },
                                        placeholder = s.pasteAnythingPlaceholder,
                                    )

                                    KvInput(
                                        label = "name",
                                        value = inputName,
                                        onValueChange = { inputName = it },
                                        placeholder = if (fa) "نام دلخواه (اختیاری)" else "Profile Name (Optional)",
                                    )

                                    val detectedSub = remember(inputLink) { ProxyParser.looksLikeSubscriptionUrl(inputLink) }
                                    val detectedCount = remember(inputLink) {
                                        if (detectedSub) 0 else ProxyParser.extractImportableConfigs(inputLink).size
                                    }
                                    val isValid = detectedSub || detectedCount > 0

                                    if (inputLink.isNotBlank()) {
                                        val statusText = when {
                                            detectedSub -> if (fa) "✓ لینک اشتراک شناسایی شد (دریافت خودکار سرورها)" else "✓ Subscription URL detected (auto-sync)"
                                            detectedCount > 1 -> if (fa) "✓ $detectedCount سرور آماده افزودن است".localizeDigits(lang) else "✓ $detectedCount servers detected"
                                            detectedCount == 1 -> {
                                                val proto = runCatching { ProxyParser.parse(inputLink).protocol.displayTag }.getOrDefault("CONFIG")
                                                if (fa) "✓ کانفیگ معتبر $proto شناسایی شد" else "✓ Valid $proto config detected"
                                            }
                                            else -> if (fa) "فرمت ورودی شناسایی نشد" else "Unrecognized config format"
                                        }
                                        Text(
                                            statusText,
                                            color = if (isValid) SuccessGreen else RedC,
                                            fontFamily = bodyFamily(lang),
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 11.sp,
                                        )
                                    }

                                    ScanButton(
                                        text = if (detectedSub) s.addSubscriptionBtn else s.saveConfig,
                                        icon = Icons.Filled.Check,
                                        active = isValid,
                                        onClick = {
                                            if (isValid) {
                                                vm.importFromPastedText(inputLink, inputName.ifBlank { null }) { count, wasSub ->
                                                    inputLink = ""
                                                    inputName = ""
                                                    selectedTab = if (wasSub) 1 else 0
                                                    importFeedback = if (count > 0) "✓ $count imported" else null
                                                }
                                            }
                                        },
                                    )
                                }
                            }
                        } else {
                            // StormDNS manual entry
                            CyberCard(Modifier.fillMaxWidth()) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(
                                        if (fa) "مشخصات سرور DNS Tunnel (StormDNS)" else "StormDNS Server Details",
                                        color = Accent,
                                        fontFamily = displayFamily(lang),
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    KvInput(
                                        label = "domain",
                                        value = stormDomain,
                                        onValueChange = { stormDomain = it },
                                        placeholder = "ns1.example.com",
                                    )
                                    KvInput(
                                        label = "key",
                                        value = stormKey,
                                        onValueChange = { stormKey = it },
                                        placeholder = if (fa) "کلید رمزنگاری" else "Encryption Key",
                                    )
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Column(Modifier.weight(1f)) {
                                            KvInput(
                                                label = "method",
                                                value = stormMethod,
                                                onValueChange = { stormMethod = it.filter { c -> c.isDigit() } },
                                                placeholder = "1",
                                            )
                                        }
                                        Column(Modifier.weight(1.5f)) {
                                            KvInput(
                                                label = "name",
                                                value = inputName,
                                                onValueChange = { inputName = it },
                                                placeholder = if (fa) "نام سرور (اختیاری)" else "Name (Optional)",
                                            )
                                        }
                                    }
                                    val isManualValid = stormDomain.trim().isNotBlank() && stormKey.trim().isNotBlank()
                                    ScanButton(
                                        text = if (fa) "ذخیره کانفیگ StormDNS" else "Save StormDNS Profile",
                                        icon = Icons.Filled.Check,
                                        active = isManualValid,
                                        onClick = {
                                            if (isManualValid) {
                                                val link = ProxyParser.exportStormDns(
                                                    name = inputName.ifBlank { stormDomain.trim() },
                                                    domain = stormDomain.trim(),
                                                    encryptionKey = stormKey.trim(),
                                                    encryptionMethod = stormMethod.toIntOrNull() ?: 1,
                                                )
                                                vm.addProfile(link, inputName.ifBlank { stormDomain.trim() })
                                                stormDomain = ""
                                                stormKey = ""
                                                inputName = ""
                                                selectedTab = 0
                                            }
                                        },
                                    )
                                }
                            }
                        }

                        if (!importFeedback.isNullOrBlank()) {
                            Text(importFeedback!!, color = SuccessGreen, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        // ── Dialogs & Sub-sheets ─────────────────────────────────────────────
        chainingProfile?.let { target ->
            ChainRelayPickerDialog(
                target = target,
                candidates = profiles.filter { it.id != target.id && it.proxy.protocol.supportsChaining },
                onSelectRelay = { relayId ->
                    vm.setChainViaProfile(target.id, relayId)
                    chainingProfile = null
                },
                onDismiss = { chainingProfile = null },
            )
        }

        qrShowingProfile?.let { prof ->
            Dialog(onDismissRequest = { qrShowingProfile = null }) {
                CyberQrCode(
                    content = prof.raw,
                    title = prof.name,
                    onCopy = {
                        clipboard.setText(AnnotatedString(prof.raw))
                    },
                    onShare = {
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            putExtra(Intent.EXTRA_TEXT, prof.raw)
                            type = "text/plain"
                        }
                        context.startActivity(Intent.createChooser(sendIntent, "Share Config"))
                    },
                )
            }
        }

        vaultSealingProfile?.let { prof ->
            AshaVaultSheet(
                initialRawConfig = prof.raw,
                onDismiss = { vaultSealingProfile = null },
                onImportDecrypted = { decrypted ->
                    vm.importFromPastedText(decrypted)
                },
            )
        }

        if (showQrScanner) {
            QrScannerSheet(
                onDismiss = { showQrScanner = false },
                onResult = { scannedText ->
                    if (scannedText.startsWith("asha://seal/")) {
                        vaultSealingProfile = VpnProfile(
                            id = "vault_import",
                            name = "Vault Key",
                            raw = scannedText,
                            proxy = ProxyConfig(
                                address = "127.0.0.1",
                                port = 443,
                                protocol = Protocol.VLESS,
                            ),
                        )
                    } else {
                        vm.importFromPastedText(scannedText)
                    }
                },
            )
        }
    }
}

@Composable
private fun SubscriptionCard(
    sub: Subscription,
    busy: Boolean,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val days = sub.daysRemaining()
    val frac = sub.usageFraction

    CyberCard(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        sub.displayTitle,
                        color = TextPrimaryC,
                        fontFamily = displayFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        String.format(s.subServersCount, sub.serverCount).localizeDigits(lang),
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 11.sp,
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (days != null) {
                        val expired = days < 0L
                        val badgeColor = when {
                            expired -> RedC
                            days <= 5L -> OrangeC
                            else -> SuccessGreen
                        }
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(badgeColor.copy(alpha = 0.14f))
                                .padding(horizontal = 8.dp, vertical = 4.dp),
                        ) {
                            Text(
                                if (expired) s.subExpired else String.format(s.subExpiresInDays, days).localizeDigits(lang),
                                color = badgeColor,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                            )
                        }
                    }

                    Box(
                        Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(BlueC.copy(alpha = 0.12f))
                            .clickable(enabled = !busy, onClick = onRefresh),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Filled.Refresh, null, tint = BlueC, modifier = Modifier.size(16.dp))
                    }
                    Box(
                        Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(RedC.copy(alpha = 0.12f))
                            .clickable(onClick = onDelete),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Filled.Delete, null, tint = RedC, modifier = Modifier.size(16.dp))
                    }
                }
            }

            // Traffic quota progress bar when Subscription-Userinfo header is present
            if (frac != null && sub.used != null && sub.total != null) {
                val barColor = when {
                    frac >= 0.9f -> RedC
                    frac >= 0.75f -> OrangeC
                    else -> Accent
                }
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    LinearProgressIndicator(
                        progress = { frac },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(999.dp)),
                        color = barColor,
                        trackColor = SurfaceAltC,
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(
                            "${SubscriptionHeaders.formatBytes(sub.used!!)} / ${SubscriptionHeaders.formatBytes(sub.total)}",
                            color = TextSecondaryC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                        )
                        Text(
                            "${(frac * 100).toInt()}%".localizeDigits(lang),
                            color = barColor,
                            fontFamily = ShareTechMono,
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.sp,
                        )
                    }
                }
            } else if (sub.total == 0L) {
                Text(s.subUnlimited, color = SuccessGreen, fontFamily = bodyFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun ChainRelayPickerDialog(
    target: VpnProfile,
    candidates: List<VpnProfile>,
    onSelectRelay: (String?) -> Unit,
    onDismiss: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceC,
        title = {
            Text(
                s.chainRelayTitle,
                color = TextPrimaryC,
                fontFamily = displayFamily(lang),
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
            )
        },
        text = {
            Column(
                Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    s.chainRelayHint,
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                )

                val isDirect = target.chainViaProfileId.isNullOrBlank()
                ChainOptionRow(
                    title = s.chainRelayNone,
                    subtitle = target.name,
                    selected = isDirect,
                    onClick = { onSelectRelay(null) },
                )

                candidates.forEach { cand ->
                    ChainOptionRow(
                        title = cand.name,
                        subtitle = "${cand.proxy.protocol.displayTag} · ${cand.displayAddress}",
                        selected = target.chainViaProfileId == cand.id,
                        onClick = { onSelectRelay(cand.id) },
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(s.cancel, color = TextSecondaryC)
            }
        },
    )
}

@Composable
private fun ChainOptionRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) AccentMuted else SurfaceAltC)
            .border(1.dp, if (selected) AccentBorder else BorderC, RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = if (selected) Accent else TextPrimaryC,
                fontFamily = bodyFamily(lang),
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                subtitle,
                color = TextSecondaryC,
                fontFamily = ShareTechMono,
                fontSize = 10.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (selected) {
            Icon(Icons.Filled.Check, null, tint = Accent, modifier = Modifier.size(16.dp))
        }
    }
}

@Composable
private fun WarpKeysStatusPanel(
    warpKeys: List<com.ahoura.asha_scanner_ip.core.aether.AetherKeyInfo>,
    isRenewing: Boolean,
    renewalMessage: String,
    onRenew: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA

    CyberCard(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        s.aetherKeysTitle,
                        color = Accent,
                        fontFamily = bodyFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                    )
                    val activeCount = warpKeys.count { it.isPresent }
                    Text(
                        if (fa) "$activeCount از ۵ هویت فعال است".localizeDigits(lang) else "$activeCount of 5 identities active",
                        color = if (activeCount > 0) AccentDim else TextMutedC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 10.sp,
                    )
                }
                Box(
                    Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (isRenewing) SurfaceAltC else AccentMuted)
                        .border(1.dp, if (isRenewing) BorderC else AccentBorder, RoundedCornerShape(8.dp))
                        .clickable(enabled = !isRenewing, onClick = onRenew)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (isRenewing) {
                            CircularProgressIndicator(Modifier.size(11.dp), color = Accent, strokeWidth = 1.5.dp)
                        } else {
                            Icon(Icons.Filled.Refresh, null, tint = Accent, modifier = Modifier.size(12.dp))
                        }
                        Text(
                            if (isRenewing) s.aetherRenewing else s.aetherRenewKeys,
                            color = Accent,
                            fontFamily = bodyFamily(lang),
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
            if (renewalMessage.isNotBlank()) {
                Text(renewalMessage, color = BlueC, fontFamily = bodyFamily(lang), fontSize = 10.sp)
            }
            warpKeys.forEach { key ->
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(SurfaceAltC)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(
                            Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(if (key.isPresent) SuccessGreen else OrangeC),
                        )
                        Text(key.type, color = TextPrimaryC, fontFamily = ShareTechMono, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    }
                    Text(
                        if (key.isPresent) (key.ipv4.ifBlank { key.deviceId.take(8) + "…" } + " ✓") else s.aetherKeyMissing,
                        color = if (key.isPresent) SuccessGreen else OrangeC,
                        fontFamily = ShareTechMono,
                        fontSize = 10.sp,
                    )
                }
            }
        }
    }
}

@Composable
private fun ProfileRow(
    profile: VpnProfile,
    isSelected: Boolean,
    relayName: String?,
    onSelect: () -> Unit,
    onDelete: () -> Unit,
    onTestPing: () -> Unit,
    onShowQr: () -> Unit,
    onSealVault: () -> Unit,
    onConfigureChain: (() -> Unit)?,
) {
    val clipboard = LocalClipboardManager.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val shape = RoundedCornerShape(14.dp)

    Column(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(if (isSelected) AccentMuted else SurfaceAltC)
            .border(if (isSelected) 1.5.dp else 1.dp, if (isSelected) AccentBorder else BorderC, shape)
            .clickable(onClick = onSelect)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Selection indicator
            Box(
                Modifier
                    .size(18.dp)
                    .clip(CircleShape)
                    .background(if (isSelected) Accent else Color.Transparent)
                    .border(1.5.dp, if (isSelected) Accent else TextMutedC, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                if (isSelected) {
                    Icon(Icons.Filled.Check, null, tint = OnAccent, modifier = Modifier.size(12.dp))
                }
            }

            Spacer(Modifier.width(10.dp))

            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        profile.name,
                        color = if (isSelected) Accent else TextPrimaryC,
                        fontFamily = bodyFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    Pill(profile.proxy.protocol.displayTag)
                }
                Text(
                    profile.displayAddress,
                    color = TextSecondaryC,
                    fontFamily = ShareTechMono,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (!relayName.isNullOrBlank()) {
                    Text(
                        "⛓ ${s.chainViaLabel}: $relayName",
                        color = BlueC,
                        fontFamily = bodyFamily(lang),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            // Latency pill
            val ping = profile.pingMs
            val pingColor = when {
                ping == null -> BlueC
                ping < 250L -> SuccessGreen
                ping < 600L -> OrangeC
                else -> RedC
            }
            Box(
                Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(pingColor.copy(alpha = 0.12f))
                    .clickable(onClick = onTestPing)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                Text(
                    if (ping != null) "${ping}ms".localizeDigits(lang) else "PING",
                    color = pingColor,
                    fontFamily = ShareTechMono,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                )
            }
        }

        // Compact secondary action row (Chain, QR, Vault, Copy, Delete)
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onConfigureChain != null) {
                MiniIconChip(
                    icon = Icons.Filled.Link,
                    tint = if (relayName != null) Accent else BlueC,
                    onClick = onConfigureChain,
                )
                Spacer(Modifier.width(6.dp))
            }
            MiniIconChip(icon = Icons.Filled.QrCode2, tint = TextSecondaryC, onClick = onShowQr)
            Spacer(Modifier.width(6.dp))
            MiniIconChip(icon = Icons.Filled.Lock, tint = Accent, onClick = onSealVault)
            Spacer(Modifier.width(6.dp))
            MiniIconChip(
                icon = Icons.Filled.ContentCopy,
                tint = TextSecondaryC,
                onClick = { clipboard.setText(AnnotatedString(profile.raw)) },
            )
            Spacer(Modifier.width(6.dp))
            MiniIconChip(icon = Icons.Filled.Delete, tint = RedC, onClick = onDelete)
        }
    }
}

@Composable
private fun MiniIconChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    onClick: () -> Unit,
) {
    Box(
        Modifier
            .size(28.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(tint.copy(alpha = 0.10f))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(14.dp))
    }
}
