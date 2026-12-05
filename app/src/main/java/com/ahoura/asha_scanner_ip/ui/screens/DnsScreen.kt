package com.ahoura.asha_scanner_ip.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileUpload
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.core.dns.DnsHunter
import com.ahoura.asha_scanner_ip.core.dns.DnsHunterRanges
import com.ahoura.asha_scanner_ip.core.dns.DnsProbe
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import com.ahoura.asha_scanner_ip.ui.components.CyberAppBar
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.ExpandableCyberCard
import com.ahoura.asha_scanner_ip.ui.components.Pill
import com.ahoura.asha_scanner_ip.ui.components.ScanButton
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentDim
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.GoldC
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextFadedC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn

@Composable
fun DnsScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
    onOpenVpn: () -> Unit = {},
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val clipboard = LocalClipboardManager.current

    val dns by vm.dnsState.collectAsStateWithLifecycle()
    val appliedIp by vm.vpnDnsIp.collectAsStateWithLifecycle()
    var selectedTab by remember { mutableStateOf(0) } // 0 = Tuner, 1 = Hunter
    var snack by remember { mutableStateOf<String?>(null) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { vm.loadDnsResolvers() }
    LaunchedEffect(snack) { if (snack != null) { kotlinx.coroutines.delay(2000); snack = null } }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            CyberAppBar(
                title = if (selectedTab == 0) s.dnsTool else s.dnsTabHunter,
                onBack = onBack,
                trailing = { Pill(appliedIp) },
            )

            Column(
                Modifier
                    .weight(1f)
                    .padding(horizontal = 16.dp),
            ) {
                Spacer(Modifier.size(4.dp))

                // ---- Segmented Top Tabs: DNS Tuner vs DNS Hunter ----
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC)
                        .border(1.dp, BorderC, RoundedCornerShape(14.dp))
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Box(
                        Modifier
                            .weight(1f)
                            .height(40.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(if (selectedTab == 0) Accent else Color.Transparent)
                            .clickable { selectedTab = 0 },
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            "⚡ ${s.dnsTabTuner}",
                            color = if (selectedTab == 0) com.ahoura.asha_scanner_ip.ui.theme.OnAccent else TextSecondaryC,
                            fontFamily = com.ahoura.asha_scanner_ip.ui.theme.bodyFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                        )
                    }
                    Box(
                        Modifier
                            .weight(1f)
                            .height(40.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(if (selectedTab == 1) BlueC else Color.Transparent)
                            .clickable { selectedTab = 1 },
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            "🎯 ${s.dnsTabHunter}",
                            color = if (selectedTab == 1) com.ahoura.asha_scanner_ip.ui.theme.OnAccent else TextSecondaryC,
                            fontFamily = com.ahoura.asha_scanner_ip.ui.theme.bodyFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                        )
                    }
                }

                Spacer(Modifier.size(10.dp))

                if (selectedTab == 0) {
                    // ---- TAB 0: DNS TUNER & BENCHMARK ----
                    DnsTunerContent(
                        vm = vm,
                        dns = dns,
                        appliedIp = appliedIp,
                        fa = fa,
                        s = s,
                        onOpenVpn = onOpenVpn,
                        onShowAdd = { showAddDialog = true },
                        onShowImport = { showImportDialog = true },
                        onCopyValid = {
                            val exported = vm.exportWorkingResolversText()
                            if (exported.isNotBlank()) {
                                clipboard.setText(AnnotatedString(exported))
                                snack = s.dnsCopiedValid
                            }
                        },
                        onSnack = { snack = it },
                    )
                } else {
                    // ---- TAB 1: DNS HUNTER (Anti-Poisoning Scanner) ----
                    DnsHunterContent(
                        vm = vm,
                        fa = fa,
                        s = s,
                        appliedIp = appliedIp,
                        onSnack = { snack = it },
                    )
                }
            }
        }

        // Bottom Notification Snackbar
        if (snack != null) {
            Box(
                Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 24.dp, start = 16.dp, end = 16.dp)
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(6.dp))
                    .background(SurfaceC)
                    .border(0.5.dp, AccentBorder, RoundedCornerShape(6.dp))
                    .padding(12.dp),
            ) {
                Text(snack!!, color = Accent, fontFamily = ShareTechMono, fontSize = 12.sp)
            }
        }
    }

    // ---- Dialog: Add Custom Resolver ----
    if (showAddDialog) {
        var nameInput by remember { mutableStateOf("") }
        var ipInput by remember { mutableStateOf("") }
        var errorMsg by remember { mutableStateOf(false) }

        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            containerColor = SurfaceC,
            title = { Text(s.dnsAddCustom, color = Accent, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 14.sp) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = nameInput,
                        onValueChange = { nameInput = it },
                        label = { Text(s.dnsCustomName, color = TextSecondaryC) },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = Accent,
                            unfocusedBorderColor = BorderC,
                            focusedTextColor = TextPrimaryC,
                            unfocusedTextColor = TextPrimaryC,
                        ),
                    )
                    OutlinedTextField(
                        value = ipInput,
                        onValueChange = { ipInput = it; errorMsg = false },
                        label = { Text(s.dnsCustomIp, color = TextSecondaryC) },
                        isError = errorMsg,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = Accent,
                            unfocusedBorderColor = BorderC,
                            focusedTextColor = TextPrimaryC,
                            unfocusedTextColor = TextPrimaryC,
                        ),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (DnsProbe.isValidIp(ipInput)) {
                        vm.addCustomResolver(nameInput, ipInput)
                        showAddDialog = false
                    } else {
                        errorMsg = true
                    }
                }) {
                    Text(s.dnsSave, color = Accent)
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) {
                    Text(s.scanAgain, color = TextMutedC)
                }
            },
        )
    }

    // ---- Dialog: Import Resolvers List ----
    if (showImportDialog) {
        var textInput by remember { mutableStateOf("") }

        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            containerColor = SurfaceC,
            title = { Text(s.dnsImport, color = BlueC, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 14.sp) },
            text = {
                Column {
                    Text(
                        s.dnsImportPrompt,
                        color = TextMutedC,
                        fontSize = 11.sp,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    )
                    Spacer(Modifier.size(8.dp))
                    OutlinedTextField(
                        value = textInput,
                        onValueChange = { textInput = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(140.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = BlueC,
                            unfocusedBorderColor = BorderC,
                            focusedTextColor = TextPrimaryC,
                            unfocusedTextColor = TextPrimaryC,
                        ),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val count = vm.importResolvers(textInput)
                    showImportDialog = false
                    if (count > 0) snack = "+$count resolvers"
                }) {
                    Text(s.dnsImport, color = BlueC)
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text(s.scanAgain, color = TextMutedC)
                }
            },
        )
    }
}

@Composable
private fun DnsTunerContent(
    vm: ScanViewModel,
    dns: ScanViewModel.DnsUiState,
    appliedIp: String,
    fa: Boolean,
    s: com.ahoura.asha_scanner_ip.ui.i18n.AppStrings,
    onOpenVpn: () -> Unit,
    onShowAdd: () -> Unit,
    onShowImport: () -> Unit,
    onCopyValid: () -> Unit,
    onSnack: (String) -> Unit,
) {
    val fastest = vm.fastestDns()
    val isRunning = dns.isRunning
    var showSearch by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize()) {
        // ---- Live Metrics Card ----
        CyberCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(4.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    MetricItem(label = s.dnsTotal, value = "${dns.total}", color = TextPrimaryC)
                    MetricItem(label = s.dnsValid, value = "${dns.valid}", color = Accent)
                    MetricItem(label = s.dnsRejected, value = "${dns.rejected}", color = RedC)
                }

                Spacer(Modifier.size(8.dp))
                LinearProgressIndicator(
                    progress = { dns.fraction },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(2.dp)),
                    color = Accent,
                    trackColor = BorderC,
                )

                Spacer(Modifier.size(6.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    val statusLabel = when (dns.status) {
                        ScanViewModel.DnsScanStatus.RUNNING -> "${s.dnsTesting} ${dns.done}/${dns.total}"
                        ScanViewModel.DnsScanStatus.PAUSED -> s.dnsStop
                        ScanViewModel.DnsScanStatus.COMPLETED -> "✓"
                        ScanViewModel.DnsScanStatus.IDLE -> ""
                    }
                    Text(statusLabel, color = BlueC, fontFamily = ShareTechMono, fontSize = 10.sp)
                    Text("${(dns.fraction * 100).toInt()}%", color = TextSecondaryC, fontFamily = ShareTechMono, fontSize = 10.sp)
                }
            }
        }

        Spacer(Modifier.size(8.dp))

        // ---- Scan Controls (Start / Stop / Resume) ----
        when {
            isRunning -> {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(RedC.copy(alpha = 0.2f))
                        .border(1.dp, RedC, RoundedCornerShape(6.dp))
                        .clickable { vm.stopDnsScan() },
                    contentAlignment = Alignment.Center,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Stop, null, tint = RedC, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(s.dnsStop, color = RedC, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                }
            }
            dns.canResume -> {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(
                        Modifier
                            .weight(1f)
                            .height(46.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(GoldC.copy(alpha = 0.15f))
                            .border(1.dp, GoldC, RoundedCornerShape(6.dp))
                            .clickable { vm.startDnsScan(resume = true) },
                        contentAlignment = Alignment.Center,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.PlayArrow, null, tint = GoldC, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(s.dnsResume, color = GoldC, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                    Box(
                        Modifier
                            .weight(1f)
                            .height(46.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(Accent.copy(alpha = 0.15f))
                            .border(1.dp, AccentBorder, RoundedCornerShape(6.dp))
                            .clickable { vm.startDnsScan(resume = false) },
                        contentAlignment = Alignment.Center,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Refresh, null, tint = Accent, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(s.dnsStart, color = Accent, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                }
            }
            else -> {
                ScanButton(
                    text = s.dnsTestAll,
                    icon = Icons.Filled.Bolt,
                    active = dns.resolvers.isNotEmpty(),
                ) {
                    vm.startDnsScan(resume = false)
                }
            }
        }

        Spacer(Modifier.size(8.dp))

        // ---- DNS Tunnel (StormDNS) Quick Launch Card ----
        CyberCard(
            Modifier
                .fillMaxWidth()
                .clickable(onClick = onOpenVpn),
        ) {
            Row(
                Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Text("⚡", fontSize = 16.sp)
                    Spacer(Modifier.size(8.dp))
                    Column {
                        Text(
                            if (fa) "اتصال از طریق DNS Tunnel (StormDNS)" else "Connect via DNS Tunnel (StormDNS)",
                            color = Accent,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                        )
                        Text(
                            if (fa) "تونل کردن ترافیک کل دستگاه از طریق پورت ۵۳" else "Tunnel full-device traffic over UDP:53 via resolvers",
                            color = TextMutedC,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontSize = 10.sp,
                        )
                    }
                }
                Pill(if (fa) "اتصال VPN" else "OPEN VPN")
            }
        }

        Spacer(Modifier.size(8.dp))

        // ---- StormDNS Auto-Tune (measured MTU profiles) ----
        StormAutoTuneCard(vm = vm, fa = fa, onOpenVpn = onOpenVpn)

        Spacer(Modifier.size(8.dp))

        // ---- Worker Concurrency & Utility Actions ----
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "${s.dnsWorkers}:",
                    color = TextMutedC,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 11.sp,
                )
                Spacer(Modifier.size(6.dp))
                listOf(4, 8, 16, 32).forEach { w ->
                    val selected = dns.workerCount == w
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(if (selected) Accent.copy(alpha = 0.2f) else SurfaceC)
                            .border(0.5.dp, if (selected) Accent else BorderC, RoundedCornerShape(4.dp))
                            .clickable(enabled = !isRunning) { vm.setDnsWorkerCount(w) }
                            .padding(horizontal = 6.dp, vertical = 3.dp),
                    ) {
                        Text("$w", color = if (selected) Accent else TextSecondaryC, fontFamily = ShareTechMono, fontSize = 10.sp)
                    }
                    Spacer(Modifier.size(4.dp))
                }
            }

            // Utility Action Icons
            Row {
                IconButton(onClick = { showSearch = !showSearch }, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.Search, s.dnsSearchHint, tint = if (showSearch) Accent else TextMutedC, modifier = Modifier.size(17.dp))
                }
                IconButton(onClick = onShowAdd, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.Add, s.dnsAddCustom, tint = Accent, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onShowImport, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.FileUpload, s.dnsImport, tint = BlueC, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onCopyValid, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.ContentCopy, s.dnsExport, tint = GoldC, modifier = Modifier.size(16.dp))
                }
            }
        }

        // Optional Search Bar
        AnimatedVisibility(visible = showSearch) {
            Column {
                Spacer(Modifier.size(4.dp))
                OutlinedTextField(
                    value = dns.searchQuery,
                    onValueChange = { vm.setDnsSearchQuery(it) },
                    placeholder = { Text(s.dnsSearchHint, color = TextMutedC, fontSize = 11.sp) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp),
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedTextColor = TextPrimaryC,
                        unfocusedTextColor = TextPrimaryC,
                    ),
                )
            }
        }

        Spacer(Modifier.size(6.dp))

        // ---- Category Filter Chips + Sort Dropdown ----
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                CategoryFilterChip(
                    label = s.dnsCatAll,
                    selected = dns.selectedCategory == null,
                    fa = fa,
                    onClick = { vm.setDnsCategoryFilter(null) },
                )
                CategoryFilterChip(
                    label = s.dnsCatAntiSanction,
                    selected = dns.selectedCategory == DnsProbe.ResolverCategory.ANTI_SANCTION,
                    fa = fa,
                    color = GoldC,
                    onClick = { vm.setDnsCategoryFilter(DnsProbe.ResolverCategory.ANTI_SANCTION) },
                )
                CategoryFilterChip(
                    label = s.dnsCatGlobal,
                    selected = dns.selectedCategory == DnsProbe.ResolverCategory.GLOBAL,
                    fa = fa,
                    color = BlueC,
                    onClick = { vm.setDnsCategoryFilter(DnsProbe.ResolverCategory.GLOBAL) },
                )
                CategoryFilterChip(
                    label = s.dnsCatSecure,
                    selected = dns.selectedCategory == DnsProbe.ResolverCategory.SECURE_DOH,
                    fa = fa,
                    color = Accent,
                    onClick = { vm.setDnsCategoryFilter(DnsProbe.ResolverCategory.SECURE_DOH) },
                )
                CategoryFilterChip(
                    label = s.dnsCatCustom,
                    selected = dns.selectedCategory == DnsProbe.ResolverCategory.CUSTOM,
                    fa = fa,
                    color = OrangeC,
                    onClick = { vm.setDnsCategoryFilter(DnsProbe.ResolverCategory.CUSTOM) },
                )
            }

            Spacer(Modifier.size(6.dp))

            // Sort Toggle Button
            val nextSort = when (dns.sortMode) {
                ScanViewModel.DnsSortMode.LATENCY -> ScanViewModel.DnsSortMode.NAME
                ScanViewModel.DnsSortMode.NAME -> ScanViewModel.DnsSortMode.STATUS
                ScanViewModel.DnsSortMode.STATUS -> ScanViewModel.DnsSortMode.LATENCY
            }
            val sortLabel = when (dns.sortMode) {
                ScanViewModel.DnsSortMode.LATENCY -> "⚡ Latency"
                ScanViewModel.DnsSortMode.NAME -> "A-Z Name"
                ScanViewModel.DnsSortMode.STATUS -> "✓ Status"
            }
            Box(
                Modifier
                    .clip(RoundedCornerShape(4.dp))
                    .background(SurfaceC)
                    .border(0.5.dp, BorderC, RoundedCornerShape(4.dp))
                    .clickable { vm.setDnsSortMode(nextSort) }
                    .padding(horizontal = 6.dp, vertical = 4.dp),
            ) {
                Text(sortLabel, color = TextSecondaryC, fontFamily = ShareTechMono, fontSize = 9.sp)
            }
        }

        Spacer(Modifier.size(8.dp))

        // ---- Resolvers List ----
        val itemsList = dns.filteredResolvers
        LazyColumn(
            Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            items(itemsList, key = { it.ip }) { r ->
                val res = dns.results[r.ip]
                ResolverRow(
                    resolver = r,
                    result = res,
                    isFastest = fastest?.ip == r.ip,
                    isApplied = appliedIp == r.ip,
                    fa = fa,
                    s = s,
                    onApply = {
                        vm.applyDns(r.ip)
                        onSnack(s.dnsApplied)
                    },
                    onDelete = if (r.category == DnsProbe.ResolverCategory.CUSTOM) {
                        { vm.deleteCustomResolver(r.ip) }
                    } else null,
                    onSnack = onSnack,
                )
            }
            item { Spacer(Modifier.size(16.dp)) }
        }
    }
}

@Composable
private fun DnsHunterContent(
    vm: ScanViewModel,
    fa: Boolean,
    s: com.ahoura.asha_scanner_ip.ui.i18n.AppStrings,
    appliedIp: String,
    onSnack: (String) -> Unit,
) {
    val hunter by vm.dnsHunterState.collectAsStateWithLifecycle()
    val clipboard = LocalClipboardManager.current
    var showIspSelector by remember { mutableStateOf(false) }

    val targetSummary = when (hunter.target) {
        DnsHunter.Target.TWITTER -> s.dnsTargetTwitter
        DnsHunter.Target.YOUTUBE -> s.dnsTargetYoutube
        DnsHunter.Target.CUSTOM -> hunter.customDomain.ifBlank { s.dnsTargetCustom }
    }
    val scopeSummary = when (hunter.scopeMode) {
        ScanViewModel.HunterScopeMode.CURATED_RESOLVERS -> s.dnsScopeCurated
        ScanViewModel.HunterScopeMode.IRANIAN_ISPS -> "${s.dnsScopeIsps} (${hunter.selectedIspNames.size})"
        ScanViewModel.HunterScopeMode.CUSTOM_CIDR -> s.dnsScopeCustom
    }
    val list = hunter.filteredResults

    LazyColumn(
        Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            // ---- Collapsible Target & Scope Selection Card ----
            ExpandableCyberCard(
                title = s.dnsHunterTitle,
                subtitle = "$targetSummary • $scopeSummary",
                initiallyExpanded = hunter.results.isEmpty() && !hunter.isRunning,
                badgeText = if (fa) "تنظیمات" else "Options",
                badgeColor = BlueC,
            ) {
                Column(Modifier.padding(top = 4.dp)) {
                    Text(
                        s.dnsHunterSubtitle,
                        color = TextMutedC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                    )
                    Spacer(Modifier.size(8.dp))

                    // Section 1: Target Domain
                    Text(
                        text = "🎯 " + if (fa) "دامنه هدف برای اعتبارسنجی:" else "TARGET DOMAIN:",
                        color = BlueC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.size(5.dp))

                    // Target options: Twitter / YouTube / Custom
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        DnsHunter.Target.entries.forEach { target ->
                            val selected = hunter.target == target
                            val label = when (target) {
                                DnsHunter.Target.TWITTER -> s.dnsTargetTwitter
                                DnsHunter.Target.YOUTUBE -> s.dnsTargetYoutube
                                DnsHunter.Target.CUSTOM -> s.dnsTargetCustom
                            }
                            Box(
                                Modifier
                                    .weight(1f)
                                    .fillMaxHeight()
                                    .heightIn(min = 42.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (selected) BlueC.copy(alpha = 0.22f) else SurfaceC)
                                    .border(if (selected) 1.2.dp else 0.5.dp, if (selected) BlueC else BorderC, RoundedCornerShape(8.dp))
                                    .clickable(enabled = !hunter.isRunning) { vm.setHunterTarget(target) }
                                    .padding(horizontal = 4.dp, vertical = 6.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = label,
                                    color = if (selected) BlueC else TextSecondaryC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = if (fa) 11.sp else 10.sp,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                    lineHeight = if (fa) 14.sp else 12.sp,
                                    maxLines = 2,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    if (hunter.target == DnsHunter.Target.CUSTOM) {
                        Spacer(Modifier.size(6.dp))
                        OutlinedTextField(
                            value = hunter.customDomain,
                            onValueChange = { vm.setHunterCustomDomain(it) },
                            placeholder = { Text("e.g. instagram.com", color = TextMutedC, fontSize = 11.sp) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp),
                            singleLine = true,
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = BlueC,
                                unfocusedBorderColor = BorderC,
                                focusedTextColor = TextPrimaryC,
                                unfocusedTextColor = TextPrimaryC,
                            ),
                        )
                    }

                    Spacer(Modifier.size(10.dp))

                    // Section 2: Scan Scope
                    Text(
                        text = "📡 " + if (fa) "منبع اسکن آی‌پی:" else "SCAN SCOPE:",
                        color = Accent,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.size(5.dp))

                    // Scope Options: Curated / ISPs / Custom CIDR
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        ScanViewModel.HunterScopeMode.entries.forEach { scope ->
                            val selected = hunter.scopeMode == scope
                            val label = when (scope) {
                                ScanViewModel.HunterScopeMode.CURATED_RESOLVERS -> s.dnsScopeCurated
                                ScanViewModel.HunterScopeMode.IRANIAN_ISPS -> s.dnsScopeIsps
                                ScanViewModel.HunterScopeMode.CUSTOM_CIDR -> s.dnsScopeCustom
                            }
                            Box(
                                Modifier
                                    .weight(1f)
                                    .fillMaxHeight()
                                    .heightIn(min = 42.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (selected) Accent.copy(alpha = 0.20f) else SurfaceC)
                                    .border(if (selected) 1.2.dp else 0.5.dp, if (selected) Accent else BorderC, RoundedCornerShape(8.dp))
                                    .clickable(enabled = !hunter.isRunning) { vm.setHunterScopeMode(scope) }
                                    .padding(horizontal = 4.dp, vertical = 6.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = label,
                                    color = if (selected) Accent else TextSecondaryC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = if (fa) 11.sp else 10.sp,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                    lineHeight = if (fa) 14.sp else 12.sp,
                                    maxLines = 2,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    // If ISPs selected: toggle provider chips
                    if (hunter.scopeMode == ScanViewModel.HunterScopeMode.IRANIAN_ISPS) {
                        Spacer(Modifier.size(8.dp))
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                "${hunter.selectedIspNames.size} ISPs selected",
                                color = TextMutedC,
                                fontFamily = ShareTechMono,
                                fontSize = 10.sp,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Text(
                                    s.dnsSelectAll,
                                    color = Accent,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.clickable { vm.selectAllHunterIsps() },
                                )
                                Text(
                                    s.dnsClearAll,
                                    color = RedC,
                                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.clickable { vm.clearHunterIsps() },
                                )
                            }
                        }
                        Spacer(Modifier.size(5.dp))
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            DnsHunterRanges.allProviders.forEach { prov ->
                                val sel = hunter.selectedIspNames.contains(prov.name)
                                val shortName = friendlyIspName(prov.name, fa)
                                Box(
                                    Modifier
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(if (sel) BlueC.copy(alpha = 0.22f) else SurfaceC)
                                        .border(0.5.dp, if (sel) BlueC else BorderC, RoundedCornerShape(4.dp))
                                        .clickable { vm.toggleHunterIsp(prov.name) }
                                        .padding(horizontal = 8.dp, vertical = 5.dp),
                                ) {
                                    Text(
                                        shortName,
                                        color = if (sel) BlueC else TextSecondaryC,
                                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                        fontSize = 10.sp,
                                        fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                                    )
                                }
                            }
                        }
                    }

                    // If Custom CIDR selected: text field
                    if (hunter.scopeMode == ScanViewModel.HunterScopeMode.CUSTOM_CIDR) {
                        Spacer(Modifier.size(6.dp))
                        OutlinedTextField(
                            value = hunter.customCidrText,
                            onValueChange = { vm.setHunterCustomCidr(it) },
                            placeholder = { Text(s.dnsCustomCidrPrompt, color = TextMutedC, fontSize = 10.sp) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(64.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = Accent,
                                unfocusedBorderColor = BorderC,
                                focusedTextColor = TextPrimaryC,
                                unfocusedTextColor = TextPrimaryC,
                            ),
                        )
                    }
                }
            }
        }

        item {
            // ---- Hunter Start / Stop Button ----
            if (hunter.isRunning) {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(44.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(RedC.copy(alpha = 0.2f))
                        .border(1.dp, RedC, RoundedCornerShape(6.dp))
                        .clickable { vm.stopDnsHunter() },
                    contentAlignment = Alignment.Center,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Stop, null, tint = RedC, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(s.dnsStopHunt, color = RedC, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                }
            } else {
                ScanButton(
                    text = s.dnsStartHunt,
                    icon = Icons.Filled.Bolt,
                    active = true,
                ) {
                    vm.startDnsHunter()
                }
            }
        }

        item {
            // ---- Hunter Metrics Card ----
            CyberCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(6.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        MetricItem(label = s.dnsScannedNodes, value = "${hunter.scannedCount}/${hunter.totalCount}", color = TextPrimaryC)
                        MetricItem(label = s.dnsCleanNodes, value = "${hunter.cleanCount}", color = Accent)
                        MetricItem(label = s.dnsSecureNodes, value = "${hunter.secureCount}", color = BlueC)
                        MetricItem(label = s.dnsPoisonedNodes, value = "${hunter.poisonedCount}", color = RedC)
                    }

                    Spacer(Modifier.size(6.dp))
                    LinearProgressIndicator(
                        progress = { hunter.fraction },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp)
                            .clip(RoundedCornerShape(2.dp)),
                        color = Accent,
                        trackColor = BorderC,
                    )
                }
            }
        }

        item {
            // ---- Filter Chips for Hunter Results ----
            Row(
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                HunterFilterChip(
                    label = "${s.dnsFilterAll} (${hunter.results.size})",
                    selected = hunter.filterMode == ScanViewModel.HunterFilterMode.ALL,
                    fa = fa,
                    color = TextPrimaryC,
                    onClick = { vm.setHunterFilterMode(ScanViewModel.HunterFilterMode.ALL) },
                )
                HunterFilterChip(
                    label = "🛡️ ${s.dnsFilterClean} (${hunter.cleanCount})",
                    selected = hunter.filterMode == ScanViewModel.HunterFilterMode.CLEAN_ONLY,
                    fa = fa,
                    color = Accent,
                    onClick = { vm.setHunterFilterMode(ScanViewModel.HunterFilterMode.CLEAN_ONLY) },
                )
                HunterFilterChip(
                    label = "🔒 ${s.dnsFilterSecure} (${hunter.secureCount})",
                    selected = hunter.filterMode == ScanViewModel.HunterFilterMode.SECURE_ONLY,
                    fa = fa,
                    color = BlueC,
                    onClick = { vm.setHunterFilterMode(ScanViewModel.HunterFilterMode.SECURE_ONLY) },
                )
                HunterFilterChip(
                    label = "☣ ${s.dnsFilterPoisoned} (${hunter.poisonedCount})",
                    selected = hunter.filterMode == ScanViewModel.HunterFilterMode.POISONED_ONLY,
                    fa = fa,
                    color = RedC,
                    onClick = { vm.setHunterFilterMode(ScanViewModel.HunterFilterMode.POISONED_ONLY) },
                )
            }
        }

        // ---- Hunter Results List Items ----
        items(list, key = { it.ip }) { res ->
            HunterResultRow(
                result = res,
                isApplied = appliedIp == res.ip,
                fa = fa,
                s = s,
                onApply = {
                    vm.applyDns(res.ip)
                    onSnack(s.dnsApplied)
                },
                onCopy = {
                    clipboard.setText(AnnotatedString(res.ip))
                    onSnack("${s.dnsCopyIp}: ${res.ip}")
                },
            )
        }

        item { Spacer(Modifier.size(20.dp)) }
    }
}

private fun friendlyIspName(raw: String, fa: Boolean): String = when {
    raw.contains("Iran Information Technology", ignoreCase = true) -> if (fa) "فناوری اطلاعات (ITC)" else "ITC (TCI)"
    raw.contains("Infrastructure", ignoreCase = true) -> if (fa) "ارتباطات زیرساخت (TIC)" else "TIC (Infrastructure)"
    raw.contains("Mobin Net", ignoreCase = true) -> if (fa) "مبین‌نت" else "MobinNet"
    raw.contains("Respina", ignoreCase = true) -> if (fa) "رسپینا" else "Respina"
    raw.contains("Afranet", ignoreCase = true) -> if (fa) "افرانت" else "Afranet"
    raw.contains("Pasargad Arian", ignoreCase = true) || raw.contains("Fanap", ignoreCase = true) -> if (fa) "فناپ / پاسارگاد" else "Fanap"
    raw.contains("AbrArvan", ignoreCase = true) || raw.contains("Arvan", ignoreCase = true) -> if (fa) "ابر آروان" else "AbrArvan"
    raw.contains("Parsan Lin", ignoreCase = true) || raw.contains("ParsOnline", ignoreCase = true) -> if (fa) "پارس آنلاین" else "ParsOnline"
    raw.contains("Farahoosh", ignoreCase = true) -> if (fa) "فراهوش دنا" else "Farahoosh"
    raw.contains("MABNA", ignoreCase = true) -> if (fa) "مبنا تلکام" else "Mabna Telecom"
    raw.contains("Khalij Fars", ignoreCase = true) -> if (fa) "خلیج فارس آنلاین" else "Khalij Fars"
    raw.contains("Faraso", ignoreCase = true) -> if (fa) "فراسوی سامانه" else "Faraso"
    raw.contains("Sefroyek", ignoreCase = true) -> if (fa) "صفر و یک پرداز" else "SefroYek"
    raw.contains("Fanava", ignoreCase = true) -> if (fa) "فن‌آوا" else "Fanava"
    raw.contains("Hamara System", ignoreCase = true) -> if (fa) "همارا سیستم" else "Hamara System"
    raw.contains("University of Tehran", ignoreCase = true) -> if (fa) "دانشگاه تهران" else "Univ. Tehran"
    raw.contains("Sharif University", ignoreCase = true) -> if (fa) "دانشگاه شریف" else "Univ. Sharif"
    raw.contains("Shiraz University", ignoreCase = true) -> if (fa) "دانشگاه شیراز" else "Univ. Shiraz"
    raw.contains("Datak", ignoreCase = true) -> if (fa) "داتک" else "Datak"
    raw.contains("Sepanta", ignoreCase = true) -> if (fa) "سپنتا" else "Sepanta"
    raw.contains("Fundamental Sciences", ignoreCase = true) || raw.contains("IPM", ignoreCase = true) -> if (fa) "مرکز تحقیقات (IPM)" else "IPM"
    raw.contains("ANDISHE SABZ", ignoreCase = true) -> if (fa) "اندیشه سبز خزر" else "Andishe Sabz"
    raw.contains("Bozorg Net", ignoreCase = true) -> if (fa) "بزرگ‌نت" else "BozorgNet"
    raw.contains("IRIB", ignoreCase = true) -> if (fa) "صدا و سیما (IRIB)" else "IRIB"
    raw.contains("Green Web", ignoreCase = true) -> if (fa) "گرین‌وب" else "GreenWeb"
    raw.contains("Vandad", ignoreCase = true) -> if (fa) "ونداد ویرا" else "Vandad"
    raw.contains("Pejvak", ignoreCase = true) -> if (fa) "پژواک" else "Pejvak"
    raw.contains("Digikala", ignoreCase = true) || raw.contains("Fan Avazeh", ignoreCase = true) -> if (fa) "دیجی‌کالا" else "Digikala"
    raw.contains("Homaye Jahan", ignoreCase = true) -> if (fa) "همای جهان‌نما" else "Homaye Jahan"
    else -> raw.split(" ").take(2).joinToString(" ")
}

@Composable
private fun HunterFilterChip(
    label: String,
    selected: Boolean,
    fa: Boolean,
    color: Color,
    onClick: () -> Unit,
) {
    Box(
        Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(if (selected) color.copy(alpha = 0.15f) else SurfaceC)
            .border(0.5.dp, if (selected) color else BorderC, RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        Text(
            label,
            color = if (selected) color else TextSecondaryC,
            fontFamily = if (fa) Vazirmatn else ShareTechMono,
            fontSize = 10.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
        )
    }
}

@Composable
private fun HunterResultRow(
    result: DnsHunter.HunterResult,
    isApplied: Boolean,
    fa: Boolean,
    s: com.ahoura.asha_scanner_ip.ui.i18n.AppStrings,
    onApply: () -> Unit,
    onCopy: () -> Unit,
) {
    val borderColor = when {
        isApplied -> BlueC
        result.isClean -> AccentBorder
        result.isPoisoned -> RedC.copy(alpha = 0.4f)
        else -> BorderC
    }

    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(5.dp))
            .background(if (result.isClean) Accent.copy(alpha = 0.05f) else SurfaceC)
            .border(0.5.dp, borderColor, RoundedCornerShape(5.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Status Badge
        when {
            result.isClean -> {
                Box(
                    Modifier
                        .clip(RoundedCornerShape(3.dp))
                        .background(Accent.copy(alpha = 0.15f))
                        .border(0.5.dp, Accent, RoundedCornerShape(3.dp))
                        .padding(horizontal = 5.dp, vertical = 2.dp),
                ) {
                    Text("🛡️ CLEAN", color = Accent, fontFamily = ShareTechMono, fontSize = 8.sp, fontWeight = FontWeight.Bold)
                }
            }
            result.isPoisoned -> {
                Box(
                    Modifier
                        .clip(RoundedCornerShape(3.dp))
                        .background(RedC.copy(alpha = 0.15f))
                        .border(0.5.dp, RedC, RoundedCornerShape(3.dp))
                        .padding(horizontal = 5.dp, vertical = 2.dp),
                ) {
                    Text("☣ POISONED", color = RedC, fontFamily = ShareTechMono, fontSize = 8.sp, fontWeight = FontWeight.Bold)
                }
            }
            else -> {
                Box(
                    Modifier
                        .clip(RoundedCornerShape(3.dp))
                        .background(TextMutedC.copy(alpha = 0.15f))
                        .border(0.5.dp, BorderC, RoundedCornerShape(3.dp))
                        .padding(horizontal = 5.dp, vertical = 2.dp),
                ) {
                    Text("TIMEOUT", color = TextMutedC, fontFamily = ShareTechMono, fontSize = 8.sp)
                }
            }
        }

        Spacer(Modifier.size(8.dp))

        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    result.ip,
                    color = if (result.isClean) TextPrimaryC else TextSecondaryC,
                    fontFamily = ShareTechMono,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                )
                if (result.supportsSecureDns) {
                    Spacer(Modifier.size(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(3.dp))
                            .background(BlueC.copy(alpha = 0.15f))
                            .border(0.5.dp, BlueC, RoundedCornerShape(3.dp))
                            .padding(horizontal = 4.dp, vertical = 1.dp),
                    ) {
                        Text("🔒 DoH", color = BlueC, fontFamily = ShareTechMono, fontSize = 7.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (isApplied) {
                    Spacer(Modifier.size(6.dp))
                    Text("●", color = BlueC, fontSize = 10.sp)
                }
            }
            if (result.isPoisoned) {
                Text(
                    "ISP Block: ${result.resolvedIps.firstOrNull() ?: "10.10.34.35"}",
                    color = RedC.copy(alpha = 0.9f),
                    fontFamily = ShareTechMono,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Medium,
                )
            } else if (result.resolvedIps.isNotEmpty()) {
                Text(
                    "Resolved: ${result.resolvedIps.take(3).joinToString(", ")}",
                    color = TextMutedC,
                    fontFamily = ShareTechMono,
                    fontSize = 9.sp,
                )
            } else if (result.error != null) {
                Text(result.error, color = RedC.copy(alpha = 0.8f), fontFamily = ShareTechMono, fontSize = 9.sp)
            }
        }

        if (result.latencyMs != null && result.latencyMs > 0) {
            val latencyColor = when {
                result.isPoisoned -> RedC.copy(alpha = 0.85f)
                result.latencyMs < 70 -> AccentDim
                else -> OrangeC
            }
            Text(
                "${result.latencyMs} ms",
                color = latencyColor,
                fontFamily = ShareTechMono,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.size(6.dp))
        }

        Row {
            IconButton(onClick = onCopy, modifier = Modifier.size(24.dp)) {
                Icon(Icons.Filled.ContentCopy, s.dnsCopyIp, tint = TextMutedC, modifier = Modifier.size(13.dp))
            }
            if (result.isClean) {
                IconButton(onClick = onApply, modifier = Modifier.size(24.dp)) {
                    Icon(Icons.Filled.Bolt, s.dnsApplyVpn, tint = Accent, modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}

@Composable
private fun MetricItem(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = color, fontFamily = ShareTechMono, fontSize = 16.sp, fontWeight = FontWeight.Bold)
        Text(label, color = TextMutedC, fontFamily = ShareTechMono, fontSize = 9.sp)
    }
}

@Composable
private fun StormAutoTuneCard(vm: ScanViewModel, fa: Boolean, onOpenVpn: () -> Unit) {
    val s = LocalStrings.current
    val tune by vm.stormTune.collectAsStateWithLifecycle()
    val appliedId by vm.stormPresetId.collectAsStateWithLifecycle()
    val presets = if (tune.includeAggressive) {
        com.ahoura.asha_scanner_ip.core.storm.StormAutoTunePresets.all
    } else {
        com.ahoura.asha_scanner_ip.core.storm.StormAutoTunePresets.stable
    }

    CyberCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (fa) s.stormTune else s.stormTune.uppercase(),
                    color = Accent,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    "${s.stormTuneActive}: ${appliedId.ifBlank { "-" }}",
                    color = BlueC,
                    fontFamily = ShareTechMono,
                    fontSize = 9.sp,
                )
            }
            Spacer(Modifier.size(4.dp))
            Text(
                s.stormTuneDesc,
                color = TextSecondaryC,
                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                fontSize = 10.sp,
                lineHeight = 14.sp,
            )
            Spacer(Modifier.size(6.dp))

            Row(verticalAlignment = Alignment.CenterVertically) {
                // Aggressive profiles toggle
                Box(
                    Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .background(if (tune.includeAggressive) OrangeC.copy(alpha = 0.15f) else SurfaceC)
                        .border(0.5.dp, if (tune.includeAggressive) OrangeC else BorderC, RoundedCornerShape(4.dp))
                        .clickable(enabled = !tune.running) { vm.setStormAggressive(!tune.includeAggressive) }
                        .padding(horizontal = 8.dp, vertical = 5.dp),
                ) {
                    Text(
                        s.stormTuneAggressive,
                        color = if (tune.includeAggressive) OrangeC else TextSecondaryC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                    )
                }
                Spacer(Modifier.weight(1f))
                // Run / Stop control
                Box(
                    Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .background(if (tune.running) RedC.copy(alpha = 0.12f) else AccentMuted)
                        .border(0.5.dp, if (tune.running) RedC else AccentBorder, RoundedCornerShape(4.dp))
                        .clickable {
                            if (tune.running) vm.stopStormAutoTune() else vm.startStormAutoTune()
                        }
                        .padding(horizontal = 12.dp, vertical = 5.dp),
                ) {
                    Text(
                        if (tune.running) {
                            "${s.stormTuneStop} (${tune.done}/${tune.total})"
                        } else {
                            s.stormTuneRun
                        },
                        color = if (tune.running) RedC else Accent,
                        fontFamily = ShareTechMono,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                    )
                }
            }

            tune.error?.let { err ->
                Spacer(Modifier.size(6.dp))
                Text(
                    when (err) {
                        "tune_needs_profile" -> s.stormTuneNeedProfile
                        "tune_needs_idle" -> s.stormTuneNeedsIdle
                        else -> err
                    },
                    color = RedC,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 10.sp,
                )
            }

            if (tune.results.isNotEmpty()) {
                Spacer(Modifier.size(6.dp))
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    presets.forEach { preset ->
                        val kbps = tune.results[preset.id]
                        val isWinner = tune.winnerId == preset.id
                        val isApplied = appliedId == preset.id
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(4.dp))
                                .background(if (isWinner) Accent.copy(alpha = 0.08f) else Color.Transparent)
                                .clickable(enabled = !tune.running) {
                                    vm.applyStormPreset(preset.id)
                                }
                                .padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                (if (fa) preset.label else preset.label.uppercase()) +
                                    if (isWinner) " ⚡" else "",
                                color = when {
                                    isWinner -> Accent
                                    isApplied -> BlueC
                                    else -> TextPrimaryC
                                },
                                fontFamily = ShareTechMono,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                            )
                            val errText = tune.errors[preset.id]
                            Text(
                                when {
                                    kbps != null -> "$kbps KB/s"
                                    tune.results.containsKey(preset.id) && errText != null -> "×"
                                    else -> "·"
                                },
                                color = when {
                                    kbps != null && kbps >= 20 -> AccentDim
                                    kbps != null -> OrangeC
                                    tune.results.containsKey(preset.id) -> RedC
                                    else -> TextMutedC
                                },
                                fontFamily = ShareTechMono,
                                fontSize = 10.sp,
                            )
                        }
                    }
                }
                if (tune.winnerId != null && !tune.running) {
                    Spacer(Modifier.size(4.dp))
                    Text(
                        s.stormTuneApplied,
                        color = AccentDim,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 9.sp,
                    )
                }
            }
        }
    }
}

@Composable
private fun CategoryFilterChip(
    label: String,
    selected: Boolean,
    fa: Boolean,
    color: Color = Accent,
    onClick: () -> Unit,
) {
    Box(
        Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(if (selected) color.copy(alpha = 0.15f) else SurfaceC)
            .border(0.5.dp, if (selected) color else BorderC, RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        Text(
            label,
            color = if (selected) color else TextSecondaryC,
            fontFamily = if (fa) Vazirmatn else ShareTechMono,
            fontSize = 10.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
        )
    }
}

@Composable
private fun ResolverRow(
    resolver: DnsProbe.ResolverDef,
    result: DnsProbe.ProbeResult?,
    isFastest: Boolean,
    isApplied: Boolean,
    fa: Boolean,
    s: com.ahoura.asha_scanner_ip.ui.i18n.AppStrings,
    onApply: () -> Unit,
    onDelete: (() -> Unit)? = null,
    onSnack: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val latency = result?.latencyMs
    val clipboard = LocalClipboardManager.current

    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(5.dp))
            .background(if (isFastest) Accent.copy(alpha = 0.08f) else SurfaceC)
            .border(
                0.5.dp,
                when {
                    isFastest -> AccentBorder
                    isApplied -> BlueC.copy(alpha = 0.5f)
                    else -> BorderC
                },
                RoundedCornerShape(5.dp),
            )
            .clickable { expanded = !expanded }
            .padding(horizontal = 10.dp, vertical = 8.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Category Tag
            val tagColor = when (resolver.category) {
                DnsProbe.ResolverCategory.ANTI_SANCTION -> GoldC
                DnsProbe.ResolverCategory.CUSTOM -> OrangeC
                DnsProbe.ResolverCategory.SECURE_DOH -> BlueC
                DnsProbe.ResolverCategory.GLOBAL -> BlueC
            }
            val tagText = when (resolver.category) {
                DnsProbe.ResolverCategory.ANTI_SANCTION -> "IR"
                DnsProbe.ResolverCategory.CUSTOM -> "CU"
                DnsProbe.ResolverCategory.SECURE_DOH -> "DOH"
                DnsProbe.ResolverCategory.GLOBAL -> "GL"
            }
            Box(
                Modifier
                    .clip(RoundedCornerShape(3.dp))
                    .background(tagColor.copy(alpha = 0.12f))
                    .border(0.5.dp, tagColor.copy(alpha = 0.4f), RoundedCornerShape(3.dp))
                    .padding(horizontal = 4.dp, vertical = 1.dp),
            ) {
                Text(tagText, color = tagColor, fontFamily = ShareTechMono, fontSize = 8.sp, fontWeight = FontWeight.Bold)
            }

            Spacer(Modifier.size(8.dp))

            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        resolver.name,
                        color = if (isFastest) Accent else TextPrimaryC,
                        fontFamily = ShareTechMono,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                    )
                    if (isFastest) {
                        Spacer(Modifier.size(6.dp))
                        Text("⚡", fontSize = 10.sp)
                    }
                    if (resolver.dohUrl != null) {
                        Spacer(Modifier.size(5.dp))
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(3.dp))
                                .background(BlueC.copy(alpha = 0.15f))
                                .border(0.5.dp, BlueC.copy(alpha = 0.4f), RoundedCornerShape(3.dp))
                                .padding(horizontal = 3.dp, vertical = 1.dp),
                        ) {
                            Text("DoH", color = BlueC, fontFamily = ShareTechMono, fontSize = 7.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    if (isApplied) {
                        Spacer(Modifier.size(6.dp))
                        Text("●", color = BlueC, fontSize = 10.sp)
                    }
                }
                Text(resolver.ip, color = TextSecondaryC, fontFamily = ShareTechMono, fontSize = 10.sp)
            }

            // Delete button for custom resolvers
            if (onDelete != null) {
                IconButton(onClick = onDelete, modifier = Modifier.size(24.dp)) {
                    Icon(Icons.Filled.Delete, null, tint = RedC.copy(alpha = 0.6f), modifier = Modifier.size(14.dp))
                }
                Spacer(Modifier.size(4.dp))
            }

            val msText = when {
                latency != null -> "$latency ms"
                result?.nativeValid == true -> "✓"
                result != null -> "—"
                else -> "·"
            }
            Text(
                msText,
                color = when {
                    latency != null && latency < 60 -> AccentDim
                    latency != null && latency < 150 -> OrangeC
                    latency != null -> RedC
                    result?.nativeValid == true -> AccentDim
                    result != null -> RedC
                    else -> TextFadedC
                },
                fontFamily = ShareTechMono,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
            )
        }

        // Expanded metadata & actions view
        AnimatedVisibility(visible = expanded) {
            Column(Modifier.padding(top = 8.dp)) {
                if (!resolver.description.isNullOrBlank()) {
                    Text(
                        resolver.description,
                        color = TextMutedC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 10.sp,
                        lineHeight = 13.sp,
                    )
                    Spacer(Modifier.size(6.dp))
                }

                if (!resolver.secondaryIp.isNullOrBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "${s.dnsSecondaryIp}: ${resolver.secondaryIp}",
                            color = TextSecondaryC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                        )
                        Spacer(Modifier.size(6.dp))
                        Icon(
                            Icons.Filled.ContentCopy,
                            s.dnsCopyIp,
                            tint = TextMutedC,
                            modifier = Modifier
                                .size(12.dp)
                                .clickable {
                                    clipboard.setText(AnnotatedString(resolver.secondaryIp))
                                    onSnack("${s.dnsCopyIp}: ${resolver.secondaryIp}")
                                },
                        )
                    }
                    Spacer(Modifier.size(4.dp))
                }

                if (!resolver.dohUrl.isNullOrBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "DoH: ${resolver.dohUrl}",
                            color = BlueC,
                            fontFamily = ShareTechMono,
                            fontSize = 9.sp,
                            maxLines = 1,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.size(6.dp))
                        Icon(
                            Icons.Filled.ContentCopy,
                            s.dnsCopyDoh,
                            tint = BlueC,
                            modifier = Modifier
                                .size(12.dp)
                                .clickable {
                                    clipboard.setText(AnnotatedString(resolver.dohUrl))
                                    onSnack(s.dnsCopyDoh)
                                },
                        )
                    }
                    Spacer(Modifier.size(6.dp))
                }

                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(resolver.ip))
                            onSnack("${s.dnsCopyIp}: ${resolver.ip}")
                        },
                    ) {
                        Text(s.dnsCopyIp, color = TextSecondaryC, fontSize = 10.sp, fontFamily = ShareTechMono)
                    }
                    Spacer(Modifier.size(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(Accent.copy(alpha = 0.15f))
                            .border(0.5.dp, AccentBorder, RoundedCornerShape(4.dp))
                            .clickable(onClick = onApply)
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                    ) {
                        Text(s.dnsApplyVpn, color = Accent, fontSize = 10.sp, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}
