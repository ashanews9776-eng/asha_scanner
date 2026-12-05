package com.ahoura.asha_scanner_ip.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ahoura.asha_scanner_ip.core.model.RoutingAction
import com.ahoura.asha_scanner_ip.core.model.RoutingRule
import com.ahoura.asha_scanner_ip.core.model.RuleValidation
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import com.ahoura.asha_scanner_ip.ui.components.CyberAppBar
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.CyberToggle
import com.ahoura.asha_scanner_ip.ui.components.SectionLabel
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SuccessGreen
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily

/**
 * Clean, non-confusing Xray Routing Rules screen inspired by ZedSecure.
 * Separates everyday 1-tap presets from optional custom domain/IP rules.
 */
@Composable
fun RoutingRulesScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val bypassIr by vm.vpnBypassIr.collectAsStateWithLifecycle()
    val routing by vm.routingConfig.collectAsStateWithLifecycle()

    var showAddDialog by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize()) {
        CyberAppBar(
            title = s.routingRulesTitle,
            onBack = onBack,
            trailing = {
                Box(
                    Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(AccentMuted)
                        .border(1.dp, AccentBorder, RoundedCornerShape(10.dp))
                        .clickable { showAddDialog = true }
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(Icons.Default.Add, null, tint = Accent, modifier = Modifier.size(15.dp))
                        Text(
                            s.routingAddRule,
                            color = Accent,
                            fontFamily = bodyFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp,
                        )
                    }
                }
            },
        )

        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Spacer(Modifier.height(2.dp))

            Text(
                s.routingRulesSubtitle,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )

            // ── 1-Tap Quick Presets ──────────────────────────────────────────
            SectionLabel(s.routingQuickPresets)

            CyberCard(Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    PresetToggleRow(
                        icon = Icons.Default.Shield,
                        tint = Accent,
                        title = s.smartSplit,
                        subtitle = s.domesticBypassDescShort,
                        checked = bypassIr,
                        onChange = { vm.setVpnBypassIr(it) },
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp)
                    PresetToggleRow(
                        icon = Icons.Default.Router,
                        tint = BlueC,
                        title = s.routingBypassLan,
                        subtitle = s.routingBypassLanDesc,
                        checked = routing.bypassLan,
                        onChange = { vm.setRoutingBypassLan(it) },
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp)
                    PresetToggleRow(
                        icon = Icons.Default.Block,
                        tint = RedC,
                        title = s.routingBlockAds,
                        subtitle = s.routingBlockAdsDesc,
                        checked = routing.blockAds,
                        onChange = { vm.setRoutingBlockAds(it) },
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp)
                    PresetToggleRow(
                        icon = Icons.Default.Public,
                        tint = OrangeC,
                        title = s.routingBlockTorrent,
                        subtitle = s.routingBlockTorrentDesc,
                        checked = routing.blockBitTorrent,
                        onChange = { vm.setRoutingBlockBitTorrent(it) },
                    )
                    HorizontalDivider(color = BorderC.copy(alpha = 0.6f), thickness = 1.dp)
                    PresetToggleRow(
                        icon = Icons.Default.Speed,
                        tint = BlueC,
                        title = s.routingBlockQuic,
                        subtitle = s.routingBlockQuicDesc,
                        checked = routing.blockQuic,
                        onChange = { vm.setRoutingBlockQuic(it) },
                    )
                }
            }

            // ── Custom Rules ─────────────────────────────────────────────────
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                SectionLabel(s.routingCustomRules)
                Text(
                    "${routing.customRules.size}",
                    color = TextMutedC,
                    fontFamily = ShareTechMono,
                    fontSize = 11.sp,
                )
            }

            if (routing.customRules.isEmpty()) {
                CyberCard(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .padding(vertical = 12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            s.routingNoCustomRules,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 12.sp,
                            lineHeight = 18.sp,
                        )
                    }
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    routing.customRules.forEach { rule ->
                        CustomRuleCard(
                            rule = rule,
                            onToggle = { vm.toggleRoutingRule(rule.id) },
                            onDelete = { vm.deleteRoutingRule(rule.id) },
                        )
                    }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }

    if (showAddDialog) {
        AddRoutingRuleDialog(
            onDismiss = { showAddDialog = false },
            onAdd = { rule ->
                vm.addRoutingRule(rule)
                showAddDialog = false
            },
        )
    }
}

@Composable
private fun PresetToggleRow(
    icon: ImageVector,
    tint: Color,
    title: String,
    subtitle: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    val lang = LocalLang.current
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(tint.copy(alpha = 0.13f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(18.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                title,
                color = TextPrimaryC,
                fontFamily = displayFamily(lang),
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
            )
            Text(
                subtitle,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                lineHeight = 15.sp,
            )
        }
        CyberToggle(checked = checked, onChange = onChange)
    }
}

@Composable
private fun CustomRuleCard(
    rule: RoutingRule,
    onToggle: () -> Unit,
    onDelete: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val (actionLabel, actionColor) = when (rule.action) {
        RoutingAction.PROXY -> s.routingActionProxy to BlueC
        RoutingAction.DIRECT -> s.routingActionDirect to SuccessGreen
        RoutingAction.BLOCK -> s.routingActionBlock to RedC
    }

    CyberCard(Modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        rule.label,
                        color = if (rule.enabled) TextPrimaryC else TextMutedC,
                        fontFamily = displayFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(actionColor.copy(alpha = 0.14f))
                            .border(1.dp, actionColor.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 2.dp),
                    ) {
                        Text(
                            actionLabel,
                            color = actionColor,
                            fontFamily = bodyFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.sp,
                        )
                    }
                }
                Text(
                    rule.matcherSummary(),
                    color = TextSecondaryC,
                    fontFamily = ShareTechMono,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            CyberToggle(checked = rule.enabled, onChange = { onToggle() })
            Box(
                Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(RedC.copy(alpha = 0.10f))
                    .clickable(onClick = onDelete),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Default.Delete, null, tint = RedC, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@Composable
private fun AddRoutingRuleDialog(
    onDismiss: () -> Unit,
    onAdd: (RoutingRule) -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    var label by remember { mutableStateOf("") }
    var targetInput by remember { mutableStateOf("") }
    var action by remember { mutableStateOf(RoutingAction.DIRECT) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = Accent,
        unfocusedBorderColor = BorderC,
        focusedTextColor = TextPrimaryC,
        unfocusedTextColor = TextPrimaryC,
        cursorColor = Accent,
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceC,
        title = {
            Text(
                s.routingAddRule,
                color = TextPrimaryC,
                fontFamily = displayFamily(lang),
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                // Action picker (Direct / Proxy / Block)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        Triple(RoutingAction.DIRECT, s.routingActionDirect, SuccessGreen),
                        Triple(RoutingAction.PROXY, s.routingActionProxy, BlueC),
                        Triple(RoutingAction.BLOCK, s.routingActionBlock, RedC),
                    ).forEach { (act, txt, clr) ->
                        val selected = action == act
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (selected) clr.copy(alpha = 0.18f) else SurfaceAltC)
                                .border(1.dp, if (selected) clr else BorderC, RoundedCornerShape(10.dp))
                                .clickable { action = act }
                                .padding(vertical = 8.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                txt,
                                color = if (selected) clr else TextSecondaryC,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text(s.routingRuleName, color = TextSecondaryC, fontSize = 12.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = targetInput,
                    onValueChange = {
                        targetInput = it
                        errorMsg = null
                    },
                    label = { Text(s.routingRuleTarget, color = TextSecondaryC, fontSize = 12.sp) },
                    placeholder = { Text(s.routingRuleTargetHint, color = TextMutedC, fontSize = 11.sp) },
                    colors = fieldColors,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (errorMsg != null) {
                    Text(
                        errorMsg!!,
                        color = RedC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 11.sp,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val tokens = targetInput
                    .split(',', '\n', ';')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                if (tokens.isEmpty()) {
                    errorMsg = s.routingInvalidTarget
                    return@TextButton
                }
                val domains = mutableListOf<String>()
                val ips = mutableListOf<String>()
                var portSpec = ""

                for (tok in tokens) {
                    when {
                        tok.startsWith("port:", ignoreCase = true) -> {
                            val p = tok.substringAfter(':').trim()
                            if (!RuleValidation.isValidPort(p)) {
                                errorMsg = s.routingInvalidTarget
                                return@TextButton
                            }
                            portSpec = if (portSpec.isEmpty()) p else "$portSpec,$p"
                        }
                        RuleValidation.isGeoIp(tok) || RuleValidation.isAddressOrCidr(tok.trimStart('!')) -> {
                            if (RuleValidation.checkIpEntry(tok) != null) {
                                errorMsg = s.routingInvalidTarget
                                return@TextButton
                            }
                            ips += tok
                        }
                        else -> {
                            val normalized = if (tok.contains(':')) tok else "domain:$tok"
                            if (RuleValidation.checkDomainEntry(normalized) != null) {
                                errorMsg = s.routingInvalidTarget
                                return@TextButton
                            }
                            domains += normalized
                        }
                    }
                }

                val rule = RoutingRule(
                    label = label.trim().ifBlank { tokens.first() },
                    enabled = true,
                    action = action,
                    domains = domains,
                    ips = ips,
                    port = portSpec,
                )
                onAdd(rule)
            }) {
                Text(s.routingAddRule, color = Accent, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(s.cancel, color = TextSecondaryC)
            }
        },
    )
}
