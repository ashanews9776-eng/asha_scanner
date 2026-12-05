package com.ahoura.asha_scanner_ip.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ahoura.asha_scanner_ip.core.net.ResolvedIp
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import com.ahoura.asha_scanner_ip.ui.components.CyberAppBar
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.Pill
import com.ahoura.asha_scanner_ip.ui.components.ScanButton
import com.ahoura.asha_scanner_ip.ui.components.SectionLabel
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.i18n.localizeDigits
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OrangeC
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import com.ahoura.asha_scanner_ip.ui.theme.monoFamily

@Composable
fun DomainResolverScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
    onScanIps: () -> Unit,
) {
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA

    var domainInput by remember { mutableStateOf("speed.cloudflare.com") }
    val isResolving by vm.isResolvingDomain.collectAsStateWithLifecycle()
    val resolveResult by vm.domainResolveResult.collectAsStateWithLifecycle()
    val activeProfile by vm.activeProfile.collectAsStateWithLifecycle()

    val suggestions = listOf(
        "speed.cloudflare.com",
        "www.cloudflare.com",
        "hcaptcha.com",
        "fastly.com",
        "bunny.net",
        "zoom.us",
        "gcore.com",
        "sentry.io",
    )

    Column(Modifier.fillMaxSize()) {
        CyberAppBar(
            title = s.domainResolverTitle,
            onBack = onBack,
            trailing = {
                Icon(
                    imageVector = Icons.Filled.Dns,
                    contentDescription = null,
                    tint = Accent,
                    modifier = Modifier.size(18.dp)
                )
            }
        )

        Column(
            Modifier
                .weight(1f)
                .padding(horizontal = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Spacer(Modifier.height(4.dp))

            // Subtitle
            Text(
                text = s.domainResolverSubtitle,
                color = TextSecondaryC,
                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )

            // Input field
            OutlinedTextField(
                value = domainInput,
                onValueChange = { domainInput = it },
                label = { Text(s.domainInputLabel, fontFamily = if (fa) Vazirmatn else ShareTechMono, fontSize = 11.sp) },
                placeholder = { Text(s.domainInputPlaceholder, fontFamily = ShareTechMono, fontSize = 11.sp, color = TextMutedC) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = {
                    if (domainInput.isNotBlank() && !isResolving) vm.resolveDomain(domainInput)
                }),
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = Accent,
                    unfocusedBorderColor = BorderC,
                    focusedTextColor = TextPrimaryC,
                    unfocusedTextColor = TextPrimaryC,
                    cursorColor = Accent,
                ),
                textStyle = androidx.compose.ui.text.TextStyle(
                    fontFamily = ShareTechMono,
                    fontSize = 13.sp,
                )
            )

            // Suggestion chips
            Row(
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                suggestions.forEach { sug ->
                    val isSelected = domainInput.trim().equals(sug, ignoreCase = true)
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(if (isSelected) AccentMuted else SurfaceC)
                            .border(0.5.dp, if (isSelected) AccentBorder else BorderC, RoundedCornerShape(6.dp))
                            .clickable {
                                domainInput = sug
                                vm.resolveDomain(sug)
                            }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = sug,
                            color = if (isSelected) Accent else TextSecondaryC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                        )
                    }
                }
            }

            // Resolve Button
            ScanButton(
                text = if (isResolving) s.resolvingDomainStatus else s.resolveDomainBtn,
                icon = if (isResolving) null else Icons.Filled.PlayArrow,
                active = domainInput.isNotBlank() && !isResolving,
                onClick = { vm.resolveDomain(domainInput) },
                modifier = Modifier.fillMaxWidth()
            )

            if (isResolving) {
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 8.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        color = Accent,
                        strokeWidth = 2.dp
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = s.resolvingDomainStatus,
                        color = TextSecondaryC,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontSize = 11.sp,
                    )
                }
            }

            // Results Section
            resolveResult?.let { res ->
                if (res.error != null && res.addresses.isEmpty()) {
                    CyberCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp)) {
                            Text(
                                text = "⚠️ ${res.error}",
                                color = RedC,
                                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                                fontSize = 12.sp,
                            )
                        }
                    }
                } else {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        SectionLabel(s.resolvedAddressesCount + " (${res.addresses.size.toString().localizeDigits(lang)})")
                        Text(
                            text = "${res.elapsedMs}ms",
                            color = BlueC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                        )
                    }

                    // Batch actions
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        // Copy All
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(6.dp))
                                .background(SurfaceC)
                                .border(0.5.dp, BorderC, RoundedCornerShape(6.dp))
                                .clickable {
                                    val allIps = res.addresses.joinToString("\n") { it.ip }
                                    clipboardManager.setText(AnnotatedString(allIps))
                                    Toast.makeText(context, "${res.addresses.size} IPs copied", Toast.LENGTH_SHORT).show()
                                }
                                .padding(vertical = 8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.ContentCopy, null, tint = Accent, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(s.copyAllAddresses, color = Accent, fontFamily = displayFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }

                        // Scan These IPs
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(6.dp))
                                .background(BlueC.copy(alpha = 0.12f))
                                .border(0.5.dp, BlueC.copy(alpha = 0.5f), RoundedCornerShape(6.dp))
                                .clickable {
                                    val ipList = res.addresses.map { it.ip }.filter { it.isNotBlank() }
                                    vm.onPastedTargetsChange(ipList.joinToString("\n"))
                                    onScanIps()
                                }
                                .padding(vertical = 8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Speed, null, tint = BlueC, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(s.scanResolvedIps, color = BlueC, fontFamily = displayFamily(lang), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    // IPs List
                    LazyColumn(
                        Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(res.addresses) { item ->
                            ResolvedIpRow(
                                item = item,
                                lang = lang,
                                onCopy = {
                                    clipboardManager.setText(AnnotatedString(item.ip))
                                    Toast.makeText(context, "${item.ip} copied", Toast.LENGTH_SHORT).show()
                                },
                                onApplyClean = {
                                    val prof = activeProfile
                                    if (prof != null) {
                                        vm.updateCleanIp(prof.id, item.ip)
                                        if (vm.sniSpoofEnabled.value) {
                                            vm.setSniSpoofOverrideIp(item.ip)
                                        }
                                        Toast.makeText(context, "Applied ${item.ip} as Clean IP", Toast.LENGTH_SHORT).show()
                                    } else {
                                        vm.setSniSpoofOverrideIp(item.ip)
                                        clipboardManager.setText(AnnotatedString(item.ip))
                                        Toast.makeText(context, "${item.ip} set as CDN Override & copied", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ResolvedIpRow(
    item: ResolvedIp,
    lang: Lang,
    onCopy: () -> Unit,
    onApplyClean: () -> Unit,
) {
    val latencyColor = when {
        !item.isReachable || item.latencyMs == null -> RedC
        item.latencyMs < 160 -> Accent
        item.latencyMs < 300 -> OrangeC
        else -> RedC
    }

    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(6.dp))
            .background(SurfaceC)
            .border(0.5.dp, BorderC, RoundedCornerShape(6.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp)
    ) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = item.ip,
                        color = TextPrimaryC,
                        fontFamily = ShareTechMono,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.width(8.dp))
                    Pill(if (item.isIpv6) "IPv6" else "IPv4")
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                // Latency pill
                Box(
                    Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .background(latencyColor.copy(alpha = 0.1f))
                        .border(0.5.dp, latencyColor.copy(alpha = 0.4f), RoundedCornerShape(4.dp))
                        .padding(horizontal = 6.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = if (item.isReachable && item.latencyMs != null) "${item.latencyMs}ms".localizeDigits(lang) else "TIMEOUT",
                        color = latencyColor,
                        fontFamily = ShareTechMono,
                        fontSize = 10.sp,
                    )
                }

                // Copy button
                Box(
                    Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .background(BorderC.copy(alpha = 0.3f))
                        .clickable(onClick = onCopy)
                        .padding(5.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.ContentCopy,
                        contentDescription = "Copy",
                        tint = TextSecondaryC,
                        modifier = Modifier.size(13.dp)
                    )
                }

                // Apply Clean IP button
                if (item.isReachable) {
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(Accent.copy(alpha = 0.1f))
                            .border(0.5.dp, Accent.copy(alpha = 0.4f), RoundedCornerShape(4.dp))
                            .clickable(onClick = onApplyClean)
                            .padding(horizontal = 6.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = "⚡ CLEAN",
                            color = Accent,
                            fontFamily = ShareTechMono,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }
    }
}
