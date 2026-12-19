package com.ahoura.asha_scanner_ip.ui.screens

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import kotlinx.coroutines.launch
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ahoura.asha_scanner_ip.BuildConfig
import com.ahoura.asha_scanner_ip.R
import com.ahoura.asha_scanner_ip.core.model.AppTheme
import com.ahoura.asha_scanner_ip.core.model.FontScaleOption
import com.ahoura.asha_scanner_ip.core.model.Lang
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import com.ahoura.asha_scanner_ip.ui.TELEGRAM_HANDLE
import com.ahoura.asha_scanner_ip.ui.TELEGRAM_URL
import com.ahoura.asha_scanner_ip.ui.components.CyberAppBar
import com.ahoura.asha_scanner_ip.ui.components.CyberCard
import com.ahoura.asha_scanner_ip.ui.components.Pill
import com.ahoura.asha_scanner_ip.ui.components.SectionLabel
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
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
import com.ahoura.asha_scanner_ip.ui.theme.themePreviewColors

@Composable
fun AboutScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
    onRoutingRules: () -> Unit = {},
) {
    val context = LocalContext.current
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val scope = rememberCoroutineScope()
    val currentTheme by vm.appTheme.collectAsStateWithLifecycle()
    val currentFontScale by vm.fontScale.collectAsStateWithLifecycle()
    val updateState by vm.manualUpdateState.collectAsStateWithLifecycle()
    val routingCfg by vm.routingConfig.collectAsStateWithLifecycle()
    fun open(url: String) = runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = runCatching {
                val json = vm.exportBackupJson()
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(json.toByteArray(Charsets.UTF_8))
                } ?: error("Cannot open output stream")
            }.isSuccess
            Toast.makeText(
                context,
                if (ok) s.backupExportSuccess else s.backupImportFailed,
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = runCatching {
                val text = context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                    ?: return@runCatching false
                vm.importBackupJson(text)
            }.getOrDefault(false)
            Toast.makeText(
                context,
                if (ok) s.backupImportSuccess else s.backupImportFailed,
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    Column(Modifier.fillMaxSize()) {
        CyberAppBar(title = s.dockSettings, onBack = onBack, trailing = { Pill("v${BuildConfig.VERSION_NAME}") })

        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Spacer(Modifier.height(2.dp))

            // ── Appearance & Preferences ──────────────────────────────────────
            SectionLabel(s.secAppearanceSettings)

            CyberCard(Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    // 1. Visual Theme Swatch Grid (2x2)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            s.settingsTheme,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                        )
                        Text(
                            s.settingsThemeHint,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                        )
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            ThemeSwatchCard(
                                theme = AppTheme.CYBER_NEON,
                                label = s.settingsThemeCyber,
                                selected = currentTheme == AppTheme.CYBER_NEON,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setAppTheme(AppTheme.CYBER_NEON) },
                            )
                            ThemeSwatchCard(
                                theme = AppTheme.LIGHT_CLEAN,
                                label = s.settingsThemeLight,
                                selected = currentTheme == AppTheme.LIGHT_CLEAN,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setAppTheme(AppTheme.LIGHT_CLEAN) },
                            )
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            ThemeSwatchCard(
                                theme = AppTheme.DEEP_SLATE,
                                label = s.settingsThemeSlate,
                                selected = currentTheme == AppTheme.DEEP_SLATE,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setAppTheme(AppTheme.DEEP_SLATE) },
                            )
                            ThemeSwatchCard(
                                theme = AppTheme.OLED_HIGH_CONTRAST,
                                label = s.settingsThemeOled,
                                selected = currentTheme == AppTheme.OLED_HIGH_CONTRAST,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setAppTheme(AppTheme.OLED_HIGH_CONTRAST) },
                            )
                        }
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.7f), thickness = 1.dp)

                    // 2. Language Switcher
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            s.settingsLanguage,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                        )
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SettingOptionChip(
                                label = "فارسی (FA)",
                                selected = lang == Lang.FA,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setLanguage(Lang.FA) },
                            )
                            SettingOptionChip(
                                label = "English (EN)",
                                selected = lang == Lang.EN,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setLanguage(Lang.EN) },
                            )
                        }
                    }

                    HorizontalDivider(color = BorderC.copy(alpha = 0.7f), thickness = 1.dp)

                    // 3. Font Scale
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            s.settingsFontSize,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                        )
                        Text(
                            s.settingsFontHint,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                        )
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SettingOptionChip(
                                label = s.settingsFontNormal,
                                selected = currentFontScale == FontScaleOption.NORMAL,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setFontScale(FontScaleOption.NORMAL) },
                            )
                            SettingOptionChip(
                                label = s.settingsFontLarge,
                                selected = currentFontScale == FontScaleOption.LARGE,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setFontScale(FontScaleOption.LARGE) },
                            )
                            SettingOptionChip(
                                label = s.settingsFontExtraLarge,
                                selected = currentFontScale == FontScaleOption.EXTRA_LARGE,
                                modifier = Modifier.weight(1f),
                                onClick = { vm.setFontScale(FontScaleOption.EXTRA_LARGE) },
                            )
                        }
                    }
                }
            }

            // ── Software Update Card ──────────────────────────────────────────
            CyberCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        val avail = updateState as? ScanViewModel.ManualUpdateState.Available
                        if (avail != null) vm.showPendingUpdateDialog() else vm.checkForUpdateManual()
                    },
            ) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    when (updateState) {
                        is ScanViewModel.ManualUpdateState.Checking -> {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = Accent,
                            )
                            Spacer(Modifier.width(12.dp))
                            Text(
                                s.settingsCheckingUpdate,
                                color = Accent,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.sp,
                            )
                        }
                        is ScanViewModel.ManualUpdateState.UpToDate -> {
                            Box(
                                Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(SuccessGreen.copy(alpha = 0.14f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(Icons.Default.Check, null, tint = SuccessGreen, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(12.dp))
                            Text(
                                s.settingsUpdateLatest,
                                color = SuccessGreen,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.sp,
                                modifier = Modifier.weight(1f),
                            )
                            Text("v${BuildConfig.VERSION_NAME}", color = TextMutedC, fontFamily = ShareTechMono, fontSize = 11.sp)
                        }
                        is ScanViewModel.ManualUpdateState.Available -> {
                            val avail = updateState as ScanViewModel.ManualUpdateState.Available
                            Box(
                                Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(AccentMuted),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(Icons.Default.Download, null, tint = Accent, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text(
                                    "${s.settingsUpdateAvailable}: ${avail.version}",
                                    color = Accent,
                                    fontFamily = displayFamily(lang),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.sp,
                                )
                                Text(
                                    s.settingsDownloadUpdate,
                                    color = BlueC,
                                    fontFamily = bodyFamily(lang),
                                    fontSize = 11.sp,
                                )
                            }
                        }
                        is ScanViewModel.ManualUpdateState.Error -> {
                            val err = (updateState as ScanViewModel.ManualUpdateState.Error).message
                            Icon(Icons.Default.Refresh, null, tint = RedC, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(12.dp))
                            Text(
                                err,
                                color = RedC,
                                fontFamily = bodyFamily(lang),
                                fontSize = 11.sp,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                s.settingsCheckUpdate,
                                color = Accent,
                                fontFamily = bodyFamily(lang),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp,
                            )
                        }
                        else -> {
                            Box(
                                Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(AccentMuted),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(Icons.Default.Refresh, null, tint = Accent, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(12.dp))
                            Text(
                                s.settingsCheckUpdate,
                                color = TextPrimaryC,
                                fontFamily = displayFamily(lang),
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                modifier = Modifier.weight(1f),
                            )
                            Text("v${BuildConfig.VERSION_NAME}", color = TextMutedC, fontFamily = ShareTechMono, fontSize = 11.sp)
                        }
                    }
                }
            }

            // ── Routing Rules & Backup ───────────────────────────────────────
            CyberCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onRoutingRules),
            ) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BlueC.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Default.Router, null, tint = BlueC, modifier = Modifier.size(18.dp))
                    }
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            s.routingRulesTitle,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                        )
                        Text(
                            s.routingRulesSubtitle,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Pill("${routingCfg.customRules.size}")
                }
            }

            SectionLabel(s.backupSectionTitle)

            CyberCard(Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        s.backupCardDesc,
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(AccentMuted)
                                .border(1.dp, AccentBorder, RoundedCornerShape(12.dp))
                                .clickable {
                                    exportBackupLauncher.launch(com.ahoura.asha_scanner_ip.data.AppBackupManager.FILE_NAME)
                                }
                                .padding(vertical = 11.dp, horizontal = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Icon(Icons.Default.Download, null, tint = Accent, modifier = Modifier.size(16.dp))
                                Text(
                                    s.backupExportBtn,
                                    color = Accent,
                                    fontFamily = bodyFamily(lang),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(SurfaceAltC)
                                .border(1.dp, BorderC, RoundedCornerShape(12.dp))
                                .clickable {
                                    importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                                }
                                .padding(vertical = 11.dp, horizontal = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Icon(Icons.Default.Upload, null, tint = BlueC, modifier = Modifier.size(16.dp))
                                Text(
                                    s.backupImportBtn,
                                    color = TextPrimaryC,
                                    fontFamily = bodyFamily(lang),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }

            // ── About & Community ─────────────────────────────────────────────
            SectionLabel(s.about)

            CyberCard(Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(
                            if (fa) "اَشا اسکنر" else "Asha Scanner",
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 17.sp,
                        )
                        Pill("IR-OPTIMIZED")
                    }
                    Text(
                        s.aboutBlurb,
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 12.sp,
                        lineHeight = 19.sp,
                    )
                }
            }

            LinkRow(Icons.AutoMirrored.Filled.Send, BlueC, s.telegram, TELEGRAM_HANDLE) { open(TELEGRAM_URL) }

            DonateCard(
                onCopy = { addr ->
                    val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("asha-donation", addr))
                    android.widget.Toast.makeText(context, s.donateCopied, android.widget.Toast.LENGTH_SHORT).show()
                },
            )

            CyberCard(Modifier.fillMaxWidth()) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        s.license,
                        color = TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Pill("MIT License")
                }
            }

            Spacer(Modifier.height(20.dp))
        }
    }
}

@Composable
private fun ThemeSwatchCard(
    theme: AppTheme,
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    val (bgSwatch, cardSwatch, accentSwatch) = themePreviewColors(theme)
    val shape = RoundedCornerShape(14.dp)

    Column(
        modifier = modifier
            .clip(shape)
            .background(if (selected) AccentMuted else SurfaceAltC)
            .border(if (selected) 1.5.dp else 1.dp, if (selected) Accent else BorderC, shape)
            .clickable(onClick = onClick)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // Miniature live preview frame
        Box(
            Modifier
                .fillMaxWidth()
                .height(38.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(bgSwatch)
                .border(1.dp, BorderC.copy(alpha = 0.6f), RoundedCornerShape(8.dp))
                .padding(6.dp),
        ) {
            Row(
                Modifier.fillMaxSize(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Box(
                    Modifier
                        .size(16.dp)
                        .clip(CircleShape)
                        .background(accentSwatch),
                )
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box(
                        Modifier
                            .fillMaxWidth(0.85f)
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(cardSwatch),
                    )
                    Box(
                        Modifier
                            .fillMaxWidth(0.55f)
                            .height(5.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(accentSwatch.copy(alpha = 0.45f)),
                    )
                }
            }
        }

        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = label,
                color = if (selected) Accent else TextPrimaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (selected) {
                Box(
                    Modifier
                        .size(16.dp)
                        .clip(CircleShape)
                        .background(Accent),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Default.Check, null, tint = OnAccent, modifier = Modifier.size(11.dp))
                }
            }
        }
    }
}

@Composable
private fun SettingOptionChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(12.dp)
    Box(
        modifier = modifier
            .clip(shape)
            .background(if (selected) AccentMuted else SurfaceAltC)
            .border(if (selected) 1.5.dp else 1.dp, if (selected) Accent else BorderC, shape)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            color = if (selected) Accent else TextSecondaryC,
            fontFamily = bodyFamily(lang),
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun LinkRow(icon: ImageVector, color: Color, label: String, value: String, onClick: () -> Unit) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(16.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(color.copy(alpha = 0.08f))
            .border(1.dp, color.copy(alpha = 0.28f), shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(color.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = color, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
            Text(
                label,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
            )
            Text(value, color = color, fontFamily = ShareTechMono, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = color, modifier = Modifier.size(20.dp))
    }
}

// ── Donations ────────────────────────────────────────────────────────────────

private data class WalletEntry(
    val iconRes: Int,
    val label: String,
    val address: String,
)

private val WALLETS = listOf(
    WalletEntry(R.drawable.ic_donate_trx, "USDT · TRC20", "TLfuejS4FnCaudqAveCQ9ZgdNPkoyZQ1xp"),
    WalletEntry(R.drawable.ic_donate_bnb, "BNB · BEP20", "0x2172b3dec78ba72dc2dec031c803c98902d8e3cc"),
    WalletEntry(R.drawable.ic_donate_ton, "USDT · TON", "UQD9343F1_0cn-pV3GrogoAnUQk953xn93koe7HAgrVy8Wcs"),
)

@Composable
private fun DonateCard(onCopy: (String) -> Unit) {
    val s = LocalStrings.current
    val lang = LocalLang.current

    CyberCard(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    s.supportTitle,
                    color = TextPrimaryC,
                    fontFamily = displayFamily(lang),
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    modifier = Modifier.weight(1f),
                )
                Text("❤", color = RedC, fontSize = 15.sp)
            }
            Text(
                s.supportHint,
                color = TextSecondaryC,
                fontFamily = bodyFamily(lang),
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )

            WALLETS.forEach { wallet ->
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceAltC)
                        .border(1.dp, BorderC, RoundedCornerShape(12.dp))
                        .clickable { onCopy(wallet.address) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Image(
                        painter = painterResource(wallet.iconRes),
                        contentDescription = wallet.label,
                        modifier = Modifier.size(28.dp),
                    )
                    Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                        Text(
                            wallet.label,
                            color = Accent,
                            fontFamily = ShareTechMono,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                        )
                        Text(
                            wallet.address,
                            color = TextSecondaryC,
                            fontFamily = ShareTechMono,
                            fontSize = 10.sp,
                            lineHeight = 14.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Icon(Icons.Default.ContentCopy, null, tint = Accent, modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}
