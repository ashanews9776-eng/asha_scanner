package com.ahoura.asha_scanner_ip.ui.components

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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.MasqueSniProbe
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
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
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.Vazirmatn
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Floating MASQUE TLS SNI picker & live H2 SNI tester (ported from MSN-GUARD v3.5).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MasqueSniBottomSheet(
    currentSni: String,
    onSelectSni: (String) -> Boolean,
    onDismiss: () -> Unit,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var customInput by remember(currentSni) { mutableStateOf(currentSni) }
    var invalidError by remember { mutableStateOf(false) }
    var testing by remember { mutableStateOf(false) }
    var progressDone by remember { mutableStateOf(0) }
    var progressTotal by remember { mutableStateOf(CoreConfig.MASQUE_SNI_PRESETS.size) }
    val results = remember { mutableStateMapOf<String, MasqueSniProbe.Report>() }
    val cancelFlag = remember { AtomicBoolean(false) }

    DisposableEffect(Unit) {
        onDispose { cancelFlag.set(true) }
    }

    val fastestHealthy = results.values
        .filter { it.verdict == MasqueSniProbe.Verdict.HEALTHY }
        .minByOrNull { it.millis }

    ModalBottomSheet(
        onDismissRequest = {
            cancelFlag.set(true)
            onDismiss()
        },
        sheetState = sheetState,
        containerColor = SurfaceC,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Radar, null, tint = Accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = s.masqueSniTitle,
                    color = TextPrimaryC,
                    fontFamily = displayFamily(lang),
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                )
            }
            Text(
                text = s.masqueSniSubtitle,
                color = TextSecondaryC,
                fontFamily = if (fa) Vazirmatn else ShareTechMono,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )

            // Custom domain input + Apply button
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = customInput,
                    onValueChange = {
                        customInput = it
                        invalidError = false
                    },
                    singleLine = true,
                    placeholder = {
                        Text(
                            s.masqueSniCustomHint,
                            color = TextMutedC,
                            fontSize = 12.sp,
                        )
                    },
                    isError = invalidError,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedTextColor = TextPrimaryC,
                        unfocusedTextColor = TextPrimaryC,
                    ),
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = {
                        val ok = onSelectSni(customInput)
                        if (ok) {
                            invalidError = false
                            onDismiss()
                        } else {
                            invalidError = true
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Accent),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(52.dp),
                ) {
                    Text(
                        s.masqueSniApply,
                        color = OnAccent,
                        fontFamily = if (fa) Vazirmatn else ShareTechMono,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                    )
                }
            }
            if (invalidError) {
                Text(
                    text = s.masqueSniInvalid,
                    color = RedC,
                    fontFamily = if (fa) Vazirmatn else ShareTechMono,
                    fontSize = 11.sp,
                )
            }

            // Action row: Test All 30 SNIs + Use Fastest
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        if (testing) {
                            cancelFlag.set(true)
                            testing = false
                            return@Button
                        }
                        cancelFlag.set(false)
                        results.clear()
                        progressDone = 0
                        progressTotal = CoreConfig.MASQUE_SNI_PRESETS.size
                        testing = true
                        scope.launch {
                            withContext(Dispatchers.IO) {
                                MasqueSniProbe.probeAll(
                                    filesDir = context.filesDir,
                                    candidates = CoreConfig.MASQUE_SNI_PRESETS,
                                    cancelled = { cancelFlag.get() },
                                    onResult = { report, done, total ->
                                        scope.launch {
                                            results[report.sni] = report
                                            progressDone = done
                                            progressTotal = total
                                        }
                                    },
                                )
                            }
                            testing = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (testing) RedC.copy(alpha = 0.2f) else BlueC.copy(alpha = 0.2f),
                    ),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                ) {
                    if (testing) {
                        CircularProgressIndicator(
                            color = RedC,
                            strokeWidth = 2.dp,
                            modifier = Modifier.size(14.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = String.format(s.masqueSniTesting, progressDone, progressTotal),
                            color = RedC,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    } else {
                        Icon(Icons.Filled.Bolt, null, tint = BlueC, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = s.masqueSniTestAll,
                            color = BlueC,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }

                if (fastestHealthy != null) {
                    Button(
                        onClick = {
                            if (onSelectSni(fastestHealthy.sni)) {
                                onDismiss()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Accent),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.height(40.dp),
                    ) {
                        Text(
                            text = String.format(s.masqueSniUseFastest, "${fastestHealthy.millis}ms"),
                            color = OnAccent,
                            fontFamily = if (fa) Vazirmatn else ShareTechMono,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            // Curated 30 SNI Presets list (sorted: healthy fastest first once tested)
            val orderedPresets = remember(results.size) {
                CoreConfig.MASQUE_SNI_PRESETS.sortedWith(
                    compareBy<String> { name ->
                        val r = results[name]
                        when (r?.verdict) {
                            MasqueSniProbe.Verdict.HEALTHY -> 0
                            null -> 1
                            MasqueSniProbe.Verdict.NO_GATEWAY -> 2
                            MasqueSniProbe.Verdict.BLOCKED -> 3
                        }
                    }.thenBy { name ->
                        results[name]?.millis ?: Long.MAX_VALUE
                    }
                )
            }

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 320.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(orderedPresets, key = { it }) { preset ->
                    val selected = preset.equals(currentSni, ignoreCase = true)
                    val report = results[preset]
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(if (selected) AccentMuted else SurfaceAltC)
                            .border(
                                width = if (selected) 1.dp else 0.5.dp,
                                color = if (selected) AccentBorder else BorderC,
                                shape = RoundedCornerShape(8.dp),
                            )
                            .clickable {
                                if (onSelectSni(preset)) {
                                    onDismiss()
                                }
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (selected) {
                                Icon(Icons.Filled.Check, null, tint = Accent, modifier = Modifier.size(16.dp))
                            }
                            Text(
                                text = preset,
                                color = if (selected) Accent else TextPrimaryC,
                                fontFamily = ShareTechMono,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                                fontSize = 12.sp,
                            )
                        }

                        if (report != null) {
                            val isOk = report.verdict == MasqueSniProbe.Verdict.HEALTHY
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Icon(
                                    imageVector = if (isOk) Icons.Filled.Check else Icons.Filled.Close,
                                    contentDescription = null,
                                    tint = if (isOk) Accent else RedC,
                                    modifier = Modifier.size(14.dp),
                                )
                                Text(
                                    text = if (isOk) String.format(s.masqueSniHealthy, report.millis)
                                    else s.masqueSniBlocked,
                                    color = if (isOk) Accent else RedC,
                                    fontFamily = if (isOk) ShareTechMono else if (fa) Vazirmatn else ShareTechMono,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
