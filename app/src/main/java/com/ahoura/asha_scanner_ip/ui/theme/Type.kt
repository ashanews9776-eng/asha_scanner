package com.ahoura.asha_scanner_ip.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.R

/** Rajdhani — clean geometric display font for English titles & headings. */
val Rajdhani = FontFamily(
    Font(R.font.rajdhani_regular, FontWeight.Normal),
    Font(R.font.rajdhani_semibold, FontWeight.SemiBold),
    Font(R.font.rajdhani_bold, FontWeight.Bold),
)

/** Share Tech Mono — technical monospace reserved for IPs, ports, latencies, and telemetry. */
val ShareTechMono = FontFamily(
    Font(R.font.sharetechmono_regular, FontWeight.Normal),
)

/** Vazirmatn — clean Persian typography across headings, body, and UI labels. */
val Vazirmatn = FontFamily(
    Font(R.font.vazirmatn_regular, FontWeight.Normal),
    Font(R.font.vazirmatn_medium, FontWeight.Medium),
    Font(R.font.vazirmatn_semibold, FontWeight.SemiBold),
    Font(R.font.vazirmatn_bold, FontWeight.Bold),
)

/** Clean sans-serif for English prose (higher legibility than monospace for descriptions). */
val ModernSans = FontFamily.SansSerif

/** Language-aware heading/display font family. */
fun displayFamily(lang: com.ahoura.asha_scanner_ip.ui.i18n.Lang): FontFamily =
    if (lang == com.ahoura.asha_scanner_ip.ui.i18n.Lang.FA) Vazirmatn else Rajdhani

/** Language-aware body prose font family (readable sans in EN, Vazirmatn in FA). */
fun bodyFamily(lang: com.ahoura.asha_scanner_ip.ui.i18n.Lang): FontFamily =
    if (lang == com.ahoura.asha_scanner_ip.ui.i18n.Lang.FA) Vazirmatn else ModernSans

/** Language-aware label/metric font family (keeps mono clarity for short EN badges/codes). */
fun monoFamily(lang: com.ahoura.asha_scanner_ip.ui.i18n.Lang): FontFamily =
    if (lang == com.ahoura.asha_scanner_ip.ui.i18n.Lang.FA) Vazirmatn else ModernSans

val Typography = Typography(
    displaySmall = TextStyle(fontFamily = Rajdhani, fontWeight = FontWeight.Bold, fontSize = 28.sp, lineHeight = 34.sp, letterSpacing = 0.2.sp),
    headlineMedium = TextStyle(fontFamily = Rajdhani, fontWeight = FontWeight.Bold, fontSize = 22.sp, lineHeight = 28.sp, letterSpacing = 0.2.sp),
    headlineSmall = TextStyle(fontFamily = Rajdhani, fontWeight = FontWeight.Bold, fontSize = 19.sp, lineHeight = 25.sp, letterSpacing = 0.2.sp),
    titleLarge = TextStyle(fontFamily = Rajdhani, fontWeight = FontWeight.Bold, fontSize = 17.sp, lineHeight = 23.sp),
    titleMedium = TextStyle(fontFamily = Rajdhani, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 21.sp),
    bodyLarge = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 19.sp),
    bodySmall = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, lineHeight = 18.sp),
    labelMedium = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 15.sp),
    labelSmall = TextStyle(fontFamily = ModernSans, fontWeight = FontWeight.Medium, fontSize = 10.sp, lineHeight = 14.sp),
)
