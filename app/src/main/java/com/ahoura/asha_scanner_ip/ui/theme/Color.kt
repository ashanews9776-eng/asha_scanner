package com.ahoura.asha_scanner_ip.ui.theme

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import com.ahoura.asha_scanner_ip.core.model.AppTheme

/** Active app theme state observable by Compose. */
var currentAppTheme: AppTheme by mutableStateOf(AppTheme.CYBER_NEON)

val isLightTheme: Boolean
    get() = currentAppTheme == AppTheme.LIGHT_CLEAN

// ── Theme 1: Obsidian Dark (Modern Premium — Proton / WARP / Linear inspired) ──
private val ObsidianBackground = Color(0xFF0B0F17)   // deep obsidian canvas
private val ObsidianSurface = Color(0xFF131926)      // elevated card surface
private val ObsidianSurfaceAlt = Color(0xFF1B2436)   // interactive chips, nested panels
private val ObsidianBorder = Color(0xFF253247)       // crisp hairline border
private val ObsidianAccent = Color(0xFF10E59B)       // luminous refined emerald
private val ObsidianAccentDim = Color(0xFF05B87A)    // secondary emerald
private val ObsidianBlue = Color(0xFF38BDF8)         // clean sky blue
private val ObsidianOrange = Color(0xFFF59E0B)       // refined amber
private val ObsidianRed = Color(0xFFF43F5E)          // modern rose-red
private val ObsidianTextPrimary = Color(0xFFF1F5F9)  // crisp off-white
private val ObsidianTextSecondary = Color(0xFF94A3B8)
private val ObsidianTextMuted = Color(0xFF64748B)
private val ObsidianTextFaded = Color(0xFF475569)

// ── Theme 2: Daylight Light (Airy Clean Light Mode) ────────────────────────────
private val LightBackground = Color(0xFFF3F6FA)      // calm pearl canvas
private val LightSurface = Color(0xFFFFFFFF)         // elevated pure white cards
private val LightSurfaceAlt = Color(0xFFE9EFF6)      // subtle pill tracks & inputs
private val LightBorder = Color(0xFFD5E0EC)          // clean soft divider
private val LightAccent = Color(0xFF059669)          // deep accessible emerald (WCAG AA+)
private val LightAccentDim = Color(0xFF047857)
private val LightBlue = Color(0xFF0284C7)            // crisp azure
private val LightOrange = Color(0xFFD97706)          // warm readable amber
private val LightRed = Color(0xFFDC2626)             // clear crimson
private val LightTextPrimary = Color(0xFF0F172A)     // slate-900 ink
private val LightTextSecondary = Color(0xFF475569)   // slate-600
private val LightTextMuted = Color(0xFF64748B)       // slate-500
private val LightTextFaded = Color(0xFF94A3B8)       // slate-400

// ── Theme 3: AMOLED High Contrast (Pure black, razor-sharp clarity) ────────────
private val OledBackground = Color(0xFF000000)
private val OledSurface = Color(0xFF0B0F16)
private val OledSurfaceAlt = Color(0xFF141C29)
private val OledBorder = Color(0xFF2B3D54)
private val OledAccent = Color(0xFF00FFA6)
private val OledAccentDim = Color(0xFF00D68B)
private val OledBlue = Color(0xFF4CC9FF)
private val OledOrange = Color(0xFFFFB020)
private val OledRed = Color(0xFFFF4D6D)
private val OledTextPrimary = Color(0xFFFFFFFF)
private val OledTextSecondary = Color(0xFFB4C5D8)
private val OledTextMuted = Color(0xFF7D93AA)
private val OledTextFaded = Color(0xFF52667C)

// ── Theme 4: Deep Slate / Eye Care (Soft blue-gray, low eye strain) ────────────
private val SlateBackground = Color(0xFF111827)
private val SlateSurface = Color(0xFF1A2333)
private val SlateSurfaceAlt = Color(0xFF233046)
private val SlateBorder = Color(0xFF32425B)
private val SlateAccent = Color(0xFF2DD4BF)          // calm teal
private val SlateAccentDim = Color(0xFF14B8A6)
private val SlateBlue = Color(0xFF60A5FA)
private val SlateOrange = Color(0xFFFBBF24)
private val SlateRed = Color(0xFFFB7185)
private val SlateTextPrimary = Color(0xFFE8EEF5)
private val SlateTextSecondary = Color(0xFFA3B4C8)
private val SlateTextMuted = Color(0xFF74889F)
private val SlateTextFaded = Color(0xFF53667D)

// ── Dynamic Theme Accessors (Recompose reactively on currentAppTheme change) ──
val Background: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightBackground
    AppTheme.OLED_HIGH_CONTRAST -> OledBackground
    AppTheme.DEEP_SLATE -> SlateBackground
    else -> ObsidianBackground
}

val SurfaceC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightSurface
    AppTheme.OLED_HIGH_CONTRAST -> OledSurface
    AppTheme.DEEP_SLATE -> SlateSurface
    else -> ObsidianSurface
}

val SurfaceAltC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightSurfaceAlt
    AppTheme.OLED_HIGH_CONTRAST -> OledSurfaceAlt
    AppTheme.DEEP_SLATE -> SlateSurfaceAlt
    else -> ObsidianSurfaceAlt
}

val BorderC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightBorder
    AppTheme.OLED_HIGH_CONTRAST -> OledBorder
    AppTheme.DEEP_SLATE -> SlateBorder
    else -> ObsidianBorder
}

val Accent: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightAccent
    AppTheme.OLED_HIGH_CONTRAST -> OledAccent
    AppTheme.DEEP_SLATE -> SlateAccent
    else -> ObsidianAccent
}

val AccentDim: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightAccentDim
    AppTheme.OLED_HIGH_CONTRAST -> OledAccentDim
    AppTheme.DEEP_SLATE -> SlateAccentDim
    else -> ObsidianAccentDim
}

/** High-contrast foreground color for text/icons rendered ON TOP of [Accent]. */
val OnAccent: Color get() = if (isLightTheme) Color.White else Color(0xFF04140D)

val AccentMuted: Color get() = Accent.copy(alpha = if (isLightTheme) 0.12f else 0.12f)
val AccentBorder: Color get() = Accent.copy(alpha = if (isLightTheme) 0.32f else 0.30f)

val BlueC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightBlue
    AppTheme.OLED_HIGH_CONTRAST -> OledBlue
    AppTheme.DEEP_SLATE -> SlateBlue
    else -> ObsidianBlue
}

val OrangeC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightOrange
    AppTheme.OLED_HIGH_CONTRAST -> OledOrange
    AppTheme.DEEP_SLATE -> SlateOrange
    else -> ObsidianOrange
}

val RedC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightRed
    AppTheme.OLED_HIGH_CONTRAST -> OledRed
    AppTheme.DEEP_SLATE -> SlateRed
    else -> ObsidianRed
}

val TextPrimaryC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightTextPrimary
    AppTheme.OLED_HIGH_CONTRAST -> OledTextPrimary
    AppTheme.DEEP_SLATE -> SlateTextPrimary
    else -> ObsidianTextPrimary
}

val TextSecondaryC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightTextSecondary
    AppTheme.OLED_HIGH_CONTRAST -> OledTextSecondary
    AppTheme.DEEP_SLATE -> SlateTextSecondary
    else -> ObsidianTextSecondary
}

val TextMutedC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightTextMuted
    AppTheme.OLED_HIGH_CONTRAST -> OledTextMuted
    AppTheme.DEEP_SLATE -> SlateTextMuted
    else -> ObsidianTextMuted
}

val TextFadedC: Color get() = when (currentAppTheme) {
    AppTheme.LIGHT_CLEAN -> LightTextFaded
    AppTheme.OLED_HIGH_CONTRAST -> OledTextFaded
    AppTheme.DEEP_SLATE -> SlateTextFaded
    else -> ObsidianTextFaded
}

val GoldC: Color get() = OrangeC
val SilverC: Color get() = if (isLightTheme) Color(0xFF64748B) else Color(0xFF94A3B8)

val ProgressGradient: Brush get() = Brush.horizontalGradient(listOf(AccentDim, Accent))

// ── Theme Swatch Previews for Settings Screen ────────────────────────────────
fun themePreviewColors(theme: AppTheme): Triple<Color, Color, Color> = when (theme) {
    AppTheme.CYBER_NEON -> Triple(ObsidianBackground, ObsidianSurface, ObsidianAccent)
    AppTheme.LIGHT_CLEAN -> Triple(LightBackground, LightSurface, LightAccent)
    AppTheme.OLED_HIGH_CONTRAST -> Triple(OledBackground, OledSurface, OledAccent)
    AppTheme.DEEP_SLATE -> Triple(SlateBackground, SlateSurface, SlateAccent)
}

// ── Back-compat aliases (older widgets/screens) ──────────────────────────────
val Bg: Color get() = Background
val BgBase: Color get() = Background
val BgElevated: Color get() = SurfaceC
val Surface: Color get() = SurfaceC
val SurfaceCard: Color get() = SurfaceC
val SurfaceAlt: Color get() = SurfaceAltC
val SurfaceCardAlt: Color get() = SurfaceAltC
val Border: Color get() = BorderC
val Outline: Color get() = BorderC
val NeonCyan: Color get() = Accent
val NeonBlue: Color get() = BlueC
val NeonViolet: Color get() = BlueC
val NeonPink: Color get() = Accent
val SuccessGreen: Color get() = Accent
val WarnAmber: Color get() = OrangeC
val DangerRed: Color get() = RedC
val Amber: Color get() = OrangeC
val TextPrimary: Color get() = TextPrimaryC
val TextSecondary: Color get() = TextSecondaryC
val TextMuted: Color get() = TextMutedC
val AccentGradient: Brush get() = ProgressGradient
val BrandGradient: Brush get() = ProgressGradient
val BrandGradientSoft: Brush get() = ProgressGradient
val SuccessGradient: Brush get() = ProgressGradient
