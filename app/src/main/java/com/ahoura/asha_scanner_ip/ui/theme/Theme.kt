package com.ahoura.asha_scanner_ip.ui.theme

import android.app.Activity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.ahoura.asha_scanner_ip.ui.i18n.Lang

@Composable
private fun dynamicColorScheme() = if (isLightTheme) {
    lightColorScheme(
        primary = Accent,
        onPrimary = OnAccent,
        primaryContainer = AccentMuted,
        onPrimaryContainer = Accent,
        secondary = BlueC,
        onSecondary = OnAccent,
        tertiary = OrangeC,
        background = Background,
        onBackground = TextPrimaryC,
        surface = SurfaceC,
        onSurface = TextPrimaryC,
        surfaceVariant = SurfaceAltC,
        onSurfaceVariant = TextSecondaryC,
        outline = BorderC,
        error = RedC,
        onError = OnAccent,
    )
} else {
    darkColorScheme(
        primary = Accent,
        onPrimary = OnAccent,
        primaryContainer = AccentMuted,
        onPrimaryContainer = Accent,
        secondary = BlueC,
        onSecondary = OnAccent,
        tertiary = OrangeC,
        background = Background,
        onBackground = TextPrimaryC,
        surface = SurfaceC,
        onSurface = TextPrimaryC,
        surfaceVariant = SurfaceAltC,
        onSurfaceVariant = TextSecondaryC,
        outline = BorderC,
        error = RedC,
        onError = OnAccent,
    )
}

@Composable
fun Asha_scanner_ipTheme(
    lang: Lang = Lang.EN,
    darkTheme: Boolean = !isLightTheme,
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    val view = LocalView.current
    val light = !darkTheme
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = light
            controller.isAppearanceLightNavigationBars = light
        }
    }

    val typography = if (lang == Lang.FA) {
        Typography.copy(
            displaySmall = Typography.displaySmall.copy(fontFamily = Vazirmatn),
            headlineMedium = Typography.headlineMedium.copy(fontFamily = Vazirmatn),
            headlineSmall = Typography.headlineSmall.copy(fontFamily = Vazirmatn),
            titleLarge = Typography.titleLarge.copy(fontFamily = Vazirmatn),
            titleMedium = Typography.titleMedium.copy(fontFamily = Vazirmatn),
            bodyLarge = Typography.bodyLarge.copy(fontFamily = Vazirmatn),
            bodyMedium = Typography.bodyMedium.copy(fontFamily = Vazirmatn),
            bodySmall = Typography.bodySmall.copy(fontFamily = Vazirmatn),
            labelLarge = Typography.labelLarge.copy(fontFamily = Vazirmatn),
            labelMedium = Typography.labelMedium.copy(fontFamily = Vazirmatn),
            labelSmall = Typography.labelSmall.copy(fontFamily = Vazirmatn),
        )
    } else Typography

    MaterialTheme(
        colorScheme = dynamicColorScheme(),
        typography = typography,
        content = content,
    )
}
