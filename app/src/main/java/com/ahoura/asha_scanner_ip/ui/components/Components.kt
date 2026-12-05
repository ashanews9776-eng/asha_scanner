package com.ahoura.asha_scanner_ip.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.core.model.ScanTier
import com.ahoura.asha_scanner_ip.ui.i18n.Lang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentBorder
import com.ahoura.asha_scanner_ip.ui.theme.AccentDim
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.Background
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.TextSecondaryC
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily
import com.ahoura.asha_scanner_ip.ui.theme.displayFamily
import com.ahoura.asha_scanner_ip.ui.theme.isLightTheme
import com.ahoura.asha_scanner_ip.ui.theme.monoFamily

@Composable
fun TierSelector(
    selected: ScanTier,
    onSelect: (ScanTier) -> Unit,
    modifier: Modifier = Modifier,
) {
    val s = LocalStrings.current
    val lang = LocalLang.current
    val tiers = ScanTier.entries.filter { it != ScanTier.CUSTOM }

    Column(modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            tiers.forEach { tier ->
                val sel = tier == selected
                val name = when (tier) {
                    ScanTier.TURBO -> s.tierTurbo
                    ScanTier.BALANCED -> s.tierBalanced
                    ScanTier.THOROUGH -> s.tierThorough
                    ScanTier.STEALTH -> s.tierStealth
                    ScanTier.IRONCLAD -> s.tierIronclad
                    else -> ""
                }
                Box(
                    Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (sel) AccentMuted else SurfaceC)
                        .border(1.dp, if (sel) Accent else BorderC, RoundedCornerShape(12.dp))
                        .clickable { onSelect(tier) }
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        name,
                        color = if (sel) Accent else TextSecondaryC,
                        fontFamily = bodyFamily(lang),
                        fontSize = 12.sp,
                        fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                    )
                }
            }
            val customSel = selected == ScanTier.CUSTOM
            Box(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (customSel) AccentMuted else SurfaceC)
                    .border(1.dp, if (customSel) Accent else BorderC, RoundedCornerShape(12.dp))
                    .clickable { onSelect(ScanTier.CUSTOM) }
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    s.tierCustom,
                    color = if (customSel) Accent else TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 12.sp,
                    fontWeight = if (customSel) FontWeight.Bold else FontWeight.Medium,
                )
            }
        }

        val desc = when (selected) {
            ScanTier.TURBO -> s.tierTurboDesc
            ScanTier.BALANCED -> s.tierBalancedDesc
            ScanTier.THOROUGH -> s.tierThoroughDesc
            ScanTier.STEALTH -> s.tierStealthDesc
            ScanTier.IRONCLAD -> s.tierIroncladDesc
            ScanTier.CUSTOM -> s.tierCustomDesc
        }
        Text(
            desc,
            color = TextSecondaryC,
            fontFamily = bodyFamily(lang),
            fontSize = 11.sp,
            modifier = Modifier.padding(top = 8.dp, start = 4.dp),
            lineHeight = 16.sp,
        )
    }
}

/** Clean canvas backdrop (retained as back-compat wrapper). */
@Composable
fun GridBackground(content: @Composable () -> Unit) {
    Box(Modifier.fillMaxSize().background(Background)) {
        content()
    }
}

/** Modern elevated card with subtle tonal border and refined 16dp geometry. */
@Composable
fun CyberCard(
    modifier: Modifier = Modifier,
    padding: PaddingValues = PaddingValues(14.dp),
    bgColor: Color = SurfaceC,
    borderColor: Color = BorderC,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(16.dp)
    val shadowMod = if (isLightTheme) {
        Modifier.shadow(elevation = 2.dp, shape = shape, ambientColor = Color.Black.copy(alpha = 0.05f), spotColor = Color.Black.copy(alpha = 0.06f))
    } else {
        Modifier
    }
    Box(
        modifier
            .then(shadowMod)
            .clip(shape)
            .background(bgColor)
            .border(1.dp, borderColor, shape)
            .padding(padding),
    ) {
        content()
    }
}

@Composable
fun SectionLabel(label: String, modifier: Modifier = Modifier, color: Color = TextSecondaryC) {
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    Row(modifier.padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier
                .size(width = 3.dp, height = 14.dp)
                .clip(CircleShape)
                .background(Accent),
        )
        Spacer(Modifier.width(8.dp))
        Text(
            if (fa) label else label.uppercase(),
            color = color,
            fontFamily = bodyFamily(lang),
            fontSize = if (fa) 12.sp else 11.sp,
            letterSpacing = if (fa) 0.sp else 0.8.sp,
            fontWeight = FontWeight.Bold,
        )
    }
}

/** Smooth capsule badge pill. */
@Composable
fun Pill(
    text: String,
    modifier: Modifier = Modifier,
    bgColor: Color = AccentMuted,
    borderColor: Color = AccentBorder,
    textColor: Color = Accent,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(999.dp)
    Box(
        modifier
            .clip(shape)
            .background(bgColor)
            .border(1.dp, borderColor, shape)
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(
            text,
            color = textColor,
            fontFamily = monoFamily(lang),
            fontSize = 10.sp,
            letterSpacing = if (lang == Lang.FA) 0.sp else 0.4.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
        )
    }
}

/** Modern top app bar with clean squircle back button and balanced spacing. */
@Composable
fun CyberAppBar(
    title: String,
    onBack: (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    val lang = LocalLang.current
    val fa = lang == Lang.FA
    Row(
        Modifier
            .fillMaxWidth()
            .height(64.dp)
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) {
            Box(
                Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(SurfaceC)
                    .border(1.dp, BorderC, RoundedCornerShape(12.dp))
                    .clickable(onClick = onBack),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = null,
                    tint = TextPrimaryC,
                    modifier = Modifier.size(19.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
        }
        Text(
            text = title,
            color = TextPrimaryC,
            fontFamily = displayFamily(lang),
            fontSize = if (fa) 18.sp else 19.sp,
            letterSpacing = if (fa) 0.sp else 0.3.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

/** High-craft primary action button with smooth press spring and gradient fill. */
@Composable
fun ScanButton(
    text: String,
    modifier: Modifier = Modifier,
    active: Boolean = true,
    icon: ImageVector? = null,
    onClick: () -> Unit,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (isPressed) 0.97f else 1f,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "scale",
    )
    val lang = LocalLang.current
    val shape = RoundedCornerShape(14.dp)
    val fillBrush = if (active) {
        Brush.horizontalGradient(listOf(Accent, AccentDim))
    } else {
        Brush.horizontalGradient(listOf(Accent.copy(alpha = 0.28f), AccentDim.copy(alpha = 0.28f)))
    }

    Box(
        modifier
            .fillMaxWidth()
            .height(54.dp)
            .graphicsLayer { scaleX = scale; scaleY = scale }
            .clip(shape)
            .background(fillBrush)
            .clickable(enabled = active, interactionSource = interactionSource, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (icon != null) {
                Icon(icon, null, tint = OnAccent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
            }
            Text(
                text = text,
                color = OnAccent,
                fontFamily = displayFamily(lang),
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = if (lang == Lang.FA) 0.sp else 0.6.sp,
            )
        }
    }
}

@Composable
fun GhostFileButton(
    label: String,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    color: Color = BlueC,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(12.dp)
    Box(
        modifier
            .clip(shape)
            .background(color.copy(alpha = 0.10f))
            .border(1.dp, color.copy(alpha = 0.30f), shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, tint = color, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                label,
                color = color,
                fontFamily = bodyFamily(lang),
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
fun MenuItemCard(
    icon: ImageVector,
    color: Color,
    title: String,
    desc: String,
    active: Boolean = true,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(16.dp)
    Box(
        modifier
            .fillMaxWidth()
            .clip(shape)
            .background(SurfaceC)
            .border(1.dp, if (active) BorderC else BorderC.copy(alpha = 0.5f), shape)
            .clickable(enabled = active, onClick = onClick)
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(color.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = color, modifier = Modifier.size(22.dp))
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    color = if (active) TextPrimaryC else TextPrimaryC.copy(alpha = 0.5f),
                    fontFamily = displayFamily(lang),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    desc,
                    color = if (active) TextSecondaryC else TextSecondaryC.copy(alpha = 0.5f),
                    fontFamily = bodyFamily(lang),
                    fontSize = 12.sp,
                    lineHeight = 17.sp,
                )
            }
            Icon(Icons.Default.ChevronRight, null, tint = TextMutedC, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
fun ColoBadge(colo: String, modifier: Modifier = Modifier) {
    if (colo.isBlank()) return
    val shape = RoundedCornerShape(6.dp)
    Box(
        modifier
            .clip(shape)
            .background(AccentMuted)
            .border(1.dp, AccentBorder, shape)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(
            colo,
            color = Accent,
            fontFamily = ShareTechMono,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
fun KvInput(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String = "",
    modifier: Modifier = Modifier,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(12.dp)
    Column(modifier.fillMaxWidth()) {
        Text(
            label,
            color = TextSecondaryC,
            fontFamily = bodyFamily(lang),
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(start = 4.dp, bottom = 6.dp),
        )
        androidx.compose.foundation.text.BasicTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(SurfaceAltC)
                .border(1.dp, BorderC, shape)
                .padding(horizontal = 14.dp, vertical = 12.dp),
            textStyle = androidx.compose.ui.text.TextStyle(
                color = TextPrimaryC,
                fontFamily = ShareTechMono,
                fontSize = 13.sp,
            ),
            cursorBrush = Brush.verticalGradient(listOf(Accent, Accent)),
            decorationBox = { innerTextField ->
                if (value.isEmpty()) {
                    Text(placeholder, color = TextMutedC, fontFamily = bodyFamily(lang), fontSize = 13.sp)
                }
                innerTextField()
            },
        )
    }
}

/**
 * Modern collapsible card with smooth animated progressive disclosure.
 * Keeps advanced controls neatly tucked away until opened by the user.
 */
@Composable
fun ExpandableCyberCard(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    iconTint: Color = Accent,
    initiallyExpanded: Boolean = false,
    badgeText: String? = null,
    badgeColor: Color = Accent,
    content: @Composable () -> Unit,
) {
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val rotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "chevron",
    )
    val lang = LocalLang.current
    val shape = RoundedCornerShape(16.dp)

    Box(
        modifier
            .fillMaxWidth()
            .clip(shape)
            .background(SurfaceC)
            .border(1.dp, if (expanded) AccentBorder else BorderC, shape),
    ) {
        Column {
            Row(
                Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (icon != null) {
                    Box(
                        Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(iconTint.copy(alpha = 0.12f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(icon, null, tint = iconTint, modifier = Modifier.size(20.dp))
                    }
                    Spacer(Modifier.width(12.dp))
                }
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            title,
                            color = TextPrimaryC,
                            fontFamily = displayFamily(lang),
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                        )
                        if (badgeText != null) {
                            Spacer(Modifier.width(8.dp))
                            Pill(
                                badgeText,
                                textColor = badgeColor,
                                borderColor = badgeColor.copy(alpha = 0.35f),
                                bgColor = badgeColor.copy(alpha = 0.12f),
                            )
                        }
                    }
                    if (subtitle != null) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            subtitle,
                            color = TextSecondaryC,
                            fontFamily = bodyFamily(lang),
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                        )
                    }
                }
                Icon(
                    imageVector = Icons.Default.KeyboardArrowDown,
                    contentDescription = null,
                    tint = if (expanded) Accent else TextMutedC,
                    modifier = Modifier
                        .size(22.dp)
                        .graphicsLayer { rotationZ = rotation },
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp, top = 2.dp),
                ) {
                    HorizontalDivider(
                        color = BorderC.copy(alpha = 0.7f),
                        thickness = 1.dp,
                        modifier = Modifier.padding(bottom = 14.dp),
                    )
                    content()
                }
            }
        }
    }
}

/**
 * Sleek segmented pill selector for switching modes (e.g. Smart Auto vs Manual).
 */
@Composable
fun <T> SegmentedModeSelector(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val lang = LocalLang.current
    val outerShape = RoundedCornerShape(14.dp)
    val innerShape = RoundedCornerShape(11.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(outerShape)
            .background(SurfaceAltC)
            .border(1.dp, BorderC, outerShape)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        options.forEach { (key, label) ->
            val isSelected = key == selected
            Box(
                Modifier
                    .weight(1f)
                    .clip(innerShape)
                    .background(if (isSelected) Accent else Color.Transparent)
                    .clickable { onSelect(key) }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    color = if (isSelected) OnAccent else TextSecondaryC,
                    fontFamily = displayFamily(lang),
                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                    fontSize = 13.sp,
                    maxLines = 1,
                )
            }
        }
    }
}

/** Modern feature tile for dashboard/home actions. */
@Composable
fun ModernFeatureCard(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    badgeText: String? = null,
    onClick: () -> Unit,
) {
    val lang = LocalLang.current
    val shape = RoundedCornerShape(16.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(SurfaceC)
            .border(1.dp, BorderC, shape)
            .clickable(onClick = onClick)
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(iconTint.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = iconTint, modifier = Modifier.size(21.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        title,
                        color = TextPrimaryC,
                        fontFamily = displayFamily(lang),
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (badgeText != null) {
                        Spacer(Modifier.width(6.dp))
                        Pill(
                            badgeText,
                            textColor = iconTint,
                            borderColor = iconTint.copy(alpha = 0.3f),
                            bgColor = iconTint.copy(alpha = 0.10f),
                        )
                    }
                }
                Spacer(Modifier.height(3.dp))
                Text(
                    subtitle,
                    color = TextSecondaryC,
                    fontFamily = bodyFamily(lang),
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(6.dp))
            Icon(
                imageVector = Icons.Default.ChevronRight,
                contentDescription = null,
                tint = TextMutedC,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}
