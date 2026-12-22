package com.ahoura.asha_scanner_ip.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.ui.Route
import com.ahoura.asha_scanner_ip.ui.i18n.LocalLang
import com.ahoura.asha_scanner_ip.ui.i18n.LocalStrings
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.AccentMuted
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import com.ahoura.asha_scanner_ip.ui.theme.bodyFamily

data class DockItem(
    val route: Route,
    val icon: ImageVector,
    val title: String,
)

/**
 * Modern pill-indicator bottom navigation bar with live VPN status badge.
 */
@Composable
fun CyberNavBar(
    currentRoute: Route,
    visible: Boolean = true,
    vpnConnected: Boolean = false,
    onNavigate: (Route) -> Unit,
    modifier: Modifier = Modifier,
) {
    val s = LocalStrings.current
    val haptic = LocalHapticFeedback.current

    val items = listOf(
        DockItem(Route.HOME, Icons.Filled.Home, s.dockHome),
        DockItem(Route.VPN, Icons.Filled.Bolt, s.dockVpn),
        DockItem(Route.QUICK, Icons.Filled.Search, s.dockScanner),
        DockItem(Route.ABOUT, Icons.Filled.Settings, s.dockSettings),
    )

    AnimatedVisibility(
        visible = visible,
        enter = slideInVertically(spring(stiffness = Spring.StiffnessMediumLow)) { it } + fadeIn(),
        exit = slideOutVertically(spring(stiffness = Spring.StiffnessMediumLow)) { it } + fadeOut(),
        modifier = modifier.fillMaxWidth(),
    ) {
        Surface(
            color = SurfaceC.copy(alpha = 0.97f),
            modifier = Modifier.fillMaxWidth(),
            tonalElevation = 0.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding(),
            ) {
                HorizontalDivider(color = BorderC.copy(alpha = 0.8f), thickness = 1.dp)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(68.dp)
                        .padding(horizontal = 10.dp),
                    horizontalArrangement = Arrangement.SpaceAround,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    items.forEach { item ->
                        val isSelected = when (item.route) {
                            Route.HOME -> currentRoute == Route.HOME ||
                                currentRoute == Route.DNS ||
                                currentRoute == Route.SPEEDTEST ||
                                currentRoute == Route.DOMAIN_RESOLVER
                            Route.VPN -> currentRoute == Route.VPN || currentRoute == Route.SPLIT_TUNNEL
                            Route.QUICK -> currentRoute == Route.QUICK ||
                                currentRoute == Route.CUSTOM ||
                                currentRoute == Route.TEST ||
                                currentRoute == Route.DISCOVER
                            Route.ABOUT -> currentRoute == Route.ABOUT
                            else -> currentRoute == item.route
                        }

                        CyberNavItem(
                            item = item,
                            isSelected = isSelected,
                            showLiveDot = item.route == Route.VPN && vpnConnected,
                            onClick = {
                                CyberHaptics.tick(haptic)
                                onNavigate(item.route)
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CyberNavItem(
    item: DockItem,
    isSelected: Boolean,
    showLiveDot: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val lang = LocalLang.current
    val pillWidth by animateDpAsState(
        targetValue = if (isSelected) 58.dp else 32.dp,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "pill_w",
    )
    val pillBg by animateColorAsState(
        targetValue = if (isSelected) AccentMuted else Color.Transparent,
        label = "pill_bg",
    )
    val iconTint by animateColorAsState(
        targetValue = if (isSelected) Accent else TextMutedC,
        label = "icon_tint",
    )
    val textColor by animateColorAsState(
        targetValue = if (isSelected) TextPrimaryC else TextMutedC,
        label = "text_tint",
    )

    Column(
        modifier = modifier
            .fillMaxHeight()
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick,
            ),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier = Modifier
                .width(pillWidth)
                .height(34.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(pillBg)
                .border(
                    width = if (isSelected) 1.dp else 0.dp,
                    color = if (isSelected) Accent.copy(alpha = 0.28f) else Color.Transparent,
                    shape = RoundedCornerShape(999.dp),
                ),
            contentAlignment = Alignment.Center,
        ) {
            Box(contentAlignment = Alignment.TopEnd) {
                Icon(
                    imageVector = item.icon,
                    contentDescription = item.title,
                    tint = iconTint,
                    modifier = Modifier.size(21.dp),
                )
                if (showLiveDot) {
                    Box(
                        Modifier
                            .offset(x = 3.dp, y = (-2).dp)
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(Accent)
                            .border(1.5.dp, SurfaceC, CircleShape),
                    )
                }
            }
        }

        Spacer(Modifier.height(3.dp))

        Text(
            text = item.title,
            color = textColor,
            fontSize = 11.sp,
            fontFamily = bodyFamily(lang),
            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
            maxLines = 1,
        )
    }
}

/** Backward compatibility alias for CyberDock. */
@Composable
fun CyberDock(
    currentRoute: Route,
    visible: Boolean,
    onNavigate: (Route) -> Unit,
    modifier: Modifier = Modifier,
) {
    CyberNavBar(
        currentRoute = currentRoute,
        visible = visible,
        onNavigate = onNavigate,
        modifier = modifier,
    )
}
