package com.ahoura.asha_scanner_ip.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.core.map.WorldMap
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min

data class MapNode(val x: Float, val y: Float, val label: String, val code: String = "")

private data class MapView(val scale: Float, val offset: Offset)

/**
 * CyberWorldMap renders a vector world map with glowing animated routing paths
 * between the user's origin, Cloudflare Edge, and exit endpoint.
 */
@Composable
fun CyberWorldMap(
    originCode: String = "IR",
    exitCode: String = "DE",
    originLabel: String = "IR",
    exitLabel: String = "DE",
    edgeColo: String? = null,
    interactive: Boolean = true,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var countries by remember { mutableStateOf<List<WorldMap.Country>>(emptyList()) }

    LaunchedEffect(Unit) {
        countries = WorldMap.countries(context)
    }

    val originAnchor = remember(countries, originCode) {
        WorldMap.anchorOf(countries, originCode) ?: WorldMap.gridOf(51.4f, 35.7f) // Default Tehran
    }

    val exitAnchor = remember(countries, exitCode) {
        WorldMap.anchorOf(countries, exitCode) ?: WorldMap.gridOf(8.68f, 50.11f) // Default Frankfurt
    }

    val originNode = remember(originAnchor, originLabel, originCode) {
        MapNode(originAnchor.first, originAnchor.second, originLabel, originCode)
    }

    val exitNode = remember(exitAnchor, exitLabel, exitCode) {
        MapNode(exitAnchor.first, exitAnchor.second, exitLabel, exitCode)
    }

    val land = remember(countries) {
        Path().apply { countries.forEach { c -> c.rings.forEach { appendRing(it) } } }
    }

    val originCountryPath = remember(countries, originNode) { pathAround(countries, originNode) }
    val exitCountryPath = remember(countries, exitNode) { pathAround(countries, exitNode) }

    val infiniteTransition = rememberInfiniteTransition(label = "map-pulse")
    val pulse by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(2400, easing = LinearEasing), RepeatMode.Restart),
        label = "travel"
    )

    val breathe by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1800, easing = LinearEasing), RepeatMode.Reverse),
        label = "halo"
    )

    var canvasSize by remember { mutableStateOf(Size.Zero) }
    var view by remember { mutableStateOf<MapView?>(null) }
    var userOffset by remember { mutableStateOf(Offset.Zero) }
    var userZoom by remember { mutableStateOf(1f) }

    LaunchedEffect(canvasSize, originNode, exitNode) {
        if (canvasSize.width > 0f && canvasSize.height > 0f) {
            view = framing(canvasSize, listOf(originNode, exitNode))
            userOffset = Offset.Zero
            userZoom = 1f
        }
    }

    val currentView = view
    val density = LocalDensity.current

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(SurfaceC)
            .border(0.5.dp, BorderC, RoundedCornerShape(12.dp))
            .onSizeChanged {
                canvasSize = Size(it.width.toFloat(), it.height.toFloat())
            }
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .then(
                    if (interactive && currentView != null) {
                        Modifier.pointerInput(currentView) {
                            detectTransformGestures { _, pan, zoom, _ ->
                                userZoom = (userZoom * zoom).coerceIn(0.6f, 4.0f)
                                userOffset += pan
                            }
                        }
                    } else Modifier
                )
        ) {
            if (currentView == null) return@Canvas

            val effScale = currentView.scale * userZoom
            val effOffset = currentView.offset + userOffset

            fun px(v: Float) = with(density) { (v / effScale.coerceAtLeast(0.0001f) * 0.04f).toDp().toPx() }

            withTransform({
                translate(effOffset.x, effOffset.y)
                scale(effScale, effScale, Offset.Zero)
            }) {
                // 1. Subtle Cyber Graticule grid
                drawGraticule(Color(0xFF132230), 1f / effScale)

                // 2. Continents
                drawPath(land, Color(0xFF121B24))
                drawPath(land, Color(0xFF1F2F3F), style = Stroke(0.8f / effScale))

                // 3. Highlighted Countries
                originCountryPath?.let {
                    drawPath(it, Accent.copy(alpha = 0.18f))
                    drawPath(it, Accent.copy(alpha = 0.5f), style = Stroke(1.5f / effScale))
                }
                exitCountryPath?.let {
                    drawPath(it, BlueC.copy(alpha = 0.20f))
                    drawPath(it, BlueC.copy(alpha = 0.6f), style = Stroke(1.5f / effScale))
                }

                // 4. Halos around origin & exit
                drawHalo(originNode, Accent, breathe, 18f / effScale)
                drawHalo(exitNode, BlueC, breathe, 18f / effScale)

                // 5. Route line
                drawRoute(
                    origin = originNode,
                    exit = exitNode,
                    pulse = pulse,
                    accent = Accent,
                    strokeScale = 1f / effScale
                )

                // 6. Node pins
                drawCircle(Accent, 4.5f / effScale, Offset(originNode.x, originNode.y))
                drawCircle(Color.Black, 2f / effScale, Offset(originNode.x, originNode.y))

                drawCircle(BlueC, 4.5f / effScale, Offset(exitNode.x, exitNode.y))
                drawCircle(Color.Black, 2f / effScale, Offset(exitNode.x, exitNode.y))
            }
        }

        // Overlay status badges
        Box(
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(8.dp)
                .background(SurfaceC.copy(alpha = 0.85f), RoundedCornerShape(6.dp))
                .border(0.5.dp, BorderC, RoundedCornerShape(6.dp))
                .padding(horizontal = 8.dp, vertical = 4.dp)
        ) {
            Text(
                text = "$originLabel  ➔  ${edgeColo?.let { "[$it]  ➔  " } ?: ""}$exitLabel",
                color = Accent,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

private fun DrawScope.drawGraticule(color: Color, strokeWidth: Float) {
    val w = WorldMap.WIDTH
    val h = WorldMap.HEIGHT
    var lon = -180f
    while (lon <= 180f) {
        val x = (lon + 180f) / 360f * w
        drawLine(color, Offset(x, 0f), Offset(x, h), strokeWidth = strokeWidth)
        lon += 45f
    }
    var lat = -90f
    while (lat <= 90f) {
        val y = (90f - lat) / 180f * h
        drawLine(color, Offset(0f, y), Offset(w, y), strokeWidth = strokeWidth)
        lat += 45f
    }
}

private fun DrawScope.drawRoute(
    origin: MapNode,
    exit: MapNode,
    pulse: Float,
    accent: Color,
    strokeScale: Float
) {
    val dx = exit.x - origin.x
    val dy = exit.y - origin.y
    val len = hypot(dx, dy)
    if (len < 1f) return

    val bow = len * 0.25f
    val control = Offset(
        (origin.x + exit.x) / 2f - dy / len * bow,
        (origin.y + exit.y) / 2f + dx / len * bow
    )

    val fullPath = Path().apply {
        moveTo(origin.x, origin.y)
        quadraticTo(control.x, control.y, exit.x, exit.y)
    }

    val measure = PathMeasure().apply { setPath(fullPath, false) }
    val pathLength = measure.length

    // Multi-layer cyber neon glow
    drawPath(fullPath, accent.copy(alpha = 0.12f), style = Stroke(strokeScale * 8f))
    drawPath(fullPath, accent.copy(alpha = 0.40f), style = Stroke(strokeScale * 3.5f))
    drawPath(fullPath, accent.copy(alpha = 0.90f), style = Stroke(strokeScale * 1.5f))

    // Pulse dot moving from origin to exit
    if (pulse > 0f && pathLength > 0f) {
        val at = measure.getPosition(pathLength * pulse)
        drawCircle(accent.copy(alpha = 0.35f), strokeScale * 7f, at)
        drawCircle(Color.White, strokeScale * 2.5f, at)
    }
}

private fun DrawScope.drawHalo(node: MapNode, color: Color, breathe: Float, baseRadius: Float) {
    val at = Offset(node.x, node.y)
    drawCircle(color.copy(alpha = 0.12f + 0.08f * breathe), baseRadius * (1f + 0.3f * breathe), at)
    drawCircle(color.copy(alpha = 0.30f), baseRadius * 0.6f, at)
}

private fun Path.appendRing(ring: FloatArray) {
    if (ring.size < 6) return
    moveTo(ring[0], ring[1])
    var i = 2
    while (i < ring.size) {
        lineTo(ring[i], ring[i + 1])
        i += 2
    }
    close()
}

private fun pathAround(countries: List<WorldMap.Country>, p: MapNode): Path? {
    val c = countries.firstOrNull { abs(it.anchorX - p.x) < 1f && abs(it.anchorY - p.y) < 1f }
        ?: countries.firstOrNull { it.code.equals(p.code, ignoreCase = true) }
        ?: return null
    return Path().apply { c.rings.forEach { appendRing(it) } }
}

private fun wholeWorldScale(size: Size): Float =
    if (size.width <= 0f || size.height <= 0f) 1f
    else min(size.width / WorldMap.WIDTH, size.height / WorldMap.HEIGHT)

private fun clampOffset(offset: Offset, scale: Float, size: Size): Offset {
    if (size.width <= 0f || size.height <= 0f) return offset
    val mw = WorldMap.WIDTH * scale
    val mh = WorldMap.HEIGHT * scale
    val x = if (mw <= size.width) (size.width - mw) / 2f
    else offset.x.coerceIn(size.width - mw, 0f)
    val y = if (mh <= size.height) (size.height - mh) / 2f
    else offset.y.coerceIn(size.height - mh, 0f)
    return Offset(x, y)
}

private fun framing(size: Size, focus: List<MapNode>): MapView {
    val w = WorldMap.WIDTH
    val h = WorldMap.HEIGHT
    val whole = wholeWorldScale(size)

    if (focus.isEmpty()) {
        return MapView(whole, Offset((size.width - w * whole) / 2f, (size.height - h * whole) / 2f))
    }

    val cx = focus.map { it.x }.average().toFloat()
    val cy = focus.map { it.y }.average().toFloat()

    val scale = if (focus.size < 2) {
        whole * 2.5f
    } else {
        val spanX = (focus.maxOf { it.x } - focus.minOf { it.x }) * 1.8f + w * 0.08f
        val spanY = (focus.maxOf { it.y } - focus.minOf { it.y }) * 2.2f + h * 0.08f
        min(size.width / max(spanX, 1f), size.height / max(spanY, 1f))
            .coerceIn(whole * 1.0f, whole * 4.5f)
    }
    val centred = Offset(size.width / 2f - cx * scale, size.height / 2f - cy * scale)
    return MapView(scale, clampOffset(centred, scale, size))
}
