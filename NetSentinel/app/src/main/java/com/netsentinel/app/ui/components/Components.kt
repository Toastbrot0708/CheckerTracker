package com.netsentinel.app.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cast
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Phone
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.QuestionMark
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.SettingsInputComponent
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Speaker
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.TabletAndroid
import androidx.compose.material.icons.rounded.Tv
import androidx.compose.material.icons.rounded.VideogameAsset
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material.icons.rounded.ViewInAr
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.color
import com.netsentinel.app.ui.theme.scoreColor
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.Estimate
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.Severity
import kotlin.math.cos
import kotlin.math.sin

/** Card with subtle neon border glow. */
@Composable
fun NeonCard(
    modifier: Modifier = Modifier,
    accent: Color = NsColors.Cyan,
    onClick: (() -> Unit)? = null,
    contentPadding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = RoundedCornerShape(20.dp)
    Surface(
        modifier = modifier
            .clip(shape)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        shape = shape,
        color = NsColors.Surface,
        border = BorderStroke(1.dp, Brush.linearGradient(listOf(accent.copy(alpha = 0.55f), NsColors.Outline, accent.copy(alpha = 0.15f)))),
        tonalElevation = 0.dp,
    ) {
        Column(Modifier.padding(contentPadding), content = content)
    }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier, trailing: @Composable (() -> Unit)? = null) {
    Row(modifier.fillMaxWidth().padding(top = 8.dp, bottom = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(width = 4.dp, height = 18.dp).clip(RoundedCornerShape(2.dp)).background(Brush.verticalGradient(listOf(NsColors.Cyan, NsColors.Violet))))
        Spacer(Modifier.width(10.dp))
        Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        trailing?.invoke()
    }
}

@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier, filled: Boolean = false) {
    Box(
        modifier
            .clip(RoundedCornerShape(50))
            .background(if (filled) color else color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = if (filled) 1f else 0.55f), RoundedCornerShape(50))
            .padding(horizontal = 9.dp, vertical = 3.dp),
    ) {
        Text(text, color = if (filled) Color.Black else color, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

@Composable fun RiskBadge(risk: RiskLevel, modifier: Modifier = Modifier) = Pill(risk.label, risk.color(), modifier)
@Composable fun SeverityBadge(s: Severity, modifier: Modifier = Modifier) = Pill(s.label, s.color(), modifier)
@Composable fun StatusBadge(s: AffectedStatus, modifier: Modifier = Modifier) = Pill(s.label, s.color(), modifier)
@Composable fun PriorityBadge(p: Priority, modifier: Modifier = Modifier) = Pill("${p.name} · ${p.label}", p.color(), modifier)

@Composable
fun RiskDot(risk: RiskLevel, size: Dp = 10.dp) {
    Box(Modifier.size(size).clip(CircleShape).background(risk.color()))
}

fun deviceIcon(t: DeviceType): ImageVector = when (t) {
    DeviceType.ROUTER -> Icons.Rounded.Router
    DeviceType.FIREWALL -> Icons.Rounded.Security
    DeviceType.SWITCH -> Icons.Rounded.SettingsInputComponent
    DeviceType.ACCESS_POINT -> Icons.Rounded.Wifi
    DeviceType.SERVER -> Icons.Rounded.Dns
    DeviceType.NAS -> Icons.Rounded.Storage
    DeviceType.COMPUTER -> Icons.Rounded.Computer
    DeviceType.SMARTPHONE -> Icons.Rounded.Smartphone
    DeviceType.TABLET -> Icons.Rounded.TabletAndroid
    DeviceType.PRINTER -> Icons.Rounded.Print
    DeviceType.CAMERA -> Icons.Rounded.Videocam
    DeviceType.TV -> Icons.Rounded.Tv
    DeviceType.MEDIA_PLAYER -> Icons.Rounded.Cast
    DeviceType.SPEAKER -> Icons.Rounded.Speaker
    DeviceType.GAME_CONSOLE -> Icons.Rounded.VideogameAsset
    DeviceType.SMART_HOME_HUB -> Icons.Rounded.Hub
    DeviceType.IOT -> Icons.Rounded.Lightbulb
    DeviceType.VOIP -> Icons.Rounded.Phone
    DeviceType.VIRTUAL -> Icons.Rounded.ViewInAr
    DeviceType.THIS_DEVICE -> Icons.Rounded.PhoneAndroid
    DeviceType.UNKNOWN -> Icons.Rounded.QuestionMark
}

@Composable
fun DeviceAvatar(type: DeviceType, risk: RiskLevel, size: Dp = 44.dp, isNew: Boolean = false) {
    Box(contentAlignment = Alignment.Center) {
        Box(
            Modifier.size(size).clip(CircleShape)
                .background(Brush.radialGradient(listOf(risk.color().copy(alpha = 0.32f), risk.color().copy(alpha = 0.06f))))
                .border(2.dp, risk.color(), CircleShape),
            contentAlignment = Alignment.Center,
        ) { Icon(deviceIcon(type), null, tint = NsColors.OnSurface, modifier = Modifier.size(size * 0.5f)) }
        if (isNew) Box(Modifier.align(Alignment.TopEnd).size(12.dp).clip(CircleShape).background(NsColors.Cyan).border(2.dp, NsColors.Surface, CircleShape))
    }
}

/** Animated semicircular security score gauge. */
@Composable
fun ScoreGauge(score: Int?, label: String, modifier: Modifier = Modifier, size: Dp = 200.dp, coverage: Int? = null) {
    val anim = remember { Animatable(0f) }
    LaunchedEffect(score) { anim.animateTo((score ?: 0) / 100f, tween(1400, easing = FastOutSlowInEasing)) }
    val col = scoreColor(score)
    Box(modifier.size(width = size, height = size * 0.66f), contentAlignment = Alignment.BottomCenter) {
        Canvas(Modifier.size(width = size, height = size * 0.66f)) {
            val stroke = size.toPx() * 0.075f
            val d = this.size.width - stroke
            val topLeft = Offset(stroke / 2, stroke / 2)
            drawArc(NsColors.SurfaceHighest, 180f, 180f, false, topLeft, Size(d, d), style = Stroke(stroke, cap = StrokeCap.Round))
            drawArc(
                Brush.sweepGradient(listOf(NsColors.RiskCritical, NsColors.RiskHigh, NsColors.RiskMedium, NsColors.Green, NsColors.Cyan), center = Offset(this.size.width / 2, this.size.width / 2)),
                180f, 180f * anim.value, false, topLeft, Size(d, d), style = Stroke(stroke, cap = StrokeCap.Round),
            )
            // glow dot at the end of the arc
            val a = Math.toRadians(180.0 + 180.0 * anim.value)
            val r = d / 2
            val c = Offset(this.size.width / 2, stroke / 2 + r)
            val p = Offset((c.x + r * cos(a)).toFloat(), (c.y + r * sin(a)).toFloat())
            drawCircle(col.copy(alpha = 0.35f), stroke * 1.1f, p)
            drawCircle(Color.White, stroke * 0.32f, p)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(bottom = 2.dp)) {
            Text(if (score == null) "–" else "${(anim.value * 100).toInt()}", fontSize = (size.value * 0.24f).sp, fontWeight = FontWeight.Bold, color = col)
            Text(label, style = MaterialTheme.typography.labelMedium, color = NsColors.Muted)
            coverage?.let { Text("Prüfabdeckung $it %", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted.copy(alpha = 0.8f)) }
        }
    }
}

/** Donut chart for risk distribution. */
@Composable
fun DonutChart(slices: List<Pair<Color, Int>>, center: String, sub: String, modifier: Modifier = Modifier, size: Dp = 130.dp) {
    val total = slices.sumOf { it.second }.coerceAtLeast(1)
    val anim = remember { Animatable(0f) }
    LaunchedEffect(slices) { anim.snapTo(0f); anim.animateTo(1f, tween(1100, easing = FastOutSlowInEasing)) }
    Box(modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val stroke = this.size.width * 0.14f
            var start = -90f
            drawCircle(NsColors.SurfaceHighest, radius = (this.size.width - stroke) / 2, style = Stroke(stroke))
            for ((c, v) in slices) {
                if (v <= 0) continue
                val sweep = 360f * v / total * anim.value
                drawArc(c, start + 1f, (sweep - 2f).coerceAtLeast(0.5f), false, Offset(stroke / 2, stroke / 2), Size(this.size.width - stroke, this.size.height - stroke), style = Stroke(stroke, cap = StrokeCap.Butt))
                start += sweep
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(center, fontWeight = FontWeight.Bold, fontSize = 22.sp)
            Text(sub, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        }
    }
}

/** Simple animated line chart (e.g. score history). */
@Composable
fun LineChart(values: List<Int>, modifier: Modifier = Modifier, color: Color = NsColors.Cyan, maxValue: Int = 100) {
    val anim = remember { Animatable(0f) }
    LaunchedEffect(values) { anim.snapTo(0f); anim.animateTo(1f, tween(1200)) }
    Canvas(modifier) {
        if (values.isEmpty()) return@Canvas
        val w = size.width; val h = size.height
        for (i in 0..4) { val y = h * i / 4f; drawLine(NsColors.Outline.copy(alpha = 0.6f), Offset(0f, y), Offset(w, y), 1f) }
        val step = if (values.size > 1) w / (values.size - 1) else w
        val pts = values.mapIndexed { i, v -> Offset(if (values.size == 1) w / 2 else i * step, h - h * v.coerceIn(0, maxValue) / maxValue) }
        val count = (pts.size * anim.value).toInt().coerceAtLeast(1)
        val path = androidx.compose.ui.graphics.Path().apply { moveTo(pts[0].x, pts[0].y); for (i in 1 until count) lineTo(pts[i].x, pts[i].y) }
        val fill = androidx.compose.ui.graphics.Path().apply { addPath(path); lineTo(pts[count - 1].x, h); lineTo(pts[0].x, h); close() }
        drawPath(fill, Brush.verticalGradient(listOf(color.copy(alpha = 0.35f), Color.Transparent)))
        drawPath(path, color, style = Stroke(5f, cap = StrokeCap.Round))
        for (i in 0 until count) { drawCircle(NsColors.Background, 8f, pts[i]); drawCircle(scoreColor(values[i]), 6f, pts[i]) }
    }
}

/** Rotating radar sweep shown while a scan is running. */
@Composable
fun RadarSweep(modifier: Modifier = Modifier, color: Color = NsColors.Cyan, blips: Int = 0) {
    val t = rememberInfiniteTransition(label = "radar")
    val angle by t.animateFloat(0f, 360f, infiniteRepeatable(tween(2600, easing = LinearEasing)), label = "angle")
    val pulse by t.animateFloat(0.3f, 1f, infiniteRepeatable(tween(1300), RepeatMode.Reverse), label = "pulse")
    Canvas(modifier) {
        val r = size.minDimension / 2
        val c = Offset(size.width / 2, size.height / 2)
        for (i in 1..4) drawCircle(color.copy(alpha = 0.18f), r * i / 4, c, style = Stroke(1.5f))
        drawLine(color.copy(alpha = 0.15f), Offset(c.x - r, c.y), Offset(c.x + r, c.y), 1.5f)
        drawLine(color.copy(alpha = 0.15f), Offset(c.x, c.y - r), Offset(c.x, c.y + r), 1.5f)
        rotate(angle, c) {
            drawArc(Brush.sweepGradient(listOf(Color.Transparent, Color.Transparent, color.copy(alpha = 0.55f)), center = c), 270f, 90f, true, Offset(c.x - r, c.y - r), Size(r * 2, r * 2))
            drawLine(color, c, Offset(c.x, c.y - r), 3f)
        }
        val n = blips.coerceAtMost(24)
        for (i in 0 until n) {
            val a = Math.toRadians((i * 137.5) % 360)
            val rr = r * (0.25f + 0.7f * ((i * 0.618f) % 1f))
            drawCircle(NsColors.Green.copy(alpha = pulse), 5f, Offset((c.x + rr * cos(a)).toFloat(), (c.y + rr * sin(a)).toFloat()))
        }
        drawCircle(color, 6f, c)
    }
}

@Composable
fun KpiTile(icon: ImageVector, value: String, label: String, color: Color, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    NeonCard(modifier, accent = color, onClick = onClick, contentPadding = 14.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(34.dp).clip(RoundedCornerShape(10.dp)).background(color.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = color, modifier = Modifier.size(20.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column {
                Text(value, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text(label, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
fun InfoRow(label: String, value: String?, mono: Boolean = false, valueColor: Color = NsColors.OnSurface) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(label, color = NsColors.Muted, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(132.dp))
        Text(value ?: "–", style = MaterialTheme.typography.bodySmall.copy(fontFamily = if (mono) Mono else MaterialTheme.typography.bodySmall.fontFamily), color = valueColor, modifier = Modifier.weight(1f))
    }
}

@Composable
fun <T> EstimateRow(label: String, e: Estimate<T>?, render: (T) -> String = { it.toString() }) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = NsColors.Muted, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(132.dp))
        if (e == null) Text("nicht ermittelt", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
        else {
            Text(render(e.value), style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f, fill = false))
            Spacer(Modifier.width(6.dp))
            if (e.isEstimate) Pill("geschätzt · ${e.confidence} %", NsColors.Amber) else Pill(e.evidence.label, NsColors.Green)
        }
    }
}

@Composable
fun EmptyState(icon: ImageVector, title: String, text: String, modifier: Modifier = Modifier, action: @Composable (() -> Unit)? = null) {
    Column(modifier.fillMaxWidth().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(Modifier.size(72.dp).clip(CircleShape).background(NsColors.Cyan.copy(alpha = 0.1f)), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = NsColors.Cyan, modifier = Modifier.size(36.dp))
        }
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        Text(text, style = MaterialTheme.typography.bodyMedium, color = NsColors.Muted, textAlign = TextAlign.Center)
        action?.invoke()
    }
}

@Composable
fun StackedBar(parts: List<Pair<Color, Int>>, modifier: Modifier = Modifier, height: Dp = 12.dp) {
    val total = parts.sumOf { it.second }.coerceAtLeast(1)
    Row(modifier.fillMaxWidth().height(height).clip(RoundedCornerShape(50)).background(NsColors.SurfaceHighest)) {
        parts.filter { it.second > 0 }.forEach { (c, v) -> Box(Modifier.weight(v.toFloat() / total).height(height).background(c)) }
        val rest = 1f - parts.sumOf { it.second }.toFloat() / total
        if (rest > 0.001f) Spacer(Modifier.weight(rest))
    }
}
