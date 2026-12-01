package com.netsentinel.app.ui.screens

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CenterFocusStrong
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.DeviceAvatar
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.RiskBadge
import com.netsentinel.app.ui.components.deviceIcon
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.color
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.EdgeKind
import com.netsentinel.core.model.NodeKind
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.report.ReportBuilder
import com.netsentinel.core.topology.TopologyLayout
import kotlin.math.abs
import kotlin.math.hypot

@Composable
fun TopologyScreen(vm: MainViewModel, nav: NavHostController) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val s = scan
    if (s == null || s.topology.nodes.isEmpty()) {
        EmptyState(Icons.Rounded.Hub, "Keine Topologie", "Nach dem ersten Scan wird hier die interaktive Netzwerkkarte angezeigt.") {
            Button(onClick = { nav.navigate(Routes.scan()) }) { Text("Scan starten") }
        }
        return
    }
    TopologyView(s, onOpenDevice = { nav.navigate(Routes.device(it)) })
}

private enum class TypeFilter(val label: String, val types: Set<DeviceType>?) {
    ALL("Alle Typen", null),
    INFRA("Infrastruktur", setOf(DeviceType.ROUTER, DeviceType.FIREWALL, DeviceType.SWITCH, DeviceType.ACCESS_POINT)),
    SERVERS("Server/NAS", setOf(DeviceType.SERVER, DeviceType.NAS, DeviceType.VIRTUAL)),
    CLIENTS("Clients", setOf(DeviceType.COMPUTER, DeviceType.SMARTPHONE, DeviceType.TABLET, DeviceType.THIS_DEVICE)),
    IOT("IoT/Media", setOf(DeviceType.IOT, DeviceType.CAMERA, DeviceType.TV, DeviceType.MEDIA_PLAYER, DeviceType.SPEAKER, DeviceType.SMART_HOME_HUB, DeviceType.GAME_CONSOLE, DeviceType.PRINTER, DeviceType.VOIP)),
    UNKNOWN("Unbekannt", setOf(DeviceType.UNKNOWN)),
}

@Composable
private fun TopologyView(scan: ScanResult, onOpenDevice: (String) -> Unit) {
    val byKey = remember(scan) { scan.devices.associateBy { it.key } }
    val initial = remember(scan) { TopologyLayout.layout(scan.topology, scan.devices) }
    val positions = remember(scan) { mutableStateMapOf<String, Offset>().apply { initial.forEach { (k, v) -> put(k, Offset(v.x, v.y)) } } }
    var scale by remember(scan) { mutableFloatStateOf(1f) }
    var offset by remember(scan) { mutableStateOf(Offset.Zero) }
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }
    var selected by remember { mutableStateOf<String?>(null) }
    var typeFilter by remember { mutableStateOf(TypeFilter.ALL) }
    var riskFilter by remember { mutableStateOf<RiskLevel?>(null) }
    var onlyVulnerable by remember { mutableStateOf(false) }
    var onlyNew by remember { mutableStateOf(false) }
    var showLegend by remember { mutableStateOf(false) }
    val dens = androidx.compose.ui.platform.LocalDensity.current.density
    val textMeasurer = rememberTextMeasurer()
    val pulse by rememberInfiniteTransition(label = "pulse").animateFloat(0f, 1f, infiniteRepeatable(tween(1600), RepeatMode.Restart), label = "p")
    val vulnerable = remember(scan) { scan.findings.mapNotNull { it.deviceKey }.toSet() }

    fun fit() {
        if (positions.isEmpty() || canvasSize.width == 0) return
        val minX = positions.values.minOf { it.x } - 80; val maxX = positions.values.maxOf { it.x } + 80
        val minY = positions.values.minOf { it.y } - 70; val maxY = positions.values.maxOf { it.y } + 90
        val sc = minOf(canvasSize.width / ((maxX - minX) * dens), canvasSize.height / ((maxY - minY) * dens)).coerceIn(0.15f, 1.6f)
        scale = sc
        offset = Offset(canvasSize.width / 2f - (minX + maxX) / 2f * sc * dens, canvasSize.height / 2f - (minY + maxY) / 2f * sc * dens)
    }

    fun visible(d: Device?): Boolean {
        if (d == null) return true
        if (typeFilter.types != null && d.type.value !in typeFilter.types!!) return false
        if (riskFilter != null && d.risk != riskFilter) return false
        if (onlyVulnerable && d.key !in vulnerable) return false
        if (onlyNew && !d.isNew) return false
        return true
    }

    val painters = DeviceType.entries.associateWith { rememberVectorPainter(deviceIcon(it)) }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            TypeFilter.entries.forEach { f -> FilterChip(typeFilter == f, { typeFilter = f }, label = { Text(f.label) }) }
        }
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            FilterChip(onlyVulnerable, { onlyVulnerable = !onlyVulnerable }, label = { Text("Mit Befunden") })
            FilterChip(onlyNew, { onlyNew = !onlyNew }, label = { Text("Neue Geräte") })
            listOf(RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.NONE, RiskLevel.UNKNOWN).forEach { r ->
                FilterChip(riskFilter == r, { riskFilter = if (riskFilter == r) null else r }, label = { Text(r.label) },
                    colors = FilterChipDefaults.filterChipColors(selectedContainerColor = r.color().copy(alpha = 0.25f)))
            }
        }
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            LegendLine(false, "nachgewiesen")
            LegendLine(true, "vermutet")
            Spacer(Modifier.weight(1f))
            listOf(RiskLevel.NONE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL, RiskLevel.UNKNOWN).forEach { r ->
                Box(Modifier.size(9.dp).clip(RoundedCornerShape(5.dp)).background(r.color()))
            }
        }
        Box(Modifier.fillMaxSize().padding(top = 2.dp)) {
            Canvas(
                Modifier.fillMaxSize().background(NsColors.Background)
                    .onSizeChanged { val first = canvasSize == IntSize.Zero; canvasSize = it; if (first) fit() }
                    .pointerInput(scan) {
                        awaitEachGesture {
                            val down = awaitFirstDown(requireUnconsumed = false)
                            val world = (down.position - offset) / (scale * dens)
                            val hit = positions.entries.filter { it.key.startsWith("dev:") || it.key.startsWith("ap:") }
                                .minByOrNull { hypot((it.value.x - world.x).toDouble(), (it.value.y - world.y).toDouble()) }
                                ?.takeIf { hypot((it.value.x - world.x).toDouble(), (it.value.y - world.y).toDouble()) < 34 / scale.coerceIn(0.3f, 1f) }?.key
                            var moved = 0f
                            var multi = false
                            while (true) {
                                val event = awaitPointerEvent()
                                val pressed = event.changes.count { it.pressed }
                                if (pressed == 0) break
                                if (pressed >= 2) multi = true
                                if (multi) {
                                    val zoom = event.calculateZoom()
                                    val pan = event.calculatePan()
                                    val centroid = event.calculateCentroid()
                                    val newScale = (scale * zoom).coerceIn(0.15f, 4f)
                                    offset = centroid - (centroid - offset) * (newScale / scale) + pan
                                    scale = newScale
                                } else {
                                    val ch = event.changes.first()
                                    val delta = ch.positionChange()
                                    moved += abs(delta.x) + abs(delta.y)
                                    if (moved > 6f) {
                                        if (hit != null) positions[hit] = positions[hit]!! + delta / (scale * dens) else offset += delta
                                    }
                                }
                                event.changes.forEach { it.consume() }
                            }
                            if (!multi && moved <= 6f) selected = hit?.takeIf { it.startsWith("dev:") }?.removePrefix("dev:")
                        }
                    },
            ) {
                translate(offset.x, offset.y) {
                    val sc = scale * dens
                    fun p(id: String) = positions[id]?.let { Offset(it.x * sc, it.y * sc) }
                    // subnet hulls
                    for (n in scan.topology.nodes.filter { it.kind == NodeKind.SUBNET }) {
                        val c = p(n.id) ?: continue
                        val members = scan.topology.nodes.filter { it.kind == NodeKind.DEVICE && it.subnet == n.subnet }.mapNotNull { p(it.id) }
                        val r = (members.maxOfOrNull { hypot((it.x - c.x).toDouble(), (it.y - c.y).toDouble()) }?.toFloat() ?: 60f) + 46 * sc
                        drawCircle(NsColors.Cyan.copy(alpha = 0.04f), r, c)
                        drawCircle(NsColors.Cyan.copy(alpha = 0.18f), r, c, style = Stroke(1.5f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 10f))))
                    }
                    // edges
                    for (e in scan.topology.edges) {
                        val a = p(e.from) ?: continue; val b = p(e.to) ?: continue
                        val dev = byKey[e.to.removePrefix("dev:")] ?: byKey[e.from.removePrefix("dev:")]
                        val alpha = if (visible(dev)) 1f else 0.12f
                        if (e.kind == EdgeKind.PROVEN) drawLine(Color(0xFF4F7FA6).copy(alpha = 0.85f * alpha), a, b, 2.4f * sc.coerceIn(0.5f, 1.5f))
                        else drawLine(Color(0xFF8899AA).copy(alpha = 0.7f * alpha), a, b, 1.8f * sc.coerceIn(0.5f, 1.5f), pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 9f)))
                    }
                    val labelStyle = TextStyle(color = NsColors.OnSurface, fontSize = (11 * scale.coerceIn(0.7f, 1.3f)).sp)
                    val ipStyle = TextStyle(color = NsColors.Muted, fontSize = (9.5f * scale.coerceIn(0.7f, 1.3f)).sp, fontFamily = Mono)
                    for (n in scan.topology.nodes) {
                        val c = p(n.id) ?: continue
                        when (n.kind) {
                            NodeKind.INTERNET -> {
                                drawOval(Color(0xFF11263B), Offset(c.x - 52 * sc, c.y - 26 * sc), Size(104 * sc, 52 * sc))
                                drawOval(NsColors.Cyan, Offset(c.x - 52 * sc, c.y - 26 * sc), Size(104 * sc, 52 * sc), style = Stroke(2f))
                                val t = textMeasurer.measure("Internet", labelStyle.copy(fontWeight = FontWeight.Bold))
                                drawText(t, topLeft = Offset(c.x - t.size.width / 2, c.y - t.size.height / 2))
                            }
                            NodeKind.SUBNET -> {
                                val t = textMeasurer.measure(n.label, labelStyle.copy(fontFamily = Mono, color = NsColors.Cyan))
                                val w = t.size.width + 24f; val h = t.size.height + 12f
                                drawRoundRect(Color(0xFF0F2235), Offset(c.x - w / 2, c.y - h / 2), Size(w, h), androidx.compose.ui.geometry.CornerRadius(h / 2))
                                drawRoundRect(NsColors.Cyan.copy(alpha = 0.7f), Offset(c.x - w / 2, c.y - h / 2), Size(w, h), androidx.compose.ui.geometry.CornerRadius(h / 2), style = Stroke(1.5f))
                                drawText(t, topLeft = Offset(c.x - t.size.width / 2, c.y - t.size.height / 2))
                            }
                            NodeKind.ACCESS_POINT_VIRTUAL -> {
                                val r = 20 * dens * scale.coerceIn(0.5f, 1.4f)
                                drawCircle(NsColors.Surface, r, c)
                                drawCircle(NsColors.Muted, r, c, style = Stroke(2f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 5f))))
                                translate(c.x - r * 0.55f, c.y - r * 0.55f) { with(painters[DeviceType.ACCESS_POINT]!!) { draw(Size(r * 1.1f, r * 1.1f), colorFilter = ColorFilter.tint(NsColors.Muted)) } }
                                if (scale > 0.5f) { val t = textMeasurer.measure(n.label, ipStyle); drawText(t, topLeft = Offset(c.x - t.size.width / 2, c.y + r + 4)) }
                            }
                            NodeKind.DEVICE -> {
                                val d = byKey[n.deviceKey] ?: continue
                                val vis = visible(d)
                                val alpha = if (vis) 1f else 0.15f
                                val r = 22 * dens * scale.coerceIn(0.5f, 1.4f)
                                val col = d.risk.color()
                                if (d.isNew && vis) drawCircle(NsColors.Cyan.copy(alpha = (1f - pulse) * 0.6f), r * (1.2f + pulse * 0.8f), c, style = Stroke(3f))
                                if (selected == d.key) drawCircle(NsColors.Cyan.copy(alpha = 0.35f), r * 1.45f, c)
                                drawCircle(NsColors.Surface.copy(alpha = alpha), r, c)
                                drawCircle(col.copy(alpha = 0.22f * alpha), r, c)
                                drawCircle(col.copy(alpha = alpha), r, c, style = Stroke(3f))
                                translate(c.x - r * 0.55f, c.y - r * 0.55f) { with(painters[d.type.value]!!) { draw(Size(r * 1.1f, r * 1.1f), alpha = alpha, colorFilter = ColorFilter.tint(NsColors.OnSurface)) } }
                                if (scale > 0.45f && vis) {
                                    val name = d.displayName.let { if (it.length > 22) it.take(21) + "…" else it }
                                    val t = textMeasurer.measure(name, labelStyle)
                                    drawText(t, topLeft = Offset(c.x - t.size.width / 2, c.y + r + 4))
                                    val ip = textMeasurer.measure(d.primaryAddress, ipStyle)
                                    drawText(ip, topLeft = Offset(c.x - ip.size.width / 2, c.y + r + 4 + t.size.height))
                                }
                            }
                        }
                    }
                }
            }
            // Controls
            Column(Modifier.align(Alignment.BottomEnd).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                SmallFloatingActionButton(onClick = { showLegend = !showLegend }, containerColor = NsColors.SurfaceHigh) { Icon(Icons.Rounded.Info, "Legende") }
                SmallFloatingActionButton(onClick = { positions.clear(); initial.forEach { (k, v) -> positions[k] = Offset(v.x, v.y) }; fit() }, containerColor = NsColors.SurfaceHigh) { Icon(Icons.Rounded.Refresh, "Layout zurücksetzen") }
                SmallFloatingActionButton(onClick = { fit() }, containerColor = NsColors.Cyan) { Icon(Icons.Rounded.CenterFocusStrong, "Einpassen", tint = Color.Black) }
            }
            if (showLegend) Column(
                Modifier.align(Alignment.BottomStart).padding(12.dp).clip(RoundedCornerShape(14.dp)).background(NsColors.Surface.copy(alpha = 0.92f)).padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text("Legende", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                LegendLine(false, "nachgewiesen (Routing, WLAN, lokale Antwort)")
                LegendLine(true, "vermutet (z. B. AP-Zuordnung, Mesh)")
                listOf(RiskLevel.NONE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL, RiskLevel.UNKNOWN).forEach { r ->
                    Row(verticalAlignment = Alignment.CenterVertically) { Box(Modifier.size(10.dp).clip(RoundedCornerShape(5.dp)).background(r.color())); Spacer(Modifier.width(6.dp)); Text(r.label, style = MaterialTheme.typography.labelSmall) }
                }
                Text("Physische Verkabelung ist nicht ermittelbar.", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
            }
        }
    }
    selected?.let { key ->
        val d = byKey[key]
        if (d != null) ModalBottomSheet(onDismissRequest = { selected = null }, containerColor = NsColors.Surface) {
            DeviceSheet(scan, d) { selected = null; onOpenDevice(d.key) }
        }
    }
}

@Composable
private fun LegendLine(dashed: Boolean, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Canvas(Modifier.width(28.dp).height(8.dp)) {
            drawLine(Color(0xFF7FA7C9), Offset(0f, size.height / 2), Offset(size.width, size.height / 2), 4f, pathEffect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(8f, 6f)) else null)
        }
        Spacer(Modifier.width(6.dp))
        Text(label, style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun DeviceSheet(scan: ScanResult, d: Device, onDetails: () -> Unit) {
    val findings = scan.findings.filter { it.deviceKey == d.key }.sortedBy { it.priority.ordinal }
    Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            DeviceAvatar(d.type.value, d.risk, 52.dp, d.isNew)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(d.displayName, style = MaterialTheme.typography.titleMedium)
                Text(d.primaryAddress, fontFamily = Mono, color = NsColors.Muted)
            }
            RiskBadge(d.risk)
        }
        InfoRow("Typ", "${d.type.value.label}${if (d.type.isEstimate) " (geschätzt, ${d.type.confidence} %)" else ""}")
        InfoRow("Hersteller", d.vendor)
        InfoRow("MAC", d.mac?.let { it + if (d.macRandomized) " (randomisiert)" else "" }, mono = true)
        InfoRow("Betriebssystem", d.os?.let { it.value + if (it.isEstimate) " (geschätzt)" else "" })
        InfoRow("Offene Dienste", d.openServices.joinToString { "${it.port}/${it.protocol.name.lowercase()} ${it.name ?: ""}" }.ifEmpty { "keine / nicht geprüft" })
        if (findings.isNotEmpty()) {
            Text("Befunde (${findings.size})", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
            findings.take(4).forEach { f -> Row(verticalAlignment = Alignment.CenterVertically) { Pill(f.severity.label, f.severity.color()); Spacer(Modifier.width(6.dp)); Text(f.title, style = MaterialTheme.typography.bodySmall, maxLines = 1) } }
        }
        Text("Letzter Scan: ${ReportBuilder.date(scan.startedAt)}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        Button(onClick = onDetails, modifier = Modifier.fillMaxWidth()) { Text("Gerätedetails öffnen") }
    }
}
