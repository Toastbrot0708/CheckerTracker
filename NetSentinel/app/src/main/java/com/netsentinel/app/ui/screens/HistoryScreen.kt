package com.netsentinel.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CompareArrows
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.LineChart
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.components.SeverityBadge
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.navigation.navigateTab
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.scoreColor
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.report.ReportBuilder
import com.netsentinel.core.scan.ScanComparison

@Composable
fun HistoryScreen(vm: MainViewModel, nav: NavHostController) {
    val list by vm.summaries.collectAsStateWithLifecycle()
    val history by vm.scoreHistory.collectAsStateWithLifecycle()
    val selected = remember { mutableStateListOf<Long>() }
    var confirmDelete by remember { mutableStateOf<Long?>(null) }
    if (list.isEmpty()) { EmptyState(Icons.Rounded.History, "Kein Verlauf", "Abgeschlossene Scans werden verschlüsselt lokal gespeichert."); return }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (history.size >= 2) item {
            NeonCard {
                SectionTitle("Security-Score-Entwicklung")
                LineChart(history.map { it.second }, Modifier.fillMaxWidth().height(150.dp))
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Zwei Scans für einen Vergleich auswählen", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, modifier = Modifier.weight(1f))
                Button(onClick = { nav.navigate(Routes.compare(selected[0], selected[1])) }, enabled = selected.size == 2) {
                    Icon(Icons.Rounded.CompareArrows, null); Spacer(Modifier.width(6.dp)); Text("Vergleichen")
                }
            }
        }
        items(list, key = { it.id }) { s ->
            NeonCard(accent = scoreColor(s.score), contentPadding = 12.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(s.id in selected, { c -> if (c) { if (selected.size >= 2) selected.removeAt(0); selected += s.id } else selected -= s.id })
                    Column(Modifier.weight(1f)) {
                        Text("${runCatching { ScanMode.valueOf(s.mode).label }.getOrDefault(s.mode)} · ${ReportBuilder.date(s.startedAt)}", fontWeight = FontWeight.SemiBold)
                        Text("${s.networkLabel ?: s.scope} · ${s.devices} Geräte · ${s.openPorts} Ports · ${s.findings} Befunde", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(top = 4.dp)) {
                            Pill("Score ${s.score ?: "–"}", scoreColor(s.score))
                            if (s.criticalCves > 0) Pill("${s.criticalCves} krit. CVEs", NsColors.RiskCritical)
                            if (s.kevCount > 0) Pill("${s.kevCount} KEV", NsColors.RiskHigh)
                            if (s.status != "COMPLETED") Pill(s.status, NsColors.Amber)
                        }
                    }
                    IconButton(onClick = { vm.showScan(s.id); nav.navigateTab(Routes.DASHBOARD) }) { Icon(Icons.Rounded.Visibility, "Anzeigen", tint = NsColors.Cyan) }
                    IconButton(onClick = { confirmDelete = s.id }) { Icon(Icons.Rounded.Delete, "Löschen", tint = NsColors.Red) }
                }
            }
        }
    }
    confirmDelete?.let { id ->
        AlertDialog(onDismissRequest = { confirmDelete = null }, title = { Text("Scan löschen?") }, text = { Text("Der Scan und sein Bericht werden dauerhaft entfernt.") },
            confirmButton = { TextButton(onClick = { vm.deleteScan(id); selected -= id; confirmDelete = null }) { Text("Löschen", color = NsColors.Red) } },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("Abbrechen") } })
    }
}

@Composable
fun CompareScreen(vm: MainViewModel, nav: NavHostController, a: Long, b: Long) {
    var cmp by remember { mutableStateOf<ScanComparison?>(null) }
    LaunchedEffect(a, b) { cmp = vm.compare(a, b) }
    val c = cmp ?: run { Text("Vergleich wird berechnet …", Modifier.padding(16.dp)); return }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard {
                Text("${ReportBuilder.date(c.olderDate)}  →  ${ReportBuilder.date(c.newerDate)}", fontWeight = FontWeight.SemiBold)
                InfoRow("Security Score", "${c.scoreBefore ?: "–"} → ${c.scoreAfter ?: "–"} (${c.scoreDelta?.let { if (it >= 0) "+$it" else "$it" } ?: "–"})",
                    valueColor = if ((c.scoreDelta ?: 0) >= 0) NsColors.Green else NsColors.Red)
                if (c.isEmpty) Text("Keine Veränderungen festgestellt.", color = NsColors.Muted)
            }
        }
        section("Neue Geräte (${c.newDevices.size})", c.newDevices)
        section("Nicht mehr gesehene Geräte (${c.removedDevices.size})", c.removedDevices)
        section("Neu geöffnete Ports (${c.newOpenPorts.size})", c.newOpenPorts.map { "${it.deviceLabel} (${it.ip}) – ${it.port}/${it.protocol.lowercase()} ${it.service ?: ""}" })
        section("Geschlossene Ports (${c.closedPorts.size})", c.closedPorts.map { "${it.deviceLabel} (${it.ip}) – ${it.port}/${it.protocol.lowercase()} ${it.service ?: ""}" })
        section("Neue CVEs (${c.newCves.size})", c.newCves)
        section("Behobene CVEs (${c.resolvedCves.size})", c.resolvedCves)
        item { SectionTitle("Neue Befunde (${c.newFindings.size})") }
        items(c.newFindings.take(100)) { f -> FlowRow(verticalArrangement = Arrangement.spacedBy(4.dp)) { SeverityBadge(f.severity); Spacer(Modifier.width(6.dp)); Text(f.title, style = MaterialTheme.typography.bodySmall) } }
        item { SectionTitle("Behoben / nicht mehr festgestellt (${c.resolvedFindings.size})") }
        items(c.resolvedFindings.take(100)) { f -> FlowRow { Pill("behoben", NsColors.Green); Spacer(Modifier.width(6.dp)); Text(f.title, style = MaterialTheme.typography.bodySmall) } }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.section(title: String, lines: List<String>) {
    item {
        NeonCard(accent = NsColors.Outline, contentPadding = 12.dp) {
            Text(title, fontWeight = FontWeight.SemiBold)
            if (lines.isEmpty()) Text("–", color = NsColors.Muted)
            lines.take(60).forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
        }
    }
}
