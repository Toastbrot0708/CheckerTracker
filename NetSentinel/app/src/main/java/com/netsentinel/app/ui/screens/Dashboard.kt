package com.netsentinel.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.LocalFireDepartment
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Handyman
import androidx.compose.material.icons.rounded.WifiFind
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material.icons.rounded.TrendingDown
import androidx.compose.material.icons.rounded.TrendingUp
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.scan.ScanUiState
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.DonutChart
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.KpiTile
import com.netsentinel.app.ui.components.LineChart
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.PriorityBadge
import com.netsentinel.app.ui.components.RadarSweep
import com.netsentinel.app.ui.components.RiskDot
import com.netsentinel.app.ui.components.ScoreGauge
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.components.StackedBar
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.navigation.navigateTab
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.color
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.Severity
import com.netsentinel.core.report.ReportBuilder

@Composable
fun DashboardScreen(vm: MainViewModel, nav: NavHostController) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val state by vm.scanState.collectAsStateWithLifecycle()
    val cmp by vm.comparison.collectAsStateWithLifecycle()
    val history by vm.scoreHistory.collectAsStateWithLifecycle()
    val net by vm.network.collectAsStateWithLifecycle()
    val root by vm.rootState.collectAsStateWithLifecycle()
    val db by vm.dbState.collectAsStateWithLifecycle()

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // Running scan banner
        item {
            AnimatedVisibility(state is ScanUiState.Running, enter = fadeIn() + expandVertically()) {
                val run = state as? ScanUiState.Running
                NeonCard(accent = NsColors.Cyan, onClick = { nav.navigate(Routes.scan()) }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadarSweep(Modifier.size(64.dp), blips = run?.progress?.devicesFound ?: 0)
                        Spacer(Modifier.width(14.dp))
                        Column(Modifier.weight(1f)) {
                            Text("${run?.config?.mode?.label ?: "Scan"} läuft", fontWeight = FontWeight.Bold)
                            Text(run?.progress?.let { "${it.phase.label} · ${it.devicesFound} Geräte · ${it.openPorts} Ports" } ?: "Vorbereitung …", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
                            Spacer(Modifier.height(6.dp))
                            LinearProgressIndicator(progress = { (run?.progress?.percent ?: 0) / 100f }, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)))
                        }
                        IconButton(onClick = { vm.cancelScan() }) { Icon(Icons.Rounded.Close, "Abbrechen", tint = NsColors.Red) }
                    }
                }
            }
        }
        val s = scan
        if (s == null) {
            item {
                NeonCard {
                    EmptyState(Icons.Rounded.Radar, "Noch kein Scan vorhanden",
                        "Starten Sie einen Scan Ihres autorisierten Netzwerks ${net?.ipv4Subnet?.let { "($it)" } ?: ""}. Empfohlen: Standard Scan.") {
                        Button(onClick = { nav.navigate(Routes.scan()) }, enabled = state !is ScanUiState.Running) { Text("Ersten Scan starten") }
                    }
                }
            }
        } else {
            // Header: score + scan info
            item {
                NeonCard(accent = com.netsentinel.app.ui.theme.scoreColor(s.score?.value)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        ScoreGauge(s.score?.value, s.score?.label ?: "–", size = 170.dp, coverage = s.score?.coveragePercent)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Security Score", style = MaterialTheme.typography.labelLarge, color = NsColors.Muted)
                            Text(s.mode.label, fontWeight = FontWeight.SemiBold)
                            Text(ReportBuilder.date(s.startedAt), style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                            Pill(s.status.label, if (s.status.name == "COMPLETED") NsColors.Green else NsColors.Amber)
                            s.network.wifi?.ssid?.let { Text("WLAN: $it", style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            Text(s.scope.targets.joinToString(), style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, maxLines = 2)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Button(onClick = { nav.navigate(Routes.scan()) }, enabled = state !is ScanUiState.Running, modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = NsColors.Cyan)) {
                        Icon(Icons.Rounded.Radar, null, tint = Color.Black); Spacer(Modifier.width(8.dp)); Text("Neuen Scan starten", color = Color.Black, fontWeight = FontWeight.Bold)
                    }
                }
            }
            // KPIs
            item {
                val newDevices = s.devices.count { it.isNew }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp), maxItemsInEachRow = 2) {
                    val m = Modifier.weight(1f)
                    KpiTile(Icons.Rounded.Devices, "${s.stats.devices}", "Geräte erkannt", NsColors.Cyan, m) { nav.navigateTab(Routes.DEVICES) }
                    KpiTile(Icons.Rounded.SettingsEthernet, "${s.stats.openTcpPorts + s.stats.openUdpPorts}", "Offene Ports", NsColors.Violet, m) { nav.navigateTab(Routes.DEVICES) }
                    KpiTile(Icons.Rounded.BugReport, "${s.stats.vulnerabilities}", "Schwachstellen & Befunde", NsColors.RiskMedium, m) { nav.navigateTab(Routes.FINDINGS) }
                    KpiTile(Icons.Rounded.GppMaybe, "${s.stats.criticalCves}", "Kritische CVEs", NsColors.RiskCritical, m) { nav.navigateTab(Routes.FINDINGS) }
                    KpiTile(Icons.Rounded.LocalFireDepartment, "${s.stats.kevCount}", "Aktiv ausgenutzt (CISA KEV)", NsColors.RiskHigh, m) { nav.navigateTab(Routes.FINDINGS) }
                    KpiTile(Icons.Rounded.NewReleases, "$newDevices", "Neue Geräte", NsColors.Green, m) { nav.navigateTab(Routes.DEVICES) }
                }
            }
            // Risk distribution
            item {
                NeonCard(accent = NsColors.Violet) {
                    SectionTitle("Risikoverteilung der Geräte")
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        val slices = RiskLevel.entries.map { r -> r.color() to s.devices.count { it.risk == r } }
                        DonutChart(slices, "${s.devices.size}", "Geräte")
                        Spacer(Modifier.width(16.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.NONE, RiskLevel.UNKNOWN).forEach { r ->
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    RiskDot(r); Spacer(Modifier.width(8.dp))
                                    Text(r.label, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(150.dp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text("${s.devices.count { it.risk == r }}", fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    Text("Befunde nach Schweregrad", style = MaterialTheme.typography.labelLarge, color = NsColors.Muted)
                    Spacer(Modifier.height(6.dp))
                    val open = ReportBuilder.openFindings(s)
                    StackedBar(listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO).map { sev -> sev.color() to open.count { it.severity == sev } })
                    Spacer(Modifier.height(6.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO).forEach { sev -> Pill("${sev.label}: ${open.count { it.severity == sev }}", sev.color()) }
                    }
                }
            }
            // Changes since last scan
            cmp?.let { c ->
                item {
                    NeonCard(accent = NsColors.Green) {
                        SectionTitle("Veränderungen seit ${ReportBuilder.date(c.olderDate).substringBefore(' ')}")
                        c.scoreDelta?.let { d ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (d >= 0) Icons.Rounded.TrendingUp else Icons.Rounded.TrendingDown, null, tint = if (d >= 0) NsColors.Green else NsColors.Red)
                                Spacer(Modifier.width(6.dp))
                                Text("Score ${c.scoreBefore} → ${c.scoreAfter} (${if (d >= 0) "+$d" else "$d"})", fontWeight = FontWeight.SemiBold)
                            }
                        }
                        InfoRow("Neue Geräte", "${c.newDevices.size}${if (c.newDevices.isNotEmpty()) " · " + c.newDevices.take(3).joinToString() else ""}")
                        InfoRow("Nicht mehr gesehen", "${c.removedDevices.size}")
                        InfoRow("Neu geöffnete Ports", "${c.newOpenPorts.size}${if (c.newOpenPorts.isNotEmpty()) " · " + c.newOpenPorts.take(3).joinToString { "${it.ip}:${it.port}" } else ""}")
                        InfoRow("Neue CVEs", "${c.newCves.size}")
                        InfoRow("Behoben / nicht mehr festgestellt", "${c.resolvedFindings.size}", valueColor = NsColors.Green)
                    }
                }
            }
            // Top recommendations
            item {
                val actions = ReportBuilder.actions(s).take(5)
                NeonCard(accent = NsColors.RiskHigh) {
                    SectionTitle("Wichtigste Handlungsempfehlungen")
                    if (actions.isEmpty()) Text("Keine dringenden Maßnahmen – weiter regelmäßig prüfen.", color = NsColors.Muted)
                    actions.forEachIndexed { i, a ->
                        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.Top) {
                            Box(Modifier.size(26.dp).clip(RoundedCornerShape(8.dp)).background(a.maxSeverity.color().copy(alpha = 0.18f)), contentAlignment = Alignment.Center) {
                                Text("${i + 1}", fontWeight = FontWeight.Bold, color = a.maxSeverity.color())
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(a.title, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                Text(a.detail, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, maxLines = 3, overflow = TextOverflow.Ellipsis)
                                Spacer(Modifier.height(4.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    PriorityBadge(a.priority)
                                    if (a.kev) Pill("KEV", NsColors.RiskCritical)
                                }
                                Text("Betroffen: ${a.devices.take(3).joinToString()} · Aufwand: ${a.effort}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted, maxLines = 2)
                            }
                        }
                    }
                    if (actions.isNotEmpty()) Button(onClick = { nav.navigateTab(Routes.FINDINGS) }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.outlinedButtonColors()) { Text("Alle Befunde anzeigen") }
                }
            }
            // Score history
            if (history.size >= 2) item {
                NeonCard {
                    SectionTitle("Entwicklung des Security Score")
                    LineChart(history.map { it.second }, Modifier.fillMaxWidth().height(140.dp))
                    Row(Modifier.fillMaxWidth()) {
                        Text(ReportBuilder.date(history.first().first).substringBefore(' '), style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                        Spacer(Modifier.weight(1f))
                        Text(ReportBuilder.date(history.last().first).substringBefore(' '), style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                    }
                }
            }
        }
        // Quick access: passive environment survey and network tools
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                KpiTile(Icons.Rounded.WifiFind, "Umgebung", "WLAN, Bluetooth, Tracker & Kameras", NsColors.Cyan, Modifier.weight(1f)) { nav.navigate(Routes.ENVIRONMENT) }
                KpiTile(Icons.Rounded.Handyman, "Werkzeuge", "Ping, DNS, Whois, TLS, Mail, Speedtest …", NsColors.Violet, Modifier.weight(1f)) { nav.navigate(Routes.TOOLS) }
            }
        }
        // Network & system status
        item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Netzwerk & System")
                InfoRow("Verbindung", net?.let { "${it.transport}${it.interfaceName?.let { i -> " ($i)" } ?: ""}" })
                InfoRow("WLAN", net?.wifi?.ssid ?: if (net?.transport == "WLAN") "SSID verborgen (Standortberechtigung fehlt?)" else null)
                InfoRow("Eigene IPv4", net?.ipv4Address, mono = true)
                InfoRow("Subnetz", net?.ipv4Subnet, mono = true)
                InfoRow("Gateway", net?.gateways?.joinToString(), mono = true)
                InfoRow("DNS", net?.dnsServers?.joinToString(), mono = true)
                if (net?.vpnActive == true) InfoRow("Hinweis", "VPN aktiv – Scanergebnisse können verfälscht werden", valueColor = NsColors.Amber)
                InfoRow("Root", root.message, valueColor = if (root.granted) NsColors.Green else NsColors.Muted)
                InfoRow("CVE-Datenbank", db.stats?.let { "${it.cveCount} CVEs · ${it.kevCount} KEV · Stand ${it.seedGeneratedAt?.take(10) ?: "?"}" } ?: db.message)
            }
        }
        item { Spacer(Modifier.height(8.dp)) }
    }
}
