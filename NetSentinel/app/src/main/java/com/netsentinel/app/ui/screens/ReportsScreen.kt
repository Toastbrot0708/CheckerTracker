package com.netsentinel.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.report.ExportFormat
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.report.ReportBuilder
import kotlinx.coroutines.launch

@Composable
fun ReportsScreen(vm: MainViewModel, nav: NavHostController) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val settings by vm.settings.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    val s = scan
    if (s == null) {
        EmptyState(Icons.Rounded.Description, "Noch kein Bericht", "Nach jedem vollständigen Scan wird automatisch ein Security Audit Report und ein Claude Remediation Brief erstellt.") {
            Button(onClick = { nav.navigate(Routes.scan()) }) { Text("Scan starten") }
        }
        return
    }
    var anonymize by remember { mutableStateOf(settings.anonymizeExports) }
    var pending by remember { mutableStateOf<ExportFormat?>(null) }
    var preview by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val f = pending
        if (uri != null && f != null) vm.exportTo(uri, s, f, anonymize)
        pending = null
    }
    fun save(f: ExportFormat) { pending = f; saver.launch(vm.fileName(s, f)) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard {
                Text("Security Audit Report", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("${s.mode.label} · ${ReportBuilder.date(s.startedAt)} · ${s.status.label}", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
                    Pill("Score ${s.score?.value ?: "–"}", NsColors.Cyan); Pill("${s.stats.devices} Geräte", NsColors.Violet); Pill("${s.stats.findings} Befunde", NsColors.RiskMedium)
                    Pill("${s.stats.criticalCves} krit. CVEs", NsColors.RiskCritical); Pill("${s.stats.kevCount} KEV", NsColors.RiskHigh)
                }
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Sensible Daten anonymisieren", fontWeight = FontWeight.SemiBold)
                        Text("IP-/MAC-Adressen, Hostnamen und SSIDs werden vor dem Export durch Pseudonyme ersetzt.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                    Switch(anonymize, { anonymize = it })
                }
                if (s.id != vm.summaries.value.firstOrNull()?.id) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(onClick = { vm.showLatest() }) { Text("Neuesten Scan anzeigen") }
                }
            }
        }
        // Claude Remediation Brief
        item {
            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(Brush.linearGradient(listOf(Color(0xFF2A1A4A), Color(0xFF0E2A3A)))).padding(18.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.AutoAwesome, null, tint = NsColors.Violet, modifier = Modifier.size(28.dp))
                        Spacer(Modifier.width(10.dp))
                        Text("Claude Remediation Brief", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    }
                    Text("Vollständiger technischer Maßnahmenbericht mit vorangestelltem KI-Prompt. Direkt in eine neue Claude-Unterhaltung einfügen oder als Datei hochladen – Claude erstellt daraus einen priorisierten, gerätespezifischen Härtungsplan.",
                        style = MaterialTheme.typography.bodySmall, color = NsColors.OnSurface.copy(alpha = 0.85f))
                    Button(onClick = { save(ExportFormat.CLAUDE_BRIEF) }, enabled = !busy, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = NsColors.Violet)) {
                        Icon(Icons.Rounded.Download, null, tint = Color.Black); Spacer(Modifier.width(8.dp)); Text("Claude Remediation Brief exportieren", color = Color.Black, fontWeight = FontWeight.Bold)
                    }
                    Button(onClick = { vm.copyBrief(s, anonymize) }, enabled = !busy, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = NsColors.Cyan)) {
                        Icon(Icons.Rounded.ContentCopy, null, tint = Color.Black); Spacer(Modifier.width(8.dp)); Text("In Zwischenablage kopieren", color = Color.Black, fontWeight = FontWeight.Bold)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { vm.share(s, ExportFormat.CLAUDE_BRIEF, anonymize) }, modifier = Modifier.weight(1f)) { Icon(Icons.Rounded.Share, null); Spacer(Modifier.width(6.dp)); Text("Teilen") }
                        OutlinedButton(onClick = { scope.launch { preview = vm.briefPreview(s, anonymize) } }, modifier = Modifier.weight(1f)) { Icon(Icons.Rounded.Visibility, null); Spacer(Modifier.width(6.dp)); Text("Vorschau") }
                    }
                    if (anonymize) Pill("Anonymisiert", NsColors.Green)
                }
            }
        }
        preview?.let { text ->
            item {
                NeonCard(accent = NsColors.Violet) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Vorschau (${text.length} Zeichen)", fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                        IconButton(onClick = { preview = null }) { Icon(Icons.Rounded.Visibility, "Schließen") }
                    }
                    SelectionContainer {
                        Text(text.take(20_000) + if (text.length > 20_000) "\n…" else "", fontFamily = Mono, fontSize = 11.sp, modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()))
                    }
                }
            }
        }
        item { SectionTitle("Berichtsformate") }
        items(ExportFormat.entries.filter { it != ExportFormat.CLAUDE_BRIEF }) { f ->
            NeonCard(accent = NsColors.Outline, contentPadding = 12.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(f.label, fontWeight = FontWeight.SemiBold)
                        Text(describe(f), style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                    if (busy && pending == f) CircularProgressIndicator(Modifier.size(24.dp)) else {
                        IconButton(onClick = { save(f) }) { Icon(Icons.Rounded.Download, "Speichern", tint = NsColors.Cyan) }
                        IconButton(onClick = { vm.share(s, f, anonymize) }) { Icon(Icons.Rounded.Share, "Teilen", tint = NsColors.Cyan) }
                    }
                }
            }
        }
        item {
            Text("Exporte werden über den Android-Speicherdialog bzw. das Teilen-Menü übergeben; NetSentinel lädt keine Daten hoch. Jeder Export wird im Protokoll vermerkt.",
                style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        }
    }
}

private fun describe(f: ExportFormat) = when (f) {
    ExportFormat.PDF -> "Professioneller Bericht mit Topologie-Grafik, Tabellen und Befunden"
    ExportFormat.HTML -> "Eigenständige Webseite mit SVG-Topologie (offline lesbar, druckbar)"
    ExportFormat.MARKDOWN -> "Strukturierter Text für Wikis, Git oder Tickets"
    ExportFormat.JSON -> "Vollständige maschinenlesbare Rohdaten des Scans"
    ExportFormat.CSV_FINDINGS -> "Befunde/CVEs als Tabelle (Excel, LibreOffice)"
    ExportFormat.CSV_DEVICES -> "Geräte, Ports und Dienste als Tabelle"
    ExportFormat.TXT -> "Schlichter Textbericht"
    ExportFormat.CLAUDE_BRIEF -> "Claude Remediation Brief"
}
