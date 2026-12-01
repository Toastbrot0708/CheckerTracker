package com.netsentinel.app.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.PriorityBadge
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.components.SeverityBadge
import com.netsentinel.app.ui.components.StatusBadge
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.color
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.Tri
import com.netsentinel.core.report.ReportBuilder

private enum class FindingFilter(val label: String) { ALL("Alle"), CVE("CVEs"), CONFIG("Konfiguration"), KEV("CISA KEV"), EXPLOIT("Exploit dokumentiert"), CONFIRMED("Bestätigt"), OPEN_ONLY("Nur offene") }

@Composable
fun FindingsScreen(vm: MainViewModel, nav: NavHostController) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val s = scan
    if (s == null) { EmptyState(Icons.Rounded.BugReport, "Keine Befunde", "Nach einem Scan werden hier Schwachstellen und Fehlkonfigurationen angezeigt."); return }
    var filter by rememberSaveable { mutableStateOf(FindingFilter.OPEN_ONLY) }
    var severity by rememberSaveable { mutableStateOf<Severity?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    val list = s.findings.filter { f ->
        when (filter) {
            FindingFilter.ALL -> true
            FindingFilter.CVE -> f.category == FindingCategory.CVE
            FindingFilter.CONFIG -> f.category != FindingCategory.CVE
            FindingFilter.KEV -> f.kev != null
            FindingFilter.EXPLOIT -> f.exploit?.publicExploitDocumented == true
            FindingFilter.CONFIRMED -> f.status == AffectedStatus.CONFIRMED
            FindingFilter.OPEN_ONLY -> f.userState == FindingUserState.OPEN
        } && (severity == null || f.severity == severity) &&
            (query.isBlank() || listOfNotNull(f.title, f.cveId, f.ip, f.detectedProduct, f.service).any { it.contains(query, true) })
    }.sortedWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.kev != null }.thenByDescending { it.severity.rank }.thenByDescending { it.cvssScore ?: 0.0 })

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), leadingIcon = { Icon(Icons.Rounded.Search, null) }, placeholder = { Text("CVE, Gerät, Produkt …") }, singleLine = true)
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FindingFilter.entries.forEach { f -> FilterChip(filter == f, { filter = f }, label = { Text(f.label) }) }
            }
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Severity.entries.reversed().forEach { sv -> FilterChip(severity == sv, { severity = if (severity == sv) null else sv }, label = { Text("${sv.label} (${s.findings.count { it.severity == sv }})") }) }
            }
            Text("${list.size} Befunde", style = MaterialTheme.typography.labelMedium, color = NsColors.Muted, modifier = Modifier.padding(top = 4.dp))
        }
        if (list.isEmpty()) item { Text("Keine Befunde für diesen Filter.", color = NsColors.Muted) }
        items(list, key = { it.id }) { f -> FindingCard(s, f) { nav.navigate(Routes.finding(f.id)) } }
    }
}

@Composable
private fun FindingCard(scan: com.netsentinel.core.model.ScanResult, f: Finding, onClick: () -> Unit) {
    NeonCard(accent = f.severity.color(), onClick = onClick, contentPadding = 12.dp) {
        Row(verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f)) {
                Text(f.title, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(ReportBuilder.deviceLabel(scan, f.deviceKey) + (f.port?.let { " · Port $it" } ?: ""), style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, maxLines = 1)
            }
            f.cvssScore?.let { Text(String.format(java.util.Locale.GERMANY, "%.1f", it), fontWeight = FontWeight.Bold, color = f.severity.color(), style = MaterialTheme.typography.titleLarge) }
        }
        Spacer(Modifier.height(6.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SeverityBadge(f.severity); StatusBadge(f.status); PriorityBadge(f.priority)
            if (f.kev != null) Pill("CISA KEV", NsColors.RiskCritical, filled = true)
            if (f.exploit?.publicExploitDocumented == true) Pill("Exploit dokumentiert", NsColors.RiskHigh)
            f.epss?.let { if (it >= 0.01) Pill("EPSS ${ReportBuilder.pct(it)}", NsColors.Amber) }
            if (f.userState != FindingUserState.OPEN) Pill(f.userState.label, NsColors.Green)
        }
    }
}

@Composable
fun FindingDetailScreen(vm: MainViewModel, nav: NavHostController, id: String) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val enrichment by vm.enrichment.collectAsStateWithLifecycle()
    val enriching by vm.enriching.collectAsStateWithLifecycle()
    val s = scan ?: return
    val f = s.findings.firstOrNull { it.id == id } ?: run { EmptyState(Icons.Rounded.BugReport, "Befund nicht gefunden", ""); return }
    val ctx = LocalContext.current
    fun open(url: String) = runCatching { if (url.startsWith("https://") || url.startsWith("http://")) ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = f.severity.color()) {
                Text(f.title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    SeverityBadge(f.severity); StatusBadge(f.status); PriorityBadge(f.priority)
                    if (f.kev != null) Pill("CISA KEV – aktiv ausgenutzt", NsColors.RiskCritical, filled = true)
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Gerät", ReportBuilder.deviceLabel(s, f.deviceKey))
                InfoRow("Dienst / Port", listOfNotNull(f.service, f.port?.let { "$it/${f.protocol?.name?.lowercase()}" }).joinToString(" · ").ifEmpty { null })
                InfoRow("Kategorie", f.category.label)
                InfoRow("Software", listOfNotNull(f.detectedProduct, f.detectedVersion).joinToString(" ").ifEmpty { null })
                f.cveId?.let { InfoRow("CVE-ID", it, mono = true) }
                f.cvssScore?.let { InfoRow("CVSS ${f.cvssVersion ?: ""}", "$it · ${f.cvssVector ?: ""}", mono = true) }
                f.epss?.let { InfoRow("EPSS", "${ReportBuilder.pct(it)} (Perzentil ${ReportBuilder.pct(f.epssPercentile)})") }
                f.published?.let { InfoRow("Veröffentlicht", it) }
                if (f.cwe.isNotEmpty()) InfoRow("CWE", f.cwe.joinToString())
                if (f.affectedRanges.isNotEmpty()) InfoRow("Betroffene Versionen", f.affectedRanges.joinToString("\n"))
                f.fixedVersion?.let { InfoRow("Behoben ab", it, valueColor = NsColors.Green) }
                InfoRow("Priorität", "${f.priority.label} – ${f.priority.timeframe}")
                InfoRow("Score-Abzug", "${f.scoreImpact} %")
            }
        }
        item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Beschreibung")
                Text(f.description, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text("Einstufung: ${f.status.label}", fontWeight = FontWeight.SemiBold)
                Text(f.statusReason, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                if (f.evidence.isNotEmpty()) {
                    Text("Nachweise", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
                    f.evidence.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, fontFamily = Mono) }
                }
            }
        }
        f.kev?.let { k ->
            item {
                NeonCard(accent = NsColors.RiskCritical) {
                    Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.Rounded.Warning, null, tint = NsColors.RiskCritical); Spacer(Modifier.width(8.dp)); Text("CISA Known Exploited Vulnerability", fontWeight = FontWeight.Bold) }
                    InfoRow("Aufgenommen", k.dateAdded); InfoRow("Bezeichnung", k.name); InfoRow("Erforderliche Maßnahme", k.requiredAction)
                    k.dueDate?.let { InfoRow("Frist (US-Behörden)", it) }
                    InfoRow("Ransomware-Kampagnen", if (k.ransomware) "bekannt" else "nicht bekannt", valueColor = if (k.ransomware) NsColors.Red else NsColors.OnSurface)
                }
            }
        }
        f.exploit?.let { e ->
            item {
                NeonCard(accent = NsColors.RiskHigh) {
                    SectionTitle("Exploit- und Risikobewertung")
                    InfoRow("Öffentlicher Exploit", if (e.publicExploitDocumented) "dokumentiert (${e.exploitReferences.size} Referenzen)" else "nicht bekannt")
                    InfoRow("Aktiv ausgenutzt", if (e.activelyExploited) "ja (CISA KEV)" else "nicht bekannt")
                    InfoRow("Remote ausnutzbar", e.remoteExploitable.label)
                    InfoRow("Anmeldung nötig", e.authenticationRequired.label)
                    InfoRow("Benutzerinteraktion", e.userInteractionRequired.label)
                    InfoRow("Version betroffen", e.versionAffected.label)
                    InfoRow("Patch verfügbar", e.patchAvailable.label, valueColor = if (e.patchAvailable == Tri.YES) NsColors.Green else NsColors.OnSurface)
                    InfoRow("Dringlichkeit", e.urgency)
                    InfoRow("Zuverlässigkeit", e.mappingReliability)
                    Text("Voraussetzungen", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); e.prerequisites.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    Text("Mögliche Auswirkungen", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); e.impact.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    Text(e.disclaimer, style = MaterialTheme.typography.labelSmall, color = NsColors.Amber, modifier = Modifier.padding(top = 6.dp))
                    e.exploitReferences.take(6).forEach { r -> LinkRow(r.title ?: r.url) { open(r.url) } }
                }
            }
        }
        item {
            NeonCard(accent = NsColors.Green) {
                SectionTitle("Behebung")
                Text(f.remediation.summary, fontWeight = FontWeight.SemiBold)
                InfoRow("Geschätzter Aufwand", f.remediation.effort)
                f.remediation.downtime?.let { InfoRow("Ausfallzeit", it) }
                if (f.remediation.steps.isNotEmpty()) { Text("Schritte", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); f.remediation.steps.forEachIndexed { i, st -> Text("${i + 1}. $st", style = MaterialTheme.typography.bodySmall) } }
                if (f.remediation.updates.isNotEmpty()) { Text("Updates", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); f.remediation.updates.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) } }
                if (f.remediation.configChanges.isNotEmpty()) { Text("Konfiguration", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); f.remediation.configChanges.forEach { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = Mono) } }
                if (f.remediation.alternatives.isNotEmpty()) { Text("Alternative Schutzmaßnahmen", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); f.remediation.alternatives.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) } }
                if (f.remediation.verification.isNotEmpty()) { Text("Erfolgskontrolle", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); f.remediation.verification.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) } }
                Spacer(Modifier.height(8.dp))
                Button(onClick = { nav.navigate(Routes.scan("REMEDIATION", s.id)) }, modifier = Modifier.fillMaxWidth()) { Text("Remediation Scan starten") }
            }
        }
        f.cveId?.let { cve ->
            item {
                val e = enrichment[cve]
                NeonCard(accent = NsColors.Violet) {
                    SectionTitle("Online-Quellen (MITRE, GitHub, OSV)")
                    if (e == null) {
                        Text("Lädt die CNA-Beschreibung (MITRE CVE), GitHub Security Advisories und Distributions-Fixes (OSV) – hilfreich, um Backports zu bewerten. Es wird nur die CVE-ID übertragen.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                        Spacer(Modifier.height(8.dp))
                        if (cve in enriching) CircularProgressIndicator(Modifier.size(28.dp)) else OutlinedButton(onClick = { vm.enrich(cve) }) { Icon(Icons.Rounded.CloudDownload, null); Spacer(Modifier.width(6.dp)); Text("Online abrufen") }
                    } else {
                        e.mitreTitle?.let { Text(it, fontWeight = FontWeight.SemiBold) }
                        e.mitreDescription?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                        e.mitreCna?.let { InfoRow("CNA", it) }
                        if (e.osvAliases.isNotEmpty()) InfoRow("Aliase", e.osvAliases.joinToString())
                        if (e.osvAffected.isNotEmpty()) { Text("Pakete/Distributionen (OSV)", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp)); e.osvAffected.take(15).forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) } }
                        if (e.ghsa.isNotEmpty()) {
                            Text("GitHub Security Advisories", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
                            e.ghsa.forEach { g -> LinkRow("${g.id} (${g.severity ?: "?"}): ${g.summary}") { open(g.url) }; g.packages.take(4).forEach { Text("   $it", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) } }
                        }
                        e.errors.forEach { Text("Hinweis: $it", style = MaterialTheme.typography.labelSmall, color = NsColors.Amber) }
                    }
                }
            }
        }
        item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Quellen & Referenzen")
                (f.remediation.documentation + f.references).distinctBy { it.url }.take(25).forEach { r -> LinkRow((r.title ?: r.url) + if (r.tags.isNotEmpty()) "  [${r.tags.take(2).joinToString()}]" else "") { open(r.url) } }
            }
        }
        item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Status des Befunds")
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    FindingUserState.entries.forEach { st -> FilterChip(f.userState == st, { vm.setFindingState(f.id, st) }, label = { Text(st.label) }) }
                }
                Text("„Risiko akzeptiert“ und „Falsch-Positiv“ werden im Score nicht mehr berücksichtigt und gelten für künftige Scans mit derselben Befund-ID.", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
            }
        }
    }
}

@Composable
private fun LinkRow(text: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.AutoMirrored.Rounded.OpenInNew, null, tint = NsColors.Cyan, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Text(text, style = MaterialTheme.typography.bodySmall, color = NsColors.Cyan, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}
