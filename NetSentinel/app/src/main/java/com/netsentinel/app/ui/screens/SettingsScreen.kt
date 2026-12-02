package com.netsentinel.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.ReceiptLong
import androidx.compose.material.icons.rounded.AssignmentTurnedIn
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.BuildConfig
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.report.ReportBuilder
import com.netsentinel.core.scan.SpeedProfile

@Composable
fun SettingsScreen(vm: MainViewModel, nav: NavHostController) {
    val settings by vm.settings.collectAsStateWithLifecycle()
    val root by vm.rootState.collectAsStateWithLifecycle()
    val db by vm.dbState.collectAsStateWithLifecycle()
    val scopes by vm.scopes.collectAsStateWithLifecycle()
    var confirmWipe by remember { mutableStateOf(false) }
    var nmapPath by remember { mutableStateOf(settings.nmapPath ?: "") }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = if (root.granted) NsColors.Green else NsColors.Amber) {
                SectionTitle("Root-Zugriff")
                Text(root.message, fontWeight = FontWeight.SemiBold)
                InfoRow("Lösung", root.solution.label)
                InfoRow("su-Version", root.version)
                InfoRow("Manager-App", root.managerPackage)
                InfoRow("Mount-Namespace", when (root.globalNamespace) {
                    true -> "global (sieht auch Termux)"
                    false -> "nur App (Termux-Dateien unsichtbar)"
                    null -> null
                })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                    if (root.suFound && !root.granted) Button(onClick = { vm.requestRoot() }) { Text("Root anfordern") }
                    OutlinedButton(onClick = { vm.redetectRoot() }) { Text("Erneut prüfen") }
                }
                SwitchRow("Root für Scans verwenden", settings.useRoot) { v -> vm.updateSettings { it.copy(useRoot = v) } }
                Text("Privilegiert: ARP/NDP-Nachbartabelle, Schnittstellen-MAC, Routing, lauschende Sockets, SELinux-Status, ADB-Netzwerkport, nmap-SYN-Scan/OS-Erkennung. Keine Systemänderungen, kein Deaktivieren von SELinux.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
            }
        }
        item {
            NeonCard(accent = if (root.nmapPath != null) NsColors.Green else NsColors.Outline) {
                SectionTitle("nmap (optional, extern)")
                InfoRow("Status", root.nmapPath?.let { "gefunden: $it (${root.nmapVersion ?: "?"})" } ?: "nicht gefunden")
                OutlinedTextField(nmapPath, { nmapPath = it.trim() }, label = { Text("Pfad (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("/data/data/com.termux/files/usr/bin/nmap") })
                Text("Leer lassen = automatische Suche (Termux, Magisk-Modul, /system/bin, /data/local/tmp …). Pfad herausfinden: in Termux „command -v nmap“ eingeben. nmap wird über Root ausgeführt.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, modifier = Modifier.padding(top = 4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                    Button(onClick = { vm.locateNmap(nmapPath.ifBlank { null }) }, enabled = root.suFound) { Text(if (root.granted) "nmap suchen" else "Root anfordern & nmap suchen") }
                }
                SwitchRow("nmap standardmäßig anbieten", settings.useNmap) { v -> vm.updateSettings { it.copy(useNmap = v) } }
            }
        }
        item {
            NeonCard {
                SectionTitle("Scan-Standards")
                Text("Standardmodus", style = MaterialTheme.typography.labelLarge)
                androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(ScanMode.QUICK, ScanMode.STANDARD, ScanMode.DEEP).forEach { m -> FilterChip(settings.defaultMode == m, { vm.updateSettings { it.copy(defaultMode = m) } }, label = { Text(m.label) }) }
                }
                Text("Geschwindigkeit", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SpeedProfile.entries.forEach { sp -> FilterChip(settings.speed == sp, { vm.updateSettings { it.copy(speed = sp) } }, label = { Text(sp.label) }) }
                }
            }
        }
        item {
            NeonCard {
                SectionTitle("Datenschutz")
                SwitchRow("Exporte standardmäßig anonymisieren", settings.anonymizeExports) { v -> vm.updateSettings { it.copy(anonymizeExports = v) } }
                SwitchRow("Online-Anreicherung einzelner CVEs (MITRE/GitHub/OSV)", settings.onlineEnrichment) { v -> vm.updateSettings { it.copy(onlineEnrichment = v) } }
                Text("Keine Telemetrie, keine Werbung, keine Cloud-Pflicht. Scan-Daten liegen verschlüsselt (SQLCipher, Schlüssel im Android Keystore) nur auf diesem Gerät. Bildschirmaufnahmen der App sind gesperrt.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
            }
        }
        item {
            NeonCard {
                SectionTitle("Autorisierte Scanbereiche")
                if (scopes.isEmpty()) Text("Noch keine Bereiche bestätigt.", color = NsColors.Muted)
                scopes.take(20).forEach { sc ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(sc.target, fontFamily = Mono)
                            Text("bestätigt ${ReportBuilder.date(sc.confirmedAt)}${sc.note?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                        }
                        IconButton(onClick = { vm.deleteScope(sc.id) }) { Icon(Icons.Rounded.Delete, "Entfernen", tint = NsColors.Muted) }
                    }
                }
            }
        }
        item {
            NavRow(Icons.Rounded.AssignmentTurnedIn, "Aufträge & Freigaben", "Dokumentierte Autorisierungen mit Auftraggeber, Bereich und Zeitraum") { nav.navigate(Routes.AUTHORIZATIONS) }
            NavRow(Icons.Rounded.Storage, "Schwachstellendatenbank", db.stats?.let { "${it.cveCount} CVEs · ${it.kevCount} KEV · EPSS ${it.epssDate ?: "?"}" } ?: db.message) { nav.navigate(Routes.DATABASE) }
            NavRow(Icons.Rounded.ReceiptLong, "Protokoll", "Root-Befehle, Scans, Exporte und Updates") { nav.navigate(Routes.AUDIT) }
            NavRow(Icons.Rounded.Gavel, "Lizenzen & Datenquellen", "Open-Source-Komponenten und Attributionen") { nav.navigate(Routes.LICENSES) }
        }
        item {
            NeonCard(accent = NsColors.Red) {
                SectionTitle("Daten verwalten")
                Text("Alle gespeicherten Scans, Gerätenamen und Protokolle löschen. Die Schwachstellendatenbank bleibt erhalten.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                Button(onClick = { confirmWipe = true }, colors = ButtonDefaults.buttonColors(containerColor = NsColors.Red), modifier = Modifier.padding(top = 6.dp)) { Text("Alle Scan-Daten löschen") }
            }
        }
        item {
            Text("NetSentinel ${BuildConfig.VERSION_NAME} · minSdk 26 · ARM64", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        }
    }
    if (confirmWipe) AlertDialog(onDismissRequest = { confirmWipe = false }, title = { Text("Alle Scan-Daten löschen?") },
        text = { Text("Diese Aktion kann nicht rückgängig gemacht werden.") },
        confirmButton = { TextButton(onClick = { vm.deleteAllData(); confirmWipe = false }) { Text("Löschen", color = NsColors.Red) } },
        dismissButton = { TextButton(onClick = { confirmWipe = false }) { Text("Abbrechen") } })
}

@Composable
private fun SwitchRow(label: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
        Switch(value, onChange)
    }
}

@Composable
private fun NavRow(icon: ImageVector, title: String, sub: String, onClick: () -> Unit) {
    NeonCard(accent = NsColors.Outline, onClick = onClick, contentPadding = 14.dp, modifier = Modifier.padding(bottom = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, tint = NsColors.Cyan)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) { Text(title, fontWeight = FontWeight.SemiBold); Text(sub, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted) }
            Icon(Icons.Rounded.ChevronRight, null, tint = NsColors.Muted)
        }
    }
}

@Composable
fun AuditLogScreen(vm: MainViewModel) {
    val log by vm.auditLog.collectAsStateWithLifecycle()
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text("Transparenzprotokoll aller sicherheitsrelevanten Aktionen (lokal, verschlüsselt, 90 Tage).", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted) }
        if (log.isEmpty()) item { Text("Noch keine Einträge.", color = NsColors.Muted) }
        items(log, key = { it.id }) { e ->
            NeonCard(accent = if (e.success) NsColors.Outline else NsColors.Red, contentPadding = 10.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Pill(e.category, if (e.category == "Root") NsColors.Violet else NsColors.Cyan)
                    Spacer(Modifier.width(8.dp))
                    Text(ReportBuilder.date(e.ts), style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                    if (!e.success) { Spacer(Modifier.width(6.dp)); Pill("Fehler", NsColors.Red) }
                }
                Text(e.message, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp))
                e.detail?.let { Text(it, fontFamily = Mono, fontSize = 10.sp, color = NsColors.Muted, maxLines = 4) }
            }
        }
    }
}

@Composable
fun DatabaseScreen(vm: MainViewModel) {
    val db by vm.dbState.collectAsStateWithLifecycle()
    val up by vm.updateState.collectAsStateWithLifecycle()
    var key by remember { mutableStateOf("") }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = if (db.ready) NsColors.Green else NsColors.Amber) {
                SectionTitle("Offline-Datenbank")
                InfoRow("CVEs", db.stats?.cveCount?.toString())
                InfoRow("CISA KEV", db.stats?.let { "${it.kevCount} Einträge · Katalog ${it.kevCatalogVersion ?: "?"}" })
                InfoRow("FIRST EPSS", db.stats?.epssDate)
                InfoRow("Seed-Stand", db.stats?.seedGeneratedAt)
                InfoRow("Letztes NVD-Update", db.stats?.lastOnlineUpdate?.let { ReportBuilder.date(it) } ?: "nie (Stand des Seeds)")
                if (db.importing) { Text(db.message); LinearProgressIndicator(progress = { db.progress }, modifier = Modifier.fillMaxWidth()) }
            }
        }
        item {
            NeonCard {
                SectionTitle("Online aktualisieren")
                Text("Lädt aktuelle Daten von NVD (CVEs der erkennbaren Produkte), CISA KEV, FIRST EPSS und den Exploit-DB-Index (nur Referenz-IDs). Ohne NVD-API-Schlüssel dauert eine vollständige NVD-Aktualisierung wegen der Ratenbegrenzung 10–20 Minuten.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.updateDatabase(nvd = true) }, enabled = !up.running) { Text("Alles aktualisieren") }
                    OutlinedButton(onClick = { vm.updateDatabase(nvd = false) }, enabled = !up.running) { Text("Nur KEV/EPSS/EDB") }
                }
                if (up.running || up.log.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    if (up.running) LinearProgressIndicator(progress = { up.progress }, modifier = Modifier.fillMaxWidth())
                    Text(up.step, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 4.dp))
                    up.log.takeLast(10).forEach { Text(it, fontFamily = Mono, fontSize = 10.sp, color = NsColors.Muted) }
                    up.error?.let { Text(it, color = NsColors.Red, style = MaterialTheme.typography.bodySmall) }
                }
            }
        }
        item {
            NeonCard {
                SectionTitle("NVD-API-Schlüssel (optional)")
                Text("Beschleunigt Updates (50 statt 5 Anfragen pro 30 s). Wird mit dem Android Keystore verschlüsselt gespeichert und nur an services.nvd.nist.gov gesendet.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                OutlinedTextField(key, { key = it.trim() }, label = { Text("API-Schlüssel") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                    Button(onClick = { vm.setNvdKey(key); key = "" }, enabled = key.isNotBlank()) { Text("Speichern") }
                    OutlinedButton(onClick = { vm.setNvdKey(null) }) { Text("Entfernen") }
                }
            }
        }
    }
}

@Composable
fun LicensesScreen() {
    val entries = listOf(
        "Kotlin, kotlinx.coroutines, kotlinx.serialization" to "Apache License 2.0 – JetBrains",
        "AndroidX (Core, Activity, Lifecycle, Navigation, Room, SQLite)" to "Apache License 2.0 – Google/AOSP",
        "Jetpack Compose, Material 3, Material Icons" to "Apache License 2.0 – Google",
        "SQLCipher for Android (Community Edition)" to "BSD-Lizenz – Zetetic LLC",
        "NIST National Vulnerability Database (NVD)" to "Diese Anwendung verwendet Daten der NVD-API, ist aber nicht von der NVD unterstützt oder zertifiziert.",
        "CISA Known Exploited Vulnerabilities Catalog" to "CC0 1.0 – Cybersecurity and Infrastructure Security Agency",
        "FIRST EPSS" to "EPSS-Werte von FIRST.org (Exploit Prediction Scoring System), Nutzung mit Quellenangabe",
        "MITRE CVE / CVE.org" to "CVE® ist eine eingetragene Marke von The MITRE Corporation; Nutzung gemäß CVE Terms of Use",
        "GitHub Advisory Database" to "CC-BY 4.0 – GitHub, Inc. (Online-Abfrage auf Anforderung)",
        "OSV.dev" to "Open Source Vulnerabilities – Google (Online-Abfrage auf Anforderung)",
        "Exploit-DB" to "Offensive Security – es werden nur EDB-Referenznummern gespeichert, kein Exploit-Code",
        "IEEE OUI Registry (MA-L/MA-M/MA-S)" to "Öffentliche Registrierungsdaten der IEEE Registration Authority",
        "nmap (optional, nicht enthalten)" to "Nmap Public Source License – wird nur genutzt, wenn bereits separat installiert",
        "IANA RDAP Bootstrap Registry" to "Öffentliche Verzeichnisse der IANA (data.iana.org/rdap) – Werkzeug Whois/RDAP, Abfrage auf Anforderung",
        "Shodan InternetDB" to "internetdb.shodan.io – kostenlos für nicht-kommerzielle Nutzung, nicht in kostenpflichtige Produkte einbauen; Abfrage nur auf Anforderung",
        "ipify" to "api.ipify.org – Ermittlung der öffentlichen IP-Adresse, Abfrage nur auf Anforderung",
        "Cloudflare Speed Test" to "speed.cloudflare.com – Messendpunkte für den Speedtest, nur auf Anforderung",
        "Bluetooth SIG Assigned Numbers (Auszug)" to "Kleine, selbst gepflegte Auswahl öffentlicher Kennungen (Hersteller-IDs, Dienst-UUIDs) zur Geräteeinordnung; die vollständigen Listen werden nicht weitergegeben",
    )
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            NeonCard(accent = NsColors.Violet) {
                Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.Rounded.AdminPanelSettings, null, tint = NsColors.Violet); Spacer(Modifier.width(8.dp)); Text("NetSentinel", fontWeight = FontWeight.Bold) }
                Text("Nicht-destruktiver Network Security Auditor für eigene, autorisierte Netzwerke. Keine Exploits, keine Passwortangriffe, keine Persistenz, keine Telemetrie.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
            }
        }
        items(entries) { (t, l) -> NeonCard(accent = NsColors.Outline, contentPadding = 12.dp) { Text(t, fontWeight = FontWeight.SemiBold); Text(l, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted) } }
    }
}
