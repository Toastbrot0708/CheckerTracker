package com.netsentinel.app.ui.screens

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.RadarSweep
import com.netsentinel.app.ui.theme.NsColors

@Composable
fun OnboardingScreen(vm: MainViewModel, onDone: () -> Unit) {
    var step by remember { mutableIntStateOf(0) }
    var accepted by remember { mutableStateOf(false) }
    val root by vm.rootState.collectAsStateWithLifecycle()
    val db by vm.dbState.collectAsStateWithLifecycle()
    val perms = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
    }.toTypedArray()
    var permResult by remember { mutableStateOf<Map<String, Boolean>?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { permResult = it; vm.refreshNetwork() }

    Column(
        Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(NsColors.Background, androidx.compose.ui.graphics.Color(0xFF0B1A26)))).statusBarsPadding()
            .verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(44.dp).clip(CircleShape).background(NsColors.Cyan.copy(alpha = 0.15f)), contentAlignment = Alignment.Center) {
                Icon(Icons.Rounded.Shield, null, tint = NsColors.Cyan)
            }
            Spacer(Modifier.width(12.dp))
            Column {
                Text("NetSentinel", fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text("Network Security Auditor · Root Edition", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            repeat(4) { i -> Box(Modifier.weight(1f).height(4.dp).clip(RoundedCornerShape(2.dp)).background(if (i <= step) NsColors.Cyan else NsColors.Outline)) }
        }
        AnimatedContent(step, label = "onboarding") { s ->
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                when (s) {
                    0 -> {
                        Box(Modifier.fillMaxWidth().height(200.dp), contentAlignment = Alignment.Center) { RadarSweep(Modifier.size(190.dp), blips = 9) }
                        Text("Sicherheitsanalyse für Ihr eigenes Netzwerk", style = MaterialTheme.typography.headlineSmall)
                        Text("NetSentinel erkennt Geräte und Dienste, prüft Konfigurationen und gleicht Softwareversionen mit NVD, CISA KEV und FIRST EPSS ab – lokal auf diesem Gerät, ohne Cloud und ohne Telemetrie.", color = NsColors.Muted)
                        NeonCard(accent = NsColors.Amber) {
                            Row(verticalAlignment = Alignment.Top) {
                                Icon(Icons.Rounded.Gavel, null, tint = NsColors.Amber)
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text("Nur autorisierte Netzwerke", fontWeight = FontWeight.SemiBold)
                                    Text("Scannen Sie ausschließlich Netzwerke, die Ihnen gehören oder für die Sie eine ausdrückliche Genehmigung haben. NetSentinel führt nur nicht-destruktive Prüfungen durch: keine Exploits, keine Passwortangriffe, keine dauerhaften Änderungen.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                                }
                            }
                        }
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                                .toggleable(value = accepted, role = Role.Checkbox, onValueChange = { accepted = it }).padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(accepted, onCheckedChange = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Ich verwende NetSentinel nur für eigene bzw. ausdrücklich autorisierte Netzwerke.", style = MaterialTheme.typography.bodyMedium)
                        }
                        Button(onClick = { step = 1 }, enabled = accepted, modifier = Modifier.fillMaxWidth()) { Text("Weiter") }
                    }
                    1 -> {
                        Step(Icons.Rounded.AdminPanelSettings, "Root-Zugriff", "Mit Root (Magisk, KernelSU, APatch) liest NetSentinel die ARP-/NDP-Nachbartabelle (MAC-Adressen, Geräte mit Firewall), Routing-Tabellen, lauschende Sockets und kann ein installiertes nmap nutzen. Ausgeführt werden ausschließlich geprüfte, lesende Befehle aus einer Whitelist – jede Ausführung wird protokolliert.")
                        NeonCard(accent = if (root.granted) NsColors.Green else NsColors.Cyan) {
                            Text(root.message, fontWeight = FontWeight.SemiBold)
                            root.version?.let { Text("su-Version: $it", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall) }
                            Spacer(Modifier.height(8.dp))
                            if (root.suFound && !root.granted) Button(onClick = { vm.requestRoot() }) { Text("Root-Zugriff anfordern") }
                            if (root.granted) Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.Rounded.CheckCircle, null, tint = NsColors.Green); Spacer(Modifier.width(6.dp)); Text("Privilegierte Funktionen aktiv") }
                        }
                        Text("Ohne Root funktionieren ICMP-, TCP-, mDNS-, SSDP-, NetBIOS- und WS-Discovery-Erkennung, Portscans, Diensterkennung, TLS-/SMB-/SSH-/HTTP-Prüfungen und der CVE-Abgleich weiterhin.", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(onClick = { step = 0 }) { Text("Zurück") }
                            Button(onClick = { step = 2 }, modifier = Modifier.weight(1f)) { Text(if (root.granted) "Weiter" else "Weiter (ohne Root)") }
                        }
                    }
                    2 -> {
                        Step(Icons.Rounded.LocationOn, "Berechtigungen", "Android gibt SSID, BSSID und WLAN-Scanergebnisse (für die Bewertung von Verschlüsselung, WPS und PMF) nur mit Standortberechtigung frei. NetSentinel speichert keine Standortdaten.")
                        Step(Icons.Rounded.Notifications, "Benachrichtigungen", "Zeigen den Fortschritt laufender Scans an und erlauben den Abbruch. Es gibt keinen dauerhaften Hintergrunddienst.")
                        permResult?.let { r -> Text(if (r.values.all { it }) "Alle Berechtigungen erteilt." else "Einige Berechtigungen wurden abgelehnt – betroffene Funktionen sind eingeschränkt.", color = if (r.values.all { it }) NsColors.Green else NsColors.Amber) }
                        Button(onClick = { launcher.launch(perms) }, modifier = Modifier.fillMaxWidth()) { Text("Berechtigungen erteilen") }
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(onClick = { step = 1 }) { Text("Zurück") }
                            Button(onClick = { step = 3 }, modifier = Modifier.weight(1f)) { Text("Weiter") }
                        }
                    }
                    else -> {
                        Step(Icons.Rounded.Storage, "Offline-Schwachstellendatenbank", "NetSentinel enthält eine verschlüsselt gespeicherte Offline-Datenbank (NVD-CVEs zu den erkennbaren Produkten, kompletter CISA-KEV-Katalog, EPSS-Werte, Exploit-DB-Referenzen). Aktualisierungen laden Sie bei Bedarf in den Einstellungen.")
                        NeonCard(accent = if (db.ready) NsColors.Green else NsColors.Cyan) {
                            Text(if (db.ready) "Datenbank bereit: ${db.stats?.cveCount ?: 0} CVEs · ${db.stats?.kevCount ?: 0} KEV-Einträge" else db.message.ifEmpty { "Datenbank wird vorbereitet …" }, fontWeight = FontWeight.SemiBold)
                            if (!db.ready) { Spacer(Modifier.height(8.dp)); LinearProgressIndicator(progress = { db.progress }, modifier = Modifier.fillMaxWidth()) }
                        }
                        Button(onClick = { vm.completeOnboarding(); onDone() }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = NsColors.Green)) {
                            Text("NetSentinel starten", color = androidx.compose.ui.graphics.Color.Black, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Step(icon: ImageVector, title: String, text: String) {
    Row(verticalAlignment = Alignment.Top) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(NsColors.Cyan.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) { Icon(icon, null, tint = NsColors.Cyan) }
        Spacer(Modifier.width(12.dp))
        Column { Text(title, style = MaterialTheme.typography.titleMedium); Text(text, color = NsColors.Muted, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Start) }
    }
}
