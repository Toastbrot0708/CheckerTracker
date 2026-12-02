package com.netsentinel.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeviceHub
import androidx.compose.material.icons.rounded.Healing
import androidx.compose.material.icons.rounded.Hearing
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.TrackChanges
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.TextButton
import com.netsentinel.app.data.repo.Authorizations
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.scan.ScanUiState
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.RadarSweep
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.navigation.navigateTab
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanPhase
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.report.ReportBuilder
import com.netsentinel.core.scan.DiscoveryOptions
import com.netsentinel.core.scan.PortSet
import com.netsentinel.core.scan.ScanConfig
import com.netsentinel.core.scan.SpeedProfile

private fun modeIcon(m: ScanMode): ImageVector = when (m) {
    ScanMode.QUICK -> Icons.Rounded.Bolt
    ScanMode.STANDARD -> Icons.Rounded.Radar
    ScanMode.DEEP -> Icons.Rounded.Security
    ScanMode.SINGLE_DEVICE -> Icons.Rounded.TrackChanges
    ScanMode.PASSIVE -> Icons.Rounded.Hearing
    ScanMode.CUSTOM -> Icons.Rounded.Tune
    ScanMode.REMEDIATION -> Icons.Rounded.Healing
}

private fun modeDuration(m: ScanMode): String = when (m) {
    ScanMode.QUICK -> "≈ 30–60 s"
    ScanMode.STANDARD -> "≈ 2–6 min"
    ScanMode.DEEP -> "≈ 8–30 min"
    ScanMode.SINGLE_DEVICE -> "≈ 1–5 min"
    ScanMode.PASSIVE -> "läuft bis zum Stopp"
    ScanMode.CUSTOM -> "abhängig von der Auswahl"
    ScanMode.REMEDIATION -> "≈ 1–5 min"
}

@Composable
fun ScanScreen(vm: MainViewModel, nav: NavHostController, initialMode: String, baseline: Long?, target: String) {
    val state by vm.scanState.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Zurück") }
            Text(if (state is ScanUiState.Running) "Scan läuft" else "Neuer Scan", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        when (val s = state) {
            is ScanUiState.Running -> RunningView(vm, s)
            is ScanUiState.Finished -> FinishedView(vm, nav, s)
            is ScanUiState.Failed -> Column(Modifier.padding(16.dp)) {
                NeonCard(accent = NsColors.Red) { Text("Scan fehlgeschlagen", fontWeight = FontWeight.Bold); Text(s.message, color = NsColors.Muted) }
                Spacer(Modifier.height(12.dp))
                Button(onClick = { vm.acknowledgeScan() }) { Text("Zurück zur Konfiguration") }
            }
            ScanUiState.Idle -> SetupView(vm, initialMode, baseline, target) { nav.navigate("authorizations") }
        }
    }
}

@Composable
private fun SetupView(vm: MainViewModel, initialMode: String, baselineArg: Long?, target: String, onManageAuthorizations: () -> Unit) {
    val authorizations by vm.authorizations.collectAsStateWithLifecycle()
    var authId by rememberSaveable { mutableStateOf<Long?>(null) }
    val settings by vm.settings.collectAsStateWithLifecycle()
    val net by vm.network.collectAsStateWithLifecycle()
    val root by vm.rootState.collectAsStateWithLifecycle()
    val summaries by vm.summaries.collectAsStateWithLifecycle()
    var mode by rememberSaveable { mutableStateOf(runCatching { ScanMode.valueOf(initialMode) }.getOrDefault(if (baselineArg != null) ScanMode.REMEDIATION else settings.defaultMode)) }
    var targetsText by rememberSaveable { mutableStateOf(target.ifBlank { settings.lastScopeTargets.joinToString(", ").ifBlank { vm.defaultTargets().joinToString(", ") } }) }
    LaunchedEffect(net) { if (targetsText.isBlank()) targetsText = vm.defaultTargets(net).joinToString(", ") }
    var authorized by rememberSaveable { mutableStateOf(false) }
    var speed by rememberSaveable { mutableStateOf(settings.speed) }
    var baseline by rememberSaveable { mutableStateOf(baselineArg ?: summaries.firstOrNull { it.findings > 0 }?.id) }
    // custom options
    var portSet by rememberSaveable { mutableStateOf(PortSet.STANDARD) }
    var customPorts by rememberSaveable { mutableStateOf("22,80,443,445,8080") }
    var udp by rememberSaveable { mutableStateOf(true) }
    var service by rememberSaveable { mutableStateOf(true) }
    var tls by rememberSaveable { mutableStateOf(true) }
    var tlsDeep by rememberSaveable { mutableStateOf(false) }
    var http by rememberSaveable { mutableStateOf(true) }
    var httpPaths by rememberSaveable { mutableStateOf(false) }
    var smb by rememberSaveable { mutableStateOf(true) }
    var cve by rememberSaveable { mutableStateOf(true) }
    var nmap by rememberSaveable { mutableStateOf(settings.useNmap && root.nmapPath != null) }
    var nmapOs by rememberSaveable { mutableStateOf(false) }
    var disc by remember { mutableStateOf(DiscoveryOptions()) }
    var duration by rememberSaveable { mutableStateOf(if (mode == ScanMode.PASSIVE) "30" else "") }

    val targets = targetsText.split(',', ' ', '\n', ';').map { it.trim() }.filter { it.isNotEmpty() }
    val validation = remember(targetsText, net) { vm.validate(targets) }
    val customPortList = if (portSet == PortSet.CUSTOM) PortLists.parse(customPorts) else emptyList()

    LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SectionTitle("Scan-Modus") }
        items(ScanMode.entries.toList()) { m ->
            val sel = m == mode
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(if (sel) NsColors.Cyan.copy(alpha = 0.10f) else NsColors.Surface)
                    .border(1.dp, if (sel) NsColors.Cyan else NsColors.Outline, RoundedCornerShape(16.dp)).clickable { mode = m; if (m == ScanMode.PASSIVE && duration.isBlank()) duration = "30" }.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(modeIcon(m), null, tint = if (sel) NsColors.Cyan else NsColors.Muted)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) { Text(m.label, fontWeight = FontWeight.SemiBold); Spacer(Modifier.width(8.dp)); Pill(modeDuration(m), NsColors.Muted) }
                    Text(m.description, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                }
            }
        }
        item {
            SectionTitle("Autorisierter Scanbereich", trailing = { TextButton(onClick = onManageAuthorizations) { Text("Aufträge") } })
            val auth = authorizations.firstOrNull { it.id == authId }
            if (authorizations.isNotEmpty()) {
                Text(auth?.let { "Auftrag: ${it.title}" } ?: "Dokumentierten Auftrag wählen (optional)", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = auth == null, onClick = { authId = null }, label = { Text("Kein Auftrag (eigenes Netz)") })
                    authorizations.forEach { a ->
                        val st = Authorizations.state(a)
                        FilterChip(
                            selected = a.id == authId,
                            onClick = { authId = a.id; targetsText = Authorizations.targets(a).joinToString(", ") },
                            label = { Text("${a.title} · ${Authorizations.validity(a)}${if (st != "gültig") " ($st)" else ""}") },
                        )
                    }
                }
                auth?.let { a ->
                    if (!Authorizations.isValidAt(a)) Text("Dieser Auftrag ist ${Authorizations.state(a)} – ein Scan ist damit nicht zulässig.", color = NsColors.Red, style = MaterialTheme.typography.bodySmall)
                    val ssidNow = net?.wifi?.ssid
                    if (a.ssid != null && ssidNow != null && a.ssid != ssidNow) Text("Hinweis: Verbunden mit \"$ssidNow\", der Auftrag gilt für \"${a.ssid}\".", color = NsColors.Amber, style = MaterialTheme.typography.bodySmall)
                    Text(Authorizations.summary(a), color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
                }
            }
            OutlinedTextField(
                value = targetsText, onValueChange = { targetsText = it }, modifier = Modifier.fillMaxWidth(),
                label = { Text(if (mode == ScanMode.SINGLE_DEVICE) "IP-Adresse des Geräts" else "Ziele (CIDR, IP, Bereich)") },
                supportingText = { Text("z. B. ${net?.ipv4Subnet ?: "192.168.1.0/24"} · 192.168.1.10 · 192.168.1.20-40. Nur private bzw. lokale Bereiche.") },
                isError = validation.errors.isNotEmpty() && targets.isNotEmpty(),
                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono),
            )
            validation.errors.forEach { Text("• $it", color = NsColors.Red, style = MaterialTheme.typography.bodySmall) }
            validation.warnings.forEach { Text("• $it", color = NsColors.Amber, style = MaterialTheme.typography.bodySmall) }
            if (validation.guard != null) Text("${validation.guard!!.ipv4HostCount()} IPv4-Adressen im Bereich", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                .toggleable(value = authorized, role = Role.Checkbox, onValueChange = { authorized = it })) {
                Checkbox(authorized, onCheckedChange = null)
                Spacer(Modifier.width(8.dp))
                Text("Ich bestätige, dass ich Eigentümer dieses Netzwerks bin oder eine ausdrückliche Genehmigung zur Sicherheitsprüfung habe.", style = MaterialTheme.typography.bodySmall)
            }
        }
        if (mode == ScanMode.REMEDIATION) item {
            SectionTitle("Ausgangsscan (zu überprüfende Befunde)")
            val candidates = summaries.filter { it.findings > 0 && it.mode != "PASSIVE" }.take(10)
            if (candidates.isEmpty()) Text("Kein früherer Scan mit Befunden vorhanden.", color = NsColors.Muted)
            candidates.forEach { sc ->
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable { baseline = sc.id }.padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(if (baseline == sc.id) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked, null, tint = if (baseline == sc.id) NsColors.Cyan else NsColors.Muted)
                    Spacer(Modifier.width(8.dp))
                    Text("${ReportBuilder.date(sc.startedAt)} · ${sc.findings} Befunde · Score ${sc.score ?: "–"}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            SectionTitle("Geschwindigkeit")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SpeedProfile.entries.forEach { sp -> FilterChip(selected = speed == sp, onClick = { speed = sp }, label = { Text(sp.label) }) }
            }
            Text(when (speed) {
                SpeedProfile.GENTLE -> "Max. 60 Prüfungen/s, 24 parallele Verbindungen – für empfindliche IoT-Geräte."
                SpeedProfile.NORMAL -> "Max. 300 Prüfungen/s, 96 parallele Verbindungen – empfohlen."
                SpeedProfile.FAST -> "Max. 1000 Prüfungen/s, 256 parallele Verbindungen – für leistungsfähige Netze."
            }, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
            if (mode == ScanMode.PASSIVE || mode == ScanMode.CUSTOM || mode == ScanMode.DEEP) {
                OutlinedTextField(duration, { duration = it.filter(Char::isDigit).take(3) }, label = { Text("Maximale Dauer (Minuten)") }, singleLine = true, modifier = Modifier.padding(top = 8.dp))
            }
        }
        if (mode == ScanMode.CUSTOM) item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Individuelle Prüfungen")
                Text("Ports", style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) { PortSet.entries.forEach { p -> FilterChip(selected = portSet == p, onClick = { portSet = p }, label = { Text(p.label) }) } }
                if (portSet == PortSet.CUSTOM) OutlinedTextField(customPorts, { customPorts = it }, label = { Text("Portliste, z. B. 22,80,443,8000-8100") }, isError = customPortList == null, modifier = Modifier.fillMaxWidth())
                Toggle("UDP-Dienstprüfungen (DNS, NTP, SNMPv3, SIP, TFTP, CoAP)", udp) { udp = it }
                Toggle("Dienst- und Versionserkennung", service) { service = it }
                Toggle("TLS-Analyse", tls) { tls = it }
                Toggle("Erweiterte TLS-Prüfung (SSLv2/3, Export-, NULL-, Anon-Cipher)", tlsDeep) { tlsDeep = it }
                Toggle("HTTP-Analyse (Header, Login über HTTP)", http) { http = it }
                Toggle("Sichere Pfadprüfungen (/.git, /.env, /server-status)", httpPaths) { httpPaths = it }
                Toggle("SMB/RDP/SSH-Protokollprüfungen", smb) { smb = it }
                Toggle("CVE-Abgleich", cve) { cve = it }
                Text("Geräteerkennung", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 8.dp))
                Toggle("ICMP-Sweep", disc.icmp) { disc = disc.copy(icmp = it) }
                Toggle("TCP-Ping", disc.tcpPing) { disc = disc.copy(tcpPing = it) }
                Toggle("ARP-/Nachbartabelle (Root)", disc.neighborTable) { disc = disc.copy(neighborTable = it) }
                Toggle("mDNS/DNS-SD", disc.mdns) { disc = disc.copy(mdns = it) }
                Toggle("SSDP/UPnP", disc.ssdp) { disc = disc.copy(ssdp = it) }
                Toggle("NetBIOS", disc.netbios) { disc = disc.copy(netbios = it) }
                Toggle("WS-Discovery", disc.wsDiscovery) { disc = disc.copy(wsDiscovery = it) }
                Toggle("Reverse-DNS", disc.reverseDns) { disc = disc.copy(reverseDns = it) }
                Toggle("IPv6 (ff02::1)", disc.ipv6) { disc = disc.copy(ipv6 = it) }
            }
        }
        if (mode != ScanMode.PASSIVE && mode != ScanMode.QUICK) item {
            NeonCard(accent = if (root.nmapPath != null) NsColors.Green else NsColors.Outline) {
                Toggle("nmap verwenden ${root.nmapVersion?.let { "($it)" } ?: if (root.nmapPath == null) "(nicht gefunden)" else ""}", nmap && root.nmapPath != null, enabled = root.nmapPath != null) { nmap = it }
                if (nmap) Toggle("nmap-Betriebssystemerkennung (-O, Root)", nmapOs) { nmapOs = it }
                Text("nmap wird nicht mitgeliefert (Lizenz). Eine vorhandene Installation (z. B. Termux, Magisk-Modul) kann über Root eingebunden werden.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
            }
        }
        item {
            val selectedAuth = authorizations.firstOrNull { it.id == authId }
            val authOk = selectedAuth == null || Authorizations.isValidAt(selectedAuth)
            val canStart = authorized && authOk && validation.guard != null && (mode != ScanMode.REMEDIATION || baseline != null) && (portSet != PortSet.CUSTOM || mode != ScanMode.CUSTOM || !customPortList.isNullOrEmpty())
            Button(
                onClick = {
                    var cfg = ScanConfig.preset(mode, targets, authorized, speed)
                    if (mode == ScanMode.CUSTOM) cfg = cfg.copy(portSet = portSet, customPorts = customPortList.orEmpty(), udpProbes = udp, serviceDetection = service, tlsAnalysis = tls,
                        tlsDeep = tlsDeep, httpChecks = http, httpPathChecks = httpPaths, smbChecks = smb, rdpChecks = smb, sshChecks = smb, cveMatching = cve, discovery = disc)
                    cfg = cfg.copy(useNmap = nmap && root.nmapPath != null, nmapOsDetection = nmapOs, baselineScanId = if (mode == ScanMode.REMEDIATION) baseline else null,
                        authorizationNote = selectedAuth?.let { Authorizations.summary(it) })
                    duration.toIntOrNull()?.takeIf { it in 1..600 }?.let { cfg = cfg.copy(maxDurationMinutes = it) }
                    vm.startScan(cfg, if (mode == ScanMode.REMEDIATION) baseline else null)
                },
                enabled = canStart, modifier = Modifier.fillMaxWidth().height(54.dp), colors = ButtonDefaults.buttonColors(containerColor = NsColors.Cyan),
            ) { Icon(Icons.Rounded.Radar, null, tint = Color.Black); Spacer(Modifier.width(8.dp)); Text("${mode.label} starten", color = Color.Black, fontWeight = FontWeight.Bold, fontSize = 16.sp) }
            if (!authorized) Text("Bitte die Autorisierung bestätigen.", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun Toggle(label: String, value: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f), color = if (enabled) NsColors.OnSurface else NsColors.Muted)
        Switch(value, onChange, enabled = enabled)
    }
}

@Composable
private fun RunningView(vm: MainViewModel, s: ScanUiState.Running) {
    val p = s.progress
    val phases = if (s.config.mode == ScanMode.PASSIVE) listOf(ScanPhase.PREPARING, ScanPhase.PASSIVE_MONITORING, ScanPhase.ANALYSIS)
    else listOf(ScanPhase.PREPARING, ScanPhase.DISCOVERY, ScanPhase.IDENTIFICATION, ScanPhase.PORT_SCAN, ScanPhase.SERVICE_DETECTION, ScanPhase.SECURITY_CHECKS, ScanPhase.CVE_MATCHING, ScanPhase.ANALYSIS)
    LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { RadarSweep(Modifier.size(200.dp), blips = p?.devicesFound ?: 0) }
                Spacer(Modifier.height(8.dp))
                Text(s.config.mode.label, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text(p?.message ?: "Vorbereitung …", color = NsColors.Muted, style = MaterialTheme.typography.bodySmall, maxLines = 2)
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(progress = { (p?.percent ?: 0) / 100f }, modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)))
                Row(Modifier.fillMaxWidth().padding(top = 6.dp)) {
                    Text("${p?.percent ?: 0} %", fontWeight = FontWeight.Bold, color = NsColors.Cyan)
                    Spacer(Modifier.weight(1f))
                    Text(ReportBuilder.duration(p?.elapsedMs ?: 0), color = NsColors.Muted)
                }
                Row(Modifier.fillMaxWidth().padding(top = 10.dp), horizontalArrangement = Arrangement.SpaceAround) {
                    Metric("${p?.devicesFound ?: 0}", "Geräte"); Metric("${p?.openPorts ?: 0}", "Ports"); Metric("${p?.probesSent ?: 0}", "Prüfungen")
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(onClick = { vm.cancelScan() }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.outlinedButtonColors(contentColor = NsColors.Red)) {
                    Text(if (s.config.mode == ScanMode.PASSIVE) "Überwachung beenden & auswerten" else "Scan abbrechen (Teilergebnis speichern)")
                }
            }
        }
        item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Phasen")
                val current = p?.phase
                phases.forEach { ph ->
                    val idx = phases.indexOf(ph); val curIdx = current?.let { phases.indexOf(it) } ?: -1
                    Row(Modifier.padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(if (idx < curIdx || current == ScanPhase.DONE) Icons.Rounded.CheckCircle else if (idx == curIdx) Icons.Rounded.Search else Icons.Rounded.RadioButtonUnchecked, null,
                            tint = if (idx < curIdx) NsColors.Green else if (idx == curIdx) NsColors.Cyan else NsColors.Muted, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(ph.label, color = if (idx == curIdx) NsColors.Cyan else NsColors.OnSurface, fontWeight = if (idx == curIdx) FontWeight.SemiBold else FontWeight.Normal)
                    }
                }
            }
        }
        if (!p?.recentDevices.isNullOrEmpty()) item {
            NeonCard(accent = NsColors.Green) {
                SectionTitle("Gefundene Geräte", trailing = { Icon(Icons.Rounded.DeviceHub, null, tint = NsColors.Green) })
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    p!!.recentDevices.take(60).forEach { Pill(it, NsColors.Green) }
                }
            }
        }
        item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Live-Protokoll")
                (p?.recentLog ?: emptyList()).takeLast(14).forEach { Text(it, fontFamily = Mono, fontSize = 11.sp, color = NsColors.Muted) }
            }
        }
    }
}

@Composable
private fun Metric(v: String, l: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(v, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(l, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
    }
}

@Composable
private fun FinishedView(vm: MainViewModel, nav: NavHostController, s: ScanUiState.Finished) {
    val scan by vm.current.collectAsStateWithLifecycle()
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        NeonCard(accent = NsColors.Green) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.CheckCircle, null, tint = NsColors.Green, modifier = Modifier.size(36.dp))
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("${s.mode.label}: ${s.status.label}", fontWeight = FontWeight.Bold)
                    scan?.takeIf { it.id == s.scanId }?.let { r ->
                        Text("${r.stats.devices} Geräte · ${r.stats.findings} Befunde · Score ${r.score?.value ?: "–"}", color = NsColors.Muted)
                        r.remediation?.let { rem ->
                            Text("Remediation: ${rem.checks.count { it.outcome.name == "FIXED" }} behoben · ${rem.checks.count { it.outcome.name == "STILL_PRESENT" }} weiterhin vorhanden · ${rem.checks.count { it.outcome.name == "NOT_VERIFIABLE" }} nicht überprüfbar", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        Button(onClick = { vm.acknowledgeScan(); nav.navigateTab(Routes.DASHBOARD) }, modifier = Modifier.fillMaxWidth()) { Text("Zur Übersicht") }
        OutlinedButton(onClick = { vm.acknowledgeScan(); nav.navigateTab(Routes.REPORTS) }, modifier = Modifier.fillMaxWidth()) { Text("Bericht & Claude Remediation Brief") }
        OutlinedButton(onClick = { vm.acknowledgeScan() }, modifier = Modifier.fillMaxWidth()) { Text("Weiteren Scan konfigurieren") }
    }
}
