package com.netsentinel.app.ui.screens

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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.DeviceAvatar
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.EstimateRow
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.PriorityBadge
import com.netsentinel.app.ui.components.RiskBadge
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.components.SeverityBadge
import com.netsentinel.app.ui.components.StatusBadge
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.app.ui.theme.color
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.probes.TlsScanner
import com.netsentinel.core.util.IpUtils

private enum class DeviceSort(val label: String) { RISK("Risiko"), IP("IP-Adresse"), NAME("Name"), PORTS("Offene Ports") }

@Composable
fun DevicesScreen(vm: MainViewModel, nav: NavHostController) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val s = scan
    if (s == null) { EmptyState(Icons.Rounded.Devices, "Keine Geräte", "Starten Sie einen Scan, um Geräte zu erkennen."); return }
    var query by rememberSaveable { mutableStateOf("") }
    var sort by rememberSaveable { mutableStateOf(DeviceSort.RISK) }
    var risk by rememberSaveable { mutableStateOf<RiskLevel?>(null) }
    var onlyNew by rememberSaveable { mutableStateOf(false) }
    val findingsBy = remember(s) { s.findings.groupBy { it.deviceKey } }
    val list = s.devices.filter { d ->
        (query.isBlank() || listOfNotNull(d.displayName, d.ipv4, d.mac, d.vendor, d.type.value.label, d.os?.value, d.model?.value).any { it.contains(query, true) } || d.hostnames.any { it.name.contains(query, true) }) &&
            (risk == null || d.risk == risk) && (!onlyNew || d.isNew)
    }.let { l ->
        when (sort) {
            DeviceSort.RISK -> l.sortedWith(compareByDescending<Device> { it.risk.rank }.thenBy { IpUtils.sortKey(it.ipv4) })
            DeviceSort.IP -> l.sortedBy { IpUtils.sortKey(it.ipv4) }
            DeviceSort.NAME -> l.sortedBy { it.displayName.lowercase() }
            DeviceSort.PORTS -> l.sortedByDescending { it.openServices.size }
        }
    }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), leadingIcon = { Icon(Icons.Rounded.Search, null) }, placeholder = { Text("Suche nach Name, IP, MAC, Hersteller …") }, singleLine = true)
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                DeviceSort.entries.forEach { o -> FilterChip(sort == o, { sort = o }, label = { Text(o.label) }) }
                FilterChip(onlyNew, { onlyNew = !onlyNew }, label = { Text("Neu") })
                listOf(RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.NONE, RiskLevel.UNKNOWN).forEach { r -> FilterChip(risk == r, { risk = if (risk == r) null else r }, label = { Text(r.label) }) }
            }
            Text("${list.size} von ${s.devices.size} Geräten", style = MaterialTheme.typography.labelMedium, color = NsColors.Muted, modifier = Modifier.padding(top = 4.dp))
        }
        items(list, key = { it.key }) { d ->
            val f = findingsBy[d.key].orEmpty()
            NeonCard(accent = d.risk.color(), onClick = { nav.navigate(Routes.device(d.key)) }, contentPadding = 12.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    DeviceAvatar(d.type.value, d.risk, 46.dp, d.isNew)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(d.displayName, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                            if (d.isNew) { Spacer(Modifier.width(6.dp)); Pill("NEU", NsColors.Cyan, filled = true) }
                            if (d.trusted) { Spacer(Modifier.width(6.dp)); Icon(Icons.Rounded.VerifiedUser, "vertrauenswürdig", tint = NsColors.Green) }
                        }
                        Text(d.primaryAddress + (d.mac?.let { " · $it" } ?: ""), fontFamily = Mono, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, maxLines = 1)
                        Text(listOfNotNull("${d.type.value.label}${if (d.type.isEstimate) "*" else ""}", d.vendor, d.os?.value).joinToString(" · "), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            RiskBadge(d.risk)
                            Pill("${d.openServices.size} Dienste", NsColors.Violet)
                            if (f.isNotEmpty()) Pill("${f.size} Befunde", NsColors.RiskMedium)
                        }
                    }
                }
            }
        }
        item { Text("* geschätzt (heuristische Klassifizierung)", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
    }
}

@Composable
fun DeviceDetailScreen(vm: MainViewModel, nav: NavHostController, key: String) {
    val scan by vm.current.collectAsStateWithLifecycle()
    val s = scan ?: return
    val d = s.devices.firstOrNull { it.key == key } ?: run { EmptyState(Icons.Rounded.Devices, "Gerät nicht gefunden", "Das Gerät ist im angezeigten Scan nicht enthalten."); return }
    val findings = s.findings.filter { it.deviceKey == d.key }.sortedWith(compareBy({ it.priority.ordinal }, { -it.severity.rank }))
    var editing by remember { mutableStateOf(false) }
    var label by remember(d.key) { mutableStateOf(d.userLabel ?: "") }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = d.risk.color()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    DeviceAvatar(d.type.value, d.risk, 60.dp, d.isNew)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(d.displayName, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(d.primaryAddress, fontFamily = Mono, color = NsColors.Muted)
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) { RiskBadge(d.risk); Pill(d.assessment.label.substringBefore(" –"), NsColors.Muted) }
                    }
                    IconButton(onClick = { editing = true }) { Icon(Icons.Rounded.Edit, "Bezeichnung ändern") }
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    d.ipv4?.let { ip -> Button(onClick = { nav.navigate(Routes.scanTarget(ip)) }, modifier = Modifier.weight(1f)) { Text("Gezielt scannen") } }
                    OutlinedButton(onClick = { vm.setDeviceTrusted(d.key, !d.trusted) }, modifier = Modifier.weight(1f)) { Text(if (d.trusted) "Vertrauen entziehen" else "Als vertraut markieren") }
                }
            }
        }
        item {
            NeonCard {
                SectionTitle("Identifikation")
                InfoRow("IPv4", d.ipv4, mono = true)
                if (d.ipv6.isNotEmpty()) InfoRow("IPv6", d.ipv6.joinToString("\n"), mono = true)
                InfoRow("MAC", d.mac?.let { it + if (d.macRandomized) "  (randomisiert/privat)" else "" }, mono = true)
                InfoRow("Hersteller (OUI)", d.vendor ?: if (d.macRandomized) "nicht ermittelbar (private MAC)" else null)
                InfoRow("Hostnamen", d.hostnames.joinToString("\n") { "${it.name} (${it.source})" }.ifEmpty { null })
                EstimateRow("Gerätetyp", d.type) { it.label }
                EstimateRow("Betriebssystem", d.os)
                EstimateRow("Modell", d.model)
                EstimateRow("Firmware", d.firmware)
                InfoRow("Rollen", d.roles.joinToString { it.label }.ifEmpty { null })
                InfoRow("Erkannt über", d.discoveredBy.joinToString { it.label })
                InfoRow("Antwortzeit / TTL", listOfNotNull(d.rttMs?.let { "$it ms" }, d.ttl?.let { "TTL $it" }).joinToString(" · ").ifEmpty { null })
                d.type.basis.takeIf { it.isNotEmpty() }?.let { Text("Begründung Typ: " + it.joinToString("; "), style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
                d.os?.basis?.takeIf { it.isNotEmpty() }?.let { Text("Begründung OS: " + it.joinToString("; "), style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
                d.notes.forEach { Text("• $it", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
            }
        }
        if (d.mdns.isNotEmpty() || d.upnp != null || d.netbios != null || d.wsd != null) item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Vom Gerät gemeldete Informationen")
                d.upnp?.let { u ->
                    Text("UPnP / SSDP", fontWeight = FontWeight.SemiBold)
                    InfoRow("Gerätetyp", u.deviceType); InfoRow("Name", u.friendlyName); InfoRow("Hersteller", u.manufacturer)
                    InfoRow("Modell", listOfNotNull(u.modelName, u.modelNumber).joinToString(" ").ifEmpty { null }); InfoRow("Firmware", u.firmwareVersion); InfoRow("SERVER", u.server)
                }
                if (d.mdns.isNotEmpty()) {
                    Text("mDNS / DNS-SD", fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
                    d.mdns.take(12).forEach { m -> Text("${m.type}${m.port?.let { ":$it" } ?: ""} – ${m.instance}${if (m.txt.isNotEmpty()) " " + m.txt.entries.take(4).joinToString { "${it.key}=${it.value}" } else ""}", style = MaterialTheme.typography.bodySmall) }
                }
                d.netbios?.let { nb -> Text("NetBIOS: ${nb.computerName ?: "?"} · Arbeitsgruppe ${nb.workgroup ?: "?"}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp)) }
                d.wsd?.let { w -> Text("WS-Discovery: ${w.types.joinToString()}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp)) }
            }
        }
        item { SectionTitle("Dienste & offene Ports (${d.services.count { it.state == PortState.OPEN }})") }
        if (d.openServices.isEmpty()) item { Text(if (d.assessment.name == "DISCOVERED") "Ports wurden nicht geprüft (z. B. Quick Scan)." else "Keine offenen Ports gefunden.", color = NsColors.Muted) }
        items(d.openServices) { svc -> ServiceCard(svc) }
        item { SectionTitle("Befunde (${findings.size})") }
        if (findings.isEmpty()) item { Text(if (d.assessment.name == "DISCOVERED") "Nicht auf Schwachstellen geprüft – Sicherheitsstatus unbekannt." else "Keine Befunde bei den durchgeführten Prüfungen.", color = NsColors.Muted) }
        items(findings, key = { it.id }) { f ->
            NeonCard(accent = f.severity.color(), onClick = { nav.navigate(Routes.finding(f.id)) }, contentPadding = 12.dp) {
                Text(f.title, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    SeverityBadge(f.severity); StatusBadge(f.status); PriorityBadge(f.priority)
                    if (f.kev != null) Pill("CISA KEV", NsColors.RiskCritical, filled = true)
                }
            }
        }
    }
    if (editing) AlertDialog(
        onDismissRequest = { editing = false },
        title = { Text("Eigene Bezeichnung") },
        text = { OutlinedTextField(label, { label = it.take(60) }, singleLine = true, placeholder = { Text("z. B. Drucker Büro") }) },
        confirmButton = { TextButton(onClick = { vm.setDeviceLabel(d.key, label); editing = false }) { Text("Speichern") } },
        dismissButton = { TextButton(onClick = { editing = false }) { Text("Abbrechen") } },
    )
}

@Composable
private fun ServiceCard(s: ServiceInfo) {
    NeonCard(accent = NsColors.Outline, contentPadding = 12.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill("${s.port}/${s.protocol.name.lowercase()}", NsColors.Cyan)
            Spacer(Modifier.width(8.dp))
            Text(s.name ?: "unbekannt", fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.weight(1f))
            Text("${s.confidence} %", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        }
        listOfNotNull(s.product, s.version).joinToString(" ").takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
        s.distroHint?.let { Text("Paketquelle: $it (Backports möglich)", style = MaterialTheme.typography.labelSmall, color = NsColors.Amber) }
        s.banner?.let { Text(it.take(160), fontFamily = Mono, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted, maxLines = 3) }
        Text("Erkennung: ${s.detection}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        s.tls?.let { t ->
            Text("TLS: ${t.supportedProtocols.joinToString()}${if (t.weakCipherClasses.isNotEmpty()) " · schwach: ${t.weakCipherClasses.joinToString()}" else ""}", style = MaterialTheme.typography.bodySmall)
            t.certificate?.let { c -> Text("Zertifikat: ${c.subject.take(60)} · gültig bis ${TlsScanner.formatDate(c.notAfter)}${if (c.selfSigned) " · selbstsigniert" else ""}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
        }
        s.http?.let { h -> Text(listOfNotNull(h.statusLine, h.title?.let { "„$it“" }, h.application).joinToString(" · "), style = MaterialTheme.typography.bodySmall, maxLines = 2) }
        s.smb?.let { m -> Text("SMB: ${m.dialects.joinToString()} · Signierung ${if (m.signingRequired == true) "erzwungen" else "nicht erzwungen"}${m.osVersion?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.bodySmall) }
        s.rdp?.let { r -> Text("RDP: ${r.selectedProtocol ?: "?"} · NLA ${when (r.nlaRequired) { true -> "erzwungen"; false -> "nicht erzwungen"; null -> "unbekannt" }}", style = MaterialTheme.typography.bodySmall) }
        s.ssh?.let { ssh -> if (ssh.weakAlgorithms.isNotEmpty()) Text("Schwache Algorithmen: ${ssh.weakAlgorithms.take(4).joinToString()}", style = MaterialTheme.typography.labelSmall, color = NsColors.RiskMedium) }
    }
}
