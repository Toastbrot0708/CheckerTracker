package com.netsentinel.app.ui.tools

import android.net.ConnectivityManager
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Cable
import androidx.compose.material.icons.rounded.Calculate
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Route
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material.icons.rounded.SettingsInputAntenna
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.TravelExplore
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.net.portscan.PortLists

enum class ToolGroup(val label: String) {
    REACH("Erreichbarkeit"),
    DNS("DNS & Domains"),
    WEB("Web, TLS & E-Mail"),
    LAN("Lokales Netz"),
    INTERNET("Internet"),
    CALC("Rechner & Nachschlagen"),
}

enum class ToolKind(val label: String) { DIAGNOSTIC("Diagnose"), LAN("Nur autorisiertes LAN"), LOCAL("Lokal"), PUBLIC_DATA("Öffentliche Daten"), ROOT("Root") }

data class ToolDef(val id: String, val title: String, val subtitle: String, val icon: ImageVector, val group: ToolGroup, val kind: ToolKind)

val TOOLS = listOf(
    ToolDef("ping", "Ping", "Erreichbarkeit, Antwortzeit, Paketverlust, Jitter", Icons.Rounded.NetworkPing, ToolGroup.REACH, ToolKind.DIAGNOSTIC),
    ToolDef("traceroute", "Traceroute", "Weg der Pakete Station für Station", Icons.Rounded.Route, ToolGroup.REACH, ToolKind.DIAGNOSTIC),
    ToolDef("socket", "Port- & Socket-Test", "Einzelnen Port prüfen, Banner lesen, TLS", Icons.Rounded.Cable, ToolGroup.REACH, ToolKind.DIAGNOSTIC),
    ToolDef("portscan", "Port-Scanner", "Offene TCP-Ports im eigenen Netz", Icons.Rounded.SettingsEthernet, ToolGroup.REACH, ToolKind.LAN),
    ToolDef("dns", "DNS-Lookup", "A, AAAA, MX, TXT, NS, SOA, CAA, PTR … mit DNSSEC-Status", Icons.Rounded.Dns, ToolGroup.DNS, ToolKind.DIAGNOSTIC),
    ToolDef("whois", "Whois / RDAP", "Inhaber von Domains, IP-Netzen und AS-Nummern", Icons.Rounded.TravelExplore, ToolGroup.DNS, ToolKind.PUBLIC_DATA),
    ToolDef("web", "Website- & TLS-Check", "Zertifikat, Weiterleitungen, Sicherheits-Header, security.txt", Icons.Rounded.Language, ToolGroup.WEB, ToolKind.DIAGNOSTIC),
    ToolDef("mail", "E-Mail-Sicherheit", "MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, STARTTLS", Icons.Rounded.Email, ToolGroup.WEB, ToolKind.DIAGNOSTIC),
    ToolDef("netinfo", "Netzwerk-Info", "IP, Gateway, DNS, WLAN-Details dieses Geräts", Icons.Rounded.Router, ToolGroup.LAN, ToolKind.LOCAL),
    ToolDef("lanservices", "LAN-Dienste", "Bonjour/mDNS- und UPnP-Geräte im Netz", Icons.Rounded.SettingsInputAntenna, ToolGroup.LAN, ToolKind.LAN),
    ToolDef("wol", "Wake-on-LAN", "Rechner im lokalen Netz aufwecken", Icons.Rounded.PowerSettingsNew, ToolGroup.LAN, ToolKind.LAN),
    ToolDef("connections", "Verbindungen & Tabellen", "ARP/NDP, Routen, offene Ports dieses Geräts", Icons.Rounded.AccountTree, ToolGroup.LAN, ToolKind.ROOT),
    ToolDef("publicip", "Öffentliche IP & externe Sicht", "Eigene Adresse, Netz-Inhaber, aus dem Internet sichtbare Ports", Icons.Rounded.Public, ToolGroup.INTERNET, ToolKind.PUBLIC_DATA),
    ToolDef("speed", "Speedtest", "Latenz, Download, Upload", Icons.Rounded.Speed, ToolGroup.INTERNET, ToolKind.DIAGNOSTIC),
    ToolDef("subnet", "Subnetzrechner", "IPv4/IPv6: Netz, Broadcast, Hosts, Aufteilung", Icons.Rounded.Calculate, ToolGroup.CALC, ToolKind.LOCAL),
    ToolDef("mac", "MAC-Hersteller", "Hersteller und Adresstyp einer MAC-Adresse", Icons.Rounded.Fingerprint, ToolGroup.CALC, ToolKind.LOCAL),
)

private const val NOTE_DIAG = "Diagnose: einzelne, gewöhnliche Anfragen – auch an öffentliche Ziele zulässig. Jede Ausführung wird protokolliert."
private const val NOTE_LAN = "Nur im eigenen bzw. autorisierten lokalen Netz (private Adressbereiche) und nach Bestätigung der Berechtigung."
private const val NOTE_LOCAL = "Lokale Berechnung bzw. Daten dieses Geräts – keine Anfragen an andere Systeme."
private const val NOTE_PUBLIC = "Abfrage öffentlicher Verzeichnisse – das untersuchte System selbst wird nicht kontaktiert."

fun kindColor(k: ToolKind) = when (k) {
    ToolKind.DIAGNOSTIC -> NsColors.Cyan
    ToolKind.LAN -> NsColors.Amber
    ToolKind.LOCAL -> NsColors.Green
    ToolKind.PUBLIC_DATA -> NsColors.Violet
    ToolKind.ROOT -> NsColors.Magenta
}

@Composable
fun ToolsScreen(nav: NavHostController) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            NeonCard(accent = NsColors.Violet) {
                Text("Werkzeuge", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                Text(
                    "Diagnose-Werkzeuge senden einzelne, gewöhnliche Anfragen. Werkzeuge mit Mehrfachprüfungen (Port-Scanner, LAN-Dienste) arbeiten nur im " +
                        "eigenen bzw. autorisierten lokalen Netz. Keine Exploits, keine Passwortversuche – jede Ausführung steht im Protokoll.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted,
                )
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    ToolKind.entries.forEach { Pill(it.label, kindColor(it)) }
                }
            }
        }
        ToolGroup.entries.forEach { g ->
            item { SectionTitle(g.label) }
            TOOLS.filter { it.group == g }.chunked(2).forEach { pair ->
                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        pair.forEach { t -> ToolCard(t, Modifier.weight(1f)) { nav.navigate("tool/${t.id}") } }
                        if (pair.size == 1) Spacer(Modifier.weight(1f))
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun ToolCard(t: ToolDef, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier.clip(RoundedCornerShape(18.dp)).background(NsColors.Surface).clickable(onClick = onClick).padding(14.dp).height(124.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(Modifier.size(36.dp).clip(CircleShape).background(kindColor(t.kind).copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
            Icon(t.icon, null, tint = kindColor(t.kind), modifier = Modifier.size(20.dp))
        }
        Text(t.title, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(t.subtitle, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun ToolScreen(id: String, mainVm: MainViewModel) {
    val vm: ToolViewModel = viewModel(key = "tool-$id")
    LaunchedEffect(vm) { vm.messages.collect { mainVm.toast(it) } }
    val def = TOOLS.firstOrNull { it.id == id } ?: return Text("Unbekanntes Werkzeug", modifier = Modifier.padding(16.dp))
    when (id) {
        "ping" -> PingTool(vm, def)
        "traceroute" -> TracerouteTool(vm, def)
        "socket" -> SocketTool(vm, def)
        "portscan" -> PortScanTool(vm, def, mainVm)
        "dns" -> DnsTool(vm, def, mainVm)
        "whois" -> SimpleInputTool(vm, def, NOTE_PUBLIC, "Domain, IP-Adresse oder AS-Nummer", "z. B. example.at, 8.8.8.8, AS3320") { q -> vm.run(def.title, q) { runRdap(q) } }
        "web" -> SimpleInputTool(vm, def, NOTE_DIAG, "Adresse", "z. B. example.com oder https://example.com/login") { q -> vm.run(def.title, q) { runWebsite(q) } }
        "mail" -> MailTool(vm, def, mainVm)
        "netinfo" -> NoInputTool(vm, def, NOTE_LOCAL, "Anzeigen") { vm.run(def.title, "") { mainVm.refreshNetwork(); runNetInfo(vm.container.networkInfo.current()) } }
        "lanservices" -> LanServicesTool(vm, def, mainVm)
        "wol" -> WakeOnLanTool(vm, def, mainVm)
        "connections" -> NoInputTool(vm, def, "Daten dieses Geräts; ARP-/Routing-Tabellen und offene Ports benötigen Root (nur lesend).", "Anzeigen") {
            vm.run(def.title, "") { runConnections(vm.container) }
        }
        "publicip" -> PublicIpTool(vm, def)
        "speed" -> SpeedTool(vm, def)
        "subnet" -> SubnetTool(vm, def)
        "mac" -> SimpleInputTool(vm, def, NOTE_LOCAL, "MAC-Adresse oder OUI", "z. B. 3C:2A:F4:12:34:56") { q -> vm.run(def.title, q) { runMacLookup(vm.container, q) } }
        else -> Text("Unbekanntes Werkzeug")
    }
}

@Composable
private fun SimpleInputTool(vm: ToolViewModel, def: ToolDef, note: String, label: String, hint: String, onRun: (String) -> Unit) {
    var input by rememberSaveable { mutableStateOf("") }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, note, runEnabled = input.isNotBlank(), onRun = { onRun(input.trim()) }) {
        OutlinedTextField(input, { input = it.take(300) }, label = { Text(label) }, placeholder = { Text(hint) }, singleLine = true, modifier = Modifier.fillMaxWidth())
    }
}

@Composable
private fun NoInputTool(vm: ToolViewModel, def: ToolDef, note: String, runLabel: String, onRun: () -> Unit) {
    ToolScaffold(vm, def.title, def.icon, def.subtitle, note, runLabel = runLabel, onRun = onRun) {
        Text("Keine Eingaben nötig.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
    }
}

@Composable
private fun NumberField(label: String, value: String, modifier: Modifier, onChange: (String) -> Unit) =
    OutlinedTextField(value, { v -> onChange(v.filter { it.isDigit() || it == '.' }.take(6)) }, label = { Text(label) }, singleLine = true, modifier = modifier,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))

@Composable
private fun Toggle(label: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(value, onChange)
    }
}

@Composable
private fun Confirm(text: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(value = value, role = Role.Checkbox, onValueChange = onChange), verticalAlignment = Alignment.CenterVertically) {
        Checkbox(value, onCheckedChange = null)
        Spacer(Modifier.width(8.dp))
        Text(text, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun PingTool(vm: ToolViewModel, def: ToolDef) {
    var target by rememberSaveable { mutableStateOf("") }
    var count by rememberSaveable { mutableStateOf("5") }
    var interval by rememberSaveable { mutableStateOf("1") }
    var size by rememberSaveable { mutableStateOf("56") }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_DIAG, runEnabled = target.isNotBlank(), onRun = {
        val c = count.toIntOrNull()?.coerceIn(1, 100) ?: 5
        val i = ((interval.toDoubleOrNull() ?: 1.0) * 1000).toLong().coerceIn(200, 10_000)
        val s = size.toIntOrNull()?.coerceIn(0, 1472) ?: 56
        vm.run(def.title, target.trim()) { runPing(target.trim(), c, i, s) }
    }) {
        OutlinedTextField(target, { target = it.take(255) }, label = { Text("Hostname oder IP") }, placeholder = { Text("z. B. 192.168.1.1 oder example.com") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            NumberField("Anzahl", count, Modifier.weight(1f)) { count = it }
            NumberField("Intervall (s)", interval, Modifier.weight(1f)) { interval = it }
            NumberField("Größe (Byte)", size, Modifier.weight(1f)) { size = it }
        }
    }
}

@Composable
private fun TracerouteTool(vm: ToolViewModel, def: ToolDef) {
    var target by rememberSaveable { mutableStateOf("") }
    var hops by rememberSaveable { mutableStateOf("30") }
    var names by rememberSaveable { mutableStateOf(true) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_DIAG, runEnabled = target.isNotBlank(), onRun = {
        vm.run(def.title, target.trim()) { runTraceroute(target.trim(), hops.toIntOrNull()?.coerceIn(1, 30) ?: 30, names) }
    }) {
        OutlinedTextField(target, { target = it.take(255) }, label = { Text("Hostname oder IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            NumberField("Max. Stationen", hops, Modifier.weight(1f)) { hops = it }
            Column(Modifier.weight(1.4f)) { Toggle("Namen auflösen", names) { names = it } }
        }
    }
}

@Composable
private fun SocketTool(vm: ToolViewModel, def: ToolDef) {
    var host by rememberSaveable { mutableStateOf("") }
    var port by rememberSaveable { mutableStateOf("443") }
    var tls by rememberSaveable { mutableStateOf(false) }
    var send by rememberSaveable { mutableStateOf("") }
    val p = port.toIntOrNull()
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_DIAG + " Eine Verbindung pro Ausführung.", runEnabled = host.isNotBlank() && p in 1..65535, onRun = {
        vm.run(def.title, "${host.trim()}:$p") { runSocket(host.trim(), p!!, tls, send.ifBlank { null }) }
    }) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(host, { host = it.take(255) }, label = { Text("Host") }, singleLine = true, modifier = Modifier.weight(2f))
            NumberField("Port", port, Modifier.weight(1f)) { port = it }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf(22, 25, 80, 443, 445, 3389, 8080).forEach { q -> FilterChip(selected = port == q.toString(), onClick = { port = q.toString(); tls = q == 443 }, label = { Text("$q") }) }
        }
        Toggle("TLS verwenden", tls) { tls = it }
        OutlinedTextField(send, { v -> send = v.filter { it.code in 0x20..0x7E }.take(200) }, label = { Text("Optional: eine Textzeile senden") },
            placeholder = { Text("z. B. HEAD / HTTP/1.0") }, singleLine = true, modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
    }
}

@Composable
private fun PortScanTool(vm: ToolViewModel, def: ToolDef, mainVm: MainViewModel) {
    val net by mainVm.network.collectAsStateWithLifecycle()
    var targets by rememberSaveable { mutableStateOf(net?.gateways?.firstOrNull() ?: net?.ipv4Subnet ?: "") }
    var preset by rememberSaveable { mutableStateOf("Schnell") }
    var custom by rememberSaveable { mutableStateOf("22,80,443,445,3389,8080") }
    var authorized by rememberSaveable { mutableStateOf(false) }
    val ports: List<Int>? = when (preset) {
        "Schnell" -> PortLists.DISCOVERY_TCP
        "Standard" -> PortLists.STANDARD_TCP
        "1–1024" -> (1..1024).toList()
        else -> PortLists.parse(custom)?.take(1024)
    }
    val list = targets.split(',', ' ', ';', '\n').map { it.trim() }.filter { it.isNotEmpty() }
    val validation = remember(targets, net) { scopeFor(net, list) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_LAN, runEnabled = authorized && validation.guard != null && !ports.isNullOrEmpty(), onRun = {
        vm.run(def.title, "${list.joinToString()} · ${ports!!.size} Ports") { runPortScan(vm.container, net, targets, ports) }
    }) {
        OutlinedTextField(targets, { targets = it.take(300) }, label = { Text("Ziele (IP, Bereich, CIDR)") }, supportingText = { Text("z. B. ${net?.ipv4Subnet ?: "192.168.1.0/24"} – nur private bzw. lokale Bereiche") },
            isError = list.isNotEmpty() && validation.errors.isNotEmpty(), modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
        validation.errors.forEach { Text("• $it", color = NsColors.Red, style = MaterialTheme.typography.bodySmall) }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("Schnell", "Standard", "1–1024", "Eigene").forEach { q -> FilterChip(selected = preset == q, onClick = { preset = q }, label = { Text(q) }) }
        }
        if (preset == "Eigene") OutlinedTextField(custom, { custom = it.take(200) }, label = { Text("Ports (z. B. 22,80,8000-8100)") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            isError = ports == null)
        Text("${ports?.size ?: 0} Ports", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
        Confirm("Ich bin Eigentümer dieses Netzwerks bzw. habe eine ausdrückliche Genehmigung zur Prüfung.", authorized) { authorized = it }
    }
}

@Composable
private fun DnsTool(vm: ToolViewModel, def: ToolDef, mainVm: MainViewModel) {
    val net by mainVm.network.collectAsStateWithLifecycle()
    val choices = resolverChoices(net)
    var name by rememberSaveable { mutableStateOf("") }
    var type by rememberSaveable { mutableStateOf("A") }
    var resolver by rememberSaveable { mutableStateOf(choices.firstOrNull()?.first ?: "1.1.1.1") }
    var tcp by rememberSaveable { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_DIAG, runEnabled = name.isNotBlank(), onRun = {
        vm.run(def.title, "$type ${name.trim()} @$resolver") { runDns(name.trim(), type, resolver.trim(), tcp) }
    }) {
        OutlinedTextField(name, { name = it.take(253) }, label = { Text("Name oder IP-Adresse") }, placeholder = { Text("z. B. example.com, _dmarc.example.com, 8.8.8.8") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            DNS_TYPES.forEach { t -> FilterChip(selected = type == t, onClick = { type = t }, label = { Text(t) }) }
        }
        Box {
            OutlinedButton(onClick = { menu = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Resolver: $resolver ${choices.firstOrNull { it.first == resolver }?.second?.let { "($it)" } ?: ""}", maxLines = 1)
            }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                choices.forEach { (ip, label) -> DropdownMenuItem(text = { Text("$ip – $label") }, onClick = { resolver = ip; menu = false }) }
            }
        }
        OutlinedTextField(resolver, { resolver = it.trim().take(45) }, label = { Text("Resolver-IP") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
        Toggle("TCP statt UDP", tcp) { tcp = it }
    }
}

@Composable
private fun MailTool(vm: ToolViewModel, def: ToolDef, mainVm: MainViewModel) {
    val net by mainVm.network.collectAsStateWithLifecycle()
    var domain by rememberSaveable { mutableStateOf("") }
    var selectors by rememberSaveable { mutableStateOf("") }
    var smtp by rememberSaveable { mutableStateOf(false) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_DIAG + " Es wird keine E-Mail gesendet.", runEnabled = domain.isNotBlank(), onRun = {
        vm.run(def.title, domain.trim()) { runMail(net, domain.trim(), selectors, smtp) }
    }) {
        OutlinedTextField(domain, { domain = it.take(253) }, label = { Text("Domain") }, placeholder = { Text("z. B. example.at") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(selectors, { selectors = it.take(200) }, label = { Text("DKIM-Selektoren (optional)") }, placeholder = { Text("z. B. selector1, google, k1") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Toggle("STARTTLS der Mailserver prüfen (Port 25)", smtp) { smtp = it }
    }
}

@Composable
private fun LanServicesTool(vm: ToolViewModel, def: ToolDef, mainVm: MainViewModel) {
    val net by mainVm.network.collectAsStateWithLifecycle()
    var authorized by rememberSaveable { mutableStateOf(false) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_LAN, runEnabled = authorized && net?.ipv4Subnet != null, onRun = {
        vm.run(def.title, net?.ipv4Subnet ?: "") { runLanServices(vm.container, net) }
    }) {
        Text("Lokales Netz: ${net?.ipv4Subnet ?: "nicht verbunden"}${net?.wifi?.ssid?.let { " · WLAN \"$it\"" } ?: ""}", style = MaterialTheme.typography.bodyMedium)
        Confirm("Ich bin Eigentümer dieses Netzwerks bzw. habe eine ausdrückliche Genehmigung zur Prüfung.", authorized) { authorized = it }
    }
}

@Composable
private fun WakeOnLanTool(vm: ToolViewModel, def: ToolDef, mainVm: MainViewModel) {
    val net by mainVm.network.collectAsStateWithLifecycle()
    val scan by mainVm.current.collectAsStateWithLifecycle()
    val known = scan?.devices.orEmpty().filter { it.mac != null && !it.macRandomized }.sortedBy { it.displayName }
    var mac by rememberSaveable { mutableStateOf("") }
    var target by rememberSaveable { mutableStateOf("") }
    var port by rememberSaveable { mutableStateOf("9") }
    var secure by rememberSaveable { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, "Sendet ein Magic Packet als Broadcast ins lokale Netz.", runLabel = "Aufwecken",
        runEnabled = mac.isNotBlank() && port.toIntOrNull() in 1..65535, onRun = {
            vm.run(def.title, mac.trim()) { runWakeOnLan(net, mac.trim(), target, port.toInt(), secure) }
        }) {
        OutlinedTextField(mac, { mac = it.take(17) }, label = { Text("MAC-Adresse") }, singleLine = true, modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
        if (known.isNotEmpty()) Box {
            OutlinedButton(onClick = { menu = true }, modifier = Modifier.fillMaxWidth()) { Text("Gerät aus dem letzten Scan wählen") }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                known.take(40).forEach { d -> DropdownMenuItem(text = { Text("${d.displayName} · ${d.mac}") }, onClick = { mac = d.mac!!; menu = false }) }
            }
        }
        OutlinedTextField(target, { target = it.take(100) }, label = { Text("Broadcast-Adresse (optional)") },
            placeholder = { Text(net?.ipv4Address?.let { ip -> net?.ipv4PrefixLength?.let { com.netsentinel.core.tools.WakeOnLan.directedBroadcast(ip, it) } } ?: "255.255.255.255") },
            singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            NumberField("UDP-Port", port, Modifier.weight(1f)) { port = it }
            OutlinedTextField(secure, { secure = it.take(17) }, label = { Text("SecureOn (optional)") }, singleLine = true, modifier = Modifier.weight(2f))
        }
    }
}

@Composable
private fun PublicIpTool(vm: ToolViewModel, def: ToolDef) {
    var exposure by rememberSaveable { mutableStateOf(true) }
    var ip by rememberSaveable { mutableStateOf("") }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_PUBLIC, runLabel = "Ermitteln", onRun = {
        vm.run(def.title, ip.ifBlank { "eigene Adresse" }) { runPublicIp(vm.container, exposure, ip.ifBlank { null }) }
    }) {
        Toggle("Externe Sicht prüfen (Shodan InternetDB)", exposure) { exposure = it }
        OutlinedTextField(ip, { ip = it.trim().take(45) }, label = { Text("Andere öffentliche IP (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
        Text("Zeigt, welche Ports Ihres Anschlusses aus dem Internet sichtbar sind – ideal, um Portfreigaben am Router zu überprüfen.",
            style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
    }
}

@Composable
private fun SpeedTool(vm: ToolViewModel, def: ToolDef) {
    val ctx = LocalContext.current
    val metered = remember { runCatching { ctx.getSystemService(ConnectivityManager::class.java).isActiveNetworkMetered }.getOrDefault(false) }
    var accept by rememberSaveable { mutableStateOf(!metered) }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, "Diagnose gegen speed.cloudflare.com – ca. 45 MB Datenverbrauch.", runEnabled = accept, onRun = {
        vm.run(def.title, "speed.cloudflare.com") { runSpeedTest() }
    }) {
        if (metered) Confirm("Getaktete Verbindung (z. B. Mobilfunk): Ich bin mit ca. 45 MB Datenverbrauch einverstanden.", accept) { accept = it }
        else Text("Verbindung ist nicht getaktet.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
    }
}

@Composable
private fun SubnetTool(vm: ToolViewModel, def: ToolDef) {
    var input by rememberSaveable { mutableStateOf("192.168.1.10/24") }
    var split by rememberSaveable { mutableStateOf("") }
    ToolScaffold(vm, def.title, def.icon, def.subtitle, NOTE_LOCAL, runLabel = "Berechnen", runEnabled = input.isNotBlank(), onRun = {
        vm.run(def.title, input.trim()) { runSubnet(input.trim(), split.toIntOrNull()) }
    }) {
        OutlinedTextField(input, { input = it.take(80) }, label = { Text("Adresse/Präfix oder Adresse + Maske") }, placeholder = { Text("10.0.0.1/22 · 10.0.0.1 255.255.252.0 · 2001:db8::/48") },
            singleLine = true, modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono))
        NumberField("Optional: aufteilen in /…", split, Modifier.fillMaxWidth()) { split = it.filter { c -> c.isDigit() } }
    }
}
