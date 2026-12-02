package com.netsentinel.app.ui.screens

import android.app.Application
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bluetooth
import androidx.compose.material.icons.rounded.BluetoothSearching
import androidx.compose.material.icons.rounded.CellTower
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.Headphones
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.NetworkWifi1Bar
import androidx.compose.material.icons.rounded.NetworkWifi2Bar
import androidx.compose.material.icons.rounded.NetworkWifi3Bar
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.SignalWifi0Bar
import androidx.compose.material.icons.rounded.SignalWifi4Bar
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Speaker
import androidx.compose.material.icons.rounded.SportsEsports
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Tablet
import androidx.compose.material.icons.rounded.Tv
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Watch
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import com.netsentinel.app.NetSentinelApp
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.app.platform.BtAvailability
import com.netsentinel.app.platform.GattInfo
import com.netsentinel.app.platform.WirelessPermissions
import com.netsentinel.app.report.ExportPayload
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.navigation.Routes
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.wireless.BtAssessor
import com.netsentinel.core.wireless.BtCategory
import com.netsentinel.core.wireless.BtClassifier
import com.netsentinel.core.wireless.BtDevice
import com.netsentinel.core.wireless.BtKnown
import com.netsentinel.core.wireless.BtTransport
import com.netsentinel.core.wireless.BtUuid
import com.netsentinel.core.wireless.CameraCandidate
import com.netsentinel.core.wireless.CameraFinder
import com.netsentinel.core.wireless.CameraSource
import com.netsentinel.core.wireless.ChannelAnalyzer
import com.netsentinel.core.wireless.Confidence
import com.netsentinel.core.wireless.EnvObservation
import com.netsentinel.core.wireless.EnvironmentReport
import com.netsentinel.core.wireless.ObsLevel
import com.netsentinel.core.wireless.WifiAp
import com.netsentinel.core.wireless.WifiAssessor
import com.netsentinel.core.wireless.WifiBand
import com.netsentinel.core.wireless.WifiChannels
import com.netsentinel.core.wireless.WifiSecurity
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed class GattUi {
    data object Idle : GattUi()
    data object Running : GattUi()
    data class Done(val info: GattInfo) : GattUi()
}

class EnvironmentViewModel(app: Application) : AndroidViewModel(app) {
    val c = (app as NetSentinelApp).container
    val store = c.environment
    val gatt = MutableStateFlow<GattUi>(GattUi.Idle)
    private val _intents = MutableSharedFlow<Intent>(extraBufferCapacity = 2)
    val intents = _intents.asSharedFlow()
    private var job: Job? = null

    /** Passive survey: one Wi-Fi scan request + [durationMs] of Bluetooth advertisement/inquiry reception. */
    fun scan(durationMs: Long = 12_000) {
        if (job?.isActive == true) return
        job = viewModelScope.launch {
            store.scanning.value = true
            store.status.value = null
            val notes = mutableListOf<String>()
            try {
                coroutineScope {
                    launch {
                        val r = c.wifiSurvey.scan()
                        if (r.error != null) notes += r.error
                        else {
                            store.aps.value = r.aps
                            store.lastWifiScan.value = System.currentTimeMillis()
                            if (r.throttled) notes += "Android begrenzt WLAN-Scans (4 pro 2 Minuten) – angezeigt werden die zuletzt empfangenen Netze."
                        }
                    }
                    launch {
                        when (c.btSurvey.availability()) {
                            BtAvailability.UNSUPPORTED -> notes += "Dieses Gerät hat kein Bluetooth."
                            BtAvailability.OFF -> notes += "Bluetooth ist ausgeschaltet – nur WLAN wurde erfasst."
                            BtAvailability.ON -> {
                                if (!WirelessPermissions.btScan(c.context)) notes += "Bluetooth-Berechtigung fehlt."
                                else {
                                    store.bt.value = emptyList()
                                    runCatching { c.btSurvey.scan(durationMs).collect { store.bt.value = it } }
                                        .onFailure { notes += it.message ?: "Bluetooth-Scan fehlgeschlagen" }
                                    store.lastBtScan.value = System.currentTimeMillis()
                                }
                            }
                        }
                    }
                }
                if (!WirelessPermissions.locationServicesOn(c.context)) notes += "Der Standortdienst ist aus – Android liefert dann keine oder kaum WLAN-/Bluetooth-Ergebnisse."
            } finally {
                store.scanning.value = false
                store.status.value = notes.joinToString("\n").ifBlank { null }
            }
            c.audit.log(AuditLogger.ENVIRONMENT, "Passiver Umgebungs-Scan: ${store.aps.value.size} WLAN-BSSIDs, ${store.bt.value.size} Bluetooth-Geräte (Ergebnisse nur im Arbeitsspeicher)")
        }
    }

    fun stop() { job?.cancel() }

    fun setOwnWifi(ap: WifiAp, own: Boolean) {
        c.ownMarkers.set(c.ownMarkers.wifiKey(ap.ssid, ap.bssid), own)
        c.audit.log(AuditLogger.ENVIRONMENT, if (own) "WLAN als eigenes/autorisiertes Netz markiert" else "Markierung \"eigenes Netz\" entfernt")
    }

    fun setOwnBt(address: String, own: Boolean) {
        c.ownMarkers.set(c.ownMarkers.btKey(address), own)
        c.audit.log(AuditLogger.ENVIRONMENT, if (own) "Bluetooth-Gerät als eigenes markiert" else "Markierung \"eigenes Gerät\" entfernt")
    }

    fun readGatt(address: String) {
        gatt.value = GattUi.Running
        c.audit.log(AuditLogger.ENVIRONMENT, "Geräteinformationen gelesen (Bluetooth GATT, nur lesend; Eigentum/Berechtigung bestätigt)")
        viewModelScope.launch { gatt.value = GattUi.Done(c.gattReader.read(address)) }
    }

    fun share(cameras: List<CameraCandidate>, anonymize: Boolean) = viewModelScope.launch {
        val own = c.ownMarkers
        val md = EnvironmentReport.markdown(store.aps.value, store.bt.value, cameras, { own.isOwnWifi(it.ssid, it.bssid) || it.connected }, { own.isOwnBt(it.address) }, anonymize)
        val name = "NetSentinel-Umgebung-${SimpleDateFormat("yyyyMMdd-HHmm", Locale.ROOT).format(Date())}${if (anonymize) "-anonym" else ""}.md"
        _intents.tryEmit(c.exports.shareIntent(ExportPayload(md.toByteArray(), name, "text/markdown")))
    }

    fun clear() = store.clear()
}

private fun time(ms: Long?) = ms?.let { SimpleDateFormat("HH:mm:ss", Locale.GERMANY).format(Date(it)) }

fun securityColor(s: WifiSecurity): Color = when {
    s.strength <= 2 -> NsColors.Red
    s == WifiSecurity.OWE -> NsColors.Amber
    s.strength >= 6 -> NsColors.Green
    else -> NsColors.Cyan
}

fun obsColor(l: ObsLevel) = when (l) { ObsLevel.HIGH -> NsColors.Red; ObsLevel.MEDIUM -> NsColors.RiskMedium; ObsLevel.LOW -> NsColors.Amber; ObsLevel.INFO -> NsColors.Info }

fun btIcon(c: BtCategory): ImageVector = when (c) {
    BtCategory.PHONE -> Icons.Rounded.Smartphone
    BtCategory.COMPUTER -> Icons.Rounded.Computer
    BtCategory.TABLET -> Icons.Rounded.Tablet
    BtCategory.WATCH -> Icons.Rounded.Watch
    BtCategory.HEADPHONES -> Icons.Rounded.Headphones
    BtCategory.SPEAKER -> Icons.Rounded.Speaker
    BtCategory.CAR -> Icons.Rounded.DirectionsCar
    BtCategory.TV -> Icons.Rounded.Tv
    BtCategory.CAMERA -> Icons.Rounded.Videocam
    BtCategory.PRINTER -> Icons.Rounded.Print
    BtCategory.INPUT -> Icons.Rounded.Keyboard
    BtCategory.HEALTH -> Icons.Rounded.MonitorHeart
    BtCategory.TRACKER -> Icons.Rounded.LocationOn
    BtCategory.BEACON -> Icons.Rounded.CellTower
    BtCategory.SMART_HOME -> Icons.Rounded.Home
    BtCategory.LIGHT -> Icons.Rounded.Lightbulb
    BtCategory.LOCK -> Icons.Rounded.Lock
    BtCategory.NETWORK -> Icons.Rounded.Router
    BtCategory.GAMING -> Icons.Rounded.SportsEsports
    BtCategory.UNKNOWN -> Icons.Rounded.BluetoothSearching
}

private fun wifiIcon(rssi: Int) = when (WifiAssessor.bars(rssi)) {
    4 -> Icons.Rounded.SignalWifi4Bar; 3 -> Icons.Rounded.NetworkWifi3Bar; 2 -> Icons.Rounded.NetworkWifi2Bar; 1 -> Icons.Rounded.NetworkWifi1Bar; else -> Icons.Rounded.SignalWifi0Bar
}

@Composable
fun EnvironmentScreen(nav: NavHostController, mainVm: MainViewModel) {
    val vm: EnvironmentViewModel = viewModel()
    val ctx = LocalContext.current
    val aps by vm.store.aps.collectAsStateWithLifecycle()
    val bt by vm.store.bt.collectAsStateWithLifecycle()
    val scanning by vm.store.scanning.collectAsStateWithLifecycle()
    val status by vm.store.status.collectAsStateWithLifecycle()
    val lastWifi by vm.store.lastWifiScan.collectAsStateWithLifecycle()
    val lastBt by vm.store.lastBtScan.collectAsStateWithLifecycle()
    val own by vm.c.ownMarkers.state.collectAsStateWithLifecycle()
    val scan by mainVm.current.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableStateOf(0) }
    var anonymize by rememberSaveable { mutableStateOf(true) }
    var showLegal by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(vm) { vm.intents.collect { runCatching { ctx.startActivity(it) } } }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res[android.Manifest.permission.ACCESS_FINE_LOCATION] == true || WirelessPermissions.location(ctx)) vm.scan()
        else mainVm.toast("Ohne Standortberechtigung gibt Android keine WLAN- und Bluetooth-Scanergebnisse frei.")
    }
    fun startScan() {
        val missing = WirelessPermissions.required().filter { !WirelessPermissions.granted(ctx, it) }
        if (missing.isEmpty()) vm.scan() else launcher.launch(missing.toTypedArray())
    }
    val cameras = remember(aps, bt, scan) { CameraFinder.all(scan?.devices.orEmpty(), aps, bt) }
    val classified = remember(bt) { bt.map { it to BtClassifier.classify(it) } }
    val trackers = classified.filter { it.second.tracker != null }
    val twins = remember(aps) { WifiAssessor.evilTwinObservations(aps, aps.firstOrNull { it.connected }?.ssid) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = NsColors.Cyan) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(44.dp).clip(CircleShape).background(NsColors.Cyan.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                        Icon(Icons.Rounded.Radar, null, tint = NsColors.Cyan)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Umgebung", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                        Text("WLAN-Netze, Bluetooth-Geräte, Tracker und Kameras in Funkreichweite – passiv erfasst.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (scanning) {
                    Button(onClick = { vm.stop() }, colors = ButtonDefaults.buttonColors(containerColor = NsColors.Red), modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Rounded.Stop, null); Spacer(Modifier.width(6.dp)); Text("Scan stoppen")
                    }
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)))
                } else Button(onClick = { startScan() }, colors = ButtonDefaults.buttonColors(containerColor = NsColors.Cyan), modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Rounded.Radar, null, tint = Color.Black); Spacer(Modifier.width(6.dp)); Text("Umgebung scannen", color = Color.Black, fontWeight = FontWeight.Bold)
                }
                Text(listOfNotNull(time(lastWifi)?.let { "WLAN: $it" }, time(lastBt)?.let { "Bluetooth: $it" }).joinToString(" · ").ifBlank { "Noch kein Scan in dieser Sitzung." },
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted, modifier = Modifier.padding(top = 6.dp))
                status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = NsColors.Amber, modifier = Modifier.padding(top = 4.dp)) }
                TextButton(onClick = { showLegal = !showLegal }) { Text(if (showLegal) "Rechtlicher Rahmen ausblenden" else "Rechtlicher Rahmen & Datenschutz") }
                if (showLegal) Text(
                    "• Passiv: Ausgewertet werden nur Funksignale, die jedes Gerät empfängt (WLAN-Beacons, Bluetooth-Advertisements). " +
                        "NetSentinel verbindet sich dabei mit keinem fremden Gerät.\n" +
                        "• Aktive Prüfungen (Ports, Dienste, Schwachstellen) gibt es nur für das verbundene, autorisierte Netz – fremde Netze werden nicht gescannt, " +
                        "keine Passwörter getestet, keine Verbindungen getrennt.\n" +
                        "• Kameras werden nur erkannt; Videostreams werden nie geöffnet.\n" +
                        "• Ergebnisse bleiben im Arbeitsspeicher; Exporte sind standardmäßig anonymisiert. Kennungen fremder Geräte sind personenbezogene Daten (DSGVO).",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted,
                )
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = tab == 0, onClick = { tab = 0 }, label = { Text("WLAN (${aps.size})") }, leadingIcon = { Icon(Icons.Rounded.Wifi, null, Modifier.size(18.dp)) })
                FilterChip(selected = tab == 1, onClick = { tab = 1 }, label = { Text("Bluetooth (${bt.size})") }, leadingIcon = { Icon(Icons.Rounded.Bluetooth, null, Modifier.size(18.dp)) })
                FilterChip(selected = tab == 2, onClick = { tab = 2 }, label = { Text("Kameras (${cameras.size})") }, leadingIcon = { Icon(Icons.Rounded.Videocam, null, Modifier.size(18.dp)) })
            }
        }
        when (tab) {
            0 -> {
                if (aps.isEmpty()) item { NeonCard { EmptyState(Icons.Rounded.Wifi, "Keine WLAN-Netze", "„Umgebung scannen“ tippen. Android benötigt dafür die Standortberechtigung und den eingeschalteten Standortdienst.") } }
                else {
                    item { ChannelCard(aps) }
                    items(aps, key = { it.bssid }) { ap ->
                        WifiApRow(ap, vm.c.ownMarkers.isOwnWifi(ap.ssid, ap.bssid) || own.contains("ssid:${ap.ssid}"), twins[ap.bssid].orEmpty().isNotEmpty()) { nav.navigate(Routes.wifiAp(ap.bssid)) }
                    }
                }
            }
            1 -> {
                if (trackers.isNotEmpty()) item {
                    NeonCard(accent = NsColors.RiskMedium) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.Warning, null, tint = NsColors.RiskMedium); Spacer(Modifier.width(8.dp))
                            Text("${trackers.size} Tracker in der Nähe", fontWeight = FontWeight.Bold)
                        }
                        trackers.forEach { (d, c) -> Text("• ${c.tracker!!.label} · ${d.rssi ?: "?"} dBm${BtAssessor.distanceMeters(d.rssi, d.txPower)?.let { " (≈ $it m)" } ?: ""}", style = MaterialTheme.typography.bodySmall) }
                        Text("Eigene Tracker als „Mein Gerät“ markieren. Fremde Tracker, die wiederholt an verschiedenen Orten auftauchen, mit der Tracker-Warnung von Android prüfen.",
                            style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                }
                if (bt.isEmpty()) item {
                    NeonCard { EmptyState(Icons.Rounded.Bluetooth, if (scanning) "Suche läuft …" else "Keine Bluetooth-Geräte", "Bluetooth muss eingeschaltet sein. Die Suche dauert etwa 12 Sekunden.") }
                } else items(classified, key = { it.first.address }) { (d, c) ->
                    BtRow(d, c.category, c.tracker != null, vm.c.ownMarkers.isOwnBt(d.address) || own.contains("bt:${d.address}")) { nav.navigate(Routes.btDevice(d.address)) }
                }
            }
            else -> {
                item {
                    NeonCard(accent = NsColors.Violet) {
                        Text("Kamera-Finder", fontWeight = FontWeight.Bold)
                        Text("Kombiniert Hinweise aus dem letzten autorisierten Netzwerk-Scan (RTSP, ONVIF, Hersteller), aus WLAN-Einrichtungsnetzen und aus Bluetooth. " +
                            "Nur Erkennung – Videostreams werden nie geöffnet, Zugangsdaten nie probiert.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                        if (scan == null) Text("Tipp: Für Netzwerk-Kameras zuerst einen Scan des eigenen Netzes durchführen.", style = MaterialTheme.typography.bodySmall, color = NsColors.Amber)
                    }
                }
                if (cameras.isEmpty()) item { NeonCard { EmptyState(Icons.Rounded.Videocam, "Keine Kamera-Hinweise", "Weder im letzten Netzwerk-Scan noch in der Funkumgebung wurden Kameras erkannt.") } }
                items(cameras, key = { "${it.source}-${it.identifier}" }) { cam -> CameraRow(cam, nav) }
            }
        }
        if (aps.isNotEmpty() || bt.isNotEmpty()) item {
            NeonCard(accent = NsColors.Outline) {
                SectionTitle("Bericht")
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("Anonymisieren (empfohlen)", modifier = Modifier.weight(1f)); Switch(anonymize, { anonymize = it })
                }
                OutlinedButton(onClick = { vm.share(cameras, anonymize) }, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Rounded.Share, null); Spacer(Modifier.width(6.dp)); Text("Umgebungsbericht teilen (Markdown)")
                }
                TextButton(onClick = { vm.clear() }) { Text("Ergebnisse verwerfen", color = NsColors.Red) }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

@Composable
private fun WifiApRow(ap: WifiAp, own: Boolean, twin: Boolean, onClick: () -> Unit) {
    val sec = ap.security
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(NsColors.Surface).clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(wifiIcon(ap.rssi), null, tint = securityColor(sec.security), modifier = Modifier.size(28.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(ap.displayName, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, color = if (ap.hidden) NsColors.Muted else NsColors.OnSurface)
            Text("${ap.bssid} · Kanal ${ap.channel ?: "?"} (${ap.band?.label ?: "?"})${ap.vendor?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.labelSmall,
                color = NsColors.Muted, maxLines = 1, overflow = TextOverflow.Ellipsis)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 4.dp)) {
                Pill(sec.security.label, securityColor(sec.security))
                if (sec.wps) Pill("WPS", NsColors.Amber)
                if (ap.connected) Pill("verbunden", NsColors.Green)
                if (own) Pill("eigen", NsColors.Violet)
                if (twin) Pill("Evil Twin?", NsColors.Red)
                if (WifiAssessor.cameraHotspotHint(ap) != null) Pill("Kamera?", NsColors.Magenta)
            }
        }
        Text("${ap.rssi} dBm", style = MaterialTheme.typography.labelMedium, color = NsColors.Muted)
    }
}

@Composable
private fun BtRow(d: BtDevice, cat: BtCategory, tracker: Boolean, own: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(NsColors.Surface).clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val color = if (tracker) NsColors.RiskMedium else NsColors.Cyan
        Box(Modifier.size(38.dp).clip(CircleShape).background(color.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) { Icon(btIcon(cat), null, tint = color) }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(d.name ?: "(ohne Namen)", fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, color = if (d.name == null) NsColors.Muted else NsColors.OnSurface)
            Text("${d.address} · ${d.transport.label}${BtClassifier.manufacturer(d)?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 4.dp)) {
                Pill(cat.label, if (tracker) NsColors.RiskMedium else NsColors.Muted)
                if (own) Pill("eigen", NsColors.Violet)
                if (d.bonded) Pill("gekoppelt", NsColors.Green)
            }
        }
        Column(horizontalAlignment = Alignment.End) {
            Text("${d.rssi ?: "?"} dBm", style = MaterialTheme.typography.labelMedium, color = NsColors.Muted)
            BtAssessor.distanceMeters(d.rssi, d.txPower)?.let { Text("≈ $it m", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
        }
    }
}

@Composable
private fun CameraRow(c: CameraCandidate, nav: NavHostController) {
    NeonCard(accent = when (c.confidence) { Confidence.HIGH -> NsColors.Magenta; Confidence.MEDIUM -> NsColors.Violet; Confidence.LOW -> NsColors.Outline }) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Rounded.Videocam, null, tint = NsColors.Magenta); Spacer(Modifier.width(8.dp))
            Column(Modifier.weight(1f)) {
                Text(c.label, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${c.source.label} · ${c.identifier}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
            }
            Pill(c.confidence.label, if (c.confidence == Confidence.HIGH) NsColors.Magenta else NsColors.Muted)
        }
        c.evidence.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
            when (c.source) {
                CameraSource.NETWORK -> {
                    c.deviceKey?.let { key -> OutlinedButton(onClick = { nav.navigate(Routes.device(key)) }) { Text("Details") } }
                    Button(onClick = { nav.navigate(Routes.scanTarget(c.identifier)) }) { Text("Gerät prüfen") }
                }
                CameraSource.WIFI -> OutlinedButton(onClick = { nav.navigate(Routes.wifiAp(c.identifier)) }) { Text("WLAN-Details") }
                CameraSource.BLUETOOTH -> OutlinedButton(onClick = { nav.navigate(Routes.btDevice(c.identifier)) }) { Text("Geräte-Details") }
            }
        }
    }
}

/** Wi-Fi analyser: one curve per network over the 2.4 GHz channels plus channel load and recommendation. */
@Composable
private fun ChannelCard(aps: List<WifiAp>) {
    var band by rememberSaveable { mutableStateOf(WifiBand.GHZ_2_4) }
    val bands = WifiBand.entries.filter { b -> aps.any { it.band == b } }
    val inBand = aps.filter { it.band == band }
    val best = remember(aps, band) { ChannelAnalyzer.recommend(aps, band).firstOrNull() }
    val measurer = rememberTextMeasurer()
    val palette = listOf(NsColors.Cyan, NsColors.Green, NsColors.Violet, NsColors.Magenta, NsColors.Amber, NsColors.Info, NsColors.RiskMedium, NsColors.Red)
    NeonCard(accent = NsColors.Outline) {
        SectionTitle("Kanalanalyse")
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            bands.forEach { b -> FilterChip(selected = band == b, onClick = { band = b }, label = { Text(b.label) }) }
        }
        val channels = when (band) {
            WifiBand.GHZ_2_4 -> (1..13).toList()
            else -> (inBand.mapNotNull { it.channel } + listOfNotNull(best?.channel)).distinct().sorted().ifEmpty { listOf(36) }
        }
        val minCh = channels.first() - if (band == WifiBand.GHZ_2_4) 2 else 4
        val maxCh = channels.last() + if (band == WifiBand.GHZ_2_4) 2 else 4
        Canvas(Modifier.fillMaxWidth().height(170.dp).padding(top = 8.dp)) {
            val bottom = size.height - 18f
            fun x(ch: Double) = ((ch - minCh) / (maxCh - minCh) * size.width).toFloat()
            fun y(rssi: Int) = bottom - ((rssi + 100).coerceIn(0, 70) / 70f) * (bottom - 10f)
            for (dbm in listOf(-90, -70, -50)) drawLine(NsColors.Outline, Offset(0f, y(dbm)), Offset(size.width, y(dbm)), strokeWidth = 1f)
            channels.forEach { ch ->
                val label = measurer.measure("$ch", TextStyle(fontSize = 9.sp, color = NsColors.Muted))
                drawText(label, topLeft = Offset(x(ch.toDouble()) - label.size.width / 2, bottom + 3f))
            }
            inBand.sortedBy { it.rssi }.forEachIndexed { i, ap ->
                val ch = ap.channel ?: return@forEachIndexed
                val width = ap.channelWidthMhz ?: 20
                val centerCh = ap.centerFrequencyMhz?.let { WifiChannels.channel(it) } ?: ch
                val half = if (band == WifiBand.GHZ_2_4) (if (width >= 40) 4.0 else 2.0) else (width / 10.0)
                val color = palette[(ap.ssid ?: ap.bssid).hashCode().mod(palette.size)]
                val top = y(ap.rssi)
                val path = Path().apply {
                    moveTo(x(centerCh - half), bottom)
                    quadraticTo(x(centerCh.toDouble()), 2 * top - bottom, x(centerCh + half), bottom)
                }
                drawPath(path, color.copy(alpha = 0.12f))
                drawPath(path, color, style = Stroke(width = 2.5f))
                if (i >= inBand.size - 6) {
                    val t = measurer.measure((ap.ssid ?: "verborgen").take(14), TextStyle(fontSize = 9.sp, color = color))
                    drawText(t, topLeft = Offset((x(centerCh.toDouble()) - t.size.width / 2).coerceIn(0f, size.width - t.size.width), (top - t.size.height - 2).coerceAtLeast(0f)))
                }
            }
        }
        best?.let {
            Text("Empfehlung ${band.label}: Kanal ${it.channel}${if (it.dfs) " (DFS)" else ""} – geringste Überlagerung (Auslastung ${it.load}).",
                style = MaterialTheme.typography.bodySmall, color = NsColors.Green)
        }
        Text("${inBand.size} Netze im ${band.label}-Band. Kanalwahl im eigenen Router; Nachbarnetze lassen sich nicht beeinflussen.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
    }
}

@Composable
private fun ObservationList(obs: List<EnvObservation>) {
    if (obs.isEmpty()) {
        Text("Keine Auffälligkeiten in den empfangenen Daten.", style = MaterialTheme.typography.bodySmall, color = NsColors.Green)
        return
    }
    obs.sortedByDescending { it.level.rank }.forEach { o ->
        Row(Modifier.padding(vertical = 4.dp)) {
            Box(Modifier.padding(top = 4.dp).size(10.dp).clip(CircleShape).background(obsColor(o.level)))
            Spacer(Modifier.width(8.dp))
            Column {
                Text("${o.title} · ${o.level.label}", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                Text(o.detail, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                o.advice?.let { Text("→ $it", style = MaterialTheme.typography.bodySmall, color = NsColors.Cyan) }
            }
        }
    }
}

@Composable
fun WifiApDetailScreen(bssid: String, nav: NavHostController, mainVm: MainViewModel) {
    val vm: EnvironmentViewModel = viewModel()
    val ctx = LocalContext.current
    val aps by vm.store.aps.collectAsStateWithLifecycle()
    val net by mainVm.network.collectAsStateWithLifecycle()
    val markers by vm.c.ownMarkers.state.collectAsStateWithLifecycle()
    val ap = aps.firstOrNull { it.bssid.equals(bssid, true) }
        ?: return Box(Modifier.padding(16.dp)) { NeonCard { EmptyState(Icons.Rounded.Wifi, "Netz nicht mehr in der Liste", "Bitte die Umgebung erneut scannen.") } }
    val own = markers.contains(vm.c.ownMarkers.wifiKey(ap.ssid, ap.bssid)) || markers.contains("bssid:${ap.bssid}")
    val sec = ap.security
    val connectedHere = net?.wifi?.let { w -> (w.bssid != null && w.bssid.equals(ap.bssid, true)) || (w.ssid != null && w.ssid == ap.ssid) } == true
    val twin = remember(aps) { WifiAssessor.evilTwinObservations(aps, net?.wifi?.ssid)[ap.bssid].orEmpty() }
    val siblings = aps.filter { !ap.hidden && it.ssid == ap.ssid && it.bssid != ap.bssid }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = securityColor(sec.security)) {
                Text(ap.displayName, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleLarge)
                Text(ap.bssid, style = MaterialTheme.typography.bodySmall.copy(fontFamily = Mono), color = NsColors.Muted)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 6.dp)) {
                    Pill(sec.security.label, securityColor(sec.security)); if (ap.connected || connectedHere) Pill("verbunden", NsColors.Green); if (own) Pill("eigenes Netz", NsColors.Violet)
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Hersteller (BSSID)", ap.vendor ?: "unbekannt bzw. virtuelle BSSID")
                InfoRow("Verschlüsselung", listOfNotNull(if (sec.ccmpOrGcmp) "AES (CCMP/GCMP)" else null, if (sec.tkip) "TKIP" else null).joinToString(" + ").ifBlank { "keine" })
                InfoRow("PMF (802.11w)", if (sec.pmfRequired) "erforderlich" else if (sec.pmfCapable) "optional" else "nicht angekündigt")
                InfoRow("WPS", if (sec.wps) "aktiv" else "nicht angekündigt", valueColor = if (sec.wps) NsColors.Amber else NsColors.OnSurface)
                InfoRow("Kanal", "${ap.channel ?: "?"} · ${ap.band?.label ?: "?"} · ${ap.channelWidthMhz ?: 20} MHz${ap.channel?.let { if (WifiChannels.isDfs(it) && ap.band == WifiBand.GHZ_5) " · DFS" else "" } ?: ""}")
                InfoRow("Frequenz", "${ap.frequencyMhz} MHz")
                InfoRow("Standard", ap.standard)
                InfoRow("Signal", "${ap.rssi} dBm (${WifiAssessor.signalLabel(ap.rssi)})")
                InfoRow("Capabilities", ap.capabilities, mono = true)
            }
        }
        item {
            NeonCard {
                SectionTitle(if (own || connectedHere) "Bewertung (eigenes Netz)" else "Passive Beobachtungen")
                ObservationList(WifiAssessor.observations(ap, own || connectedHere) + twin)
                if (!own && !connectedHere) Text("Bei fremden Netzen sind das reine Beobachtungen aus öffentlich ausgestrahlten Daten – keine Prüfung des Netzes.",
                    style = MaterialTheme.typography.labelSmall, color = NsColors.Muted, modifier = Modifier.padding(top = 6.dp))
            }
        }
        if (siblings.isNotEmpty()) item {
            NeonCard {
                SectionTitle("Weitere Access Points mit diesem Namen (${siblings.size})")
                siblings.forEach { s -> Text("${s.bssid} · Kanal ${s.channel} · ${s.rssi} dBm · ${s.security.security.label}${s.vendor?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.bodySmall) }
            }
        }
        item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Aktionen")
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(own, role = Role.Switch) { vm.setOwnWifi(ap, it) }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Eigenes bzw. autorisiertes Netz")
                        Text("Hinweise werden dann als Handlungsempfehlungen formuliert.", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                    }
                    Switch(own, onCheckedChange = null)
                }
                OutlinedButton(onClick = { nav.navigate(Routes.authorizations(ap.ssid)) }, modifier = Modifier.fillMaxWidth()) { Text("Auftrag für dieses Netz dokumentieren") }
                OutlinedButton(onClick = {
                    val i = if (Build.VERSION.SDK_INT >= 29) Intent(Settings.Panel.ACTION_WIFI) else Intent(Settings.ACTION_WIFI_SETTINGS)
                    runCatching { ctx.startActivity(i) }
                }, modifier = Modifier.fillMaxWidth()) { Text("Mit diesem Netz verbinden (WLAN-Einstellungen)") }
                Text("Die Anmeldung erfolgt über Android – NetSentinel sieht und speichert keine WLAN-Passwörter.", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                Button(onClick = { nav.navigate(Routes.scan()) }, enabled = connectedHere, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text("Autorisierten Netzwerk-Scan starten") }
                Text(
                    if (connectedHere) "Der Scan-Dialog übernimmt das lokale Netz; dort bestätigen Sie die Berechtigung oder wählen einen dokumentierten Auftrag."
                    else "Aktive Prüfungen (Ports, Dienste, Schwachstellen) sind nur im verbundenen Netz und nur mit Berechtigung des Betreibers möglich. Für fremde Netze zeigt NetSentinel ausschließlich die passive Bewertung.",
                    style = MaterialTheme.typography.labelSmall, color = NsColors.Muted,
                )
            }
        }
    }
}

@Composable
fun BtDeviceDetailScreen(address: String) {
    val vm: EnvironmentViewModel = viewModel()
    val bt by vm.store.bt.collectAsStateWithLifecycle()
    val gatt by vm.gatt.collectAsStateWithLifecycle()
    val markers by vm.c.ownMarkers.state.collectAsStateWithLifecycle()
    var confirm by remember { mutableStateOf(false) }
    val d = bt.firstOrNull { it.address.equals(address, true) }
        ?: return Box(Modifier.padding(16.dp)) { NeonCard { EmptyState(Icons.Rounded.Bluetooth, "Gerät nicht mehr in der Liste", "Bitte die Umgebung erneut scannen.") } }
    val c = remember(d) { BtClassifier.classify(d) }
    val own = markers.contains(vm.c.ownMarkers.btKey(d.address))
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = if (c.tracker != null) NsColors.RiskMedium else NsColors.Cyan) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(btIcon(c.category), null, tint = NsColors.Cyan, modifier = Modifier.size(32.dp)); Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(d.name ?: "(ohne Namen)", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleLarge)
                        Text(d.address, style = MaterialTheme.typography.bodySmall.copy(fontFamily = Mono), color = NsColors.Muted)
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 6.dp)) {
                    Pill(c.category.label, NsColors.Cyan); Pill(c.confidence.label, NsColors.Muted)
                    c.tracker?.let { Pill("Tracker", NsColors.RiskMedium) }; if (own) Pill("mein Gerät", NsColors.Violet); if (d.bonded) Pill("gekoppelt", NsColors.Green)
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Funk", d.transport.label)
                InfoRow("Adresstyp", d.addressType.label)
                InfoRow("Signal", "${d.rssi ?: "?"} dBm${BtAssessor.distanceMeters(d.rssi, d.txPower)?.let { " · ≈ $it m (grobe Schätzung)" } ?: ""}")
                d.txPower?.let { InfoRow("Sendeleistung", "$it dBm") }
                InfoRow("Hersteller", BtClassifier.manufacturer(d))
                d.vendor?.let { InfoRow("Hersteller (MAC)", it) }
                d.classOfDevice?.let { InfoRow("Gerätklasse", "0x%04X".format(it)) }
                d.appearance?.let { a -> InfoRow("Erscheinungsbild", "0x%04X${BtKnown.APPEARANCE[a shr 6]?.let { " · $it" } ?: ""}".format(a)) }
                if (d.serviceUuids.isNotEmpty()) InfoRow("Dienste", d.serviceUuids.take(8).joinToString { BtUuid.label(it) })
                d.manufacturerData.entries.take(3).forEach { (id, hex) -> InfoRow("Herstellerdaten", "${BtKnown.COMPANIES[id] ?: "0x%04X".format(id)}: ${hex.take(32)}${if (hex.length > 32) "…" else ""}", mono = true) }
                d.connectable?.let { InfoRow("Verbindbar", if (it) "ja" else "nein") }
                InfoRow("Empfangen", "${d.seenCount}× · zuletzt ${time(d.lastSeenMs)}")
            }
        }
        item {
            NeonCard {
                SectionTitle("Einordnung")
                c.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted) }
                if (c.reasons.isEmpty()) Text("Das Gerät sendet zu wenige Merkmale für eine Einordnung.", style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                Spacer(Modifier.height(6.dp))
                SectionTitle(if (own) "Hinweise (mein Gerät)" else "Passive Beobachtungen")
                ObservationList(BtAssessor.observations(d, c, own))
            }
        }
        item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Aktionen")
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(own, role = Role.Switch) { vm.setOwnBt(d.address, it) }, verticalAlignment = Alignment.CenterVertically) {
                    Text("Mein Gerät", modifier = Modifier.weight(1f)); Switch(own, onCheckedChange = null)
                }
                val canGatt = d.transport != BtTransport.CLASSIC && d.connectable != false
                Button(onClick = { confirm = true }, enabled = canGatt && gatt !is GattUi.Running, modifier = Modifier.fillMaxWidth()) { Text("Geräteinformationen auslesen (nur eigene Geräte)") }
                Text(if (canGatt) "Liest Hersteller, Modell, Firmware- und Hardware-Version sowie den Akkustand – nur lesend, ohne Kopplung."
                    else "Nur für verbindbare Bluetooth-LE-Geräte möglich.", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
                when (val g = gatt) {
                    GattUi.Running -> LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp))
                    is GattUi.Done -> {
                        Spacer(Modifier.height(8.dp))
                        g.info.error?.let { Text(it, color = NsColors.Red, style = MaterialTheme.typography.bodySmall) }
                        g.info.values.forEach { (k, v) -> InfoRow(k, v, mono = k == "System-ID") }
                        if (g.info.values.any { it.first.startsWith("Firmware") || it.first.startsWith("Software") }) Text(
                            "Firmware-Stand mit den Sicherheitshinweisen des Herstellers abgleichen und Updates einspielen.", style = MaterialTheme.typography.labelSmall, color = NsColors.Cyan)
                        if (g.info.services.isNotEmpty()) InfoRow("GATT-Dienste", g.info.services.joinToString())
                        g.info.notes.forEach { Text("• $it", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted) }
                    }
                    GattUi.Idle -> {}
                }
            }
        }
    }
    if (confirm) {
        var ok by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("Geräteinformationen auslesen") },
            text = {
                Column {
                    Text("NetSentinel baut eine kurze Bluetooth-Verbindung auf und liest nur standardisierte Geräteinformationen. Es wird nichts geschrieben und nicht gekoppelt. " +
                        "Fordert Android eine Kopplung an, bitte abbrechen.", style = MaterialTheme.typography.bodySmall)
                    Row(Modifier.fillMaxWidth().padding(top = 8.dp).toggleable(ok, role = Role.Checkbox) { ok = it }, verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(ok, onCheckedChange = null); Spacer(Modifier.width(8.dp))
                        Text("Das Gerät gehört mir bzw. ich bin zur Prüfung berechtigt.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = { TextButton(enabled = ok, onClick = { confirm = false; vm.readGatt(d.address) }) { Text("Auslesen") } },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Abbrechen") } },
        )
    }
}
