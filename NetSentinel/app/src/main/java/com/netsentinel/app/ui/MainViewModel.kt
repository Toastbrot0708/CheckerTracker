package com.netsentinel.app.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.netsentinel.app.NetSentinelApp
import com.netsentinel.app.data.cve.Enrichment
import com.netsentinel.app.data.db.ScanSummary
import com.netsentinel.app.data.repo.AppSettings
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.app.report.ExportFormat
import com.netsentinel.app.scan.ScanUiState
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.net.ScopeValidation
import com.netsentinel.core.net.ScopeValidator
import com.netsentinel.core.scan.ScanComparison
import com.netsentinel.core.scan.ScanConfig
import com.netsentinel.core.scan.ScanDiff
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(app: Application) : AndroidViewModel(app) {
    val c = (app as NetSentinelApp).container

    val settings: StateFlow<AppSettings> = c.settings.state
    val scanState: StateFlow<ScanUiState> = c.scanController.state
    val rootState = c.root.state
    val dbState = c.cve.state
    val updateState = c.cveUpdater.state
    val summaries: StateFlow<List<ScanSummary>> = c.scans.observeSummaries().stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())
    val auditLog = c.audit.observe().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val scopes = c.scans.observeScopes().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _current = MutableStateFlow<ScanResult?>(null)
    /** The scan currently shown in dashboard/topology/devices/findings (defaults to the latest). */
    val current: StateFlow<ScanResult?> = _current.asStateFlow()
    private val _previous = MutableStateFlow<ScanResult?>(null)
    val comparison: StateFlow<ScanComparison?> = MutableStateFlow<ScanComparison?>(null).also { flow ->
        viewModelScope.launch {
            _current.collectLatest { cur ->
                val prev = cur?.let { withContext(Dispatchers.IO) { c.scans.previous(it.startedAt) } }
                _previous.value = prev
                flow.value = if (cur != null && prev != null) ScanDiff.compare(prev, cur) else null
            }
        }
    }
    private var pinnedId: Long? = null

    private val _network = MutableStateFlow<NetworkInfo?>(null)
    val network: StateFlow<NetworkInfo?> = _network.asStateFlow()

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val messages = _messages.asSharedFlow()
    private val _intents = MutableSharedFlow<Intent>(extraBufferCapacity = 4)
    val intents = _intents.asSharedFlow()

    val scoreHistory: StateFlow<List<Pair<Long, Int>>> = summaries.map { list ->
        list.filter { it.score != null && it.mode != "PASSIVE" && it.mode != "QUICK" }.sortedBy { it.startedAt }.takeLast(20).map { it.startedAt to it.score!! }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    init {
        viewModelScope.launch {
            summaries.map { it.firstOrNull()?.id }.distinctUntilChanged().collect { latestId ->
                if (pinnedId == null && latestId != null) _current.value = c.scans.load(latestId)
                if (latestId == null) _current.value = null
            }
        }
        viewModelScope.launch {
            c.scanController.state.collect { s -> if (s is ScanUiState.Finished) { pinnedId = null; _current.value = c.scans.load(s.scanId) } }
        }
        refreshNetwork()
    }

    fun refreshNetwork() = viewModelScope.launch(Dispatchers.IO) { _network.value = runCatching { c.networkInfo.current() }.getOrNull() }

    fun showScan(id: Long) = viewModelScope.launch { pinnedId = id; _current.value = c.scans.load(id) }
    fun showLatest() = viewModelScope.launch { pinnedId = null; _current.value = c.scans.latest() }

    fun toast(msg: String) { _messages.tryEmit(msg) }

    // ------------------------------------------------------------------------------------------ settings
    fun updateSettings(block: (AppSettings) -> AppSettings) {
        c.settings.update(block)
        c.audit.log(AuditLogger.SETTINGS, "Einstellungen geändert")
    }

    fun completeOnboarding() = updateSettings { it.copy(onboardingDone = true) }

    // ------------------------------------------------------------------------------------------ scope & scan
    fun defaultTargets(net: NetworkInfo? = _network.value): List<String> = listOfNotNull(net?.ipv4Subnet)

    fun validate(targets: List<String>): ScopeValidation {
        val net = _network.value
        return ScopeValidator.validate(targets, listOfNotNull(net?.ipv4Subnet?.let { Ipv4Cidr.parse(it) }), net?.ipv6Prefixes.orEmpty().mapNotNull { Ipv6Prefix.parse(it) })
    }

    fun startScan(config: ScanConfig, baselineId: Long? = null) {
        val v = validate(config.targets)
        if (v.guard == null) { toast(v.errors.joinToString("\n")); return }
        updateSettings { it.copy(lastScopeTargets = config.targets) }
        viewModelScope.launch { config.targets.forEach { t -> runCatching { c.scans.addScope(t, "Bestätigt für ${config.mode.label}") } } }
        c.scanController.start(config, baselineId)
    }

    fun cancelScan() = c.scanController.cancel()
    fun acknowledgeScan() = c.scanController.acknowledge()
    fun deleteScope(id: Long) = viewModelScope.launch { c.scans.deleteScope(id) }

    // ------------------------------------------------------------------------------------------ root
    fun requestRoot() = viewModelScope.launch(Dispatchers.IO) {
        val ok = c.root.requestAccess()
        toast(if (ok) "Root-Zugriff erteilt" else "Root-Zugriff nicht verfügbar oder verweigert")
    }

    fun redetectRoot() = viewModelScope.launch(Dispatchers.IO) { c.root.detect() }
    fun locateNmap(path: String?) = viewModelScope.launch(Dispatchers.IO) {
        val p = c.root.locateNmap(path)
        toast(if (p != null) "nmap gefunden: $p" else "nmap wurde nicht gefunden")
        if (p != null) updateSettings { it.copy(nmapPath = p) }
    }

    // ------------------------------------------------------------------------------------------ findings/devices
    fun setFindingState(id: String, state: FindingUserState) = viewModelScope.launch {
        c.scans.setFindingState(id, state)
        _current.value?.let { cur -> _current.value = cur.copy(findings = cur.findings.map { if (it.id == id) it.copy(userState = state) else it }) }
        c.audit.log(AuditLogger.SCAN, "Befund $id als \"${state.label}\" markiert")
    }

    fun setDeviceLabel(key: String, label: String?) = viewModelScope.launch {
        c.scans.setDeviceLabel(key, label)
        _current.value?.let { cur -> _current.value = cur.copy(devices = cur.devices.map { if (it.key == key) it.copy(userLabel = label?.takeIf { l -> l.isNotBlank() }) else it }) }
    }

    fun setDeviceTrusted(key: String, trusted: Boolean) = viewModelScope.launch {
        c.scans.setDeviceTrusted(key, trusted)
        _current.value?.let { cur -> _current.value = cur.copy(devices = cur.devices.map { if (it.key == key) it.copy(trusted = trusted) else it }) }
    }

    private val _enrichment = MutableStateFlow<Map<String, Enrichment>>(emptyMap())
    val enrichment: StateFlow<Map<String, Enrichment>> = _enrichment.asStateFlow()
    private val _enriching = MutableStateFlow<Set<String>>(emptySet())
    val enriching: StateFlow<Set<String>> = _enriching.asStateFlow()

    fun enrich(cveId: String, force: Boolean = false) {
        if (!settings.value.onlineEnrichment) { toast("Online-Abfragen sind in den Einstellungen deaktiviert"); return }
        viewModelScope.launch {
            _enriching.value = _enriching.value + cveId
            runCatching { c.cveUpdater.enrich(cveId, force) }.onSuccess { e -> _enrichment.value = _enrichment.value + (cveId to e) }.onFailure { toast("Abruf fehlgeschlagen: ${it.message}") }
            _enriching.value = _enriching.value - cveId
        }
    }

    // ------------------------------------------------------------------------------------------ database
    fun updateDatabase(nvd: Boolean = true) = viewModelScope.launch {
        c.cve.ensureSeeded()
        c.cveUpdater.updateAll(nvd = nvd)
        toast(c.cveUpdater.state.value.step)
    }

    fun setNvdKey(key: String?) { c.settings.nvdApiKey = key?.trim(); toast(if (key.isNullOrBlank()) "NVD-API-Schlüssel entfernt" else "NVD-API-Schlüssel verschlüsselt gespeichert") }

    // ------------------------------------------------------------------------------------------ history
    fun deleteScan(id: Long) = viewModelScope.launch {
        c.scans.delete(id)
        c.audit.log(AuditLogger.SCAN, "Scan #$id gelöscht")
        if (_current.value?.id == id) showLatest()
    }

    fun deleteAllData() = viewModelScope.launch {
        c.scans.deleteAll(); c.audit.clear(); _current.value = null
        c.audit.log(AuditLogger.SETTINGS, "Alle Scan-Daten und Protokolle gelöscht")
        toast("Alle Scan-Daten gelöscht")
    }

    suspend fun loadScan(id: Long) = c.scans.load(id)
    suspend fun compare(a: Long, b: Long): ScanComparison? {
        val x = c.scans.load(a) ?: return null
        val y = c.scans.load(b) ?: return null
        return if (x.startedAt <= y.startedAt) ScanDiff.compare(x, y) else ScanDiff.compare(y, x)
    }

    // ------------------------------------------------------------------------------------------ exports
    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    fun exportTo(uri: Uri, scan: ScanResult, f: ExportFormat, anonymize: Boolean) = viewModelScope.launch {
        _busy.value = true
        runCatching {
            val payload = c.exports.render(scan, f, anonymize, comparison.value?.takeIf { it.newerId == scan.id })
            c.exports.writeTo(uri, payload)
        }.onSuccess { toast("${f.label} gespeichert") }.onFailure { toast("Export fehlgeschlagen: ${it.message}") }
        _busy.value = false
    }

    fun share(scan: ScanResult, f: ExportFormat, anonymize: Boolean) = viewModelScope.launch {
        _busy.value = true
        runCatching {
            val payload = c.exports.render(scan, f, anonymize, comparison.value?.takeIf { it.newerId == scan.id })
            c.exports.shareIntent(payload)
        }.onSuccess { _intents.tryEmit(it) }.onFailure { toast("Teilen fehlgeschlagen: ${it.message}") }
        _busy.value = false
    }

    fun copyBrief(scan: ScanResult, anonymize: Boolean) = viewModelScope.launch {
        val text = c.exports.brief(scan, anonymize, comparison.value?.takeIf { it.newerId == scan.id })
        c.exports.copyToClipboard("Claude Remediation Brief", text)
        toast("Claude Remediation Brief kopiert (${text.length} Zeichen)")
    }

    suspend fun briefPreview(scan: ScanResult, anonymize: Boolean): String = c.exports.brief(scan, anonymize, comparison.value?.takeIf { it.newerId == scan.id })

    fun fileName(scan: ScanResult, f: ExportFormat) = c.exports.fileName(scan, f)
}
