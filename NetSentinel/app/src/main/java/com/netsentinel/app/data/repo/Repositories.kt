package com.netsentinel.app.data.repo

import android.content.Context
import com.netsentinel.app.data.db.AppDatabase
import com.netsentinel.app.data.db.AuditEntity
import com.netsentinel.app.data.db.FindingStateEntity
import com.netsentinel.app.data.db.KnownDeviceEntity
import com.netsentinel.app.data.db.ScanEntity
import com.netsentinel.app.data.db.ScanSummary
import com.netsentinel.app.data.db.AuthorizationEntity
import com.netsentinel.app.data.db.ScopeEntity
import com.netsentinel.app.data.db.SecretStore
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.scan.SpeedProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** Transparent, local audit log of all security relevant actions (root commands, scans, exports, updates). */
class AuditLogger(private val db: AppDatabase) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun log(category: String, message: String, detail: String? = null, success: Boolean = true) {
        scope.launch { runCatching { db.audit().insert(AuditEntity(ts = System.currentTimeMillis(), category = category, message = message.take(500), detail = detail?.take(4000), success = success)) } }
    }

    fun observe() = db.audit().observe()
    suspend fun clear() = db.audit().deleteAll()
    suspend fun prune(days: Int = 90) = db.audit().prune(System.currentTimeMillis() - days * 86_400_000L)

    companion object {
        const val ROOT = "Root"
        const val SCAN = "Scan"
        const val EXPORT = "Export"
        const val DB = "Datenbank"
        const val NETWORK = "Netzwerk"
        const val SETTINGS = "Einstellungen"
        const val TOOLS = "Werkzeuge"
        const val ENVIRONMENT = "Umgebung"
        const val AUTHORIZATION = "Autorisierung"
    }
}

data class AppSettings(
    val onboardingDone: Boolean = false,
    val defaultMode: ScanMode = ScanMode.STANDARD,
    val speed: SpeedProfile = SpeedProfile.NORMAL,
    val anonymizeExports: Boolean = false,
    val onlineEnrichment: Boolean = true,
    val useRoot: Boolean = true,
    /** Root was explicitly granted once → the root session is restored silently on the next app start. */
    val rootGranted: Boolean = false,
    val useNmap: Boolean = false,
    val nmapPath: String? = null,
    val lastScopeTargets: List<String> = emptyList(),
    val dynamicColor: Boolean = false,
)

/** Plain (non-secret) settings in private SharedPreferences; secrets go to [SecretStore]. */
class SettingsRepository(context: Context, private val secrets: SecretStore) {
    private val prefs = context.getSharedPreferences("netsentinel_settings", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(load())
    val state: StateFlow<AppSettings> = _state.asStateFlow()

    private fun load() = AppSettings(
        onboardingDone = prefs.getBoolean("onboarding", false),
        defaultMode = runCatching { ScanMode.valueOf(prefs.getString("mode", ScanMode.STANDARD.name)!!) }.getOrDefault(ScanMode.STANDARD),
        speed = runCatching { SpeedProfile.valueOf(prefs.getString("speed", SpeedProfile.NORMAL.name)!!) }.getOrDefault(SpeedProfile.NORMAL),
        anonymizeExports = prefs.getBoolean("anonymize", false),
        onlineEnrichment = prefs.getBoolean("online", true),
        useRoot = prefs.getBoolean("useRoot", true),
        rootGranted = prefs.getBoolean("rootGranted", false),
        useNmap = prefs.getBoolean("useNmap", false),
        nmapPath = prefs.getString("nmapPath", null),
        lastScopeTargets = prefs.getString("scope", "")!!.split('\n').filter { it.isNotBlank() },
    )

    fun update(block: (AppSettings) -> AppSettings) {
        val n = block(_state.value)
        prefs.edit()
            .putBoolean("onboarding", n.onboardingDone)
            .putString("mode", n.defaultMode.name)
            .putString("speed", n.speed.name)
            .putBoolean("anonymize", n.anonymizeExports)
            .putBoolean("online", n.onlineEnrichment)
            .putBoolean("useRoot", n.useRoot)
            .putBoolean("rootGranted", n.rootGranted)
            .putBoolean("useNmap", n.useNmap)
            .putString("nmapPath", n.nmapPath)
            .putString("scope", n.lastScopeTargets.joinToString("\n"))
            .apply()
        _state.value = n
    }

    var nvdApiKey: String?
        get() = secrets.getSecret("nvd_api_key")
        set(v) = secrets.putSecret("nvd_api_key", v)
}

/** Persists scan results (gzip-compressed JSON inside the encrypted database). */
class ScanRepository(private val db: AppDatabase) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun observeSummaries(): Flow<List<ScanSummary>> = db.scans().observeSummaries()
    suspend fun summaries() = db.scans().summaries()

    private fun encode(scan: ScanResult): ByteArray {
        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { it.write(json.encodeToString(ScanResult.serializer(), scan).toByteArray()) }
        return bos.toByteArray()
    }

    private fun decode(id: Long, blob: ByteArray): ScanResult {
        val text = GZIPInputStream(ByteArrayInputStream(blob)).use { it.readBytes().toString(Charsets.UTF_8) }
        return json.decodeFromString(ScanResult.serializer(), text).copy(id = id)
    }

    suspend fun save(scan: ScanResult): Long = withContext(Dispatchers.IO) {
        val e = ScanEntity(
            startedAt = scan.startedAt, finishedAt = scan.finishedAt, mode = scan.mode.name, status = scan.status.name,
            scope = scan.scope.targets.joinToString(", "), score = scan.score?.value, coverage = scan.score?.coveragePercent,
            devices = scan.stats.devices, openPorts = scan.stats.openTcpPorts + scan.stats.openUdpPorts, findings = scan.stats.findings,
            criticalCves = scan.stats.criticalCves, kevCount = scan.stats.kevCount,
            networkLabel = scan.network.wifi?.ssid ?: scan.network.ipv4Subnet, snapshot = encode(scan),
        )
        val id = db.scans().insert(e)
        rememberDevices(scan.devices, scan.startedAt)
        id
    }

    suspend fun load(id: Long): ScanResult? = withContext(Dispatchers.IO) {
        db.scans().get(id)?.let { applyUserStates(decode(it.id, it.snapshot)) }
    }

    suspend fun latest(): ScanResult? = withContext(Dispatchers.IO) { db.scans().latest()?.let { applyUserStates(decode(it.id, it.snapshot)) } }
    suspend fun previous(before: Long): ScanResult? = withContext(Dispatchers.IO) { db.scans().previous(before)?.let { decode(it.id, it.snapshot) } }
    suspend fun delete(id: Long) = db.scans().delete(id)
    suspend fun deleteAll() { db.scans().deleteAll(); db.knownDevices().deleteAll() }
    suspend fun setLabel(id: Long, label: String?) = db.scans().setLabel(id, label)

    private suspend fun applyUserStates(scan: ScanResult): ScanResult {
        val states = db.findingStates().all().associateBy { it.findingId }
        val known = db.knownDevices().all().associateBy { it.key }
        if (states.isEmpty() && known.none { it.value.label != null || it.value.trusted }) return scan
        return scan.copy(
            findings = scan.findings.map { f -> states[f.id]?.let { s -> f.copy(userState = runCatching { FindingUserState.valueOf(s.state) }.getOrDefault(FindingUserState.OPEN)) } ?: f },
            devices = scan.devices.map { d -> known[d.key]?.let { k -> d.copy(userLabel = k.label ?: d.userLabel, trusted = k.trusted) } ?: d },
        )
    }

    suspend fun setFindingState(id: String, state: FindingUserState, note: String? = null) {
        if (state == FindingUserState.OPEN) db.findingStates().delete(id)
        else db.findingStates().upsert(FindingStateEntity(id, state.name, note, System.currentTimeMillis()))
    }

    fun observeFindingStates() = db.findingStates().observe()

    private suspend fun rememberDevices(devices: List<Device>, ts: Long) {
        val existing = db.knownDevices().all().associateBy { it.key }
        db.knownDevices().upsert(devices.filter { DeviceRole.THIS_DEVICE !in it.roles }.map { d ->
            val e = existing[d.key]
            KnownDeviceEntity(d.key, e?.firstSeen ?: ts, ts, d.primaryAddress, d.mac, d.vendor, d.type.value.name, e?.label, e?.trusted ?: false)
        })
    }

    suspend fun knownKeys(): Set<String> = db.knownDevices().keys().toSet()
    suspend fun setDeviceLabel(key: String, label: String?) = db.knownDevices().setLabel(key, label?.takeIf { it.isNotBlank() })
    suspend fun setDeviceTrusted(key: String, trusted: Boolean) = db.knownDevices().setTrusted(key, trusted)
    fun observeKnownDevices() = db.knownDevices().observe()

    // Authorised scopes
    fun observeScopes() = db.scopes().observe()
    suspend fun addScope(target: String, note: String?) = db.scopes().insert(ScopeEntity(target = target, note = note, confirmedAt = System.currentTimeMillis()))
    suspend fun deleteScope(id: Long) = db.scopes().delete(id)

    // Documented authorisations (client, reference, scope, validity)
    fun observeAuthorizations() = db.authorizations().observe()
    suspend fun saveAuthorization(a: AuthorizationEntity) = db.authorizations().upsert(a)
    suspend fun deleteAuthorization(id: Long) = db.authorizations().delete(id)
}
