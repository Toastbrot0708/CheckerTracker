package com.netsentinel.app.scan

import android.content.Context
import android.content.Intent
import android.os.Build
import com.netsentinel.app.AppContainer
import com.netsentinel.app.BuildConfig
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.app.root.AndroidPrivilegedOps
import com.netsentinel.core.cve.CveDataSource
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ScanStatus
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.scan.IcmpPinger
import com.netsentinel.core.scan.NeighborEntry
import com.netsentinel.core.scan.NmapRunner
import com.netsentinel.core.scan.PrivilegedOps
import com.netsentinel.core.scan.ScanConfig
import com.netsentinel.core.scan.ScanEnvironment
import com.netsentinel.core.scan.ScanOrchestrator
import com.netsentinel.core.scan.ScanProgress
import com.netsentinel.core.scan.SelfAuditInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Platform implementation of the scan engine's environment. */
class AndroidScanEnvironment(private val c: AppContainer, private val useRoot: Boolean, private val useNmap: Boolean) : ScanEnvironment {
    private val priv: AndroidPrivilegedOps? = if (useRoot) c.root.privilegedOps() as? AndroidPrivilegedOps else null

    override suspend fun networkInfo(): NetworkInfo {
        val base = c.networkInfo.current()
        val mac = base.interfaceName?.let { iface -> priv?.interfaceMac(iface) }
        return if (mac != null) base.copy(ownMac = mac) else base
    }

    override val pinger: IcmpPinger = c.pinger
    override suspend fun neighborsUnprivileged(): List<NeighborEntry> = c.networkInfo.neighborsUnprivileged()
    override val privileged: PrivilegedOps? get() = priv
    override val nmap: NmapRunner? get() = if (useNmap) c.root.nmapRunner() else null
    override val cve: CveDataSource get() = c.cve
    override fun vendorForMac(mac: String): String? = c.oui.vendor(mac)
    override fun acquireMulticast(): AutoCloseable = c.multicast.acquire()
    override suspend fun wifiDetails(): WifiDetails? = c.networkInfo.wifiDetails()
    override suspend fun selfAudit(): SelfAuditInfo? = c.selfAudit.collect(priv, c.root.state.value.granted, c.root.state.value.solution.label.takeIf { c.root.state.value.granted })
    override suspend fun knownDeviceKeys(): Set<String> = c.scans.knownKeys()
    override val appVersion: String = BuildConfig.VERSION_NAME
    override fun log(message: String) {}
}

sealed class ScanUiState {
    data object Idle : ScanUiState()
    data class Running(val config: ScanConfig, val progress: ScanProgress?) : ScanUiState()
    data class Finished(val scanId: Long, val status: ScanStatus, val mode: ScanMode) : ScanUiState()
    data class Failed(val message: String) : ScanUiState()
}

/** Single entry point for starting/cancelling scans; the actual work runs inside [ScanService]. */
class ScanController(private val context: Context, private val c: AppContainer) {
    private val _state = MutableStateFlow<ScanUiState>(ScanUiState.Idle)
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    @Volatile private var orchestrator: ScanOrchestrator? = null
    @Volatile var pendingConfig: ScanConfig? = null
        private set
    @Volatile var pendingBaseline: Long? = null
        private set

    val isRunning: Boolean get() = _state.value is ScanUiState.Running

    fun start(config: ScanConfig, baselineScanId: Long? = null) {
        if (isRunning) return
        pendingConfig = config
        pendingBaseline = baselineScanId
        _state.value = ScanUiState.Running(config, null)
        val i = Intent(context, ScanService::class.java)
        if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
    }

    fun cancel() {
        orchestrator?.cancel()
        c.audit.log(AuditLogger.SCAN, "Scan vom Nutzer abgebrochen")
    }

    fun acknowledge() {
        if (!isRunning) _state.value = ScanUiState.Idle
    }

    /** Called by the service on a background coroutine. */
    suspend fun execute(onProgress: (ScanProgress) -> Unit): ScanResult? {
        val config = pendingConfig ?: return null
        val settings = c.settings.state.value
        val env = AndroidScanEnvironment(c, useRoot = settings.useRoot && c.root.state.value.granted, useNmap = config.useNmap)
        val orch = ScanOrchestrator(env)
        orchestrator = orch
        c.audit.log(AuditLogger.SCAN, "${config.mode.label} gestartet", "Ziele: ${config.targets.joinToString()} · Geschwindigkeit: ${config.speed.label} · Root: ${env.privileged != null}")
        return try {
            c.cve.ensureSeeded()
            val baseline = pendingBaseline?.let { c.scans.load(it) }
            val result = orch.run(config, baseline) { p ->
                _state.value = ScanUiState.Running(config, p)
                onProgress(p)
            }
            val id = c.scans.save(result)
            c.audit.log(AuditLogger.SCAN, "${config.mode.label} beendet: ${result.status.label}", "Geräte ${result.stats.devices}, Befunde ${result.stats.findings}, Score ${result.score?.value}", result.status != ScanStatus.FAILED)
            _state.value = ScanUiState.Finished(id, result.status, result.mode)
            result.copy(id = id)
        } catch (e: Exception) {
            c.audit.log(AuditLogger.SCAN, "Scan fehlgeschlagen", e.message, success = false)
            _state.value = ScanUiState.Failed(e.message ?: e.javaClass.simpleName)
            null
        } finally {
            orchestrator = null
            pendingConfig = null
        }
    }
}
