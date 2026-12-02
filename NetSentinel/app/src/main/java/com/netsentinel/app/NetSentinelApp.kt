package com.netsentinel.app

import android.app.Application
import android.content.Context
import com.netsentinel.app.data.cve.CveRepository
import com.netsentinel.app.data.cve.CveUpdater
import com.netsentinel.app.data.db.AppDatabase
import com.netsentinel.app.data.db.SecretStore
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.app.data.repo.ScanRepository
import com.netsentinel.app.data.repo.SettingsRepository
import com.netsentinel.app.platform.AndroidIcmpPinger
import com.netsentinel.app.platform.MulticastLockHolder
import com.netsentinel.app.platform.NetworkInfoProvider
import com.netsentinel.app.platform.OuiDatabase
import com.netsentinel.app.platform.SelfAuditProvider
import com.netsentinel.app.report.ExportManager
import com.netsentinel.app.root.RootManager
import com.netsentinel.app.scan.ScanController
import com.netsentinel.app.scan.ScanService
import com.netsentinel.app.data.repo.EnvironmentStore
import com.netsentinel.app.platform.BluetoothSurveyProvider
import com.netsentinel.app.platform.GattInfoReader
import com.netsentinel.app.platform.OwnMarkers
import com.netsentinel.app.platform.WifiSurveyProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

open class NetSentinelApp : Application() {
    lateinit var container: AppContainer
        private set

    /** Overridable for JVM UI tests (in-memory database without SQLCipher/Keystore). */
    protected open fun createContainer(): AppContainer = AppContainer(this)

    protected open fun startupTasks() {
        container.appScope.launch {
            container.root.detect()
            container.cve.ensureSeeded()
            container.audit.prune(90)
        }
    }

    override fun onCreate() {
        super.onCreate()
        container = createContainer()
        ScanService.createChannel(this)
        startupTasks()
    }
}

/** Manual dependency container (no reflection-based DI framework → smaller attack surface, faster start). */
class AppContainer(val context: Context, private val testMode: Boolean = false) {
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val secrets by lazy { SecretStore(context) }
    val db: AppDatabase by lazy { if (testMode) AppDatabase.inMemory(context) else AppDatabase.open(context, secrets) }
    val audit by lazy { AuditLogger(db) }
    val settings by lazy { SettingsRepository(context, secrets) }
    val scans by lazy { ScanRepository(db) }
    val cve by lazy { CveRepository(context, db, audit) }
    val cveUpdater by lazy { CveUpdater(db, cve, audit) { settings.nvdApiKey } }
    val root by lazy { RootManager(context, audit) }
    val networkInfo by lazy { NetworkInfoProvider(context) }
    val pinger by lazy { AndroidIcmpPinger() }
    val oui by lazy { OuiDatabase(context) }
    val selfAudit by lazy { SelfAuditProvider(context) }
    val multicast by lazy { MulticastLockHolder(context) }
    val scanController by lazy { ScanController(context, this) }
    val exports by lazy { ExportManager(context, audit) }
    val wifiSurvey by lazy { WifiSurveyProvider(context, oui) }
    val btSurvey by lazy { BluetoothSurveyProvider(context, oui) }
    val gattReader by lazy { GattInfoReader(context) }
    val ownMarkers by lazy { OwnMarkers(secrets) }
    val environment by lazy { EnvironmentStore() }
}
