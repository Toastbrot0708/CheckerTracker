package com.netsentinel.app.data.repo

import com.netsentinel.core.wireless.BtDevice
import com.netsentinel.core.wireless.WifiAp
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Results of the passive environment survey – kept in memory only (never written to the database), because they can
 * contain identifiers of third-party devices. They disappear when the app process ends.
 */
class EnvironmentStore {
    val aps = MutableStateFlow<List<WifiAp>>(emptyList())
    val bt = MutableStateFlow<List<BtDevice>>(emptyList())
    val lastWifiScan = MutableStateFlow<Long?>(null)
    val lastBtScan = MutableStateFlow<Long?>(null)
    val scanning = MutableStateFlow(false)
    val status = MutableStateFlow<String?>(null)

    fun clear() {
        aps.value = emptyList(); bt.value = emptyList(); lastWifiScan.value = null; lastBtScan.value = null; status.value = null
    }
}
