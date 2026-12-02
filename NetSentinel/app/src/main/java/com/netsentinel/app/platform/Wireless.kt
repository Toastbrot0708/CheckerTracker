package com.netsentinel.app.platform

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.netsentinel.app.data.db.SecretStore
import com.netsentinel.core.util.Hex
import com.netsentinel.core.wireless.AdvertisingParser
import com.netsentinel.core.wireless.BtAssessor
import com.netsentinel.core.wireless.BtDevice
import com.netsentinel.core.wireless.BtTransport
import com.netsentinel.core.wireless.BtUuid
import com.netsentinel.core.wireless.WifiAp
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Runtime permissions of the environment survey (passive Wi-Fi + Bluetooth). */
object WirelessPermissions {
    fun required(): Array<String> = if (Build.VERSION.SDK_INT >= 31) {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
    } else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    fun granted(context: Context, p: String) = ContextCompat.checkSelfPermission(context, p) == PackageManager.PERMISSION_GRANTED
    fun location(context: Context) = granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
    fun btScan(context: Context) = if (Build.VERSION.SDK_INT >= 31) granted(context, Manifest.permission.BLUETOOTH_SCAN) else location(context)
    fun btConnect(context: Context) = Build.VERSION.SDK_INT < 31 || granted(context, Manifest.permission.BLUETOOTH_CONNECT)

    fun locationServicesOn(context: Context): Boolean = runCatching {
        val lm = context.getSystemService(LocationManager::class.java)
        if (Build.VERSION.SDK_INT >= 28) lm.isLocationEnabled else lm.isProviderEnabled(LocationManager.GPS_PROVIDER) || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
    }.getOrDefault(true)
}

data class WifiSurveyResult(val aps: List<WifiAp>, val fresh: Boolean, val throttled: Boolean, val error: String? = null)

/** Passive Wi-Fi survey through WifiManager (beacons/probe responses every receiver gets). Never connects. */
class WifiSurveyProvider(private val context: Context, private val oui: OuiDatabase) {
    private val wm = context.applicationContext.getSystemService(WifiManager::class.java)

    @SuppressLint("MissingPermission")
    suspend fun scan(timeoutMs: Long = 10_000): WifiSurveyResult = withContext(Dispatchers.IO) {
        if (wm == null) return@withContext WifiSurveyResult(emptyList(), false, false, "Dieses Gerät hat kein WLAN.")
        if (!WirelessPermissions.location(context)) return@withContext WifiSurveyResult(emptyList(), false, false, "Standortberechtigung fehlt (Android gibt WLAN-Scans nur damit frei).")
        val done = CompletableDeferred<Boolean>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { done.complete(i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false)) }
        }
        ContextCompat.registerReceiver(context, receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
        val started = try {
            @Suppress("DEPRECATION")
            wm.startScan()
        } catch (e: Exception) {
            false
        }
        val updated = if (started) withTimeoutOrNull(timeoutMs) { done.await() } else null
        runCatching { context.unregisterReceiver(receiver) }
        val connected = runCatching { @Suppress("DEPRECATION") wm.connectionInfo?.bssid }.getOrNull()
        val aps = runCatching { wm.scanResults }.getOrDefault(emptyList()).map { toAp(it, connected) }.sortedByDescending { it.rssi }
        WifiSurveyResult(aps, fresh = updated == true, throttled = !started)
    }

    private fun toAp(r: android.net.wifi.ScanResult, connectedBssid: String?): WifiAp {
        @Suppress("DEPRECATION")
        val ssid = if (Build.VERSION.SDK_INT >= 33) r.wifiSsid?.toString()?.removeSurrounding("\"")?.takeIf { it.isNotEmpty() && it != "<unknown ssid>" } else r.SSID?.takeIf { it.isNotEmpty() }
        val width = when (r.channelWidth) { 0 -> 20; 1 -> 40; 2 -> 80; 3 -> 160; 4 -> 160; 5 -> 320; else -> null }
        val std = if (Build.VERSION.SDK_INT >= 30) when (r.wifiStandard) {
            1 -> "802.11a/b/g"; 4 -> "Wi-Fi 4 (802.11n)"; 5 -> "Wi-Fi 5 (802.11ac)"; 6 -> "Wi-Fi 6/6E (802.11ax)"; 7 -> "802.11ad"; 8 -> "Wi-Fi 7 (802.11be)"; else -> null
        } else null
        val seen = System.currentTimeMillis() - (SystemClock.elapsedRealtime() - r.timestamp / 1000)
        return WifiAp(
            ssid = ssid?.let { AdvertisingParser.sanitizeName(it) },
            bssid = r.BSSID.lowercase(),
            frequencyMhz = r.frequency,
            rssi = r.level,
            capabilities = r.capabilities ?: "",
            channelWidthMhz = width,
            centerFrequencyMhz = r.centerFreq0.takeIf { it > 0 },
            standard = std,
            vendor = oui.vendor(r.BSSID),
            seenAtMs = seen,
            connected = connectedBssid != null && connectedBssid.equals(r.BSSID, true),
        )
    }
}

enum class BtAvailability { UNSUPPORTED, OFF, ON }

/**
 * Passive Bluetooth survey: BLE advertisements + classic inquiry responses. NetSentinel never pairs, never connects
 * and never writes during a survey.
 */
class BluetoothSurveyProvider(private val context: Context, private val oui: OuiDatabase) {
    private val adapter: BluetoothAdapter? = runCatching { context.getSystemService(BluetoothManager::class.java)?.adapter }.getOrNull()

    fun availability(): BtAvailability = when {
        adapter == null -> BtAvailability.UNSUPPORTED
        runCatching { adapter?.isEnabled == true }.getOrDefault(false) -> BtAvailability.ON
        else -> BtAvailability.OFF
    }

    @SuppressLint("MissingPermission")
    private fun bondedAddresses(): Set<String> = if (!WirelessPermissions.btConnect(context)) emptySet()
    else runCatching { adapter?.bondedDevices?.map { it.address.uppercase() }?.toSet() }.getOrNull().orEmpty()

    @SuppressLint("MissingPermission")
    private fun safeName(d: BluetoothDevice): String? = if (!WirelessPermissions.btConnect(context)) null else runCatching { d.name }.getOrNull()

    /** Emits the merged device list while scanning for [durationMs]. */
    @SuppressLint("MissingPermission")
    fun scan(durationMs: Long = 12_000, classic: Boolean = true): Flow<List<BtDevice>> = callbackFlow {
        val a = adapter
        if (a == null || !a.isEnabled || !WirelessPermissions.btScan(context)) { close(); return@callbackFlow }
        val devices = ConcurrentHashMap<String, BtDevice>()
        val bonded = bondedAddresses()
        fun upsert(d: BtDevice) {
            val key = d.address.uppercase()
            devices.compute(key) { _, old -> old?.mergeWith(d) ?: d }
            trySend(devices.values.sortedByDescending { it.rssi ?: -127 })
        }
        val scanner = a.bluetoothLeScanner
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) = upsert(fromLe(result, bonded))
            override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach { upsert(fromLe(it, bonded)) }
            override fun onScanFailed(errorCode: Int) { close(IllegalStateException("BLE-Scan fehlgeschlagen (Code $errorCode)")) }
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                if (i.action != BluetoothDevice.ACTION_FOUND) return
                val dev: BluetoothDevice = (if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
                else @Suppress("DEPRECATION") i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)) ?: return
                val cls: BluetoothClass? = if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(BluetoothDevice.EXTRA_CLASS, BluetoothClass::class.java)
                else @Suppress("DEPRECATION") i.getParcelableExtra(BluetoothDevice.EXTRA_CLASS)
                val rssi = i.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt().takeIf { it > -128 }
                val now = System.currentTimeMillis()
                upsert(BtDevice(
                    address = dev.address.uppercase(), transport = BtTransport.CLASSIC, addressType = com.netsentinel.core.wireless.BtAddressType.PUBLIC,
                    name = (i.getStringExtra(BluetoothDevice.EXTRA_NAME) ?: safeName(dev))?.let { AdvertisingParser.sanitizeName(it) },
                    rssi = rssi, classOfDevice = cls?.deviceClass, bonded = dev.address.uppercase() in bonded,
                    firstSeenMs = now, lastSeenMs = now, vendor = oui.vendor(dev.address),
                ))
            }
        }
        if (classic) {
            ContextCompat.registerReceiver(context, receiver, IntentFilter(BluetoothDevice.ACTION_FOUND), ContextCompat.RECEIVER_EXPORTED)
            runCatching { a.startDiscovery() }
        }
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        runCatching { scanner?.startScan(null, settings, callback) }
        launch {
            delay(durationMs)
            close()
        }
        awaitClose {
            runCatching { scanner?.stopScan(callback) }
            if (classic) {
                runCatching { a.cancelDiscovery() }
                runCatching { context.unregisterReceiver(receiver) }
            }
        }
    }.flowOn(Dispatchers.Main)

    @SuppressLint("MissingPermission")
    private fun fromLe(r: ScanResult, bonded: Set<String>): BtDevice {
        val bytes = r.scanRecord?.bytes
        val ad = bytes?.let { AdvertisingParser.parse(it) }
        val address = r.device.address.uppercase()
        val isRandom: Boolean? = if (Build.VERSION.SDK_INT >= 35) when (r.device.addressType) {
            BluetoothDevice.ADDRESS_TYPE_PUBLIC -> false
            BluetoothDevice.ADDRESS_TYPE_RANDOM -> true
            else -> null
        } else null
        val now = System.currentTimeMillis()
        val name = ad?.name ?: r.scanRecord?.deviceName?.let { AdvertisingParser.sanitizeName(it) } ?: safeName(r.device)?.let { AdvertisingParser.sanitizeName(it) }
        val type = BtAssessor.addressTypeFromBits(address, isRandom)
        return BtDevice(
            address = address,
            transport = BtTransport.LE,
            addressType = type,
            name = name,
            rssi = r.rssi,
            txPower = (if (Build.VERSION.SDK_INT >= 26) r.txPower.takeIf { it != ScanResult.TX_POWER_NOT_PRESENT } else null) ?: ad?.txPower,
            classOfDevice = ad?.classOfDevice,
            appearance = ad?.appearance,
            manufacturerData = ad?.manufacturerData.orEmpty(),
            serviceUuids = ad?.serviceUuids.orEmpty(),
            serviceData = ad?.serviceData.orEmpty(),
            connectable = if (Build.VERSION.SDK_INT >= 26) r.isConnectable else null,
            bonded = address in bonded,
            firstSeenMs = now,
            lastSeenMs = now,
            vendor = if (type == com.netsentinel.core.wireless.BtAddressType.PUBLIC) oui.vendor(address) else null,
        )
    }
}

data class GattInfo(val services: List<String>, val values: List<Pair<String, String>>, val notes: List<String>, val error: String?)

/**
 * Reads the standard Device Information (0x180A) and Battery (0x180F) characteristics of a device the user owns or is
 * authorised to test. Read-only: no writes, no notifications, NetSentinel never initiates pairing. If a characteristic
 * requires pairing, it is skipped.
 */
class GattInfoReader(private val context: Context) {
    private val adapter: BluetoothAdapter? = runCatching { context.getSystemService(BluetoothManager::class.java)?.adapter }.getOrNull()

    private sealed class Ev {
        data class Conn(val status: Int, val state: Int) : Ev()
        data class Services(val status: Int) : Ev()
        data class Read(val uuid: UUID, val status: Int, val value: ByteArray?) : Ev()
    }

    private val CHARS = listOf(
        0x2A29 to "Hersteller", 0x2A24 to "Modellnummer", 0x2A25 to "Seriennummer", 0x2A27 to "Hardware-Revision",
        0x2A26 to "Firmware-Revision", 0x2A28 to "Software-Revision", 0x2A23 to "System-ID",
    )

    @SuppressLint("MissingPermission")
    suspend fun read(address: String, timeoutMs: Long = 25_000): GattInfo {
        val a = adapter ?: return GattInfo(emptyList(), emptyList(), emptyList(), "Bluetooth nicht verfügbar")
        if (!WirelessPermissions.btConnect(context)) return GattInfo(emptyList(), emptyList(), emptyList(), "Berechtigung \"Geräte in der Nähe\" fehlt")
        if (!BluetoothAdapter.checkBluetoothAddress(address)) return GattInfo(emptyList(), emptyList(), emptyList(), "Ungültige Adresse")
        val events = Channel<Ev>(Channel.UNLIMITED)
        val cb = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) { events.trySend(Ev.Conn(status, newState)) }
            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) { events.trySend(Ev.Services(status)) }
            override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray, status: Int) {
                events.trySend(Ev.Read(characteristic.uuid, status, value))
            }
            @Deprecated("Deprecated in API 33")
            override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
                @Suppress("DEPRECATION")
                events.trySend(Ev.Read(characteristic.uuid, status, characteristic.value))
            }
        }
        val device = a.getRemoteDevice(address)
        var gatt: BluetoothGatt? = null
        val notes = ArrayList<String>()
        return try {
            withTimeoutOrNull(timeoutMs) {
                gatt = withContext(Dispatchers.Main) { device.connectGatt(context, false, cb, BluetoothDevice.TRANSPORT_LE) }
                val g = gatt ?: return@withTimeoutOrNull GattInfo(emptyList(), emptyList(), notes, "Verbindung konnte nicht aufgebaut werden")
                while (true) {
                    val e = events.receive()
                    if (e is Ev.Conn) {
                        if (e.state == BluetoothProfile.STATE_CONNECTED) break
                        if (e.state == BluetoothProfile.STATE_DISCONNECTED) return@withTimeoutOrNull GattInfo(emptyList(), emptyList(), notes, "Gerät hat die Verbindung abgelehnt (Status ${e.status})")
                    }
                }
                g.discoverServices()
                while (events.receive() !is Ev.Services) { /* wait */ }
                val services = g.services.orEmpty()
                val values = ArrayList<Pair<String, String>>()
                val dis = g.getService(UUID.fromString(BtUuid.from16(0x180A)))
                if (dis == null) notes += "Das Gerät bietet keinen Geräteinformations-Dienst (0x180A) an."
                for ((short, label) in CHARS) {
                    val ch = dis?.getCharacteristic(UUID.fromString(BtUuid.from16(short))) ?: continue
                    if (ch.properties and BluetoothGattCharacteristic.PROPERTY_READ == 0) continue
                    readOne(g, ch, events)?.let { (status, v) ->
                        when {
                            status == BluetoothGatt.GATT_SUCCESS && v != null -> values += label to if (short == 0x2A23) Hex.encode(v, ":").uppercase() else String(v, Charsets.UTF_8).trim { it <= ' ' }.take(80)
                            status == 5 || status == 15 -> notes += "$label erfordert eine Kopplung – übersprungen."
                            else -> notes += "$label nicht lesbar (Status $status)."
                        }
                    }
                }
                g.getService(UUID.fromString(BtUuid.from16(0x180F)))?.getCharacteristic(UUID.fromString(BtUuid.from16(0x2A19)))?.let { ch ->
                    readOne(g, ch, events)?.let { (status, v) -> if (status == BluetoothGatt.GATT_SUCCESS && v != null && v.isNotEmpty()) values += "Akku" to "${v[0].toInt() and 0xFF} %" }
                }
                GattInfo(services.map { BtUuid.label(it.uuid.toString()) }, values, notes, null)
            } ?: GattInfo(emptyList(), emptyList(), notes, "Zeitüberschreitung – Gerät nicht erreichbar oder nicht verbindbar")
        } catch (e: SecurityException) {
            GattInfo(emptyList(), emptyList(), notes, "Berechtigung fehlt: ${e.message}")
        } finally {
            runCatching { gatt?.disconnect() }
            runCatching { gatt?.close() }
            events.close()
        }
    }

    @SuppressLint("MissingPermission")
    private suspend fun readOne(g: BluetoothGatt, ch: BluetoothGattCharacteristic, events: Channel<Ev>): Pair<Int, ByteArray?>? {
        if (!g.readCharacteristic(ch)) return null
        return withTimeoutOrNull(5_000) {
            while (true) {
                val e = events.receive()
                if (e is Ev.Read && e.uuid == ch.uuid) return@withTimeoutOrNull e.status to e.value
                if (e is Ev.Conn && e.state == BluetoothProfile.STATE_DISCONNECTED) return@withTimeoutOrNull null
            }
            @Suppress("UNREACHABLE_CODE") null
        }
    }
}

/**
 * Networks and Bluetooth devices the user marked as their own / authorised. Stored encrypted (Android Keystore),
 * because the identifiers of one's own devices are personal data.
 */
class OwnMarkers(private val secrets: SecretStore) {
    private val json = Json
    private val _state = MutableStateFlow(load())
    val state: StateFlow<Set<String>> = _state.asStateFlow()

    private fun load(): Set<String> = runCatching {
        secrets.getSecret("own_markers")?.let { json.decodeFromString(ListSerializer(String.serializer()), it).toSet() }
    }.getOrNull().orEmpty()

    fun wifiKey(ssid: String?, bssid: String) = if (!ssid.isNullOrBlank()) "ssid:$ssid" else "bssid:${bssid.lowercase()}"
    fun btKey(address: String) = "bt:${address.uppercase()}"

    fun isOwnWifi(ssid: String?, bssid: String) = wifiKey(ssid, bssid) in _state.value || "bssid:${bssid.lowercase()}" in _state.value
    fun isOwnBt(address: String) = btKey(address) in _state.value

    @Synchronized
    fun set(key: String, own: Boolean) {
        val next = if (own) _state.value + key else _state.value - key
        runCatching { secrets.putSecret("own_markers", json.encodeToString(ListSerializer(String.serializer()), next.toList())) }
        _state.value = next
    }
}
