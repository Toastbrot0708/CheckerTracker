package com.netsentinel.app.platform

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.core.content.ContextCompat
import com.netsentinel.app.root.AndroidPrivilegedOps
import com.netsentinel.core.model.InterfaceInfo
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.root.RootParsers
import com.netsentinel.core.scan.IcmpPinger
import com.netsentinel.core.scan.NeighborEntry
import com.netsentinel.core.scan.PingReply
import com.netsentinel.core.scan.SelfAuditInfo
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileDescriptor
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream

/** Reads the current network configuration from Android's ConnectivityManager / WifiManager. */
class NetworkInfoProvider(private val context: Context) {

    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val wm = context.applicationContext.getSystemService(WifiManager::class.java)

    fun hasLocationPermission() = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    fun current(ownMacOverride: String? = null): NetworkInfo {
        val net = cm.activeNetwork ?: return NetworkInfo(transport = "keine Verbindung")
        val lp: LinkProperties = cm.getLinkProperties(net) ?: return NetworkInfo(transport = "unbekannt")
        val caps = cm.getNetworkCapabilities(net)
        val transport = when {
            caps == null -> "unbekannt"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WLAN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobilfunk"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "andere"
        }
        val vpn = cm.allNetworks.any { n -> cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        val v4: LinkAddress? = lp.linkAddresses.firstOrNull { it.address is Inet4Address }
        val v6 = lp.linkAddresses.filter { it.address is Inet6Address }
        val gateways = lp.routes.filter { it.isDefaultRoute && it.gateway != null && !it.gateway!!.isAnyLocalAddress }.mapNotNull { r -> r.gateway?.let { IpUtils.inetToString(it) } }.distinct()
        val dhcp = if (Build.VERSION.SDK_INT >= 30) lp.dhcpServerAddress?.let { IpUtils.inetToString(it) } else legacyDhcp()
        val subnet = v4?.let { Ipv4Cidr.of(IpUtils.inetToString(it.address), it.prefixLength)?.toString() }
        val ifaces = runCatching {
            NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback }.map { ni ->
                InterfaceInfo(ni.name, null, ni.inetAddresses.toList().filterIsInstance<Inet4Address>().map { IpUtils.inetToString(it) },
                    ni.inetAddresses.toList().filterIsInstance<Inet6Address>().map { IpUtils.inetToString(it) }, ni.isUp, runCatching { ni.mtu }.getOrNull())
            }
        }.getOrDefault(emptyList())
        return NetworkInfo(
            interfaceName = lp.interfaceName,
            transport = transport,
            ipv4Address = v4?.address?.let { IpUtils.inetToString(it) },
            ipv4PrefixLength = v4?.prefixLength,
            ipv4Subnet = subnet,
            ipv6Addresses = v6.map { IpUtils.inetToString(it.address) },
            ipv6Prefixes = v6.mapNotNull { la -> prefixOf(la) },
            gateways = gateways,
            dnsServers = lp.dnsServers.map { IpUtils.inetToString(it) },
            dhcpServer = dhcp,
            domain = lp.domains,
            ownMac = ownMacOverride,
            wifi = if (transport == "WLAN") wifiBasic() else null,
            interfaces = ifaces,
            vpnActive = vpn,
            privateDnsActive = if (Build.VERSION.SDK_INT >= 28) lp.isPrivateDnsActive else false,
            internetValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            routes = lp.routes.map { it.toString() }.take(40),
        )
    }

    private fun prefixOf(la: LinkAddress): String? {
        val b = la.address.address
        val p = la.prefixLength
        if (p <= 0 || p > 128) return null
        val masked = b.copyOf()
        for (i in masked.indices) {
            val bits = (p - i * 8).coerceIn(0, 8)
            masked[i] = (masked[i].toInt() and (0xFF shl (8 - bits))).toByte()
        }
        return IpUtils.inetToString(InetAddress.getByAddress(masked)) + "/" + p
    }

    @Suppress("DEPRECATION")
    private fun legacyDhcp(): String? = runCatching {
        val s = wm.dhcpInfo?.serverAddress ?: return null
        if (s == 0) null else "${s and 0xFF}.${(s shr 8) and 0xFF}.${(s shr 16) and 0xFF}.${(s shr 24) and 0xFF}"
    }.getOrNull()

    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    private fun wifiBasic(): WifiDetails? = runCatching {
        val info: WifiInfo = wm.connectionInfo ?: return null
        val ssid = info.ssid?.removeSurrounding("\"")?.takeIf { it != "<unknown ssid>" && it.isNotBlank() }
        val bssid = info.bssid?.takeIf { it != "02:00:00:00:00:00" }
        val security = if (Build.VERSION.SDK_INT >= 31) securityName(info.currentSecurityType) else null
        val std = if (Build.VERSION.SDK_INT >= 30) when (info.wifiStandard) { 4 -> "Wi-Fi 4 (802.11n)"; 5 -> "Wi-Fi 5 (802.11ac)"; 6 -> "Wi-Fi 6 (802.11ax)"; 7 -> "Wi-Fi 6E/7 (802.11ad/be)"; 1 -> "802.11a/b/g"; else -> null } else null
        WifiDetails(ssid = ssid, bssid = bssid, security = security, frequencyMhz = info.frequency.takeIf { it > 0 }, rssi = info.rssi, linkSpeedMbps = info.linkSpeed.takeIf { it > 0 }, wifiStandard = std)
    }.getOrNull()

    /** Wi-Fi details incl. capabilities of the connected BSSID from the last scan results (needs location permission). */
    @SuppressLint("MissingPermission")
    fun wifiDetails(): WifiDetails? {
        val base = wifiBasic() ?: return null
        if (!hasLocationPermission()) return base.copy(capabilities = null)
        val results: List<ScanResult> = runCatching { wm.scanResults }.getOrDefault(emptyList())
        val mine = results.firstOrNull { it.BSSID.equals(base.bssid, true) }
        @Suppress("DEPRECATION")
        val ssidOf = { r: ScanResult -> if (Build.VERSION.SDK_INT >= 33) r.wifiSsid?.toString()?.removeSurrounding("\"") else r.SSID }
        val others = results.filter { base.ssid != null && ssidOf(it) == base.ssid && !it.BSSID.equals(base.bssid, true) }.map { it.BSSID }.distinct()
        val caps = mine?.capabilities
        return base.copy(
            capabilities = caps,
            wpsEnabled = caps?.contains("WPS"),
            pmf = caps?.let { if (it.contains("MFPR")) "erforderlich" else if (it.contains("MFPC")) "optional" else "nicht angekündigt" },
            otherBssidsSameSsid = others,
            security = base.security ?: caps?.let { c -> when { c.contains("SAE") -> "WPA3"; c.contains("WPA2") || c.contains("RSN") -> "WPA2"; c.contains("WPA") -> "WPA"; c.contains("WEP") -> "WEP"; else -> "OPEN" } },
        )
    }

    private fun securityName(t: Int): String? = when (t) {
        0 -> "OPEN"; 1 -> "WEP"; 2 -> "WPA2-PSK"; 3 -> "WPA2/WPA3-Enterprise"; 4 -> "WPA3-SAE"; 5 -> "WPA3-Enterprise-192"; 6 -> "OWE"
        7 -> "WAPI-PSK"; 8 -> "WAPI-CERT"; 9 -> "WPA3-Enterprise"; 10 -> "OSEN"; 11 -> "Passpoint R1/R2"; 12 -> "Passpoint R3"; 13 -> "DPP"
        else -> null
    }

    /** /proc/net/arp is readable without root only on Android ≤ 9. */
    fun neighborsUnprivileged(): List<NeighborEntry> = runCatching { RootParsers.parseProcArp(File("/proc/net/arp").readText()) }.getOrDefault(emptyList())
}

/**
 * ICMP echo using unprivileged ping sockets (SOCK_DGRAM/IPPROTO_ICMP), which Android allows for all apps.
 * The kernel sets identifier and checksum; replies are matched via the source address.
 */
class AndroidIcmpPinger : IcmpPinger {
    /** Linux MSG_DONTWAIT (not exposed by android.system.OsConstants). */
    private val MSG_DONTWAIT = 0x40

    private fun echo(seq: Int, v6: Boolean): ByteArray {
        val b = ByteArray(16)
        b[0] = if (v6) 128.toByte() else 8
        b[6] = (seq ushr 8).toByte(); b[7] = seq.toByte()
        val payload = "NetSentl".toByteArray()
        System.arraycopy(payload, 0, b, 8, 8)
        return b
    }

    override suspend fun sweep(ips: List<String>, timeoutMs: Int, ratePerSecond: Int, onReply: (PingReply) -> Unit) = withContext(Dispatchers.IO) {
        if (ips.isEmpty()) return@withContext
        val fd: FileDescriptor = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMP)
        try {
            val sentAt = HashMap<String, Long>()
            val seen = HashSet<String>()
            val buf = ByteArray(1500)
            val src = InetSocketAddress(0)
            val interval = if (ratePerSecond <= 0) 0.0 else 1000.0 / ratePerSecond
            var nextSend = System.nanoTime()
            var idx = 0
            var lastSend = System.currentTimeMillis()
            while (currentCoroutineContext().isActive) {
                // send as many as allowed by the rate
                while (idx < ips.size && System.nanoTime() >= nextSend) {
                    val ip = ips[idx]
                    val addr = IpUtils.toInetAddress(ip)
                    if (addr is Inet4Address) {
                        val pkt = echo(idx and 0xFFFF, false)
                        runCatching { Os.sendto(fd, pkt, 0, pkt.size, 0, addr, 0) }
                        sentAt[ip] = System.currentTimeMillis()
                    }
                    idx++
                    lastSend = System.currentTimeMillis()
                    nextSend += (interval * 1_000_000).toLong()
                }
                if (idx >= ips.size && System.currentTimeMillis() - lastSend > timeoutMs) break
                val pfd = StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() }
                val ready = runCatching { Os.poll(arrayOf(pfd), 20) }.getOrDefault(0)
                if (ready > 0) {
                    while (true) {
                        val n = runCatching { Os.recvfrom(fd, buf, 0, buf.size, MSG_DONTWAIT, src) }.getOrDefault(-1)
                        if (n < 8) break
                        if ((buf[0].toInt() and 0xFF) != 0) continue // echo reply
                        val ip = src.address?.let { IpUtils.inetToString(it) } ?: continue
                        val t0 = sentAt[ip] ?: continue
                        if (seen.add(ip)) onReply(PingReply(ip, (System.currentTimeMillis() - t0).toInt(), null))
                    }
                }
            }
        } finally {
            runCatching { Os.close(fd) }
        }
    }

    override suspend fun pingAllNodesV6(iface: String, timeoutMs: Int): List<PingReply> = withContext(Dispatchers.IO) {
        if (!IpUtils.isValidInterfaceName(iface)) return@withContext emptyList()
        val out = ArrayList<PingReply>()
        val fd = runCatching { Os.socket(OsConstants.AF_INET6, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMPV6) }.getOrNull() ?: return@withContext emptyList()
        try {
            val ni = NetworkInterface.getByName(iface) ?: return@withContext emptyList()
            val dst = Inet6Address.getByAddress(null, IpUtils.parseIpv6("ff02::1")!!, ni)
            val pkt = echo(1, true)
            val t0 = System.currentTimeMillis()
            Os.sendto(fd, pkt, 0, pkt.size, 0, dst, 0)
            val buf = ByteArray(1500)
            val src = InetSocketAddress(0)
            val seen = HashSet<String>()
            while (System.currentTimeMillis() - t0 < timeoutMs) {
                val pfd = StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() }
                if (runCatching { Os.poll(arrayOf(pfd), 100) }.getOrDefault(0) <= 0) continue
                val n = runCatching { Os.recvfrom(fd, buf, 0, buf.size, MSG_DONTWAIT, src) }.getOrDefault(-1)
                if (n < 8 || (buf[0].toInt() and 0xFF) != 129) continue
                val ip = src.address?.let { IpUtils.inetToString(it) } ?: continue
                if (seen.add(ip)) out += PingReply(ip, (System.currentTimeMillis() - t0).toInt(), null)
            }
        } catch (_: Exception) {
        } finally {
            runCatching { Os.close(fd) }
        }
        out
    }

    /** Runs the platform ping binary (no shell, argument array only) to obtain the TTL for OS estimation. */
    override suspend fun pingWithTtl(ip: String, timeoutMs: Int): PingReply? = withContext(Dispatchers.IO) {
        if (!IpUtils.isValidIpv4(ip)) return@withContext null
        runCatching {
            val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip).redirectErrorStream(true).start()
            if (!p.waitFor((timeoutMs + 1500).toLong(), TimeUnit.MILLISECONDS)) { p.destroy(); return@runCatching null }
            val out = p.inputStream.bufferedReader().readText()
            val ttl = RootParsers.parsePingTtl(out) ?: return@runCatching null
            PingReply(ip, RootParsers.parsePingRtt(out)?.toInt() ?: 0, ttl)
        }.getOrNull()
    }
}

/** IEEE OUI vendor lookup (MA-L/MA-M/MA-S) from the bundled asset. */
class OuiDatabase(private val context: Context) {
    @Volatile private var map: Map<String, String>? = null

    private fun load(): Map<String, String> {
        map?.let { return it }
        synchronized(this) {
            map?.let { return it }
            val m = HashMap<String, String>(60000)
            runCatching {
                GZIPInputStream(context.assets.open("oui/oui.tsv.gz")).bufferedReader().useLines { lines ->
                    lines.forEach { l -> val i = l.indexOf('\t'); if (i > 0) m[l.substring(0, i)] = l.substring(i + 1) }
                }
            }
            map = m
            return m
        }
    }

    fun vendor(mac: String): String? {
        val hex = mac.filter { it.isLetterOrDigit() }.uppercase()
        if (hex.length != 12) return null
        val m = load()
        return m[hex.substring(0, 9)] ?: m[hex.substring(0, 7)] ?: m[hex.substring(0, 6)]
    }

    val size: Int get() = load().size
}

/** Collects self-audit facts about the scanning phone. */
class SelfAuditProvider(private val context: Context) {
    suspend fun collect(priv: AndroidPrivilegedOps?, rooted: Boolean, rootLabel: String?): SelfAuditInfo = withContext(Dispatchers.IO) {
        val cr = context.contentResolver
        val adbEnabled = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED) == 1 }.getOrNull()
        val dev = runCatching { Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1 }.getOrNull()
        val adbPort = priv?.let { p -> (p.getprop("service.adb.tcp.port") ?: p.getprop("persist.adb.tcp.port"))?.toIntOrNull() }
        SelfAuditInfo(
            androidVersion = Build.VERSION.RELEASE ?: "?",
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH,
            adbTcpPort = adbPort,
            adbEnabled = adbEnabled,
            selinuxMode = priv?.selinux(),
            rooted = rooted,
            rootSolution = rootLabel,
            listeningSockets = priv?.listeningSockets().orEmpty(),
            developerOptions = dev,
            deviceModel = Build.MODEL ?: "?",
            manufacturer = Build.MANUFACTURER ?: "?",
        )
    }
}

/** Wi-Fi multicast lock (Android filters multicast frames on Wi-Fi without it). */
class MulticastLockHolder(context: Context) {
    private val wm = context.applicationContext.getSystemService(WifiManager::class.java)
    fun acquire(): AutoCloseable {
        val lock = wm.createMulticastLock("netsentinel-discovery").apply { setReferenceCounted(false) }
        runCatching { lock.acquire() }
        return AutoCloseable { runCatching { if (lock.isHeld) lock.release() } }
    }
}
