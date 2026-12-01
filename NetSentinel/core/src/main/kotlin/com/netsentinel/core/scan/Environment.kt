package com.netsentinel.core.scan

import com.netsentinel.core.cve.CveDataSource
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.RootSolution
import com.netsentinel.core.model.WifiDetails
import kotlinx.serialization.Serializable

data class PingReply(val ip: String, val rttMs: Int, val ttl: Int? = null)

/** Kernel neighbour table entry (ARP for IPv4, NDP for IPv6). */
data class NeighborEntry(val ip: String, val mac: String?, val iface: String?, val state: String?) {
    /** Entries in state FAILED/INCOMPLETE did not answer ARP/NDP. */
    val reachable: Boolean
        get() = mac != null && (state == null || state.uppercase() !in setOf("FAILED", "INCOMPLETE", "NOARP"))
}

/** ICMP echo implementation supplied by the platform (Android ping sockets, or a test double). */
interface IcmpPinger {
    /** Pings all [ips] (rate limited by the caller) and reports replies as they arrive. */
    suspend fun sweep(ips: List<String>, timeoutMs: Int, ratePerSecond: Int, onReply: (PingReply) -> Unit)

    /** Sends an ICMPv6 echo request to ff02::1 on [iface] and returns all responders. */
    suspend fun pingAllNodesV6(iface: String, timeoutMs: Int): List<PingReply>

    /** Single ping including TTL if the platform can report it (used for OS estimation). */
    suspend fun pingWithTtl(ip: String, timeoutMs: Int): PingReply?
}

/** Operations requiring root. All commands are whitelisted and argument-validated by the implementation. */
interface PrivilegedOps {
    val solution: RootSolution
    suspend fun neighborTable(): List<NeighborEntry>
    suspend fun routes(): List<String>
    suspend fun listeningSockets(): List<String>
    suspend fun traceroute(ip: String, maxHops: Int = 8): List<String>
}

/** Optional external nmap binary (e.g. installed via Termux or a Magisk module). */
interface NmapRunner {
    val version: String?
    suspend fun run(args: List<String>, timeoutMs: Long): String?
}

/** Facts about the scanning phone itself (self audit). */
@Serializable
data class SelfAuditInfo(
    val androidVersion: String,
    val sdkInt: Int,
    val securityPatch: String?,
    val adbTcpPort: Int?,
    val adbEnabled: Boolean?,
    val selinuxMode: String?,
    val rooted: Boolean,
    val rootSolution: String?,
    val listeningSockets: List<String> = emptyList(),
    val developerOptions: Boolean?,
    val deviceModel: String,
    val manufacturer: String,
)

/**
 * Everything the platform has to provide to the scan engine. The Android app implements this with
 * ConnectivityManager, WifiManager, ping sockets, the root shell and the encrypted Room database.
 */
interface ScanEnvironment {
    suspend fun networkInfo(): NetworkInfo
    val pinger: IcmpPinger
    /** Unprivileged neighbour table read (works on Android ≤ 9; usually empty on newer versions). */
    suspend fun neighborsUnprivileged(): List<NeighborEntry>
    /** Null when root is unavailable or not granted. */
    val privileged: PrivilegedOps?
    val nmap: NmapRunner?
    val cve: CveDataSource
    fun vendorForMac(mac: String): String?
    /** Acquire a multicast lock (Android Wi-Fi drops multicast otherwise); returns a release handle. */
    fun acquireMulticast(): AutoCloseable
    suspend fun wifiDetails(): WifiDetails?
    suspend fun selfAudit(): SelfAuditInfo?
    /** Keys of devices seen in earlier scans (for "new device" detection). */
    suspend fun knownDeviceKeys(): Set<String>
    val appVersion: String
    fun log(message: String)
}
