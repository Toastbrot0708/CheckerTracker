package com.netsentinel.core.scan

import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanPhase
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.net.Timing
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.probes.DetectionOptions
import kotlinx.serialization.Serializable

@Serializable
data class DiscoveryOptions(
    val icmp: Boolean = true,
    val tcpPing: Boolean = true,
    val neighborTable: Boolean = true,
    val mdns: Boolean = true,
    val ssdp: Boolean = true,
    val netbios: Boolean = true,
    val wsDiscovery: Boolean = true,
    val reverseDns: Boolean = true,
    val ipv6: Boolean = true,
)

@Serializable
enum class SpeedProfile(val label: String) { GENTLE("Schonend"), NORMAL("Normal"), FAST("Schnell");
    fun timing(): Timing = when (this) { GENTLE -> Timing.GENTLE; NORMAL -> Timing.NORMAL; FAST -> Timing.FAST }
}

@Serializable
enum class PortSet(val label: String) { NONE("Keine"), DISCOVERY("Discovery-Ports"), STANDARD("Standard (~180)"), DEEP("Erweitert (~1.500)"), ALL("Alle 65.535"), CUSTOM("Benutzerdefiniert") }

/** Complete, serialisable description of a scan run. */
@Serializable
data class ScanConfig(
    val mode: ScanMode,
    val targets: List<String>,
    val authorizationConfirmed: Boolean,
    val speed: SpeedProfile = SpeedProfile.NORMAL,
    val discovery: DiscoveryOptions = DiscoveryOptions(),
    val portSet: PortSet = PortSet.STANDARD,
    val customPorts: List<Int> = emptyList(),
    val udpProbes: Boolean = true,
    val serviceDetection: Boolean = true,
    val tlsAnalysis: Boolean = true,
    val tlsDeep: Boolean = false,
    val httpChecks: Boolean = true,
    val httpPathChecks: Boolean = false,
    val smbChecks: Boolean = true,
    val rdpChecks: Boolean = true,
    val sshChecks: Boolean = true,
    val databaseChecks: Boolean = true,
    val cveMatching: Boolean = true,
    val useNmap: Boolean = false,
    val nmapOsDetection: Boolean = false,
    val wifiAudit: Boolean = true,
    val selfAudit: Boolean = true,
    val maxDurationMinutes: Int = 90,
    val baselineScanId: Long? = null,
    /** Documented authorisation (client, reference, validity) shown in all reports. */
    val authorizationNote: String? = null,
) {
    fun tcpPorts(): List<Int> = when (portSet) {
        PortSet.NONE -> emptyList()
        PortSet.DISCOVERY -> PortLists.DISCOVERY_TCP
        PortSet.STANDARD -> PortLists.STANDARD_TCP
        PortSet.DEEP -> PortLists.DEEP_TCP
        PortSet.ALL -> PortLists.ALL_TCP
        PortSet.CUSTOM -> customPorts
    }

    fun detectionOptions() = DetectionOptions(
        bannerGrab = serviceDetection, tls = tlsAnalysis, tlsDeep = tlsDeep, http = httpChecks, httpDeepPaths = httpPathChecks,
        smb = smbChecks, rdp = rdpChecks, ssh = sshChecks, databases = databaseChecks,
    )

    companion object {
        /** Presets for the scan modes. */
        fun preset(mode: ScanMode, targets: List<String>, authorized: Boolean, speed: SpeedProfile = SpeedProfile.NORMAL): ScanConfig {
            val base = ScanConfig(mode, targets, authorized, speed)
            return when (mode) {
                ScanMode.QUICK -> base.copy(portSet = PortSet.NONE, udpProbes = false, serviceDetection = false, tlsAnalysis = false, httpChecks = false,
                    smbChecks = false, rdpChecks = false, sshChecks = false, databaseChecks = false, cveMatching = false, maxDurationMinutes = 15)
                ScanMode.STANDARD -> base.copy(portSet = PortSet.STANDARD, maxDurationMinutes = 60)
                ScanMode.DEEP -> base.copy(portSet = PortSet.DEEP, tlsDeep = true, httpPathChecks = true, maxDurationMinutes = 180)
                ScanMode.SINGLE_DEVICE -> base.copy(portSet = PortSet.DEEP, tlsDeep = true, httpPathChecks = true,
                    discovery = DiscoveryOptions(icmp = true, tcpPing = true, neighborTable = true, mdns = true, ssdp = true, netbios = true, wsDiscovery = true, reverseDns = true, ipv6 = false),
                    maxDurationMinutes = 90)
                ScanMode.PASSIVE -> base.copy(portSet = PortSet.NONE, udpProbes = false, serviceDetection = false, cveMatching = false, maxDurationMinutes = 240)
                ScanMode.CUSTOM -> base
                ScanMode.REMEDIATION -> base.copy(portSet = PortSet.CUSTOM, tlsDeep = true, httpPathChecks = true, maxDurationMinutes = 60)
            }
        }
    }
}

/** Progress snapshot emitted during a scan. */
data class ScanProgress(
    val phase: ScanPhase,
    val percent: Int,
    val message: String,
    val devicesFound: Int,
    val openPorts: Int,
    val findings: Int,
    val elapsedMs: Long,
    val probesSent: Long,
    val recentLog: List<String>,
    val recentDevices: List<String> = emptyList(),
)

/** Input for a remediation scan. */
data class RemediationInput(val baseline: ScanResult)
