package com.netsentinel.core.model

import kotlinx.serialization.Serializable

/** A value together with how it was obtained. Estimated values are always flagged in UI and reports. */
@Serializable
data class Estimate<T>(
    val value: T,
    val evidence: Evidence,
    /** 0..100 – how confident the heuristic is. */
    val confidence: Int,
    /** Human readable reasons, e.g. "SMB NTLM: Windows 10.0 Build 19045". */
    val basis: List<String> = emptyList(),
) {
    val isEstimate: Boolean get() = evidence == Evidence.ESTIMATED
}

@Serializable
data class NameRecord(val name: String, val source: String)

@Serializable
data class Reference(val url: String, val title: String? = null, val tags: List<String> = emptyList())

// ---------------------------------------------------------------------------------------------
// Protocol specific details
// ---------------------------------------------------------------------------------------------

@Serializable
data class CertificateInfo(
    val subject: String,
    val issuer: String,
    val serial: String? = null,
    val notBefore: Long,
    val notAfter: Long,
    val selfSigned: Boolean,
    val signatureAlgorithm: String,
    val publicKeyAlgorithm: String,
    val publicKeyBits: Int,
    val subjectAltNames: List<String> = emptyList(),
    val sha256Fingerprint: String,
)

@Serializable
data class TlsInfo(
    /** Protocol versions accepted by the server, e.g. ["TLSv1.2","TLSv1.3"]. */
    val supportedProtocols: List<String> = emptyList(),
    /** Protocol versions that were tested and rejected. */
    val rejectedProtocols: List<String> = emptyList(),
    val negotiatedCipher: String? = null,
    /** Weak cipher classes accepted by the server (e.g. "RC4", "3DES", "EXPORT", "NULL", "ANON"). */
    val weakCipherClasses: List<String> = emptyList(),
    val compressionEnabled: Boolean? = null,
    val secureRenegotiation: Boolean? = null,
    val heartbeatExtension: Boolean? = null,
    val certificate: CertificateInfo? = null,
    val chainLength: Int = 0,
    val alpn: String? = null,
    val error: String? = null,
)

@Serializable
data class HttpInfo(
    val statusCode: Int? = null,
    val statusLine: String? = null,
    val server: String? = null,
    val poweredBy: String? = null,
    val title: String? = null,
    val headers: Map<String, String> = emptyMap(),
    val missingSecurityHeaders: List<String> = emptyList(),
    val insecureCookies: List<String> = emptyList(),
    val authScheme: String? = null,
    val authRealm: String? = null,
    val redirectLocation: String? = null,
    val redirectsToHttps: Boolean? = null,
    val looksLikeLogin: Boolean = false,
    val looksLikeAdmin: Boolean = false,
    val directoryListing: Boolean = false,
    val generator: String? = null,
    /** Detected web application / device UI, e.g. "FRITZ!Box", "Synology DSM". */
    val application: String? = null,
    /** Additional safe path checks (path -> short result). */
    val pathFindings: Map<String, String> = emptyMap(),
)

@Serializable
data class SshInfo(
    val banner: String,
    val protocolVersion: String,
    val software: String,
    val comments: String? = null,
    val kexAlgorithms: List<String> = emptyList(),
    val hostKeyAlgorithms: List<String> = emptyList(),
    val ciphers: List<String> = emptyList(),
    val macs: List<String> = emptyList(),
    val compression: List<String> = emptyList(),
    val strictKex: Boolean? = null,
    val weakAlgorithms: List<String> = emptyList(),
)

@Serializable
data class SmbInfo(
    val smb1Enabled: Boolean? = null,
    val dialects: List<String> = emptyList(),
    val highestDialect: String? = null,
    val signingEnabled: Boolean? = null,
    val signingRequired: Boolean? = null,
    val compressionAdvertised: Boolean? = null,
    val encryptionSupported: Boolean? = null,
    val serverGuid: String? = null,
    val netbiosComputerName: String? = null,
    val netbiosDomainName: String? = null,
    val dnsComputerName: String? = null,
    val dnsDomainName: String? = null,
    val osVersion: String? = null,
    val osBuild: Int? = null,
    val nativeOs: String? = null,
    val nativeLanManager: String? = null,
)

@Serializable
data class RdpInfo(
    val selectedProtocol: String? = null,
    val nlaRequired: Boolean? = null,
    val standardRdpSecurityAllowed: Boolean? = null,
    val tlsAllowed: Boolean? = null,
    val failure: String? = null,
)

@Serializable
data class MdnsServiceInfo(
    val instance: String,
    val type: String,
    val port: Int? = null,
    val target: String? = null,
    val txt: Map<String, String> = emptyMap(),
)

@Serializable
data class UpnpInfo(
    val server: String? = null,
    val location: String? = null,
    val deviceType: String? = null,
    val friendlyName: String? = null,
    val manufacturer: String? = null,
    val modelName: String? = null,
    val modelNumber: String? = null,
    val modelDescription: String? = null,
    val firmwareVersion: String? = null,
    val presentationUrl: String? = null,
    val serviceTypes: List<String> = emptyList(),
    val searchTargets: List<String> = emptyList(),
)

@Serializable
data class NetbiosInfo(
    val computerName: String? = null,
    val workgroup: String? = null,
    val names: List<String> = emptyList(),
    val mac: String? = null,
    val fileServer: Boolean = false,
)

@Serializable
data class WsdInfo(
    val types: List<String> = emptyList(),
    val xaddrs: List<String> = emptyList(),
    val scopes: List<String> = emptyList(),
)

// ---------------------------------------------------------------------------------------------
// Services & devices
// ---------------------------------------------------------------------------------------------

@Serializable
data class ServiceInfo(
    val port: Int,
    val protocol: Proto,
    val state: PortState,
    /** Service name, e.g. "ssh", "http", "smb". */
    val name: String? = null,
    /** Product, e.g. "OpenSSH". */
    val product: String? = null,
    /** Version as reported, e.g. "8.9p1". */
    val version: String? = null,
    /** Catalogue id for the CVE engine (e.g. "openssh"). */
    val productId: String? = null,
    /** Additional info, e.g. "Ubuntu-3ubuntu0.6". */
    val extraInfo: String? = null,
    /** Distribution hint derived from the banner (backport awareness), e.g. "Ubuntu 22.04". */
    val distroHint: String? = null,
    /** Sanitised, truncated banner. */
    val banner: String? = null,
    val cpes: List<String> = emptyList(),
    val tunnel: String? = null, // "ssl" when the service is wrapped in TLS
    val detection: String = "port",
    val confidence: Int = 30,
    val tls: TlsInfo? = null,
    val http: HttpInfo? = null,
    val ssh: SshInfo? = null,
    val smb: SmbInfo? = null,
    val rdp: RdpInfo? = null,
    /** Free-form facts collected by safe probes (key -> value). */
    val facts: Map<String, String> = emptyMap(),
) {
    val key: String get() = "${protocol.name.lowercase()}/$port"
    val displayName: String
        get() = buildString {
            append(name ?: "unbekannt")
            if (product != null) append(" · ").append(product)
            if (version != null) append(" ").append(version)
        }
}

@Serializable
data class Device(
    /** Stable identity across scans: normalised MAC ("mac:aa:bb:..") or IP ("ip:192.168.1.10"). */
    val key: String,
    val ipv4: String? = null,
    val ipv6: List<String> = emptyList(),
    val mac: String? = null,
    val macRandomized: Boolean = false,
    val vendor: String? = null,
    val hostnames: List<NameRecord> = emptyList(),
    val type: Estimate<DeviceType> = Estimate(DeviceType.UNKNOWN, Evidence.ESTIMATED, 0),
    val os: Estimate<String>? = null,
    val model: Estimate<String>? = null,
    val firmware: Estimate<String>? = null,
    val roles: Set<DeviceRole> = emptySet(),
    val discoveredBy: Set<DiscoveryMethod> = emptySet(),
    val alive: Boolean = true,
    val rttMs: Int? = null,
    val ttl: Int? = null,
    val subnet: String? = null,
    val services: List<ServiceInfo> = emptyList(),
    val mdns: List<MdnsServiceInfo> = emptyList(),
    val upnp: UpnpInfo? = null,
    val netbios: NetbiosInfo? = null,
    val wsd: WsdInfo? = null,
    /** Highest risk of the findings for this device (UNKNOWN if not assessed). */
    val risk: RiskLevel = RiskLevel.UNKNOWN,
    /** How thoroughly the device was assessed. */
    val assessment: AssessmentDepth = AssessmentDepth.DISCOVERED,
    val isNew: Boolean = false,
    val firstSeen: Long? = null,
    val userLabel: String? = null,
    val trusted: Boolean = false,
    val notes: List<String> = emptyList(),
) {
    val displayName: String
        get() = userLabel
            ?: hostnames.firstOrNull { it.name.isNotBlank() }?.name
            ?: model?.value
            ?: upnp?.friendlyName
            ?: vendor?.let { "$it-Gerät" }
            ?: ipv4 ?: ipv6.firstOrNull() ?: key

    val primaryAddress: String get() = ipv4 ?: ipv6.firstOrNull() ?: key.substringAfter(':')
    val openServices: List<ServiceInfo> get() = services.filter { it.state == PortState.OPEN }
}

@Serializable
enum class AssessmentDepth(val label: String) {
    DISCOVERED("Nur erkannt – nicht auf Schwachstellen geprüft"),
    PORTS("Ports geprüft"),
    SERVICES("Dienste und Basisprüfungen"),
    FULL("Vollständige Sicherheitsprüfung");
}

// ---------------------------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------------------------

@Serializable
data class KevInfo(
    val dateAdded: String,
    val name: String,
    val requiredAction: String,
    val dueDate: String? = null,
    val ransomware: Boolean = false,
    val notes: String? = null,
)

@Serializable
data class ExploitAssessment(
    val publicExploitDocumented: Boolean,
    val exploitReferences: List<Reference> = emptyList(),
    val activelyExploited: Boolean,
    val ransomwareUse: Boolean = false,
    val remoteExploitable: Tri,
    val authenticationRequired: Tri,
    val userInteractionRequired: Tri,
    val versionAffected: AffectedStatus,
    val prerequisites: List<String> = emptyList(),
    val impact: List<String> = emptyList(),
    val patchAvailable: Tri,
    val urgency: String,
    val mappingReliability: String,
    val disclaimer: String = "Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk.",
)

@Serializable
data class Remediation(
    val summary: String,
    val steps: List<String> = emptyList(),
    val updates: List<String> = emptyList(),
    val configChanges: List<String> = emptyList(),
    val alternatives: List<String> = emptyList(),
    val verification: List<String> = emptyList(),
    val documentation: List<Reference> = emptyList(),
    /** Estimated effort, e.g. "ca. 15–30 Minuten". */
    val effort: String = "unbekannt",
    val downtime: String? = null,
)

@Serializable
data class Finding(
    /** Stable fingerprint (device + port + rule/CVE) used for diffing and remediation tracking. */
    val id: String,
    val deviceKey: String?,
    val ip: String?,
    val port: Int? = null,
    val protocol: Proto? = null,
    val service: String? = null,
    val category: FindingCategory,
    val ruleId: String? = null,
    val cveId: String? = null,
    val title: String,
    val description: String,
    val severity: Severity,
    val cvssScore: Double? = null,
    val cvssVector: String? = null,
    val cvssVersion: String? = null,
    val epss: Double? = null,
    val epssPercentile: Double? = null,
    val kev: KevInfo? = null,
    val published: String? = null,
    val status: AffectedStatus,
    val statusReason: String,
    val evidence: List<String> = emptyList(),
    val detectedProduct: String? = null,
    val detectedVersion: String? = null,
    val affectedRanges: List<String> = emptyList(),
    val fixedVersion: String? = null,
    val cwe: List<String> = emptyList(),
    val exploit: ExploitAssessment? = null,
    val remediation: Remediation,
    val references: List<Reference> = emptyList(),
    val priority: Priority = Priority.P3,
    /** Deduction from the security score in percent (for transparency). */
    val scoreImpact: Double = 0.0,
    /** User state: accepted risk / false positive / resolved (set via app). */
    val userState: FindingUserState = FindingUserState.OPEN,
) {
    val effectiveRisk: RiskLevel get() = if (status == AffectedStatus.NOT_AFFECTED) RiskLevel.NONE else RiskLevel.fromSeverity(severity)
}

@Serializable
enum class FindingUserState(val label: String) {
    OPEN("Offen"),
    ACCEPTED("Risiko akzeptiert"),
    FALSE_POSITIVE("Falsch-Positiv"),
    RESOLVED("Als behoben markiert");
}

// ---------------------------------------------------------------------------------------------
// Network, topology, score, scan
// ---------------------------------------------------------------------------------------------

@Serializable
data class InterfaceInfo(
    val name: String,
    val mac: String? = null,
    val ipv4: List<String> = emptyList(),
    val ipv6: List<String> = emptyList(),
    val up: Boolean = true,
    val mtu: Int? = null,
)

@Serializable
data class WifiDetails(
    val ssid: String? = null,
    val bssid: String? = null,
    val security: String? = null,
    val capabilities: String? = null,
    val frequencyMhz: Int? = null,
    val rssi: Int? = null,
    val linkSpeedMbps: Int? = null,
    val wifiStandard: String? = null,
    val wpsEnabled: Boolean? = null,
    val pmf: String? = null,
    val otherBssidsSameSsid: List<String> = emptyList(),
)

@Serializable
data class NetworkInfo(
    val interfaceName: String? = null,
    val transport: String = "unbekannt",
    val ipv4Address: String? = null,
    val ipv4PrefixLength: Int? = null,
    val ipv4Subnet: String? = null,
    val ipv6Addresses: List<String> = emptyList(),
    val ipv6Prefixes: List<String> = emptyList(),
    val gateways: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val dhcpServer: String? = null,
    val domain: String? = null,
    val ownMac: String? = null,
    val wifi: WifiDetails? = null,
    val interfaces: List<InterfaceInfo> = emptyList(),
    val vpnActive: Boolean = false,
    val privateDnsActive: Boolean = false,
    val internetValidated: Boolean = false,
    val routes: List<String> = emptyList(),
)

@Serializable
data class TopologyNode(
    val id: String,
    val label: String,
    val kind: NodeKind,
    val deviceKey: String? = null,
    val subnet: String? = null,
)

@Serializable
enum class NodeKind { INTERNET, SUBNET, DEVICE, ACCESS_POINT_VIRTUAL }

@Serializable
data class TopologyEdge(
    val from: String,
    val to: String,
    val kind: EdgeKind,
    val reason: String,
)

@Serializable
data class Topology(
    val nodes: List<TopologyNode> = emptyList(),
    val edges: List<TopologyEdge> = emptyList(),
    val notes: List<String> = emptyList(),
)

@Serializable
data class ScoreItem(
    val label: String,
    val count: Int,
    /** Factor per item in percent (e.g. 30.0 means each item reduces the remaining score by 30 %). */
    val perItemPercent: Double,
    /** Total resulting deduction in score points. */
    val points: Double,
)

@Serializable
data class SecurityScore(
    val value: Int,
    val label: String,
    /** Share of discovered devices that were actually assessed for vulnerabilities. */
    val coveragePercent: Int,
    val breakdown: List<ScoreItem> = emptyList(),
    val explanation: String,
)

@Serializable
data class ScanStats(
    val hostsInScope: Int = 0,
    val devices: Int = 0,
    val assessedDevices: Int = 0,
    val openTcpPorts: Int = 0,
    val openUdpPorts: Int = 0,
    val findings: Int = 0,
    val vulnerabilities: Int = 0,
    val criticalCves: Int = 0,
    val kevCount: Int = 0,
    val probesSent: Long = 0,
    val durationMs: Long = 0,
    val bySeverity: Map<String, Int> = emptyMap(),
    val byRisk: Map<String, Int> = emptyMap(),
)

@Serializable
data class ToolInfo(
    val appVersion: String = "",
    val rootUsed: Boolean = false,
    val rootSolution: String? = null,
    val nmapUsed: Boolean = false,
    val nmapVersion: String? = null,
    val cveDbVersion: String? = null,
    val cveCount: Int = 0,
    val kevCatalogVersion: String? = null,
    val epssDate: String? = null,
)

@Serializable
data class ScanScope(
    /** Authorised targets, e.g. ["192.168.178.0/24"] or a single IP. */
    val targets: List<String>,
    val confirmedByUser: Boolean,
    val confirmedAt: Long,
    val note: String? = null,
)

@Serializable
data class ScanResult(
    val id: Long = 0,
    val mode: ScanMode,
    val startedAt: Long,
    val finishedAt: Long? = null,
    val status: ScanStatus,
    val scope: ScanScope,
    val network: NetworkInfo,
    val devices: List<Device> = emptyList(),
    val findings: List<Finding> = emptyList(),
    val topology: Topology = Topology(),
    val score: SecurityScore? = null,
    val stats: ScanStats = ScanStats(),
    val limitations: List<String> = emptyList(),
    val tool: ToolInfo = ToolInfo(),
    val log: List<String> = emptyList(),
    /** For remediation scans: verification results of the referenced scan's findings. */
    val remediation: RemediationResult? = null,
)

@Serializable
data class RemediationCheck(
    val findingId: String,
    val title: String,
    val deviceLabel: String,
    val outcome: RemediationOutcome,
    val detail: String,
)

@Serializable
enum class RemediationOutcome(val label: String) {
    FIXED("Behoben"),
    STILL_PRESENT("Weiterhin vorhanden"),
    NOT_VERIFIABLE("Nicht überprüfbar");
}

@Serializable
data class RemediationResult(
    val baselineScanId: Long,
    val checks: List<RemediationCheck>,
)
