package com.netsentinel.app

import com.netsentinel.core.analysis.RiskEngine
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.DiscoveryMethod
import com.netsentinel.core.model.Estimate
import com.netsentinel.core.model.Evidence
import com.netsentinel.core.model.ExploitAssessment
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.KevInfo
import com.netsentinel.core.model.NameRecord
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.Reference
import com.netsentinel.core.model.Remediation
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ScanScope
import com.netsentinel.core.model.ScanStats
import com.netsentinel.core.model.ScanStatus
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.Tri
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.topology.TopologyBuilder
import kotlinx.coroutines.runBlocking

/** Robolectric application: in-memory DB, one realistic scan pre-loaded, onboarding completed. */
class TestApp : NetSentinelApp() {
    override fun createContainer() = AppContainer(this, testMode = true)
    override fun startupTasks() {
        container.settings.update { it.copy(onboardingDone = true) }
        runBlocking {
            container.scans.save(TestData.scan(System.currentTimeMillis() - 86_400_000L, withNewIssue = false))
            container.scans.save(TestData.scan(System.currentTimeMillis(), withNewIssue = true))
        }
    }
}

/** Robolectric application starting with the onboarding flow and an empty database. */
class FreshTestApp : NetSentinelApp() {
    override fun createContainer() = AppContainer(this, testMode = true)
    override fun startupTasks() {}
}

object TestData {
    private fun device(ip: String, mac: String, name: String, type: DeviceType, roles: Set<DeviceRole> = emptySet(), services: List<ServiceInfo> = emptyList(), new: Boolean = false) = Device(
        key = "mac:$mac", ipv4 = ip, mac = mac, vendor = "Testhersteller", hostnames = listOf(NameRecord(name, "mDNS")),
        type = Estimate(type, Evidence.ESTIMATED, 70, listOf("Testdaten")), os = Estimate("Linux", Evidence.ESTIMATED, 40, listOf("TTL 64")),
        roles = roles, discoveredBy = setOf(DiscoveryMethod.ICMP, DiscoveryMethod.ARP), subnet = "192.168.178.0/24", services = services,
        assessment = AssessmentDepth.FULL, isNew = new,
    )

    fun scan(at: Long, withNewIssue: Boolean): ScanResult {
        val ssh = ServiceInfo(22, Proto.TCP, PortState.OPEN, "ssh", "OpenSSH", "7.4p1", "openssh", distroHint = "Debian 9", banner = "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7", detection = "SSH-Banner", confidence = 95)
        val http = ServiceInfo(80, Proto.TCP, PortState.OPEN, "http", "Apache httpd", "2.4.49", "apache_httpd", banner = "Apache/2.4.49", detection = "HTTP", confidence = 85)
        val telnet = ServiceInfo(23, Proto.TCP, PortState.OPEN, "telnet", detection = "Protokoll-Probe", confidence = 90)
        val router = device("192.168.178.1", "3c:a6:2f:00:00:01", "fritz.box", DeviceType.ROUTER, setOf(DeviceRole.GATEWAY), listOf(http, if (withNewIssue) telnet else ssh))
        val nas = device("192.168.178.20", "00:11:32:00:00:02", "DiskStation", DeviceType.NAS, services = listOf(ssh))
        val phone = device("192.168.178.30", "da:a1:19:00:00:03", "Pixel-Test", DeviceType.SMARTPHONE, new = withNewIssue)
        val me = device("192.168.178.40", "02:00:00:00:00:04", "Dieses Smartphone", DeviceType.THIS_DEVICE, setOf(DeviceRole.THIS_DEVICE))
        val cam = device("192.168.178.50", "c0:56:e3:00:00:05", "ipcam", DeviceType.CAMERA).copy(assessment = AssessmentDepth.DISCOVERED)
        val devices = listOf(router, nas, phone, me, cam)
        val findings = mutableListOf(
            Finding(
                id = "cve-apache", deviceKey = router.key, ip = router.ipv4, port = 80, protocol = Proto.TCP, service = "http", category = FindingCategory.CVE,
                cveId = "CVE-2021-41773", title = "CVE-2021-41773 in Apache HTTP Server 2.4.49", description = "Path traversal in Apache HTTP Server 2.4.49.",
                severity = Severity.HIGH, cvssScore = 7.5, cvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cvssVersion = "3.1", epss = 0.94, epssPercentile = 0.99,
                kev = KevInfo("2021-11-03", "Apache HTTP Server Path Traversal", "Apply updates"), published = "2021-10-05", status = AffectedStatus.PROBABLE,
                statusReason = "Version 2.4.49 im betroffenen Bereich.", evidence = listOf("Server: Apache/2.4.49"), detectedProduct = "Apache HTTP Server", detectedVersion = "2.4.49",
                affectedRanges = listOf("Version 2.4.49"), fixedVersion = "2.4.51",
                exploit = ExploitAssessment(true, listOf(Reference("https://www.exploit-db.com/exploits/50383", "EDB-50383", listOf("Exploit"))), true, false, Tri.YES, Tri.NO, Tri.NO,
                    AffectedStatus.PROBABLE, listOf("Netzwerkzugriff"), listOf("Vertraulichkeit: hoch"), Tri.YES, "Sehr hoch", "Mittel bis hoch"),
                remediation = Remediation("Apache HTTP Server auf Version 2.4.51 oder neuer aktualisieren.", listOf("Backup erstellen", "Update einspielen"), effort = "ca. 30–90 Minuten"),
                references = listOf(Reference("https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "NVD")),
            ),
            Finding(
                id = "ssh-weak", deviceKey = nas.key, ip = nas.ipv4, port = 22, protocol = Proto.TCP, service = "ssh", category = FindingCategory.TLS, ruleId = "R-SSH-WEAKALGO",
                title = "Schwache SSH-Algorithmen angeboten", description = "Veraltete Verfahren.", severity = Severity.MEDIUM, status = AffectedStatus.CONFIRMED,
                statusReason = "KEXINIT ausgewertet.", remediation = Remediation("Nur moderne Algorithmen zulassen.", configChanges = listOf("KexAlgorithms curve25519-sha256")),
            ),
        )
        if (withNewIssue) findings += Finding(
            id = "telnet", deviceKey = router.key, ip = router.ipv4, port = 23, protocol = Proto.TCP, service = "telnet", category = FindingCategory.INSECURE_PROTOCOL, ruleId = "R-TELNET",
            title = "Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung)", description = "Telnet überträgt Zugangsdaten im Klartext.", severity = Severity.HIGH,
            status = AffectedStatus.CONFIRMED, statusReason = "Login-Aufforderung empfangen.", remediation = Remediation("Telnet deaktivieren.", effort = "ca. 10–20 Minuten"),
        )
        val annotated = RiskEngine.annotate(findings)
        val withRisk = devices.map { it.copy(risk = RiskEngine.deviceRisk(it, annotated)) }
        val network = NetworkInfo(interfaceName = "wlan0", transport = "WLAN", ipv4Address = "192.168.178.40", ipv4PrefixLength = 24, ipv4Subnet = "192.168.178.0/24",
            gateways = listOf("192.168.178.1"), dnsServers = listOf("192.168.178.1"), wifi = WifiDetails(ssid = "Heimnetz", bssid = "3c:a6:2f:00:00:09", security = "WPA2"), internetValidated = true)
        return ScanResult(
            mode = ScanMode.STANDARD, startedAt = at, finishedAt = at + 120_000, status = ScanStatus.COMPLETED,
            scope = ScanScope(listOf("192.168.178.0/24"), true, at), network = network, devices = withRisk, findings = annotated,
            topology = TopologyBuilder.build(withRisk, network, true), score = RiskEngine.score(withRisk, annotated),
            stats = ScanStats(devices = 5, assessedDevices = 4, openTcpPorts = 4, findings = annotated.size, vulnerabilities = annotated.size, criticalCves = 0, kevCount = 1, durationMs = 120_000),
            limitations = listOf("Testdaten"),
        )
    }
}
