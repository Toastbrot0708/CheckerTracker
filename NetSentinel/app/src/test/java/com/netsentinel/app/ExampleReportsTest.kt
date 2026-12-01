package com.netsentinel.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.netsentinel.app.report.PdfReportRenderer
import com.netsentinel.core.analysis.CveFindings
import com.netsentinel.core.analysis.DeviceClassifier
import com.netsentinel.core.analysis.RiskEngine
import com.netsentinel.core.cve.InMemoryCveDataSource
import com.netsentinel.core.cve.ProductCatalog
import com.netsentinel.core.cve.SeedFile
import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.CertificateInfo
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DiscoveryMethod
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.HttpInfo
import com.netsentinel.core.model.MdnsServiceInfo
import com.netsentinel.core.model.NameRecord
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.RdpInfo
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ScanScope
import com.netsentinel.core.model.ScanStats
import com.netsentinel.core.model.ScanStatus
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.SmbInfo
import com.netsentinel.core.model.SshInfo
import com.netsentinel.core.model.TlsInfo
import com.netsentinel.core.model.ToolInfo
import com.netsentinel.core.model.UpnpInfo
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.report.Anonymizer
import com.netsentinel.core.report.ClaudeBrief
import com.netsentinel.core.report.CsvReport
import com.netsentinel.core.report.HtmlReport
import com.netsentinel.core.report.MarkdownReport
import com.netsentinel.core.rules.NetworkRules
import com.netsentinel.core.rules.ServiceRules
import com.netsentinel.core.topology.TopologyBuilder
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.util.zip.GZIPInputStream

/**
 * Builds a realistic home-network scan from device/service observations, evaluates it with the real rule engine
 * and the bundled CVE database, renders all report formats (incl. the native PDF renderer) and – with
 * NS_SCREENSHOTS=1 – stores them as documentation examples in docs/beispiele.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = FreshTestApp::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ExampleReportsTest {

    private fun dev(ip: String, mac: String, name: String, vendor: String, services: List<ServiceInfo>, roles: Set<DeviceRole> = emptySet(),
                    mdns: List<MdnsServiceInfo> = emptyList(), upnp: UpnpInfo? = null, ttl: Int = 64, depth: AssessmentDepth = AssessmentDepth.FULL) =
        Device(key = "mac:$mac", ipv4 = ip, mac = mac, vendor = vendor, hostnames = listOf(NameRecord(name, "DNS (PTR)")), roles = roles,
            discoveredBy = setOf(DiscoveryMethod.ICMP, DiscoveryMethod.ARP), ttl = ttl, subnet = "192.168.178.0/24", services = services,
            mdns = mdns, upnp = upnp, assessment = depth)

    private fun svc(port: Int, name: String, product: String? = null, version: String? = null, pid: String? = null, proto: Proto = Proto.TCP,
                    distro: String? = null, facts: Map<String, String> = emptyMap(), banner: String? = null) =
        ServiceInfo(port, proto, PortState.OPEN, name, product, version, pid, distroHint = distro, banner = banner, detection = "Protokoll-Probe", confidence = 90, facts = facts)

    fun buildScan(): ScanResult = runBlocking {
        val seed = GZIPInputStream(File("src/main/assets/cvedb/seed.json.gz").inputStream()).use {
            Json { ignoreUnknownKeys = true }.decodeFromString(SeedFile.serializer(), it.readBytes().toString(Charsets.UTF_8))
        }
        val db = InMemoryCveDataSource.fromSeed(seed, ProductCatalog.parse(File("src/main/assets/cvedb/products.json").readText()))
        val now = System.currentTimeMillis()
        val cert = CertificateInfo("CN=router.local", "CN=router.local", "1", now - 900L * 86_400_000, now - 10L * 86_400_000, true, "SHA256withRSA", "RSA", 1024, emptyList(), "AA:BB")
        val router = dev("192.168.178.1", "3c:a6:2f:12:34:56", "router.local", "AVM GmbH", listOf(
            svc(53, "dns", "dnsmasq", "2.78", "dnsmasq", Proto.UDP, facts = mapOf("dns.version" to "dnsmasq-2.78"), banner = "version.bind: dnsmasq-2.78"),
            svc(80, "http", "Apache httpd", "2.4.49", "apache_httpd", banner = "Apache/2.4.49 (Unix)").copy(http = HttpInfo(200, "HTTP/1.1 200 OK", "Apache/2.4.49 (Unix)", title = "Router Login",
                missingSecurityHeaders = listOf("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"), looksLikeLogin = true, looksLikeAdmin = true, application = "Router-Weboberfläche")),
            svc(443, "https", "Apache httpd", "2.4.49", "apache_httpd").copy(tunnel = "ssl", tls = TlsInfo(listOf("TLSv1.2", "TLSv1.0"), listOf("TLSv1.3", "SSLv3", "SSLv2"), "AES128-SHA", listOf("3DES"), false, true, false, cert, 1)),
            svc(1900, "upnp", "MiniUPnPd", "1.9", "miniupnpd", Proto.UDP, banner = "Linux/3.4 UPnP/1.0 MiniUPnPd/1.9"),
        ), setOf(DeviceRole.GATEWAY, DeviceRole.DNS_SERVER, DeviceRole.UPNP_IGD), upnp = UpnpInfo(server = "Linux/3.4 UPnP/1.0 MiniUPnPd/1.9", deviceType = "urn:schemas-upnp-org:device:InternetGatewayDevice:1", manufacturer = "AVM", modelName = "FRITZ!Box 7490"))
        val nas = dev("192.168.178.20", "00:11:32:ab:cd:ef", "diskstation", "Synology Incorporated", listOf(
            svc(22, "ssh", "OpenSSH", "7.4p1", "openssh", distro = "Debian 9", banner = "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7", facts = mapOf("ssh.terrapin" to "true"))
                .copy(ssh = SshInfo("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7", "2.0", "OpenSSH_7.4p1", ciphers = listOf("chacha20-poly1305@openssh.com", "aes128-cbc"), weakAlgorithms = listOf("Cipher: aes128-cbc", "KEX: diffie-hellman-group1-sha1"))),
            svc(445, "smb", "Microsoft SMB", "SMB 3.1.1").copy(smb = SmbInfo(smb1Enabled = true, dialects = listOf("SMB 1 (NT LM 0.12)", "SMB 3.1.1"), highestDialect = "SMB 3.1.1", signingEnabled = true, signingRequired = false, osVersion = "Samba/Unix (NTLM-Version 6.1.0)")),
            svc(5000, "http", "nginx", "1.16.1", "nginx", banner = "nginx/1.16.1"),
        ), mdns = listOf(MdnsServiceInfo("diskstation", "_smb._tcp", 445)))
        val pc = dev("192.168.178.31", "f0:de:f1:11:22:33", "DESKTOP-ALT", "Wistron InfoComm", listOf(
            svc(135, "msrpc"), svc(445, "smb", "Microsoft SMB", "SMB 2.1").copy(smb = SmbInfo(smb1Enabled = true, highestDialect = "SMB 2.1", signingRequired = false, osVersion = "Windows 7 / Server 2008 R2 (NT 6.1 Build 7601)", osBuild = 7601)),
            svc(3389, "rdp", "Remote Desktop (RDP)").copy(rdp = RdpInfo("TLS (ohne NLA)", nlaRequired = false, standardRdpSecurityAllowed = true, tlsAllowed = true)),
        ), ttl = 128)
        val cam = dev("192.168.178.50", "c0:56:e3:44:55:66", "ipcam-garten", "Hangzhou Hikvision Digital Technology", listOf(
            svc(23, "telnet", banner = "BusyBox v1.19.4 built-in shell · login:"), svc(554, "rtsp", "Hikvision RTSP"), svc(80, "http", "Hikvision Web Server").copy(http = HttpInfo(200, title = "Hikvision", looksLikeLogin = true, looksLikeAdmin = true, application = "Hikvision")),
        ))
        val pi = dev("192.168.178.60", "b8:27:eb:aa:bb:cc", "raspberrypi", "Raspberry Pi Foundation", listOf(
            svc(6379, "redis", "Redis", "6.0.9", "redis", facts = mapOf("redis.noauth" to "yes"), banner = "Redis 6.0.9 (ohne Authentifizierung)"),
            svc(1883, "mqtt", "MQTT-Broker", facts = mapOf("mqtt.plain" to "yes")),
        ))
        val tv = dev("192.168.178.70", "a8:23:fe:01:02:03", "wohnzimmer-tv", "LG Electronics", listOf(svc(3000, "http", "LG webOS")), mdns = listOf(MdnsServiceInfo("Wohnzimmer TV", "_airplay._tcp", 7000, txt = mapOf("model" to "OLED55C1"))))
        val phone = dev("192.168.178.80", "da:a1:19:99:88:77", "iPhone", "", emptyList()).copy(macRandomized = true, vendor = null)
        val me = dev("192.168.178.40", "02:00:00:44:44:44", "Dieses Smartphone", "", emptyList(), setOf(DeviceRole.THIS_DEVICE))
        val unknown = dev("192.168.178.90", "10:d5:61:00:00:01", "", "Tuya Smart Inc.", emptyList(), depth = AssessmentDepth.DISCOVERED).copy(hostnames = emptyList())
        var devices = listOf(router, me, nas, pc, cam, pi, tv, phone, unknown).map { d ->
            val c = DeviceClassifier.classify(d)
            d.copy(type = c.type, os = c.os, model = c.model, firmware = c.firmware, isNew = d.key == unknown.key)
        }
        val network = NetworkInfo(interfaceName = "wlan0", transport = "WLAN", ipv4Address = "192.168.178.40", ipv4PrefixLength = 24, ipv4Subnet = "192.168.178.0/24",
            gateways = listOf("192.168.178.1"), dnsServers = listOf("192.168.178.1"), dhcpServer = "192.168.178.1", domain = "fritz.box",
            wifi = WifiDetails(ssid = "Familie Muster", bssid = "3c:a6:2f:12:34:57", security = "WPA2", capabilities = "[WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS]", frequencyMhz = 2437, pmf = "nicht angekündigt"),
            internetValidated = true)
        val findings = ArrayList<Finding>()
        val cve = CveFindings(db)
        for (d in devices) {
            findings += ServiceRules.evaluate(d)
            for (s in d.openServices) findings += cve.evaluate(d, s)
        }
        findings += NetworkRules.wifi(network.wifi)
        findings += NetworkRules.segmentation(devices, network)
        findings += NetworkRules.upnp(devices)
        findings += NetworkRules.newDevices(devices)
        val annotated = RiskEngine.annotate(findings.distinctBy { it.id })
        devices = devices.map { it.copy(risk = RiskEngine.deviceRisk(it, annotated)) }
        val score = RiskEngine.score(devices, annotated)
        ScanResult(
            mode = ScanMode.DEEP, startedAt = now - 11 * 60_000, finishedAt = now, status = ScanStatus.COMPLETED,
            scope = ScanScope(listOf("192.168.178.0/24"), true, now - 11 * 60_000), network = network, devices = devices, findings = annotated,
            topology = TopologyBuilder.build(devices, network, true), score = score,
            stats = ScanStats(hostsInScope = 254, devices = devices.size, assessedDevices = devices.count { it.assessment != AssessmentDepth.DISCOVERED },
                openTcpPorts = devices.sumOf { d -> d.openServices.count { it.protocol == Proto.TCP } }, openUdpPorts = devices.sumOf { d -> d.openServices.count { it.protocol == Proto.UDP } },
                findings = annotated.size, vulnerabilities = annotated.count { it.severity >= Severity.LOW }, criticalCves = annotated.count { it.cveId != null && it.severity == Severity.CRITICAL },
                kevCount = annotated.count { it.kev != null }, durationMs = 11 * 60_000),
            limitations = listOf("Beispielbericht: erzeugt aus simulierten Beobachtungen eines typischen Heimnetzes, bewertet mit der echten Regel-Engine und der Offline-CVE-Datenbank."),
            tool = ToolInfo(appVersion = BuildConfig.VERSION_NAME, rootUsed = true, rootSolution = "Magisk", cveDbVersion = seed.generatedAt, cveCount = seed.cves.size,
                kevCatalogVersion = seed.sources.kev?.catalogVersion, epssDate = seed.sources.epss?.scoreDate),
        )
    }

    @Test fun rendersAllFormatsIncludingPdf() {
        val scan = buildScan()
        assertTrue(scan.findings.any { it.cveId == "CVE-2021-41773" && it.kev != null })
        assertTrue(scan.findings.any { it.ruleId == "R-SMB1" })
        assertTrue(scan.findings.any { it.ruleId == "R-EOL-WINDOWS" })
        assertTrue(scan.findings.any { it.ruleId == "R-REDIS-NOAUTH" })
        // android.graphics.pdf.PdfDocument has no native backend in Robolectric ("document is closed"); on devices it works.
        val pdf = runCatching { PdfReportRenderer().render(scan) }.getOrElse { e ->
            if (e is IllegalStateException && e.message?.contains("closed") == true) null else throw e
        }
        pdf?.let { assertTrue(it.size > 20_000 && String(it, 0, 5) == "%PDF-") }
        assertTrue(HtmlReport.render(scan).contains("<svg"))
        if (System.getenv("NS_SCREENSHOTS") == "1") {
            val dir = File("../docs/beispiele").apply { mkdirs() }
            pdf?.let { File(dir, "Beispiel-Security-Audit-Report.pdf").writeBytes(it) }
            File(dir, "Beispiel-Security-Audit-Report.html").writeText(HtmlReport.render(scan))
            File(dir, "Beispiel-Security-Audit-Report.md").writeText(MarkdownReport.render(scan))
            File(dir, "Beispiel-Befunde.csv").writeText("﻿" + CsvReport.findings(scan))
            File(dir, "Beispiel-Claude-Remediation-Brief.md").writeText(ClaudeBrief.render(scan))
            File(dir, "Beispiel-Claude-Remediation-Brief-anonymisiert.md").writeText(ClaudeBrief.render(Anonymizer.anonymize(scan).scan, anonymized = true))
        }
    }
}
