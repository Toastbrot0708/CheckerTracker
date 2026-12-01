package com.netsentinel.core

import com.netsentinel.core.cve.CveDataSource
import com.netsentinel.core.cve.InMemoryCveDataSource
import com.netsentinel.core.cve.ProductCatalog
import com.netsentinel.core.cve.SeedFile
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ScanStatus
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.ScopeValidator
import com.netsentinel.core.net.Timing
import com.netsentinel.core.net.portscan.PortTarget
import com.netsentinel.core.net.portscan.TcpConnectScanner
import com.netsentinel.core.probes.SshProbe
import com.netsentinel.core.probes.TlsScanner
import com.netsentinel.core.report.Anonymizer
import com.netsentinel.core.report.ClaudeBrief
import com.netsentinel.core.report.CsvReport
import com.netsentinel.core.report.HtmlReport
import com.netsentinel.core.report.JsonReport
import com.netsentinel.core.report.MarkdownReport
import com.netsentinel.core.report.TextReport
import com.netsentinel.core.scan.DiscoveryOptions
import com.netsentinel.core.scan.IcmpPinger
import com.netsentinel.core.scan.NeighborEntry
import com.netsentinel.core.scan.NmapRunner
import com.netsentinel.core.scan.PingReply
import com.netsentinel.core.scan.PortSet
import com.netsentinel.core.scan.PrivilegedOps
import com.netsentinel.core.scan.ScanConfig
import com.netsentinel.core.scan.ScanDiff
import com.netsentinel.core.scan.ScanEnvironment
import com.netsentinel.core.scan.ScanOrchestrator
import com.netsentinel.core.scan.SelfAuditInfo
import com.netsentinel.core.util.ByteWriter
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import kotlin.concurrent.thread

/**
 * End-to-end tests against real local network services (fake SSH/HTTP/Telnet servers, a JDK TLS server and,
 * if installed, a real redis-server). Verifies that the probes, rules, CVE matching with the bundled seed
 * database, scoring, topology and all report formats work on real sockets.
 */
class IntegrationTest {

    companion object {
        private val servers = ArrayList<ServerSocket>()
        private var redis: Process? = null
        var sshPort = 0; var httpPort = 0; var tlsPort = 0; var telnetPort = 0; var redisPort = 0; var closedPort = 0
        lateinit var cve: CveDataSource

        private fun localServer(handler: (Socket) -> Unit): Int {
            val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            servers += ss
            thread(isDaemon = true) {
                while (!ss.isClosed) {
                    val s = runCatching { ss.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { s.use { handler(it) } } }
                }
            }
            return ss.localPort
        }

        private fun kexInit(): ByteArray {
            val lists = listOf(
                "curve25519-sha256,diffie-hellman-group1-sha1", "ssh-rsa,ssh-dss",
                "chacha20-poly1305@openssh.com,aes128-cbc", "chacha20-poly1305@openssh.com,aes128-cbc",
                "hmac-sha2-256-etm@openssh.com,hmac-md5", "hmac-sha2-256-etm@openssh.com,hmac-md5", "none", "none", "", "",
            )
            val payload = ByteWriter().u8(20).zeros(16).apply { lists.forEach { l -> u32be(l.length.toLong()); ascii(l) } }.u8(0).u32be(0).toByteArray()
            var pad = 8 - (5 + payload.size) % 8
            if (pad < 4) pad += 8
            return ByteWriter().u32be((payload.size + pad + 1).toLong()).u8(pad).bytes(payload).zeros(pad).toByteArray()
        }

        private val json = Json { ignoreUnknownKeys = true }

        @BeforeClass @JvmStatic
        fun setUp() {
            // ---- fake OpenSSH 7.4 with weak algorithms and no strict-kex (Terrapin)
            sshPort = localServer { s ->
                s.getOutputStream().write("SSH-2.0-OpenSSH_7.4\r\n".toByteArray())
                s.soTimeout = 3000
                val buf = ByteArray(256); s.getInputStream().read(buf)
                s.getOutputStream().write(kexInit()); s.getOutputStream().flush()
                Thread.sleep(300)
            }
            // ---- fake router login page on plain HTTP served by a vulnerable Apache version
            httpPort = localServer { s -> serveHttp(s) }
            // ---- fake telnet with IAC negotiation and login prompt
            telnetPort = localServer { s ->
                s.getOutputStream().write(byteArrayOf(255.toByte(), 253.toByte(), 1, 255.toByte(), 251.toByte(), 3))
                s.getOutputStream().write("BusyBox v1.24.1 built-in shell\r\nlogin: ".toByteArray()); s.getOutputStream().flush()
                Thread.sleep(800)
            }
            // ---- JDK TLS server (TLS 1.2/1.3 only, self-signed certificate)
            tlsPort = startTlsServer()
            // ---- closed port
            closedPort = ServerSocket(0).use { it.localPort }
            // ---- real redis without auth, if installed
            val redisBin = listOf("/usr/bin/redis-server", "/usr/local/bin/redis-server").firstOrNull { File(it).canExecute() }
            if (redisBin != null) {
                redisPort = ServerSocket(0).use { it.localPort }
                redis = ProcessBuilder(redisBin, "--port", "$redisPort", "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--protected-mode", "no")
                    .redirectErrorStream(true).redirectOutput(File.createTempFile("redis", ".log")).start()
                repeat(50) { if (runCatching { Socket("127.0.0.1", redisPort).close(); true }.getOrDefault(false)) return@repeat; Thread.sleep(100) }
            }
            // ---- bundled offline CVE database
            val seedFile = File("../app/src/main/assets/cvedb/seed.json.gz")
            val catalog = ProductCatalog.parse(File("../app/src/main/assets/cvedb/products.json").readText())
            val seed = GZIPInputStream(FileInputStream(seedFile)).use { json.decodeFromString(SeedFile.serializer(), it.readBytes().toString(Charsets.UTF_8)) }
            cve = InMemoryCveDataSource.fromSeed(seed, catalog)
        }

        private fun serveHttp(s: Socket) {
            s.soTimeout = 3000
            val req = ByteArray(4096); val n = s.getInputStream().read(req)
            val line = String(req, 0, maxOf(n, 0)).substringBefore("\r\n")
            val body = if (line.startsWith("GET / ")) "<html><head><title>Router Login</title></head><body><form><input type=\"password\" name=\"p\"></form></body></html>" else "not found"
            val code = if (line.startsWith("GET / ")) "200 OK" else "404 Not Found"
            s.getOutputStream().write(("HTTP/1.1 $code\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/html\r\nSet-Cookie: SID=abc; Path=/\r\n" +
                "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray())
            s.getOutputStream().flush()
        }

        private fun startTlsServer(): Int {
            val dir = kotlin.io.path.createTempDirectory("ns-tls").toFile()
            val ks = File(dir, "ks.p12")
            val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
            val p = ProcessBuilder(keytool, "-genkeypair", "-alias", "srv", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", "CN=nas.example.internal",
                "-storetype", "PKCS12", "-keystore", ks.absolutePath, "-storepass", "changeit", "-keypass", "changeit").redirectErrorStream(true).start()
            p.waitFor(60, TimeUnit.SECONDS)
            val store = KeyStore.getInstance("PKCS12").apply { FileInputStream(ks).use { load(it, "changeit".toCharArray()) } }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, "changeit".toCharArray()) }
            val ctx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
            val ss = ctx.serverSocketFactory.createServerSocket(0, 50, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
            servers += ss
            thread(isDaemon = true) {
                while (!ss.isClosed) {
                    val s = runCatching { ss.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { s.use { serveHttp(it) } } }
                }
            }
            return ss.localPort
        }

        @AfterClass @JvmStatic
        fun tearDown() {
            servers.forEach { runCatching { it.close() } }
            redis?.destroy()
        }
    }

    private fun ctx(): ProbeContext = ProbeContext(ScopeValidator.validate(listOf("127.0.0.1")).guard!!, Timing.NORMAL)

    @Test fun tcpConnectScanner() = runBlocking {
        val res = ArrayList<com.netsentinel.core.net.portscan.PortScanResult>()
        TcpConnectScanner(ctx()).scan(listOf(PortTarget("127.0.0.1", sshPort), PortTarget("127.0.0.1", closedPort)), onResult = { synchronized(res) { res += it } })
        assertEquals(com.netsentinel.core.model.PortState.OPEN, res.first { it.port == sshPort }.state)
        assertEquals(com.netsentinel.core.model.PortState.CLOSED, res.first { it.port == closedPort }.state)
    }

    @Test fun scopeIsEnforced() = runBlocking {
        val c = ctx()
        val r = runCatching { c.tcp("127.0.0.2", sshPort) { } }
        assertTrue(r.exceptionOrNull() is SecurityException)
    }

    @Test fun sshProbeParsesKexInit() = runBlocking {
        val r = SshProbe.probe(ctx(), "127.0.0.1", sshPort)!!
        assertEquals("OpenSSH_7.4", r.info.software)
        assertEquals(true, r.terrapinVulnerable)
        assertTrue(r.info.weakAlgorithms.any { it.contains("diffie-hellman-group1-sha1") })
        assertTrue(r.info.weakAlgorithms.any { it.contains("hmac-md5") })
    }

    @Test fun tlsScannerOnJdkServer() = runBlocking {
        val t = TlsScanner.analyze(ctx(), "127.0.0.1", tlsPort, deep = true)!!
        assertTrue(t.supportedProtocols.toString(), "TLSv1.2" in t.supportedProtocols && "TLSv1.3" in t.supportedProtocols)
        assertFalse("TLSv1.0" in t.supportedProtocols)
        assertFalse("SSLv3" in t.supportedProtocols)
        assertTrue(t.weakCipherClasses.isEmpty())
        assertNotNull(t.certificate)
        assertTrue(t.certificate!!.selfSigned)
        assertEquals(2048, t.certificate!!.publicKeyBits)
    }

    private class FakeEnv(override val cve: CveDataSource) : ScanEnvironment {
        override suspend fun networkInfo() = NetworkInfo(interfaceName = "lo", transport = "Test", ipv4Address = "127.0.0.9", ipv4PrefixLength = 8, ipv4Subnet = "127.0.0.0/8",
            gateways = listOf("127.0.0.1"), dnsServers = emptyList(), internetValidated = false)
        override val pinger = object : IcmpPinger {
            override suspend fun sweep(ips: List<String>, timeoutMs: Int, ratePerSecond: Int, onReply: (PingReply) -> Unit) { ips.filter { it == "127.0.0.1" }.forEach { onReply(PingReply(it, 1, 64)) } }
            override suspend fun pingAllNodesV6(iface: String, timeoutMs: Int) = emptyList<PingReply>()
            override suspend fun pingWithTtl(ip: String, timeoutMs: Int) = PingReply(ip, 1, 64)
        }
        override suspend fun neighborsUnprivileged() = emptyList<NeighborEntry>()
        override val privileged: PrivilegedOps? = null
        override val nmap: NmapRunner? = null
        override fun vendorForMac(mac: String): String? = null
        override fun acquireMulticast() = AutoCloseable { }
        override suspend fun wifiDetails() = WifiDetails(ssid = "TestNetz", bssid = "aa:bb:cc:00:00:01", capabilities = "[WPA2-PSK-TKIP+CCMP][WPS][ESS]", security = "WPA2")
        override suspend fun selfAudit() = SelfAuditInfo("14", 34, "2023-01-05", 5555, true, "Enforcing", true, "Magisk", emptyList(), true, "Pixel", "Google")
        override suspend fun knownDeviceKeys() = emptySet<String>()
        override val appVersion = "test"
        override fun log(message: String) {}
    }

    @Test fun endToEndScanAndReports() = runBlocking {
        val ports = listOfNotNull(sshPort, httpPort, tlsPort, telnetPort, redisPort.takeIf { it > 0 }, closedPort)
        val cfg = ScanConfig.preset(ScanMode.CUSTOM, listOf("127.0.0.1"), true).copy(
            portSet = PortSet.CUSTOM, customPorts = ports, udpProbes = false, tlsDeep = true, httpPathChecks = true,
            discovery = DiscoveryOptions(icmp = true, tcpPing = false, neighborTable = false, mdns = false, ssdp = false, netbios = false, wsDiscovery = false, reverseDns = false, ipv6 = false),
            maxDurationMinutes = 5,
        )
        val result: ScanResult = ScanOrchestrator(FakeEnv(cve)).run(cfg)
        assertEquals(result.log.joinToString("\n"), ScanStatus.COMPLETED, result.status)
        val dev = result.devices.first { it.ipv4 == "127.0.0.1" }
        val byPort = dev.services.associateBy { it.port }
        assertEquals("OpenSSH", byPort[sshPort]!!.product)
        assertEquals("apache_httpd", byPort[httpPort]!!.productId)
        assertEquals("2.4.49", byPort[httpPort]!!.version)
        assertNotNull(byPort[tlsPort]!!.tls)
        assertEquals("telnet", byPort[telnetPort]!!.name)

        val ids = result.findings.mapNotNull { it.ruleId }.toSet()
        assertTrue(ids.toString(), "R-TELNET" in ids)
        assertTrue(ids.toString(), "R-SSH-TERRAPIN" in ids)
        assertTrue(ids.toString(), "R-SSH-WEAKALGO" in ids)
        assertTrue(ids.toString(), "R-HTTP-ADMIN-CLEAR" in ids)
        assertTrue(ids.toString(), "R-WIFI-WPS" in ids)
        assertTrue(ids.toString(), "R-WIFI-TKIP-MIXED" in ids)
        assertTrue(ids.toString(), "R-SELF-ADB" in ids)
        assertTrue(ids.toString(), "R-SELF-PATCH" in ids)
        if (redisPort > 0) assertTrue(ids.toString(), "R-REDIS-NOAUTH" in ids)

        // CVE matching against the real seed: Apache 2.4.49 path traversal is in CISA KEV
        val apacheCve = result.findings.firstOrNull { it.cveId == "CVE-2021-41773" }
        assertNotNull("CVE-2021-41773 expected", apacheCve)
        assertEquals(AffectedStatus.PROBABLE, apacheCve!!.status)
        assertNotNull(apacheCve.kev)
        assertTrue(apacheCve.exploit!!.activelyExploited)
        assertTrue(result.findings.any { it.cveId != null && it.detectedProduct == "OpenSSH" })
        assertTrue(result.findings.filter { it.cveId != null && it.severity == Severity.CRITICAL }.isNotEmpty())

        // score, topology, comparison
        val score = result.score!!
        assertTrue(score.value in 0..60)
        assertTrue(score.breakdown.isNotEmpty())
        assertTrue(result.topology.nodes.isNotEmpty())
        assertTrue(ScanDiff.compare(result, result).isEmpty)

        // reports
        val md = MarkdownReport.render(result)
        assertTrue(md.contains("Security Audit Report") && md.contains("CVE-2021-41773"))
        val html = HtmlReport.render(result)
        assertTrue(html.contains("<svg") && html.contains("CVE-2021-41773"))
        assertTrue(TextReport.render(result).contains("MASSNAHMEN"))
        assertTrue(CsvReport.findings(result).lines().size > 5)
        assertTrue(CsvReport.devices(result).contains("127.0.0.1"))
        assertEquals(result.findings.size, json.decodeFromString(ScanResult.serializer(), JsonReport.render(result)).findings.size)
        val brief = ClaudeBrief.render(result)
        assertTrue(brief.startsWith(ClaudeBrief.PROMPT))
        assertTrue(brief.contains("Betroffenes Gerät") && brief.contains("Erfolgskontrolle") && brief.contains("CVE-2021-41773"))

        // anonymisation
        val anon = Anonymizer.anonymize(result).scan
        val anonJson = JsonReport.render(anon)
        assertFalse(anonJson.contains("\"127.0.0.1\""))
        assertTrue(anonJson.contains("192.0.2.1"))
        assertFalse(anonJson.contains("TestNetz"))
        File("build/e2e-report.html").apply { parentFile.mkdirs() }.writeText(html)
        File("build/e2e-claude-brief.md").writeText(brief)
    }
}
