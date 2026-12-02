package com.netsentinel.core

import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsQuestion
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.tools.CheckStatus
import com.netsentinel.core.tools.DnsClient
import com.netsentinel.core.tools.Dmarc
import com.netsentinel.core.tools.HostnameMatch
import com.netsentinel.core.tools.InternetDb
import com.netsentinel.core.tools.MailChecker
import com.netsentinel.core.tools.PingLine
import com.netsentinel.core.tools.PingParser
import com.netsentinel.core.tools.PingStats
import com.netsentinel.core.tools.PublicIp
import com.netsentinel.core.tools.Rdap
import com.netsentinel.core.tools.RdapKind
import com.netsentinel.core.tools.RobotsTxt
import com.netsentinel.core.tools.SecurityHeaders
import com.netsentinel.core.tools.SecurityTxt
import com.netsentinel.core.tools.SocketTester
import com.netsentinel.core.tools.SpeedMath
import com.netsentinel.core.tools.Spf
import com.netsentinel.core.tools.SubnetCalc
import com.netsentinel.core.tools.SubnetResult
import com.netsentinel.core.tools.TargetClass
import com.netsentinel.core.tools.ToolTargets
import com.netsentinel.core.tools.TraceParser
import com.netsentinel.core.tools.WakeOnLan
import com.netsentinel.core.tools.WebInspector
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Ipv4Cidr
import kotlinx.coroutines.runBlocking
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.Closeable
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

class ToolTargetsTest {
    @Test fun parsesHostsUrlsAndPorts() {
        assertEquals("example.com", ToolTargets.parse("https://Example.COM/path?q=1")!!.host)
        assertEquals(8443, ToolTargets.parse("https://example.com:8443/")!!.port)
        assertEquals("192.168.1.1", ToolTargets.parse("192.168.1.1")!!.host)
        val v6 = ToolTargets.parse("[2001:db8::1]:443")!!
        assertTrue(v6.isIpv6); assertEquals(443, v6.port)
        assertEquals("xn--bcher-kva.example", ToolTargets.parse("bücher.example")!!.host)
        assertEquals("_dmarc.example.com", ToolTargets.normalizeHostname("_dmarc.example.com"))
        // option injection and garbage are rejected
        assertNull(ToolTargets.parse("-c 5 example.com"))
        assertNull(ToolTargets.parse("example.com; reboot"))
        assertNull(ToolTargets.parse("1.2.3.999"))
        assertNull(ToolTargets.parse("ftp://example.com"))
    }

    @Test fun classifiesTargets() {
        assertEquals(TargetClass.PRIVATE, ToolTargets.classify("192.168.178.1"))
        assertEquals(TargetClass.PRIVATE, ToolTargets.classify("100.64.1.1"))
        assertEquals(TargetClass.PRIVATE, ToolTargets.classify("fe80::1"))
        assertEquals(TargetClass.PRIVATE, ToolTargets.classify("fd12:3456::1"))
        assertEquals(TargetClass.PUBLIC, ToolTargets.classify("8.8.8.8"))
        assertEquals(TargetClass.PUBLIC, ToolTargets.classify("2001:4860:4860::8888"))
        assertEquals(TargetClass.SPECIAL, ToolTargets.classify("224.0.0.251"))
        assertEquals(TargetClass.SPECIAL, ToolTargets.classify("203.0.113.5"))
        assertEquals(TargetClass.SPECIAL, ToolTargets.classify("255.255.255.255"))
        assertEquals(1000L, ToolTargets.minPingIntervalMs("8.8.8.8"))
        assertEquals(200L, ToolTargets.minPingIntervalMs("192.168.1.1"))
    }
}

class PingTraceTest {
    @Test fun parsesIputilsOutput() {
        val r = PingParser.parse("64 bytes from 8.8.8.8: icmp_seq=3 ttl=117 time=14.2 ms") as PingLine.Reply
        assertEquals("8.8.8.8", r.from); assertEquals(3, r.seq); assertEquals(117, r.ttl); assertEquals(14.2, r.timeMs!!, 0.001)
        val r6 = PingParser.parse("64 bytes from 2001:4860:4860::8888: icmp_seq=1 ttl=115 time=9.81 ms") as PingLine.Reply
        assertEquals("2001:4860:4860::8888", r6.from)
        val e = PingParser.parse("From 192.168.178.1 icmp_seq=1 Time to live exceeded") as PingLine.Error
        assertTrue(e.ttlExceeded); assertEquals("192.168.178.1", e.from)
        val e2 = PingParser.parse("From fritz.box (192.168.178.1): icmp_seq=1 Time to live exceeded") as PingLine.Error
        assertEquals("192.168.178.1", e2.from)
        val u = PingParser.parse("From 10.0.0.1 icmp_seq=2 Destination Host Unreachable") as PingLine.Error
        assertTrue(u.unreachable)
        val s = PingParser.parse("4 packets transmitted, 3 received, 25% packet loss, time 3004ms") as PingLine.Summary
        assertEquals(4, s.transmitted); assertEquals(3, s.received); assertEquals(25.0, s.lossPercent, 0.0)
        val rtt = PingParser.parse("rtt min/avg/max/mdev = 13.912/14.056/14.200/0.144 ms") as PingLine.Rtt
        assertEquals(14.056, rtt.avg, 0.0001)
        val h = PingParser.parse("PING example.com (93.184.216.34) 56(84) bytes of data.") as PingLine.Header
        assertEquals("93.184.216.34", h.address)
    }

    @Test fun statistics() {
        val st = PingStats.of(listOf(10.0, 12.0, null, 14.0))
        assertEquals(4, st.sent); assertEquals(3, st.received); assertEquals(25.0, st.lossPercent, 0.0)
        assertEquals(10.0, st.minMs!!, 0.0); assertEquals(14.0, st.maxMs!!, 0.0); assertEquals(12.0, st.avgMs!!, 0.0)
        assertEquals(2.0, st.jitterMs!!, 0.0)
        assertEquals(100.0, PingStats.of(listOf(null, null)).lossPercent, 0.0)
    }

    @Test fun tracerouteHops() {
        val mid = TraceParser.hop(2, "PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\nFrom 10.10.0.1 icmp_seq=1 Time to live exceeded\n", 18)
        assertEquals("10.10.0.1", mid.address); assertFalse(mid.reached); assertTrue(mid.approximate)
        val end = TraceParser.hop(9, "64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=12.5 ms", 20)
        assertTrue(end.reached); assertEquals(12.5, end.rttMs!!, 0.0)
        val star = TraceParser.hop(5, "PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\n\n--- 8.8.8.8 ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss", 2000)
        assertNull(star.address)
        val args = TraceParser.pingArgs("/system/bin/ping", "example.com", ttl = 4, timeoutSec = 2)
        assertEquals(listOf("/system/bin/ping", "-n", "-c", "1", "-W", "2", "-t", "4", "example.com"), args)
        val bad = runCatching { TraceParser.pingArgs("/system/bin/ping", "-f", null) }
        assertTrue(bad.isFailure)
    }
}

class SubnetWolTest {
    @Test fun ipv4() {
        val r = (SubnetCalc.calculate("192.168.1.10/24") as SubnetResult.V4).info
        assertEquals("192.168.1.0", r.network); assertEquals("192.168.1.255", r.broadcast)
        assertEquals("192.168.1.1", r.firstHost); assertEquals("192.168.1.254", r.lastHost)
        assertEquals(254L, r.usableHosts); assertEquals("255.255.255.0", r.netmask); assertEquals("0.0.0.255", r.wildcard)
        assertEquals("privat (RFC 1918)", r.type); assertEquals("1.168.192.in-addr.arpa", r.reverseZone)
        assertEquals("192.168.2.0/24", r.nextNetwork); assertEquals("192.168.0.0/24", r.previousNetwork)
        val m = (SubnetCalc.calculate("10.0.0.1 255.255.255.252") as SubnetResult.V4).info
        assertEquals(30, m.prefix); assertEquals(2L, m.usableHosts)
        val p31 = (SubnetCalc.calculate("10.0.0.0/31") as SubnetResult.V4).info
        assertNull(p31.broadcast); assertEquals(2L, p31.usableHosts)
        assertTrue(SubnetCalc.calculate("10.0.0.1 255.0.255.0") is SubnetResult.Invalid)
        assertTrue(SubnetCalc.calculate("10.0.0.1/33") is SubnetResult.Invalid)
        assertEquals(4, SubnetCalc.split(Ipv4Cidr.parse("192.168.1.0/24")!!, 26).size)
        assertEquals("192.168.1.192/26", SubnetCalc.split(Ipv4Cidr.parse("192.168.1.0/24")!!, 26).last().toString())
    }

    @Test fun ipv6() {
        val r = (SubnetCalc.calculate("2001:db8:abcd:12::1/64") as SubnetResult.V6).info
        assertEquals("2001:db8:abcd:12::/64", r.network)
        assertEquals("2001:db8:abcd:12:ffff:ffff:ffff:ffff", r.lastAddress)
        assertEquals(BigInteger.ONE.shiftLeft(64), r.totalAddresses)
        assertEquals(BigInteger.ONE, r.subnets64)
        assertEquals("Dokumentation (2001:db8::/32)", r.type)
        assertEquals("2.1.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa", r.reverseZone)
        assertEquals("2001:db8::ff00:42:8329", SubnetCalc.compress(com.netsentinel.core.util.IpUtils.parseIpv6("2001:0db8:0000:0000:0000:ff00:0042:8329")!!))
        assertEquals("Link-Local", SubnetCalc.ipv6Type(com.netsentinel.core.util.IpUtils.parseIpv6("fe80::1")!!))
    }

    @Test fun wakeOnLan() {
        val mac = WakeOnLan.parseMac("AA-BB-CC-DD-EE-FF")!!
        assertTrue(mac.contentEquals(WakeOnLan.parseMac("aabb.ccdd.eeff")!!))
        val p = WakeOnLan.magicPacket(mac)
        assertEquals(102, p.size)
        assertTrue((0 until 6).all { p[it] == 0xFF.toByte() })
        assertTrue((0 until 16).all { r -> (0 until 6).all { p[6 + r * 6 + it] == mac[it] } })
        assertEquals(108, WakeOnLan.magicPacket(mac, WakeOnLan.parseSecureOn("01:02:03:04:05:06")).size)
        assertNull(WakeOnLan.parseMac("00:00:00:00:00:00"))
        assertEquals("192.168.178.255", WakeOnLan.directedBroadcast("192.168.178.20", 24))
        assertTrue(WakeOnLan.isAllowedTarget("192.168.178.255")); assertFalse(WakeOnLan.isAllowedTarget("8.8.8.255"))
    }
}

class WebMailParsingTest {
    @Test fun securityHeaders() {
        val good = listOf(
            "Strict-Transport-Security" to "max-age=31536000; includeSubDomains", "Content-Security-Policy" to "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options" to "nosniff", "Referrer-Policy" to "strict-origin-when-cross-origin", "Permissions-Policy" to "camera=()",
            "Cross-Origin-Opener-Policy" to "same-origin",
        )
        assertTrue(SecurityHeaders.audit(good, https = true).none { it.status >= CheckStatus.WARN })
        val bad = SecurityHeaders.audit(listOf("Server" to "Apache/2.4.41 (Ubuntu)", "X-Powered-By" to "PHP/7.4.3"), https = true)
        assertEquals(CheckStatus.WARN, bad.first { it.name == "Strict-Transport-Security" }.status)
        assertEquals(CheckStatus.WARN, bad.first { it.name == "X-Frame-Options" }.status)
        assertEquals(CheckStatus.WARN, bad.first { it.name == "X-Powered-By" }.status)
        assertEquals(CheckStatus.INFO, bad.first { it.name == "Server" }.status)
        val cookies = SecurityHeaders.cookies(listOf("Set-Cookie" to "sid=1; Path=/", "Set-Cookie" to "pref=2; Secure; HttpOnly; SameSite=Lax"), https = true)
        assertEquals(CheckStatus.WARN, cookies[0].status); assertEquals(CheckStatus.GOOD, cookies[1].status)
    }

    @Test fun securityTxtAndRobots() {
        val now = 1_700_000_000_000L
        val st = SecurityTxt.parse("https://x/.well-known/security.txt", "# c\nContact: mailto:sec@example.org\nExpires: 2099-01-01T00:00:00Z\nPolicy: https://example.org/p\n", now)
        assertEquals(listOf("mailto:sec@example.org"), st.contacts); assertEquals(false, st.expired)
        assertEquals(CheckStatus.INFO, st.checks.first { it.name == "Expires" }.status) // > 1 year ahead
        val old = SecurityTxt.parse("u", "Contact: https://x\nExpires: 2001-01-01T00:00:00Z", now)
        assertEquals(true, old.expired)
        val rb = RobotsTxt.parse("u", "User-agent: *\nDisallow: /admin/\nDisallow: /public # x\nSitemap: https://x/s.xml\n")
        assertEquals(1, rb.userAgents); assertEquals(listOf("/admin/", "/public"), rb.disallow); assertEquals(listOf("/admin/"), rb.sensitiveHints)
    }

    @Test fun hostnameMatching() {
        assertTrue(HostnameMatch.matchName("www.example.com", "*.example.com"))
        assertFalse(HostnameMatch.matchName("a.b.example.com", "*.example.com"))
        assertFalse(HostnameMatch.matchName("example.com", "*.example.com"))
        assertFalse(HostnameMatch.matchName("example.com", "*.com"))
        assertTrue(HostnameMatch.matchName("Example.com.", "example.COM"))
    }

    @Test fun spfAndDmarc() {
        assertEquals(CheckStatus.GOOD, Spf.analyze(listOf("v=spf1 include:_spf.example.net -all")).first().status)
        assertEquals(CheckStatus.BAD, Spf.analyze(listOf("v=spf1 +all")).first().status)
        assertEquals(CheckStatus.BAD, Spf.analyze(listOf("v=spf1 -all", "v=spf1 ~all")).first().status)
        assertEquals(CheckStatus.WARN, Spf.analyze(listOf("google-site-verification=x")).first().status)
        assertTrue(Spf.analyze(listOf("v=spf1 ptr -all")).any { it.name == "SPF ptr" })
        val many = "v=spf1 " + (1..11).joinToString(" ") { "include:s$it.example" } + " -all"
        assertEquals(CheckStatus.BAD, Spf.analyze(listOf(many)).first { it.name == "SPF-DNS-Abfragen" }.status)
        assertEquals(CheckStatus.GOOD, Dmarc.analyze(listOf("v=DMARC1; p=reject; rua=mailto:d@example.org")).first().status)
        assertEquals(CheckStatus.WARN, Dmarc.analyze(listOf("v=DMARC1; p=none")).first().status)
        assertEquals(CheckStatus.WARN, Dmarc.analyze(emptyList()).first().status)
    }

    @Test fun publicDataParsers() {
        assertEquals("203.0.113.7", PublicIp.fromIpify("{\"ip\":\"203.0.113.7\"}"))
        assertNull(PublicIp.fromIpify("{\"ip\":\"not-an-ip\"}"))
        assertEquals("AT", PublicIp.fromCloudflareTrace("fl=1\nip=203.0.113.7\nloc=AT\n")["loc"])
        val h = InternetDb.parse("203.0.113.7", 200, "{\"cpes\":[\"cpe:/a:openbsd:openssh\"],\"hostnames\":[\"x.example\"],\"ip\":\"203.0.113.7\",\"ports\":[443,22],\"tags\":[],\"vulns\":[\"CVE-2023-48795\"]}")
        assertEquals(listOf(22, 443), h.ports); assertEquals(listOf("CVE-2023-48795"), h.vulns); assertTrue(h.found)
        assertFalse(InternetDb.parse("203.0.113.7", 404, "{\"detail\":\"No information available\"}").found)
        assertEquals(80.0, SpeedMath.mbps(10_000_000, 1_000_000_000), 0.0)
        assertEquals(2.5, SpeedMath.median(listOf(1.0, 2.0, 3.0, 4.0))!!, 0.0)
        assertEquals(4.0, SpeedMath.percentile(listOf(1.0, 2.0, 3.0, 4.0), 100.0)!!, 0.0)
    }

    @Test fun rdap() {
        val dns = Rdap.parseBootstrap("""{"services":[[["com","net"],["https://rdap.verisign.com/com/v1/"]],[["at"],["https://rdap.nic.at"]]]}""")
        assertEquals("https://rdap.nic.at/", Rdap.baseUrl(dns, Rdap.classify("www.orf.at")!!))
        assertEquals("https://rdap.verisign.com/com/v1/domain/example.com", Rdap.queryUrl(Rdap.baseUrl(dns, Rdap.classify("example.com")!!)!!, Rdap.classify("example.com")!!))
        val v4 = Rdap.parseBootstrap("""{"services":[[["8.0.0.0/8"],["http://rdap.arin.net/registry/","https://rdap.arin.net/registry/"]],[["193.0.0.0/8"],["https://rdap.db.ripe.net/"]]]}""")
        assertEquals("https://rdap.arin.net/registry/", Rdap.baseUrl(v4, Rdap.classify("8.8.8.8")!!))
        val asn = Rdap.parseBootstrap("""{"services":[[["1-1876"],["https://rdap.arin.net/registry/"]],[["3154-3353"],["https://rdap.db.ripe.net/"]]]}""")
        val q = Rdap.classify("AS3320")!!
        assertEquals(RdapKind.ASN, q.kind)
        assertEquals("https://rdap.db.ripe.net/", Rdap.baseUrl(asn, q))
        val domain = Rdap.parse("""{"objectClassName":"domain","handle":"2336799_DOMAIN_COM-VRSN","ldhName":"EXAMPLE.COM","status":["client transfer prohibited"],
            "events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},{"eventAction":"expiration","eventDate":"2026-08-13T04:00:00Z"}],
            "nameservers":[{"objectClassName":"nameserver","ldhName":"A.IANA-SERVERS.NET"}],"secureDNS":{"delegationSigned":true},
            "entities":[{"objectClassName":"entity","handle":"376","roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","RESERVED-IANA"]]],
            "entities":[{"objectClassName":"entity","roles":["abuse"],"vcardArray":["vcard",[["version",{},"text","4.0"],["email",{},"text","abuse@iana.org"]]]}]}],"port43":"whois.verisign-grs.com"}""")
        assertEquals("example.com", domain.name); assertEquals(listOf("a.iana-servers.net"), domain.nameservers); assertEquals(true, domain.dnssecSigned)
        assertEquals("RESERVED-IANA", domain.entities.first { "registrar" in it.roles }.name)
        assertEquals("abuse@iana.org", domain.entities.first { "abuse" in it.roles }.email)
        assertEquals("Läuft ab", Rdap.eventLabel(domain.events[1].first))
        val net = Rdap.parse("""{"objectClassName":"ip network","handle":"NET-8-8-8-0-2","startAddress":"8.8.8.0","endAddress":"8.8.8.255","name":"GOGL","country":"US",
            "cidr0_cidrs":[{"v4prefix":"8.8.8.0","length":24}],"entities":[{"handle":"GOGL","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Google LLC"],
            ["adr",{"label":"1600 Amphitheatre Parkway\nMountain View"},"text",["","","","","","",""]]]]}]}""")
        assertEquals(listOf("8.8.8.0/24"), net.cidrs); assertEquals("Google LLC", net.entities.single().name)
        assertEquals("1600 Amphitheatre Parkway, Mountain View", net.entities.single().address)
    }
}

/** Integration tests against real local servers (DNS over UDP/TCP, HTTP, HTTPS, SMTP with STARTTLS). */
class ToolsIntegrationTest {
    companion object {
        private val closeables = mutableListOf<Closeable>()
        private var dnsPort = 0
        private var httpPort = 0
        private var httpsPort = 0
        private var smtpPort = 0
        private lateinit var serverTls: SSLContext

        @BeforeClass @JvmStatic
        fun setUp() {
            serverTls = selfSignedContext()
            startDns()
            httpPort = startHttp(tls = false)
            httpsPort = startHttp(tls = true)
            smtpPort = startSmtp()
        }

        @AfterClass @JvmStatic
        fun tearDown() { closeables.forEach { runCatching { it.close() } } }

        private fun selfSignedContext(): SSLContext {
            val dir = kotlin.io.path.createTempDirectory("ns-tools-tls").toFile()
            val ks = File(dir, "ks.p12")
            val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
            val p = ProcessBuilder(keytool, "-genkeypair", "-alias", "srv", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-storetype", "PKCS12", "-keystore", ks.absolutePath, "-storepass", "changeit", "-keypass", "changeit")
                .redirectErrorStream(true).start()
            p.waitFor(60, TimeUnit.SECONDS)
            val store = KeyStore.getInstance("PKCS12").apply { FileInputStream(ks).use { load(it, "changeit".toCharArray()) } }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, "changeit".toCharArray()) }
            return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
        }

        // ------------------------------------------------------------------ DNS (UDP truncates "big.*", TCP answers fully)
        private fun dnsAnswer(query: ByteArray, truncate: Boolean): ByteArray {
            val q = DnsCodec.parse(query)
            val question = q.questions.first()
            val w = ByteWriter(256)
            val name = question.name.lowercase()
            val answers = ArrayList<ByteArray>()
            fun rr(type: Int, rdata: ByteArray) = ByteWriter(32).u16be(0xC00C).u16be(type).u16be(1).u32be(300).u16be(rdata.size).bytes(rdata).toByteArray()
            fun nameBytes(n: String) = ByteWriter(32).also { DnsCodec.writeName(it, n) }.toByteArray()
            if (!truncate) when (question.type) {
                DnsType.MX -> answers += rr(DnsType.MX, ByteWriter(32).u16be(10).bytes(nameBytes("mail.$name")).toByteArray())
                DnsType.TXT -> {
                    val txt = if (name.startsWith("_dmarc.")) "v=DMARC1; p=reject; rua=mailto:d@example.org" else "v=spf1 mx -all"
                    answers += rr(DnsType.TXT, ByteWriter(64).u8(txt.length).ascii(txt).toByteArray())
                }
                DnsType.CAA -> answers += rr(DnsType.CAA, ByteWriter(32).u8(0).u8(5).ascii("issue").ascii("letsencrypt.org").toByteArray())
                DnsType.SOA -> answers += rr(DnsType.SOA, ByteWriter(64).bytes(nameBytes("ns1.$name")).bytes(nameBytes("hostmaster.$name"))
                    .u32be(2024010101).u32be(7200).u32be(3600).u32be(1209600).u32be(300).toByteArray())
                DnsType.A -> answers += rr(DnsType.A, byteArrayOf(192.toByte(), 0, 2, 10))
            }
            val flags = 0x8180 or (if (truncate) 0x0200 else 0) or 0x0020
            w.u16be(q.id).u16be(flags).u16be(1).u16be(answers.size).u16be(0).u16be(0)
            DnsCodec.writeName(w, question.name); w.u16be(question.type).u16be(1)
            answers.forEach { w.bytes(it) }
            return w.toByteArray()
        }

        private fun startDns() {
            val tcp = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            dnsPort = tcp.localPort
            val udp = DatagramSocket(dnsPort, InetAddress.getByName("127.0.0.1"))
            closeables += tcp; closeables += udp
            thread(isDaemon = true) {
                val buf = ByteArray(4096)
                while (!udp.isClosed) {
                    val p = DatagramPacket(buf, buf.size)
                    runCatching { udp.receive(p) }.getOrNull() ?: break
                    val query = buf.copyOf(p.length)
                    val name = runCatching { DnsCodec.parse(query).questions.first().name }.getOrDefault("")
                    val resp = dnsAnswer(query, truncate = name.startsWith("big."))
                    runCatching { udp.send(DatagramPacket(resp, resp.size, p.socketAddress)) }
                }
            }
            thread(isDaemon = true) {
                while (!tcp.isClosed) {
                    val s = runCatching { tcp.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) {
                        runCatching {
                            s.use {
                                val input = DataInputStream(it.getInputStream())
                                val len = input.readUnsignedShort()
                                val q = ByteArray(len).also { b -> input.readFully(b) }
                                val resp = dnsAnswer(q, truncate = false)
                                it.getOutputStream().write(byteArrayOf((resp.size ushr 8).toByte(), resp.size.toByte()) + resp)
                                it.getOutputStream().flush()
                            }
                        }
                    }
                }
            }
        }

        // ------------------------------------------------------------------ HTTP / HTTPS
        private fun serveHttp(s: Socket) {
            s.soTimeout = 10_000
            val req = ByteArray(4096); val n = s.getInputStream().read(req)
            val line = String(req, 0, maxOf(n, 0)).substringBefore("\r\n")
            val path = line.split(' ').getOrNull(1) ?: "/"
            val (status, headers, body) = when (path) {
                "/" -> Triple("301 Moved Permanently", "Location: /home\r\n", "")
                "/home" -> Triple("200 OK", "Content-Type: text/html\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: sid=1; Path=/\r\nServer: TestServer/1.2\r\n",
                    "<html><head><title>Test Home</title></head><body>ok</body></html>")
                "/robots.txt" -> Triple("200 OK", "Content-Type: text/plain\r\n", "User-agent: *\nDisallow: /admin/\nDisallow: /public\nSitemap: http://x/sitemap.xml\n")
                "/.well-known/security.txt" -> Triple("200 OK", "Content-Type: text/plain; charset=utf-8\r\n", "Contact: mailto:security@example.org\nExpires: 2099-01-01T00:00:00Z\n")
                else -> Triple("404 Not Found", "Content-Type: text/html\r\n", "nope")
            }
            s.getOutputStream().write("HTTP/1.1 $status\r\n${headers}Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray())
            s.getOutputStream().flush()
        }

        private fun startHttp(tls: Boolean): Int {
            val ss = if (tls) serverTls.serverSocketFactory.createServerSocket(0, 50, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
            else ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            closeables += ss
            thread(isDaemon = true) {
                while (!ss.isClosed) {
                    val s = runCatching { ss.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { s.use { serveHttp(it) } } }
                }
            }
            return ss.localPort
        }

        // ------------------------------------------------------------------ SMTP with STARTTLS
        private fun startSmtp(): Int {
            val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            closeables += ss
            thread(isDaemon = true) {
                while (!ss.isClosed) {
                    val s = runCatching { ss.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) {
                        runCatching {
                            s.use { sock ->
                                sock.soTimeout = 5000
                                val r = sock.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                                val w = sock.getOutputStream()
                                w.write("220 mx.test ESMTP ready\r\n".toByteArray()); w.flush()
                                r.readLine() // EHLO
                                w.write("250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n".toByteArray()); w.flush()
                                r.readLine() // STARTTLS
                                w.write("220 2.0.0 Ready to start TLS\r\n".toByteArray()); w.flush()
                                val ssl = serverTls.socketFactory.createSocket(sock, "127.0.0.1", sock.port, true) as SSLSocket
                                ssl.useClientMode = false
                                ssl.startHandshake()
                                ssl.inputStream.bufferedReader().readLine() // QUIT
                                runCatching { ssl.outputStream.write("221 bye\r\n".toByteArray()); ssl.outputStream.flush() }
                                ssl.close()
                            }
                        }
                    }
                }
            }
            return ss.localPort
        }
    }

    @Test fun dnsClientUdpTcpAndRecordTypes() = runBlocking {
        val mx = DnsClient.query("127.0.0.1", "example.org", DnsType.MX, port = dnsPort)
        assertNull(mx.error); assertEquals("UDP", mx.transport); assertTrue(mx.dnssecValidated)
        assertEquals(10, mx.answers.single().priority); assertEquals("mail.example.org", mx.answers.single().target)
        val big = DnsClient.query("127.0.0.1", "big.example.org", DnsType.MX, port = dnsPort)
        assertNull(big.error); assertTrue(big.transport.startsWith("TCP")); assertEquals("mail.big.example.org", big.answers.single().target)
        val caa = DnsClient.query("127.0.0.1", "example.org", DnsType.CAA, port = dnsPort)
        assertEquals("0 issue \"letsencrypt.org\"", caa.answers.single().data)
        val soa = DnsClient.query("127.0.0.1", "example.org", DnsType.SOA, port = dnsPort)
        assertTrue(soa.answers.single().data.startsWith("ns1.example.org hostmaster.example.org 2024010101"))
        // EDNS(0): ARCOUNT = 1, OPT record (type 41) with UDP size 1232 and the DO bit; AD bit in the header
        val q = DnsCodec.buildQuery(7, listOf(DnsQuestion("example.org", DnsType.A)), authenticatedData = true, ednsUdpSize = 1232, dnssecOk = true)
        assertEquals(0x0120, ((q[2].toInt() and 0xFF) shl 8) or (q[3].toInt() and 0xFF))
        assertEquals(1, q[11].toInt())
        val opt = q.copyOfRange(q.size - 11, q.size).map { it.toInt() and 0xFF }
        assertEquals(listOf(0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0), opt)
        assertEquals("1.168.192.in-addr.arpa".let { "10.$it" }, DnsClient.queryName("192.168.1.10", DnsType.PTR))
        assertNull(DnsClient.queryName("192.168.1.10", DnsType.A))
    }

    @Test fun websiteCheckFollowsRedirectsAndEvaluatesHeaders() = runBlocking {
        val r = WebInspector.inspect("http://127.0.0.1:$httpPort/", timeoutMs = 4000)
        assertNull(r.error)
        assertEquals(2, r.hops.size); assertEquals(301, r.hops[0].statusCode); assertEquals(200, r.hops[1].statusCode)
        assertEquals("Test Home", r.title); assertEquals("TestServer/1.2", r.server)
        assertEquals(CheckStatus.GOOD, r.headerChecks.first { it.name == "X-Frame-Options" }.status)
        assertEquals(CheckStatus.WARN, r.headerChecks.first { it.name == "Content-Security-Policy" }.status)
        assertEquals(CheckStatus.WARN, r.tlsChecks.single().status) // plain HTTP
        assertEquals(listOf("/admin/"), r.robots!!.sensitiveHints)
        assertEquals(listOf("mailto:security@example.org"), r.securityTxt!!.contacts)
        assertNull(r.httpToHttps)
    }

    @Test fun websiteCheckReportsUntrustedSelfSignedCertificate() = runBlocking {
        val r = WebInspector.inspect("https://localhost:$httpsPort/home", timeoutMs = 4000, extras = false)
        assertNull(r.error)
        val tls = r.hops.single().tls!!
        assertFalse(tls.trusted); assertNotNull(tls.trustError); assertEquals(true, tls.hostnameMatches)
        assertEquals(CheckStatus.BAD, r.tlsChecks.first { it.name == "Vertrauenskette" }.status)
        assertEquals(CheckStatus.GOOD, r.tlsChecks.first { it.name == "Hostname" }.status)
        assertEquals(CheckStatus.WARN, r.headerChecks.first { it.name == "Strict-Transport-Security" }.status)
    }

    @Test fun socketTesterReadsBannerAndTls() = runBlocking {
        val plain = SocketTester.test("127.0.0.1", smtpPort, timeoutMs = 3000)
        assertTrue(plain.connected); assertTrue(plain.banner!!.startsWith("220 mx.test"))
        val closed = SocketTester.test("127.0.0.1", 1, timeoutMs = 1500)
        assertFalse(closed.connected); assertNotNull(closed.error)
        val tls = SocketTester.test("localhost", httpsPort, useTls = true, sendLine = "GET /home HTTP/1.0", timeoutMs = 3000)
        assertTrue(tls.connected); assertEquals(false, tls.tls!!.trusted); assertTrue(tls.response!!.contains("Test Home"))
        assertFalse(SocketTester.isValidPayload("bad\u0000"))
    }

    @Test fun smtpStartTlsProbeSendsNoMail() = runBlocking {
        val p = MailChecker.probeSmtp("localhost", 4000, port = smtpPort)
        assertNull(p.error); assertTrue(p.starttls); assertEquals("220 mx.test ESMTP ready", p.banner)
        assertNotNull(p.tls); assertFalse(p.tls!!.trusted); assertEquals(true, p.tls!!.hostnameMatches)
    }

    @Test fun mailCheckAgainstLocalResolver() = runBlocking {
        // the resolver port is fixed to 53 in MailChecker, so only the parsing path is exercised via DnsClient here
        val spf = DnsClient.query("127.0.0.1", "example.org", DnsType.TXT, port = dnsPort).answers.map { it.txt.joinToString("") }
        assertEquals(CheckStatus.GOOD, Spf.analyze(spf).first().status)
        val dmarc = DnsClient.query("127.0.0.1", "_dmarc.example.org", DnsType.TXT, port = dnsPort).answers.map { it.txt.joinToString("") }
        assertEquals(CheckStatus.GOOD, Dmarc.analyze(dmarc).first().status)
    }
}
