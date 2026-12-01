package com.netsentinel.core

import com.netsentinel.core.net.ScopeValidator
import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsQuestion
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import com.netsentinel.core.util.MiniXml
import com.netsentinel.core.util.ProtocolException
import com.netsentinel.core.util.Text
import com.netsentinel.core.util.Versions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpUtilsTest {
    @Test fun ipv4Parsing() {
        assertTrue(IpUtils.isValidIpv4("192.168.178.1"))
        assertFalse(IpUtils.isValidIpv4("192.168.178.256"))
        assertFalse(IpUtils.isValidIpv4("192.168.1"))
        assertFalse(IpUtils.isValidIpv4("1.2.3.4; rm -rf /"))
        assertFalse(IpUtils.isValidIpv4("example.com"))
        assertEquals("10.0.0.255", IpUtils.ipv4ToString(IpUtils.parseIpv4("10.0.0.255")!!))
    }

    @Test fun ipv6Parsing() {
        assertTrue(IpUtils.isValidIpv6("fe80::1"))
        assertTrue(IpUtils.isValidIpv6("2001:db8::8a2e:370:7334"))
        assertTrue(IpUtils.isValidIpv6("::ffff:192.168.1.1"))
        assertTrue(IpUtils.isValidIpv6("fe80::1%wlan0"))
        assertFalse(IpUtils.isValidIpv6("fe80::1%wlan0;id"))
        assertFalse(IpUtils.isValidIpv6("1::2::3"))
        assertFalse(IpUtils.isValidIpv6("12345::1"))
        assertEquals("fe80:0:0:0:0:0:0:1", IpUtils.canonicalIpv6("fe80::1"))
        assertTrue(IpUtils.isLinkLocalIpv6("fe80::abcd"))
    }

    @Test fun cidr() {
        val c = Ipv4Cidr.parse("192.168.1.77/24")!!
        assertEquals("192.168.1.0/24", c.toString())
        assertEquals(254L, c.hostCount)
        assertEquals("192.168.1.1", IpUtils.ipv4ToString(c.hosts().first()))
        assertEquals("192.168.1.254", IpUtils.ipv4ToString(c.hosts().last()))
        assertTrue(IpUtils.parseIpv4("192.168.1.200")!! in c)
        assertFalse(IpUtils.parseIpv4("192.168.2.1")!! in c)
        assertEquals(1, Ipv4Cidr.parse("10.0.0.5/32")!!.hosts().count())
        val p = Ipv6Prefix.parse("2001:db8:1::/48")!!
        assertTrue(p.contains(IpUtils.parseIpv6("2001:db8:1:ffff::1")!!))
        assertFalse(p.contains(IpUtils.parseIpv6("2001:db8:2::1")!!))
    }

    @Test fun macHandling() {
        assertEquals("aa:bb:cc:dd:ee:ff", IpUtils.normalizeMac("AA-BB-CC-DD-EE-FF"))
        assertNull(IpUtils.normalizeMac("00:00:00:00:00:00"))
        assertNull(IpUtils.normalizeMac("zz:bb:cc:dd:ee:ff"))
        assertTrue(IpUtils.isLocallyAdministered("da:a1:19:00:00:01"))
        assertFalse(IpUtils.isLocallyAdministered("3c:2a:f4:00:00:01"))
    }

    @Test fun reverseNames() {
        assertEquals("10.1.168.192.in-addr.arpa", IpUtils.reverseName("192.168.1.10"))
        assertTrue(IpUtils.reverseName("2001:db8::1")!!.endsWith(".8.b.d.0.1.0.0.2.ip6.arpa"))
    }
}

class VersionsTest {
    private fun lt(a: String, b: String) = assertTrue("$a < $b", Versions.compare(a, b) < 0)

    @Test fun ordering() {
        lt("2.4.9", "2.4.49")
        lt("1.0.2", "1.0.2a")
        lt("1.0.2k", "1.0.2zf")
        lt("1.0.2z", "1.0.2za")
        lt("2.0.0-rc1", "2.0.0")
        lt("2.0a1", "2.0")
        lt("4.2.8", "4.2.8p15")
        lt("4.2.8p9", "4.2.8p15")
        lt("8.9p1", "9.0")
        assertEquals(0, Versions.compare("7.4", "7.4.0".removeSuffix(".0")))
    }

    @Test fun upstreamExtraction() {
        assertEquals("8.0.32", Versions.upstream("8.0.32-0ubuntu0.20.04.2"))
        assertEquals("10.3.29", Versions.upstream("10.3.29-MariaDB-0+deb10u1"))
        assertEquals("7.4p1", Versions.upstream("7.4p1"))
        assertEquals("1.1.1f", Versions.upstream("1.1.1f"))
        assertEquals("-0ubuntu0.20.04.2", Versions.suffix("8.0.32-0ubuntu0.20.04.2"))
    }

    @Test fun ranges() {
        assertTrue(Versions.inRange("2.4.49", startIncluding = "2.4.49", endIncluding = "2.4.50"))
        assertFalse(Versions.inRange("2.4.51", startIncluding = "2.4.49", endIncluding = "2.4.50"))
        assertTrue(Versions.inRange("8.7", endExcluding = "8.8"))
        assertFalse(Versions.inRange("8.8", endExcluding = "8.8"))
        assertEquals("7.4", Versions.stripPortable("7.4p1"))
    }
}

class ScopeValidatorTest {
    @Test fun acceptsPrivateRanges() {
        val v = ScopeValidator.validate(listOf("192.168.178.0/24", "10.0.0.5", "172.16.0.10-20"))
        assertTrue(v.errors.toString(), v.errors.isEmpty())
        assertNotNull(v.guard)
        assertTrue(v.guard!!.isAllowed("192.168.178.44"))
        assertTrue(v.guard!!.isAllowed("172.16.0.15"))
        assertFalse(v.guard!!.isAllowed("172.16.0.21"))
        assertFalse(v.guard!!.isAllowed("8.8.8.8"))
    }

    @Test fun rejectsPublicAndHugeRanges() {
        assertTrue(ScopeValidator.validate(listOf("8.8.8.0/24")).errors.isNotEmpty())
        assertTrue(ScopeValidator.validate(listOf("10.0.0.0/8")).errors.isNotEmpty())
        assertTrue(ScopeValidator.validate(listOf("10.0.0.1-192.168.0.1")).errors.isNotEmpty())
        assertTrue(ScopeValidator.validate(listOf("192.168.1.1;reboot")).errors.isNotEmpty())
        assertTrue(ScopeValidator.validate(emptyList()).errors.isNotEmpty())
    }

    @Test fun onLinkPublicIsAllowed() {
        val onLink = listOf(Ipv4Cidr.parse("203.0.113.0/24")!!)
        assertTrue(ScopeValidator.validate(listOf("203.0.113.0/24"), onLink).errors.isEmpty())
    }
}

class DnsCodecTest {
    @Test fun roundTrip() {
        val q = DnsCodec.buildQuery(4711, listOf(DnsQuestion("_services._dns-sd._udp.local", DnsType.PTR, unicastResponse = true)), false)
        val m = DnsCodec.parse(q)
        assertEquals(4711, m.id)
        assertEquals("_services._dns-sd._udp.local", m.questions.single().name)
        assertTrue(m.questions.single().unicastResponse)
    }

    @Test(expected = ProtocolException::class)
    fun compressionLoopIsRejected() {
        // header (1 question) + name that points to itself at offset 12
        val msg = byteArrayOf(0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0.toByte(), 12, 0, 1, 0, 1)
        DnsCodec.parse(msg)
    }
}

class MiniXmlTest {
    @Test fun parsesUpnpDescription() {
        val xml = """<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <friendlyName>FRITZ!Box 7590 &amp; Co</friendlyName><manufacturer>AVM</manufacturer><modelName>FRITZ!Box 7590</modelName></device></root>"""
        val root = MiniXml.parse(xml)!!
        val dev = root.findFirst("device")!!
        assertEquals("FRITZ!Box 7590 & Co", dev.childText("friendlyName"))
        assertEquals("AVM", dev.childText("manufacturer"))
    }

    @Test fun rejectsDoctype() {
        assertNull(MiniXml.parse("<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><x>&a;</x>"))
    }
}

class MiscTest {
    @Test fun portSpec() {
        assertEquals(listOf(22, 80, 443, 8000, 8001, 8002), PortLists.parse("22,80,443,8000-8002"))
        assertNull(PortLists.parse("22,abc"))
        assertNull(PortLists.parse("70000"))
        assertEquals("1-3,5,7-8", PortLists.compress(listOf(1, 2, 3, 5, 7, 8)))
    }

    @Test fun sanitizeAndCsv() {
        assertEquals("a·b", Text.sanitize("a\u0007b"))
        assertEquals("'=HYPERLINK(1)", Text.csv("=HYPERLINK(1)"))
        assertEquals("\"a;b\"", Text.csv("a;b"))
        assertEquals("&lt;script&gt;", Text.escapeHtml("<script>"))
    }
}
