package com.netsentinel.core

import com.netsentinel.core.analysis.RiskEngine
import com.netsentinel.core.cve.CpeMatch
import com.netsentinel.core.cve.CveMatcher
import com.netsentinel.core.cve.CveRecord
import com.netsentinel.core.cve.DetectedProduct
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.KevInfo
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.Remediation
import com.netsentinel.core.model.Severity
import com.netsentinel.core.probes.BannerAnalyzer
import com.netsentinel.core.root.RootCommand
import com.netsentinel.core.root.RootParsers
import com.netsentinel.core.scan.NmapSupport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CveMatcherTest {
    private fun rec(id: String, vararg m: CpeMatch, kev: Boolean = false) = CveRecord(
        id, "2024-01-01", "2024-01-02", "test", 9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL", emptyList(), m.toList(),
        emptyList(), emptyList(), 0.5, 0.9, if (kev) KevInfo("2024-02-01", "x", "patch") else null,
    )

    private fun range(p: String, si: String? = null, ee: String? = null, ei: String? = null, ctx: String? = null) = CpeMatch(p, "a:x:$p", "*", null, si, null, ei, ee, ctx)
    private fun exact(p: String, v: String, u: String? = null) = CpeMatch(p, "a:x:$p", v, u, null, null, null, null, null)

    @Test fun probableWhenVersionInRange() {
        val r = CveMatcher.match(DetectedProduct("apache_httpd", "Apache httpd", "2.4.49", null, "banner"), listOf(rec("CVE-2021-41773", range("apache_httpd", si = "2.4.49", ei = "2.4.49"))))
        assertEquals(AffectedStatus.PROBABLE, r.single().status)
    }

    @Test fun notAffectedOutsideRange() {
        val r = CveMatcher.match(DetectedProduct("apache_httpd", "Apache httpd", "2.4.58", null, "banner"), listOf(rec("CVE-2021-41773", range("apache_httpd", si = "2.4.49", ei = "2.4.49"))))
        assertTrue(r.isEmpty())
    }

    @Test fun backportsAreOnlyPotential() {
        val r = CveMatcher.match(DetectedProduct("openssh", "OpenSSH", "8.9p1", "Ubuntu 22.04", "banner"), listOf(rec("CVE-X", range("openssh", ee = "9.3"))))
        assertEquals(AffectedStatus.POTENTIAL, r.single().status)
        assertEquals("9.3", r.single().fixedVersion)
    }

    @Test fun impreciseVersionIsUnverifiable() {
        val r = CveMatcher.match(DetectedProduct("apache_httpd", "Apache httpd", "2.4", null, "banner"), listOf(rec("CVE-Y", range("apache_httpd", si = "2.4.0", ee = "2.4.52"))))
        assertEquals(AffectedStatus.UNVERIFIABLE, r.single().status)
    }

    @Test fun opensshPortableSuffix() {
        val r = CveMatcher.match(DetectedProduct("openssh", "OpenSSH", "7.4p1", null, "banner"), listOf(rec("CVE-Z", exact("openssh", "7.4", "p1")), rec("CVE-W", range("openssh", ei = "7.4"))))
        assertEquals(setOf("CVE-Z", "CVE-W"), r.map { it.record.id }.toSet())
        assertTrue(r.all { it.status == AffectedStatus.PROBABLE })
    }

    @Test fun ntpPatchLevels() {
        val recs = listOf(rec("CVE-N1", exact("ntpd", "4.2.8", "p13")), rec("CVE-N2", range("ntpd", ee = "4.2.8p15")))
        val r = CveMatcher.match(DetectedProduct("ntpd", "ntpd", "4.2.8p13", null, "readvar"), recs)
        assertEquals(setOf("CVE-N1", "CVE-N2"), r.map { it.record.id }.toSet())
        assertTrue(CveMatcher.match(DetectedProduct("ntpd", "ntpd", "4.2.8p15", null, "readvar"), recs).isEmpty())
    }

    @Test fun platformContextIsPotential() {
        val r = CveMatcher.match(DetectedProduct("iis", "IIS", "6.0", null, "banner"), listOf(rec("CVE-2017-7269", CpeMatch("iis", "a:microsoft:iis", "6.0", null, null, null, null, null, "nur in Kombination mit: o:microsoft:windows_server_2003"))))
        assertEquals(AffectedStatus.POTENTIAL, r.single().status)
    }
}

class BannerAnalyzerTest {
    @Test fun sshBanners() {
        val u = BannerAnalyzer.ssh("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")!!
        assertEquals("openssh", u.productId); assertEquals("8.2p1", u.version); assertEquals("Ubuntu 20.04", u.distro)
        assertEquals("Debian 9", BannerAnalyzer.ssh("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7")!!.distro)
        assertEquals("dropbear", BannerAnalyzer.ssh("SSH-2.0-dropbear_2019.78")!!.productId)
        assertNull(BannerAnalyzer.ssh("HTTP/1.1 200 OK"))
    }

    @Test fun httpServerHeaders() {
        val p = BannerAnalyzer.httpServer("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3")
        assertEquals(setOf("apache_httpd", "openssl", "php"), p.mapNotNull { it.productId }.toSet())
        assertEquals("Ubuntu", p.first { it.productId == "apache_httpd" }.distro)
        val fritz = BannerAnalyzer.httpServer("FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57")
        assertEquals("7.57", fritz.first { it.productId == "fritzos" }.version)
        assertEquals("2.1", BannerAnalyzer.httpServer("Linux/4.4 UPnP/1.0 MiniUPnPd/2.1").first().version)
    }

    @Test fun otherBanners() {
        assertEquals("3.0.3", BannerAnalyzer.ftp("220 (vsFTPd 3.0.3)")!!.version)
        assertEquals("2.85", BannerAnalyzer.dnsVersion("dnsmasq-2.85")!!.version)
        assertEquals("mariadb", BannerAnalyzer.mysql("5.5.5-10.3.29-MariaDB-0+deb10u1").productId)
        assertEquals("10.3.29", BannerAnalyzer.mysql("5.5.5-10.3.29-MariaDB-0+deb10u1").version)
        assertEquals("openssh", BannerAnalyzer.productIdForCpe("cpe:/a:openbsd:openssh:8.9p1"))
    }
}

class RootCommandTest {
    @Test fun quotingAndValidation() {
        assertEquals("ping -c 1 -W 1 '192.168.1.1'", RootCommand.Ping("192.168.1.1").render())
        assertEquals("'a'\\''b'", RootCommand.quote("a'b"))
        assertThrows { RootCommand.Ping("1.1.1.1;reboot") }
        assertThrows { RootCommand.GetProp("ro.secret.thing") }
        assertThrows { RootCommand.InterfaceMac("wlan0/../../x") }
        assertThrows { RootCommand.Nmap("/data/local/tmp/nmap", listOf("-oX", "-", "\$(reboot)")) }
        assertThrows { RootCommand.Nmap("/tmp/evil", listOf("-sT")) }
        assertTrue(RootCommand.Nmap("/data/data/com.termux/files/usr/bin/nmap", listOf("-sT", "192.168.1.1")).render().startsWith("LD_LIBRARY_PATH="))
        assertEquals("LD_LIBRARY_PATH='/data/user/0/com.termux/files/usr/lib' '/data/user/0/com.termux/files/usr/bin/nmap' '--version' 2>/dev/null",
            RootCommand.Nmap("/data/user/0/com.termux/files/usr/bin/nmap", listOf("--version")).render())
        assertEquals("'/data/local/tmp/nmap' '--version' 2>/dev/null", RootCommand.Nmap("/data/local/tmp/nmap", listOf("--version")).render())
        // user-entered paths: absolute, file named exactly "nmap", no spaces, no traversal
        assertTrue(NmapSupport.isSafeBinaryPath("/data/adb/modules/nmap/system/bin/nmap"))
        assertFalse(NmapSupport.isSafeBinaryPath("data/local/tmp/nmap"))
        assertFalse(NmapSupport.isSafeBinaryPath("/data/local/tmp/nmap-7.95"))
        assertFalse(NmapSupport.isSafeBinaryPath("/sdcard/My Tools/nmap"))
        assertFalse(NmapSupport.isSafeBinaryPath("/data/local/tmp/../../system/bin/nmap"))
    }

    private fun assertThrows(block: () -> Unit) {
        try { block(); throw AssertionError("expected exception") } catch (e: IllegalArgumentException) { }
    }

    @Test fun parsers() {
        val neigh = RootParsers.parseIpNeigh("192.168.1.1 dev wlan0 lladdr 3c:2a:f4:11:22:33 REACHABLE\n192.168.1.9 dev wlan0  FAILED\nfe80::1 dev wlan0 lladdr 3c:2a:f4:11:22:33 router STALE")
        assertEquals(3, neigh.size)
        assertTrue(neigh[0].reachable); assertFalse(neigh[1].reachable)
        val arp = RootParsers.parseProcArp("IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         3c:2a:f4:11:22:33     *        wlan0\n192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        wlan0")
        assertEquals("3c:2a:f4:11:22:33", arp[0].mac); assertNull(arp[1].mac)
        assertEquals(64, RootParsers.parsePingTtl("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.1 ms"))
    }
}

class NmapParserTest {
    @Test fun parsesXml() {
        val xml = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/><address addr="B8:27:EB:00:00:01" addrtype="mac" vendor="Raspberry Pi Foundation"/>
            <hostnames><hostname name="pi.lan"/></hostnames><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.9p1 Debian 10+deb10u2" conf="10"><cpe>cpe:/a:openbsd:openssh:7.9p1</cpe></service></port></ports>
            <os><osmatch name="Linux 4.15 - 5.6" accuracy="96"/></os></host></nmaprun>"""
        val h = NmapSupport.parse(xml).single()
        assertEquals("192.168.1.5", h.ipv4); assertEquals("b8:27:eb:00:00:01", h.mac)
        assertEquals("OpenSSH", h.ports.single().product); assertEquals("openssh", BannerAnalyzer.productIdForCpe(h.ports.single().cpes.single()))
        assertEquals(96, h.osMatches.single().second)
        val args = NmapSupport.buildArgs(listOf("192.168.1.5"), listOf(22, 80, 81), NmapSupport.Options())
        assertTrue(args.contains("T:22,80-81"))
    }
}

class RiskEngineTest {
    private fun f(sev: Severity, status: AffectedStatus, kev: Boolean = false, cat: FindingCategory = FindingCategory.MISCONFIGURATION, id: String = sev.name + status.name) = Finding(
        id = id, deviceKey = "ip:1", ip = "192.168.1.2", port = 22, category = cat, title = "t", description = "d", severity = sev, status = status,
        statusReason = "r", remediation = Remediation("x"), kev = if (kev) KevInfo("2024-01-01", "n", "a") else null, cveId = if (cat == FindingCategory.CVE) "CVE-$id" else null,
    )

    @Test fun priorities() {
        assertEquals(Priority.P1, RiskEngine.priority(f(Severity.CRITICAL, AffectedStatus.CONFIRMED)))
        assertEquals(Priority.P2, RiskEngine.priority(f(Severity.HIGH, AffectedStatus.PROBABLE)))
        assertEquals(Priority.P1, RiskEngine.priority(f(Severity.HIGH, AffectedStatus.PROBABLE, kev = true)))
        assertEquals(Priority.P4, RiskEngine.priority(f(Severity.HIGH, AffectedStatus.UNVERIFIABLE)))
        assertEquals(Severity.HIGH, RiskEngine.effectiveSeverity(f(Severity.CRITICAL, AffectedStatus.POTENTIAL)))
    }

    @Test fun scoreIsMultiplicativeAndCoverageAware() {
        val dev = Device("ip:1", ipv4 = "192.168.1.2", assessment = AssessmentDepth.FULL)
        val unassessed = Device("ip:2", ipv4 = "192.168.1.3")
        assertEquals(100, RiskEngine.score(listOf(dev), emptyList()).value)
        val one = RiskEngine.annotate(listOf(f(Severity.CRITICAL, AffectedStatus.CONFIRMED)))
        assertEquals(70, RiskEngine.score(listOf(dev), one).value)
        val withUnknown = RiskEngine.score(listOf(dev, unassessed), emptyList())
        assertEquals(97, withUnknown.value)
        assertEquals(50, withUnknown.coveragePercent)
        // further CVEs on the same service only count 25 %
        val cves = RiskEngine.annotate((1..4).map { f(Severity.HIGH, AffectedStatus.PROBABLE, cat = FindingCategory.CVE, id = "c$it") })
        assertEquals(1, cves.count { it.scoreImpact > 10.0 })
        assertTrue(RiskEngine.score(listOf(dev), cves).value > 70)
    }
}

@Suppress("unused")
private fun nn(x: Any?) = assertNotNull(x)
