package com.netsentinel.core.scan

import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.MiniXml
import com.netsentinel.core.util.Text

/** Parsed nmap host (from `-oX -`). */
data class NmapHost(
    val ipv4: String?,
    val ipv6: String?,
    val mac: String?,
    val macVendor: String?,
    val hostnames: List<String>,
    val ports: List<NmapPort>,
    val osMatches: List<Pair<String, Int>>,
    val osCpes: List<String>,
    val distance: Int?,
)

data class NmapPort(
    val protocol: String,
    val port: Int,
    val state: String,
    val service: String?,
    val product: String?,
    val version: String?,
    val extraInfo: String?,
    val osType: String?,
    val cpes: List<String>,
    val confidence: Int?,
)

/**
 * Builds nmap argument lists exclusively from validated values (never from free text) and parses XML output.
 * Scripts (NSE) are not used; version detection uses the light intensity.
 */
object NmapSupport {

    data class Options(val serviceVersion: Boolean = true, val osDetection: Boolean = false, val synScan: Boolean = false, val maxRate: Int = 300, val timing: Int = 3)

    fun buildArgs(targets: List<String>, ports: List<Int>, opt: Options): List<String> {
        require(targets.isNotEmpty() && targets.size <= 4096)
        targets.forEach { require(IpUtils.isValidIp(it)) { "invalid target" } }
        require(ports.all { it in 1..65535 })
        require(opt.timing in 0..5 && opt.maxRate in 1..5000)
        val args = ArrayList<String>()
        args += listOf("-oX", "-", "-n", "-Pn", "--reason")
        args += if (opt.synScan) "-sS" else "-sT"
        if (opt.serviceVersion) args += listOf("-sV", "--version-light")
        if (opt.osDetection) args += listOf("-O", "--osscan-limit")
        args += listOf("-T${opt.timing}", "--max-rate", opt.maxRate.toString(), "--max-retries", "1", "--host-timeout", "15m")
        if (ports.isNotEmpty()) args += listOf("-p", "T:" + PortLists.compress(ports))
        if (targets.any { IpUtils.isValidIpv6(it) }) args += "-6"
        args += targets.filter { if (targets.any { t -> IpUtils.isValidIpv6(t) }) IpUtils.isValidIpv6(it) else true }
        return args
    }

    fun parse(xml: String): List<NmapHost> {
        val root = MiniXml.parse(xml) ?: return emptyList()
        return root.childrenNamed("host").mapNotNull { h ->
            if (h.child("status")?.attr("state") != "up") return@mapNotNull null
            val addrs = h.childrenNamed("address")
            val v4 = addrs.firstOrNull { it.attr("addrtype") == "ipv4" }?.attr("addr")?.takeIf { IpUtils.isValidIpv4(it) }
            val v6 = addrs.firstOrNull { it.attr("addrtype") == "ipv6" }?.attr("addr")?.takeIf { IpUtils.isValidIpv6(it) }
            val macNode = addrs.firstOrNull { it.attr("addrtype") == "mac" }
            val names = h.child("hostnames")?.childrenNamed("hostname")?.mapNotNull { it.attr("name")?.let { n -> Text.sanitize(n, 120) } }.orEmpty()
            val ports = h.child("ports")?.childrenNamed("port")?.mapNotNull { p ->
                val svc = p.child("service")
                NmapPort(
                    protocol = p.attr("protocol") ?: "tcp",
                    port = p.attr("portid")?.toIntOrNull() ?: return@mapNotNull null,
                    state = p.child("state")?.attr("state") ?: "unknown",
                    service = svc?.attr("name"),
                    product = svc?.attr("product")?.let { Text.sanitize(it, 80) },
                    version = svc?.attr("version")?.let { Text.sanitize(it, 40) },
                    extraInfo = svc?.attr("extrainfo")?.let { Text.sanitize(it, 120) },
                    osType = svc?.attr("ostype"),
                    cpes = svc?.childrenNamed("cpe")?.map { it.text }.orEmpty(),
                    confidence = svc?.attr("conf")?.toIntOrNull(),
                )
            }.orEmpty()
            val os = h.child("os")
            val matches = os?.childrenNamed("osmatch")?.mapNotNull { m -> m.attr("name")?.let { (Text.sanitize(it, 120) ?: it) to (m.attr("accuracy")?.toIntOrNull() ?: 0) } }.orEmpty()
            val osCpes = os?.findAll("cpe")?.map { it.text }?.distinct().orEmpty()
            NmapHost(v4, v6, IpUtils.normalizeMac(macNode?.attr("addr")), macNode?.attr("vendor"), names, ports, matches, osCpes, h.child("distance")?.attr("value")?.toIntOrNull())
        }
    }

    /** Known installation paths for nmap (Termux, Magisk modules, system). */
    val CANDIDATE_PATHS = listOf(
        "/data/data/com.termux/files/usr/bin/nmap",
        "/data/adb/modules/nmap/system/bin/nmap",
        "/system/bin/nmap", "/system/xbin/nmap", "/vendor/bin/nmap", "/data/local/bin/nmap", "/data/local/tmp/nmap",
    )

    private val SAFE_PATH = Regex("^/[A-Za-z0-9_./-]{1,200}/nmap$")
    fun isSafeBinaryPath(p: String) = SAFE_PATH.matches(p) && !p.contains("..")
}
