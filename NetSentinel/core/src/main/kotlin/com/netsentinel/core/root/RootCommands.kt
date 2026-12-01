package com.netsentinel.core.root

import com.netsentinel.core.scan.NeighborEntry
import com.netsentinel.core.scan.NmapSupport
import com.netsentinel.core.util.IpUtils

/**
 * Whitelist of the only commands NetSentinel ever executes with root privileges.
 *
 * Security properties:
 *  - Commands are fixed templates; arguments are typed and validated (IP literals, interface names, numbers).
 *  - Every argument is additionally single-quoted (defence in depth against shell injection).
 *  - All commands are read-only diagnostics: no remounting, no setenforce, no iptables, no file writes, no
 *    persistent system changes.
 */
sealed class RootCommand(val label: String) {
    abstract fun render(): String

    object NeighborsV4 : RootCommand("Nachbartabelle IPv4 lesen") { override fun render() = "ip -4 neigh show" }
    object NeighborsV6 : RootCommand("Nachbartabelle IPv6 lesen") { override fun render() = "ip -6 neigh show" }
    object ProcArp : RootCommand("ARP-Cache lesen") { override fun render() = "cat /proc/net/arp" }
    object Routes : RootCommand("Routing-Tabellen lesen") { override fun render() = "ip route show table all; ip -6 route show table all" }
    object Addresses : RootCommand("Schnittstellen lesen") { override fun render() = "ip addr show" }
    object Listening : RootCommand("Lauschende Sockets lesen") {
        override fun render() = "(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null || cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6)"
    }
    object GetEnforce : RootCommand("SELinux-Status lesen (nur lesend)") { override fun render() = "getenforce" }
    object Id : RootCommand("Root-Identität prüfen") { override fun render() = "id" }
    object WifiStatus : RootCommand("WLAN-Status lesen") { override fun render() = "cmd wifi status 2>/dev/null | head -n 60" }

    class GetProp(val name: String) : RootCommand("Systemeigenschaft lesen") {
        init { require(name in ALLOWED_PROPS) { "property not whitelisted" } }
        override fun render() = "getprop ${quote(name)}"
    }

    class Ping(val ip: String) : RootCommand("ICMP-Echo senden") {
        init { require(IpUtils.isValidIp(ip)) }
        override fun render() = (if (IpUtils.isValidIpv6(ip)) "ping6" else "ping") + " -c 1 -W 1 " + quote(ip)
    }

    class Traceroute(val ip: String, val maxHops: Int) : RootCommand("Traceroute") {
        init { require(IpUtils.isValidIpv4(ip)); require(maxHops in 1..30) }
        override fun render() = "traceroute -n -q 1 -w 1 -m $maxHops ${quote(ip)} 2>&1"
    }

    class InterfaceMac(val iface: String) : RootCommand("MAC-Adresse der Schnittstelle lesen") {
        init { require(IpUtils.isValidInterfaceName(iface)) }
        override fun render() = "cat " + quote("/sys/class/net/$iface/address")
    }

    class TestFile(val path: String) : RootCommand("Datei-Existenz prüfen") {
        init { require(NmapSupport.isSafeBinaryPath(path)) }
        override fun render() = "[ -x ${quote(path)} ] && echo yes || echo no"
    }

    class Nmap(val binary: String, val args: List<String>) : RootCommand("nmap ausführen") {
        init {
            require(NmapSupport.isSafeBinaryPath(binary))
            require(args.all { SAFE_ARG.matches(it) }) { "unsafe nmap argument" }
        }
        override fun render(): String {
            val dir = binary.substringBeforeLast('/')
            // Termux binaries load their libraries from $PREFIX/lib; /data/user/N/… is the multi-user form of /data/data/…
            val lib = if (TERMUX_BIN.matches(binary)) "LD_LIBRARY_PATH=${quote(dir.removeSuffix("/bin") + "/lib")} " else ""
            return lib + quote(binary) + " " + args.joinToString(" ") { quote(it) } + " 2>/dev/null"
        }
    }

    companion object {
        val ALLOWED_PROPS = setOf(
            "service.adb.tcp.port", "persist.adb.tcp.port", "ro.build.version.security_patch", "ro.boot.verifiedbootstate",
            "ro.debuggable", "ro.secure", "init.svc.adbd", "ro.build.version.release", "persist.sys.usb.config",
        )
        private val SAFE_ARG = Regex("^[A-Za-z0-9.:,_/=-]{1,8000}$")
        private val TERMUX_BIN = Regex("^/data/(data|user/[0-9]{1,4})/com\\.termux/files/usr/bin/nmap$")

        /** POSIX single-quote escaping. */
        fun quote(s: String): String = "'" + s.replace("'", "'\\''") + "'"
    }
}

/** Parsers for the outputs of the whitelisted commands. */
object RootParsers {

    /** `ip neigh show` → "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE" */
    fun parseIpNeigh(out: String): List<NeighborEntry> = out.lineSequence().mapNotNull { line ->
        val parts = line.trim().split(Regex("\\s+"))
        if (parts.isEmpty() || !IpUtils.isValidIp(parts[0])) return@mapNotNull null
        val dev = parts.indexOf("dev").takeIf { it >= 0 }?.let { parts.getOrNull(it + 1) }
        val mac = parts.indexOf("lladdr").takeIf { it >= 0 }?.let { parts.getOrNull(it + 1) }?.let { IpUtils.normalizeMac(it) }
        val state = parts.lastOrNull()?.takeIf { it.all { c -> c.isUpperCase() } }
        NeighborEntry(parts[0], mac, dev, state)
    }.toList()

    /** /proc/net/arp → IP address, HW type, Flags, HW address, Mask, Device */
    fun parseProcArp(out: String): List<NeighborEntry> = out.lineSequence().drop(1).mapNotNull { line ->
        val p = line.trim().split(Regex("\\s+"))
        if (p.size < 6 || !IpUtils.isValidIpv4(p[0])) return@mapNotNull null
        val flags = p[2].removePrefix("0x").toIntOrNull(16) ?: 0
        val mac = IpUtils.normalizeMac(p[3])
        NeighborEntry(p[0], if (flags and 0x2 != 0) mac else null, p[5], if (flags and 0x2 != 0) "REACHABLE" else "INCOMPLETE")
    }.toList()

    fun parseTraceroute(out: String): List<String> = out.lineSequence().mapNotNull { l ->
        Regex("^\\s*\\d+\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})").find(l)?.groupValues?.get(1)?.takeIf { IpUtils.isValidIpv4(it) }
    }.toList()

    fun parsePingTtl(out: String): Int? = Regex("ttl=(\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toIntOrNull()
    fun parsePingRtt(out: String): Double? = Regex("time=([0-9.]+)").find(out)?.groupValues?.get(1)?.toDoubleOrNull()
}
