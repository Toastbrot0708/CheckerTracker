package com.netsentinel.core.tools

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import java.net.IDN

/**
 * Legal frame of the interactive tools.
 *
 *  - DIAGNOSTIC tools (ping, traceroute, DNS, RDAP/Whois, website/TLS/mail checks, a single TCP connection,
 *    lookups in public databases) send individual, ordinary requests – the same traffic a browser, a mail server or the
 *    operating system produces. Public targets are allowed, with conservative limits ([ToolLimits]).
 *  - SCAN tools (multi-port scan, LAN service discovery, vulnerability scan) only run against private or on-link
 *    targets inside a scope the user confirmed as authorised (see ScopeValidator).
 */
enum class TargetClass(val label: String) {
    PRIVATE("lokal / privat"),
    PUBLIC("öffentlich"),
    SPECIAL("reserviert / nicht routbar"),
}

/** Parsed user input for a host-based tool. */
data class HostTarget(val input: String, val host: String, val isIp: Boolean, val port: Int? = null, val scheme: String? = null) {
    val isIpv6: Boolean get() = isIp && host.contains(':')
}

/** Upper bounds that keep diagnostics against public hosts at the level of normal network usage. */
object ToolLimits {
    const val PING_MAX_COUNT = 100
    const val PING_MIN_INTERVAL_PUBLIC_MS = 1000L
    const val PING_MIN_INTERVAL_PRIVATE_MS = 200L
    const val TRACE_MAX_HOPS = 30
    const val WEB_MAX_REDIRECTS = 5
    const val SOCKET_MAX_SEND = 200
    const val PORTSCAN_MAX_PORTS = 1024
    const val DKIM_MAX_SELECTORS = 5
}

object ToolTargets {
    private val LABEL = Regex("^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")

    private val PRIVATE_V4 = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8")
        .map { Ipv4Cidr.parse(it)!! }
    private val SPECIAL_V4 = listOf(
        "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    ).map { Ipv4Cidr.parse(it)!! }
    private val PRIVATE_V6 = listOf("fc00::/7", "fe80::/10", "::1/128").map { Ipv6Prefix.parse(it)!! }
    private val SPECIAL_V6 = listOf("::/128", "ff00::/8", "2001:db8::/32", "::ffff:0:0/96", "100::/64").map { Ipv6Prefix.parse(it)!! }

    /**
     * Validates a hostname (RFC 1123; internationalised names are converted to their ASCII form). A hostname never
     * starts with '-', so it can safely be passed as an argument to command line tools (no option injection).
     */
    fun normalizeHostname(raw: String): String? {
        val s = raw.trim().trimEnd('.')
        if (s.isEmpty() || s.length > 253 || s.startsWith("-") || s.any { it.isWhitespace() }) return null
        val ascii = runCatching { IDN.toASCII(s, IDN.ALLOW_UNASSIGNED) }.getOrNull() ?: return null
        if (ascii.isEmpty() || ascii.length > 253) return null
        val labels = ascii.split('.')
        if (labels.any { !LABEL.matches(it) }) return null
        if (labels.last().all { it.isDigit() }) return null // e.g. "1.2.3.999" – neither a valid IP nor a hostname
        return ascii.lowercase()
    }

    /**
     * Parses inputs such as `example.com`, `https://example.com:8443/path`, `192.168.1.1`, `[2001:db8::1]:443`
     * or `2001:db8::1` into host and optional port. Returns null for anything invalid.
     */
    fun parse(raw: String, allowPort: Boolean = true): HostTarget? {
        var s = raw.trim()
        if (s.isEmpty() || s.length > 300) return null
        val scheme = if (s.contains("://")) s.substringBefore("://").lowercase() else null
        if (scheme != null && scheme !in setOf("http", "https", "smtp", "tcp", "rdap", "whois")) return null
        s = s.substringAfter("://")
        s = s.substringBefore('/').substringBefore('?').substringBefore('#')
        s = s.substringAfterLast('@')
        var port: Int? = null
        val host: String
        when {
            s.startsWith("[") -> {
                val end = s.indexOf(']')
                if (end < 0) return null
                host = s.substring(1, end)
                val rest = s.substring(end + 1)
                when {
                    rest.startsWith(":") -> port = rest.drop(1).toIntOrNull() ?: return null
                    rest.isNotEmpty() -> return null
                }
            }
            s.count { it == ':' } == 1 -> {
                host = s.substringBefore(':')
                port = s.substringAfter(':').toIntOrNull() ?: return null
            }
            else -> host = s
        }
        if (port != null && (!allowPort || port !in 1..65535)) return null
        if (IpUtils.isValidIpv4(host)) return HostTarget(raw, host, true, port, scheme)
        if (IpUtils.isValidIpv6(host)) return HostTarget(raw, IpUtils.canonicalIpv6(host) ?: host.lowercase(), true, port, scheme)
        val name = normalizeHostname(host) ?: return null
        return HostTarget(raw, name, false, port, scheme)
    }

    fun classify(ip: String): TargetClass {
        IpUtils.parseIpv4(ip)?.let { v ->
            if (v == -1) return TargetClass.SPECIAL // 255.255.255.255
            if (PRIVATE_V4.any { v in it }) return TargetClass.PRIVATE
            if (SPECIAL_V4.any { v in it }) return TargetClass.SPECIAL
            return TargetClass.PUBLIC
        }
        val b = IpUtils.parseIpv6(ip) ?: return TargetClass.SPECIAL
        if (PRIVATE_V6.any { it.contains(b) }) return TargetClass.PRIVATE
        if (SPECIAL_V6.any { it.contains(b) }) return TargetClass.SPECIAL
        return TargetClass.PUBLIC
    }

    fun isPrivate(ip: String) = classify(ip) == TargetClass.PRIVATE

    /** Minimum interval between two pings, depending on the target class. */
    fun minPingIntervalMs(ip: String): Long =
        if (classify(ip) == TargetClass.PRIVATE) ToolLimits.PING_MIN_INTERVAL_PRIVATE_MS else ToolLimits.PING_MIN_INTERVAL_PUBLIC_MS
}
