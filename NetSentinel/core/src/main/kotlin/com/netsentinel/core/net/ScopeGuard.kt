package com.netsentinel.core.net

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix

class ScopeViolationException(ip: String) : SecurityException("Ziel $ip liegt außerhalb des autorisierten Scanbereichs")

/**
 * Central enforcement of the authorised scan scope. Every active probe (unicast TCP/UDP/ICMP)
 * must pass [check] before a packet is sent. Multicast discovery on link-local groups is permitted
 * separately because it never leaves the local layer-2 segment.
 */
class ScopeGuard(
    val ipv4Blocks: List<Ipv4Cidr>,
    val ipv4Ranges: List<LongRange> = emptyList(),
    val ipv6Prefixes: List<Ipv6Prefix> = emptyList(),
    val ipv6Hosts: Set<String> = emptySet(),
    /** Allow link-local IPv6 neighbours (fe80::/10) on the scanned interface. */
    val allowLinkLocalV6: Boolean = true,
) {
    fun isAllowed(ip: String): Boolean {
        IpUtils.parseIpv4(ip)?.let { v ->
            if (ipv4Blocks.any { v in it }) return true
            val u = v.toLong() and 0xFFFFFFFFL
            return ipv4Ranges.any { u in it }
        }
        val b = IpUtils.parseIpv6(ip) ?: return false
        if (allowLinkLocalV6 && IpUtils.isLinkLocalIpv6(ip) && hasAnyScope()) return true
        if (ipv6Prefixes.any { it.contains(b) }) return true
        val canon = IpUtils.canonicalIpv6(ip)
        return canon != null && canon in ipv6Hosts
    }

    private fun hasAnyScope() = ipv4Blocks.isNotEmpty() || ipv4Ranges.isNotEmpty() || ipv6Prefixes.isNotEmpty() || ipv6Hosts.isNotEmpty()

    fun check(ip: String) {
        if (!isAllowed(ip)) throw ScopeViolationException(ip)
    }

    /** Enumerates IPv4 hosts to sweep (bounded). */
    fun ipv4Hosts(limit: Int = MAX_SWEEP_HOSTS): List<Int> {
        val out = LinkedHashSet<Int>()
        for (b in ipv4Blocks) {
            for (h in b.hosts()) { out += h; if (out.size >= limit) return out.toList() }
        }
        for (r in ipv4Ranges) {
            for (u in r) { out += u.toInt(); if (out.size >= limit) return out.toList() }
        }
        return out.toList()
    }

    fun ipv4HostCount(): Long = ipv4Blocks.sumOf { it.hostCount } + ipv4Ranges.sumOf { it.last - it.first + 1 }

    fun describe(): List<String> = ipv4Blocks.map { it.toString() } +
        ipv4Ranges.map { "${IpUtils.ipv4ToString(it.first.toInt())}-${IpUtils.ipv4ToString(it.last.toInt())}" } +
        ipv6Prefixes.map { it.toString() } + ipv6Hosts

    companion object {
        const val MAX_SWEEP_HOSTS = 65536
        const val MIN_IPV4_PREFIX = 16
    }
}

/** Result of validating user supplied targets. */
data class ScopeValidation(val guard: ScopeGuard?, val errors: List<String>, val warnings: List<String>)

/**
 * Validates scan targets. Rules:
 *  - accepted syntaxes: "192.168.1.0/24", "192.168.1.10", "192.168.1.10-50", "192.168.1.10-192.168.2.20",
 *    IPv6 host literals and IPv6 prefixes (scope membership only – IPv6 subnets cannot be swept).
 *  - IPv4 blocks larger than /16 are rejected (protects against accidental mass scanning).
 *  - Only private/link-local/ULA ranges, or ranges that are on-link for the current interface, are allowed.
 *    The app is intended for the user's own networks – public internet ranges are never accepted.
 */
object ScopeValidator {

    fun validate(
        targets: List<String>,
        onLinkV4: List<Ipv4Cidr> = emptyList(),
        onLinkV6: List<Ipv6Prefix> = emptyList(),
    ): ScopeValidation {
        val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val blocks = mutableListOf<Ipv4Cidr>()
        val ranges = mutableListOf<LongRange>()
        val v6p = mutableListOf<Ipv6Prefix>()
        val v6h = mutableSetOf<String>()

        fun v4Allowed(first: Int, last: Int): Boolean {
            val privateOk = IpUtils.isPrivateIpv4(first) && IpUtils.isPrivateIpv4(last) &&
                sameClass(first, last)
            val onLink = onLinkV4.any { first in it && last in it }
            return privateOk || onLink
        }

        for (raw in targets.map { it.trim() }.filter { it.isNotEmpty() }) {
            if (raw.length > 100 || !raw.all { it.isLetterOrDigit() || it in ".:/-%" }) {
                errors += "Ungültiges Ziel: \"${raw.take(40)}\""
                continue
            }
            when {
                raw.contains('/') && raw.contains(':') -> {
                    val p = Ipv6Prefix.parse(raw)
                    if (p == null) { errors += "Ungültiges IPv6-Präfix: $raw"; continue }
                    val addr = IpUtils.parseIpv6(raw.substringBefore('/'))!!
                    val isUla = (addr[0].toInt() and 0xFE) == 0xFC
                    val isLl = (addr[0].toInt() and 0xFF) == 0xFE && (addr[1].toInt() and 0xC0) == 0x80
                    val onLink = onLinkV6.any { it.contains(addr) && p.prefix >= it.prefix }
                    if (!(isUla || isLl || onLink)) { errors += "IPv6-Präfix $raw ist weder privat (ULA/Link-Local) noch im lokalen Netz"; continue }
                    v6p += p
                }
                raw.contains('/') -> {
                    val c = Ipv4Cidr.parse(raw)
                    if (c == null) { errors += "Ungültiger CIDR-Block: $raw"; continue }
                    if (c.prefix < ScopeGuard.MIN_IPV4_PREFIX) { errors += "$raw ist zu groß (maximal /${ScopeGuard.MIN_IPV4_PREFIX} = 65.536 Adressen)"; continue }
                    if (!v4Allowed(c.first, c.last)) { errors += "$raw ist kein privater bzw. lokaler Adressbereich – öffentliche Netze werden nicht gescannt"; continue }
                    if (c.prefix < 22) warnings += "$raw umfasst ${c.hostCount} Adressen – der Scan kann lange dauern."
                    blocks += c
                }
                raw.contains('-') && !raw.contains(':') -> {
                    val (a, b) = raw.split('-', limit = 2)
                    val start = IpUtils.parseIpv4(a)
                    val end = if (IpUtils.isValidIpv4(b)) IpUtils.parseIpv4(b)
                    else b.toIntOrNull()?.takeIf { it in 0..255 && start != null }?.let { (start!! and 0xFFFFFF00.toInt()) or it }
                    if (start == null || end == null) { errors += "Ungültiger Bereich: $raw"; continue }
                    val s = start.toLong() and 0xFFFFFFFFL
                    val e = end.toLong() and 0xFFFFFFFFL
                    if (e < s) { errors += "Bereich $raw: Ende liegt vor dem Anfang"; continue }
                    if (e - s + 1 > ScopeGuard.MAX_SWEEP_HOSTS) { errors += "Bereich $raw ist zu groß"; continue }
                    if (!v4Allowed(start, end)) { errors += "$raw ist kein privater bzw. lokaler Adressbereich"; continue }
                    ranges += s..e
                }
                IpUtils.isValidIpv4(raw) -> {
                    val v = IpUtils.parseIpv4(raw)!!
                    if (!v4Allowed(v, v)) { errors += "$raw ist keine private bzw. lokale Adresse"; continue }
                    blocks += Ipv4Cidr(v, 32)
                }
                IpUtils.isValidIpv6(raw) -> {
                    val addr = IpUtils.parseIpv6(raw)!!
                    val isUla = (addr[0].toInt() and 0xFE) == 0xFC
                    val isLl = IpUtils.isLinkLocalIpv6(raw)
                    val onLink = onLinkV6.any { it.contains(addr) }
                    if (!(isUla || isLl || onLink)) { errors += "$raw ist keine private bzw. lokale IPv6-Adresse"; continue }
                    v6h += IpUtils.canonicalIpv6(raw)!!
                }
                else -> errors += "Ungültiges Ziel: $raw"
            }
        }
        if (blocks.isEmpty() && ranges.isEmpty() && v6p.isEmpty() && v6h.isEmpty() && errors.isEmpty()) {
            errors += "Kein Scanziel angegeben"
        }
        val guard = if (errors.isEmpty()) ScopeGuard(blocks, ranges, v6p, v6h) else null
        return ScopeValidation(guard, errors, warnings)
    }

    private fun sameClass(a: Int, b: Int): Boolean {
        // Both ends must be inside the same private block (prevents 10.0.0.1-192.168.0.1 spanning public space).
        val blocks = listOf(
            Ipv4Cidr.parse("10.0.0.0/8")!!, Ipv4Cidr.parse("172.16.0.0/12")!!, Ipv4Cidr.parse("192.168.0.0/16")!!,
            Ipv4Cidr.parse("100.64.0.0/10")!!, Ipv4Cidr.parse("169.254.0.0/16")!!, Ipv4Cidr.parse("127.0.0.0/8")!!,
        )
        return blocks.any { a in it && b in it }
    }
}
