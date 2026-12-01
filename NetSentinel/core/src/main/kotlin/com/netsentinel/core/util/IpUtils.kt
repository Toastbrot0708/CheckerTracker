package com.netsentinel.core.util

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Strict IP literal handling. Never performs DNS lookups – every user/remote supplied address is
 * parsed purely syntactically before it is used for network I/O or passed to a root command.
 */
object IpUtils {

    private val IPV4_REGEX = Regex("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$")
    private val IFACE_REGEX = Regex("^[A-Za-z0-9_.\\-]{1,15}$")

    fun isValidIpv4(s: String): Boolean = IPV4_REGEX.matches(s)

    fun parseIpv4(s: String): Int? {
        if (!isValidIpv4(s)) return null
        val p = s.split('.')
        return (p[0].toInt() shl 24) or (p[1].toInt() shl 16) or (p[2].toInt() shl 8) or p[3].toInt()
    }

    fun ipv4ToString(v: Int): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    fun ipv4ToBytes(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    /** Parses an IPv6 literal (optionally with %scope) without DNS. Returns 16 bytes or null. */
    fun parseIpv6(input: String): ByteArray? {
        var s = input.trim().removePrefix("[").removeSuffix("]")
        val pct = s.indexOf('%')
        if (pct >= 0) {
            val scope = s.substring(pct + 1)
            if (!IFACE_REGEX.matches(scope) && scope.toIntOrNull() == null) return null
            s = s.substring(0, pct)
        }
        if (s.isEmpty() || s.count { it == ':' } < 2) return null
        if (!s.all { it.isLetterOrDigit() || it == ':' || it == '.' }) return null
        val doubleColon = s.indexOf("::")
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 1) >= 0) return null
        val result = ByteArray(16)
        fun parseGroups(part: String): List<Int>? {
            if (part.isEmpty()) return emptyList()
            val groups = mutableListOf<Int>()
            val tokens = part.split(':')
            for ((i, t) in tokens.withIndex()) {
                if (t.contains('.')) {
                    if (i != tokens.lastIndex) return null
                    val v4 = parseIpv4(t) ?: return null
                    groups += (v4 ushr 16) and 0xFFFF
                    groups += v4 and 0xFFFF
                } else {
                    if (t.isEmpty() || t.length > 4) return null
                    val v = t.toIntOrNull(16) ?: return null
                    groups += v
                }
            }
            return groups
        }
        val groups: List<Int> = if (doubleColon >= 0) {
            val head = parseGroups(s.substring(0, doubleColon)) ?: return null
            val tail = parseGroups(s.substring(doubleColon + 2)) ?: return null
            val missing = 8 - head.size - tail.size
            if (missing < 1) return null
            head + List(missing) { 0 } + tail
        } else {
            parseGroups(s) ?: return null
        }
        if (groups.size != 8) return null
        groups.forEachIndexed { i, g ->
            result[i * 2] = (g ushr 8).toByte()
            result[i * 2 + 1] = g.toByte()
        }
        return result
    }

    fun isValidIpv6(s: String): Boolean = parseIpv6(s) != null

    fun isValidIp(s: String): Boolean = isValidIpv4(s) || isValidIpv6(s)

    /** Converts a literal to InetAddress without any name resolution. */
    fun toInetAddress(s: String): InetAddress? {
        parseIpv4(s)?.let { return InetAddress.getByAddress(ipv4ToBytes(it)) }
        val v6 = parseIpv6(s) ?: return null
        val pct = s.indexOf('%')
        return if (pct >= 0) {
            val scope = s.substring(pct + 1).removeSuffix("]")
            val id = scope.toIntOrNull()
            if (id != null) Inet6Address.getByAddress(null, v6, id)
            else runCatching { Inet6Address.getByAddress(null, v6, java.net.NetworkInterface.getByName(scope)) }.getOrNull()
                ?: InetAddress.getByAddress(v6)
        } else InetAddress.getByAddress(v6)
    }

    fun isValidInterfaceName(s: String): Boolean = IFACE_REGEX.matches(s)

    fun normalizeMac(raw: String?): String? {
        if (raw == null) return null
        val hex = raw.filter { it.isLetterOrDigit() }.lowercase()
        if (hex.length != 12 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) return null
        if (hex == "000000000000" || hex == "ffffffffffff") return null
        return hex.chunked(2).joinToString(":")
    }

    /** Locally administered bit set → randomised/private MAC (typical for phones with MAC randomisation). */
    fun isLocallyAdministered(mac: String): Boolean {
        val first = mac.substring(0, 2).toIntOrNull(16) ?: return false
        return first and 0x02 != 0
    }

    fun isMulticastMac(mac: String): Boolean {
        val first = mac.substring(0, 2).toIntOrNull(16) ?: return false
        return first and 0x01 != 0
    }

    fun isPrivateIpv4(v: Int): Boolean {
        val a = (v ushr 24) and 0xFF
        val b = (v ushr 16) and 0xFF
        return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168) ||
            (a == 100 && b in 64..127) || (a == 169 && b == 254) || a == 127
    }

    fun isPrivateAddress(s: String): Boolean {
        parseIpv4(s)?.let { return isPrivateIpv4(it) }
        val b = parseIpv6(s) ?: return false
        val first = b[0].toInt() and 0xFF
        val second = b[1].toInt() and 0xFF
        return (first and 0xFE) == 0xFC || (first == 0xFE && (second and 0xC0) == 0x80)
    }

    fun isLinkLocalIpv6(s: String): Boolean {
        val b = parseIpv6(s) ?: return false
        return (b[0].toInt() and 0xFF) == 0xFE && (b[1].toInt() and 0xC0) == 0x80
    }

    fun canonicalIpv6(s: String): String? {
        val b = parseIpv6(s) ?: return null
        return (InetAddress.getByAddress(b) as Inet6Address).hostAddress?.substringBefore('%')
    }

    fun inetToString(a: InetAddress): String = when (a) {
        is Inet4Address -> a.hostAddress ?: ""
        is Inet6Address -> (a.hostAddress ?: "").substringBefore('%')
        else -> a.hostAddress ?: ""
    }

    /** Sort key for IPv4 strings so 192.168.1.10 sorts after 192.168.1.9. */
    fun sortKey(ip: String?): Long {
        if (ip == null) return Long.MAX_VALUE
        val v = parseIpv4(ip) ?: return Long.MAX_VALUE - 1
        return v.toLong() and 0xFFFFFFFFL
    }

    /** Reverse-DNS name for PTR lookups. */
    fun reverseName(ip: String): String? {
        parseIpv4(ip)?.let { v ->
            return "${v and 0xFF}.${(v ushr 8) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 24) and 0xFF}.in-addr.arpa"
        }
        val b = parseIpv6(ip) ?: return null
        val sb = StringBuilder()
        for (i in 15 downTo 0) {
            val v = b[i].toInt() and 0xFF
            sb.append(Integer.toHexString(v and 0xF)).append('.')
            sb.append(Integer.toHexString(v ushr 4)).append('.')
        }
        sb.append("ip6.arpa")
        return sb.toString()
    }
}

/** IPv4 CIDR block. */
data class Ipv4Cidr(val network: Int, val prefix: Int) {
    init {
        require(prefix in 0..32)
    }

    val mask: Int get() = if (prefix == 0) 0 else (-1 shl (32 - prefix))
    val size: Long get() = 1L shl (32 - prefix)
    val first: Int get() = network and mask
    val last: Int get() = first or mask.inv()

    /** Usable host addresses (excludes network/broadcast for prefixes < 31). */
    fun hosts(): Sequence<Int> {
        val f = first.toLong() and 0xFFFFFFFFL
        val l = last.toLong() and 0xFFFFFFFFL
        val start = if (prefix >= 31) f else f + 1
        val end = if (prefix >= 31) l else l - 1
        return (start..end).asSequence().map { it.toInt() }
    }

    val hostCount: Long get() = if (prefix >= 31) size else size - 2

    operator fun contains(ip: Int): Boolean = (ip and mask) == first

    override fun toString(): String = "${IpUtils.ipv4ToString(first)}/$prefix"

    companion object {
        fun parse(s: String): Ipv4Cidr? {
            val t = s.trim()
            val parts = t.split('/')
            if (parts.size > 2) return null
            val ip = IpUtils.parseIpv4(parts[0]) ?: return null
            val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return null else 32
            if (prefix !in 0..32) return null
            val c = Ipv4Cidr(ip, prefix)
            return Ipv4Cidr(c.first, prefix)
        }

        fun of(ip: String, prefix: Int): Ipv4Cidr? = IpUtils.parseIpv4(ip)?.let { Ipv4Cidr(it, prefix).let { c -> Ipv4Cidr(c.first, prefix) } }
    }
}

/** IPv6 prefix (used for scope checks only – IPv6 subnets cannot be swept). */
data class Ipv6Prefix(val bytes: ByteArray, val prefix: Int) {
    fun contains(addr: ByteArray): Boolean {
        if (addr.size != 16) return false
        var bits = prefix
        var i = 0
        while (bits > 0) {
            val m = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((bytes[i].toInt() and m) != (addr[i].toInt() and m)) return false
            bits -= 8; i++
        }
        return true
    }

    override fun toString(): String = (IpUtils.canonicalIpv6(InetAddress.getByAddress(bytes).hostAddress ?: "") ?: "") + "/$prefix"
    override fun equals(other: Any?): Boolean = other is Ipv6Prefix && other.prefix == prefix && other.bytes.contentEquals(bytes)
    override fun hashCode(): Int = bytes.contentHashCode() * 31 + prefix

    companion object {
        fun parse(s: String): Ipv6Prefix? {
            val parts = s.trim().split('/')
            if (parts.size != 2) return null
            val b = IpUtils.parseIpv6(parts[0]) ?: return null
            val p = parts[1].toIntOrNull() ?: return null
            if (p !in 0..128) return null
            return Ipv6Prefix(b, p)
        }
    }
}
