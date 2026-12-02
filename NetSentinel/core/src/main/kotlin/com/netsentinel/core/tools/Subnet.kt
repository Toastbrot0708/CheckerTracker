package com.netsentinel.core.tools

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import java.math.BigInteger

data class Ipv4SubnetInfo(
    val address: String,
    val prefix: Int,
    val netmask: String,
    val wildcard: String,
    val network: String,
    val broadcast: String?,
    val firstHost: String,
    val lastHost: String,
    val totalAddresses: Long,
    val usableHosts: Long,
    val addressClass: String,
    val type: String,
    val binaryAddress: String,
    val binaryMask: String,
    val hexAddress: String,
    val reverseZone: String,
    val previousNetwork: String?,
    val nextNetwork: String?,
)

data class Ipv6SubnetInfo(
    val address: String,
    val expanded: String,
    val prefix: Int,
    val network: String,
    val firstAddress: String,
    val lastAddress: String,
    val totalAddresses: BigInteger,
    /** Number of /64 networks contained in the prefix (null for prefixes longer than /64). */
    val subnets64: BigInteger?,
    val type: String,
    val reverseZone: String,
)

sealed class SubnetResult {
    data class V4(val info: Ipv4SubnetInfo) : SubnetResult()
    data class V6(val info: Ipv6SubnetInfo) : SubnetResult()
    data class Invalid(val message: String) : SubnetResult()
}

/** IPv4/IPv6 subnet calculator (pure computation, no network access). */
object SubnetCalc {

    /**
     * Accepts "192.168.1.10/24", "192.168.1.10 255.255.255.0", "192.168.1.10/255.255.255.0", "10.0.0.1" (= /32),
     * "2001:db8::1/48" and "2001:db8::1" (= /128).
     */
    fun calculate(input: String): SubnetResult {
        val s = input.trim()
        if (s.isEmpty()) return SubnetResult.Invalid("Bitte eine Adresse eingeben, z. B. 192.168.1.10/24")
        val parts = s.split('/', ' ', '\t').filter { it.isNotEmpty() }
        if (parts.size > 2) return SubnetResult.Invalid("Unbekanntes Format")
        val addr = parts[0]
        val pfxRaw = parts.getOrNull(1)
        if (IpUtils.isValidIpv4(addr)) {
            val prefix = when {
                pfxRaw == null -> 32
                pfxRaw.contains('.') -> maskToPrefix(pfxRaw) ?: return SubnetResult.Invalid("$pfxRaw ist keine gültige (zusammenhängende) Netzmaske")
                else -> pfxRaw.toIntOrNull()?.takeIf { it in 0..32 } ?: return SubnetResult.Invalid("Präfix muss zwischen 0 und 32 liegen")
            }
            return SubnetResult.V4(ipv4(IpUtils.parseIpv4(addr)!!, prefix))
        }
        if (IpUtils.isValidIpv6(addr)) {
            val prefix = if (pfxRaw == null) 128 else pfxRaw.toIntOrNull()?.takeIf { it in 0..128 } ?: return SubnetResult.Invalid("Präfix muss zwischen 0 und 128 liegen")
            return SubnetResult.V6(ipv6(IpUtils.parseIpv6(addr)!!, prefix))
        }
        return SubnetResult.Invalid("\"${addr.take(60)}\" ist keine gültige IPv4- oder IPv6-Adresse")
    }

    fun maskToPrefix(mask: String): Int? {
        val v = IpUtils.parseIpv4(mask) ?: return null
        val inv = v.inv()
        if (inv and (inv + 1) != 0) return null // not contiguous
        return Integer.bitCount(v)
    }

    fun ipv4(address: Int, prefix: Int): Ipv4SubnetInfo {
        val c = Ipv4Cidr(address, prefix)
        val first = c.first
        val last = c.last
        val u = { v: Int -> v.toLong() and 0xFFFFFFFFL }
        val firstHost = if (prefix >= 31) first else first + 1
        val lastHost = if (prefix >= 31) last else last - 1
        val size = c.size
        val prev = if (prefix == 0 || u(first) == 0L) null else IpUtils.ipv4ToString((u(first) - size).toInt()) + "/$prefix"
        val next = if (prefix == 0 || u(last) == 0xFFFFFFFFL) null else IpUtils.ipv4ToString((u(last) + 1).toInt()) + "/$prefix"
        val a = (address ushr 24) and 0xFF
        val cls = when {
            a < 128 -> "A"; a < 192 -> "B"; a < 224 -> "C"; a < 240 -> "D (Multicast)"; else -> "E (reserviert)"
        }
        return Ipv4SubnetInfo(
            address = IpUtils.ipv4ToString(address),
            prefix = prefix,
            netmask = IpUtils.ipv4ToString(c.mask),
            wildcard = IpUtils.ipv4ToString(c.mask.inv()),
            network = IpUtils.ipv4ToString(first),
            broadcast = if (prefix >= 31) null else IpUtils.ipv4ToString(last),
            firstHost = IpUtils.ipv4ToString(firstHost),
            lastHost = IpUtils.ipv4ToString(lastHost),
            totalAddresses = size,
            usableHosts = c.hostCount,
            addressClass = cls,
            type = ipv4Type(address),
            binaryAddress = binary(address),
            binaryMask = binary(c.mask),
            hexAddress = "0x%08X".format(address),
            reverseZone = reverseZone4(first, prefix),
            previousNetwork = prev,
            nextNetwork = next,
        )
    }

    /** Splits [cidr] into subnets of [newPrefix] (at most [max] entries). */
    fun split(cidr: Ipv4Cidr, newPrefix: Int, max: Int = 256): List<Ipv4Cidr> {
        require(newPrefix in cidr.prefix..32)
        val step = 1L shl (32 - newPrefix)
        val start = cidr.first.toLong() and 0xFFFFFFFFL
        val count = (1L shl (newPrefix - cidr.prefix)).coerceAtMost(max.toLong())
        return (0 until count).map { Ipv4Cidr((start + it * step).toInt(), newPrefix) }
    }

    fun ipv4Type(v: Int): String {
        val a = (v ushr 24) and 0xFF
        val b = (v ushr 16) and 0xFF
        val c = (v ushr 8) and 0xFF
        return when {
            a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168) -> "privat (RFC 1918)"
            a == 100 && b in 64..127 -> "Carrier-Grade NAT (RFC 6598)"
            a == 127 -> "Loopback"
            a == 169 && b == 254 -> "Link-Local / APIPA"
            a == 0 -> "\"Dieses Netz\" (RFC 1122)"
            a == 192 && b == 0 && c == 2 || a == 198 && b == 51 && c == 100 || a == 203 && b == 0 && c == 113 -> "Dokumentation (TEST-NET)"
            a == 198 && b in 18..19 -> "Benchmark (RFC 2544)"
            a in 224..239 -> "Multicast"
            v == -1 -> "Broadcast"
            a >= 240 -> "reserviert"
            else -> "öffentlich"
        }
    }

    fun ipv6(addr: ByteArray, prefix: Int): Ipv6SubnetInfo {
        val net = addr.copyOf()
        for (i in 0 until 16) {
            val bits = (prefix - i * 8).coerceIn(0, 8)
            net[i] = (net[i].toInt() and (0xFF shl (8 - bits)) and 0xFF).toByte()
        }
        val last = net.copyOf()
        for (i in 0 until 16) {
            val bits = (prefix - i * 8).coerceIn(0, 8)
            last[i] = (last[i].toInt() or ((0xFF shr bits) and 0xFF)).toByte()
        }
        val total = BigInteger.ONE.shiftLeft(128 - prefix)
        return Ipv6SubnetInfo(
            address = compress(addr),
            expanded = expand(addr),
            prefix = prefix,
            network = compress(net) + "/$prefix",
            firstAddress = compress(net),
            lastAddress = compress(last),
            totalAddresses = total,
            subnets64 = if (prefix <= 64) BigInteger.ONE.shiftLeft(64 - prefix) else null,
            type = ipv6Type(addr),
            reverseZone = reverseZone6(net, prefix),
        )
    }

    fun ipv6Type(b: ByteArray): String {
        val b0 = b[0].toInt() and 0xFF
        val b1 = b[1].toInt() and 0xFF
        return when {
            b.all { it.toInt() == 0 } -> "unspezifiziert (::)"
            b.copyOf(15).all { it.toInt() == 0 } && b[15].toInt() == 1 -> "Loopback (::1)"
            b.copyOf(10).all { it.toInt() == 0 } && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF -> "IPv4-mapped"
            b0 == 0xFF -> "Multicast"
            b0 == 0xFE && (b1 and 0xC0) == 0x80 -> "Link-Local"
            (b0 and 0xFE) == 0xFC -> "Unique Local (ULA, privat)"
            b0 == 0x20 && b1 == 0x01 && (b[2].toInt() and 0xFF) == 0x0D && (b[3].toInt() and 0xFF) == 0xB8 -> "Dokumentation (2001:db8::/32)"
            b0 == 0x20 && b1 == 0x01 && b[2].toInt() == 0 && b[3].toInt() == 0 -> "Teredo (2001::/32)"
            b0 == 0x20 && b1 == 0x02 -> "6to4 (2002::/16)"
            (b0 and 0xE0) == 0x20 -> "Global Unicast (öffentlich)"
            else -> "reserviert"
        }
    }

    fun expand(b: ByteArray): String = (0 until 8).joinToString(":") { i -> "%04x".format(((b[i * 2].toInt() and 0xFF) shl 8) or (b[i * 2 + 1].toInt() and 0xFF)) }

    /** RFC 5952 text form (longest run of ≥ 2 zero groups compressed, lowercase, no leading zeros). */
    fun compress(b: ByteArray): String {
        val groups = IntArray(8) { i -> ((b[i * 2].toInt() and 0xFF) shl 8) or (b[i * 2 + 1].toInt() and 0xFF) }
        var bestStart = -1; var bestLen = 0
        var i = 0
        while (i < 8) {
            if (groups[i] == 0) {
                var j = i
                while (j < 8 && groups[j] == 0) j++
                if (j - i > bestLen) { bestStart = i; bestLen = j - i }
                i = j
            } else i++
        }
        if (bestLen < 2) return groups.joinToString(":") { Integer.toHexString(it) }
        val left = groups.take(bestStart).joinToString(":") { Integer.toHexString(it) }
        val right = groups.drop(bestStart + bestLen).joinToString(":") { Integer.toHexString(it) }
        return "$left::$right"
    }

    private fun binary(v: Int): String = (0 until 4).joinToString(".") { i -> Integer.toBinaryString(((v ushr (24 - i * 8)) and 0xFF) or 0x100).substring(1) }

    private fun reverseZone4(network: Int, prefix: Int): String {
        val octets = (prefix / 8).coerceIn(0, 3)
        val parts = (0 until octets).map { ((network ushr (24 - it * 8)) and 0xFF).toString() }.reversed()
        return (parts + "in-addr.arpa").joinToString(".")
    }

    private fun reverseZone6(net: ByteArray, prefix: Int): String {
        val nibbles = prefix / 4
        val sb = StringBuilder()
        for (n in nibbles - 1 downTo 0) {
            val byte = net[n / 2].toInt() and 0xFF
            val nib = if (n % 2 == 0) byte ushr 4 else byte and 0xF
            sb.append(Integer.toHexString(nib)).append('.')
        }
        return sb.append("ip6.arpa").toString()
    }
}
