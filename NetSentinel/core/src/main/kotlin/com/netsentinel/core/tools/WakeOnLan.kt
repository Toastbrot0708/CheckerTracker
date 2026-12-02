package com.netsentinel.core.tools

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr

/** Wake-on-LAN "magic packet": 6 × 0xFF followed by the target MAC 16 times (+ optional 4/6-byte SecureOn password). */
object WakeOnLan {
    const val DEFAULT_PORT = 9

    /** Accepts aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff and aabbccddeeff. */
    fun parseMac(s: String): ByteArray? {
        val hex = s.trim().filter { it !in ":-. " }
        if (hex.length != 12 || !hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
        val b = ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        if (b.all { it.toInt() == 0 } || b.all { it.toInt() == -1 }) return null
        return b
    }

    fun parseSecureOn(s: String): ByteArray? {
        val t = s.trim()
        if (t.isEmpty()) return null
        if (IpUtils.isValidIpv4(t)) return IpUtils.ipv4ToBytes(IpUtils.parseIpv4(t)!!)
        val hex = t.filter { it !in ":-. " }
        if (hex.length != 12 || !hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
        return ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    fun magicPacket(mac: ByteArray, secureOn: ByteArray? = null): ByteArray {
        require(mac.size == 6)
        require(secureOn == null || secureOn.size == 4 || secureOn.size == 6)
        val out = ByteArray(6 + 16 * 6 + (secureOn?.size ?: 0))
        for (i in 0 until 6) out[i] = 0xFF.toByte()
        for (r in 0 until 16) System.arraycopy(mac, 0, out, 6 + r * 6, 6)
        secureOn?.let { System.arraycopy(it, 0, out, 6 + 96, it.size) }
        return out
    }

    /** Directed broadcast of the local subnet, e.g. 192.168.178.255 for 192.168.178.20/24. */
    fun directedBroadcast(ip: String, prefix: Int): String? {
        if (prefix !in 1..30) return null
        val c = Ipv4Cidr.of(ip, prefix) ?: return null
        return IpUtils.ipv4ToString(c.last)
    }

    /** Wake-on-LAN targets are restricted to the local network (limited or directed broadcast of private ranges). */
    fun isAllowedTarget(ip: String): Boolean = ip == "255.255.255.255" || (IpUtils.isValidIpv4(ip) && ToolTargets.isPrivate(ip))
}
