package com.netsentinel.core.net.discovery

import com.netsentinel.core.model.NetbiosInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlin.random.Random

/**
 * NetBIOS Name Service node status request (NBSTAT, UDP 137, RFC 1002).
 * Windows and Samba hosts answer with their NetBIOS names, workgroup and the adapter MAC.
 * Sending one NBSTAT per address also makes the kernel resolve ARP for every host in the subnet,
 * which lets us read MAC addresses from the neighbour table afterwards (root).
 */
object NetBios {

    fun nbstatRequest(id: Int = Random.nextInt(1, 65535)): ByteArray {
        val w = ByteWriter(50)
        w.u16be(id).u16be(0x0000).u16be(1).u16be(0).u16be(0).u16be(0)
        // Encoded wildcard name "*" padded with NULs: first-level encoding (RFC 1001 §14.1)
        val name = ByteArray(16).also { it[0] = '*'.code.toByte() }
        w.u8(32)
        for (b in name) {
            val v = b.toInt() and 0xFF
            w.u8('A'.code + (v ushr 4)).u8('A'.code + (v and 0xF))
        }
        w.u8(0)
        w.u16be(0x0021) // NBSTAT
        w.u16be(0x0001) // IN
        return w.toByteArray()
    }

    fun parseNbstat(data: ByteArray): NetbiosInfo? = runCatching {
        val r = ByteReader(data)
        r.skip(2) // id
        val flags = r.u16be()
        if (flags and 0x8000 == 0) return null
        r.skip(2) // qdcount
        val an = r.u16be()
        r.skip(4)
        if (an < 1) return null
        // name (may be compressed pointer or full encoded name)
        val first = r.peek()
        if (first and 0xC0 == 0xC0) r.skip(2) else { r.skip(first + 1); r.skip(1) }
        val type = r.u16be()
        if (type != 0x21) return null
        r.skip(2 + 4) // class + ttl
        r.u16be() // rdlength
        val count = r.u8()
        val names = ArrayList<String>()
        var computer: String? = null
        var group: String? = null
        var fileServer = false
        repeat(count) {
            val raw = r.bytes(15)
            val suffix = r.u8()
            val nflags = r.u16be()
            val nm = String(raw, Charsets.ISO_8859_1).trimEnd(' ', '\u0000')
            val isGroup = nflags and 0x8000 != 0
            val clean = Text.sanitize(nm, 32) ?: nm
            names += "$clean<${"%02X".format(suffix)}>${if (isGroup) " (Gruppe)" else ""}"
            if (suffix == 0x00 && !isGroup && computer == null) computer = clean
            if (suffix == 0x00 && isGroup && group == null) group = clean
            if (suffix == 0x20) fileServer = true
        }
        val mac = if (r.remaining >= 6) IpUtils.normalizeMac(com.netsentinel.core.util.Hex.encode(r.bytes(6))) else null
        NetbiosInfo(computer, group, names, mac, fileServer)
    }.getOrNull()

    suspend fun query(ctx: ProbeContext, ip: String, timeoutMs: Int = 800): NetbiosInfo? {
        val res = runCatching { ctx.udp(ip, 137, nbstatRequest(), timeoutMs = timeoutMs, retries = 0) }.getOrNull() ?: return null
        return res.responses.firstNotNullOfOrNull { parseNbstat(it) }
    }
}
