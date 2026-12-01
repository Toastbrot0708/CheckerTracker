package com.netsentinel.core.net.dns

import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.ProtocolException
import java.net.InetAddress

object DnsType {
    const val A = 1
    const val NS = 2
    const val CNAME = 5
    const val PTR = 12
    const val HINFO = 13
    const val TXT = 16
    const val AAAA = 28
    const val SRV = 33
    const val NSEC = 47
    const val ANY = 255
}

object DnsClass {
    const val IN = 1
    const val CH = 3
}

data class DnsQuestion(val name: String, val type: Int, val qclass: Int = DnsClass.IN, val unicastResponse: Boolean = false)

data class DnsRecord(
    val name: String,
    val type: Int,
    val rclass: Int,
    val ttl: Long,
    /** Parsed representation: A/AAAA -> address, PTR/CNAME/NS -> name, TXT -> joined strings, SRV -> "prio weight port target". */
    val data: String,
    val txt: List<String> = emptyList(),
    val srvPort: Int? = null,
    val srvTarget: String? = null,
)

data class DnsMessage(
    val id: Int,
    val flags: Int,
    val questions: List<DnsQuestion>,
    val answers: List<DnsRecord>,
    val authority: List<DnsRecord>,
    val additional: List<DnsRecord>,
) {
    val isResponse: Boolean get() = flags and 0x8000 != 0
    val rcode: Int get() = flags and 0xF
    val allRecords: List<DnsRecord> get() = answers + authority + additional
}

/** Minimal RFC 1035 / RFC 6762 message codec with compression-pointer loop protection. */
object DnsCodec {

    fun buildQuery(id: Int, questions: List<DnsQuestion>, recursionDesired: Boolean = true): ByteArray {
        val w = ByteWriter(64)
        w.u16be(id).u16be(if (recursionDesired) 0x0100 else 0x0000)
        w.u16be(questions.size).u16be(0).u16be(0).u16be(0)
        for (q in questions) {
            writeName(w, q.name)
            w.u16be(q.type)
            w.u16be(q.qclass or if (q.unicastResponse) 0x8000 else 0)
        }
        return w.toByteArray()
    }

    fun writeName(w: ByteWriter, name: String) {
        val clean = name.trimEnd('.')
        if (clean.isNotEmpty()) {
            for (label in clean.split('.')) {
                val b = label.toByteArray(Charsets.UTF_8)
                if (b.isEmpty() || b.size > 63) throw IllegalArgumentException("invalid label")
                w.u8(b.size).bytes(b)
            }
        }
        w.u8(0)
    }

    fun parse(data: ByteArray): DnsMessage {
        val r = ByteReader(data)
        val id = r.u16be()
        val flags = r.u16be()
        val qd = r.u16be()
        val an = r.u16be()
        val ns = r.u16be()
        val ar = r.u16be()
        if (qd > 64 || an > 256 || ns > 256 || ar > 256) throw ProtocolException("implausible counts")
        val questions = ArrayList<DnsQuestion>(qd)
        repeat(qd) {
            val name = readName(data, r)
            val type = r.u16be()
            val cls = r.u16be()
            questions += DnsQuestion(name, type, cls and 0x7FFF, cls and 0x8000 != 0)
        }
        fun rrs(n: Int): List<DnsRecord> {
            val list = ArrayList<DnsRecord>(n)
            repeat(n) { readRecord(data, r)?.let { list += it } }
            return list
        }
        val answers = rrs(an)
        val authority = runCatching { rrs(ns) }.getOrDefault(emptyList())
        val additional = runCatching { rrs(ar) }.getOrDefault(emptyList())
        return DnsMessage(id, flags, questions, answers, authority, additional)
    }

    private fun readRecord(data: ByteArray, r: ByteReader): DnsRecord? {
        val name = readName(data, r)
        val type = r.u16be()
        val cls = r.u16be() and 0x7FFF
        val ttl = r.u32be()
        val len = r.u16be()
        val start = r.pos
        val rd = r.sub(len)
        val rec = when (type) {
            DnsType.A -> if (len == 4) DnsRecord(name, type, cls, ttl, InetAddress.getByAddress(rd.bytes(4)).hostAddress ?: "") else null
            DnsType.AAAA -> if (len == 16) DnsRecord(name, type, cls, ttl, IpUtils.inetToString(InetAddress.getByAddress(rd.bytes(16)))) else null
            DnsType.PTR, DnsType.CNAME, DnsType.NS -> {
                val inner = ByteReader(data, start, start + len)
                DnsRecord(name, type, cls, ttl, readName(data, inner))
            }
            DnsType.TXT -> {
                val parts = ArrayList<String>()
                while (rd.remaining > 0) {
                    val l = rd.u8()
                    if (l > rd.remaining) break
                    parts += String(rd.bytes(l), Charsets.UTF_8)
                }
                DnsRecord(name, type, cls, ttl, parts.joinToString(" "), txt = parts)
            }
            DnsType.SRV -> {
                val prio = rd.u16be(); val weight = rd.u16be(); val port = rd.u16be()
                val inner = ByteReader(data, start + 6, start + len)
                val target = readName(data, inner)
                DnsRecord(name, type, cls, ttl, "$prio $weight $port $target", srvPort = port, srvTarget = target)
            }
            DnsType.HINFO -> {
                val parts = ArrayList<String>()
                while (rd.remaining > 0) {
                    val l = rd.u8()
                    if (l > rd.remaining) break
                    parts += String(rd.bytes(l), Charsets.UTF_8)
                }
                DnsRecord(name, type, cls, ttl, parts.joinToString(" / "), txt = parts)
            }
            else -> DnsRecord(name, type, cls, ttl, "")
        }
        return rec
    }

    /** Reads a (possibly compressed) domain name. Protects against pointer loops and overlong names. */
    fun readName(data: ByteArray, r: ByteReader): String {
        val labels = ArrayList<String>()
        var jumped = false
        var pos = r.pos
        var hops = 0
        var total = 0
        while (true) {
            if (pos >= data.size) throw ProtocolException("name out of bounds")
            val len = data[pos].toInt() and 0xFF
            when {
                len == 0 -> {
                    pos += 1
                    if (!jumped) r.pos = pos
                    break
                }
                len and 0xC0 == 0xC0 -> {
                    if (pos + 1 >= data.size) throw ProtocolException("bad pointer")
                    val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                    if (!jumped) r.pos = pos + 2
                    jumped = true
                    if (++hops > 32 || ptr >= data.size) throw ProtocolException("pointer loop")
                    pos = ptr
                }
                else -> {
                    if (pos + 1 + len > data.size) throw ProtocolException("label out of bounds")
                    labels += String(data, pos + 1, len, Charsets.UTF_8)
                    total += len + 1
                    if (total > 255) throw ProtocolException("name too long")
                    pos += 1 + len
                }
            }
        }
        return labels.joinToString(".")
    }
}
