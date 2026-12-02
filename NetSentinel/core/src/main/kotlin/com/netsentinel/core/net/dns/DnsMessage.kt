package com.netsentinel.core.net.dns

import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Hex
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.ProtocolException
import java.net.InetAddress
import java.util.Base64

object DnsType {
    const val A = 1
    const val NS = 2
    const val CNAME = 5
    const val SOA = 6
    const val PTR = 12
    const val HINFO = 13
    const val MX = 15
    const val TXT = 16
    const val AAAA = 28
    const val SRV = 33
    const val NAPTR = 35
    const val OPT = 41
    const val DS = 43
    const val SSHFP = 44
    const val RRSIG = 46
    const val NSEC = 47
    const val DNSKEY = 48
    const val TLSA = 52
    const val SVCB = 64
    const val HTTPS = 65
    const val ANY = 255
    const val CAA = 257

    private val NAMES = mapOf(
        A to "A", NS to "NS", CNAME to "CNAME", SOA to "SOA", PTR to "PTR", HINFO to "HINFO", MX to "MX", TXT to "TXT", AAAA to "AAAA",
        SRV to "SRV", NAPTR to "NAPTR", OPT to "OPT", DS to "DS", SSHFP to "SSHFP", RRSIG to "RRSIG", NSEC to "NSEC", DNSKEY to "DNSKEY",
        TLSA to "TLSA", SVCB to "SVCB", HTTPS to "HTTPS", ANY to "ANY", CAA to "CAA",
    )

    fun name(type: Int): String = NAMES[type] ?: "TYPE$type"
    fun parse(name: String): Int? = NAMES.entries.firstOrNull { it.value.equals(name.trim(), true) }?.key
        ?: name.trim().uppercase().removePrefix("TYPE").toIntOrNull()?.takeIf { it in 1..65535 }
}

object DnsFlags {
    const val QR = 0x8000
    const val AA = 0x0400
    const val TC = 0x0200
    const val RD = 0x0100
    const val RA = 0x0080
    const val AD = 0x0020
    const val CD = 0x0010

    fun rcodeName(rcode: Int): String = when (rcode) {
        0 -> "NOERROR"; 1 -> "FORMERR"; 2 -> "SERVFAIL"; 3 -> "NXDOMAIN"; 4 -> "NOTIMP"; 5 -> "REFUSED"
        else -> "RCODE$rcode"
    }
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
    /** MX preference / SVCB priority. */
    val priority: Int? = null,
    /** MX exchange / SVCB target. */
    val target: String? = null,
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
    val truncated: Boolean get() = flags and DnsFlags.TC != 0
    val authenticatedData: Boolean get() = flags and DnsFlags.AD != 0
    val authoritative: Boolean get() = flags and DnsFlags.AA != 0
    val recursionAvailable: Boolean get() = flags and DnsFlags.RA != 0
}

/** Minimal RFC 1035 / RFC 6762 message codec with compression-pointer loop protection. */
object DnsCodec {

    /**
     * Builds a query. [ednsUdpSize] > 0 adds an EDNS(0) OPT record (RFC 6891); [dnssecOk] sets its DO bit and
     * [authenticatedData] the AD bit of the header (RFC 6840: asks the resolver to report its DNSSEC validation result).
     */
    fun buildQuery(
        id: Int,
        questions: List<DnsQuestion>,
        recursionDesired: Boolean = true,
        authenticatedData: Boolean = false,
        ednsUdpSize: Int = 0,
        dnssecOk: Boolean = false,
    ): ByteArray {
        val w = ByteWriter(64)
        var flags = if (recursionDesired) DnsFlags.RD else 0
        if (authenticatedData) flags = flags or DnsFlags.AD
        w.u16be(id).u16be(flags)
        w.u16be(questions.size).u16be(0).u16be(0).u16be(if (ednsUdpSize > 0) 1 else 0)
        for (q in questions) {
            writeName(w, q.name)
            w.u16be(q.type)
            w.u16be(q.qclass or if (q.unicastResponse) 0x8000 else 0)
        }
        if (ednsUdpSize > 0) {
            w.u8(0) // root name
            w.u16be(DnsType.OPT).u16be(ednsUdpSize.coerceIn(512, 4096))
            w.u32be(if (dnssecOk) 0x00008000L else 0L) // extended RCODE 0, version 0, DO flag
            w.u16be(0)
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
            DnsType.MX -> {
                val pref = rd.u16be()
                val exchange = readName(data, ByteReader(data, start + 2, start + len))
                DnsRecord(name, type, cls, ttl, "$pref $exchange", priority = pref, target = exchange)
            }
            DnsType.SOA -> {
                val inner = ByteReader(data, start, start + len)
                val mname = readName(data, inner)
                val rname = readName(data, inner)
                val nums = List(5) { inner.u32be() }
                DnsRecord(name, type, cls, ttl, "$mname $rname ${nums.joinToString(" ")}", txt = listOf(mname, rname) + nums.map { it.toString() })
            }
            DnsType.CAA -> {
                val flags = rd.u8()
                val tagLen = rd.u8()
                val tag = String(rd.bytes(tagLen), Charsets.US_ASCII)
                val value = String(rd.bytes(rd.remaining), Charsets.UTF_8)
                DnsRecord(name, type, cls, ttl, "$flags $tag \"$value\"", txt = listOf(flags.toString(), tag, value))
            }
            DnsType.DS -> {
                val keyTag = rd.u16be(); val alg = rd.u8(); val digestType = rd.u8()
                DnsRecord(name, type, cls, ttl, "$keyTag $alg $digestType ${Hex.encode(rd.bytes(rd.remaining)).uppercase()}")
            }
            DnsType.DNSKEY -> {
                val flags = rd.u16be(); val proto = rd.u8(); val alg = rd.u8()
                val key = rd.bytes(rd.remaining)
                val role = when { flags and 0x0001 != 0 -> "KSK"; flags and 0x0100 != 0 -> "ZSK"; else -> "Key" }
                DnsRecord(name, type, cls, ttl, "$flags $proto $alg ($role, ${key.size * 8} Bit) ${Base64.getEncoder().encodeToString(key).take(44)}…")
            }
            DnsType.SSHFP -> {
                val alg = rd.u8(); val fpType = rd.u8()
                DnsRecord(name, type, cls, ttl, "$alg $fpType ${Hex.encode(rd.bytes(rd.remaining)).uppercase()}")
            }
            DnsType.TLSA -> {
                val usage = rd.u8(); val selector = rd.u8(); val mtype = rd.u8()
                DnsRecord(name, type, cls, ttl, "$usage $selector $mtype ${Hex.encode(rd.bytes(rd.remaining)).uppercase()}")
            }
            DnsType.RRSIG -> {
                val covered = rd.u16be(); val alg = rd.u8(); val labels = rd.u8(); val origTtl = rd.u32be()
                val expiration = rd.u32be(); val inception = rd.u32be(); val keyTag = rd.u16be()
                val signer = readName(data, ByteReader(data, start + 18, start + len))
                DnsRecord(name, type, cls, ttl, "${DnsType.name(covered)} $alg $labels $origTtl ${epoch(expiration)} ${epoch(inception)} $keyTag $signer")
            }
            DnsType.SVCB, DnsType.HTTPS -> {
                val prio = rd.u16be()
                val inner = ByteReader(data, start + 2, start + len)
                val targetName = readName(data, inner).ifEmpty { "." }
                val params = ArrayList<String>()
                while (inner.remaining >= 4) {
                    val key = inner.u16be(); val vlen = inner.u16be()
                    if (vlen > inner.remaining) break
                    val v = inner.sub(vlen)
                    params += when (key) {
                        1 -> "alpn=" + buildList { while (v.remaining > 0) { val l = v.u8(); if (l > v.remaining) break; add(String(v.bytes(l), Charsets.US_ASCII)) } }.joinToString(",")
                        3 -> "port=${v.u16be()}"
                        4 -> "ipv4hint=" + buildList { while (v.remaining >= 4) add(InetAddress.getByAddress(v.bytes(4)).hostAddress) }.joinToString(",")
                        5 -> "ech=…"
                        6 -> "ipv6hint=" + buildList { while (v.remaining >= 16) add(IpUtils.inetToString(InetAddress.getByAddress(v.bytes(16)))) }.joinToString(",")
                        else -> "key$key"
                    }
                }
                DnsRecord(name, type, cls, ttl, (listOf(prio.toString(), targetName) + params).joinToString(" "), priority = prio, target = targetName)
            }
            DnsType.OPT -> null
            else -> DnsRecord(name, type, cls, ttl, if (len == 0) "" else "\\# $len ${Hex.encode(rd.bytes(minOf(len, 64))).uppercase()}${if (len > 64) "…" else ""}")
        }
        return rec
    }

    private fun epoch(sec: Long): String = java.text.SimpleDateFormat("yyyyMMddHHmmss", java.util.Locale.ROOT)
        .apply { timeZone = java.util.TimeZone.getTimeZone("UTC") }.format(java.util.Date(sec * 1000))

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
