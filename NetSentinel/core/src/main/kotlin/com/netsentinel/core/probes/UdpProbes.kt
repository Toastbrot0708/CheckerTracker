package com.netsentinel.core.probes

import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.discovery.DnsLookup
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Hex
import com.netsentinel.core.util.Text
import kotlin.random.Random

/** UDP service probes. A service is reported as open only if a valid protocol response was received. */
object UdpProbes {

    data class UdpOutcome(val port: Int, val open: Boolean, val closed: Boolean, val outcome: ProbeOutcome?)

    // ------------------------------------------------------------------------------------------------------- DNS
    suspend fun dns(ctx: ProbeContext, ip: String): UdpOutcome {
        val alive = DnsLookup.isDnsServer(ctx, ip)
        if (!alive) return UdpOutcome(53, false, false, null)
        val version = DnsLookup.versionBind(ctx, ip)
        val product = version?.let { BannerAnalyzer.dnsVersion(it) }
        return UdpOutcome(53, true, false, ProbeOutcome("dns", product, version?.let { "version.bind: $it" },
            buildMap { version?.let { put("dns.version", it) } }))
    }

    // ------------------------------------------------------------------------------------------------------- NTP
    suspend fun ntp(ctx: ProbeContext, ip: String): UdpOutcome {
        val req = ByteArray(48).also { it[0] = 0x23 } // LI=0, VN=4, Mode=3
        val r = runCatching { ctx.udp(ip, 123, req) }.getOrNull() ?: return UdpOutcome(123, false, false, null)
        if (r.closed) return UdpOutcome(123, false, true, null)
        val resp = r.responses.firstOrNull { it.size >= 48 && (it[0].toInt() and 0x07) == 4 } ?: return UdpOutcome(123, false, false, null)
        val stratum = resp[1].toInt() and 0xFF
        val facts = HashMap<String, String>()
        facts["ntp.stratum"] = stratum.toString()
        // Mode 6 READVAR (control message) – reveals ntpd version if not restricted ("noquery")
        val ctl = ByteWriter(12).u8(0x16).u8(0x02).u16be(Random.nextInt(1, 65535)).u16be(0).u16be(0).u16be(0).u16be(0).toByteArray()
        var product: ProductId? = null
        runCatching { ctx.udp(ip, 123, ctl, timeoutMs = 1500, maxResponses = 4, retries = 0) }.getOrNull()?.responses?.forEach { p ->
            if (p.size > 12 && (p[0].toInt() and 0x07) == 6) {
                val text = String(p, 12, p.size - 12, Charsets.ISO_8859_1)
                facts["ntp.mode6"] = "yes"
                Regex("version=\"([^\"]+)\"").find(text)?.groupValues?.get(1)?.let { v -> facts["ntp.version"] = Text.sanitize(v, 120) ?: v; product = BannerAnalyzer.ntpVersion(v) }
                Regex("system=\"([^\"]+)\"").find(text)?.groupValues?.get(1)?.let { facts["ntp.system"] = Text.sanitize(it, 80) ?: it }
            }
        }
        return UdpOutcome(123, true, false, ProbeOutcome("ntp", product ?: ProductId("NTP-Server", null, null), "NTP Stratum $stratum", facts))
    }

    // ------------------------------------------------------------------------------------------------- SNMP v3
    private fun berLen(w: ByteWriter, len: Int) {
        when {
            len < 0x80 -> w.u8(len)
            len < 0x100 -> w.u8(0x81).u8(len)
            else -> w.u8(0x82).u16be(len)
        }
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray = ByteWriter(content.size + 4).u8(tag).also { berLen(it, content.size) }.bytes(content).toByteArray()
    private fun int(v: Long): ByteArray {
        var bytes = java.math.BigInteger.valueOf(v).toByteArray()
        if (bytes.isEmpty()) bytes = byteArrayOf(0)
        return tlv(0x02, bytes)
    }
    private fun oct(b: ByteArray) = tlv(0x04, b)
    private fun seq(vararg parts: ByteArray) = tlv(0x30, parts.fold(ByteArray(0)) { a, b -> a + b })

    fun snmpV3Discovery(msgId: Long): ByteArray {
        val header = seq(int(msgId), int(65507), oct(byteArrayOf(0x04)), int(3))
        val usm = oct(seq(oct(ByteArray(0)), int(0), int(0), oct(ByteArray(0)), oct(ByteArray(0)), oct(ByteArray(0))))
        val pdu = tlv(0xA0, int(msgId) + int(0) + int(0) + seq())
        val scoped = seq(oct(ByteArray(0)), oct(ByteArray(0)), pdu)
        return seq(int(3), header, usm, scoped)
    }

    private class Ber(val r: ByteReader) {
        fun next(): Pair<Int, ByteArray> {
            val tag = r.u8()
            var len = r.u8()
            if (len and 0x80 != 0) {
                val n = len and 0x7F
                if (n > 3) throw IllegalStateException("len")
                len = 0
                repeat(n) { len = (len shl 8) or r.u8() }
            }
            return tag to r.bytes(len)
        }
    }

    data class SnmpEngine(val engineId: String, val enterprise: Int?, val vendor: String?, val boots: Long?, val time: Long?)

    fun parseSnmpV3Report(data: ByteArray): SnmpEngine? = runCatching {
        val top = Ber(ByteReader(data)).next()
        if (top.first != 0x30) return null
        val b = Ber(ByteReader(top.second))
        val ver = b.next(); if (ver.first != 0x02) return null
        b.next() // header
        val secParams = b.next() // OCTET STRING with USM sequence
        val usmSeq = Ber(ByteReader(secParams.second)).next()
        val u = Ber(ByteReader(usmSeq.second))
        val engineId = u.next().second
        val boots = u.next().second.fold(0L) { a, x -> (a shl 8) or (x.toLong() and 0xFF) }
        val time = u.next().second.fold(0L) { a, x -> (a shl 8) or (x.toLong() and 0xFF) }
        if (engineId.isEmpty()) return null
        val enterprise = if (engineId.size >= 4 && engineId[0].toInt() and 0x80 != 0) {
            (((engineId[0].toInt() and 0x7F) shl 24) or ((engineId[1].toInt() and 0xFF) shl 16) or ((engineId[2].toInt() and 0xFF) shl 8) or (engineId[3].toInt() and 0xFF))
        } else if (engineId.size >= 4) {
            ((engineId[0].toInt() and 0xFF) shl 24) or ((engineId[1].toInt() and 0xFF) shl 16) or ((engineId[2].toInt() and 0xFF) shl 8) or (engineId[3].toInt() and 0xFF)
        } else null
        SnmpEngine(Hex.encode(engineId), enterprise, enterprise?.let { ENTERPRISES[it] }, boots, time)
    }.getOrNull()

    /** IANA Private Enterprise Numbers (subset). */
    val ENTERPRISES = mapOf(
        2 to "IBM", 9 to "Cisco", 11 to "HP", 43 to "3Com", 171 to "D-Link", 207 to "Allied Telesis", 311 to "Microsoft",
        674 to "Dell", 1916 to "Extreme Networks", 1991 to "Brocade/Foundry", 2011 to "Huawei", 2021 to "UC Davis (ucd-snmp)",
        2620 to "Check Point", 2636 to "Juniper", 3375 to "F5", 3955 to "Linksys", 4329 to "Siemens", 4413 to "Broadcom",
        4526 to "Netgear", 5624 to "Enterasys", 6574 to "Synology", 6876 to "VMware", 8072 to "Net-SNMP", 8741 to "SonicWall",
        11863 to "TP-Link", 12356 to "Fortinet", 14823 to "Aruba", 14988 to "MikroTik", 24681 to "QNAP", 25461 to "Palo Alto Networks",
        25506 to "H3C", 30065 to "Arista", 41112 to "Ubiquiti",
    )

    suspend fun snmp(ctx: ProbeContext, ip: String): UdpOutcome {
        val id = Random.nextLong(1, 0x7FFFFFFF)
        val r = runCatching { ctx.udp(ip, 161, snmpV3Discovery(id), timeoutMs = 1500) }.getOrNull() ?: return UdpOutcome(161, false, false, null)
        if (r.closed) return UdpOutcome(161, false, true, null)
        val resp = r.responses.firstOrNull() ?: return UdpOutcome(161, false, false, null)
        val engine = parseSnmpV3Report(resp)
        val facts = buildMap {
            put("snmp.v3", if (engine != null) "yes" else "unknown")
            engine?.let {
                put("snmp.engineId", it.engineId)
                it.enterprise?.let { e -> put("snmp.enterprise", e.toString()) }
                it.vendor?.let { v -> put("snmp.vendor", v) }
                it.boots?.let { b -> put("snmp.boots", b.toString()) }
                it.time?.let { t -> put("snmp.uptimeSeconds", t.toString()) }
            }
        }
        return UdpOutcome(161, true, false, ProbeOutcome("snmp", engine?.vendor?.let { ProductId("SNMP-Agent ($it)", null, null) } ?: ProductId("SNMP-Agent", null, null),
            engine?.let { "SNMPv3 EngineID ${it.engineId}" }, facts))
    }

    // ------------------------------------------------------------------------------------------------------- SIP
    suspend fun sip(ctx: ProbeContext, ip: String): UdpOutcome {
        val branch = "z9hG4bK" + Random.nextLong(100000, 999999999)
        val tag = Random.nextLong(100000, 999999999)
        val msg = "OPTIONS sip:nm@$ip SIP/2.0\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;branch=$branch;rport\r\nMax-Forwards: 70\r\n" +
            "To: <sip:nm@$ip>\r\nFrom: <sip:netsentinel@0.0.0.0>;tag=$tag\r\nCall-ID: $tag@netsentinel\r\nCSeq: 1 OPTIONS\r\n" +
            "Contact: <sip:netsentinel@0.0.0.0>\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n"
        val r = runCatching { ctx.udp(ip, 5060, msg.toByteArray(), timeoutMs = 1500) }.getOrNull() ?: return UdpOutcome(5060, false, false, null)
        if (r.closed) return UdpOutcome(5060, false, true, null)
        val resp = r.responses.firstOrNull()?.let { String(it, Charsets.ISO_8859_1) } ?: return UdpOutcome(5060, false, false, null)
        if (!resp.startsWith("SIP/2.0")) return UdpOutcome(5060, false, false, null)
        val ua = Regex("(?im)^(?:user-agent|server):\\s*(.+)$").find(resp)?.groupValues?.get(1)?.trim()
        return UdpOutcome(5060, true, false, ProbeOutcome("sip", ua?.let { BannerAnalyzer.sipAgent(it) }, Text.firstLine(resp), buildMap { ua?.let { put("sip.agent", it.take(100)) } }))
    }

    // ------------------------------------------------------------------------------------------------------ TFTP
    suspend fun tftp(ctx: ProbeContext, ip: String): UdpOutcome {
        // Read request for a random, non-existent file → servers answer with an ERROR packet; nothing is written.
        val name = "netsentinel-probe-${Random.nextLong(1_000_000, 9_999_999)}.txt"
        val req = ByteWriter().u16be(1).ascii(name).u8(0).ascii("octet").u8(0).toByteArray()
        val r = runCatching { ctx.udp(ip, 69, req, timeoutMs = 1500) }.getOrNull() ?: return UdpOutcome(69, false, false, null)
        if (r.closed) return UdpOutcome(69, false, true, null)
        val resp = r.responses.firstOrNull() ?: return UdpOutcome(69, false, false, null)
        if (resp.size < 4) return UdpOutcome(69, false, false, null)
        val op = ((resp[0].toInt() and 0xFF) shl 8) or (resp[1].toInt() and 0xFF)
        if (op != 5 && op != 3) return UdpOutcome(69, false, false, null)
        return UdpOutcome(69, true, false, ProbeOutcome("tftp", ProductId("TFTP-Server", null, null), "TFTP (antwortet auf Leseanfragen)", mapOf("tftp.open" to "yes")))
    }

    // ------------------------------------------------------------------------------------------------------ CoAP
    suspend fun coap(ctx: ProbeContext, ip: String): UdpOutcome {
        val mid = Random.nextInt(1, 65535)
        val req = ByteWriter().u8(0x40).u8(0x01).u16be(mid)
            .u8(0xBB).ascii(".well-known") // option 11 (Uri-Path), length 11
            .u8(0x04).ascii("core")        // delta 0, length 4
            .toByteArray()
        val r = runCatching { ctx.udp(ip, 5683, req, timeoutMs = 1500) }.getOrNull() ?: return UdpOutcome(5683, false, false, null)
        if (r.closed) return UdpOutcome(5683, false, true, null)
        val resp = r.responses.firstOrNull() ?: return UdpOutcome(5683, false, false, null)
        if (resp.size < 4 || (resp[0].toInt() ushr 6) != 1) return UdpOutcome(5683, false, false, null)
        val payloadStart = resp.indexOfFirst { it == 0xFF.toByte() }
        val payload = if (payloadStart in 4 until resp.size - 1) Text.printable(resp.copyOfRange(payloadStart + 1, resp.size), 300) else ""
        return UdpOutcome(5683, true, false, ProbeOutcome("coap", ProductId("CoAP-Endpunkt", null, null, deviceHint = "iot"), payload.ifEmpty { "CoAP" }, mapOf("coap.resources" to payload)))
    }

    // ------------------------------------------------------------------------------------------------ Memcached
    suspend fun memcachedUdp(ctx: ProbeContext, ip: String): UdpOutcome {
        val req = ByteWriter().u16be(Random.nextInt(1, 65535)).u16be(0).u16be(1).u16be(0).ascii("version\r\n").toByteArray()
        val r = runCatching { ctx.udp(ip, 11211, req, timeoutMs = 1200) }.getOrNull() ?: return UdpOutcome(11211, false, false, null)
        if (r.closed) return UdpOutcome(11211, false, true, null)
        val resp = r.responses.firstOrNull() ?: return UdpOutcome(11211, false, false, null)
        val text = if (resp.size > 8) String(resp, 8, resp.size - 8, Charsets.ISO_8859_1) else ""
        if (!text.startsWith("VERSION")) return UdpOutcome(11211, false, false, null)
        return UdpOutcome(11211, true, false, ProbeOutcome("memcached", ProductId("Memcached", text.removePrefix("VERSION ").trim(), "memcached"), text.trim(), mapOf("memcached.udp" to "yes")))
    }
}
