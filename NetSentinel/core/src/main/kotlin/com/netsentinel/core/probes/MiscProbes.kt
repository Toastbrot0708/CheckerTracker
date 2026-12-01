package com.netsentinel.core.probes

import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.asciiString
import com.netsentinel.core.net.readBanner
import com.netsentinel.core.net.readExactly
import com.netsentinel.core.net.readUntil
import com.netsentinel.core.net.writeAscii
import com.netsentinel.core.net.writeBytes
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Text
import java.net.Socket

/** Result of a protocol specific probe. Facts use stable keys evaluated by the rules engine. */
data class ProbeOutcome(
    val service: String,
    val product: ProductId? = null,
    val banner: String? = null,
    val facts: Map<String, String> = emptyMap(),
    val confidence: Int = 85,
    val tunnel: String? = null,
    val extraProducts: List<ProductId> = emptyList(),
)

/**
 * Safe, unauthenticated protocol probes. Every probe only performs the protocol greeting and capability
 * queries that any client performs before logging in, then closes the connection with QUIT/LOGOUT where
 * the protocol provides it. No credentials (not even default/anonymous ones) are ever sent.
 */
object MiscProbes {

    private fun lines(b: ByteArray) = b.asciiString().replace("\r", "")

    private fun readReply(s: Socket, timeout: Int, multilineCode: String? = null): String {
        val data = s.readUntil(16384, timeout) { d ->
            val t = d.asciiString()
            if (multilineCode != null) Regex("(?m)^$multilineCode [^\\n]*\\n").containsMatchIn(t.replace("\r", "")) else t.endsWith("\n")
        }
        return lines(data)
    }

    // ------------------------------------------------------------------------------------------------------- FTP
    fun ftp(s: Socket, timeout: Int): ProbeOutcome? {
        val banner = readReply(s, timeout, "220")
        if (!banner.startsWith("220")) return null
        s.writeAscii("FEAT\r\n")
        val feat = readReply(s, timeout, "211")
        val authTls = Regex("(?im)^\\s*AUTH\\s+.*(TLS|SSL)").containsMatchIn(feat)
        runCatching { s.writeAscii("QUIT\r\n") }
        return ProbeOutcome(
            "ftp", BannerAnalyzer.ftp(banner), Text.sanitize(banner.trim(), 300),
            mapOf("ftp.authTls" to if (authTls) "yes" else "no", "ftp.feat" to (Text.sanitize(feat.trim(), 300) ?: "")),
        )
    }

    // ---------------------------------------------------------------------------------------------------- Telnet
    fun telnet(s: Socket, timeout: Int): ProbeOutcome? {
        val input = s.getInputStream()
        val text = StringBuilder()
        val deadline = System.currentTimeMillis() + timeout
        var sawIac = false
        val buf = ByteArray(1024)
        while (System.currentTimeMillis() < deadline && text.length < 600) {
            s.soTimeout = (deadline - System.currentTimeMillis()).toInt().coerceIn(1, 800)
            val n = try { input.read(buf) } catch (e: java.net.SocketTimeoutException) { break }
            if (n <= 0) break
            var i = 0
            val reply = ByteWriter()
            while (i < n) {
                val b = buf[i].toInt() and 0xFF
                if (b == 255 && i + 2 < n) { // IAC
                    sawIac = true
                    val cmd = buf[i + 1].toInt() and 0xFF
                    val opt = buf[i + 2].toInt() and 0xFF
                    when (cmd) {
                        253 -> reply.u8(255).u8(252).u8(opt) // DO → WONT
                        251 -> reply.u8(255).u8(254).u8(opt) // WILL → DONT
                    }
                    i += if (cmd in 251..254) 3 else 2
                    continue
                }
                if (b == 255) { i++; continue }
                text.append(b.toChar())
                i++
            }
            val r = reply.toByteArray()
            if (r.isNotEmpty()) runCatching { s.writeBytes(r) }
            if (Regex("(login|user ?name|password|benutzer)[^\\n]{0,10}:\\s*$", RegexOption.IGNORE_CASE).containsMatchIn(text)) break
        }
        if (!sawIac && text.isBlank()) return null
        val clean = Text.sanitize(text.toString(), 300)
        val device = when {
            clean == null -> null
            clean.contains("BusyBox", true) -> "BusyBox (Embedded Linux)"
            clean.contains("MikroTik", true) -> "MikroTik RouterOS"
            clean.contains("Cisco", true) || clean.contains("User Access Verification") -> "Cisco IOS"
            else -> null
        }
        return ProbeOutcome("telnet", device?.let { ProductId(it, null, null, deviceHint = "embedded") }, clean, mapOf("telnet.iac" to sawIac.toString()))
    }

    // ------------------------------------------------------------------------------------------------------ SMTP
    fun smtp(s: Socket, timeout: Int): ProbeOutcome? {
        val banner = readReply(s, timeout, "220")
        if (!banner.startsWith("220")) return null
        s.writeAscii("EHLO netsentinel.local\r\n")
        val ehlo = readReply(s, timeout, "250")
        runCatching { s.writeAscii("QUIT\r\n") }
        val starttls = Regex("(?im)^250[- ]STARTTLS").containsMatchIn(ehlo)
        val authLine = Regex("(?im)^250[- ]AUTH[ =](.*)$").find(ehlo)?.groupValues?.get(1)?.trim()
        return ProbeOutcome(
            "smtp", BannerAnalyzer.smtp(banner), Text.sanitize(banner.trim(), 300),
            buildMap {
                put("smtp.starttls", if (starttls) "yes" else "no")
                authLine?.let { put("smtp.auth", it.take(100)) }
            },
        )
    }

    // ------------------------------------------------------------------------------------------------ POP3/IMAP
    fun pop3(s: Socket, timeout: Int): ProbeOutcome? {
        val banner = readReply(s, timeout)
        if (!banner.startsWith("+OK")) return null
        s.writeAscii("CAPA\r\n")
        val capa = lines(s.readUntil(8192, timeout) { it.asciiString().contains("\r\n.\r\n") || it.asciiString().startsWith("-ERR") })
        runCatching { s.writeAscii("QUIT\r\n") }
        return ProbeOutcome("pop3", BannerAnalyzer.mailbox(banner), Text.sanitize(banner.trim(), 200),
            mapOf("pop3.stls" to if (Regex("(?im)^STLS").containsMatchIn(capa)) "yes" else "no"))
    }

    fun imap(s: Socket, timeout: Int): ProbeOutcome? {
        val banner = readReply(s, timeout)
        if (!banner.startsWith("* OK") && !banner.startsWith("* PREAUTH")) return null
        s.writeAscii("a1 CAPABILITY\r\n")
        val cap = lines(s.readUntil(8192, timeout) { Regex("(?m)^a1 ").containsMatchIn(it.asciiString()) })
        runCatching { s.writeAscii("a2 LOGOUT\r\n") }
        val all = banner + cap
        return ProbeOutcome("imap", BannerAnalyzer.mailbox(banner), Text.sanitize(banner.trim(), 200), mapOf(
            "imap.starttls" to if (all.contains("STARTTLS", true)) "yes" else "no",
            "imap.logindisabled" to if (all.contains("LOGINDISABLED", true)) "yes" else "no",
        ))
    }

    // ----------------------------------------------------------------------------------------------------- MySQL
    fun mysql(s: Socket, timeout: Int): ProbeOutcome? {
        val data = s.readBanner(4096, timeout)
        if (data.size < 6) return null
        val len = (data[0].toInt() and 0xFF) or ((data[1].toInt() and 0xFF) shl 8) or ((data[2].toInt() and 0xFF) shl 16)
        if (len <= 0 || len > 4096) return null
        val first = data[4].toInt() and 0xFF
        if (first == 0xFF) {
            val msg = Text.printable(data.copyOfRange(7, data.size), 200)
            return ProbeOutcome("mysql", null, msg, mapOf("mysql.error" to msg), confidence = 70)
        }
        if (first != 0x0A) return null
        val nul = (5 until data.size).firstOrNull { data[it] == 0.toByte() } ?: return null
        val version = String(data, 5, nul - 5, Charsets.ISO_8859_1)
        if (version.isEmpty() || !version[0].isDigit()) return null
        return ProbeOutcome("mysql", BannerAnalyzer.mysql(version), Text.sanitize(version, 100), mapOf("mysql.version" to version))
    }

    // ----------------------------------------------------------------------------------------------------- MSSQL
    fun mssql(s: Socket, timeout: Int): ProbeOutcome? {
        val opts = ByteWriter()
        // option tokens: VERSION, ENCRYPTION, INSTOPT, THREADID, MARS, terminator
        val dataOffset = 5 * 5 + 1
        val version = byteArrayOf(0, 0, 0, 0, 0, 0)
        val encryption = byteArrayOf(0)
        val instopt = byteArrayOf(0)
        val thread = byteArrayOf(0, 0, 0, 0)
        val mars = byteArrayOf(0)
        var off = dataOffset
        for ((tok, d) in listOf(0 to version, 1 to encryption, 2 to instopt, 3 to thread, 4 to mars)) {
            opts.u8(tok).u16be(off).u16be(d.size); off += d.size
        }
        opts.u8(0xFF).bytes(version).bytes(encryption).bytes(instopt).bytes(thread).bytes(mars)
        val payload = opts.toByteArray()
        val pkt = ByteWriter().u8(0x12).u8(0x01).u16be(payload.size + 8).u16be(0).u8(0).u8(0).bytes(payload).toByteArray()
        s.writeBytes(pkt)
        val head = s.readExactly(8)
        if (head[0].toInt() != 0x04) return null
        val total = ((head[2].toInt() and 0xFF) shl 8) or (head[3].toInt() and 0xFF)
        if (total < 8 || total > 4096) return null
        val body = s.readExactly(total - 8)
        val r = ByteReader(body)
        var verStr: String? = null
        var enc: Int? = null
        while (r.remaining > 0) {
            val token = r.u8()
            if (token == 0xFF) break
            val o = r.u16be(); val l = r.u16be()
            if (o + l > body.size) break
            when (token) {
                0 -> if (l >= 4) {
                    val major = body[o].toInt() and 0xFF
                    val minor = body[o + 1].toInt() and 0xFF
                    val build = ((body[o + 2].toInt() and 0xFF) shl 8) or (body[o + 3].toInt() and 0xFF)
                    verStr = "$major.$minor.$build"
                }
                1 -> if (l >= 1) enc = body[o].toInt() and 0xFF
            }
        }
        val name = verStr?.let { mssqlName(it) }
        return ProbeOutcome("mssql", ProductId("Microsoft SQL Server${name?.let { " $it" } ?: ""}", verStr, null, osHint = "Windows"), verStr?.let { "SQL Server $it" },
            buildMap {
                verStr?.let { put("mssql.version", it) }
                enc?.let { put("mssql.encryption", when (it) { 0 -> "off"; 1 -> "on"; 2 -> "notsup"; 3 -> "required"; else -> "$it" }) }
            })
    }

    fun mssqlName(v: String): String? = when (v.substringBefore('.').toIntOrNull()) {
        8 -> "2000"; 9 -> "2005"; 10 -> if (v.startsWith("10.5")) "2008 R2" else "2008"; 11 -> "2012"; 12 -> "2014"
        13 -> "2016"; 14 -> "2017"; 15 -> "2019"; 16 -> "2022"; 17 -> "2025"; else -> null
    }

    // ------------------------------------------------------------------------------------------------ PostgreSQL
    fun postgres(s: Socket, timeout: Int): ProbeOutcome? {
        s.writeBytes(ByteWriter().u32be(8).u32be(80877103).toByteArray())
        val r = s.readUntil(1, timeout)
        if (r.size != 1) return null
        val c = r[0].toInt().toChar()
        if (c != 'S' && c != 'N') return null
        return ProbeOutcome("postgresql", ProductId("PostgreSQL", null, null), null, mapOf("pg.ssl" to if (c == 'S') "yes" else "no"), confidence = 75)
    }

    // ----------------------------------------------------------------------------------------------------- Redis
    fun redis(s: Socket, timeout: Int): ProbeOutcome? {
        s.writeAscii("INFO server\r\n")
        val resp = lines(s.readUntil(16384, timeout) { d ->
            val t = d.asciiString()
            t.startsWith("-") && t.endsWith("\r\n") || (t.startsWith("$") && t.contains("\r\n") && run {
                val n = t.substringAfter("$").substringBefore("\r\n").toIntOrNull() ?: return@run false
                d.size >= t.indexOf("\r\n") + 2 + n + 2
            })
        })
        runCatching { s.writeAscii("QUIT\r\n") }
        return when {
            resp.contains("redis_version:") -> {
                val v = Regex("redis_version:([0-9.]+)").find(resp)?.groupValues?.get(1)
                val os = Regex("os:([^\\n]+)").find(resp)?.groupValues?.get(1)?.trim()
                ProbeOutcome("redis", ProductId("Redis", v, "redis", osHint = os), "Redis $v (ohne Authentifizierung)",
                    mapOf("redis.noauth" to "yes") + (os?.let { mapOf("redis.os" to it) } ?: emptyMap()), confidence = 99)
            }
            resp.startsWith("-NOAUTH") || resp.contains("Authentication required", true) ->
                ProbeOutcome("redis", ProductId("Redis", null, "redis"), Text.sanitize(resp.trim(), 120), mapOf("redis.auth" to "required"), confidence = 95)
            resp.startsWith("-DENIED") ->
                ProbeOutcome("redis", ProductId("Redis", null, "redis"), Text.sanitize(resp.trim(), 200), mapOf("redis.protected" to "yes"), confidence = 95)
            else -> null
        }
    }

    /** RESP PING – identifies Redis-compatible services on non-standard ports (read-only, no authentication). */
    fun respPing(s: Socket, timeout: Int): Boolean {
        s.writeAscii("*1\r\n\$4\r\nPING\r\n")
        val r = lines(s.readUntil(256, timeout) { it.asciiString().contains("\r\n") }).trim()
        return r.startsWith("+PONG") || r.startsWith("-NOAUTH") || r.startsWith("-DENIED") || r.startsWith("-WRONGPASS")
    }

    // ------------------------------------------------------------------------------------------------- Memcached
    fun memcached(s: Socket, timeout: Int): ProbeOutcome? {
        s.writeAscii("version\r\n")
        val resp = lines(s.readUntil(256, timeout) { it.asciiString().endsWith("\r\n") }).trim()
        if (!resp.startsWith("VERSION ")) return null
        val v = resp.removePrefix("VERSION ").trim()
        runCatching { s.writeAscii("quit\r\n") }
        return ProbeOutcome("memcached", ProductId("Memcached", v, "memcached"), resp, mapOf("memcached.open" to "yes"), confidence = 99)
    }

    // --------------------------------------------------------------------------------------------------- MongoDB
    private fun bson(vararg fields: Pair<String, Any>): ByteArray {
        val e = ByteWriter()
        for ((k, v) in fields) {
            when (v) {
                is Int -> e.u8(0x10).ascii(k).u8(0).u32le(v.toLong())
                is String -> { val b = v.toByteArray(); e.u8(0x02).ascii(k).u8(0).u32le((b.size + 1).toLong()).bytes(b).u8(0) }
            }
        }
        val body = e.toByteArray()
        return ByteWriter().u32le((body.size + 5).toLong()).bytes(body).u8(0).toByteArray()
    }

    /** Extracts top-level string fields from a BSON document. */
    fun bsonStrings(doc: ByteArray): Map<String, String> {
        val out = HashMap<String, String>()
        runCatching {
            val r = ByteReader(doc)
            val total = r.u32le().toInt()
            val end = minOf(total, doc.size) - 1
            while (r.pos < end) {
                val type = r.u8()
                if (type == 0) break
                val keyStart = r.pos
                while (doc[r.pos] != 0.toByte()) r.pos++
                val key = String(doc, keyStart, r.pos - keyStart, Charsets.UTF_8)
                r.pos++
                when (type) {
                    0x01, 0x09, 0x11, 0x12 -> r.skip(8)
                    0x02, 0x0D, 0x0E -> { val l = r.u32le().toInt(); val v = r.bytes(l); if (type == 0x02) out[key] = String(v, 0, maxOf(0, l - 1), Charsets.UTF_8) }
                    0x03, 0x04 -> { val l = r.u32le().toInt(); r.skip(l - 4) }
                    0x05 -> { val l = r.u32le().toInt(); r.skip(1 + l) }
                    0x07 -> r.skip(12)
                    0x08 -> r.skip(1)
                    0x0A, 0x06, 0x7F, 0xFF -> {}
                    0x10 -> { out[key] = r.u32le().toInt().toString() }
                    0x13 -> r.skip(16)
                    else -> return@runCatching
                }
            }
        }
        return out
    }

    fun mongo(s: Socket, timeout: Int): ProbeOutcome? {
        val doc = bson("buildInfo" to 1, "\$db" to "admin")
        val msg = ByteWriter().u32le((16 + 4 + 1 + doc.size).toLong()).u32le(0x4E53L).u32le(0).u32le(2013).u32le(0).u8(0).bytes(doc).toByteArray()
        s.writeBytes(msg)
        val head = s.readExactly(16)
        val len = ByteReader(head).u32le().toInt()
        if (len < 21 || len > 1_000_000) return null
        val rest = s.readExactly(len - 16)
        val opCode = ByteReader(head, 12).u32le()
        if (opCode != 2013L) return null
        val fields = bsonStrings(rest.copyOfRange(5, rest.size))
        val v = fields["version"]
        return ProbeOutcome("mongodb", ProductId("MongoDB", v, "mongodb"), v?.let { "MongoDB $it" },
            mapOf("mongo.reachable" to "yes") + (v?.let { mapOf("mongo.version" to it) } ?: emptyMap()),
            confidence = if (v != null) 95 else 70)
    }

    // ------------------------------------------------------------------------------------------------------- VNC
    fun vnc(s: Socket, timeout: Int): ProbeOutcome? {
        val hello = s.readUntil(12, timeout)
        val text = hello.asciiString()
        if (!text.startsWith("RFB ")) return null
        val version = text.trim()
        val minor = text.substring(8, 11).toIntOrNull() ?: 3
        val types = mutableListOf<Int>()
        runCatching {
            s.writeAscii(if (minor >= 8) "RFB 003.008\n" else if (minor == 7) "RFB 003.007\n" else "RFB 003.003\n")
            if (minor >= 7) {
                val n = s.readExactly(1)[0].toInt() and 0xFF
                if (n > 0) s.readExactly(n).forEach { types += it.toInt() and 0xFF }
            } else {
                types += ByteReader(s.readExactly(4)).u32be().toInt()
            }
        }
        val names = types.map { vncSecName(it) }
        return ProbeOutcome("vnc", ProductId("VNC ($version)", null, null), version, mapOf(
            "vnc.version" to version,
            "vnc.securityTypes" to names.joinToString(),
            "vnc.noauth" to if (1 in types) "yes" else "no",
        ), confidence = 95)
    }

    private fun vncSecName(t: Int) = when (t) {
        0 -> "Invalid"; 1 -> "None"; 2 -> "VNC Authentication"; 5 -> "RA2"; 6 -> "RA2ne"; 16 -> "Tight"; 17 -> "Ultra"
        18 -> "TLS"; 19 -> "VeNCrypt"; 20 -> "SASL"; 30 -> "Apple ARD"; 113 -> "MSLogon II"; else -> "Typ $t"
    }

    // ------------------------------------------------------------------------------------------------------ RTSP
    fun rtsp(s: Socket, ip: String, port: Int, timeout: Int): ProbeOutcome? {
        s.writeAscii("OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetSentinel/1.0\r\n\r\n")
        val resp = lines(s.readUntil(4096, timeout) { it.asciiString().contains("\r\n\r\n") })
        if (!resp.startsWith("RTSP/1.")) return null
        val server = Regex("(?im)^server:\\s*(.+)$").find(resp)?.groupValues?.get(1)?.trim()
        val public = Regex("(?im)^public:\\s*(.+)$").find(resp)?.groupValues?.get(1)?.trim()
        val device = when {
            server == null -> null
            server.contains("Hikvision", true) || server.contains("HikVision", true) -> "camera"
            server.contains("Dahua", true) -> "camera"
            else -> "camera"
        }
        return ProbeOutcome("rtsp", server?.let { ProductId(Text.sanitize(it, 60)!!, null, null, deviceHint = device) }, Text.firstLine(resp),
            buildMap { server?.let { put("rtsp.server", it.take(100)) }; public?.let { put("rtsp.methods", it.take(150)) } })
    }

    // ------------------------------------------------------------------------------------------------------- ADB
    fun adb(s: Socket, timeout: Int): ProbeOutcome? {
        val payload = "host::\u0000".toByteArray()
        val cmd = 0x4e584e43L // "CNXN"
        val msg = ByteWriter().u32le(cmd).u32le(0x01000001L).u32le(256 * 1024L).u32le(payload.size.toLong())
            .u32le(payload.sumOf { it.toInt() and 0xFF }.toLong()).u32le(cmd xor 0xFFFFFFFFL).bytes(payload).toByteArray()
        s.writeBytes(msg)
        val head = s.readExactly(24)
        val r = ByteReader(head)
        val command = r.u32le()
        r.skip(8)
        val dataLen = r.u32le().toInt()
        val body = if (dataLen in 1..4096) runCatching { s.readExactly(dataLen) }.getOrDefault(ByteArray(0)) else ByteArray(0)
        return when (command) {
            0x48545541L -> ProbeOutcome("adb", ProductId("Android Debug Bridge", null, null, deviceHint = "android"), "ADB (Authentifizierung per RSA-Schlüssel erforderlich)", mapOf("adb.state" to "auth"), confidence = 99)
            0x4e584e43L -> {
                val banner = Text.printable(body, 300)
                val model = Regex("ro\\.product\\.model=([^;]+)").find(banner)?.groupValues?.get(1)
                ProbeOutcome("adb", ProductId("Android Debug Bridge", null, null, deviceHint = "android", extra = model), banner, mapOf("adb.state" to "open", "adb.banner" to banner), confidence = 99)
            }
            else -> null
        }
    }

    // -------------------------------------------------------------------------------------------- ActiveMQ OpenWire
    fun activemq(s: Socket, timeout: Int): ProbeOutcome? {
        val data = s.readBanner(4096, timeout)
        val text = data.asciiString()
        if (!text.contains("ActiveMQ")) return null
        val printable = text.map { if (it.code in 32..126) it else ' ' }.joinToString("").replace(Regex("\\s+"), " ")
        val v = Regex("ProviderVersion\\s+.?\\s*(\\d+\\.\\d+\\.\\d+)").find(printable)?.groupValues?.get(1)
            ?: Regex("(\\d+\\.\\d+\\.\\d+)").find(printable.substringAfter("ProviderVersion", ""))?.groupValues?.get(1)
        return ProbeOutcome("activemq", ProductId("Apache ActiveMQ", v, "activemq"), "ActiveMQ OpenWire${v?.let { " $it" } ?: ""}", confidence = 95)
    }

    /** Generic first-bytes analysis for unknown ports. */
    fun identifyBanner(banner: String): ProbeOutcome? {
        // Telnet servers start with IAC option negotiation (0xFF followed by WILL/WONT/DO/DONT)
        if (banner.length >= 2 && banner[0].code == 255 && banner[1].code in 251..254) return ProbeOutcome("telnet", null, Text.sanitize(banner, 120), mapOf("telnet.iac" to "true"))
        val b = banner.trim()
        return when {
            b.startsWith("SSH-") -> ProbeOutcome("ssh", BannerAnalyzer.ssh(b.lineSequence().first()), Text.sanitize(b.lineSequence().first(), 200))
            b.startsWith("220") && (b.contains("FTP", true) || b.contains("FileZilla", true)) -> ProbeOutcome("ftp", BannerAnalyzer.ftp(b), Text.sanitize(b, 200))
            b.startsWith("220") && (b.contains("SMTP", true) || b.contains("ESMTP", true)) -> ProbeOutcome("smtp", BannerAnalyzer.smtp(b), Text.sanitize(b, 200))
            b.startsWith("+OK") -> ProbeOutcome("pop3", BannerAnalyzer.mailbox(b), Text.sanitize(b, 200))
            b.startsWith("* OK") -> ProbeOutcome("imap", BannerAnalyzer.mailbox(b), Text.sanitize(b, 200))
            b.startsWith("RFB ") -> ProbeOutcome("vnc", null, Text.sanitize(b, 40))
            b.contains("ActiveMQ") -> ProbeOutcome("activemq", ProductId("Apache ActiveMQ", null, "activemq"), "ActiveMQ")
            b.startsWith("HTTP/") -> ProbeOutcome("http", null, Text.firstLine(b))
            else -> null
        }
    }
}
