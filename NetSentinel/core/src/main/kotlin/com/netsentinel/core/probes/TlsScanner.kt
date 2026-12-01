package com.netsentinel.core.probes

import com.netsentinel.core.model.CertificateInfo
import com.netsentinel.core.model.TlsInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.readExactly
import com.netsentinel.core.net.writeBytes
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Hashing
import com.netsentinel.core.util.IpUtils
import java.io.ByteArrayInputStream
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Date
import javax.net.ssl.SSLSocket

/**
 * Library independent TLS configuration analysis. Hand-crafted ClientHello messages are sent and only the
 * ServerHello (+ Certificate for TLS ≤ 1.2) is evaluated; the handshake is never completed. This way protocol
 * versions and cipher classes can be tested even if the local TLS stack (Conscrypt) no longer supports them,
 * comparable to sslscan/testssl.sh. No exploit payloads are sent (e.g. no Heartbleed memory read).
 */
object TlsScanner {

    const val SSL3 = 0x0300
    const val TLS10 = 0x0301
    const val TLS11 = 0x0302
    const val TLS12 = 0x0303
    const val TLS13 = 0x0304

    fun versionName(v: Int): String = when (v) {
        0x0002 -> "SSLv2"; SSL3 -> "SSLv3"; TLS10 -> "TLSv1.0"; TLS11 -> "TLSv1.1"; TLS12 -> "TLSv1.2"; TLS13 -> "TLSv1.3"
        else -> "0x%04x".format(v)
    }

    // --- cipher suites ------------------------------------------------------------------------------------------
    val MODERN = intArrayOf(
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xC023, 0xC027, 0xC024, 0xC028,
        0xC009, 0xC013, 0xC00A, 0xC014, 0x0033, 0x0039, 0x0067, 0x006B, 0x009C, 0x009D, 0x003C, 0x003D,
        0x002F, 0x0035, 0x0041, 0x0084, 0x0045, 0x0088, 0x0096, 0x0032, 0x0038,
    )
    val TRIPLE_DES = intArrayOf(0xC012, 0xC008, 0x0016, 0x0013, 0x000A)
    val RC4 = intArrayOf(0xC011, 0xC007, 0x0005, 0x0004)
    val DES = intArrayOf(0x0009, 0x0015, 0x0012)
    val EXPORT = intArrayOf(0x0003, 0x0006, 0x0008, 0x0014, 0x0011, 0x0062, 0x0064)
    val NULL = intArrayOf(0x0001, 0x0002, 0x003B, 0xC010, 0xC006)
    val ANON = intArrayOf(0x0018, 0x001B, 0x0034, 0x003A, 0x00A6, 0xC018, 0xC019, 0xC016, 0xC017)
    val TLS13_SUITES = intArrayOf(0x1301, 0x1302, 0x1303)
    val ALL_LEGACY = MODERN + TRIPLE_DES + RC4 + DES + EXPORT

    private val NAMES = mapOf(
        0xC02B to "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F to "ECDHE-RSA-AES128-GCM-SHA256", 0xC02C to "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xC030 to "ECDHE-RSA-AES256-GCM-SHA384", 0xCCA9 to "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8 to "ECDHE-RSA-CHACHA20-POLY1305",
        0x009E to "DHE-RSA-AES128-GCM-SHA256", 0x009F to "DHE-RSA-AES256-GCM-SHA384", 0xC023 to "ECDHE-ECDSA-AES128-SHA256",
        0xC027 to "ECDHE-RSA-AES128-SHA256", 0xC024 to "ECDHE-ECDSA-AES256-SHA384", 0xC028 to "ECDHE-RSA-AES256-SHA384",
        0xC009 to "ECDHE-ECDSA-AES128-SHA", 0xC013 to "ECDHE-RSA-AES128-SHA", 0xC00A to "ECDHE-ECDSA-AES256-SHA", 0xC014 to "ECDHE-RSA-AES256-SHA",
        0x0033 to "DHE-RSA-AES128-SHA", 0x0039 to "DHE-RSA-AES256-SHA", 0x0067 to "DHE-RSA-AES128-SHA256", 0x006B to "DHE-RSA-AES256-SHA256",
        0x009C to "AES128-GCM-SHA256", 0x009D to "AES256-GCM-SHA384", 0x003C to "AES128-SHA256", 0x003D to "AES256-SHA256",
        0x002F to "AES128-SHA", 0x0035 to "AES256-SHA", 0x0041 to "CAMELLIA128-SHA", 0x0084 to "CAMELLIA256-SHA",
        0x0045 to "DHE-RSA-CAMELLIA128-SHA", 0x0088 to "DHE-RSA-CAMELLIA256-SHA", 0x0096 to "SEED-SHA", 0x0032 to "DHE-DSS-AES128-SHA",
        0x0038 to "DHE-DSS-AES256-SHA", 0xC012 to "ECDHE-RSA-DES-CBC3-SHA", 0xC008 to "ECDHE-ECDSA-DES-CBC3-SHA", 0x0016 to "EDH-RSA-DES-CBC3-SHA",
        0x0013 to "EDH-DSS-DES-CBC3-SHA", 0x000A to "DES-CBC3-SHA", 0xC011 to "ECDHE-RSA-RC4-SHA", 0xC007 to "ECDHE-ECDSA-RC4-SHA",
        0x0005 to "RC4-SHA", 0x0004 to "RC4-MD5", 0x0009 to "DES-CBC-SHA", 0x0015 to "EDH-RSA-DES-CBC-SHA", 0x0012 to "EDH-DSS-DES-CBC-SHA",
        0x0003 to "EXP-RC4-MD5", 0x0006 to "EXP-RC2-CBC-MD5", 0x0008 to "EXP-DES-CBC-SHA", 0x0014 to "EXP-EDH-RSA-DES-CBC-SHA",
        0x0011 to "EXP-EDH-DSS-DES-CBC-SHA", 0x0062 to "EXP1024-DES-CBC-SHA", 0x0064 to "EXP1024-RC4-SHA",
        0x0001 to "NULL-MD5", 0x0002 to "NULL-SHA", 0x003B to "NULL-SHA256", 0xC010 to "ECDHE-RSA-NULL-SHA", 0xC006 to "ECDHE-ECDSA-NULL-SHA",
        0x0018 to "ADH-RC4-MD5", 0x001B to "ADH-DES-CBC3-SHA", 0x0034 to "ADH-AES128-SHA", 0x003A to "ADH-AES256-SHA", 0x00A6 to "ADH-AES128-GCM-SHA256",
        0xC018 to "AECDH-AES128-SHA", 0xC019 to "AECDH-AES256-SHA", 0xC016 to "AECDH-RC4-SHA", 0xC017 to "AECDH-DES-CBC3-SHA",
        0x1301 to "TLS_AES_128_GCM_SHA256", 0x1302 to "TLS_AES_256_GCM_SHA384", 0x1303 to "TLS_CHACHA20_POLY1305_SHA256",
    )

    fun cipherName(id: Int): String = NAMES[id] ?: "0x%04X".format(id)

    // --- probe result -------------------------------------------------------------------------------------------
    data class HelloResult(
        val accepted: Boolean,
        val version: Int? = null,
        val cipher: Int? = null,
        val compression: Int? = null,
        val extensions: Set<Int> = emptySet(),
        val certificates: List<X509Certificate> = emptyList(),
        val alert: Int? = null,
        val helloRetry: Boolean = false,
        val error: String? = null,
    )

    private val HRR_RANDOM = com.netsentinel.core.util.Hex.decode("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
    private val rnd = SecureRandom()

    fun buildClientHello(
        version: Int,
        ciphers: IntArray,
        sni: String?,
        tls13: Boolean = false,
        offerCompression: Boolean = false,
        extensions: Boolean = true,
    ): ByteArray {
        val body = ByteWriter(512)
        body.u16be(if (tls13) TLS12 else version)
        body.bytes(ByteArray(32).also { rnd.nextBytes(it) })
        if (tls13) body.u8(32).bytes(ByteArray(32).also { rnd.nextBytes(it) }) else body.u8(0)
        val suites = if (tls13) TLS13_SUITES + MODERN.take(8).toIntArray() else ciphers + intArrayOf(0x00FF)
        body.u16be(suites.size * 2)
        suites.forEach { body.u16be(it) }
        if (offerCompression) body.u8(2).u8(1).u8(0) else body.u8(1).u8(0)
        if (extensions && version >= TLS10) {
            val ext = ByteWriter(256)
            if (sni != null && !IpUtils.isValidIp(sni)) {
                val name = sni.toByteArray(Charsets.US_ASCII)
                ext.u16be(0x0000).u16be(name.size + 5).u16be(name.size + 3).u8(0).u16be(name.size).bytes(name)
            }
            // supported_groups
            val groups = intArrayOf(0x001D, 0x0017, 0x0018, 0x0019, 0x0100)
            ext.u16be(0x000A).u16be(groups.size * 2 + 2).u16be(groups.size * 2); groups.forEach { ext.u16be(it) }
            // ec_point_formats
            ext.u16be(0x000B).u16be(2).u8(1).u8(0)
            if (version >= TLS12 || tls13) {
                val sigs = intArrayOf(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0203)
                ext.u16be(0x000D).u16be(sigs.size * 2 + 2).u16be(sigs.size * 2); sigs.forEach { ext.u16be(it) }
            }
            // heartbeat (peer_allowed_to_send) – only to detect whether the extension is negotiated
            ext.u16be(0x000F).u16be(1).u8(1)
            // renegotiation_info (empty)
            ext.u16be(0xFF01).u16be(1).u8(0)
            if (tls13) {
                ext.u16be(0x002B).u16be(3).u8(2).u16be(TLS13) // supported_versions
                ext.u16be(0x002D).u16be(2).u8(1).u8(1)       // psk_key_exchange_modes
                val key = ByteArray(32).also { rnd.nextBytes(it) }
                ext.u16be(0x0033).u16be(38).u16be(36).u16be(0x001D).u16be(32).bytes(key) // key_share x25519
            }
            val e = ext.toByteArray()
            body.u16be(e.size).bytes(e)
        }
        val b = body.toByteArray()
        val hs = ByteWriter(b.size + 4).u8(1).u24be(b.size).bytes(b).toByteArray()
        return ByteWriter(hs.size + 5).u8(0x16).u16be(if (version == SSL3) SSL3 else TLS10).u16be(hs.size).bytes(hs).toByteArray()
    }

    /** SSLv2 CLIENT-HELLO offering all SSLv2 cipher kinds. */
    fun buildSslv2Hello(): ByteArray {
        val specs = listOf(0x010080, 0x020080, 0x030080, 0x040080, 0x050080, 0x060040, 0x0700C0)
        val challenge = ByteArray(16).also { rnd.nextBytes(it) }
        val body = ByteWriter(64).u8(1).u16be(0x0002).u16be(specs.size * 3).u16be(0).u16be(challenge.size)
        specs.forEach { body.u24be(it) }
        body.bytes(challenge)
        val b = body.toByteArray()
        return ByteWriter(b.size + 2).u16be(0x8000 or b.size).bytes(b).toByteArray()
    }

    /** Reads TLS records until ServerHello (and Certificate for ≤1.2) were seen or an alert arrives. */
    fun readServerFlight(socket: Socket, maxBytes: Int = 128 * 1024): HelloResult {
        val handshake = java.io.ByteArrayOutputStream()
        var total = 0
        var hello: HelloResult? = null
        val certs = ArrayList<X509Certificate>()
        while (total < maxBytes) {
            val header = try { socket.readExactly(5) } catch (e: Exception) { break }
            val type = header[0].toInt() and 0xFF
            val len = ((header[3].toInt() and 0xFF) shl 8) or (header[4].toInt() and 0xFF)
            if (len > 18432 || type !in 20..24) {
                // Not TLS (e.g. plain HTTP error page) → not accepted
                return hello ?: HelloResult(false, error = "keine TLS-Antwort")
            }
            val payload = socket.readExactly(len)
            total += len + 5
            when (type) {
                21 -> {
                    val desc = if (payload.size >= 2) payload[1].toInt() and 0xFF else -1
                    return hello?.copy(certificates = certs) ?: HelloResult(false, alert = desc)
                }
                22 -> {
                    handshake.write(payload)
                    val data = handshake.toByteArray()
                    var pos = 0
                    var done = false
                    while (pos + 4 <= data.size) {
                        val htype = data[pos].toInt() and 0xFF
                        val hlen = ((data[pos + 1].toInt() and 0xFF) shl 16) or ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
                        if (pos + 4 + hlen > data.size) break
                        val msg = ByteReader(data, pos + 4, pos + 4 + hlen)
                        when (htype) {
                            2 -> hello = parseServerHello(msg)
                            11 -> runCatching { certs += parseCertificates(msg) }
                            14 -> done = true // ServerHelloDone
                        }
                        pos += 4 + hlen
                    }
                    // keep unconsumed remainder
                    handshake.reset(); handshake.write(data, pos, data.size - pos)
                    val h = hello
                    if (h != null && (h.version == TLS13 || h.helloRetry)) return h
                    if (done) return (h ?: HelloResult(false)).copy(certificates = certs)
                    if (h != null && certs.isNotEmpty()) return h.copy(certificates = certs)
                }
                else -> {
                    // ChangeCipherSpec/ApplicationData: handshake is encrypted from here on
                    return hello?.copy(certificates = certs) ?: HelloResult(false, error = "unerwarteter Record-Typ $type")
                }
            }
        }
        return hello?.copy(certificates = certs) ?: HelloResult(false, error = "keine Antwort")
    }

    private fun parseServerHello(r: ByteReader): HelloResult {
        var version = r.u16be()
        val random = r.bytes(32)
        val sidLen = r.u8()
        r.skip(sidLen)
        val cipher = r.u16be()
        val comp = r.u8()
        val exts = HashSet<Int>()
        if (r.remaining >= 2) {
            val extLen = r.u16be()
            val er = r.sub(minOf(extLen, r.remaining))
            while (er.remaining >= 4) {
                val t = er.u16be()
                val l = er.u16be()
                val d = er.sub(minOf(l, er.remaining))
                exts += t
                if (t == 0x002B && d.remaining >= 2) version = d.u16be()
            }
        }
        return HelloResult(true, version, cipher, comp, exts, helloRetry = random.contentEquals(HRR_RANDOM))
    }

    private fun parseCertificates(r: ByteReader): List<X509Certificate> {
        val total = r.u24be()
        val lr = r.sub(minOf(total, r.remaining))
        val cf = CertificateFactory.getInstance("X.509")
        val out = ArrayList<X509Certificate>()
        while (lr.remaining >= 3 && out.size < 10) {
            val l = lr.u24be()
            val der = lr.bytes(l)
            (cf.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate)?.let { out += it }
        }
        return out
    }

    suspend fun hello(ctx: ProbeContext, ip: String, port: Int, payload: ByteArray): HelloResult =
        runCatching {
            ctx.tcp(ip, port) { s ->
                s.writeBytes(payload)
                readServerFlight(s)
            }
        }.getOrElse { HelloResult(false, error = it.message) }

    suspend fun sslv2(ctx: ProbeContext, ip: String, port: Int): Boolean = runCatching {
        ctx.tcp(ip, port) { s ->
            s.writeBytes(buildSslv2Hello())
            val head = s.readExactly(3)
            val isTwoByte = head[0].toInt() and 0x80 != 0
            // SERVER-HELLO message type = 4
            isTwoByte && (head[2].toInt() and 0xFF) == 4
        }
    }.getOrDefault(false)

    /** Retrieves the certificate chain using the platform TLS stack (needed for TLS 1.3-only servers). */
    suspend fun platformCertificates(ctx: ProbeContext, ip: String, port: Int, sni: String?): Pair<List<X509Certificate>, String?> = runCatching {
        ctx.tcp(ip, port) { s ->
            val ssl: SSLSocket = ctx.startTls(s, sni, port)
            val chain = ssl.session.peerCertificates.filterIsInstance<X509Certificate>()
            val proto = ssl.session.protocol
            runCatching { ssl.close() }
            chain to proto
        }
    }.getOrDefault(emptyList<X509Certificate>() to null)

    fun certificateInfo(c: X509Certificate, now: Long = System.currentTimeMillis()): CertificateInfo {
        val keyBits = when (val k = c.publicKey) {
            is RSAPublicKey -> k.modulus.bitLength()
            is ECPublicKey -> k.params.order.bitLength()
            is DSAPublicKey -> k.params?.p?.bitLength() ?: 0
            else -> 0
        }
        val selfSigned = c.subjectX500Principal == c.issuerX500Principal && runCatching { c.verify(c.publicKey); true }.getOrDefault(false)
        val sans = runCatching { c.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() } }.getOrNull().orEmpty().take(20)
        return CertificateInfo(
            subject = c.subjectX500Principal.name.take(300),
            issuer = c.issuerX500Principal.name.take(300),
            serial = c.serialNumber?.toString(16),
            notBefore = c.notBefore.time,
            notAfter = c.notAfter.time,
            selfSigned = selfSigned,
            signatureAlgorithm = c.sigAlgName ?: "?",
            publicKeyAlgorithm = c.publicKey.algorithm ?: "?",
            publicKeyBits = keyBits,
            subjectAltNames = sans,
            sha256Fingerprint = Hashing.sha256Hex(c.encoded).chunked(2).joinToString(":").uppercase(),
        )
    }

    /** Full analysis of one TLS endpoint. [deep] adds legacy protocol and weak-cipher class probes. */
    suspend fun analyze(ctx: ProbeContext, ip: String, port: Int, sni: String? = null, deep: Boolean = true): TlsInfo? {
        val supported = ArrayList<String>()
        val rejected = ArrayList<String>()
        val t13 = hello(ctx, ip, port, buildClientHello(TLS12, MODERN, sni, tls13 = true))
        if (t13.accepted && (t13.version == TLS13 || t13.helloRetry)) supported += "TLSv1.3" else rejected += "TLSv1.3"
        val t12 = hello(ctx, ip, port, buildClientHello(TLS12, ALL_LEGACY, sni, offerCompression = true))
        val tls12ok = t12.accepted && t12.version == TLS12
        if (tls12ok) supported += "TLSv1.2" else rejected += "TLSv1.2"
        if (supported.isEmpty() && !t12.accepted && t12.alert == null && t13.alert == null && t12.error != null) {
            // Not a TLS service at all
            if (!deep) return null
        }
        var legacyBest: Int? = if (tls12ok) TLS12 else null
        var flight = if (tls12ok) t12 else null
        for ((v, name) in listOf(TLS11 to "TLSv1.1", TLS10 to "TLSv1.0")) {
            val r = hello(ctx, ip, port, buildClientHello(v, ALL_LEGACY, sni, offerCompression = true))
            if (r.accepted && r.version == v) {
                supported += name
                if (legacyBest == null) { legacyBest = v; flight = r }
            } else rejected += name
        }
        if (deep) {
            val s3 = hello(ctx, ip, port, buildClientHello(SSL3, ALL_LEGACY, null, extensions = false))
            if (s3.accepted && s3.version == SSL3) { supported += "SSLv3"; if (legacyBest == null) { legacyBest = SSL3; flight = s3 } } else rejected += "SSLv3"
            if (sslv2(ctx, ip, port)) supported += "SSLv2" else rejected += "SSLv2"
        }
        if (supported.isEmpty()) {
            return if (t12.alert != null || t13.alert != null) TlsInfo(rejectedProtocols = rejected, error = "Handshake abgelehnt (Alert ${t12.alert ?: t13.alert})") else null
        }
        val weak = ArrayList<String>()
        val probeVersion = legacyBest
        if (probeVersion != null) {
            val classes = buildList {
                add("RC4" to RC4); add("3DES" to TRIPLE_DES)
                if (deep) { add("DES" to DES); add("EXPORT" to EXPORT); add("NULL" to NULL); add("ANON" to ANON) }
            }
            for ((label, suites) in classes) {
                val r = hello(ctx, ip, port, buildClientHello(probeVersion, suites, sni, extensions = probeVersion != SSL3))
                if (r.accepted && r.cipher != null && r.cipher in suites) weak += label
            }
        }
        var certs = flight?.certificates.orEmpty().ifEmpty { t12.certificates }
        var negotiated = (flight ?: t13).cipher
        if (certs.isEmpty()) {
            val (c, _) = platformCertificates(ctx, ip, port, sni)
            certs = c
        }
        if (supported.firstOrNull() == "TLSv1.3" && t13.cipher != null) negotiated = t13.cipher
        val f = flight
        return TlsInfo(
            supportedProtocols = supported.sortedByDescending { order(it) },
            rejectedProtocols = rejected,
            negotiatedCipher = negotiated?.let { cipherName(it) },
            weakCipherClasses = weak,
            compressionEnabled = f?.compression?.let { it != 0 },
            secureRenegotiation = f?.let { 0xFF01 in it.extensions },
            heartbeatExtension = f?.let { 0x000F in it.extensions },
            certificate = certs.firstOrNull()?.let { certificateInfo(it) },
            chainLength = certs.size,
        )
    }

    private fun order(p: String) = when (p) { "TLSv1.3" -> 6; "TLSv1.2" -> 5; "TLSv1.1" -> 4; "TLSv1.0" -> 3; "SSLv3" -> 2; "SSLv2" -> 1; else -> 0 }

    fun isExpired(c: CertificateInfo, now: Long = System.currentTimeMillis()) = c.notAfter < now
    fun expiresWithinDays(c: CertificateInfo, days: Int, now: Long = System.currentTimeMillis()) = c.notAfter in now..(now + days * 86_400_000L)
    fun notYetValid(c: CertificateInfo, now: Long = System.currentTimeMillis()) = c.notBefore > now
    fun formatDate(ms: Long): String = java.text.SimpleDateFormat("dd.MM.yyyy", java.util.Locale.GERMANY).format(Date(ms))
}
