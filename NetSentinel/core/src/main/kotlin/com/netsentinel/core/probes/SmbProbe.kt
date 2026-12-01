package com.netsentinel.core.probes

import com.netsentinel.core.cve.Eol
import com.netsentinel.core.model.SmbInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.indexOfSeq
import com.netsentinel.core.net.readExactly
import com.netsentinel.core.net.writeBytes
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.ByteWriter
import com.netsentinel.core.util.Hex
import com.netsentinel.core.util.Text
import java.net.Socket
import java.security.SecureRandom

/**
 * Non-authenticating SMB analysis:
 *  1. SMB1 negotiate offering only "NT LM 0.12" → is SMBv1 enabled?
 *  2. SMB2/3 negotiate incl. SMB 3.1.1 contexts → highest dialect, signing policy, compression (SMBGhost precondition)
 *  3. SESSION_SETUP with an NTLMSSP NEGOTIATE token (no credentials) → the CHALLENGE reveals host/domain
 *     names and the Windows build number (same technique as nmap's smb-os-discovery / ntlm-info).
 * No login is performed, no share is accessed.
 */
object SmbProbe {

    private val rnd = SecureRandom()
    private val NTLMSSP = "NTLMSSP\u0000".toByteArray(Charsets.US_ASCII)

    fun dialectName(d: Int): String = when (d) {
        0x0202 -> "SMB 2.0.2"; 0x0210 -> "SMB 2.1"; 0x0300 -> "SMB 3.0"; 0x0302 -> "SMB 3.0.2"; 0x0311 -> "SMB 3.1.1"
        0x02FF -> "SMB 2.???"; else -> "0x%04x".format(d)
    }

    private fun netbios(payload: ByteArray): ByteArray =
        ByteWriter(payload.size + 4).u8(0).u24be(payload.size).bytes(payload).toByteArray()

    private fun readNetbios(s: Socket): ByteArray {
        val h = s.readExactly(4)
        val len = ((h[1].toInt() and 0xFF) shl 16) or ((h[2].toInt() and 0xFF) shl 8) or (h[3].toInt() and 0xFF)
        if (len <= 0 || len > 1_000_000) throw IllegalStateException("bad netbios length")
        return s.readExactly(len)
    }

    // ----------------------------------------------------------------------------------------------------- SMB1
    fun smb1Negotiate(): ByteArray {
        val w = ByteWriter(64)
        w.u8(0xFF).ascii("SMB").u8(0x72)            // protocol + NEGOTIATE
        w.u32le(0)                                   // status
        w.u8(0x18)                                   // flags
        w.u16le(0xC001)                              // flags2: unicode, NT status, long names
        w.u16le(0).zeros(8).u16le(0)                 // PIDHigh, SecurityFeatures, Reserved
        w.u16le(0).u16le(0xFEFF).u16le(0).u16le(0)   // TID, PIDLow, UID, MID
        val dialects = ByteWriter().u8(0x02).ascii("NT LM 0.12").u8(0).toByteArray()
        w.u8(0).u16le(dialects.size).bytes(dialects)
        return netbios(w.toByteArray())
    }

    /** Returns true if the server accepted an SMB1 dialect. */
    fun smb1Supported(s: Socket): Boolean {
        s.writeBytes(smb1Negotiate())
        val resp = readNetbios(s)
        if (resp.size < 37 || resp[0] != 0xFF.toByte() || resp[1] != 'S'.code.toByte()) return false
        val status = ByteReader(resp, 5).u32le()
        if (status != 0L) return false
        val wordCount = resp[32].toInt() and 0xFF
        if (wordCount < 1) return false
        val dialectIndex = ByteReader(resp, 33).u16le()
        return dialectIndex != 0xFFFF
    }

    // ----------------------------------------------------------------------------------------------------- SMB2
    private fun smb2Header(command: Int, messageId: Long, sessionId: Long = 0): ByteArray =
        ByteWriter(64).u8(0xFE).ascii("SMB").u16le(64).u16le(1).u32le(0).u16le(command).u16le(31)
            .u32le(0).u32le(0).u64le(messageId).u32le(0xFEFF).u32le(0).u64le(sessionId).zeros(16).toByteArray()

    fun smb2Negotiate(): ByteArray {
        val dialects = intArrayOf(0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
        val header = smb2Header(0x0000, 0)
        val bodyFixed = 36
        val dialectBytes = dialects.size * 2
        var ctxOffset = 64 + bodyFixed + dialectBytes
        val pad = (8 - ctxOffset % 8) % 8
        ctxOffset += pad
        val contexts = ByteWriter(128)
        // PREAUTH_INTEGRITY_CAPABILITIES
        val salt = ByteArray(32).also { rnd.nextBytes(it) }
        val preauth = ByteWriter().u16le(1).u16le(32).u16le(0x0001).bytes(salt).toByteArray()
        contexts.u16le(0x0001).u16le(preauth.size).u32le(0).bytes(preauth)
        contexts.zeros((8 - contexts.size % 8) % 8)
        // ENCRYPTION_CAPABILITIES
        val enc = ByteWriter().u16le(2).u16le(0x0002).u16le(0x0001).toByteArray()
        contexts.u16le(0x0002).u16le(enc.size).u32le(0).bytes(enc)
        contexts.zeros((8 - contexts.size % 8) % 8)
        // COMPRESSION_CAPABILITIES
        val comp = ByteWriter().u16le(3).u16le(0).u32le(0).u16le(0x0001).u16le(0x0002).u16le(0x0003).toByteArray()
        contexts.u16le(0x0003).u16le(comp.size).u32le(0).bytes(comp)
        val guid = ByteArray(16).also { rnd.nextBytes(it) }
        val body = ByteWriter(128)
            .u16le(36).u16le(dialects.size).u16le(0x0001).u16le(0).u32le(0x7F).bytes(guid)
            .u32le(ctxOffset.toLong()).u16le(3).u16le(0)
        dialects.forEach { body.u16le(it) }
        body.zeros(pad)
        body.bytes(contexts.toByteArray())
        return netbios(header + body.toByteArray())
    }

    data class NegotiateInfo(
        val dialect: Int,
        val signingEnabled: Boolean,
        val signingRequired: Boolean,
        val serverGuid: String,
        val compression: Boolean,
        val encryption: Boolean,
        val capabilities: Long,
    )

    fun parseNegotiateResponse(resp: ByteArray): NegotiateInfo? {
        if (resp.size < 64 + 65 || resp[0] != 0xFE.toByte()) return null
        val status = ByteReader(resp, 8).u32le()
        if (status != 0L) return null
        val r = ByteReader(resp, 64)
        r.u16le() // structure size
        val secMode = r.u16le()
        val dialect = r.u16le()
        val ctxCount = r.u16le()
        val guid = r.bytes(16)
        val caps = r.u32le()
        r.skip(4 + 4 + 4 + 8 + 8) // max sizes, times
        r.u16le(); r.u16le()       // security buffer offset/len
        val ctxOffset = r.u32le().toInt()
        var compression = false
        var encryption = caps and 0x40 != 0L
        if (dialect == 0x0311 && ctxCount > 0 && ctxOffset in 64 until resp.size) {
            var pos = ctxOffset
            repeat(ctxCount.coerceAtMost(16)) {
                if (pos + 8 > resp.size) return@repeat
                val cr = ByteReader(resp, pos)
                val type = cr.u16le()
                val len = cr.u16le()
                cr.skip(4)
                if (type == 0x0003 && len >= 2) {
                    val count = cr.u16le()
                    compression = count > 0
                }
                if (type == 0x0002 && len >= 4) {
                    val count = cr.u16le()
                    encryption = count > 0 && cr.u16le() != 0
                }
                pos += 8 + len
                pos += (8 - pos % 8) % 8
            }
        }
        return NegotiateInfo(dialect, secMode and 0x01 != 0, secMode and 0x02 != 0, Hex.encode(guid), compression, encryption, caps)
    }

    private fun spnegoNtlmNegotiate(): ByteArray {
        val ntlm = ByteWriter(40).bytes(NTLMSSP).u32le(1).u32le(0xE2088297L).zeros(8).zeros(8)
            .u8(10).u8(0).u16le(19041).zeros(3).u8(15).toByteArray()
        fun der(tag: Int, content: ByteArray): ByteArray {
            val w = ByteWriter(content.size + 4).u8(tag)
            when {
                content.size < 0x80 -> w.u8(content.size)
                content.size < 0x100 -> w.u8(0x81).u8(content.size)
                else -> w.u8(0x82).u16be(content.size)
            }
            return w.bytes(content).toByteArray()
        }
        val ntlmOid = Hex.decode("060a2b0601040182370202 0a".replace(" ", ""))
        val mechTypes = der(0xA0, der(0x30, ntlmOid))
        val mechToken = der(0xA2, der(0x04, ntlm))
        val negTokenInit = der(0xA0, der(0x30, mechTypes + mechToken))
        val spnegoOid = Hex.decode("06062b0601050502")
        return der(0x60, spnegoOid + negTokenInit)
    }

    fun smb2SessionSetup(): ByteArray {
        val token = spnegoNtlmNegotiate()
        val header = smb2Header(0x0001, 1)
        val body = ByteWriter(24 + token.size).u16le(25).u8(0).u8(0x01).u32le(1).u32le(0)
            .u16le(64 + 24).u16le(token.size).u64le(0).bytes(token)
        return netbios(header + body.toByteArray())
    }

    data class NtlmInfo(
        val nbComputer: String?, val nbDomain: String?, val dnsComputer: String?, val dnsDomain: String?,
        val major: Int?, val minor: Int?, val build: Int?,
    )

    fun parseNtlmChallenge(data: ByteArray): NtlmInfo? {
        val idx = data.indexOfSeq(NTLMSSP)
        if (idx < 0) return null
        val r = ByteReader(data, idx)
        r.skip(8)
        if (r.u32le() != 2L) return null
        r.skip(8) // target name fields
        val flags = r.u32le()
        r.skip(8 + 8) // challenge + reserved
        val tiLen = r.u16le(); r.u16le()
        val tiOffset = r.u32le().toInt()
        var major: Int? = null; var minor: Int? = null; var build: Int? = null
        if (flags and 0x02000000L != 0L && r.remaining >= 8) {
            major = r.u8(); minor = r.u8(); build = r.u16le()
        }
        val av = HashMap<Int, String>()
        val start = idx + tiOffset
        if (tiLen > 0 && start + tiLen <= data.size) {
            val ar = ByteReader(data, start, start + tiLen)
            while (ar.remaining >= 4) {
                val id = ar.u16le()
                val len = ar.u16le()
                if (id == 0 || len > ar.remaining) break
                val v = ar.bytes(len)
                if (id in 1..5) av[id] = String(v, Charsets.UTF_16LE)
            }
        }
        fun clean(s: String?) = Text.sanitize(s, 64)
        return NtlmInfo(clean(av[1]), clean(av[2]), clean(av[3]), clean(av[4]), major, minor, build)
    }

    suspend fun probe(ctx: ProbeContext, ip: String, port: Int = 445): SmbInfo? {
        val smb1 = runCatching { ctx.tcp(ip, port) { s -> smb1Supported(s) } }.getOrNull()
        var neg: NegotiateInfo? = null
        var ntlm: NtlmInfo? = null
        runCatching {
            ctx.tcp(ip, port) { s ->
                s.writeBytes(smb2Negotiate())
                neg = parseNegotiateResponse(readNetbios(s))
                if (neg != null) {
                    s.writeBytes(smb2SessionSetup())
                    ntlm = runCatching { parseNtlmChallenge(readNetbios(s)) }.getOrNull()
                }
            }
        }
        if (smb1 == null && neg == null) return null
        val n = neg
        val nt = ntlm
        val win = if (nt?.major != null && nt.minor != null && nt.build != null) Eol.windowsByVersion(nt.major, nt.minor, nt.build) else null
        val osVersion = when {
            nt?.major == null -> null
            nt.major == 6 && nt.minor == 1 && nt.build == 0 -> "Samba/Unix (NTLM-Version 6.1.0)"
            win != null -> "${win.name} (NT ${nt.major}.${nt.minor} Build ${nt.build})"
            else -> "NT ${nt.major}.${nt.minor} Build ${nt.build}"
        }
        return SmbInfo(
            smb1Enabled = smb1,
            dialects = listOfNotNull(if (smb1 == true) "SMB 1 (NT LM 0.12)" else null, n?.let { dialectName(it.dialect) }),
            highestDialect = n?.let { dialectName(it.dialect) } ?: if (smb1 == true) "SMB 1" else null,
            signingEnabled = n?.signingEnabled,
            signingRequired = n?.signingRequired,
            compressionAdvertised = n?.compression,
            encryptionSupported = n?.encryption,
            serverGuid = n?.serverGuid,
            netbiosComputerName = nt?.nbComputer,
            netbiosDomainName = nt?.nbDomain,
            dnsComputerName = nt?.dnsComputer,
            dnsDomainName = nt?.dnsDomain,
            osVersion = osVersion,
            osBuild = nt?.build,
        )
    }
}
