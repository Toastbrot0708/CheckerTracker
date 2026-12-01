package com.netsentinel.core.probes

import com.netsentinel.core.model.RdpInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.readExactly
import com.netsentinel.core.net.writeBytes
import com.netsentinel.core.util.ByteWriter

/**
 * RDP security-layer negotiation check (X.224 Connection Request with RDP_NEG_REQ).
 * Determines whether Network Level Authentication (CredSSP) is enforced and whether the insecure
 * "Standard RDP Security" is still accepted. The connection is closed after the Connection Confirm.
 */
object RdpProbe {

    const val PROTOCOL_RDP = 0
    const val PROTOCOL_SSL = 1
    const val PROTOCOL_HYBRID = 2
    const val PROTOCOL_HYBRID_EX = 8

    data class NegResult(val selected: Int?, val failureCode: Int?, val raw: Boolean)

    fun request(protocols: Int): ByteArray {
        val neg = ByteWriter(8).u8(0x01).u8(0x00).u16le(8).u32le(protocols.toLong()).toByteArray()
        val x224 = ByteWriter(16).u8(6 + neg.size).u8(0xE0).u16be(0).u16be(0).u8(0).bytes(neg).toByteArray()
        return ByteWriter(4 + x224.size).u8(3).u8(0).u16be(4 + x224.size).bytes(x224).toByteArray()
    }

    fun parse(resp: ByteArray): NegResult? {
        if (resp.size < 11 || resp[0] != 3.toByte()) return null
        val ccType = resp[5].toInt() and 0xF0
        if (ccType != 0xD0) return null
        if (resp.size < 19) return NegResult(PROTOCOL_RDP, null, true) // no RDP_NEG_RSP → legacy server, standard security
        val type = resp[11].toInt() and 0xFF
        val value = (resp[15].toInt() and 0xFF) or ((resp[16].toInt() and 0xFF) shl 8) or ((resp[17].toInt() and 0xFF) shl 16) or ((resp[18].toInt() and 0xFF) shl 24)
        return when (type) {
            0x02 -> NegResult(value, null, false)
            0x03 -> NegResult(null, value, false)
            else -> null
        }
    }

    private suspend fun negotiate(ctx: ProbeContext, ip: String, port: Int, protocols: Int): NegResult? = runCatching {
        ctx.tcp(ip, port) { s ->
            s.writeBytes(request(protocols))
            val head = s.readExactly(4)
            val len = ((head[2].toInt() and 0xFF) shl 8) or (head[3].toInt() and 0xFF)
            if (len < 7 || len > 512) return@tcp null
            parse(head + s.readExactly(len - 4))
        }
    }.getOrNull()

    fun failureText(code: Int): String = when (code) {
        1 -> "SSL_REQUIRED_BY_SERVER"
        2 -> "SSL_NOT_ALLOWED_BY_SERVER"
        3 -> "SSL_CERT_NOT_ON_SERVER"
        4 -> "INCONSISTENT_FLAGS"
        5 -> "HYBRID_REQUIRED_BY_SERVER (NLA erzwungen)"
        6 -> "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"
        else -> "Code $code"
    }

    fun protocolText(p: Int): String = when (p) {
        PROTOCOL_RDP -> "Standard RDP Security"
        PROTOCOL_SSL -> "TLS (ohne NLA)"
        PROTOCOL_HYBRID -> "CredSSP / NLA"
        PROTOCOL_HYBRID_EX -> "CredSSP mit Early User Authorization"
        4 -> "RDSTLS"
        else -> "Protokoll $p"
    }

    suspend fun probe(ctx: ProbeContext, ip: String, port: Int = 3389): RdpInfo? {
        val best = negotiate(ctx, ip, port, PROTOCOL_SSL or PROTOCOL_HYBRID or PROTOCOL_HYBRID_EX) ?: return null
        val tlsOnly = negotiate(ctx, ip, port, PROTOCOL_SSL)
        val legacy = negotiate(ctx, ip, port, PROTOCOL_RDP)
        val nlaRequired = when {
            tlsOnly?.failureCode == 5 -> true
            tlsOnly?.selected == PROTOCOL_SSL -> false
            best.selected == PROTOCOL_RDP -> false
            else -> null
        }
        return RdpInfo(
            selectedProtocol = best.selected?.let { protocolText(it) } ?: best.failureCode?.let { failureText(it) },
            nlaRequired = nlaRequired,
            standardRdpSecurityAllowed = legacy?.let { it.selected == PROTOCOL_RDP },
            tlsAllowed = tlsOnly?.selected == PROTOCOL_SSL || best.selected == PROTOCOL_SSL,
            failure = listOfNotNull(tlsOnly?.failureCode, legacy?.failureCode).joinToString { failureText(it) }.ifEmpty { null },
        )
    }
}
