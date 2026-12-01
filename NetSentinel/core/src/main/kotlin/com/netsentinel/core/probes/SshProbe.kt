package com.netsentinel.core.probes

import com.netsentinel.core.model.SshInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.readExactly
import com.netsentinel.core.net.readUntil
import com.netsentinel.core.net.writeAscii
import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.Text
import java.net.Socket

/**
 * SSH analysis without authentication: reads the identification string and the server's
 * SSH_MSG_KEXINIT (algorithm lists), then disconnects. No key exchange is completed and no
 * login is attempted.
 */
object SshProbe {

    private val WEAK_KEX = setOf("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1", "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==")
    private val SHA1_KEX = setOf("diffie-hellman-group14-sha1")
    private val WEAK_CIPHERS = setOf("arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc", "des-cbc", "des-cbc@ssh.com", "idea-cbc", "none", "rijndael-cbc@lysator.liu.se")
    private val WEAK_MACS = setOf("hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com", "umac-64-etm@openssh.com", "hmac-ripemd160", "hmac-ripemd160@openssh.com", "none")
    private val WEAK_HOSTKEY = setOf("ssh-dss", "ssh-rsa1")

    data class Result(val info: SshInfo, val terrapinVulnerable: Boolean?, val sshV1: Boolean)

    fun analyze(socket: Socket, timeoutMs: Int): Result? {
        val bannerBytes = socket.readUntil(1024, timeoutMs) { it.contains('\n'.code.toByte()) }
        val bannerText = String(bannerBytes, Charsets.ISO_8859_1)
        val line = bannerText.lineSequence().firstOrNull { it.startsWith("SSH-") }?.trim() ?: return null
        val lineEnd = bannerText.indexOf('\n', bannerText.indexOf("SSH-"))
        val leftover = if (lineEnd >= 0 && lineEnd + 1 < bannerBytes.size) bannerBytes.copyOfRange(lineEnd + 1, bannerBytes.size) else ByteArray(0)
        val banner = Text.sanitize(line, 255) ?: return null
        val proto = banner.removePrefix("SSH-").substringBefore('-')
        val sw = banner.removePrefix("SSH-$proto-").substringBefore(' ')
        val comments = banner.substringAfter(' ', "").ifBlank { null }
        val sshV1 = proto == "1.99" || proto.startsWith("1.")
        var info = SshInfo(banner = banner, protocolVersion = proto, software = sw, comments = comments)
        var terrapin: Boolean? = null
        if (!proto.startsWith("1.") || proto == "1.99") {
            runCatching {
                socket.writeAscii("SSH-2.0-NetSentinel_1.0\r\n")
                val kex = readKexInit(Source(socket, leftover))
                if (kex != null) {
                    val weak = buildList {
                        kex.kex.filter { it in WEAK_KEX }.forEach { add("KEX: $it") }
                        kex.kex.filter { it in SHA1_KEX }.forEach { add("KEX (SHA-1): $it") }
                        kex.hostKey.filter { it in WEAK_HOSTKEY }.forEach { add("Host-Key: $it") }
                        (kex.encC2S + kex.encS2C).distinct().filter { it in WEAK_CIPHERS }.forEach { add("Cipher: $it") }
                        (kex.macC2S + kex.macS2C).distinct().filter { it in WEAK_MACS }.forEach { add("MAC: $it") }
                    }
                    val strict = kex.kex.contains("kex-strict-s-v00@openssh.com")
                    val ciphers = (kex.encC2S + kex.encS2C).distinct()
                    val macs = (kex.macC2S + kex.macS2C).distinct()
                    val chacha = ciphers.contains("chacha20-poly1305@openssh.com")
                    val cbcEtm = ciphers.any { it.endsWith("-cbc") } && macs.any { it.endsWith("-etm@openssh.com") }
                    terrapin = (chacha || cbcEtm) && !strict
                    info = info.copy(
                        kexAlgorithms = kex.kex, hostKeyAlgorithms = kex.hostKey, ciphers = ciphers, macs = macs,
                        compression = (kex.compC2S + kex.compS2C).distinct(), strictKex = strict, weakAlgorithms = weak,
                    )
                }
            }
        }
        return Result(info, terrapin, sshV1)
    }

    private data class KexInit(
        val kex: List<String>, val hostKey: List<String>, val encC2S: List<String>, val encS2C: List<String>,
        val macC2S: List<String>, val macS2C: List<String>, val compC2S: List<String>, val compS2C: List<String>,
    )

    /** Reads from leftover bytes of the banner read first, then from the socket. */
    private class Source(val socket: Socket, var leftover: ByteArray) {
        fun read(n: Int): ByteArray {
            if (leftover.isEmpty()) return socket.readExactly(n)
            val take = minOf(n, leftover.size)
            val head = leftover.copyOfRange(0, take)
            leftover = leftover.copyOfRange(take, leftover.size)
            return if (take == n) head else head + socket.readExactly(n - take)
        }
    }

    private fun readKexInit(socket: Source): KexInit? {
        // Skip any additional lines (servers may send text before the identification string has fully arrived)
        repeat(4) {
            val header = socket.read(5)
            val r = ByteReader(header)
            val packetLen = r.u32be().toInt()
            val padLen = r.u8()
            if (packetLen !in 16..35000) return null
            val rest = socket.read(packetLen - 1)
            val payloadLen = packetLen - padLen - 1
            if (payloadLen <= 0 || payloadLen > rest.size) return null
            val payload = ByteReader(rest, 0, payloadLen)
            val msgType = payload.u8()
            if (msgType != 20) return@repeat
            payload.skip(16) // cookie
            fun nameList(): List<String> {
                val len = payload.u32be().toInt()
                if (len < 0 || len > 8192) throw IllegalStateException("bad name-list")
                val s = String(payload.bytes(len), Charsets.US_ASCII)
                return if (s.isEmpty()) emptyList() else s.split(',').map { it.trim() }.filter { it.isNotEmpty() }.take(64)
            }
            return KexInit(nameList(), nameList(), nameList(), nameList(), nameList(), nameList(), nameList(), nameList())
        }
        return null
    }

    suspend fun probe(ctx: ProbeContext, ip: String, port: Int): Result? = runCatching {
        ctx.tcp(ip, port) { s -> analyze(s, ctx.timing.readTimeoutMs + 1000) }
    }.getOrNull()
}
