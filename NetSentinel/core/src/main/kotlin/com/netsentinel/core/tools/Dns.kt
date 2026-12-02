package com.netsentinel.core.tools

import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsFlags
import com.netsentinel.core.net.dns.DnsMessage
import com.netsentinel.core.net.dns.DnsQuestion
import com.netsentinel.core.net.dns.DnsRecord
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.net.closeOnCancel
import com.netsentinel.core.util.IpUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom

data class DnsLookupResult(
    val server: String,
    val name: String,
    val type: Int,
    val rcode: Int,
    val flags: Int,
    val answers: List<DnsRecord>,
    val authority: List<DnsRecord>,
    val additional: List<DnsRecord>,
    val durationMs: Long,
    val transport: String,
    val error: String? = null,
) {
    val ok: Boolean get() = error == null && rcode == 0
    val dnssecValidated: Boolean get() = flags and DnsFlags.AD != 0
    val rcodeName: String get() = DnsFlags.rcodeName(rcode)
}

/** Well-known public resolvers offered as presets (the system resolvers of the current network come first in the UI). */
object PublicResolvers {
    val PRESETS = listOf(
        "1.1.1.1" to "Cloudflare",
        "9.9.9.9" to "Quad9",
        "8.8.8.8" to "Google",
        "194.242.2.2" to "Mullvad",
        "2606:4700:4700::1111" to "Cloudflare (IPv6)",
    )
}

/**
 * Plain DNS client for the diagnostic tools (RFC 1035 over UDP, automatic TCP retry on truncation, EDNS(0) with the DO
 * bit so resolvers report their DNSSEC validation in the AD flag). Each call sends exactly one question.
 */
object DnsClient {
    private val random = SecureRandom()

    /** Turns user input into the name to query: an IP literal becomes its reverse (PTR) name. */
    fun queryName(input: String, type: Int): String? {
        val t = input.trim().trimEnd('.')
        if (IpUtils.isValidIp(t)) return if (type == DnsType.PTR) IpUtils.reverseName(t) else null
        return ToolTargets.normalizeHostname(t)
    }

    suspend fun query(
        server: String,
        name: String,
        type: Int,
        timeoutMs: Int = 3000,
        port: Int = 53,
        forceTcp: Boolean = false,
    ): DnsLookupResult = withContext(Dispatchers.IO) {
        require(IpUtils.isValidIp(server)) { "Resolver muss als IP-Adresse angegeben werden" }
        require(port in 1..65535)
        val id = random.nextInt(65535) + 1
        val query = DnsCodec.buildQuery(id, listOf(DnsQuestion(name, type)), recursionDesired = true, authenticatedData = true, ednsUdpSize = 1232, dnssecOk = true)
        val started = System.currentTimeMillis()
        try {
            var transport = "UDP"
            var msg: DnsMessage? = if (forceTcp) null else udp(server, port, query, id, timeoutMs)
            if (msg == null || msg.truncated) {
                transport = if (msg == null) "TCP" else "TCP (Antwort über UDP gekürzt)"
                msg = tcp(server, port, query, id, timeoutMs)
            }
            DnsLookupResult(server, name, type, msg.rcode, msg.flags, msg.answers, msg.authority, msg.additional, System.currentTimeMillis() - started, transport)
        } catch (e: Exception) {
            DnsLookupResult(server, name, type, -1, 0, emptyList(), emptyList(), emptyList(), System.currentTimeMillis() - started, if (forceTcp) "TCP" else "UDP",
                error = when (e) {
                    is SocketTimeoutException -> "Zeitüberschreitung – keine Antwort von $server"
                    else -> e.message ?: e.javaClass.simpleName
                })
        }
    }

    private suspend fun udp(server: String, port: Int, query: ByteArray, id: Int, timeoutMs: Int): DnsMessage? {
        val addr = IpUtils.toInetAddress(server) ?: return null
        DatagramSocket().use { s ->
            return closeOnCancel(s) {
                s.connect(InetSocketAddress(addr, port))
                val buf = ByteArray(4096)
                repeat(2) { attempt ->
                    s.send(DatagramPacket(query, query.size))
                    val deadline = System.currentTimeMillis() + timeoutMs / 2 + attempt * timeoutMs / 2
                    while (true) {
                        val left = deadline - System.currentTimeMillis()
                        if (left <= 0) break
                        s.soTimeout = left.toInt()
                        val p = DatagramPacket(buf, buf.size)
                        try { s.receive(p) } catch (e: SocketTimeoutException) { break }
                        val msg = runCatching { DnsCodec.parse(buf.copyOf(p.length)) }.getOrNull() ?: continue
                        if (msg.id == id && msg.isResponse) return@closeOnCancel msg
                    }
                }
                null
            }
        }
    }

    private suspend fun tcp(server: String, port: Int, query: ByteArray, id: Int, timeoutMs: Int): DnsMessage {
        val addr = IpUtils.toInetAddress(server) ?: throw IllegalArgumentException("invalid server")
        Socket().use { s ->
            return closeOnCancel(s) {
                s.soTimeout = timeoutMs
                s.connect(InetSocketAddress(addr, port), timeoutMs)
                val out = s.getOutputStream()
                out.write(byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()) + query)
                out.flush()
                val input = DataInputStream(s.getInputStream())
                val len = input.readUnsignedShort()
                require(len in 12..65535) { "invalid length" }
                val data = ByteArray(len)
                input.readFully(data)
                val msg = DnsCodec.parse(data)
                require(msg.id == id) { "Antwort passt nicht zur Anfrage" }
                msg
            }
        }
    }
}
