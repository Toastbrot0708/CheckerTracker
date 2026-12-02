package com.netsentinel.core.tools

import com.netsentinel.core.net.closeOnCancel
import com.netsentinel.core.net.readBanner
import com.netsentinel.core.probes.MiscProbes
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Socket

data class SocketTestResult(
    val host: String,
    val ip: String?,
    val port: Int,
    val connected: Boolean,
    val connectMs: Long?,
    val banner: String?,
    val response: String?,
    val tls: TlsSessionInfo?,
    val identified: String?,
    val error: String?,
)

/**
 * "Netcat light": one TCP connection, optional TLS, read the greeting, optionally send one line of printable text,
 * read the answer, close. One connection per run – suitable for any host, like telnet/nc.
 */
object SocketTester {
    private val PRINTABLE = Regex("^[\\x20-\\x7E]*$")

    fun isValidPayload(s: String) = s.length <= ToolLimits.SOCKET_MAX_SEND && PRINTABLE.matches(s)

    suspend fun test(host: String, port: Int, useTls: Boolean = false, sendLine: String? = null, timeoutMs: Int = 5000): SocketTestResult = withContext(Dispatchers.IO) {
        require(port in 1..65535)
        require(sendLine == null || isValidPayload(sendLine)) { "Nur druckbare ASCII-Zeichen, höchstens ${ToolLimits.SOCKET_MAX_SEND}" }
        var ip: String? = null
        val t0 = System.currentTimeMillis()
        try {
            val addr = ToolNet.resolve(host).first()
            ip = IpUtils.inetToString(addr)
            val socket = ToolNet.connect(addr, port, timeoutMs)
            val connectMs = System.currentTimeMillis() - t0
            closeOnCancel(socket) {
                socket.use { plain ->
                    var tls: TlsSessionInfo? = null
                    val s: Socket = if (useTls) {
                        val (ssl, tm) = ToolNet.tls(plain, if (IpUtils.isValidIp(host)) null else host, port)
                        tls = ToolNet.sessionInfo(ssl, tm, host)
                        ssl
                    } else plain
                    val banner = s.readBanner(4096, minOf(timeoutMs, 3000), 400)
                    var response: ByteArray? = null
                    if (!sendLine.isNullOrEmpty()) {
                        s.getOutputStream().write((sendLine + "\r\n").toByteArray(Charsets.US_ASCII))
                        s.getOutputStream().flush()
                        response = s.readBanner(16384, minOf(timeoutMs, 4000), 600)
                    }
                    val bannerText = banner.takeIf { it.isNotEmpty() }?.let { Text.sanitize(String(it, Charsets.ISO_8859_1), 4000) }
                    val responseText = response?.takeIf { it.isNotEmpty() }?.let { Text.sanitize(String(it, Charsets.ISO_8859_1), 8000) }
                    val identified = banner.takeIf { it.isNotEmpty() }?.let { b ->
                        runCatching { MiscProbes.identifyBanner(String(b, Charsets.ISO_8859_1)) }.getOrNull()?.let { o ->
                            listOfNotNull(o.service.uppercase(), o.product?.product, o.product?.version).joinToString(" ")
                        }
                    }
                    SocketTestResult(host, ip, port, true, connectMs, bannerText, responseText, tls, identified, null)
                }
            }
        } catch (e: Exception) {
            SocketTestResult(host, ip, port, false, null, null, null, null, null, WebInspector.describe(e, host, port))
        }
    }
}
