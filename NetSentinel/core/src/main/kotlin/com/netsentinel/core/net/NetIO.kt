package com.netsentinel.core.net

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.RateLimiter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** Timing profile of a scan. */
data class Timing(
    val connectTimeoutMs: Int = 1200,
    val readTimeoutMs: Int = 2500,
    val maxParallelHosts: Int = 16,
    val maxParallelConnections: Int = 96,
    val maxProbesPerSecond: Int = 300,
    val udpRetries: Int = 1,
) {
    companion object {
        val GENTLE = Timing(1800, 3500, 6, 24, 60, 2)
        val NORMAL = Timing()
        val FAST = Timing(800, 2000, 32, 256, 1000, 1)
    }
}

/** Shared state for all probes of one scan run. */
class ProbeContext(
    val guard: ScopeGuard,
    val timing: Timing,
    val limiter: RateLimiter = RateLimiter(timing.maxProbesPerSecond),
    val log: (String) -> Unit = {},
) {
    val probes = AtomicLong()

    fun checkScope(ip: String) = guard.check(ip)

    /** Opens a TCP connection to an in-scope target, runs [block] and always closes the socket. */
    suspend fun <T> tcp(
        ip: String,
        port: Int,
        connectTimeoutMs: Int = timing.connectTimeoutMs,
        readTimeoutMs: Int = timing.readTimeoutMs,
        block: (Socket) -> T,
    ): T {
        checkScope(ip)
        require(port in 1..65535)
        limiter.acquire()
        probes.incrementAndGet()
        val addr = IpUtils.toInetAddress(ip) ?: throw IllegalArgumentException("invalid ip")
        val socket = Socket()
        return closeOnCancel(socket) {
            socket.use { s ->
                s.tcpNoDelay = true
                s.soTimeout = readTimeoutMs
                s.connect(InetSocketAddress(addr, port), connectTimeoutMs)
                block(s)
            }
        }
    }

    /** Sends a UDP datagram to an in-scope target and collects responses until [timeoutMs]. */
    suspend fun udp(
        ip: String,
        port: Int,
        payload: ByteArray,
        timeoutMs: Int = timing.readTimeoutMs,
        maxResponses: Int = 1,
        retries: Int = timing.udpRetries,
    ): UdpResult {
        checkScope(ip)
        require(port in 1..65535)
        val addr = IpUtils.toInetAddress(ip) ?: throw IllegalArgumentException("invalid ip")
        val socket = DatagramSocket()
        try {
            socket.connect(InetSocketAddress(addr, port))
            val responses = ArrayList<ByteArray>()
            var attempts = 0
            while (attempts <= retries && responses.isEmpty()) {
                attempts++
                limiter.acquire()
                probes.incrementAndGet()
                val closed = closeOnCancel(socket) {
                    try {
                        socket.send(DatagramPacket(payload, payload.size))
                        val deadline = System.currentTimeMillis() + timeoutMs
                        val buf = ByteArray(65535)
                        while (responses.size < maxResponses) {
                            val left = deadline - System.currentTimeMillis()
                            if (left <= 0) break
                            socket.soTimeout = left.toInt().coerceAtLeast(1)
                            try {
                                val p = DatagramPacket(buf, buf.size)
                                socket.receive(p)
                                responses += buf.copyOf(p.length)
                            } catch (e: SocketTimeoutException) {
                                break
                            }
                        }
                        false
                    } catch (e: PortUnreachableException) {
                        true
                    }
                }
                if (closed) return UdpResult(emptyList(), closed = true)
            }
            return UdpResult(responses, closed = false)
        } finally {
            socket.close()
        }
    }

    /** Wraps an already connected socket into TLS for *inspection only* (certificate is not trusted for data). */
    fun startTls(socket: Socket, host: String?, port: Int, protocols: Array<String>? = null): SSLSocket {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(InspectionTrustManager), SecureRandom())
        val ssl = ctx.socketFactory.createSocket(socket, host ?: socket.inetAddress.hostAddress, port, true) as SSLSocket
        if (protocols != null) {
            val supported = ssl.supportedProtocols.toSet()
            val use = protocols.filter { it in supported }.toTypedArray()
            if (use.isNotEmpty()) ssl.enabledProtocols = use
        }
        if (host != null && !IpUtils.isValidIp(host)) {
            runCatching {
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(host))
                ssl.sslParameters = params
            }
        }
        ssl.soTimeout = socket.soTimeout
        ssl.startHandshake()
        return ssl
    }
}

data class UdpResult(val responses: List<ByteArray>, val closed: Boolean) {
    val open: Boolean get() = responses.isNotEmpty()
}

/**
 * Trust manager used exclusively to *inspect* certificates of scanned devices. It never protects
 * application data: NetSentinel sends no secrets over these connections. Update downloads use the
 * platform default trust store.
 */
object InspectionTrustManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/** Runs blocking I/O on Dispatchers.IO and closes [resource] if the coroutine is cancelled. */
suspend fun <T> closeOnCancel(resource: Closeable, block: () -> T): T {
    val job = currentCoroutineContext()[Job]
    val handle = job?.invokeOnCompletion { cause -> if (cause != null) runCatching { resource.close() } }
    try {
        return withContext(Dispatchers.IO) { block() }
    } finally {
        handle?.dispose()
    }
}

suspend fun checkActive() = currentCoroutineContext().ensureActive()

// ------------------------------------------------------------------------------------------------
// Blocking stream helpers (all bounded by size and time)
// ------------------------------------------------------------------------------------------------

fun Socket.writeBytes(b: ByteArray) {
    val o = getOutputStream()
    o.write(b)
    o.flush()
}

fun Socket.writeAscii(s: String) = writeBytes(s.toByteArray(Charsets.ISO_8859_1))

/**
 * Reads until [stop] returns true, [max] bytes were read, EOF, or [totalTimeoutMs] elapsed.
 * Returns whatever was received (possibly empty).
 */
fun Socket.readUntil(max: Int = 16384, totalTimeoutMs: Int = soTimeout.takeIf { it > 0 } ?: 3000, stop: (ByteArray) -> Boolean = { false }): ByteArray {
    val input: InputStream = getInputStream()
    val out = ByteArrayOutputStream()
    val buf = ByteArray(4096)
    val deadline = System.currentTimeMillis() + totalTimeoutMs
    val original = soTimeout
    try {
        while (out.size() < max) {
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) break
            soTimeout = left.toInt().coerceIn(1, 60000)
            val n = try { input.read(buf, 0, minOf(buf.size, max - out.size())) } catch (e: SocketTimeoutException) { break }
            if (n < 0) break
            out.write(buf, 0, n)
            if (stop(out.toByteArray())) break
        }
    } finally {
        runCatching { soTimeout = original }
    }
    return out.toByteArray()
}

/** Reads what the peer sends first (banner) – stops after a short idle period once data arrived. */
fun Socket.readBanner(max: Int = 4096, timeoutMs: Int = 2500, idleMs: Int = 350): ByteArray {
    val input = getInputStream()
    val out = ByteArrayOutputStream()
    val buf = ByteArray(2048)
    val deadline = System.currentTimeMillis() + timeoutMs
    val original = soTimeout
    try {
        while (out.size() < max) {
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) break
            soTimeout = (if (out.size() > 0) minOf(idleMs.toLong(), left) else left).toInt().coerceAtLeast(1)
            val n = try { input.read(buf, 0, minOf(buf.size, max - out.size())) } catch (e: SocketTimeoutException) { break }
            if (n < 0) break
            out.write(buf, 0, n)
        }
    } finally {
        runCatching { soTimeout = original }
    }
    return out.toByteArray()
}

/** Reads exactly [n] bytes or throws. */
fun Socket.readExactly(n: Int): ByteArray {
    val input = getInputStream()
    val b = ByteArray(n)
    var off = 0
    while (off < n) {
        val r = input.read(b, off, n - off)
        if (r < 0) throw java.io.EOFException("eof after $off/$n bytes")
        off += r
    }
    return b
}

fun ByteArray.containsSeq(seq: ByteArray): Boolean = indexOfSeq(seq) >= 0

fun ByteArray.indexOfSeq(seq: ByteArray, from: Int = 0): Int {
    if (seq.isEmpty()) return 0
    outer@ for (i in from..size - seq.size) {
        for (j in seq.indices) if (this[i + j] != seq[j]) continue@outer
        return i
    }
    return -1
}

fun ByteArray.asciiString(): String = String(this, Charsets.ISO_8859_1)
