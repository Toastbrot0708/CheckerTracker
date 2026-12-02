package com.netsentinel.app.platform

import com.netsentinel.core.net.http.RawHttp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import kotlin.coroutines.resume

/** Platform helpers for the interactive tools. Commands are always started with argument arrays – never via a shell. */
object ToolPlatform {
    private const val PING = "/system/bin/ping"
    private const val PING6 = "/system/bin/ping6"

    /** ping binary + optional family switch for IPv6 targets. */
    fun pingCommand(ipv6: Boolean): List<String> = when {
        !ipv6 -> listOf(PING)
        File(PING6).exists() -> listOf(PING6)
        else -> listOf(PING, "-6")
    }

    /** Expands ["ping","-6"] style prefixes: TraceParser builds the arguments for the first element. */
    fun withPrefix(prefix: List<String>, args: List<String>): List<String> = prefix + args.drop(1)

    /** Runs a command, streams its output line by line and kills it when the coroutine is cancelled. */
    suspend fun stream(args: List<String>, timeoutMs: Long, onLine: (String) -> Unit): Int = withContext(Dispatchers.IO) {
        val p = ProcessBuilder(args).redirectErrorStream(true).start()
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            val reader = p.inputStream.bufferedReader()
            while (currentCoroutineContext().isActive) {
                if (System.currentTimeMillis() > deadline) break
                if (reader.ready()) {
                    val line = reader.readLine() ?: break
                    onLine(line)
                } else {
                    if (!p.isAlive) {
                        reader.lineSequence().forEach(onLine)
                        break
                    }
                    Thread.sleep(25)
                }
            }
            currentCoroutineContext().ensureActive()
            if (p.waitFor(1, TimeUnit.SECONDS)) p.exitValue() else -1
        } finally {
            if (p.isAlive) p.destroy()
        }
    }

    /** Runs a short command and returns its complete output. */
    suspend fun run(args: List<String>, timeoutMs: Long): String {
        val sb = StringBuilder()
        stream(args, timeoutMs) { sb.append(it).append('\n') }
        return sb.toString()
    }

    data class HttpResult(val status: Int, val body: String, val contentType: String?)

    /** HTTPS GET with the system trust store (cleartext is blocked by the network security config). */
    suspend fun httpsGet(url: String, accept: String = "*/*", maxBytes: Int = 2_000_000, timeoutMs: Int = 15_000): HttpResult = withContext(Dispatchers.IO) {
        require(url.startsWith("https://"))
        val c = URL(url).openConnection() as HttpsURLConnection
        try {
            c.connectTimeout = timeoutMs
            c.readTimeout = timeoutMs
            c.instanceFollowRedirects = true
            c.setRequestProperty("Accept", accept)
            c.setRequestProperty("User-Agent", RawHttp.USER_AGENT)
            val code = c.responseCode
            val stream: InputStream? = if (code >= 400) c.errorStream else c.inputStream
            val bytes = stream?.use { readLimited(it, maxBytes) } ?: ByteArray(0)
            HttpResult(code, String(bytes, Charsets.UTF_8), c.contentType)
        } finally {
            c.disconnect()
        }
    }

    private fun readLimited(input: InputStream, max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16384)
        while (out.size() < max) {
            val n = input.read(buf, 0, minOf(buf.size, max - out.size()))
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /** Downloads [url] and discards the data; returns (bytes, nanoseconds of the transfer phase). */
    suspend fun timedDownload(url: String, timeoutMs: Int = 30_000, onProgress: (Long) -> Unit = {}): Pair<Long, Long> = withContext(Dispatchers.IO) {
        val c = URL(url).openConnection() as HttpsURLConnection
        try {
            c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
            c.setRequestProperty("User-Agent", RawHttp.USER_AGENT)
            val input = c.inputStream
            val buf = ByteArray(64 * 1024)
            var total = 0L
            var first = -1L
            while (true) {
                currentCoroutineContext().ensureActive()
                val n = input.read(buf)
                if (n < 0) break
                if (first < 0) first = System.nanoTime()
                total += n
                onProgress(total)
            }
            input.close()
            total to (System.nanoTime() - (if (first < 0) System.nanoTime() else first))
        } finally {
            c.disconnect()
        }
    }

    /** Uploads [size] random bytes; returns nanoseconds needed. */
    suspend fun timedUpload(url: String, size: Int, timeoutMs: Int = 30_000): Long = withContext(Dispatchers.IO) {
        val data = ByteArray(size).also { SecureRandom().nextBytes(it) }
        val c = URL(url).openConnection() as HttpsURLConnection
        try {
            c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
            c.doOutput = true
            c.requestMethod = "POST"
            c.setFixedLengthStreamingMode(size)
            c.setRequestProperty("Content-Type", "application/octet-stream")
            c.setRequestProperty("User-Agent", RawHttp.USER_AGENT)
            val t0 = System.nanoTime()
            c.outputStream.use { o ->
                var off = 0
                while (off < size) {
                    currentCoroutineContext().ensureActive()
                    val n = minOf(64 * 1024, size - off)
                    o.write(data, off, n)
                    off += n
                }
            }
            c.responseCode
            System.nanoTime() - t0
        } finally {
            c.disconnect()
        }
    }

    /** Time to first byte of a tiny request (latency). */
    suspend fun latencyMs(url: String, timeoutMs: Int = 5_000): Double? = withContext(Dispatchers.IO) {
        runCatching {
            val c = URL(url).openConnection() as HttpURLConnection
            try {
                c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
                c.setRequestProperty("User-Agent", RawHttp.USER_AGENT)
                val t0 = System.nanoTime()
                c.inputStream.use { it.read() }
                (System.nanoTime() - t0) / 1e6
            } finally {
                c.disconnect()
            }
        }.getOrNull()
    }

    /** Sends a UDP datagram (Wake-on-LAN magic packet) [repeat] times. */
    suspend fun sendUdp(target: String, port: Int, payload: ByteArray, repeat: Int = 3): Unit = withContext(Dispatchers.IO) {
        DatagramSocket().use { s ->
            s.broadcast = true
            val addr = InetAddress.getByName(target)
            repeat(repeat) {
                s.send(DatagramPacket(payload, payload.size, addr, port))
                Thread.sleep(80)
            }
        }
    }

    /** Reverse lookup through the system resolver with a time limit. */
    suspend fun reverseName(ip: String, timeoutMs: Long = 1500): String? = withContext(Dispatchers.IO) {
        suspendCancellableCoroutine { cont ->
            // the system resolver cannot be interrupted – whichever finishes first (lookup or timer) resumes once
            val done = java.util.concurrent.atomic.AtomicBoolean(false)
            fun finish(v: String?) { if (done.compareAndSet(false, true) && cont.isActive) cont.resume(v) }
            Thread { finish(runCatching { InetAddress.getByName(ip).canonicalHostName }.getOrNull()?.takeIf { it != ip }) }.apply { isDaemon = true }.start()
            Thread { runCatching { Thread.sleep(timeoutMs) }; finish(null) }.apply { isDaemon = true }.start()
        }
    }
}
