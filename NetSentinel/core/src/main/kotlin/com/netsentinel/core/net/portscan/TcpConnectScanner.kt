package com.netsentinel.core.net.portscan

import com.netsentinel.core.model.PortState
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.util.IpUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel

data class PortTarget(val ip: String, val port: Int)

data class PortScanResult(val ip: String, val port: Int, val state: PortState, val rttMs: Int?)

/**
 * Resource efficient TCP connect() scanner based on a single NIO selector.
 *
 * - Holds at most [ProbeContext.timing].maxParallelConnections sockets open at the same time.
 * - Respects the global probe rate limit (token bucket) and the authorised scope.
 * - Connections are closed immediately after the handshake completes: no application data is sent.
 * - Cancellation is checked on every selector iteration.
 */
class TcpConnectScanner(private val ctx: ProbeContext) {

    private class Pending(val target: PortTarget, val channel: SocketChannel, val started: Long)

    suspend fun scan(
        targets: List<PortTarget>,
        connectTimeoutMs: Int = ctx.timing.connectTimeoutMs,
        onResult: (PortScanResult) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ) = withContext(Dispatchers.IO) {
        val queue = ArrayDeque(targets.filter { ctx.guard.isAllowed(it.ip) })
        val total = queue.size
        var done = 0
        val maxOpen = ctx.timing.maxParallelConnections.coerceIn(1, 1024)
        val rate = ctx.timing.maxProbesPerSecond
        val selector = Selector.open()
        val pending = HashMap<SelectionKey, Pending>()
        val startNs = System.nanoTime()
        var started = 0L
        try {
            while ((queue.isNotEmpty() || pending.isNotEmpty())) {
                if (!currentCoroutineContext().isActive) break
                // Start new connections within the parallelism and rate budget.
                val elapsedSec = (System.nanoTime() - startNs) / 1e9
                val budget = if (rate <= 0) Long.MAX_VALUE else (elapsedSec * rate).toLong() + maxOf(1, rate / 10) - started
                var startedNow = 0
                while (queue.isNotEmpty() && pending.size < maxOpen && startedNow < budget) {
                    val t = queue.removeFirst()
                    started++; startedNow++
                    ctx.probes.incrementAndGet()
                    val addr = IpUtils.toInetAddress(t.ip)
                    if (addr == null) { done++; continue }
                    val ch = try { SocketChannel.open() } catch (e: IOException) { queue.addFirst(t); break }
                    try {
                        ch.configureBlocking(false)
                        runCatching { ch.socket().setSoLinger(true, 0) }
                        val now = System.currentTimeMillis()
                        if (ch.connect(InetSocketAddress(addr, t.port))) {
                            onResult(PortScanResult(t.ip, t.port, PortState.OPEN, 0))
                            runCatching { ch.close() }
                            done++
                        } else {
                            val key = ch.register(selector, SelectionKey.OP_CONNECT)
                            pending[key] = Pending(t, ch, now)
                        }
                    } catch (e: ConnectException) {
                        onResult(PortScanResult(t.ip, t.port, PortState.CLOSED, null)); runCatching { ch.close() }; done++
                    } catch (e: IOException) {
                        onResult(PortScanResult(t.ip, t.port, PortState.FILTERED, null)); runCatching { ch.close() }; done++
                    }
                }
                if (pending.isEmpty()) {
                    if (queue.isNotEmpty()) Thread.sleep(5)
                    onProgress(done, total)
                    continue
                }
                selector.select(25)
                val now = System.currentTimeMillis()
                val it = selector.selectedKeys().iterator()
                while (it.hasNext()) {
                    val key = it.next(); it.remove()
                    val p = pending.remove(key) ?: continue
                    val state = try {
                        if (p.channel.finishConnect()) PortState.OPEN else null
                    } catch (e: ConnectException) {
                        PortState.CLOSED
                    } catch (e: NoRouteToHostException) {
                        PortState.FILTERED
                    } catch (e: IOException) {
                        // ECONNREFUSED surfaces as ConnectException; anything else (EHOSTUNREACH, ENETUNREACH) → filtered
                        if (e.message?.contains("refused", true) == true) PortState.CLOSED else PortState.FILTERED
                    }
                    key.cancel()
                    runCatching { p.channel.close() }
                    if (state != null) {
                        onResult(PortScanResult(p.target.ip, p.target.port, state, (now - p.started).toInt()))
                        done++
                    }
                }
                // Expire timed out connections → filtered / no response.
                val expired = pending.entries.filter { now - it.value.started > connectTimeoutMs }
                for (e in expired) {
                    pending.remove(e.key)
                    e.key.cancel()
                    runCatching { e.value.channel.close() }
                    onResult(PortScanResult(e.value.target.ip, e.value.target.port, PortState.FILTERED, null))
                    done++
                }
                onProgress(done, total)
            }
        } finally {
            for (p in pending.values) runCatching { p.channel.close() }
            runCatching { selector.close() }
        }
    }
}
