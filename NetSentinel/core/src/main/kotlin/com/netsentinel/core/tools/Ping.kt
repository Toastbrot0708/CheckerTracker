package com.netsentinel.core.tools

import kotlin.math.abs
import kotlin.math.roundToLong
import kotlin.math.sqrt

/** One line of output of the platform `ping` binary (iputils format, as shipped with Android). */
sealed class PingLine {
    data class Reply(val from: String, val seq: Int?, val ttl: Int?, val timeMs: Double?) : PingLine()
    data class Error(val from: String?, val seq: Int?, val message: String, val ttlExceeded: Boolean, val unreachable: Boolean) : PingLine()
    data class Summary(val transmitted: Int, val received: Int, val lossPercent: Double) : PingLine()
    data class Rtt(val min: Double, val avg: Double, val max: Double, val mdev: Double) : PingLine()
    data class Header(val target: String, val address: String?) : PingLine()
}

object PingParser {
    private val REPLY = Regex("""^\d+ bytes from (.+?): icmp_seq=(\d+)(?: ttl=(\d+))?(?: time[=<]([\d.]+) ?ms)?""")
    private val ERROR = Regex("""^From (.+?):? icmp_seq=(\d+) (.+)$""")
    private val SUMMARY = Regex("""^(\d+) packets transmitted, (\d+) (?:packets )?received.*?([\d.]+)% packet loss""")
    private val RTT = Regex("""^(?:rtt|round-trip) min/avg/max(?:/mdev|/stddev)? = ([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))? ms""")
    private val HEADER = Regex("""^PING6?\s+([^\s(]+)\s*\(([^)]+)\)""")

    fun parse(line: String): PingLine? {
        val l = line.trim()
        REPLY.find(l)?.let { m ->
            return PingLine.Reply(address(m.groupValues[1]), m.groupValues[2].toIntOrNull(), m.groupValues[3].toIntOrNull(), m.groupValues[4].toDoubleOrNull())
        }
        ERROR.find(l)?.let { m ->
            val msg = m.groupValues[3].trim()
            val exceeded = msg.contains("Time to live exceeded", true) || msg.contains("Time exceeded", true) || msg.contains("Hop limit", true)
            val unreachable = msg.contains("Unreachable", true)
            return PingLine.Error(address(m.groupValues[1]), m.groupValues[2].toIntOrNull(), msg, exceeded, unreachable)
        }
        SUMMARY.find(l)?.let { m ->
            return PingLine.Summary(m.groupValues[1].toInt(), m.groupValues[2].toInt(), m.groupValues[3].toDouble())
        }
        RTT.find(l)?.let { m ->
            return PingLine.Rtt(m.groupValues[1].toDouble(), m.groupValues[2].toDouble(), m.groupValues[3].toDouble(), m.groupValues[4].toDoubleOrNull() ?: 0.0)
        }
        HEADER.find(l)?.let { m -> return PingLine.Header(m.groupValues[1], m.groupValues[2]) }
        return null
    }

    /** "fritz.box (192.168.178.1)" → "192.168.178.1"; plain addresses are returned unchanged. */
    private fun address(s: String): String {
        val inner = Regex("""\(([^)]+)\)""").find(s)?.groupValues?.get(1)
        return (inner ?: s).trim().trimEnd(':')
    }
}

/** Round-trip statistics of a ping series (null entries are lost packets). */
data class PingStats(
    val sent: Int,
    val received: Int,
    val lossPercent: Double,
    val minMs: Double?,
    val avgMs: Double?,
    val maxMs: Double?,
    val mdevMs: Double?,
    /** Mean absolute difference of consecutive round-trip times (simplified RFC 3550 jitter). */
    val jitterMs: Double?,
) {
    companion object {
        fun of(rtts: List<Double?>): PingStats {
            val ok = rtts.filterNotNull()
            if (ok.isEmpty()) return PingStats(rtts.size, 0, if (rtts.isEmpty()) 0.0 else 100.0, null, null, null, null, null)
            val avg = ok.average()
            val mdev = sqrt((ok.sumOf { it * it } / ok.size - avg * avg).coerceAtLeast(0.0))
            val jitter = if (ok.size < 2) null else ok.zipWithNext { a, b -> abs(b - a) }.average()
            return PingStats(
                sent = rtts.size,
                received = ok.size,
                lossPercent = round1((rtts.size - ok.size) * 100.0 / rtts.size),
                minMs = round1(ok.min()),
                avgMs = round1(avg),
                maxMs = round1(ok.max()),
                mdevMs = round1(mdev),
                jitterMs = jitter?.let { round1(it) },
            )
        }

        private fun round1(v: Double) = (v * 10).roundToLong() / 10.0
    }
}

/** One hop of a traceroute. [rttMs] for intermediate hops is measured around the probe and therefore approximate. */
data class TraceHop(
    val ttl: Int,
    val address: String?,
    val rttMs: Double?,
    val reached: Boolean,
    val note: String? = null,
    val hostname: String? = null,
    val approximate: Boolean = false,
)

/**
 * Traceroute without raw sockets: one ICMP echo per TTL using the platform `ping -t <ttl>`. Routers answer with
 * "Time to live exceeded", the destination with an echo reply. This is the method many Android tools use; it needs no
 * root and sends exactly one probe per hop.
 */
object TraceParser {
    fun hop(ttl: Int, output: String, elapsedMs: Long): TraceHop {
        var reply: PingLine.Reply? = null
        var error: PingLine.Error? = null
        for (line in output.lineSequence()) {
            when (val p = PingParser.parse(line)) {
                is PingLine.Reply -> if (reply == null) reply = p
                is PingLine.Error -> if (error == null) error = p
                else -> {}
            }
        }
        reply?.let { return TraceHop(ttl, it.from, it.timeMs ?: elapsedMs.toDouble(), reached = true) }
        error?.let { e ->
            return when {
                e.ttlExceeded -> TraceHop(ttl, e.from, elapsedMs.toDouble(), reached = false, approximate = true)
                e.unreachable -> TraceHop(ttl, e.from, elapsedMs.toDouble(), reached = true, note = e.message, approximate = true)
                else -> TraceHop(ttl, e.from, null, reached = false, note = e.message)
            }
        }
        return TraceHop(ttl, null, null, reached = false, note = "keine Antwort")
    }

    /** Arguments for one probe (argument array – never passed through a shell). */
    fun pingArgs(binary: String, target: String, ttl: Int?, count: Int = 1, timeoutSec: Int = 2, intervalMs: Long? = null, size: Int? = null): List<String> {
        require(ToolTargets.parse(target, allowPort = false) != null) { "invalid target" }
        require(!target.startsWith("-"))
        val args = mutableListOf(binary, "-n", "-c", count.coerceIn(1, ToolLimits.PING_MAX_COUNT).toString(), "-W", timeoutSec.coerceIn(1, 10).toString())
        if (ttl != null) args += listOf("-t", ttl.coerceIn(1, 255).toString())
        if (intervalMs != null) args += listOf("-i", "%.1f".format(java.util.Locale.ROOT, intervalMs.coerceAtLeast(200) / 1000.0))
        if (size != null) args += listOf("-s", size.coerceIn(0, 1472).toString())
        args += target
        return args
    }
}
