package com.netsentinel.core.tools

import com.netsentinel.core.util.IpUtils
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlin.math.roundToLong

/** Parsers for the small public services the tools can query on request. */
object PublicIp {
    const val IPIFY_V4 = "https://api.ipify.org?format=json"
    const val IPIFY_V6 = "https://api64.ipify.org?format=json"
    const val CLOUDFLARE_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"

    private val json = Json { ignoreUnknownKeys = true }

    fun fromIpify(text: String): String? = runCatching {
        (json.parseToJsonElement(text).jsonObject["ip"] as? JsonPrimitive)?.contentOrNull?.trim()
    }.getOrNull()?.takeIf { IpUtils.isValidIp(it) }

    /** Cloudflare's trace endpoint returns "key=value" lines (ip, loc, colo, tls, http, warp). */
    fun fromCloudflareTrace(text: String): Map<String, String> = text.lineSequence()
        .mapNotNull { l -> l.indexOf('=').takeIf { it > 0 }?.let { l.substring(0, it).trim() to l.substring(it + 1).trim() } }
        .filter { it.first.length <= 20 }
        .toMap()
}

data class InternetDbHost(
    val ip: String,
    val ports: List<Int>,
    val hostnames: List<String>,
    val cpes: List<String>,
    val tags: List<String>,
    val vulns: List<String>,
    val found: Boolean,
)

/**
 * Shodan InternetDB (https://internetdb.shodan.io): weekly updated, *passively* collected data about which ports and
 * services of a public IP are visible from the internet. A lookup does not touch the target. Free for
 * non-commercial use; not to be built into paid products (Shodan terms).
 */
object InternetDb {
    private val json = Json { ignoreUnknownKeys = true }

    fun url(ip: String): String {
        require(IpUtils.isValidIp(ip))
        return "https://internetdb.shodan.io/$ip"
    }

    fun parse(ip: String, httpStatus: Int, text: String): InternetDbHost {
        if (httpStatus == 404) return InternetDbHost(ip, emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), found = false)
        val o = json.parseToJsonElement(text).jsonObject
        fun list(key: String) = (o[key] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
        return InternetDbHost(
            ip = (o["ip"] as? JsonPrimitive)?.contentOrNull ?: ip,
            ports = (o["ports"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.longOrNull?.toInt() }.sorted(),
            hostnames = list("hostnames").take(50),
            cpes = list("cpes").take(50),
            tags = list("tags"),
            vulns = list("vulns").sorted().take(200),
            found = true,
        )
    }

    private fun JsonArray?.orEmpty() = this ?: JsonArray(emptyList())
}

/** Statistics helpers for the speed test. */
object SpeedMath {
    fun mbps(bytes: Long, nanos: Long): Double = if (nanos <= 0) 0.0 else round2(bytes * 8.0 / (nanos / 1e9) / 1_000_000.0)

    fun median(values: List<Double>): Double? {
        if (values.isEmpty()) return null
        val s = values.sorted()
        return if (s.size % 2 == 1) s[s.size / 2] else (s[s.size / 2 - 1] + s[s.size / 2]) / 2
    }

    fun percentile(values: List<Double>, p: Double): Double? {
        if (values.isEmpty()) return null
        val s = values.sorted()
        val idx = ((p / 100.0) * (s.size - 1)).coerceIn(0.0, (s.size - 1).toDouble())
        val lo = idx.toInt()
        val hi = minOf(lo + 1, s.size - 1)
        return s[lo] + (s[hi] - s[lo]) * (idx - lo)
    }

    fun round2(v: Double) = (v * 100).roundToLong() / 100.0

    /** Human readable data volume. */
    fun bytes(n: Long): String = when {
        n >= 1_000_000_000 -> "%.2f GB".format(n / 1e9)
        n >= 1_000_000 -> "%.1f MB".format(n / 1e6)
        n >= 1_000 -> "%.0f kB".format(n / 1e3)
        else -> "$n B"
    }
}
