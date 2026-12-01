package com.netsentinel.core.net.discovery

import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.dns.DnsClass
import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsQuestion
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlin.random.Random

/** Unicast DNS helpers. Only DNS servers inside the authorised (local) scope are queried. */
object DnsLookup {

    suspend fun reverse(ctx: ProbeContext, server: String, ip: String, timeoutMs: Int = 900): String? {
        if (!ctx.guard.isAllowed(server)) return null
        val name = IpUtils.reverseName(ip) ?: return null
        val id = Random.nextInt(1, 65535)
        val q = DnsCodec.buildQuery(id, listOf(DnsQuestion(name, DnsType.PTR)))
        val res = runCatching { ctx.udp(server, 53, q, timeoutMs = timeoutMs, retries = 0) }.getOrNull() ?: return null
        for (r in res.responses) {
            val msg = runCatching { DnsCodec.parse(r) }.getOrNull() ?: continue
            if (msg.id != id || msg.rcode != 0) continue
            msg.answers.firstOrNull { it.type == DnsType.PTR }?.data?.let { return Text.sanitize(it.removeSuffix("."), 120) }
        }
        return null
    }

    /** CHAOS TXT version.bind – reveals the DNS server software/version on many routers (dnsmasq, BIND, Unbound). */
    suspend fun versionBind(ctx: ProbeContext, server: String, timeoutMs: Int = 1500): String? {
        val id = Random.nextInt(1, 65535)
        val q = DnsCodec.buildQuery(id, listOf(DnsQuestion("version.bind", DnsType.TXT, DnsClass.CH)))
        val res = runCatching { ctx.udp(server, 53, q, timeoutMs = timeoutMs, retries = 0) }.getOrNull() ?: return null
        for (r in res.responses) {
            val msg = runCatching { DnsCodec.parse(r) }.getOrNull() ?: continue
            if (msg.id != id || msg.rcode != 0) continue
            msg.answers.firstOrNull { it.type == DnsType.TXT }?.data?.let { return Text.sanitize(it, 120) }
        }
        return null
    }

    /** Simple liveness check of a DNS service (query for "localhost" A record). */
    suspend fun isDnsServer(ctx: ProbeContext, server: String, timeoutMs: Int = 1200): Boolean {
        val id = Random.nextInt(1, 65535)
        val q = DnsCodec.buildQuery(id, listOf(DnsQuestion("localhost", DnsType.A)))
        val res = runCatching { ctx.udp(server, 53, q, timeoutMs = timeoutMs, retries = 0) }.getOrNull() ?: return false
        return res.responses.any { r -> runCatching { DnsCodec.parse(r).id == id }.getOrDefault(false) }
    }
}
