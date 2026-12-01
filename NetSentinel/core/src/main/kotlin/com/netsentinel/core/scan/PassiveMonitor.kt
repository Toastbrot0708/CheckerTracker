package com.netsentinel.core.scan

import com.netsentinel.core.model.MdnsServiceInfo
import com.netsentinel.core.net.ScopeGuard
import com.netsentinel.core.net.discovery.MulticastListener
import com.netsentinel.core.net.discovery.SsdpDiscovery
import com.netsentinel.core.net.discovery.WsDiscovery
import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

data class PassiveEvent(
    val ip: String,
    val source: String,
    val name: String? = null,
    val mac: String? = null,
    val mdns: List<MdnsServiceInfo>? = null,
    val ssdpServer: String? = null,
)

/**
 * Passive monitoring: never transmits packets. It only
 *  - listens to unsolicited mDNS announcements (224.0.0.251:5353),
 *  - listens to SSDP NOTIFY messages (239.255.255.250:1900),
 *  - listens to WS-Discovery Hello messages (239.255.255.250:3702),
 *  - periodically reads the kernel neighbour table (root; reading it sends nothing).
 */
class PassiveMonitor(private val env: ScanEnvironment, private val guard: ScopeGuard, private val iface: String?) {

    suspend fun run(durationMs: Long, onEvent: (PassiveEvent) -> Unit) {
        val lock = env.acquireMulticast()
        try {
            withTimeoutOrNull(durationMs) {
                coroutineScope {
                    launch { listen("224.0.0.251", 5353, "mDNS-Ankündigung", onEvent, ::parseMdns) }
                    launch { listen("239.255.255.250", 1900, "SSDP-NOTIFY", onEvent, ::parseSsdp) }
                    launch { listen("239.255.255.250", 3702, "WS-Discovery Hello", onEvent, ::parseWsd) }
                    launch {
                        val seen = HashSet<String>()
                        while (isActive) {
                            val entries = runCatching { env.privileged?.neighborTable() ?: env.neighborsUnprivileged() }.getOrDefault(emptyList())
                            for (e in entries) {
                                if (!e.reachable || !guard.isAllowed(e.ip) || !IpUtils.isValidIpv4(e.ip)) continue
                                if (seen.add(e.ip + e.mac)) onEvent(PassiveEvent(e.ip, "Nachbartabelle", mac = e.mac))
                            }
                            delay(20_000)
                        }
                    }
                }
            }
        } finally {
            runCatching { lock.close() }
        }
    }

    private suspend fun listen(group: String, port: Int, label: String, onEvent: (PassiveEvent) -> Unit, parse: (String, ByteArray) -> PassiveEvent?) = withContext(Dispatchers.IO) {
        val l = MulticastListener(group, port, iface)
        if (!l.open()) {
            env.log("$label: Port $port konnte nicht gebunden werden (vom System belegt) – Quelle übersprungen.")
            return@withContext
        }
        l.use {
            while (isActive) {
                val (ip, data) = it.receive(1000) ?: continue
                if (!guard.isAllowed(ip)) continue
                parse(ip, data)?.let { ev -> onEvent(ev.copy(source = label)) }
            }
        }
    }

    private fun parseMdns(ip: String, data: ByteArray): PassiveEvent? {
        val msg = runCatching { DnsCodec.parse(data) }.getOrNull() ?: return null
        if (!msg.isResponse) return null
        val host = msg.allRecords.firstOrNull { it.type == DnsType.A || it.type == DnsType.AAAA }?.name?.removeSuffix(".local")
        val services = msg.allRecords.filter { it.type == DnsType.PTR && !it.name.endsWith(".arpa") && !it.name.startsWith("_services") }
            .map { MdnsServiceInfo(instance = Text.sanitize(it.data, 100) ?: it.data, type = it.name.removeSuffix(".local")) }
        return PassiveEvent(ip, "mDNS", name = host?.let { Text.sanitize(it, 80) }, mdns = services.takeIf { it.isNotEmpty() })
    }

    private fun parseSsdp(ip: String, data: ByteArray): PassiveEvent? {
        val text = String(data, Charsets.ISO_8859_1)
        if (!text.startsWith("NOTIFY", true)) return null
        val h = SsdpDiscovery.parseHeaders(text)
        return PassiveEvent(ip, "SSDP", ssdpServer = Text.sanitize(h["SERVER"], 160))
    }

    private fun parseWsd(ip: String, data: ByteArray): PassiveEvent? {
        val info = WsDiscovery.parse(String(data, Charsets.UTF_8)) ?: return null
        val name = info.scopes.firstNotNullOfOrNull { Regex("Computer:([^/]+)").find(it)?.groupValues?.get(1) }
        return PassiveEvent(ip, "WSD", name = name)
    }
}
