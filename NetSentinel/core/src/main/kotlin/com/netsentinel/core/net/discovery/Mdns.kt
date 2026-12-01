package com.netsentinel.core.net.discovery

import com.netsentinel.core.model.MdnsServiceInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.dns.DnsCodec
import com.netsentinel.core.net.dns.DnsQuestion
import com.netsentinel.core.net.dns.DnsRecord
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import kotlin.random.Random

/** Host information aggregated from mDNS answers. */
data class MdnsHost(
    val addresses: MutableSet<String> = linkedSetOf(),
    val hostnames: MutableSet<String> = linkedSetOf(),
    val services: MutableList<MdnsServiceInfo> = mutableListOf(),
    var hinfo: String? = null,
)

/**
 * Multicast DNS / DNS-SD discovery (RFC 6762/6763).
 * Queries are sent from an ephemeral port, so responders answer with "legacy unicast" responses directly
 * to us. Port 5353 does not need to be bound (avoids conflicts with the system mDNS daemon).
 */
class MdnsDiscovery(private val ctx: ProbeContext, private val iface: String?) {

    companion object {
        val GROUP_V4: InetAddress = InetAddress.getByAddress(byteArrayOf(224.toByte(), 0, 0, 251.toByte()))
        const val PORT = 5353
        val COMMON_TYPES = listOf(
            "_services._dns-sd._udp.local", "_http._tcp.local", "_https._tcp.local", "_workstation._tcp.local",
            "_device-info._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local",
            "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local", "_pdl-datastream._tcp.local", "_scanner._tcp.local",
            "_uscan._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_googlecast._tcp.local", "_spotify-connect._tcp.local",
            "_sonos._tcp.local", "_hap._tcp.local", "_homekit._tcp.local", "_companion-link._tcp.local", "_sleep-proxy._udp.local",
            "_matter._tcp.local", "_matterc._udp.local", "_hue._tcp.local", "_home-assistant._tcp.local", "_esphomelib._tcp.local",
            "_mqtt._tcp.local", "_rfb._tcp.local", "_nfs._tcp.local", "_daap._tcp.local", "_adisk._tcp.local", "_amzn-wplay._tcp.local",
            "_androidtvremote2._tcp.local", "_nvstream._tcp.local", "_plexmediasvr._tcp.local", "_sftp._tcp.local", "_webdav._tcp.local",
            "_axis-video._tcp.local", "_onvif._tcp.local", "_rtsp._tcp.local", "_miio._udp.local", "_shelly._tcp.local",
        )
    }

    /** Active DNS-SD browse. Returns hosts keyed by IP address. */
    suspend fun browse(durationMs: Int = 3500): Map<String, MdnsHost> = withContext(Dispatchers.IO) {
        val socket = MulticastSocket(null as java.net.SocketAddress?)
        val records = ArrayList<DnsRecord>()
        val sources = HashMap<String, MutableList<DnsRecord>>()
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(0))
            socket.timeToLive = 255
            iface?.let { n -> runCatching { NetworkInterface.getByName(n)?.let { socket.networkInterface = it } } }
            val sendQuery = { names: List<String>, type: Int ->
                names.chunked(12).forEach { chunk ->
                    val q = DnsCodec.buildQuery(0, chunk.map { DnsQuestion(it, type, unicastResponse = true) }, recursionDesired = false)
                    runCatching { socket.send(DatagramPacket(q, q.size, GROUP_V4, PORT)) }
                    ctx.probes.incrementAndGet()
                }
            }
            sendQuery(COMMON_TYPES, DnsType.PTR)
            val deadline = System.currentTimeMillis() + durationMs
            val askedTypes = HashSet(COMMON_TYPES)
            var secondRoundDone = false
            val buf = ByteArray(9000)
            while (System.currentTimeMillis() < deadline) {
                socket.soTimeout = (deadline - System.currentTimeMillis()).toInt().coerceIn(1, 400)
                try {
                    val p = DatagramPacket(buf, buf.size)
                    socket.receive(p)
                    val src = IpUtils.inetToString(p.address)
                    val msg = runCatching { DnsCodec.parse(buf.copyOf(p.length)) }.getOrNull() ?: continue
                    if (!msg.isResponse) continue
                    records += msg.allRecords
                    sources.getOrPut(src) { mutableListOf() } += msg.allRecords
                } catch (e: SocketTimeoutException) {
                    // fall through
                }
                // Second round: query service types announced via _services._dns-sd._udp.
                if (!secondRoundDone && System.currentTimeMillis() > deadline - durationMs / 2) {
                    secondRoundDone = true
                    val newTypes = records.filter { it.type == DnsType.PTR && it.name.equals("_services._dns-sd._udp.local", true) }
                        .map { it.data }.filter { it.endsWith(".local", true) && it !in askedTypes }.distinct().take(40)
                    if (newTypes.isNotEmpty()) { askedTypes += newTypes; sendQuery(newTypes, DnsType.PTR) }
                }
            }
        } finally {
            socket.close()
        }
        aggregate(records, sources)
    }

    /** Unicast reverse lookup directly to a host's mDNS responder (RFC 6762 §5.5). */
    suspend fun reverseLookup(ip: String, timeoutMs: Int = 900): String? {
        val name = IpUtils.reverseName(ip) ?: return null
        val q = DnsCodec.buildQuery(Random.nextInt(1, 65535), listOf(DnsQuestion(name, DnsType.PTR)), recursionDesired = false)
        val r = runCatching { ctx.udp(ip, PORT, q, timeoutMs = timeoutMs, retries = 0) }.getOrNull() ?: return null
        for (resp in r.responses) {
            val msg = runCatching { DnsCodec.parse(resp) }.getOrNull() ?: continue
            msg.answers.firstOrNull { it.type == DnsType.PTR }?.data?.let { return it.removeSuffix(".") }
        }
        return null
    }

    private fun aggregate(records: List<DnsRecord>, sources: Map<String, List<DnsRecord>>): Map<String, MdnsHost> {
        val byHostname = HashMap<String, MutableSet<String>>() // hostname.local -> addresses
        for (r in records) {
            if (r.type == DnsType.A || r.type == DnsType.AAAA) byHostname.getOrPut(r.name.lowercase()) { linkedSetOf() } += r.data
        }
        val srv = records.filter { it.type == DnsType.SRV }.associateBy { it.name.lowercase() }
        val txt = records.filter { it.type == DnsType.TXT }.groupBy { it.name.lowercase() }
        val hinfo = records.filter { it.type == DnsType.HINFO }.associateBy { it.name.lowercase() }
        val instances = records.filter { it.type == DnsType.PTR && !it.name.startsWith("_services", true) && !it.name.endsWith(".arpa", true) }
        val hosts = HashMap<String, MdnsHost>()

        fun hostFor(ip: String) = hosts.getOrPut(ip) { MdnsHost() }.also { it.addresses += ip }

        for (inst in instances) {
            val instanceName = inst.data
            val s = srv[instanceName.lowercase()]
            val target = s?.srvTarget?.lowercase()
            val addrs = target?.let { byHostname[it] }.orEmpty()
            val txtMap = txt[instanceName.lowercase()].orEmpty().flatMap { it.txt }.mapNotNull { kv ->
                val i = kv.indexOf('=')
                if (i <= 0) null else kv.substring(0, i).lowercase().take(32) to (Text.sanitize(kv.substring(i + 1), 120) ?: "")
            }.toMap()
            val service = MdnsServiceInfo(
                instance = Text.sanitize(instanceName.substringBefore("." + inst.name).ifEmpty { instanceName }, 120) ?: instanceName,
                type = inst.name.removeSuffix(".local"),
                port = s?.srvPort,
                target = target,
                txt = txtMap,
            )
            val targets = addrs.ifEmpty {
                // Fall back to the source address of the packet that contained the SRV/PTR record.
                sources.filter { (_, recs) -> recs.any { it === inst } }.keys
            }
            for (ip in targets) {
                val h = hostFor(ip)
                if (h.services.none { it.instance == service.instance && it.type == service.type }) h.services += service
                target?.let { h.hostnames += it.removeSuffix(".") }
            }
        }
        for ((hn, addrs) in byHostname) {
            for (ip in addrs) {
                val h = hostFor(ip)
                h.hostnames += hn.removeSuffix(".")
                hinfo[hn]?.let { h.hinfo = it.data }
            }
        }
        // Responders that answered but whose records we could not attribute still count as present.
        for (src in sources.keys) hostFor(src)
        return hosts
    }
}

/** Passive listener for unsolicited multicast announcements (used in Passive Monitoring mode). */
class MulticastListener(private val group: String, private val port: Int, private val iface: String?) : AutoCloseable {
    private var socket: MulticastSocket? = null

    fun open(): Boolean = runCatching {
        val s = MulticastSocket(null as java.net.SocketAddress?)
        s.reuseAddress = true
        s.bind(InetSocketAddress(port))
        val addr = InetAddress.getByName(group) // literal IP, no DNS
        val ni = iface?.let { NetworkInterface.getByName(it) }
        if (ni != null) s.joinGroup(InetSocketAddress(addr, port), ni) else @Suppress("DEPRECATION") s.joinGroup(addr)
        socket = s
        true
    }.getOrDefault(false)

    /** Receives one datagram; returns (sourceIp, payload) or null on timeout. */
    fun receive(timeoutMs: Int): Pair<String, ByteArray>? {
        val s = socket ?: return null
        val buf = ByteArray(9000)
        return try {
            s.soTimeout = timeoutMs
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            IpUtils.inetToString(p.address) to buf.copyOf(p.length)
        } catch (e: SocketTimeoutException) {
            null
        }
    }

    override fun close() {
        runCatching { socket?.close() }
        socket = null
    }
}
