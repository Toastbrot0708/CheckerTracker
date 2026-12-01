package com.netsentinel.core.net.discovery

import com.netsentinel.core.model.WsdInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.MiniXml
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.util.UUID

/** WS-Discovery (UDP 3702) – finds Windows hosts, network printers/scanners and ONVIF cameras. */
class WsDiscovery(private val ctx: ProbeContext, private val iface: String?) {

    companion object {
        val GROUP: InetAddress = InetAddress.getByAddress(byteArrayOf(239.toByte(), 255.toByte(), 255.toByte(), 250.toByte()))
        const val PORT = 3702

        fun probeMessage(id: String): String = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:$id</wsa:MessageID></soap:Header>
<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"""

        fun parse(xml: String): WsdInfo? {
            val root = MiniXml.parse(xml) ?: return null
            val matches = root.findAll("ProbeMatch") + root.findAll("Hello")
            if (matches.isEmpty()) return null
            val types = matches.flatMap { m -> m.childText("Types")?.split(Regex("\\s+")).orEmpty() }.filter { it.isNotBlank() }.distinct()
            val xaddrs = matches.flatMap { m -> m.childText("XAddrs")?.split(Regex("\\s+")).orEmpty() }.filter { it.isNotBlank() }.distinct()
            val scopes = matches.flatMap { m -> m.childText("Scopes")?.split(Regex("\\s+")).orEmpty() }.filter { it.isNotBlank() }.distinct()
            return WsdInfo(types.mapNotNull { Text.sanitize(it, 120) }, xaddrs.mapNotNull { Text.sanitize(it, 200) }.take(10), scopes.mapNotNull { Text.sanitize(it, 200) }.take(30))
        }
    }

    suspend fun probe(durationMs: Int = 3000): Map<String, WsdInfo> = withContext(Dispatchers.IO) {
        val out = HashMap<String, WsdInfo>()
        val socket = MulticastSocket(null as java.net.SocketAddress?)
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(0))
            socket.timeToLive = 1
            iface?.let { n -> runCatching { NetworkInterface.getByName(n)?.let { socket.networkInterface = it } } }
            val msg = probeMessage(UUID.randomUUID().toString()).toByteArray(Charsets.UTF_8)
            repeat(2) {
                runCatching { socket.send(DatagramPacket(msg, msg.size, GROUP, PORT)) }
                ctx.probes.incrementAndGet()
            }
            val deadline = System.currentTimeMillis() + durationMs
            val buf = ByteArray(16384)
            while (System.currentTimeMillis() < deadline) {
                socket.soTimeout = (deadline - System.currentTimeMillis()).toInt().coerceIn(1, 500)
                try {
                    val p = DatagramPacket(buf, buf.size)
                    socket.receive(p)
                    val ip = IpUtils.inetToString(p.address)
                    val info = parse(String(buf, 0, p.length, Charsets.UTF_8)) ?: continue
                    val prev = out[ip]
                    out[ip] = if (prev == null) info else WsdInfo(
                        (prev.types + info.types).distinct(), (prev.xaddrs + info.xaddrs).distinct(), (prev.scopes + info.scopes).distinct(),
                    )
                } catch (e: SocketTimeoutException) {
                    // until deadline
                }
            }
        } finally {
            socket.close()
        }
        out
    }
}
