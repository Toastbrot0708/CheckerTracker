package com.netsentinel.core.net.discovery

import com.netsentinel.core.model.UpnpInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.http.RawHttp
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
import java.net.URI

data class SsdpResponse(
    val ip: String,
    val location: String?,
    val server: String?,
    val st: String?,
    val usn: String?,
)

/** SSDP (UPnP discovery, UDP 239.255.255.250:1900) + safe retrieval of UPnP device descriptions. */
class SsdpDiscovery(private val ctx: ProbeContext, private val iface: String?) {

    companion object {
        val GROUP: InetAddress = InetAddress.getByAddress(byteArrayOf(239.toByte(), 255.toByte(), 255.toByte(), 250.toByte()))
        const val PORT = 1900

        fun parseHeaders(text: String): Map<String, String> = text.split("\r\n", "\n").drop(1).mapNotNull { l ->
            val i = l.indexOf(':')
            if (i <= 0) null else l.substring(0, i).trim().uppercase() to l.substring(i + 1).trim()
        }.toMap()
    }

    suspend fun search(durationMs: Int = 3000): List<SsdpResponse> = withContext(Dispatchers.IO) {
        val out = ArrayList<SsdpResponse>()
        val socket = MulticastSocket(null as java.net.SocketAddress?)
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(0))
            socket.timeToLive = 2
            iface?.let { n -> runCatching { NetworkInterface.getByName(n)?.let { socket.networkInterface = it } } }
            for (st in listOf("ssdp:all", "upnp:rootdevice", "urn:schemas-upnp-org:device:InternetGatewayDevice:1")) {
                val msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: $st\r\nUSER-AGENT: ${RawHttp.USER_AGENT}\r\n\r\n"
                val b = msg.toByteArray(Charsets.US_ASCII)
                runCatching { socket.send(DatagramPacket(b, b.size, GROUP, PORT)) }
                ctx.probes.incrementAndGet()
            }
            val deadline = System.currentTimeMillis() + durationMs
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < deadline) {
                socket.soTimeout = (deadline - System.currentTimeMillis()).toInt().coerceIn(1, 500)
                try {
                    val p = DatagramPacket(buf, buf.size)
                    socket.receive(p)
                    val text = String(buf, 0, p.length, Charsets.ISO_8859_1)
                    if (!text.startsWith("HTTP/1.1 200", ignoreCase = true) && !text.startsWith("NOTIFY", true)) continue
                    val h = parseHeaders(text)
                    out += SsdpResponse(IpUtils.inetToString(p.address), h["LOCATION"], Text.sanitize(h["SERVER"], 200), h["ST"] ?: h["NT"], h["USN"])
                } catch (e: SocketTimeoutException) {
                    // continue until deadline
                }
            }
        } finally {
            socket.close()
        }
        out.distinctBy { listOf(it.ip, it.location, it.st, it.usn) }
    }

    /** Fetches and parses the device description from LOCATION (only for in-scope IP literals). */
    suspend fun describe(responses: List<SsdpResponse>): Map<String, UpnpInfo> {
        val byIp = responses.groupBy { it.ip }
        val result = HashMap<String, UpnpInfo>()
        for ((ip, list) in byIp) {
            if (!ctx.guard.isAllowed(ip)) continue
            val server = list.firstNotNullOfOrNull { it.server }
            val sts = list.mapNotNull { it.st }.distinct().take(30)
            val location = list.mapNotNull { it.location }.firstOrNull { loc ->
                val host = runCatching { URI(loc).host?.removePrefix("[")?.removeSuffix("]") }.getOrNull()
                host != null && IpUtils.isValidIp(host) && host == ip
            }
            var info = UpnpInfo(server = server, location = location, searchTargets = sts)
            if (location != null) {
                val resp = RawHttp.fetchUrl(ctx, location, 131072)
                if (resp != null && resp.statusCode == 200) info = parseDescription(resp.bodyText(), info)
            }
            result[ip] = info
        }
        return result
    }

    fun parseDescription(xml: String, base: UpnpInfo): UpnpInfo {
        val root = MiniXml.parse(xml) ?: return base
        val device = root.findFirst("device") ?: return base
        fun t(n: String) = device.childText(n)?.let { Text.sanitize(it, 160) }
        val services = root.findAll("serviceType").mapNotNull { it.text.takeIf { s -> s.isNotEmpty() } }.distinct().take(40)
        val fw = t("firmwareVersion") ?: t("softwareVersion")
        return base.copy(
            deviceType = t("deviceType"),
            friendlyName = t("friendlyName"),
            manufacturer = t("manufacturer"),
            modelName = t("modelName"),
            modelNumber = t("modelNumber"),
            modelDescription = t("modelDescription"),
            presentationUrl = t("presentationURL"),
            firmwareVersion = fw,
            serviceTypes = services,
        )
    }
}
