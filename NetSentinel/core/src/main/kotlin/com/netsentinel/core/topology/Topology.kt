package com.netsentinel.core.topology

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.DiscoveryMethod
import com.netsentinel.core.model.EdgeKind
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.NodeKind
import com.netsentinel.core.model.Topology
import com.netsentinel.core.model.TopologyEdge
import com.netsentinel.core.model.TopologyNode
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Builds the *logical* topology. Only facts measurable from the phone are drawn as proven edges:
 *  - layer-3 membership of devices in on-link subnets (they answered ARP/ICMP/TCP/multicast on the local link),
 *  - the default gateway (routing table),
 *  - the phone's Wi-Fi association with its access point (BSSID).
 * Everything else (which AP/switch a device is attached to, mesh repeaters, paths to remote subnets)
 * is marked as inferred. Physical cabling cannot be determined and is never shown as fact.
 */
object TopologyBuilder {

    const val INTERNET = "internet"
    fun subnetId(s: String) = "subnet:$s"
    fun deviceId(key: String) = "dev:$key"

    fun build(devices: List<Device>, network: NetworkInfo, internetValidated: Boolean): Topology {
        val nodes = ArrayList<TopologyNode>()
        val edges = ArrayList<TopologyEdge>()
        val notes = ArrayList<String>()
        val subnets = devices.mapNotNull { it.subnet }.distinct().sorted()
        val gateways = devices.filter { DeviceRole.GATEWAY in it.roles }

        if (network.gateways.isNotEmpty()) nodes += TopologyNode(INTERNET, "Internet / WAN", NodeKind.INTERNET)
        subnets.forEach { nodes += TopologyNode(subnetId(it), it, NodeKind.SUBNET, subnet = it) }
        devices.forEach { d -> nodes += TopologyNode(deviceId(d.key), d.displayName, NodeKind.DEVICE, d.key, d.subnet) }

        for (g in gateways) {
            edges += TopologyEdge(INTERNET, deviceId(g.key), if (internetValidated) EdgeKind.PROVEN else EdgeKind.INFERRED,
                if (internetValidated) "Standardroute über ${g.primaryAddress}; Android meldet validierte Internetverbindung" else "Standardroute über ${g.primaryAddress} (Internetzugang nicht validiert)")
        }
        val onLink = network.ipv4Subnet
        for (d in devices) {
            val sn = d.subnet ?: continue
            val sid = subnetId(sn)
            val local = sn == onLink
            val methods = d.discoveredBy
            val proven = local && methods.any { it in setOf(DiscoveryMethod.ARP, DiscoveryMethod.ICMP, DiscoveryMethod.TCP_PING, DiscoveryMethod.MDNS, DiscoveryMethod.SSDP, DiscoveryMethod.NETBIOS, DiscoveryMethod.WS_DISCOVERY, DiscoveryMethod.SELF, DiscoveryMethod.ROUTE, DiscoveryMethod.PASSIVE, DiscoveryMethod.ICMPV6_MULTICAST, DiscoveryMethod.NMAP) }
            edges += TopologyEdge(sid, deviceId(d.key), if (proven) EdgeKind.PROVEN else EdgeKind.INFERRED,
                when {
                    DeviceRole.THIS_DEVICE in d.roles -> "Eigene Schnittstelle ${network.interfaceName ?: ""} in $sn"
                    proven -> "Direkt im Subnetz erreichbar (${methods.take(3).joinToString { it.label }})"
                    !local -> "Geroutetes Subnetz – Pfad über Router angenommen"
                    else -> "Zugehörigkeit vermutet"
                })
        }
        for (sn in subnets.filter { it != onLink }) {
            val gw = gateways.firstOrNull()
            if (gw != null) edges += TopologyEdge(deviceId(gw.key), subnetId(sn), EdgeKind.INFERRED, "Anderes Subnetz, vermutlich über ${gw.primaryAddress} geroutet")
        }
        // Wi-Fi access point
        val wifi = network.wifi
        val self = devices.firstOrNull { DeviceRole.THIS_DEVICE in it.roles }
        if (wifi?.bssid != null && self != null) {
            val apDevice = devices.firstOrNull { DeviceRole.WIFI_AP in it.roles }
            if (apDevice != null) {
                edges += TopologyEdge(deviceId(self.key), deviceId(apDevice.key), EdgeKind.INFERRED,
                    "WLAN-Verbindung zu BSSID ${wifi.bssid}; Zuordnung zu ${apDevice.primaryAddress} per MAC-Ähnlichkeit vermutet")
            } else {
                val apId = "ap:${wifi.bssid}"
                nodes += TopologyNode(apId, "WLAN-AP ${wifi.ssid ?: ""}".trim(), NodeKind.ACCESS_POINT_VIRTUAL, subnet = self.subnet)
                edges += TopologyEdge(deviceId(self.key), apId, EdgeKind.PROVEN, "WLAN-Assoziation mit BSSID ${wifi.bssid}")
                self.subnet?.let { edges += TopologyEdge(apId, subnetId(it), EdgeKind.INFERRED, "Access Point überbrückt WLAN ins LAN (angenommen)") }
            }
            wifi.otherBssidsSameSsid.take(6).forEach { b ->
                val id = "ap:$b"
                if (nodes.none { it.id == id }) {
                    nodes += TopologyNode(id, "Weiterer AP (${wifi.ssid ?: "gleiche SSID"})", NodeKind.ACCESS_POINT_VIRTUAL, subnet = self.subnet)
                    self.subnet?.let { edges += TopologyEdge(id, subnetId(it), EdgeKind.INFERRED, "Gleiche SSID, BSSID $b – Mesh/Repeater vermutet") }
                }
            }
        }
        notes += "Durchgezogene Linien: logisch nachgewiesene Verbindung (Routing, WLAN-Assoziation, Antwort im lokalen Subnetz)."
        notes += "Gestrichelte Linien: Vermutung. Die physische Verkabelung (Switch-Ports, an welchem AP ein Gerät hängt) ist ohne Zugriff auf Switch-/AP-Verwaltung nicht ermittelbar."
        if (devices.any { it.type.value == DeviceType.SWITCH }) notes += "Als Switch klassifizierte Geräte sind nur über ihre Verwaltungsadresse bekannt – angeschlossene Geräte können nicht zugeordnet werden."
        return Topology(nodes, edges.distinctBy { listOf(it.from, it.to).sorted() }, notes)
    }
}

data class NodePos(val x: Float, val y: Float)

/** Deterministic radial layout grouped by subnet, followed by light collision relaxation. */
object TopologyLayout {

    private fun typeOrder(t: DeviceType) = when (t) {
        DeviceType.ROUTER, DeviceType.FIREWALL -> 0
        DeviceType.ACCESS_POINT, DeviceType.SWITCH -> 1
        DeviceType.SERVER, DeviceType.NAS, DeviceType.VIRTUAL -> 2
        DeviceType.COMPUTER, DeviceType.THIS_DEVICE -> 3
        DeviceType.SMARTPHONE, DeviceType.TABLET -> 4
        DeviceType.PRINTER, DeviceType.VOIP -> 5
        DeviceType.TV, DeviceType.MEDIA_PLAYER, DeviceType.SPEAKER, DeviceType.GAME_CONSOLE -> 6
        DeviceType.CAMERA, DeviceType.SMART_HOME_HUB, DeviceType.IOT -> 7
        DeviceType.UNKNOWN -> 8
    }

    fun layout(topology: Topology, devices: List<Device>, spacing: Float = 112f): Map<String, NodePos> {
        val pos = LinkedHashMap<String, NodePos>()
        val byKey = devices.associateBy { it.key }
        val subnets = topology.nodes.filter { it.kind == NodeKind.SUBNET }
        val gatewayKeys = devices.filter { DeviceRole.GATEWAY in it.roles }.map { TopologyBuilder.deviceId(it.key) }.toSet()
        var cursorX = 0f
        val ringGap = spacing * 1.15f
        val hubY = 0f
        for (sn in subnets) {
            val members = topology.nodes.filter { it.kind == NodeKind.DEVICE && it.subnet == sn.subnet && it.id !in gatewayKeys } +
                topology.nodes.filter { it.kind == NodeKind.ACCESS_POINT_VIRTUAL && it.subnet == sn.subnet }
            val sorted = members.sortedWith(compareBy({ n -> n.deviceKey?.let { byKey[it]?.type?.value }?.let { typeOrder(it) } ?: 1 }, { it.label }))
            // ring capacities
            val rings = ArrayList<List<com.netsentinel.core.model.TopologyNode>>()
            var idx = 0
            var r = 1
            while (idx < sorted.size) {
                val radius = ringGap * (r + 0.6f)
                val cap = max(6, (2 * PI * radius / spacing).toInt())
                rings += sorted.subList(idx, minOf(sorted.size, idx + cap))
                idx += cap; r++
            }
            val outer = ringGap * (rings.size + 0.6f)
            val cx = cursorX + outer + spacing
            pos[sn.id] = NodePos(cx, hubY)
            rings.forEachIndexed { ri, ring ->
                val radius = ringGap * (ri + 1 + 0.6f)
                // leave a gap at the top for the gateway/internet connection
                val start = -PI / 2 + 0.45
                val sweep = 2 * PI - 0.9
                ring.forEachIndexed { i, n ->
                    val a = start + sweep * (if (ring.size == 1) 0.5 else i.toDouble() / (ring.size - 1).coerceAtLeast(1))
                    pos[n.id] = NodePos((cx + radius * cos(a)).toFloat(), (hubY + radius * sin(a)).toFloat())
                }
            }
            cursorX = cx + outer + spacing
        }
        val firstHub = subnets.firstOrNull()?.let { pos[it.id] } ?: NodePos(0f, 0f)
        // highest ring around the first hub → place gateway(s) and the internet node above it
        val firstHubTop = pos.filterKeys { it != subnets.firstOrNull()?.id }.values
            .filter { kotlin.math.abs(it.x - firstHub.x) < ringGap * 6 }.minOfOrNull { it.y } ?: (firstHub.y - ringGap)
        val gwY = minOf(firstHub.y - ringGap * 1.2f, firstHubTop - ringGap * 0.95f)
        val gws = topology.nodes.filter { it.id in gatewayKeys }
        gws.forEachIndexed { i, g -> pos[g.id] = NodePos(firstHub.x + (i - (gws.size - 1) / 2f) * spacing * 1.4f, gwY) }
        topology.nodes.firstOrNull { it.kind == NodeKind.INTERNET }?.let { pos[it.id] = NodePos(firstHub.x, gwY - ringGap * 1.25f) }
        // Nodes without position (e.g. subnets of remote networks)
        topology.nodes.filter { it.id !in pos }.forEachIndexed { i, n -> pos[n.id] = NodePos(firstHub.x + (i + 1) * spacing, firstHub.y - ringGap * 2f) }
        relax(pos, spacing * 0.8f)
        return pos
    }

    private fun relax(pos: MutableMap<String, NodePos>, minDist: Float) {
        val keys = pos.keys.toList()
        repeat(40) {
            var moved = false
            for (i in keys.indices) for (j in i + 1 until keys.size) {
                val a = pos[keys[i]]!!; val b = pos[keys[j]]!!
                val dx = b.x - a.x; val dy = b.y - a.y
                val d = sqrt(dx * dx + dy * dy)
                if (d < minDist) {
                    val push = (minDist - d) / 2f + 0.5f
                    val ux = if (d < 0.01f) 1f else dx / d
                    val uy = if (d < 0.01f) 0f else dy / d
                    pos[keys[i]] = NodePos(a.x - ux * push, a.y - uy * push)
                    pos[keys[j]] = NodePos(b.x + ux * push, b.y + uy * push)
                    moved = true
                }
            }
            if (!moved) return
        }
    }
}
