package com.netsentinel.core.report

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.util.IpUtils
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Pseudonymises sensitive network data before export:
 *  - IPv4 /24 blocks → documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, then 10.255.x.0/24),
 *    host part preserved so the structure stays understandable,
 *  - IPv6 addresses → 2001:db8:<n>:: with sequential interface IDs,
 *  - MAC addresses → vendor prefix (OUI) kept, NIC part replaced (fully replaced for randomised MACs),
 *  - host names, NetBIOS/SMB names, mDNS instance names, UPnP friendly names, SSID/BSSID, certificate names, user labels
 *    → neutral pseudonyms (e.g. "computer-3"), e-mail addresses → "user@example.invalid".
 * The mapping is kept in memory only and never exported.
 */
object Anonymizer {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    data class Result(val scan: ScanResult, val replacements: Int)

    fun anonymize(scan: ScanResult): Result {
        val map = LinkedHashMap<String, String>()
        // --- IPv4 blocks
        val v4 = (scan.devices.flatMap { listOfNotNull(it.ipv4) } + scan.network.gateways + scan.network.dnsServers +
            listOfNotNull(scan.network.ipv4Address, scan.network.dhcpServer) + scan.findings.mapNotNull { it.ip }).filter { IpUtils.isValidIpv4(it) }.distinct()
        val blocks = LinkedHashMap<String, String>()
        val docBlocks = listOf("192.0.2", "198.51.100", "203.0.113")
        for (ip in v4.sortedBy { IpUtils.sortKey(it) }) {
            val b = ip.substringBeforeLast('.')
            if (b !in blocks) blocks[b] = docBlocks.getOrNull(blocks.size) ?: "10.255.${blocks.size}"
            map[ip] = blocks[b] + "." + ip.substringAfterLast('.')
        }
        scan.network.ipv4Subnet?.let { s -> val b = s.substringBeforeLast('.'); blocks[b]?.let { map[s] = it + "." + s.substringAfterLast('.') } }
        scan.scope.targets.forEach { t -> val b = t.substringBeforeLast('.'); if (t.count { it == '.' } == 3) blocks[b]?.let { map[t] = it + "." + t.substringAfterLast('.') } }
        // --- IPv6
        var v6n = 0
        val v6 = (scan.devices.flatMap { it.ipv6 } + scan.network.ipv6Addresses.map { it.substringBefore('/') } + scan.network.ipv6Prefixes.map { it.substringBefore('/') }).distinct()
        for (a in v6) if (a !in map) map[a] = if (IpUtils.isLinkLocalIpv6(a)) "fe80::${++v6n}" else "2001:db8::${++v6n}"
        // --- MACs
        var macN = 0
        val macs = (scan.devices.mapNotNull { it.mac } + listOfNotNull(scan.network.ownMac, scan.network.wifi?.bssid) + scan.network.wifi?.otherBssidsSameSsid.orEmpty()).mapNotNull { IpUtils.normalizeMac(it) }.distinct()
        for (m in macs) {
            val n = ++macN
            val tail = "%02x:%02x:%02x".format(0, (n shr 8) and 0xFF, n and 0xFF)
            map[m] = if (IpUtils.isLocallyAdministered(m)) "02:00:00:$tail" else m.substring(0, 8) + ":" + tail
            map[m.uppercase()] = map[m]!!.uppercase()
            map[m.replace(":", "-")] = map[m]!!.replace(":", "-")
        }
        // --- names
        val counters = HashMap<String, Int>()
        fun pseudo(type: DeviceType): String {
            val base = when (type) {
                DeviceType.ROUTER, DeviceType.FIREWALL -> "router"; DeviceType.ACCESS_POINT -> "accesspoint"; DeviceType.SWITCH -> "switch"
                DeviceType.SERVER, DeviceType.VIRTUAL -> "server"; DeviceType.NAS -> "nas"; DeviceType.COMPUTER -> "computer"
                DeviceType.SMARTPHONE -> "smartphone"; DeviceType.TABLET -> "tablet"; DeviceType.PRINTER -> "printer"; DeviceType.CAMERA -> "camera"
                DeviceType.TV, DeviceType.MEDIA_PLAYER -> "media"; DeviceType.SPEAKER -> "speaker"; DeviceType.GAME_CONSOLE -> "console"
                DeviceType.SMART_HOME_HUB -> "smarthome"; DeviceType.IOT -> "iot"; DeviceType.VOIP -> "voip"; DeviceType.THIS_DEVICE -> "scanner-phone"
                DeviceType.UNKNOWN -> "device"
            }
            val n = (counters[base] ?: 0) + 1
            counters[base] = n
            return "$base-$n"
        }
        for (d in scan.devices) {
            val p = pseudo(d.type.value)
            for (name in sensitiveNames(d)) {
                if (name.length >= 3 && name !in map && name != "Dieses Smartphone") {
                    map[name] = if (name.contains('.')) "$p.example.internal" else p
                }
            }
        }
        scan.network.wifi?.ssid?.let { if (it.length >= 2) map[it] = "WLAN-1" }
        scan.network.domain?.let { if (it.length >= 3) map[it] = "example.internal" }
        // --- apply on the JSON tree: addresses everywhere, names everywhere except generic explanatory texts
        val tree = json.encodeToJsonElement(ScanResult.serializer(), scan)
        val addrRules = map.entries.filter { isAddress(it.key) }.sortedByDescending { it.key.length }.map { (k, v) -> addressRegex(k) to v }
        val nameRules = map.entries.filter { !isAddress(it.key) && it.key.length >= 4 && it.key.lowercase() !in GENERIC }
            .sortedByDescending { it.key.length }.map { (k, v) -> Regex("(?i)(?<![A-Za-z0-9_-])" + Regex.escape(k) + "(?![A-Za-z0-9_-])") to v }
        var count = 0
        fun apply(text: String, names: Boolean): String {
            var t = text
            for ((rx, v) in addrRules) t = rx.replace(t) { count++; Regex.escapeReplacement(v) }
            if (names) for ((rx, v) in nameRules) t = rx.replace(t) { count++; Regex.escapeReplacement(v) }
            return EMAIL.replace(t) { count++; "user@example.invalid" }
        }
        fun walk(e: JsonElement, key: String?): JsonElement = when (e) {
            is JsonObject -> JsonObject(e.mapValues { (k, v) -> walk(v, k) })
            is JsonArray -> JsonArray(e.map { walk(it, key) })
            is JsonPrimitive -> if (e.isString) JsonPrimitive(apply(e.content, key !in NO_NAME_KEYS)) else e
            else -> e
        }
        val out = json.decodeFromJsonElement(ScanResult.serializer(), walk(tree, null))
        return Result(out.copy(scope = out.scope.copy(note = out.scope.note?.let { "dokumentiert (für die Weitergabe entfernt)" }), limitations = out.limitations + "Dieser Bericht wurde anonymisiert: IP-/MAC-Adressen, Namen und SSIDs sind durch Pseudonyme ersetzt (Dokumentations-Adressbereiche nach RFC 5737/3849). Freitext-Banner können weitere identifizierende Angaben enthalten."), count)
    }

    private val EMAIL = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")

    /** Keys of generic explanatory texts in which host names are not replaced (avoids mangling advice texts). */
    private val NO_NAME_KEYS = setOf("description", "summary", "steps", "updates", "configChanges", "alternatives", "verification", "explanation", "url", "disclaimer", "urgency", "mappingReliability", "prerequisites", "impact")

    /** Names that are too generic to be treated as identifying. */
    private val GENERIC = setOf("router", "gateway", "android", "iphone", "ipad", "localhost", "fritz", "fritz.box", "speedport", "printer", "camera", "server", "desktop", "laptop",
        "workgroup", "local", "home", "homepod", "chromecast", "raspberrypi", "unknown", "device", "dieses smartphone", "easybox", "repeater", "mesh")

    private fun isAddress(k: String) = IpUtils.isValidIpv4(k) || IpUtils.isValidIpv6(k) || (k.contains('/') && k.count { it == '.' } == 3) || (k.length == 17 && k.count { it == ':' || it == '-' } == 5)

    private fun addressRegex(k: String): Regex = when {
        k.length == 17 && k.count { it == ':' || it == '-' } == 5 -> Regex("(?i)(?<![0-9A-Fa-f:])" + Regex.escape(k) + "(?![0-9A-Fa-f])")
        IpUtils.isValidIpv6(k) -> Regex("(?i)(?<![0-9A-Fa-f:])" + Regex.escape(k) + "(?![0-9A-Fa-f:])")
        else -> Regex("(?<![0-9.])" + Regex.escape(k) + "(?![0-9]|\\.[0-9])")
    }

    private fun sensitiveNames(d: Device): List<String> = buildList {
        addAll(d.hostnames.map { it.name })
        d.userLabel?.let { add(it) }
        d.netbios?.computerName?.let { add(it) }
        d.netbios?.workgroup?.takeIf { !it.equals("WORKGROUP", true) }?.let { add(it) }
        d.upnp?.friendlyName?.let { add(it) }
        d.mdns.forEach { add(it.instance); it.target?.let { t -> add(t.removeSuffix(".local")); add(t) } }
        d.services.forEach { s ->
            s.smb?.let { m -> listOfNotNull(m.netbiosComputerName, m.dnsComputerName, m.dnsDomainName, m.netbiosDomainName?.takeIf { !it.equals("WORKGROUP", true) }).forEach { add(it) } }
            s.tls?.certificate?.let { c ->
                Regex("CN=([^,]+)").find(c.subject)?.groupValues?.get(1)?.let { cn -> if (!IpUtils.isValidIp(cn)) add(cn) }
                c.subjectAltNames.filter { !IpUtils.isValidIp(it) && it.contains('.') }.forEach { add(it) }
            }
        }
        d.hostnames.map { it.name.substringBefore('.') }.filter { it.length >= 3 }.forEach { add(it) }
    }.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
}
