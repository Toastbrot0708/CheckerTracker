package com.netsentinel.core.wireless

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceType
import kotlinx.serialization.Serializable

/** Manufacturers whose products are (almost) exclusively cameras / video surveillance. */
object CameraVendors {
    private val VENDORS: List<Triple<String, String, Confidence>> = listOf(
        Triple("hikvision", "Hikvision", Confidence.HIGH), Triple("ezviz", "EZVIZ", Confidence.HIGH),
        Triple("dahua technology", "Dahua", Confidence.HIGH), Triple("zhejiang dahua", "Dahua", Confidence.HIGH),
        Triple("reolink", "Reolink", Confidence.HIGH), Triple("axis communications", "Axis", Confidence.HIGH),
        Triple("hanwha vision", "Hanwha Vision", Confidence.HIGH), Triple("hanwha techwin", "Hanwha Techwin", Confidence.HIGH),
        Triple("uniview", "Uniview", Confidence.HIGH), Triple("vivotek", "Vivotek", Confidence.HIGH), Triple("mobotix", "Mobotix", Confidence.HIGH),
        Triple("foscam", "Foscam", Confidence.HIGH), Triple("amcrest", "Amcrest", Confidence.HIGH), Triple("wyze labs", "Wyze", Confidence.HIGH),
        Triple("arlo technolog", "Arlo", Confidence.HIGH), Triple("blink by amazon", "Blink", Confidence.HIGH), Triple("blink services", "Blink", Confidence.HIGH),
        Triple("lorex technology", "Lorex", Confidence.HIGH), Triple("swann communications", "Swann", Confidence.HIGH), Triple("zmodo", "Zmodo", Confidence.HIGH),
        Triple("sunell", "Sunell", Confidence.HIGH), Triple("tiandy", "Tiandy", Confidence.HIGH), Triple("raysharp", "Raysharp", Confidence.HIGH),
        Triple("verkada", "Verkada", Confidence.HIGH), Triple("avigilon", "Avigilon", Confidence.HIGH), Triple("geovision", "GeoVision", Confidence.HIGH),
        Triple("eagle eye networks", "Eagle Eye", Confidence.HIGH), Triple("shanghai imilab", "Imilab", Confidence.HIGH),
        Triple("shanghai xiaoyi", "YI", Confidence.HIGH), Triple("shenzhen jooan", "Jooan", Confidence.HIGH), Triple("gwelltimes", "Gwell", Confidence.HIGH),
        Triple("honeywell video", "Honeywell Video", Confidence.HIGH),
        Triple("milesight", "Milesight", Confidence.MEDIUM), Triple("bosch security", "Bosch Security", Confidence.MEDIUM),
        Triple("nest labs", "Google Nest", Confidence.MEDIUM), Triple("ring llc", "Ring", Confidence.MEDIUM),
    )

    /** (brand, confidence rank) for an OUI vendor string, or null. */
    fun match(vendor: String): Pair<String, Int>? {
        val v = vendor.lowercase()
        if (v.trim() == "ring") return "Ring" to Confidence.MEDIUM.rank
        return VENDORS.firstOrNull { v.contains(it.first) }?.let { it.second to it.third.rank }
    }

    private val CITY_PREFIXES = setOf(
        "shenzhen", "hangzhou", "zhejiang", "guangzhou", "guangdong", "beijing", "shanghai", "jiangsu", "xiamen", "suzhou", "ningbo",
        "chengdu", "wuhan", "dongguan", "fujian", "qingdao", "nanjing", "tianjin", "chongqing", "zhuhai", "hunan", "sichuan", "anhui",
    )
    private val NOISE = Regex("(?i)\\b(co\\.?,?|ltd\\.?|limited|inc\\.?|corp\\.?|corporation|gmbh|ag|technolog(y|ies)|international|electronics?|communications?|systems?|company|llc|s\\.?a\\.?|b\\.?v\\.?)\\b")

    /** Short brand for comparisons ("TP-LINK TECHNOLOGIES CO.,LTD." and "TP-Link Corporation" → "tp-link"). */
    fun normalizeVendor(vendor: String): String? {
        val words = NOISE.replace(vendor.lowercase(), " ").replace(Regex("[(),.]"), " ").split(Regex("\\s+")).filter { it.isNotBlank() }
        return words.firstOrNull { it !in CITY_PREFIXES }
    }
}

@Serializable
enum class CameraSource(val label: String) { NETWORK("Netzwerk (letzter Scan)"), WIFI("WLAN-Hotspot"), BLUETOOTH("Bluetooth") }

@Serializable
data class CameraCandidate(
    val source: CameraSource,
    val label: String,
    /** IP address, BSSID or Bluetooth address. */
    val identifier: String,
    val confidence: Confidence,
    val evidence: List<String>,
    /** Device key of the network scan (for "check device" via the authorised single-device scan). */
    val deviceKey: String? = null,
    val rssi: Int? = null,
)

/**
 * Combines indicators from the last *authorised* network scan, the passive Wi-Fi survey and the passive Bluetooth
 * survey. Detection only: NetSentinel never opens video streams and never tries passwords.
 */
object CameraFinder {
    private val CAMERA_HTTP = Regex("(?i)hikvision|app-webs|dnvrs-webs|uc-httpd|hipcam|netwave|webcam|ip ?camera|dvr|nvr|axis|reolink|dahua|amcrest|foscam|boa/0\\.9")

    fun fromNetwork(devices: List<Device>): List<CameraCandidate> = devices.mapNotNull { d ->
        val ev = ArrayList<String>()
        var score = 0
        if (d.type.value == DeviceType.CAMERA) { ev += "Geräteklassifizierung: ${d.type.value.label} (${d.type.evidence.name.lowercase()})"; score += 3 }
        val open = d.openServices
        open.filter { it.port in setOf(554, 8554) || it.name.equals("rtsp", true) }.take(2).forEach { ev += "RTSP-Videodienst auf Port ${it.port}"; score += 3 }
        if (d.wsd?.types?.any { it.contains("NetworkVideoTransmitter", true) } == true) { ev += "ONVIF-Kennung (NetworkVideoTransmitter)"; score += 4 }
        open.mapNotNull { s -> listOfNotNull(s.product, s.banner).firstOrNull { CAMERA_HTTP.containsMatchIn(it) }?.let { "${s.port}: ${it.take(60)}" } }.take(2).forEach { ev += "Webserver/Banner $it"; score += 2 }
        d.vendor?.let { v -> CameraVendors.match(v)?.let { (brand, rank) -> ev += "Hersteller laut MAC-Adresse: $brand"; score += if (rank >= Confidence.HIGH.rank) 3 else 1 } }
        open.filter { it.port in setOf(8000, 37777, 34567, 9000) }.take(1).forEach { ev += "Typischer Port von Videorekordern (${it.port})"; score += 1 }
        if (score < 2) return@mapNotNull null
        CameraCandidate(
            source = CameraSource.NETWORK,
            label = d.displayName,
            identifier = d.primaryAddress,
            confidence = when { score >= 5 -> Confidence.HIGH; score >= 3 -> Confidence.MEDIUM; else -> Confidence.LOW },
            evidence = ev,
            deviceKey = d.key,
        )
    }

    fun fromWifi(aps: List<WifiAp>): List<CameraCandidate> = aps.mapNotNull { ap ->
        val hint = WifiAssessor.cameraHotspotHint(ap) ?: return@mapNotNull null
        val vendorHit = ap.vendor?.let { CameraVendors.match(it) }
        CameraCandidate(CameraSource.WIFI, ap.displayName, ap.bssid,
            if (vendorHit != null && vendorHit.second >= Confidence.HIGH.rank) Confidence.MEDIUM else Confidence.LOW,
            listOfNotNull(hint, ap.vendor?.let { "Hersteller der BSSID: $it" }), rssi = ap.rssi)
    }

    fun fromBluetooth(devices: List<BtDevice>): List<CameraCandidate> = devices.mapNotNull { d ->
        val c = BtClassifier.classify(d)
        val vendorHit = (d.vendor ?: d.name)?.let { CameraVendors.match(it) }
        if (c.category != BtCategory.CAMERA && vendorHit == null) return@mapNotNull null
        CameraCandidate(CameraSource.BLUETOOTH, d.name ?: d.address, d.address,
            if (c.category == BtCategory.CAMERA && c.confidence == Confidence.HIGH) Confidence.MEDIUM else Confidence.LOW,
            c.reasons + listOfNotNull(vendorHit?.let { "Hersteller: ${it.first}" }), rssi = d.rssi)
    }

    fun all(devices: List<Device>, aps: List<WifiAp>, bt: List<BtDevice>): List<CameraCandidate> =
        (fromNetwork(devices) + fromWifi(aps) + fromBluetooth(bt)).sortedWith(compareByDescending<CameraCandidate> { it.confidence.rank }.thenBy { it.source.ordinal })
}
