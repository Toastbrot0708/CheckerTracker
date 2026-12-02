package com.netsentinel.core.wireless

import kotlinx.serialization.Serializable
import kotlin.math.abs

/** One access point (BSSID) from a passive Wi-Fi scan – only data that every receiver gets from beacons. */
@Serializable
data class WifiAp(
    val ssid: String?,
    val bssid: String,
    val frequencyMhz: Int,
    val rssi: Int,
    val capabilities: String,
    val channelWidthMhz: Int? = null,
    val centerFrequencyMhz: Int? = null,
    val standard: String? = null,
    val vendor: String? = null,
    val seenAtMs: Long = 0,
    val connected: Boolean = false,
) {
    val hidden: Boolean get() = ssid.isNullOrBlank()
    val displayName: String get() = if (hidden) "(verborgenes Netz)" else ssid!!
    val channel: Int? get() = WifiChannels.channel(frequencyMhz)
    val band: WifiBand? get() = WifiChannels.band(frequencyMhz)
    val security: WifiSecurityInfo get() = WifiSecurityInfo.parse(capabilities)
}

@Serializable
enum class WifiBand(val label: String) { GHZ_2_4("2,4 GHz"), GHZ_5("5 GHz"), GHZ_6("6 GHz") }

enum class WifiSecurity(val label: String, val strength: Int) {
    OPEN("Offen (unverschlüsselt)", 0),
    WEP("WEP", 1),
    WPA_PERSONAL("WPA-Personal (WPA1)", 2),
    WPA_ENTERPRISE("WPA-Enterprise (WPA1)", 2),
    OWE("Enhanced Open (OWE)", 3),
    WPA2_PERSONAL("WPA2-Personal", 4),
    WPA2_ENTERPRISE("WPA2-Enterprise (802.1X)", 5),
    WPA2_WPA3_PERSONAL("WPA2/WPA3-Personal (Übergangsmodus)", 5),
    WPA3_PERSONAL("WPA3-Personal (SAE)", 6),
    WPA3_ENTERPRISE("WPA3-Enterprise", 7),
    WPA3_ENTERPRISE_192("WPA3-Enterprise 192 Bit", 8),
}

data class WifiSecurityInfo(
    val security: WifiSecurity,
    val wps: Boolean,
    val pmfRequired: Boolean,
    val pmfCapable: Boolean,
    val tkip: Boolean,
    val ccmpOrGcmp: Boolean,
    val adHoc: Boolean,
    val oweTransition: Boolean,
    val fastTransition: Boolean,
) {
    val tkipOnly: Boolean get() = tkip && !ccmpOrGcmp

    companion object {
        /** Parses Android's capability string, e.g. "[WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS][MFPC][WPS]". */
        fun parse(capabilities: String): WifiSecurityInfo {
            val c = capabilities.uppercase()
            val tokens = Regex("\\[([^\\]]+)]").findAll(c).map { it.groupValues[1] }.toList()
            val akm = tokens.filter { it.startsWith("WPA-") || it.startsWith("WPA2-") || it.startsWith("RSN-") }
            val akmText = akm.joinToString(" ")
            val wpa1Only = akm.isNotEmpty() && akm.all { it.startsWith("WPA-") }
            val eap = akmText.contains("EAP")
            val sae = akmText.contains("SAE")
            val psk = Regex("(^|[-+/ ])PSK").containsMatchIn(akmText)
            val owe = akm.any { Regex("(^|[-+/])OWE([-+]|$)").containsMatchIn(it) }
            val suiteB = c.contains("SUITE_B_192") || c.contains("SUITE-B-192")
            val pmfR = "MFPR" in tokens
            val pmfC = "MFPC" in tokens || pmfR
            val security = when {
                suiteB -> WifiSecurity.WPA3_ENTERPRISE_192
                eap && wpa1Only -> WifiSecurity.WPA_ENTERPRISE
                eap && pmfR && (akmText.contains("SHA256") || !akmText.contains("SHA1")) && !akmText.contains("WPA2-") -> WifiSecurity.WPA3_ENTERPRISE
                eap -> WifiSecurity.WPA2_ENTERPRISE
                sae && psk -> WifiSecurity.WPA2_WPA3_PERSONAL
                sae -> WifiSecurity.WPA3_PERSONAL
                owe -> WifiSecurity.OWE
                psk && wpa1Only -> WifiSecurity.WPA_PERSONAL
                psk -> WifiSecurity.WPA2_PERSONAL
                "WEP" in tokens -> WifiSecurity.WEP
                akm.isNotEmpty() -> WifiSecurity.WPA2_PERSONAL
                else -> WifiSecurity.OPEN
            }
            return WifiSecurityInfo(
                security = security,
                wps = "WPS" in tokens,
                pmfRequired = pmfR,
                pmfCapable = pmfC,
                tkip = akmText.contains("TKIP"),
                ccmpOrGcmp = akmText.contains("CCMP") || akmText.contains("GCMP"),
                adHoc = "IBSS" in tokens,
                oweTransition = c.contains("OWE_TRANSITION"),
                fastTransition = akmText.contains("FT/"),
            )
        }
    }
}

object WifiChannels {
    fun channel(freq: Int): Int? = when (freq) {
        2484 -> 14
        in 2412..2472 -> (freq - 2407) / 5
        5935 -> 2
        in 5160..5885 -> (freq - 5000) / 5
        in 5955..7115 -> (freq - 5950) / 5
        else -> null
    }

    fun band(freq: Int): WifiBand? = when (freq) {
        in 2400..2500 -> WifiBand.GHZ_2_4
        in 4900..5900 -> WifiBand.GHZ_5
        in 5925..7125 -> WifiBand.GHZ_6
        else -> null
    }

    fun isDfs(channel: Int) = channel in 52..64 || channel in 100..144

    val CANDIDATES_24 = (1..13).toList()
    val RECOMMENDED_24 = listOf(1, 6, 11)
    val CANDIDATES_5 = listOf(36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165)
    /** 6 GHz preferred scanning channels (PSC). */
    val CANDIDATES_6 = (5..229 step 16).toList()
}

data class ChannelLoad(val band: WifiBand, val channel: Int, val networks: Int, val load: Double, val dfs: Boolean)

/** Estimates how busy each channel is (co-channel and, on 2.4 GHz, adjacent-channel overlap weighted by signal). */
object ChannelAnalyzer {
    fun weight(rssi: Int): Double = (rssi + 95).coerceIn(0, 60) / 60.0

    private fun span(ap: WifiAp, band: WifiBand): Pair<Int, Int>? {
        val primary = ap.channel ?: return null
        val width = ap.channelWidthMhz ?: 20
        val center = ap.centerFrequencyMhz?.let { WifiChannels.channel(it) } ?: primary
        return if (band == WifiBand.GHZ_2_4) {
            val half = if (width >= 40) 6 else 4
            (center - half) to (center + half)
        } else {
            val half = (width / 20 - 1).coerceAtLeast(0) * 2
            (center - half) to (center + half)
        }
    }

    fun loads(aps: List<WifiAp>, band: WifiBand): List<ChannelLoad> {
        val inBand = aps.filter { it.band == band }
        val candidates = when (band) {
            WifiBand.GHZ_2_4 -> WifiChannels.CANDIDATES_24
            WifiBand.GHZ_5 -> (WifiChannels.CANDIDATES_5 + inBand.mapNotNull { it.channel }).distinct().sorted()
            WifiBand.GHZ_6 -> (WifiChannels.CANDIDATES_6 + inBand.mapNotNull { it.channel }).distinct().sorted()
        }
        return candidates.map { k ->
            var load = 0.0
            var count = 0
            for (ap in inBand) {
                val (lo, hi) = span(ap, band) ?: continue
                if (band == WifiBand.GHZ_2_4) {
                    val center = (lo + hi) / 2
                    val half = (hi - lo) / 2
                    val d = abs(center - k)
                    if (d <= half) {
                        load += weight(ap.rssi) * (1.0 - d.toDouble() / (half + 1))
                        if (ap.channel == k) count++
                    }
                } else if (k in lo..hi) {
                    load += weight(ap.rssi)
                    count++
                }
            }
            ChannelLoad(band, k, count, Math.round(load * 100) / 100.0, band == WifiBand.GHZ_5 && WifiChannels.isDfs(k))
        }
    }

    /** Best channels first: 2.4 GHz only 1/6/11; 5 GHz prefers non-DFS channels on ties. */
    fun recommend(aps: List<WifiAp>, band: WifiBand): List<ChannelLoad> {
        val l = loads(aps, band)
        val pool = if (band == WifiBand.GHZ_2_4) l.filter { it.channel in WifiChannels.RECOMMENDED_24 } else l
        return pool.sortedWith(compareBy<ChannelLoad> { it.load }.thenBy { if (it.dfs) 1 else 0 }.thenBy { it.channel })
    }
}

/** Passive assessment of access points. */
object WifiAssessor {
    private val DEFAULT_SSIDS = listOf(
        "^FRITZ!Box", "^TP-?LINK_[0-9A-F]{4}", "^NETGEAR\\d{2}", "^Vodafone-[0-9A-Z]{4}", "^WLAN-[0-9A-Z]{6}$", "^Magenta[0-9A-Z-]{4}",
        "^A1-[0-9A-F]{4}", "^UPC\\d{6,7}$", "^HUAWEI-[0-9A-Z-]{4}", "^Linksys\\d{5}", "^dlink-[0-9A-F]{4}", "^ASUS(_[0-9A-F]{2})?(_5G|_2G)?$",
        "^Speedport", "^o2-WLAN\\d{2}", "^EasyBox-[0-9A-F]{6}", "^Zyxel_[0-9A-F]{4}", "^ZTE_[0-9A-Z]{4}", "^Xiaomi_[0-9A-F]{4}",
        "^Telekom-[0-9A-Z]{4}", "^HomeBox-[0-9A-Z]{4}", "^Sitecom[0-9A-F]{6}", "^TALKTALK[0-9A-F]{6}", "^BTHub", "^SKY[0-9A-Z]{5}$",
    ).map { Regex(it, RegexOption.IGNORE_CASE) }

    private val CAMERA_SSIDS = listOf(
        "(^|[-_ ])(ipc|ipcam|ip-?cam|netcam|webcam)([-_ ]|\\d|$)", "^hik(vision)?[-_]", "^ezviz[-_]", "^dahua|^dh[-_]ipc", "^imou[-_]", "^reolink",
        "^wyze", "^tapo[_ ]?c\\d", "^yi[-_]", "^blink[-_]", "^arlo", "^eufy", "^v380", "^mv\\d{7,}$", "^xm[-_]", "^icsee", "^camhi", "^lookcam",
        "^jooan", "^sricam", "^vstarcam", "^wansview", "^foscam", "^amcrest", "^annke", "^zmodo", "^swann", "^lorex", "^cloudcam", "^hipcam",
    ).map { Regex(it, RegexOption.IGNORE_CASE) }

    fun isDefaultSsid(ssid: String?) = ssid != null && DEFAULT_SSIDS.any { it.containsMatchIn(ssid) }

    fun cameraHotspotHint(ap: WifiAp): String? {
        val ssid = ap.ssid
        if (ssid != null && CAMERA_SSIDS.any { it.containsMatchIn(ssid) }) return "Netzname \"$ssid\" entspricht dem Einrichtungs-WLAN gängiger Kameras"
        val vendor = ap.vendor ?: return null
        CameraVendors.match(vendor)?.let { (name, conf) -> if (conf >= Confidence.MEDIUM.rank) return "BSSID gehört zum Kamerahersteller $name" }
        return null
    }

    /**
     * Observations for one access point. [own] = the user's own / authorised network (advice addresses the operator);
     * otherwise the wording addresses the user as a *visitor* of a foreign network.
     */
    fun observations(ap: WifiAp, own: Boolean): List<EnvObservation> {
        val s = ap.security
        val out = ArrayList<EnvObservation>()
        when (s.security) {
            WifiSecurity.OPEN -> out += EnvObservation(ObsLevel.HIGH, "Unverschlüsseltes WLAN",
                "Jeder in Funkreichweite kann den Datenverkehr mitlesen.",
                if (own) "WPA3-Personal oder WPA2-Personal (AES) mit langem Passwort aktivieren; für Gäste ein getrenntes Gastnetz." else "Für Verbindungen nur mit VPN bzw. ausschließlich HTTPS nutzen.", "wifi.open")
            WifiSecurity.WEP -> out += EnvObservation(ObsLevel.HIGH, "WEP-Verschlüsselung",
                "WEP gilt seit 2004 als gebrochen; der Schlüssel lässt sich in Minuten ermitteln.",
                if (own) "Auf WPA2/WPA3 umstellen – Geräte, die nur WEP können, ersetzen oder isolieren." else "Wie ein offenes WLAN behandeln.", "wifi.wep")
            WifiSecurity.WPA_PERSONAL, WifiSecurity.WPA_ENTERPRISE -> out += EnvObservation(ObsLevel.HIGH, "Veraltetes WPA (Version 1)",
                "WPA1/TKIP ist veraltet und angreifbar.", if (own) "WPA2-AES oder WPA3 verwenden." else null, "wifi.wpa1")
            WifiSecurity.OWE -> out += EnvObservation(ObsLevel.INFO, "Enhanced Open (OWE)",
                "Verschlüsselt, aber ohne Authentifizierung: schützt vor Mitlesen, nicht vor gefälschten Access Points.", null, "wifi.owe")
            WifiSecurity.WPA2_WPA3_PERSONAL -> out += EnvObservation(ObsLevel.INFO, "WPA2/WPA3-Übergangsmodus",
                "Ältere Geräte nutzen WPA2; Angreifer können Clients unter Umständen auf WPA2 herabstufen.",
                if (own) "Sobald alle Geräte WPA3 können, auf reines WPA3 umstellen." else null, "wifi.transition")
            else -> {}
        }
        if (s.tkipOnly && s.security.strength >= WifiSecurity.WPA2_PERSONAL.strength) out += EnvObservation(ObsLevel.HIGH, "Nur TKIP-Verschlüsselung",
            "TKIP ist veraltet; 802.11n und neuer setzen AES (CCMP) voraus.", if (own) "Im Router \"WPA2 (AES)\" wählen." else null, "wifi.tkip")
        else if (s.tkip && s.security.strength >= WifiSecurity.WPA2_PERSONAL.strength) out += EnvObservation(ObsLevel.MEDIUM, "TKIP zusätzlich erlaubt (Mischmodus)",
            "Neben AES wird auch TKIP angeboten – schwächt Sicherheit und Geschwindigkeit.", if (own) "TKIP deaktivieren (nur AES/CCMP)." else null, "wifi.tkip-mixed")
        if (s.wps) out += EnvObservation(ObsLevel.MEDIUM, "WPS aktiv",
            "Der Access Point kündigt Wi-Fi Protected Setup an. Die PIN-Methode ist bei vielen Geräten angreifbar.",
            if (own) "WPS im Router abschalten." else null, "wifi.wps")
        if ((s.security == WifiSecurity.WPA2_PERSONAL || s.security == WifiSecurity.WPA2_ENTERPRISE) && !s.pmfCapable) out += EnvObservation(ObsLevel.LOW,
            "Ohne Protected Management Frames", "Verwaltungsrahmen sind ungeschützt (Abmelde-Angriffe möglich).",
            if (own) "PMF (802.11w) auf \"optional\" oder \"erforderlich\" stellen." else null, "wifi.no-pmf")
        if (ap.hidden) out += EnvObservation(ObsLevel.INFO, "Verborgener Netzname",
            "Ein verborgenes WLAN ist nicht sicherer: Endgeräte rufen den Namen aktiv aus und verraten ihn dabei.",
            if (own) "Name sichtbar lassen – Schutz kommt allein von der Verschlüsselung." else null, "wifi.hidden")
        if (isDefaultSsid(ap.ssid)) out += EnvObservation(if (own) ObsLevel.LOW else ObsLevel.INFO, "Werksseitiger Netzname",
            "Der Name verrät Hersteller bzw. Provider und deutet auf unveränderte Werkseinstellungen hin.",
            if (own) "Prüfen, ob Router-Passwort, WLAN-Schlüssel und Firmware angepasst bzw. aktuell sind." else null, "wifi.default-ssid")
        if (s.adHoc) out += EnvObservation(ObsLevel.LOW, "Ad-hoc-Netz (IBSS)", "Direktverbindung ohne Access Point – oft von Druckern oder Kameras im Einrichtungsmodus.", null, "wifi.adhoc")
        cameraHotspotHint(ap)?.let { out += EnvObservation(ObsLevel.INFO, "Möglicherweise eine Kamera", it, null, "wifi.camera") }
        return out
    }

    /**
     * Same network name with weaker security or several different manufacturers – typical signs of a rogue access
     * point ("evil twin"). Mesh systems and repeaters of the same brand are normal and are not flagged.
     */
    fun evilTwinObservations(aps: List<WifiAp>, connectedSsid: String?): Map<String, List<EnvObservation>> {
        val out = HashMap<String, MutableList<EnvObservation>>()
        aps.filter { !it.hidden }.groupBy { it.ssid!! }.filter { it.value.size > 1 }.forEach { (ssid, group) ->
            val strongest = group.maxOf { it.security.security.strength }
            val isConnected = ssid == connectedSsid
            group.filter { it.security.security.strength < strongest && it.security.security.strength <= WifiSecurity.OWE.strength }.forEach { weak ->
                out.getOrPut(weak.bssid) { mutableListOf() } += EnvObservation(
                    if (isConnected) ObsLevel.HIGH else ObsLevel.MEDIUM,
                    "Möglicher Evil Twin",
                    "\"$ssid\" wird auch mit stärkerer Verschlüsselung ausgestrahlt; dieser Access Point bietet nur ${weak.security.security.label}.",
                    "Nicht mit diesem Access Point verbinden. Betreiber informieren, falls es das eigene Netz ist.",
                    "wifi.evil-twin",
                )
            }
            val vendors = group.mapNotNull { it.vendor?.let { v -> CameraVendors.normalizeVendor(v) } }.distinct()
            if (vendors.size > 1 && isConnected) group.forEach { ap ->
                out.getOrPut(ap.bssid) { mutableListOf() } += EnvObservation(ObsLevel.INFO, "Mehrere Hersteller unter einem Namen",
                    "\"$ssid\" wird von Access Points verschiedener Hersteller ausgestrahlt (${vendors.joinToString()}).",
                    "Prüfen, ob alle Access Points zum eigenen Netz gehören (z. B. Repeater einer anderen Marke).", "wifi.multi-vendor")
            }
        }
        return out
    }

    fun signalLabel(rssi: Int): String = when {
        rssi >= -50 -> "ausgezeichnet"
        rssi >= -60 -> "gut"
        rssi >= -70 -> "mittel"
        rssi >= -80 -> "schwach"
        else -> "sehr schwach"
    }

    /** 0–4 bars. */
    fun bars(rssi: Int): Int = when {
        rssi >= -55 -> 4
        rssi >= -65 -> 3
        rssi >= -75 -> 2
        rssi >= -85 -> 1
        else -> 0
    }
}
