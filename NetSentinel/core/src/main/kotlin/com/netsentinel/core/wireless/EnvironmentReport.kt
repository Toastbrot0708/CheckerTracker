package com.netsentinel.core.wireless

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Markdown report of a passive environment survey. With [anonymize] network names, BSSIDs, device names and
 * Bluetooth addresses are replaced (manufacturer prefixes stay, so the analysis remains meaningful).
 */
object EnvironmentReport {
    private fun md(s: String) = s.replace("|", "\\|").replace("\n", " ")

    fun maskMac(mac: String): String {
        val parts = mac.split(':', '-')
        return if (parts.size == 6) (parts.take(3) + listOf("xx", "xx", "xx")).joinToString(":") else "xx:xx:xx:xx:xx:xx"
    }

    fun markdown(
        aps: List<WifiAp>,
        bt: List<BtDevice>,
        cameras: List<CameraCandidate>,
        ownWifi: (WifiAp) -> Boolean,
        ownBt: (BtDevice) -> Boolean,
        anonymize: Boolean,
        generatedAt: Long = System.currentTimeMillis(),
    ): String = buildString {
        val date = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.GERMANY).format(Date(generatedAt))
        val ssidAlias = HashMap<String, String>()
        fun ssid(ap: WifiAp): String = when {
            ap.hidden -> "(verborgen)"
            !anonymize -> ap.ssid!!
            else -> ssidAlias.getOrPut(ap.ssid!!) { if (ownWifi(ap)) "Eigenes Netz ${ssidAlias.size + 1}" else "Netz ${ssidAlias.size + 1}" }
        }
        fun bssid(ap: WifiAp) = if (anonymize) maskMac(ap.bssid) else ap.bssid
        val btAlias = HashMap<String, String>()
        fun btName(d: BtDevice, c: BtClassification): String = when {
            !anonymize -> d.name ?: "(ohne Namen)"
            else -> btAlias.getOrPut(d.address) { "${c.category.label} ${btAlias.size + 1}" }
        }
        fun btAddr(d: BtDevice) = if (anonymize) (if (d.addressType == BtAddressType.PUBLIC) maskMac(d.address) else "zufällig") else d.address

        appendLine("# NetSentinel – Umgebungsanalyse (passiv)")
        appendLine()
        appendLine("| | |")
        appendLine("|---|---|")
        appendLine("| Erstellt | $date |")
        appendLine("| WLAN-Netze (BSSIDs) | ${aps.size} |")
        appendLine("| Bluetooth-Geräte | ${bt.size} |")
        appendLine("| Kamera-Indizien | ${cameras.size} |")
        appendLine("| Methode | Passiver Empfang von WLAN-Beacons und Bluetooth-Advertisements; keine Verbindung zu fremden Geräten |")
        if (anonymize) appendLine("| Anonymisierung | Netznamen, BSSIDs, Gerätenamen und Bluetooth-Adressen ersetzt (Herstellerpräfix bleibt) |")
        appendLine()

        if (aps.isNotEmpty()) {
            appendLine("## WLAN-Netze")
            appendLine()
            val bySec = aps.groupingBy { it.security.security.label }.eachCount().entries.sortedByDescending { it.value }
            appendLine("Verschlüsselung: " + bySec.joinToString(" · ") { "${it.key}: ${it.value}" })
            appendLine()
            appendLine("| Netz | BSSID | Kanal | Signal | Sicherheit | WPS | Hersteller |")
            appendLine("|---|---|---|---|---|---|---|")
            aps.sortedByDescending { it.rssi }.forEach { ap ->
                val s = ap.security
                appendLine("| ${md(ssid(ap))}${if (ownWifi(ap)) " (eigen)" else ""}${if (ap.connected) " (verbunden)" else ""} | `${bssid(ap)}` | ${ap.channel ?: "?"} (${ap.band?.label ?: "?"}) | ${ap.rssi} dBm | ${s.security.label} | ${if (s.wps) "ja" else "nein"} | ${md(ap.vendor ?: "–")} |")
            }
            appendLine()
            WifiBand.entries.forEach { band ->
                val best = ChannelAnalyzer.recommend(aps, band).firstOrNull() ?: return@forEach
                if (aps.none { it.band == band }) return@forEach
                appendLine("- Empfohlener Kanal ${band.label}: **${best.channel}** (Auslastung ${best.load}${if (best.dfs) ", DFS" else ""})")
            }
            val twins = WifiAssessor.evilTwinObservations(aps, aps.firstOrNull { it.connected }?.ssid)
            val own = aps.filter { ownWifi(it) || it.connected }
            if (own.isNotEmpty() || twins.isNotEmpty()) {
                appendLine()
                appendLine("### Bewertung eigener Netze")
                appendLine()
                own.forEach { ap ->
                    val obs = WifiAssessor.observations(ap, own = true) + twins[ap.bssid].orEmpty()
                    appendLine("- **${md(ssid(ap))}** (`${bssid(ap)}`): " + if (obs.isEmpty()) "keine Auffälligkeiten" else obs.joinToString("; ") { "${it.title} [${it.level.label}]" + (it.advice?.let { a -> " – $a" } ?: "") })
                }
                twins.filterKeys { k -> own.none { it.bssid == k } }.forEach { (b, obs) ->
                    val ap = aps.first { it.bssid == b }
                    appendLine("- ${md(ssid(ap))} (`${bssid(ap)}`): " + obs.joinToString("; ") { "${it.title} [${it.level.label}]" })
                }
            }
            appendLine()
        }

        if (bt.isNotEmpty()) {
            appendLine("## Bluetooth-Geräte")
            appendLine()
            val classified = bt.map { it to BtClassifier.classify(it) }
            val trackers = classified.filter { it.second.tracker != null }
            if (trackers.isNotEmpty()) {
                appendLine("> **Tracker in der Nähe:** " + trackers.joinToString(" · ") { "${it.second.tracker!!.label} (${it.first.rssi ?: "?"} dBm)" })
                appendLine()
            }
            appendLine("| Gerät | Adresse | Funk | Kategorie | Hersteller | Signal |")
            appendLine("|---|---|---|---|---|---|")
            classified.sortedByDescending { it.first.rssi ?: -127 }.forEach { (d, c) ->
                appendLine("| ${md(btName(d, c))}${if (ownBt(d)) " (eigen)" else ""} | `${btAddr(d)}` | ${d.transport.label} | ${c.category.label} (${c.confidence.label}) | ${md(BtClassifier.manufacturer(d) ?: "–")} | ${d.rssi ?: "?"} dBm |")
            }
            val ownDevices = classified.filter { ownBt(it.first) }
            if (ownDevices.isNotEmpty()) {
                appendLine()
                appendLine("### Hinweise zu eigenen Geräten")
                appendLine()
                ownDevices.forEach { (d, c) ->
                    val obs = BtAssessor.observations(d, c, own = true)
                    appendLine("- **${md(btName(d, c))}**: " + if (obs.isEmpty()) "keine Auffälligkeiten" else obs.joinToString("; ") { "${it.title}" + (it.advice?.let { a -> " – $a" } ?: "") })
                }
            }
            appendLine()
        }

        if (cameras.isNotEmpty()) {
            appendLine("## Kamera-Indizien")
            appendLine()
            cameras.forEach { c ->
                val id = when {
                    !anonymize -> c.identifier
                    c.source == CameraSource.NETWORK -> "lokale Adresse"
                    else -> maskMac(c.identifier)
                }
                val label = if (anonymize && c.source != CameraSource.NETWORK) c.source.label else c.label
                appendLine("- ${c.source.label} · ${md(label)} (`$id`) · ${c.confidence.label}: ${c.evidence.joinToString("; ") { md(it) }}")
            }
            appendLine()
        }
        appendLine("---")
        appendLine("Passive Erfassung: Es wurden ausschließlich öffentlich ausgestrahlte Funksignale ausgewertet. Aussagen zu fremden Netzen und Geräten sind Beobachtungen, keine Prüfungen. Klassifizierungen sind Schätzungen.")
    }
}
