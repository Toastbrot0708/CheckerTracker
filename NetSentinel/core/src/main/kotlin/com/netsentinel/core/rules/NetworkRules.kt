package com.netsentinel.core.rules

import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory as C
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.Severity as S
import com.netsentinel.core.model.WifiDetails
import com.netsentinel.core.scan.SelfAuditInfo
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** Network-wide checks: Wi-Fi security, segmentation, UPnP, new devices, self audit of the phone. */
object NetworkRules {

    fun wifi(w: WifiDetails?): List<Finding> {
        if (w == null) return emptyList()
        val out = ArrayList<Finding>()
        val caps = (w.capabilities ?: "").uppercase()
        val sec = (w.security ?: "").uppercase()
        val ssidLabel = "WLAN \"${w.ssid ?: "?"}\""
        fun base(b: FindingBuilder) {
            w.capabilities?.let { b.evidence += "Capabilities: $it" }
            w.security?.let { b.evidence += "Sicherheitstyp (Android): $it" }
            w.bssid?.let { b.evidence += "BSSID: $it" }
            b.doc(Docs.BSI_ROUTER, "BSI: Router, WLAN & VPN sicher einrichten")
            b.doc(Docs.WIFI_SECURITY, "Wi-Fi Alliance: Security")
            b.statusReason = "Aus den WLAN-Verbindungs- und Scandaten des Smartphones ermittelt."
        }
        when {
            sec.contains("OPEN") || (caps.isNotEmpty() && !caps.contains("WPA") && !caps.contains("WEP") && !caps.contains("SAE") && !caps.contains("OWE")) ->
                out += finding("R-WIFI-OPEN", C.WIFI, S.HIGH, "$ssidLabel ist unverschlüsselt", null, null) {
                    base(this)
                    description = "Sämtlicher Funkverkehr kann von jedem in Reichweite mitgelesen werden; jeder kann sich verbinden."
                    summary = "WPA3-Personal (SAE) oder mindestens WPA2-Personal (AES/CCMP) mit langem Passwort aktivieren."
                    steps += listOf("Router-Oberfläche → WLAN → Sicherheit: \"WPA2/WPA3\" bzw. \"WPA3\" wählen.", "Passwort mit mindestens 16 zufälligen Zeichen vergeben.", "Alle Geräte neu verbinden.")
                    effort = "ca. 10–20 Minuten"; downtime = "WLAN-Geräte müssen neu verbunden werden"
                }
            caps.contains("WEP") || sec.contains("WEP") -> out += finding("R-WIFI-WEP", C.WIFI, S.CRITICAL, "$ssidLabel nutzt WEP", null, null) {
                base(this)
                description = "WEP lässt sich in Minuten knacken und bietet faktisch keinen Schutz."
                summary = "Sofort auf WPA3/WPA2-AES umstellen; Geräte, die nur WEP beherrschen, ersetzen."
                effort = "ca. 15–30 Minuten"
            }
            caps.contains("TKIP") && !caps.contains("CCMP") -> out += finding("R-WIFI-TKIP", C.WIFI, S.HIGH, "$ssidLabel nutzt nur WPA/TKIP", null, null) {
                base(this)
                description = "TKIP ist veraltet und angreifbar; moderne Standards (802.11n und neuer) setzen AES/CCMP voraus."
                summary = "Verschlüsselung auf WPA2 (AES/CCMP) oder WPA3 umstellen."
            }
            caps.contains("TKIP") -> out += finding("R-WIFI-TKIP-MIXED", C.WIFI, S.MEDIUM, "$ssidLabel erlaubt zusätzlich TKIP (Mischmodus)", null, null) {
                base(this)
                description = "Der Router erlaubt neben AES auch TKIP. Das schwächt die Sicherheit und die Geschwindigkeit."
                summary = "Im Router \"WPA2 (AES)\" bzw. \"WPA2/WPA3\" ohne TKIP auswählen."
            }
        }
        if (caps.contains("WPA-") && !caps.contains("WPA2") && !caps.contains("RSN") && !caps.contains("SAE")) out += finding("R-WIFI-WPA1", C.WIFI, S.HIGH, "$ssidLabel nutzt WPA (Version 1)", null, null) {
            base(this); description = "WPA1 ist veraltet."; summary = "Auf WPA2/WPA3 umstellen."
        }
        if (caps.contains("WPS") || w.wpsEnabled == true) out += finding("R-WIFI-WPS", C.WIFI, S.MEDIUM, "WPS ist am Access Point aktiv", null, null) {
            base(this); status = AffectedStatus.PROBABLE
            statusReason = "Access Point kündigt WPS im Beacon an (WLAN-Scan)."
            description = "Die WPS-PIN-Methode ist bei vielen Geräten per Brute-Force (z. B. Pixie-Dust) angreifbar. Auch Push-Button-WPS erlaubt kurzzeitig ungeschützten Beitritt."
            summary = "WPS in der Router-Oberfläche deaktivieren."
            effort = "ca. 5 Minuten"
        }
        if ((caps.contains("WPA2") || caps.contains("RSN")) && !caps.contains("SAE") && w.pmf != null && w.pmf.contains("nicht", true)) out += finding("R-WIFI-NO-PMF", C.WIFI, S.LOW, "$ssidLabel ohne Protected Management Frames", null, null) {
            base(this); status = AffectedStatus.PROBABLE
            description = "Ohne PMF (802.11w) können Angreifer Geräte gezielt vom WLAN trennen (Deauthentication)."
            summary = "PMF auf \"optional\" oder \"erforderlich\" setzen bzw. WPA3 verwenden."
        }
        if (caps.contains("SAE") && (caps.contains("PSK"))) out += finding("R-WIFI-WPA3-TRANSITION", C.WIFI, S.INFO, "$ssidLabel im WPA2/WPA3-Übergangsmodus", null, null) {
            base(this)
            description = "Der Übergangsmodus ist kompatibel, ermöglicht aber Downgrade-Angriffe auf WPA2."
            summary = "Sobald alle Geräte WPA3 unterstützen: reinen WPA3-Modus aktivieren."
        }
        return out
    }

    fun segmentation(devices: List<Device>, network: NetworkInfo): List<Finding> {
        val out = ArrayList<Finding>()
        val bySubnet = devices.groupBy { it.subnet }
        for ((subnet, list) in bySubnet) {
            if (subnet == null) continue
            val iot = list.filter { it.type.value in ServiceRules.IOT_LIKE && it.type.confidence >= 25 }
            val sensitive = list.filter { it.type.value in ServiceRules.SENSITIVE && it.type.confidence >= 25 }
            if (iot.size >= 2 && sensitive.isNotEmpty()) out += finding("R-SEGMENTATION", C.SEGMENTATION, S.MEDIUM, "Hinweis auf fehlende Netzwerksegmentierung ($subnet)", null, null, idSuffix = subnet) {
                status = AffectedStatus.PROBABLE
                statusReason = "Abgeleitet aus der (geschätzten) Gerätetyp-Verteilung im selben Subnetz. Ob VLANs/Client-Isolation existieren, ist von diesem Standpunkt nicht vollständig prüfbar."
                description = "IoT-/Unterhaltungsgeräte (${iot.size}) befinden sich im selben Netzsegment wie Computer/NAS/Server (${sensitive.size}). Ein kompromittiertes IoT-Gerät könnte direkt auf sensible Systeme zugreifen."
                evidence += "IoT-ähnliche Geräte: " + iot.take(8).joinToString { "${it.displayName} (${it.primaryAddress})" }
                evidence += "Sensible Geräte: " + sensitive.take(8).joinToString { "${it.displayName} (${it.primaryAddress})" }
                summary = "IoT-Geräte in ein separates Netz (Gast-WLAN, IoT-VLAN) verschieben und Zugriffe auf das Heim-/Büronetz sperren."
                steps += listOf(
                    "Einfachste Variante: IoT-Geräte ins Gast-WLAN des Routers verschieben (Geräte untereinander isoliert, kein Zugriff aufs Heimnetz).",
                    "Professionell: eigenes VLAN für IoT mit Firewall-Regeln (IoT → Internet erlaubt, IoT → LAN verboten, LAN → IoT nur für benötigte Dienste).",
                    "Für Smart-Home-Zentralen, die IoT und LAN verbinden müssen, gezielte Ausnahmen definieren (z. B. mDNS-Reflektor).",
                )
                verification += "Remediation Scan aus dem Heimnetz: IoT-Geräte dürfen nicht mehr direkt erreichbar sein."
                effort = "ca. 1–4 Stunden (abhängig von Router/Switch)"
                doc(Docs.BSI_GRUNDSCHUTZ, "BSI IT-Grundschutz")
            }
        }
        val admin = devices.filter { d -> ServiceRules.isInfrastructure(d) && d.openServices.any { it.port in setOf(22, 23, 80, 8080, 8291, 161) } }
        if (network.wifi != null && admin.size >= 2) out += finding("R-SEGMENT-MGMT", C.SEGMENTATION, S.LOW, "Verwaltungsschnittstellen der Infrastruktur aus dem WLAN erreichbar", null, null) {
            status = AffectedStatus.CONFIRMED
            statusReason = "Verwaltungsports wurden aus dem Client-WLAN heraus erreicht."
            description = "Router/Switches/Access Points sind aus dem normalen Client-Netz verwaltbar. Best Practice ist ein separates Management-Netz."
            evidence += admin.take(8).map { "${it.displayName} (${it.primaryAddress}): ${it.openServices.filter { s -> s.port in setOf(22, 23, 80, 8080, 8291, 161) }.joinToString { s -> s.port.toString() }}" }
            summary = "Verwaltungszugriff auf ein Admin-VLAN bzw. bestimmte Admin-Geräte einschränken."
            effort = "ca. 1–2 Stunden"
        }
        return out
    }

    fun upnp(devices: List<Device>): List<Finding> = devices.filter { DeviceRole.UPNP_IGD in it.roles }.map { d ->
        finding("R-UPNP-IGD", C.MISCONFIGURATION, S.LOW, "UPnP-Portfreigaben am Router aktiv", d, null) {
            statusReason = "Gerät meldet sich per SSDP als InternetGatewayDevice."
            description = "Über UPnP-IGD können Programme und Malware im LAN ohne Rückfrage Portweiterleitungen ins Internet anlegen."
            d.upnp?.server?.let { evidence += "SSDP SERVER: $it" }
            summary = "UPnP-Portfreigaben im Router deaktivieren bzw. nur für einzelne Geräte erlauben; bestehende Freigaben prüfen."
            steps += listOf("Router-Oberfläche → Freigaben/Port-Forwarding → \"Änderungen der Sicherheitseinstellungen über UPnP gestatten\" deaktivieren (FRITZ!Box: pro Gerät).", "Liste aktiver Portfreigaben auf unbekannte Einträge prüfen.")
            effort = "ca. 10 Minuten"
            doc(Docs.UPNP_BSI, "BSI: Sicherheitstipps für Router")
        }
    }

    fun newDevices(devices: List<Device>): List<Finding> = devices.filter { it.isNew && DeviceRole.THIS_DEVICE !in it.roles }.map { d ->
        finding("R-NEW-DEVICE", C.NEW_DEVICE, S.INFO, "Neues Gerät im Netzwerk: ${d.displayName}", d, null) {
            statusReason = "Gerät war in keinem früheren Scan bekannt."
            description = "Seit dem letzten Scan ist ein bisher unbekanntes Gerät hinzugekommen. Prüfen Sie, ob es Ihnen gehört."
            evidence += "IP: ${d.primaryAddress}"; d.mac?.let { evidence += "MAC: $it${if (d.macRandomized) " (randomisiert)" else ""}" }; d.vendor?.let { evidence += "Hersteller: $it" }
            summary = "Gerät identifizieren; unbekannte Geräte im Router sperren und WLAN-Passwort ändern."
            effort = "ca. 5–15 Minuten"
        }
    }

    fun self(info: SelfAuditInfo?, device: Device?): List<Finding> {
        if (info == null) return emptyList()
        val out = ArrayList<Finding>()
        if (info.adbTcpPort != null && info.adbTcpPort > 0) out += finding("R-SELF-ADB", C.DEVICE_SELF, S.HIGH, "ADB über Netzwerk auf diesem Smartphone aktiv (Port ${info.adbTcpPort})", device, null) {
            statusReason = "Systemeigenschaft service.adb.tcp.port gesetzt."
            description = "Andere Geräte im Netz können sich mit der Debug-Schnittstelle dieses Smartphones verbinden (Bestätigung erforderlich, auf gerooteten Geräten besonders riskant)."
            summary = "Entwickleroptionen → \"Debugging über WLAN\" deaktivieren."
            doc(Docs.ADB, "Android Debug Bridge")
        }
        info.securityPatch?.let { p ->
            runCatching { LocalDate.parse(p) }.getOrNull()?.let { date ->
                val days = ChronoUnit.DAYS.between(date, LocalDate.now())
                if (days > 90) out += finding("R-SELF-PATCH", C.DEVICE_SELF, if (days > 365) S.HIGH else S.MEDIUM, "Android-Sicherheitspatch ist $days Tage alt ($p)", device, null) {
                    statusReason = "Build.VERSION.SECURITY_PATCH ausgewertet."
                    description = "Das Smartphone hat seit über ${days / 30} Monaten keine Sicherheitsupdates erhalten."
                    summary = "Systemupdates installieren; bei fehlendem Herstellersupport ein Custom-ROM mit aktuellen Patches oder ein neues Gerät erwägen."
                    doc(Docs.ANDROID_BULLETIN, "Android Security Bulletins")
                }
            }
        }
        if (info.selinuxMode?.contains("ermissive") == true) out += finding("R-SELF-SELINUX", C.DEVICE_SELF, S.HIGH, "SELinux ist auf diesem Gerät permissiv", device, null) {
            statusReason = "getenforce = ${info.selinuxMode}."
            description = "SELinux im Permissive-Modus deaktiviert eine zentrale Schutzschicht von Android."
            summary = "SELinux wieder auf Enforcing setzen (Root-Module/Kernel prüfen, die es deaktivieren)."
        }
        if (info.rooted) out += finding("R-SELF-ROOT", C.DEVICE_SELF, S.INFO, "Gerät ist gerootet (${info.rootSolution ?: "su"})", device, null) {
            statusReason = "Root-Zugriff erkannt."
            description = "Root ist für erweiterte Netzwerkanalysen nützlich, vergrößert aber die Angriffsfläche des Smartphones. Root-Freigaben nur vertrauenswürdigen Apps erteilen."
            summary = "Root-Manager (Magisk/KernelSU) aktuell halten und Freigaben regelmäßig überprüfen."
        }
        val exposed = info.listeningSockets.filter { it.contains("0.0.0.0:") || it.contains("[::]:") || it.contains(":::") }
        if (exposed.isNotEmpty()) out += finding("R-SELF-LISTEN", C.DEVICE_SELF, S.LOW, "Netzwerkdienste auf diesem Smartphone lauschen (${exposed.size})", device, null) {
            statusReason = "Liste lauschender Sockets (Root) ausgewertet."
            description = "Apps auf diesem Smartphone stellen Netzwerkdienste für alle Schnittstellen bereit."
            evidence += exposed.take(10)
            summary = "Zugehörige Apps prüfen und nicht benötigte Serverfunktionen deaktivieren."
        }
        if (info.developerOptions == true && (info.adbTcpPort == null || info.adbTcpPort <= 0)) out += finding("R-SELF-DEVOPTS", C.DEVICE_SELF, S.INFO, "Entwickleroptionen aktiviert", device, null) {
            statusReason = "Systemeinstellung development_settings_enabled = 1."
            description = "Entwickleroptionen ermöglichen sicherheitsrelevante Einstellungen (z. B. USB-Debugging)."
            summary = "Entwickleroptionen deaktivieren, wenn sie nicht benötigt werden."
        }
        return out
    }

    fun isLikelyIot(d: Device) = d.type.value in ServiceRules.IOT_LIKE || d.type.value == DeviceType.UNKNOWN
}
