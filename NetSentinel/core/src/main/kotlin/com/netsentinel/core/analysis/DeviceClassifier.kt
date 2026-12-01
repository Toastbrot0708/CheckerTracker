package com.netsentinel.core.analysis

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.Estimate
import com.netsentinel.core.model.Evidence

/**
 * Heuristic device classification. All results are flagged as estimates and carry the evidence they are based on.
 * Signals are weighted; the type with the highest score wins. Strong, device-reported signals (UPnP device type,
 * mDNS TXT models, SMB/NTLM OS build) outweigh weak ones (TTL, MAC vendor, open ports).
 */
object DeviceClassifier {

    private class Votes {
        val type = HashMap<DeviceType, Int>()
        val typeWhy = HashMap<DeviceType, MutableList<String>>()
        val os = HashMap<String, Int>()
        val osWhy = HashMap<String, MutableList<String>>()
        var model: Pair<String, String>? = null
        var modelWeight = 0
        var firmware: Pair<String, String>? = null

        fun t(dt: DeviceType, w: Int, why: String) {
            type[dt] = (type[dt] ?: 0) + w
            typeWhy.getOrPut(dt) { mutableListOf() } += why
        }

        fun o(name: String, w: Int, why: String) {
            os[name] = (os[name] ?: 0) + w
            osWhy.getOrPut(name) { mutableListOf() } += why
        }

        fun m(name: String, w: Int, why: String) {
            if (w > modelWeight && name.isNotBlank()) { model = name to why; modelWeight = w }
        }
    }

    private val VENDOR_TYPES: List<Pair<Regex, DeviceType>> = listOf(
        Regex("AVM|Ubiquiti|MikroTik|TP-Link|Netgear|Zyxel|Juniper|Cisco|Aruba|Ruckus|Sagemcom|Technicolor|Arcadyan|Sercomm|Compal|Hitron|Actiontec|Askey|Lancom|DrayTek|Teltonika|Cambium|EnGenius|Linksys|Belkin|D-Link|Tenda|Mercusys|Netis|Edimax|Huawei Device|Askey|Gemtek|AVM Audiovisuelles", RegexOption.IGNORE_CASE) to DeviceType.ROUTER,
        Regex("Synology|QNAP|Western Digital|Buffalo|Seagate|Drobo|Asustor|TerraMaster|Netgear ReadyNAS", RegexOption.IGNORE_CASE) to DeviceType.NAS,
        Regex("Hikvision|Dahua|Axis Communications|Reolink|Ezviz|Hangzhou|Uniview|Foscam|Amcrest|Wyze|Arlo|Mobotix|Vivotek|Hanwha|Ring LLC|Blink", RegexOption.IGNORE_CASE) to DeviceType.CAMERA,
        Regex("Hewlett Packard|HP Inc|Brother|Seiko Epson|Canon|Kyocera|Lexmark|Xerox|Ricoh|Konica|Sharp|OKI Electric|Zebra", RegexOption.IGNORE_CASE) to DeviceType.PRINTER,
        Regex("Sonos|Bose|Denon|Yamaha|Harman|Bang & Olufsen|Teufel|HEOS|Sound United", RegexOption.IGNORE_CASE) to DeviceType.SPEAKER,
        Regex("Roku|Amazon Technologies|Google|Chromecast|Nvidia|Apple TV", RegexOption.IGNORE_CASE) to DeviceType.MEDIA_PLAYER,
        Regex("Samsung Electronics|LG Electronics|Sony|Philips|TCL|Hisense|Vizio|Panasonic|Sharp|Loewe|Grundig|Vestel", RegexOption.IGNORE_CASE) to DeviceType.TV,
        Regex("Nintendo|Sony Interactive|Microsoft.*Xbox|Valve", RegexOption.IGNORE_CASE) to DeviceType.GAME_CONSOLE,
        Regex("Espressif|Tuya|Shelly|Allterco|Sonoff|ITEAD|Xiaomi|Yeelight|LIFX|Signify|Philips Lighting|eQ-3|Homematic|Bosch Smart|tado|Netatmo|Nuki|Eve Systems|Meross|Wiz|Govee|Broadlink|Particle|Raspberry Pi|Arduino|Silicon Labs|Nordic Semiconductor|Texas Instruments|Murata|AzureWave|Realtek Semiconductor|Lumi United", RegexOption.IGNORE_CASE) to DeviceType.IOT,
        Regex("Gigaset|Snom|Yealink|Grandstream|Polycom|Poly|Fanvil|Auerswald", RegexOption.IGNORE_CASE) to DeviceType.VOIP,
        Regex("VMware|Parallels|QEMU|Xensource|Microsoft Corporation Hyper|Red Hat", RegexOption.IGNORE_CASE) to DeviceType.VIRTUAL,
        Regex("Intel Corporate|Dell|Lenovo|ASUSTek|Micro-Star|Gigabyte|Acer|Fujitsu|Liteon|Hon Hai|Wistron|Quanta|Pegatron|Framework", RegexOption.IGNORE_CASE) to DeviceType.COMPUTER,
    )

    data class Classification(
        val type: Estimate<DeviceType>,
        val os: Estimate<String>?,
        val model: Estimate<String>?,
        val firmware: Estimate<String>?,
    )

    fun classify(d: Device): Classification {
        val v = Votes()
        if (DeviceRole.THIS_DEVICE in d.roles) {
            return Classification(Estimate(DeviceType.THIS_DEVICE, Evidence.MEASURED, 100, listOf("Eigene Netzwerkschnittstelle")),
                Estimate("Android", Evidence.MEASURED, 100, listOf("Scannendes Gerät")), null, null)
        }
        if (DeviceRole.GATEWAY in d.roles) v.t(DeviceType.ROUTER, 60, "Standard-Gateway der Route")
        if (DeviceRole.UPNP_IGD in d.roles) v.t(DeviceType.ROUTER, 40, "UPnP InternetGatewayDevice")
        if (DeviceRole.WIFI_AP in d.roles) v.t(DeviceType.ACCESS_POINT, 35, "MAC ähnelt BSSID des verbundenen WLANs")

        // MAC vendor (weak)
        d.vendor?.let { vendor ->
            VENDOR_TYPES.firstOrNull { it.first.containsMatchIn(vendor) }?.let { (_, type) -> v.t(type, 12, "Hersteller (OUI): $vendor") }
            if (Regex("Apple", RegexOption.IGNORE_CASE).containsMatchIn(vendor)) v.o("Apple (iOS/macOS)", 15, "OUI Apple")
            if (Regex("Raspberry Pi", RegexOption.IGNORE_CASE).containsMatchIn(vendor)) { v.o("Linux (Raspberry Pi OS)", 20, "OUI Raspberry Pi"); v.t(DeviceType.SERVER, 8, "Raspberry Pi") }
            if (Regex("Microsoft", RegexOption.IGNORE_CASE).containsMatchIn(vendor) && !vendor.contains("Xbox", true)) v.o("Windows", 6, "OUI Microsoft")
            if (Regex("Samsung|Xiaomi|OnePlus|Oppo|Vivo|Motorola|Huawei|Honor|Realme|Nothing|Fairphone|Google", RegexOption.IGNORE_CASE).containsMatchIn(vendor)) {
                v.t(DeviceType.SMARTPHONE, 8, "Smartphone-Hersteller (OUI): $vendor")
            }
        }
        if (d.macRandomized) {
            v.t(DeviceType.SMARTPHONE, 18, "Private (randomisierte) MAC-Adresse – typisch für Smartphones/Tablets")
        }

        // TTL (weak)
        d.ttl?.let { ttl ->
            when {
                ttl in 33..64 -> v.o("Linux/Unix/Android/iOS/macOS", 5, "TTL $ttl (Startwert 64)")
                ttl in 65..128 -> v.o("Windows", 10, "TTL $ttl (Startwert 128)")
                ttl in 129..255 -> { v.o("Netzwerk-Betriebssystem (Cisco/Solaris)", 6, "TTL $ttl (Startwert 255)"); v.t(DeviceType.ROUTER, 4, "TTL 255") }
            }
        }

        // mDNS (strong)
        for (s in d.mdns) {
            val type = s.type.lowercase()
            val txt = s.txt
            when {
                type.contains("_airplay") || type.contains("_raop") -> {
                    val model = txt["model"] ?: txt["am"]
                    if (model != null) {
                        v.m(model, 70, "mDNS AirPlay model=$model")
                        when {
                            model.startsWith("AppleTV", true) -> { v.t(DeviceType.MEDIA_PLAYER, 60, "AirPlay $model"); v.o("tvOS", 50, "mDNS AirPlay") }
                            model.startsWith("AudioAccessory", true) || model.contains("HomePod", true) -> { v.t(DeviceType.SPEAKER, 60, "HomePod"); v.o("audioOS", 40, "mDNS AirPlay") }
                            model.startsWith("Mac", true) || model.startsWith("iMac", true) -> { v.t(DeviceType.COMPUTER, 50, "AirPlay $model"); v.o("macOS", 40, "mDNS AirPlay") }
                            model.contains("Sonos", true) -> v.t(DeviceType.SPEAKER, 50, "Sonos AirPlay")
                            else -> v.t(DeviceType.MEDIA_PLAYER, 25, "AirPlay-Empfänger")
                        }
                    } else v.t(DeviceType.MEDIA_PLAYER, 15, "AirPlay-Dienst")
                }
                type.contains("_device-info") -> txt["model"]?.let { m ->
                    v.m(m, 65, "mDNS device-info model=$m")
                    when {
                        m.startsWith("MacBook", true) || m.startsWith("Mac", true) || m.startsWith("iMac", true) -> { v.t(DeviceType.COMPUTER, 55, "Apple $m"); v.o("macOS", 50, "mDNS device-info") }
                        m.startsWith("iPhone", true) -> { v.t(DeviceType.SMARTPHONE, 60, m); v.o("iOS", 50, "mDNS device-info") }
                        m.startsWith("iPad", true) -> { v.t(DeviceType.TABLET, 60, m); v.o("iPadOS", 50, "mDNS device-info") }
                        m.startsWith("Xserve", true) || m.contains("RackMac", true) -> v.t(DeviceType.SERVER, 40, m)
                        m.contains("Synology", true) || m.contains("DS", false) -> v.t(DeviceType.NAS, 20, m)
                    }
                }
                type.contains("_googlecast") -> {
                    val md = txt["md"]
                    md?.let { v.m(it, 65, "mDNS Google Cast md=$it") }
                    when {
                        md?.contains("Nest", true) == true || md?.contains("Home", true) == true -> v.t(DeviceType.SPEAKER, 50, "Google Nest/Home")
                        md?.contains("TV", true) == true -> v.t(DeviceType.TV, 50, "Google Cast TV")
                        else -> v.t(DeviceType.MEDIA_PLAYER, 45, "Google Cast")
                    }
                }
                type.contains("_ipp") || type.contains("_printer") || type.contains("_pdl-datastream") || type.contains("_uscan") || type.contains("_scanner") -> {
                    v.t(DeviceType.PRINTER, 55, "mDNS ${s.type}")
                    (txt["ty"] ?: txt["product"]?.trim('(', ')'))?.let { v.m(it, 60, "mDNS Drucker ty=$it") }
                }
                type.contains("_hap") || type.contains("_homekit") -> {
                    val ci = txt["ci"]?.toIntOrNull()
                    when (ci) {
                        2 -> v.t(DeviceType.SMART_HOME_HUB, 50, "HomeKit Bridge")
                        17 -> v.t(DeviceType.CAMERA, 50, "HomeKit Kamera")
                        else -> v.t(DeviceType.IOT, 40, "HomeKit-Zubehör (Kategorie ${ci ?: "?"})")
                    }
                    txt["md"]?.let { v.m(it, 55, "HomeKit md=$it") }
                }
                type.contains("_sonos") -> v.t(DeviceType.SPEAKER, 55, "mDNS Sonos")
                type.contains("_spotify-connect") -> v.t(DeviceType.SPEAKER, 15, "Spotify Connect")
                type.contains("_smb") || type.contains("_afpovertcp") || type.contains("_adisk") || type.contains("_nfs") -> {
                    v.t(DeviceType.NAS, 18, "Dateifreigabe via mDNS (${s.type})"); v.t(DeviceType.COMPUTER, 10, "Dateifreigabe via mDNS")
                }
                type.contains("_workstation") -> { v.t(DeviceType.COMPUTER, 25, "mDNS Workstation"); v.o("Linux (Avahi)", 20, "_workstation._tcp (Avahi)") }
                type.contains("_companion-link") -> v.t(DeviceType.SMARTPHONE, 12, "Apple Companion Link")
                type.contains("_home-assistant") -> v.t(DeviceType.SMART_HOME_HUB, 60, "Home Assistant")
                type.contains("_esphomelib") || type.contains("_shelly") || type.contains("_miio") -> v.t(DeviceType.IOT, 55, "mDNS ${s.type}")
                type.contains("_matter") -> v.t(DeviceType.IOT, 35, "Matter-Gerät")
                type.contains("_hue") -> v.t(DeviceType.SMART_HOME_HUB, 50, "Philips Hue Bridge")
                type.contains("_axis-video") || type.contains("_onvif") || type.contains("_rtsp") -> v.t(DeviceType.CAMERA, 45, "mDNS ${s.type}")
                type.contains("_androidtvremote") -> { v.t(DeviceType.TV, 50, "Android TV"); v.o("Android TV", 50, "mDNS") }
                type.contains("_amzn-wplay") -> v.t(DeviceType.MEDIA_PLAYER, 45, "Amazon Fire TV")
                type.contains("_nvstream") -> v.t(DeviceType.COMPUTER, 20, "NVIDIA GameStream")
                type.contains("_plexmediasvr") -> v.t(DeviceType.SERVER, 30, "Plex Media Server")
                type.contains("_ssh") || type.contains("_sftp") -> v.t(DeviceType.SERVER, 8, "SSH per mDNS angekündigt")
            }
        }

        // UPnP (strong, device-reported)
        d.upnp?.let { u ->
            val dt = u.deviceType?.lowercase() ?: ""
            when {
                dt.contains("internetgatewaydevice") -> v.t(DeviceType.ROUTER, 55, "UPnP InternetGatewayDevice")
                dt.contains("mediarenderer") -> v.t(DeviceType.TV, 25, "UPnP MediaRenderer")
                dt.contains("mediaserver") -> v.t(DeviceType.NAS, 25, "UPnP MediaServer")
                dt.contains("printer") -> v.t(DeviceType.PRINTER, 50, "UPnP Printer")
                dt.contains("wlanaccesspoint") || dt.contains("wfadevice") -> v.t(DeviceType.ACCESS_POINT, 35, "UPnP ${u.deviceType}")
                dt.contains("zoneplayer") -> v.t(DeviceType.SPEAKER, 55, "Sonos ZonePlayer")
                dt.contains("dial") -> v.t(DeviceType.TV, 20, "DIAL (Smart-TV/Streaming)")
                dt.contains("basic") && (u.manufacturer?.contains("Synology", true) == true) -> v.t(DeviceType.NAS, 50, "Synology UPnP")
            }
            val model = listOfNotNull(u.manufacturer, u.modelName, u.modelNumber?.takeIf { it != u.modelName }).joinToString(" ").trim()
            if (model.isNotEmpty()) v.m(model, 55, "UPnP-Beschreibung")
            u.manufacturer?.let { mf -> VENDOR_TYPES.firstOrNull { it.first.containsMatchIn(mf) }?.let { (_, t) -> v.t(t, 15, "UPnP-Hersteller $mf") } }
            u.firmwareVersion?.let { v.firmware = it to "UPnP firmwareVersion" }
            u.server?.let { s ->
                when {
                    s.contains("Windows", true) -> v.o("Windows", 25, "SSDP SERVER: $s")
                    s.contains("Linux", true) -> v.o("Linux", 15, "SSDP SERVER: $s")
                    s.contains("Darwin", true) || s.contains("macOS", true) -> v.o("macOS", 20, "SSDP SERVER")
                }
            }
        }

        // WS-Discovery
        d.wsd?.let { w ->
            val types = w.types.joinToString(" ").lowercase()
            when {
                types.contains("networkvideotransmitter") -> v.t(DeviceType.CAMERA, 60, "ONVIF NetworkVideoTransmitter")
                types.contains("printdevicetype") || types.contains("print") -> v.t(DeviceType.PRINTER, 45, "WS-Discovery Drucker")
                types.contains("scandevicetype") -> v.t(DeviceType.PRINTER, 30, "WS-Discovery Scanner")
                types.contains("computer") -> { v.t(DeviceType.COMPUTER, 45, "WS-Discovery pub:Computer"); v.o("Windows", 40, "WS-Discovery pub:Computer") }
            }
        }

        // NetBIOS
        d.netbios?.let { nb ->
            v.o("Windows oder Samba", 10, "NetBIOS-Namen")
            if (nb.fileServer) v.t(DeviceType.COMPUTER, 8, "NetBIOS File-Server-Dienst")
        }

        // Services
        val open = d.openServices
        val ports = open.map { it.port }.toSet()
        for (s in open) {
            s.smb?.osVersion?.let { os ->
                if (os.startsWith("Samba")) v.o("Linux/Unix (Samba)", 35, "SMB NTLM-Version 6.1.0") else v.o(os.substringBefore(" (NT"), 85, "SMB/NTLM: $os")
                if (os.contains("Server", true)) v.t(DeviceType.SERVER, 40, "Windows Server ($os)") else if (!os.startsWith("Samba")) v.t(DeviceType.COMPUTER, 40, "Windows-Client ($os)")
            }
            s.facts["os.hint"]?.let { v.o(it, 30, "Banner ${s.name}: ${s.product ?: ""}") }
            when (s.facts["device.hint"]) {
                "router" -> v.t(DeviceType.ROUTER, 25, "Banner ${s.product}")
                "camera" -> v.t(DeviceType.CAMERA, 35, "Banner ${s.product}")
                "nas" -> v.t(DeviceType.NAS, 35, "Banner ${s.product}")
                "network" -> v.t(DeviceType.SWITCH, 25, "Netzwerkgeräte-Banner ${s.product}")
                "firewall" -> v.t(DeviceType.FIREWALL, 35, "Banner ${s.product}")
                "android" -> { v.o("Android", 40, "ADB-Dienst"); v.t(DeviceType.MEDIA_PLAYER, 10, "ADB über Netzwerk (häufig Android-TV-Boxen)") }
                "embedded" -> v.t(DeviceType.IOT, 8, "Embedded-Banner ${s.product}")
                "printserver" -> v.t(DeviceType.SERVER, 8, "CUPS")
                "iot" -> v.t(DeviceType.IOT, 25, "CoAP")
            }
            s.facts["device.type"]?.let { runCatching { DeviceType.valueOf(it) }.getOrNull()?.let { t -> v.t(t, 45, "Web-Oberfläche: ${s.http?.application ?: s.product}") } }
            s.http?.application?.let { app -> if (app.contains("FRITZ", true)) v.m("AVM FRITZ!Box", 50, "Web-Oberfläche") }
            s.facts["product.extra"]?.let { if (s.name == "adb") v.m(it, 60, "ADB ro.product.model") }
            s.facts["snmp.vendor"]?.let { vendor -> v.m("$vendor (SNMP)", 20, "SNMPv3 EngineID Enterprise") }
            s.facts["redis.os"]?.let { v.o(it, 30, "Redis INFO os") }
            if (s.name == "mssql") v.o("Windows", 30, "Microsoft SQL Server")
            if (s.product?.contains("Microsoft", true) == true || s.product?.contains("IIS", true) == true) v.o("Windows", 30, "Microsoft-Dienst ${s.product}")
        }
        if (ports.containsAll(listOf(135, 445)) || 3389 in ports) { v.t(DeviceType.COMPUTER, 20, "Windows-typische Ports (135/445/3389)"); v.o("Windows", 25, "Ports 135/445/3389") }
        if (62078 in ports) { v.t(DeviceType.SMARTPHONE, 45, "Port 62078 (Apple iPhone/iPad lockdownd)"); v.o("iOS/iPadOS", 45, "Port 62078") }
        if (ports.any { it in 9100..9102 } || 515 in ports || 631 in ports) v.t(DeviceType.PRINTER, 30, "Druckerports (9100/515/631)")
        if (554 in ports || 8554 in ports || 37777 in ports) v.t(DeviceType.CAMERA, 25, "Streaming-/DVR-Ports (554/37777)")
        if (8008 in ports && 8009 in ports) v.t(DeviceType.MEDIA_PLAYER, 30, "Google-Cast-Ports 8008/8009")
        if (1400 in ports) v.t(DeviceType.SPEAKER, 30, "Sonos-Port 1400")
        if (32400 in ports) v.t(DeviceType.SERVER, 25, "Plex-Port 32400")
        if (5000 in ports && 5001 in ports) v.t(DeviceType.NAS, 25, "Synology-DSM-Ports 5000/5001")
        if (548 in ports) v.t(DeviceType.NAS, 12, "AFP-Port 548")
        if (2049 in ports || 3260 in ports) v.t(DeviceType.NAS, 20, "NFS/iSCSI")
        if (ports.any { it in setOf(502, 102, 44818, 20000) }) v.t(DeviceType.IOT, 20, "Industrieprotokoll-Port")
        if (8123 in ports) v.t(DeviceType.SMART_HOME_HUB, 30, "Home-Assistant-Port 8123")
        if (1883 in ports || 8883 in ports) v.t(DeviceType.SMART_HOME_HUB, 10, "MQTT-Broker")
        if (8291 in ports || 8728 in ports) { v.t(DeviceType.ROUTER, 40, "MikroTik Winbox/API"); v.o("MikroTik RouterOS", 40, "Port 8291/8728") }
        if (5060 in ports) v.t(DeviceType.VOIP, 8, "SIP")
        if (7000 in ports && d.vendor?.contains("Apple", true) == true) v.t(DeviceType.COMPUTER, 8, "AirPlay-Empfänger (Apple)")
        if (22 in ports && open.size >= 3 && v.type.isEmpty()) v.t(DeviceType.SERVER, 15, "Mehrere Serverdienste inkl. SSH")
        if (open.any { it.name == "http" || it.name == "https" } && v.type.isEmpty()) v.t(DeviceType.IOT, 6, "Nur Weboberfläche erkannt")

        // Hostname hints
        for (h in d.hostnames.map { it.name.lowercase() }) {
            when {
                Regex("iphone").containsMatchIn(h) -> { v.t(DeviceType.SMARTPHONE, 30, "Hostname $h"); v.o("iOS", 20, "Hostname") }
                Regex("ipad").containsMatchIn(h) -> { v.t(DeviceType.TABLET, 30, "Hostname $h"); v.o("iPadOS", 20, "Hostname") }
                Regex("macbook|imac|mac-?mini|mbp").containsMatchIn(h) -> { v.t(DeviceType.COMPUTER, 30, "Hostname $h"); v.o("macOS", 20, "Hostname") }
                Regex("android|galaxy|pixel|redmi|oneplus|xiaomi|huawei").containsMatchIn(h) -> { v.t(DeviceType.SMARTPHONE, 25, "Hostname $h"); v.o("Android", 15, "Hostname") }
                Regex("desktop-|laptop-|^pc-|-pc$|workstation|notebook").containsMatchIn(h) -> { v.t(DeviceType.COMPUTER, 25, "Hostname $h"); v.o("Windows", 10, "Hostname (Windows-Standardschema)") }
                Regex("fritz|router|gateway|speedport|easybox|o2box|homebox").containsMatchIn(h) -> v.t(DeviceType.ROUTER, 25, "Hostname $h")
                Regex("repeater|mesh|^ap-|-ap$|unifi|deco").containsMatchIn(h) -> v.t(DeviceType.ACCESS_POINT, 25, "Hostname $h")
                Regex("nas|diskstation|synology|qnap|truenas|unraid").containsMatchIn(h) -> v.t(DeviceType.NAS, 30, "Hostname $h")
                Regex("printer|drucker|^hp[a-f0-9]{6}|brn|epson|canon").containsMatchIn(h) -> v.t(DeviceType.PRINTER, 30, "Hostname $h")
                Regex("cam|ipc|nvr|dvr").containsMatchIn(h) -> v.t(DeviceType.CAMERA, 20, "Hostname $h")
                Regex("tv|bravia|webos|tizen|firetv|roku|chromecast|shield").containsMatchIn(h) -> v.t(DeviceType.TV, 25, "Hostname $h")
                Regex("playstation|ps[45]|xbox|switch|nintendo").containsMatchIn(h) -> v.t(DeviceType.GAME_CONSOLE, 35, "Hostname $h")
                Regex("echo|alexa|sonos|homepod|nest").containsMatchIn(h) -> v.t(DeviceType.SPEAKER, 25, "Hostname $h")
                Regex("esp|shelly|tasmota|sonoff|tuya|wled|hue|tado|nuki|homematic|ccu").containsMatchIn(h) -> v.t(DeviceType.IOT, 30, "Hostname $h")
                Regex("raspberrypi|pihole|homeassistant|proxmox|server|srv").containsMatchIn(h) -> v.t(DeviceType.SERVER, 25, "Hostname $h")
            }
        }

        val bestType = v.type.maxByOrNull { it.value }
        val typeEst = if (bestType == null) Estimate(DeviceType.UNKNOWN, Evidence.ESTIMATED, 0, listOf("Keine ausreichenden Merkmale"))
        else Estimate(bestType.key, Evidence.ESTIMATED, bestType.value.coerceAtMost(95), v.typeWhy[bestType.key].orEmpty().distinct().take(6))
        val bestOs = v.os.maxByOrNull { it.value }
        val osEst = bestOs?.let { Estimate(it.key, Evidence.ESTIMATED, it.value.coerceAtMost(95), v.osWhy[it.key].orEmpty().distinct().take(5)) }
        val modelEst = v.model?.let { Estimate(it.first, Evidence.REPORTED, v.modelWeight.coerceAtMost(95), listOf(it.second)) }
        val fwEst = v.firmware?.let { Estimate(it.first, Evidence.REPORTED, 70, listOf(it.second)) }
        return Classification(typeEst, osEst, modelEst, fwEst)
    }
}
