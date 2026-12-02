package com.netsentinel.core.wireless

import com.netsentinel.core.util.ByteReader
import com.netsentinel.core.util.Hex
import kotlinx.serialization.Serializable

@Serializable
enum class BtTransport(val label: String) { LE("Bluetooth LE"), CLASSIC("Bluetooth Classic"), DUAL("Classic + LE") }

@Serializable
enum class BtAddressType(val label: String) {
    PUBLIC("öffentlich (fest)"),
    RANDOM_STATIC("zufällig, statisch"),
    RANDOM_RESOLVABLE("zufällig, rotierend (privat)"),
    RANDOM_NON_RESOLVABLE("zufällig, nicht auflösbar"),
    UNKNOWN("unbekannt"),
}

@Serializable
enum class BtCategory(val label: String) {
    PHONE("Smartphone / Telefon"),
    COMPUTER("Computer / Laptop"),
    TABLET("Tablet"),
    WATCH("Smartwatch / Fitness-Tracker"),
    HEADPHONES("Kopfhörer / Headset"),
    SPEAKER("Lautsprecher / Audio"),
    CAR("Auto / Freisprecheinrichtung"),
    TV("TV / Display / Streaming"),
    CAMERA("Kamera"),
    PRINTER("Drucker / Scanner"),
    INPUT("Eingabegerät (Tastatur, Maus, Controller)"),
    HEALTH("Gesundheit / Sport-Sensor"),
    TRACKER("Tracker (Find My, SmartTag, Tile …)"),
    BEACON("Beacon"),
    SMART_HOME("Smart Home / IoT"),
    LIGHT("Beleuchtung"),
    LOCK("Zutritt / Schloss"),
    NETWORK("Netzwerkgerät"),
    GAMING("Spielkonsole / Spielzeug"),
    UNKNOWN("Unbekannt"),
}

/** One Bluetooth device from a passive scan (advertisements / inquiry responses). No connection is made. */
@Serializable
data class BtDevice(
    val address: String,
    val transport: BtTransport,
    val addressType: BtAddressType = BtAddressType.UNKNOWN,
    val name: String? = null,
    val rssi: Int? = null,
    val txPower: Int? = null,
    val classOfDevice: Int? = null,
    val appearance: Int? = null,
    val manufacturerData: Map<Int, String> = emptyMap(),
    val serviceUuids: List<String> = emptyList(),
    val serviceData: Map<String, String> = emptyMap(),
    val connectable: Boolean? = null,
    val bonded: Boolean = false,
    val firstSeenMs: Long = 0,
    val lastSeenMs: Long = 0,
    val seenCount: Int = 1,
    val vendor: String? = null,
) {
    fun mergeWith(o: BtDevice): BtDevice = copy(
        transport = if (transport != o.transport) BtTransport.DUAL else transport,
        addressType = if (addressType == BtAddressType.UNKNOWN) o.addressType else addressType,
        name = o.name ?: name,
        rssi = o.rssi ?: rssi,
        txPower = o.txPower ?: txPower,
        classOfDevice = o.classOfDevice ?: classOfDevice,
        appearance = o.appearance ?: appearance,
        manufacturerData = manufacturerData + o.manufacturerData,
        serviceUuids = (serviceUuids + o.serviceUuids).distinct(),
        serviceData = serviceData + o.serviceData,
        connectable = o.connectable ?: connectable,
        bonded = bonded || o.bonded,
        firstSeenMs = listOf(firstSeenMs, o.firstSeenMs).filter { it > 0 }.minOrNull() ?: 0,
        lastSeenMs = maxOf(lastSeenMs, o.lastSeenMs),
        seenCount = seenCount + 1,
        vendor = vendor ?: o.vendor,
    )
}

/** Parsed advertising data (Core Specification Supplement, Part A). */
data class AdvertisingData(
    val flags: Int? = null,
    val name: String? = null,
    val txPower: Int? = null,
    val appearance: Int? = null,
    val classOfDevice: Int? = null,
    val serviceUuids: List<String> = emptyList(),
    val serviceData: Map<String, String> = emptyMap(),
    val manufacturerData: Map<Int, String> = emptyMap(),
)

object BtUuid {
    const val BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"

    fun from16(v: Int) = "0000%04x$BASE_SUFFIX".format(v and 0xFFFF)
    fun from32(v: Long) = "%08x$BASE_SUFFIX".format(v and 0xFFFFFFFFL)

    /** 16-bit alias of a SIG base UUID, otherwise null. */
    fun short(uuid: String): Int? {
        val u = uuid.lowercase()
        if (!u.endsWith(BASE_SUFFIX) || !u.startsWith("0000")) return null
        return u.substring(4, 8).toIntOrNull(16)
    }

    fun from128LittleEndian(b: ByteArray): String {
        val be = b.reversedArray()
        val h = Hex.encode(be)
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}"
    }

    fun label(uuid: String): String {
        val s = short(uuid) ?: return uuid
        return BtKnown.SERVICES[s] ?: BtKnown.MEMBER_UUIDS[s]?.let { "0x%04X (%s)".format(s, it) } ?: "0x%04X".format(s)
    }
}

object AdvertisingParser {
    /** Parses raw advertising/scan-response bytes; malformed structures are skipped safely. */
    fun parse(bytes: ByteArray): AdvertisingData {
        var flags: Int? = null; var name: String? = null; var shortName: String? = null; var tx: Int? = null
        var appearance: Int? = null; var cod: Int? = null
        val uuids = ArrayList<String>(); val sd = LinkedHashMap<String, String>(); val md = LinkedHashMap<Int, String>()
        var pos = 0
        while (pos < bytes.size) {
            val len = bytes[pos].toInt() and 0xFF
            if (len == 0) break
            if (pos + 1 + len > bytes.size) break
            val type = bytes[pos + 1].toInt() and 0xFF
            val data = bytes.copyOfRange(pos + 2, pos + 1 + len)
            runCatching {
                val r = ByteReader(data)
                when (type) {
                    0x01 -> flags = if (data.isNotEmpty()) data[0].toInt() and 0xFF else null
                    0x02, 0x03 -> while (r.remaining >= 2) uuids += BtUuid.from16(r.u16le())
                    0x04, 0x05 -> while (r.remaining >= 4) uuids += BtUuid.from32(r.u32le())
                    0x06, 0x07 -> while (r.remaining >= 16) uuids += BtUuid.from128LittleEndian(r.bytes(16))
                    0x08 -> shortName = String(data, Charsets.UTF_8)
                    0x09 -> name = String(data, Charsets.UTF_8)
                    0x0A -> tx = if (data.isNotEmpty()) data[0].toInt() else null
                    0x0D -> if (data.size >= 3) cod = (data[0].toInt() and 0xFF) or ((data[1].toInt() and 0xFF) shl 8) or ((data[2].toInt() and 0xFF) shl 16)
                    0x16 -> if (data.size >= 2) sd[BtUuid.from16(r.u16le())] = Hex.encode(r.bytes(r.remaining))
                    0x20 -> if (data.size >= 4) sd[BtUuid.from32(r.u32le())] = Hex.encode(r.bytes(r.remaining))
                    0x21 -> if (data.size >= 16) sd[BtUuid.from128LittleEndian(r.bytes(16))] = Hex.encode(r.bytes(r.remaining))
                    0x19 -> if (data.size >= 2) appearance = r.u16le()
                    0xFF -> if (data.size >= 2) md[r.u16le()] = Hex.encode(r.bytes(r.remaining))
                }
            }
            pos += 1 + len
        }
        return AdvertisingData(flags, (name ?: shortName)?.let { sanitizeName(it) }, tx, appearance, cod, uuids.distinct(), sd, md)
    }

    fun sanitizeName(s: String): String? = s.filter { it.code >= 0x20 && it.code != 0x7F && it != '�' }.trim().take(64).ifEmpty { null }
}

/**
 * Small, curated excerpt of public Bluetooth SIG assigned numbers (company identifiers and 16-bit UUIDs) needed for
 * classification. Values verified against the official lists; the full lists are not redistributed.
 */
object BtKnown {
    val COMPANIES = mapOf(
        0x0000 to "Ericsson", 0x0001 to "Nokia", 0x0002 to "Intel", 0x0006 to "Microsoft", 0x0008 to "Motorola",
        0x000A to "Qualcomm (QTIL)", 0x000D to "Texas Instruments", 0x000F to "Broadcom", 0x001D to "Qualcomm", 0x0046 to "MediaTek",
        0x004C to "Apple", 0x0057 to "Harman", 0x0059 to "Nordic Semiconductor", 0x0065 to "HP", 0x0067 to "GN Hearing",
        0x006B to "Polar", 0x0075 to "Samsung", 0x0078 to "Nike", 0x0087 to "Garmin", 0x009E to "Bose", 0x00C4 to "LG Electronics",
        0x00E0 to "Google", 0x0100 to "TomTom", 0x010F to "HiSilicon", 0x012D to "Sony", 0x0131 to "Cypress Semiconductor",
        0x0157 to "Huami (Amazfit)", 0x015D to "Estimote", 0x0171 to "Amazon", 0x01A9 to "Canon", 0x01AB to "Meta Platforms",
        0x01DA to "Logitech", 0x01DD to "Philips", 0x022B to "Tesla", 0x027D to "Huawei", 0x02C5 to "Lenovo", 0x02E5 to "Espressif",
        0x02FF to "Silicon Labs", 0x038F to "Xiaomi", 0x03FF to "Withings", 0x0499 to "Ruuvi", 0x058E to "Meta Platforms Technologies",
        0x05A7 to "Sonos", 0x05D6 to "Zhuhai Jieli", 0x0600 to "iRobot", 0x0822 to "Adafruit", 0x0969 to "Woan (SwitchBot)",
    )

    val SERVICES = mapOf(
        0x1800 to "GAP", 0x1801 to "GATT", 0x1802 to "Immediate Alert", 0x1803 to "Link Loss", 0x1804 to "Tx Power", 0x1805 to "Current Time",
        0x1808 to "Glucose", 0x1809 to "Health Thermometer", 0x180A to "Device Information", 0x180D to "Heart Rate", 0x180F to "Battery",
        0x1810 to "Blood Pressure", 0x1811 to "Alert Notification", 0x1812 to "Human Interface Device", 0x1814 to "Running Speed and Cadence",
        0x1816 to "Cycling Speed and Cadence", 0x1818 to "Cycling Power", 0x1819 to "Location and Navigation", 0x181A to "Environmental Sensing",
        0x181B to "Body Composition", 0x181C to "User Data", 0x181D to "Weight Scale", 0x181F to "Continuous Glucose Monitoring",
        0x1822 to "Pulse Oximeter", 0x1826 to "Fitness Machine", 0x1827 to "Mesh Provisioning", 0x1828 to "Mesh Proxy",
        0x1843 to "Audio Input Control", 0x1844 to "Volume Control", 0x1846 to "Coordinated Set Identification", 0x1848 to "Media Control",
        0x184E to "Audio Stream Control", 0x184F to "Broadcast Audio Scan", 0x1850 to "Published Audio Capabilities",
        0x1852 to "Broadcast Audio Announcement", 0x1853 to "Common Audio", 0x1854 to "Hearing Access", 0x1858 to "Gaming Audio",
    )

    /** 16-bit UUIDs assigned to member companies (used in advertisements). */
    val MEMBER_UUIDS = mapOf(
        0xFEED to "Tile", 0xFEEC to "Tile", 0xFD84 to "Tile", 0xFD5A to "Samsung", 0xFD69 to "Samsung", 0xFEAA to "Google (Eddystone)",
        0xFE2C to "Google (Fast Pair)", 0xFE9F to "Google", 0xFEF3 to "Google", 0xFD6F to "Apple/Google (Exposure Notification)",
        0xFD44 to "Apple", 0xFCB2 to "Apple", 0xFE13 to "Apple", 0xFE95 to "Xiaomi", 0xFE59 to "Nordic Semiconductor (DFU)",
        0xFE33 to "Chipolo", 0xFE03 to "Amazon", 0xFEB8 to "Meta Platforms", 0xFE0F to "Signify (Philips Hue)", 0xFE07 to "Sonos",
        0xFE78 to "HP", 0xFDDF to "Harman", 0xFE9A to "Estimote", 0xFD82 to "Sony", 0xFEB2 to "Microsoft", 0xFE21 to "Bose",
    )

    /** Appearance categories (bits 6–15 of the 16-bit appearance value). */
    val APPEARANCE = mapOf(
        0x001 to "Telefon", 0x002 to "Computer", 0x003 to "Uhr", 0x004 to "Uhr (Wand)", 0x005 to "Display", 0x006 to "Fernbedienung",
        0x007 to "Brille", 0x008 to "Tag", 0x009 to "Schlüsselanhänger", 0x00A to "Media-Player", 0x00B to "Barcode-Scanner",
        0x00C to "Thermometer", 0x00D to "Herzfrequenz-Sensor", 0x00E to "Blutdruck", 0x00F to "Eingabegerät (HID)", 0x010 to "Blutzucker",
        0x011 to "Lauf-Sensor", 0x012 to "Fahrrad", 0x013 to "Steuergerät", 0x014 to "Netzwerkgerät", 0x015 to "Sensor",
        0x016 to "Leuchte", 0x017 to "Ventilator", 0x018 to "Heizung/Lüftung", 0x019 to "Klimaanlage", 0x01A to "Luftbefeuchter",
        0x01B to "Heizung", 0x01C to "Zutrittskontrolle", 0x01D to "Motorisiertes Gerät", 0x01E to "Stromversorgung",
        0x01F to "Lichtquelle", 0x020 to "Jalousie", 0x021 to "Audio-Ausgabe", 0x022 to "Audio-Quelle", 0x023 to "Fahrzeug",
        0x024 to "Haushaltsgerät", 0x025 to "Tragbares Audiogerät", 0x026 to "Fluggerät", 0x027 to "AV-Gerät", 0x028 to "Bildschirm",
        0x029 to "Hörgerät", 0x02A to "Gaming", 0x02B to "Beschilderung", 0x031 to "Pulsoximeter", 0x032 to "Waage",
        0x033 to "Mobilitätshilfe", 0x034 to "Glukosemonitor", 0x035 to "Insulinpumpe", 0x036 to "Medikamentenabgabe",
        0x037 to "Spirometer", 0x051 to "Outdoor-Sport",
    )
}

data class BtClassification(val category: BtCategory, val confidence: Confidence, val reasons: List<String>, val tracker: TrackerType? = null)

enum class TrackerType(val label: String) {
    APPLE_FIND_MY_SEPARATED("Find-My-Gerät, vom Besitzer getrennt (z. B. AirTag)"),
    APPLE_FIND_MY("Find-My-Gerät in Besitzernähe"),
    SAMSUNG_SMARTTAG("Samsung SmartTag"),
    TILE("Tile-Tracker"),
    GOOGLE_FIND_MY_DEVICE("Tracker im Google-„Mein Gerät finden“-Netzwerk"),
    CHIPOLO("Chipolo-Tracker"),
}

/** Classification of Bluetooth devices from Class of Device, appearance, services, manufacturer data and name. */
object BtClassifier {

    fun manufacturer(d: BtDevice): String? = d.manufacturerData.keys.firstNotNullOfOrNull { BtKnown.COMPANIES[it] }
        ?: d.serviceUuids.firstNotNullOfOrNull { BtUuid.short(it)?.let { s -> BtKnown.MEMBER_UUIDS[s]?.substringBefore(" (") } }
        ?: d.vendor

    fun tracker(d: BtDevice): TrackerType? {
        d.manufacturerData[0x004C]?.let { hex ->
            val b = runCatching { Hex.decode(hex) }.getOrNull() ?: return@let
            if (b.isNotEmpty() && (b[0].toInt() and 0xFF) == 0x12) {
                return if (b.size >= 2 && (b[1].toInt() and 0xFF) == 0x19) TrackerType.APPLE_FIND_MY_SEPARATED else TrackerType.APPLE_FIND_MY
            }
        }
        val shorts = (d.serviceUuids + d.serviceData.keys).mapNotNull { BtUuid.short(it) }.toSet()
        if (0xFD5A in shorts) return TrackerType.SAMSUNG_SMARTTAG
        if (0xFEED in shorts || 0xFEEC in shorts || 0xFD84 in shorts) return TrackerType.TILE
        if (0xFE33 in shorts) return TrackerType.CHIPOLO
        d.serviceData[BtUuid.from16(0xFEAA)]?.let { hex ->
            val frame = hex.take(2).toIntOrNull(16)
            if (frame == 0x40 || frame == 0x41) return TrackerType.GOOGLE_FIND_MY_DEVICE
        }
        return null
    }

    fun isBeacon(d: BtDevice): String? {
        d.manufacturerData[0x004C]?.let { hex -> if (hex.startsWith("0215")) return "iBeacon" }
        d.serviceData[BtUuid.from16(0xFEAA)]?.let { hex ->
            return when (hex.take(2).toIntOrNull(16)) { 0x00 -> "Eddystone-UID"; 0x10 -> "Eddystone-URL"; 0x20 -> "Eddystone-TLM"; 0x30 -> "Eddystone-EID"; else -> null }
        }
        d.manufacturerData.values.forEach { hex -> if (hex.startsWith("beac", true)) return "AltBeacon" }
        return null
    }

    fun codCategory(cod: Int): Pair<BtCategory, String>? {
        val major = (cod shr 8) and 0x1F
        val minor = (cod shr 2) and 0x3F
        val avMinor = cod and 0x1FFC
        return when (major) {
            1 -> if (minor == 7) BtCategory.TABLET to "Gerätklasse Tablet" else BtCategory.COMPUTER to "Gerätklasse Computer"
            2 -> BtCategory.PHONE to "Gerätklasse Telefon"
            3 -> BtCategory.NETWORK to "Gerätklasse Netzwerk-Zugangspunkt"
            4 -> when (avMinor) {
                0x0404, 0x0408, 0x0418 -> BtCategory.HEADPHONES to "Gerätklasse Headset/Kopfhörer"
                0x0414, 0x041C, 0x0428 -> BtCategory.SPEAKER to "Gerätklasse Lautsprecher/Audio"
                0x0420 -> BtCategory.CAR to "Gerätklasse Autoradio"
                0x0430, 0x0434 -> BtCategory.CAMERA to "Gerätklasse Videokamera/Camcorder"
                0x0424, 0x0438, 0x043C, 0x0440 -> BtCategory.TV to "Gerätklasse Video/Display"
                0x0448 -> BtCategory.GAMING to "Gerätklasse Spielzeug"
                0x044C -> BtCategory.HEALTH to "Gerätklasse Hörgerät"
                else -> BtCategory.SPEAKER to "Gerätklasse Audio/Video"
            }
            5 -> BtCategory.INPUT to "Gerätklasse Peripherie"
            6 -> when {
                cod and 0x20 != 0 -> BtCategory.CAMERA to "Gerätklasse Imaging: Kamera"
                cod and 0x80 != 0 || cod and 0x40 != 0 -> BtCategory.PRINTER to "Gerätklasse Imaging: Drucker/Scanner"
                cod and 0x10 != 0 -> BtCategory.TV to "Gerätklasse Imaging: Display"
                else -> BtCategory.PRINTER to "Gerätklasse Imaging"
            }
            7 -> BtCategory.WATCH to "Gerätklasse Wearable"
            8 -> BtCategory.GAMING to "Gerätklasse Spielzeug"
            9 -> BtCategory.HEALTH to "Gerätklasse Gesundheit"
            else -> null
        }
    }

    fun appearanceCategory(appearance: Int): Pair<BtCategory, String>? {
        val cat = appearance shr 6
        val label = BtKnown.APPEARANCE[cat] ?: return null
        val c = when (cat) {
            0x001 -> BtCategory.PHONE
            0x002 -> BtCategory.COMPUTER
            0x003, 0x011, 0x012, 0x051 -> BtCategory.WATCH
            0x005, 0x028, 0x027 -> BtCategory.TV
            0x006, 0x00F, 0x00B -> BtCategory.INPUT
            0x007 -> BtCategory.WATCH
            0x008, 0x009 -> BtCategory.TRACKER
            0x00A, 0x021, 0x022 -> BtCategory.SPEAKER
            0x025 -> BtCategory.HEADPHONES
            0x00C, 0x00D, 0x00E, 0x010, 0x029, 0x031, 0x032, 0x033, 0x034, 0x035, 0x036, 0x037 -> BtCategory.HEALTH
            0x014 -> BtCategory.NETWORK
            0x016, 0x01F -> BtCategory.LIGHT
            0x01C -> BtCategory.LOCK
            0x013, 0x015, 0x017, 0x018, 0x019, 0x01A, 0x01B, 0x01D, 0x01E, 0x020, 0x024 -> BtCategory.SMART_HOME
            0x023, 0x026 -> BtCategory.CAR
            0x02A -> BtCategory.GAMING
            else -> BtCategory.UNKNOWN
        }
        return c to "Erscheinungsbild \"$label\""
    }

    private val NAME_RULES: List<Pair<Regex, BtCategory>> = listOf(
        "airpods|buds|earbud|headset|headphone|kopfhörer|wh-1000|wf-1000|jabra|beats|soundcore|freebuds|qc ?(35|45|ultra)" to BtCategory.HEADPHONES,
        "watch|band|fitbit|garmin|amazfit|mi smart band|whoop|polar|suunto|charge \\d|forerunner|fenix" to BtCategory.WATCH,
        "iphone|galaxy [sazm]\\d|pixel \\d|xperia|redmi|oneplus|moto [eg]|huawei p\\d|nokia" to BtCategory.PHONE,
        "ipad|galaxy tab|tablet|mediapad|kindle" to BtCategory.TABLET,
        "macbook|imac|thinkpad|laptop|desktop-|surface|notebook|-pc$|^pc-" to BtCategory.COMPUTER,
        "jbl|bose|sonos|speaker|\\bboom|ue ?(boom|wonderboom)|marshall|soundlink|\\becho\\b|homepod|nest audio|alexa" to BtCategory.SPEAKER,
        "\\btv\\b|bravia|chromecast|fire ?tv|roku|apple tv|projector|beamer|\\[tv\\]" to BtCategory.TV,
        "cam\\b|camera|kamera|doorbell|\\bipc\\b|eufy|\\bring |arlo|wyze|blink|reolink|tapo c|ezviz|imou" to BtCategory.CAMERA,
        "printer|drucker|laserjet|deskjet|officejet|envy|pixma|ecotank|brother|epson" to BtCategory.PRINTER,
        "keyboard|tastatur|mouse|\\bmaus\\b|mx (master|keys)|controller|gamepad|dualsense|dualshock|xbox wireless|joy-?con|\\bpen\\b" to BtCategory.INPUT,
        "airtag|smarttag|\\btile\\b|chipolo|nut ?find|tracker" to BtCategory.TRACKER,
        "\\bcar\\b|my ?car|\\baudi\\b|\\bbmw\\b|\\bvw\\b|volkswagen|mercedes|\\bskoda|\\bseat\\b|toyota|\\bford\\b|tesla|uconnect|\\bsync\\b" to BtCategory.CAR,
        "\\bhue\\b|bulb|\\blamp|light|govee|nanoleaf|lifx|yeelight|\\bled\\b" to BtCategory.LIGHT,
        "\\block\\b|nuki|schloss|\\byale\\b|\\baugust\\b" to BtCategory.LOCK,
        "switchbot|tado|sensor|thermo|hygro|plug|mi home|aqara|shelly|eve |meross|tuya|ruuvi" to BtCategory.SMART_HOME,
        "switch|playstation|ps[45]|nintendo|xbox" to BtCategory.GAMING,
    ).map { (r, c) -> Regex(r, RegexOption.IGNORE_CASE) to c }

    fun classify(d: BtDevice): BtClassification {
        val reasons = ArrayList<String>()
        tracker(d)?.let { t -> return BtClassification(BtCategory.TRACKER, Confidence.HIGH, listOf("Advertisement entspricht: ${t.label}"), t) }
        d.classOfDevice?.let { cod -> codCategory(cod)?.let { (c, why) -> return BtClassification(c, Confidence.HIGH, listOf(why)) } }
        d.appearance?.let { a -> appearanceCategory(a)?.let { (c, why) -> if (c != BtCategory.UNKNOWN) return BtClassification(c, Confidence.HIGH, listOf(why)) } }
        isBeacon(d)?.let { b -> return BtClassification(BtCategory.BEACON, Confidence.HIGH, listOf("Sendet $b-Rahmen")) }
        val shorts = d.serviceUuids.mapNotNull { BtUuid.short(it) }.toSet()
        when {
            0x1812 in shorts -> return BtClassification(BtCategory.INPUT, Confidence.MEDIUM, listOf("Dienst Human Interface Device"))
            shorts.any { it in setOf(0x180D, 0x1814, 0x1816, 0x1818, 0x1826) } -> return BtClassification(BtCategory.WATCH, Confidence.MEDIUM, listOf("Sport-/Fitness-Dienste"))
            shorts.any { it in setOf(0x1808, 0x1809, 0x1810, 0x181D, 0x181F, 0x1822) } -> return BtClassification(BtCategory.HEALTH, Confidence.MEDIUM, listOf("Gesundheits-Dienste"))
            shorts.any { it in setOf(0x184E, 0x184F, 0x1850, 0x1853, 0x1844) } -> return BtClassification(BtCategory.HEADPHONES, Confidence.MEDIUM, listOf("LE-Audio-Dienste"))
            shorts.any { it in setOf(0x1827, 0x1828) } -> return BtClassification(BtCategory.SMART_HOME, Confidence.MEDIUM, listOf("Bluetooth-Mesh"))
            0xFE0F in shorts -> return BtClassification(BtCategory.LIGHT, Confidence.MEDIUM, listOf("Philips-Hue-Dienst"))
            0xFE95 in shorts -> return BtClassification(BtCategory.SMART_HOME, Confidence.MEDIUM, listOf("Xiaomi-MiBeacon"))
        }
        d.manufacturerData[0x004C]?.let { hex ->
            when (hex.take(2).toIntOrNull(16)) {
                0x07 -> return BtClassification(BtCategory.HEADPHONES, Confidence.MEDIUM, listOf("Apple-Kopplungsanzeige (AirPods/Beats)"))
                0x09, 0x0A -> return BtClassification(BtCategory.TV, Confidence.MEDIUM, listOf("Apple AirPlay"))
                0x10, 0x0C, 0x0F, 0x05 -> reasons += "Apple-Continuity-Nachricht (iPhone, iPad, Mac oder Watch)"
            }
        }
        d.name?.let { n -> NAME_RULES.firstOrNull { it.first.containsMatchIn(n) }?.let { (_, c) -> return BtClassification(c, Confidence.LOW, reasons + "Gerätename \"$n\"") } }
        if (d.manufacturerData.containsKey(0x0006) && d.manufacturerData[0x0006]?.startsWith("03") == true) return BtClassification(BtCategory.INPUT, Confidence.LOW, listOf("Microsoft Swift Pair"))
        if (0xFE2C in shorts) return BtClassification(BtCategory.HEADPHONES, Confidence.LOW, listOf("Google Fast Pair (meist Kopfhörer)"))
        if (d.manufacturerData.containsKey(0x004C)) return BtClassification(BtCategory.PHONE, Confidence.LOW, reasons.ifEmpty { listOf("Apple-Gerät") })
        return BtClassification(BtCategory.UNKNOWN, Confidence.LOW, reasons)
    }
}

/** Passive privacy/security observations for Bluetooth devices. */
object BtAssessor {
    private val PERSONAL_NAME = Regex("(?i)(\\b(von|de|of|di|du)\\s+\\p{Lu}[\\p{L}]+)|(\\p{L}+['’]s\\s)|(^\\p{Lu}[\\p{Ll}]+['’]s\\b)")

    /** [own] = the user marked the device as their own (advice addresses the owner). */
    fun observations(d: BtDevice, c: BtClassification, own: Boolean): List<EnvObservation> {
        val out = ArrayList<EnvObservation>()
        c.tracker?.let { t ->
            val separated = t == TrackerType.APPLE_FIND_MY_SEPARATED
            out += EnvObservation(
                if (separated) ObsLevel.MEDIUM else ObsLevel.INFO,
                "Tracker: ${t.label}",
                "Ortungs-Tracker senden regelmäßig Kennungen, damit ihr Besitzer sie findet." +
                    if (separated) " Dieser ist gerade nicht in der Nähe seines Besitzers." else "",
                if (own) null else "Taucht derselbe Tracker an verschiedenen Orten wiederholt bei Ihnen auf, die Tracker-Warnung des Betriebssystems nutzen " +
                    "(Android: Einstellungen → Sicherheit → Warnungen zu unbekannten Trackern) und im Zweifel die Polizei einbeziehen.",
                "bt.tracker",
            )
        }
        if (d.addressType == BtAddressType.PUBLIC && d.transport != BtTransport.CLASSIC && c.tracker == null) out += EnvObservation(ObsLevel.LOW,
            "Feste Bluetooth-Adresse", "Das Gerät wirbt mit seiner festen Hardware-Adresse und ist dadurch über längere Zeit wiedererkennbar.",
            if (own) "Firmware-Updates prüfen; viele Geräte unterstützen inzwischen zufällige (private) Adressen." else null, "bt.public-address")
        d.name?.let { n ->
            if (PERSONAL_NAME.containsMatchIn(n)) out += EnvObservation(ObsLevel.LOW, "Name enthält vermutlich einen Personennamen",
                "\"$n\" ist für alle in Funkreichweite sichtbar.", if (own) "Gerät umbenennen (z. B. ohne Vor- und Nachnamen)." else null, "bt.personal-name")
        }
        if (d.transport != BtTransport.LE && !d.bonded) out += EnvObservation(ObsLevel.INFO, "Gerät ist sichtbar (Classic)",
            "Das Gerät hat auf die Bluetooth-Suche geantwortet und ist damit für jeden auffindbar.",
            if (own) "Sichtbarkeit nur zum Koppeln einschalten." else null, "bt.discoverable")
        if (c.category == BtCategory.CAMERA) out += EnvObservation(ObsLevel.INFO, "Kamera-Gerät", c.reasons.joinToString(), null, "bt.camera")
        BtClassifier.isBeacon(d)?.let { out += EnvObservation(ObsLevel.INFO, "Beacon ($it)", "Funkbake, wie sie für Standortdienste und Marketing eingesetzt wird.", null, "bt.beacon") }
        return out
    }

    /** Rough distance estimate from RSSI and advertised TX power (log-distance model, n = 2). */
    fun distanceMeters(rssi: Int?, txPower: Int?): Double? {
        if (rssi == null) return null
        val ref = txPower?.takeIf { it in -30..20 }?.let { it - 41 } ?: -59
        val d = Math.pow(10.0, (ref - rssi) / 20.0)
        return (Math.round(d * 10) / 10.0).coerceIn(0.1, 100.0)
    }

    fun addressTypeFromBits(address: String, isRandom: Boolean?): BtAddressType {
        if (isRandom == false) return BtAddressType.PUBLIC
        if (isRandom != true) return BtAddressType.UNKNOWN
        val top = address.take(2).toIntOrNull(16) ?: return BtAddressType.UNKNOWN
        return when (top shr 6) {
            0b11 -> BtAddressType.RANDOM_STATIC
            0b01 -> BtAddressType.RANDOM_RESOLVABLE
            0b00 -> BtAddressType.RANDOM_NON_RESOLVABLE
            else -> BtAddressType.UNKNOWN
        }
    }
}
