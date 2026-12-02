package com.netsentinel.core

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.Estimate
import com.netsentinel.core.model.Evidence
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.WsdInfo
import com.netsentinel.core.util.Hex
import com.netsentinel.core.wireless.AdvertisingParser
import com.netsentinel.core.wireless.BtAddressType
import com.netsentinel.core.wireless.BtAssessor
import com.netsentinel.core.wireless.BtCategory
import com.netsentinel.core.wireless.BtClassifier
import com.netsentinel.core.wireless.BtDevice
import com.netsentinel.core.wireless.BtTransport
import com.netsentinel.core.wireless.BtUuid
import com.netsentinel.core.wireless.CameraFinder
import com.netsentinel.core.wireless.CameraSource
import com.netsentinel.core.wireless.CameraVendors
import com.netsentinel.core.wireless.ChannelAnalyzer
import com.netsentinel.core.wireless.Confidence
import com.netsentinel.core.wireless.ObsLevel
import com.netsentinel.core.wireless.TrackerType
import com.netsentinel.core.wireless.WifiAp
import com.netsentinel.core.wireless.WifiAssessor
import com.netsentinel.core.wireless.WifiBand
import com.netsentinel.core.wireless.WifiChannels
import com.netsentinel.core.wireless.WifiSecurity
import com.netsentinel.core.wireless.WifiSecurityInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiTest {
    private fun ap(ssid: String?, bssid: String, freq: Int, rssi: Int, caps: String, vendor: String? = null, width: Int? = null, center: Int? = null) =
        WifiAp(ssid, bssid, freq, rssi, caps, channelWidthMhz = width, centerFrequencyMhz = center, vendor = vendor)

    @Test fun securityParsing() {
        fun sec(c: String) = WifiSecurityInfo.parse(c).security
        assertEquals(WifiSecurity.OPEN, sec("[ESS]"))
        assertEquals(WifiSecurity.WEP, sec("[WEP][ESS]"))
        assertEquals(WifiSecurity.WPA_PERSONAL, sec("[WPA-PSK-TKIP][ESS]"))
        assertEquals(WifiSecurity.WPA2_PERSONAL, sec("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]"))
        assertEquals(WifiSecurity.WPA2_WPA3_PERSONAL, sec("[WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS][MFPC]"))
        assertEquals(WifiSecurity.WPA3_PERSONAL, sec("[RSN-SAE-CCMP][ESS][MFPR][MFPC]"))
        assertEquals(WifiSecurity.WPA2_ENTERPRISE, sec("[WPA2-EAP/SHA1-CCMP][RSN-EAP/SHA1-CCMP][ESS]"))
        assertEquals(WifiSecurity.WPA3_ENTERPRISE, sec("[RSN-EAP/SHA256-CCMP][ESS][MFPR][MFPC]"))
        assertEquals(WifiSecurity.WPA3_ENTERPRISE_192, sec("[RSN-EAP_SUITE_B_192-GCMP-256][ESS][MFPR]"))
        assertEquals(WifiSecurity.OWE, sec("[RSN-OWE-CCMP][ESS][MFPR][MFPC]"))
        val mixed = WifiSecurityInfo.parse("[WPA2-PSK-CCMP+TKIP][RSN-PSK-CCMP+TKIP][ESS][WPS]")
        assertTrue(mixed.tkip); assertFalse(mixed.tkipOnly); assertTrue(mixed.wps); assertFalse(mixed.pmfCapable)
        assertTrue(WifiSecurityInfo.parse("[RSN-PSK-TKIP][ESS]").tkipOnly)
    }

    @Test fun channels() {
        assertEquals(1, WifiChannels.channel(2412)); assertEquals(13, WifiChannels.channel(2472)); assertEquals(14, WifiChannels.channel(2484))
        assertEquals(36, WifiChannels.channel(5180)); assertEquals(165, WifiChannels.channel(5825))
        assertEquals(5, WifiChannels.channel(5975)); assertEquals(WifiBand.GHZ_6, WifiChannels.band(5975))
        assertTrue(WifiChannels.isDfs(100)); assertFalse(WifiChannels.isDfs(36))
    }

    @Test fun observationsForOwnAndForeignNetworks() {
        val open = WifiAssessor.observations(ap("Cafe", "aa:bb:cc:00:00:01", 2437, -60, "[ESS]"), own = false)
        assertEquals(ObsLevel.HIGH, open.first { it.code == "wifi.open" }.level)
        assertTrue(open.first().advice!!.contains("VPN"))
        val own = WifiAssessor.observations(ap("FRITZ!Box 7590 XY", "aa:bb:cc:00:00:02", 2437, -50, "[WPA2-PSK-CCMP+TKIP][RSN-PSK-CCMP+TKIP][ESS][WPS]"), own = true)
        val codes = own.map { it.code }.toSet()
        assertTrue(codes.containsAll(setOf("wifi.tkip-mixed", "wifi.wps", "wifi.no-pmf", "wifi.default-ssid")))
        assertEquals(ObsLevel.LOW, own.first { it.code == "wifi.default-ssid" }.level)
        val hidden = WifiAssessor.observations(ap(null, "aa:bb:cc:00:00:03", 5180, -70, "[RSN-SAE-CCMP][ESS][MFPR][MFPC]"), own = true)
        assertEquals(listOf("wifi.hidden"), hidden.map { it.code })
        val cam = WifiAssessor.observations(ap("IPC-1234AB", "aa:bb:cc:00:00:04", 2462, -55, "[ESS]"), own = false)
        assertTrue(cam.any { it.code == "wifi.camera" })
    }

    @Test fun evilTwinDetection() {
        val aps = listOf(
            ap("HomeNet", "11:11:11:00:00:01", 2412, -50, "[RSN-SAE-CCMP][ESS][MFPR][MFPC]", vendor = "AVM GmbH"),
            ap("HomeNet", "11:11:11:00:00:02", 5180, -55, "[RSN-SAE-CCMP][ESS][MFPR][MFPC]", vendor = "AVM GmbH"),
            ap("HomeNet", "22:22:22:00:00:09", 2437, -40, "[ESS]", vendor = "Espressif"),
        )
        val obs = WifiAssessor.evilTwinObservations(aps, connectedSsid = "HomeNet")
        assertEquals(ObsLevel.HIGH, obs["22:22:22:00:00:09"]!!.first { it.code == "wifi.evil-twin" }.level)
        assertNull(obs["11:11:11:00:00:01"]?.firstOrNull { it.code == "wifi.evil-twin" })
        assertTrue(obs["11:11:11:00:00:01"]!!.any { it.code == "wifi.multi-vendor" })
        // mesh with one vendor and equal security is normal
        assertTrue(WifiAssessor.evilTwinObservations(aps.take(2), "HomeNet").isEmpty())
    }

    @Test fun channelRecommendation() {
        val aps = listOf(
            ap("a", "00:00:00:00:00:01", 2412, -40, "[ESS]"), ap("b", "00:00:00:00:00:02", 2412, -45, "[ESS]"),
            ap("c", "00:00:00:00:00:03", 2437, -80, "[ESS]"), ap("d", "00:00:00:00:00:04", 2462, -50, "[ESS]"),
            ap("e", "00:00:00:00:00:05", 5180, -50, "[ESS]", width = 80, center = 5210),
        )
        assertEquals(6, ChannelAnalyzer.recommend(aps, WifiBand.GHZ_2_4).first().channel)
        val five = ChannelAnalyzer.loads(aps, WifiBand.GHZ_5)
        assertTrue(five.first { it.channel == 48 }.load > 0) // 80 MHz around 42 covers 36–48
        assertEquals(0.0, five.first { it.channel == 52 }.load, 0.0)
        assertTrue(five.first { it.channel == 52 }.dfs)
    }
}

class BluetoothTest {
    @Test fun parsesAdvertisingData() {
        // flags, complete 16-bit UUID list (0x180F, 0x180A), complete name "Sensor 1", TX power -8,
        // manufacturer data Apple (0x004C) Find My separated (0x12 0x19 …), service data Eddystone (0xFEAA) frame 0x40
        val raw = Hex.decode("020106" + "05030f180a18" + "090953656e736f722031" + "020af8" + "07ff4c00121900aa" + "0616aafe400102")
        val ad = AdvertisingParser.parse(raw)
        assertEquals(6, ad.flags); assertEquals("Sensor 1", ad.name); assertEquals(-8, ad.txPower)
        assertEquals(listOf(BtUuid.from16(0x180F), BtUuid.from16(0x180A)), ad.serviceUuids)
        assertEquals("121900aa", ad.manufacturerData[0x004C])
        assertEquals("400102", ad.serviceData[BtUuid.from16(0xFEAA)])
        assertEquals(0x180A, BtUuid.short(BtUuid.from16(0x180A)))
        assertEquals("Device Information", BtUuid.label(BtUuid.from16(0x180A)))
        // truncated structures must not throw
        AdvertisingParser.parse(Hex.decode("05ff4c"))
        assertEquals("6e400001-b5a3-f393-e0a9-e50e24dcca9e", BtUuid.from128LittleEndian(Hex.decode("9ecadc240ee5a9e093f3a3b50100406e")))
    }

    private fun dev(vararg md: Pair<Int, String>, uuids: List<Int> = emptyList(), sd: Map<Int, String> = emptyMap(), name: String? = null,
                    cod: Int? = null, appearance: Int? = null, transport: BtTransport = BtTransport.LE, addressType: BtAddressType = BtAddressType.UNKNOWN) =
        BtDevice("C0:11:22:33:44:55", transport, addressType, name, -60, null, cod, appearance, md.toMap(), uuids.map { BtUuid.from16(it) },
            sd.mapKeys { BtUuid.from16(it.key) })

    @Test fun detectsTrackers() {
        assertEquals(TrackerType.APPLE_FIND_MY_SEPARATED, BtClassifier.tracker(dev(0x004C to "1219" + "00".repeat(24))))
        assertEquals(TrackerType.APPLE_FIND_MY, BtClassifier.tracker(dev(0x004C to "1202" + "0000")))
        assertEquals(TrackerType.SAMSUNG_SMARTTAG, BtClassifier.tracker(dev(sd = mapOf(0xFD5A to "00"))))
        assertEquals(TrackerType.TILE, BtClassifier.tracker(dev(uuids = listOf(0xFEED))))
        assertEquals(TrackerType.GOOGLE_FIND_MY_DEVICE, BtClassifier.tracker(dev(sd = mapOf(0xFEAA to "40aabb"))))
        assertNull(BtClassifier.tracker(dev(0x004C to "1005031c")))
        val c = BtClassifier.classify(dev(0x004C to "1219" + "00".repeat(24)))
        assertEquals(BtCategory.TRACKER, c.category); assertEquals(Confidence.HIGH, c.confidence)
        val obs = BtAssessor.observations(dev(0x004C to "1219" + "00".repeat(24)), c, own = false)
        assertEquals(ObsLevel.MEDIUM, obs.first { it.code == "bt.tracker" }.level)
    }

    @Test fun classifies() {
        assertEquals(BtCategory.HEADPHONES, BtClassifier.classify(dev(cod = 0x0404, transport = BtTransport.CLASSIC)).category)
        assertEquals(BtCategory.CAMERA, BtClassifier.classify(dev(cod = 0x0620, transport = BtTransport.CLASSIC)).category)
        assertEquals(BtCategory.PRINTER, BtClassifier.classify(dev(cod = 0x0680, transport = BtTransport.CLASSIC)).category)
        assertEquals(BtCategory.PHONE, BtClassifier.classify(dev(cod = 0x020C, transport = BtTransport.CLASSIC)).category)
        assertEquals(BtCategory.WATCH, BtClassifier.classify(dev(appearance = 0x00C1)).category)
        assertEquals(BtCategory.BEACON, BtClassifier.classify(dev(0x004C to "0215" + "00".repeat(21))).category)
        assertEquals(BtCategory.INPUT, BtClassifier.classify(dev(uuids = listOf(0x1812))).category)
        assertEquals(BtCategory.HEADPHONES, BtClassifier.classify(dev(name = "Galaxy Buds2 Pro")).category)
        assertEquals(BtCategory.UNKNOWN, BtClassifier.classify(dev(name = "XYZ-0815")).category)
        assertEquals("Apple", BtClassifier.manufacturer(dev(0x004C to "10")))
        assertEquals("Tile", BtClassifier.manufacturer(dev(uuids = listOf(0xFEED))))
    }

    @Test fun privacyObservationsAndHelpers() {
        val d = dev(name = "iPhone von Maximilian", addressType = BtAddressType.PUBLIC)
        val obs = BtAssessor.observations(d, BtClassifier.classify(d), own = true)
        assertTrue(obs.any { it.code == "bt.personal-name" && it.advice != null })
        assertTrue(obs.any { it.code == "bt.public-address" })
        assertTrue(BtAssessor.observations(dev(name = "Max's AirPods"), BtClassifier.classify(dev(name = "Max's AirPods")), false).any { it.code == "bt.personal-name" })
        assertFalse(BtAssessor.observations(dev(name = "JBL Flip 5"), BtClassifier.classify(dev(name = "JBL Flip 5")), false).any { it.code == "bt.personal-name" })
        assertEquals(BtAddressType.RANDOM_STATIC, BtAssessor.addressTypeFromBits("C0:11:22:33:44:55", true))
        assertEquals(BtAddressType.RANDOM_RESOLVABLE, BtAssessor.addressTypeFromBits("4A:11:22:33:44:55", true))
        assertEquals(BtAddressType.PUBLIC, BtAssessor.addressTypeFromBits("4A:11:22:33:44:55", false))
        assertEquals(1.0, BtAssessor.distanceMeters(-59, null)!!, 0.01)
        val merged = dev(name = "A").copy(firstSeenMs = 100, lastSeenMs = 100).mergeWith(dev(cod = 0x0404, transport = BtTransport.CLASSIC).copy(firstSeenMs = 50, lastSeenMs = 300))
        assertEquals(BtTransport.DUAL, merged.transport); assertEquals(50, merged.firstSeenMs); assertEquals(300, merged.lastSeenMs); assertEquals(0x0404, merged.classOfDevice)
    }
}

class CameraFinderTest {
    @Test fun combinesIndicators() {
        val cam = Device(
            key = "mac:44:19:b6:00:00:01", ipv4 = "192.168.178.50", vendor = "Hangzhou Hikvision Digital Technology",
            type = Estimate(DeviceType.CAMERA, Evidence.ESTIMATED, 70),
            services = listOf(ServiceInfo(554, Proto.TCP, PortState.OPEN, "rtsp"), ServiceInfo(80, Proto.TCP, PortState.OPEN, "http", product = "Hikvision web server")),
            wsd = WsdInfo(types = listOf("dn:NetworkVideoTransmitter")),
        )
        val pc = Device(key = "ip:192.168.178.20", ipv4 = "192.168.178.20", services = listOf(ServiceInfo(445, Proto.TCP, PortState.OPEN, "smb")))
        val net = CameraFinder.fromNetwork(listOf(cam, pc))
        assertEquals(1, net.size); assertEquals(Confidence.HIGH, net[0].confidence); assertEquals("mac:44:19:b6:00:00:01", net[0].deviceKey)
        assertTrue(net[0].evidence.any { it.contains("ONVIF") })
        val wifi = CameraFinder.fromWifi(listOf(WifiAp("EZVIZ_C6N_123", "aa:bb:cc:dd:ee:ff", 2437, -50, "[ESS]", vendor = "Hangzhou Ezviz Software")))
        assertEquals(Confidence.MEDIUM, wifi.single().confidence)
        val bt = CameraFinder.fromBluetooth(listOf(BtDevice("00:11:22:33:44:55", BtTransport.CLASSIC, classOfDevice = 0x0430, name = "Cam")))
        assertEquals(CameraSource.BLUETOOTH, bt.single().source)
        assertEquals(3, CameraFinder.all(listOf(cam, pc), listOf(WifiAp("EZVIZ_C6N_123", "aa:bb:cc:dd:ee:ff", 2437, -50, "[ESS]")),
            listOf(BtDevice("00:11:22:33:44:55", BtTransport.CLASSIC, classOfDevice = 0x0430))).size)
    }

    @Test fun vendorNormalisation() {
        assertEquals("tp-link", CameraVendors.normalizeVendor("TP-LINK TECHNOLOGIES CO.,LTD."))
        assertEquals("hikvision", CameraVendors.normalizeVendor("Hangzhou Hikvision Digital Technology"))
        assertEquals("avm", CameraVendors.normalizeVendor("AVM Audiovisuelles Marketing und Computersysteme GmbH"))
        assertEquals("Hikvision" to Confidence.HIGH.rank, CameraVendors.match("Hangzhou Hikvision Digital Technology"))
        assertNull(CameraVendors.match("Shanghai Dahua Scale Factory"))
        assertNull(CameraVendors.match("Ring Solutions"))
        assertEquals("Ring", CameraVendors.match("Ring")!!.first)
    }
}

class EnvironmentReportTest {
    @Test fun anonymisesThirdPartyIdentifiers() {
        val aps = listOf(
            WifiAp("Nachbar-WLAN", "aa:bb:cc:11:22:33", 2437, -70, "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]", vendor = "AVM GmbH"),
            WifiAp("MeinNetz", "dd:ee:ff:44:55:66", 5180, -45, "[RSN-SAE-CCMP][ESS][MFPR][MFPC]", connected = true),
        )
        val bt = listOf(com.netsentinel.core.wireless.BtDevice("11:22:33:44:55:66", BtTransport.CLASSIC, BtAddressType.PUBLIC, "iPhone von Anna", -60, classOfDevice = 0x020C))
        val plain = com.netsentinel.core.wireless.EnvironmentReport.markdown(aps, bt, emptyList(), { it.ssid == "MeinNetz" }, { false }, anonymize = false)
        assertTrue(plain.contains("Nachbar-WLAN")); assertTrue(plain.contains("aa:bb:cc:11:22:33")); assertTrue(plain.contains("iPhone von Anna"))
        val anon = com.netsentinel.core.wireless.EnvironmentReport.markdown(aps, bt, emptyList(), { it.ssid == "MeinNetz" }, { false }, anonymize = true)
        assertFalse(anon.contains("Nachbar-WLAN")); assertFalse(anon.contains("aa:bb:cc:11:22:33")); assertFalse(anon.contains("iPhone von Anna"))
        assertFalse(anon.contains("MeinNetz")); assertFalse(anon.contains("11:22:33:44:55:66"))
        assertTrue(anon.contains("aa:bb:cc:xx:xx:xx")); assertTrue(anon.contains("Eigenes Netz"))
        assertTrue(anon.contains("WPA3-Personal (SAE)"))
    }
}
