package com.netsentinel.core.model

import kotlinx.serialization.Serializable

/** Kind of network device. Classification is always an estimate unless explicitly stated. */
@Serializable
enum class DeviceType(val label: String) {
    ROUTER("Router / Gateway"),
    FIREWALL("Firewall"),
    SWITCH("Switch"),
    ACCESS_POINT("Access Point"),
    SERVER("Server"),
    NAS("NAS / Speicher"),
    COMPUTER("Computer"),
    SMARTPHONE("Smartphone"),
    TABLET("Tablet"),
    PRINTER("Drucker"),
    CAMERA("Kamera / NVR"),
    TV("TV / Display"),
    MEDIA_PLAYER("Media-Player / Streaming"),
    SPEAKER("Lautsprecher / Audio"),
    GAME_CONSOLE("Spielkonsole"),
    SMART_HOME_HUB("Smart-Home-Zentrale"),
    IOT("IoT-Gerät"),
    VOIP("VoIP / Telefonie"),
    VIRTUAL("Virtuelle Maschine / Container"),
    THIS_DEVICE("Dieses Gerät"),
    UNKNOWN("Unbekannt");
}

/** Colour-coded risk classes used across the app (dashboard, topology, reports). */
@Serializable
enum class RiskLevel(val rank: Int, val label: String) {
    NONE(0, "Keine bekannten Schwachstellen"),
    LOW(1, "Niedrig"),
    MEDIUM(2, "Mittel"),
    HIGH(3, "Hoch"),
    CRITICAL(4, "Kritisch"),
    UNKNOWN(-1, "Unbekannt");

    companion object {
        fun fromSeverity(s: Severity): RiskLevel = when (s) {
            Severity.INFO -> NONE
            Severity.LOW -> LOW
            Severity.MEDIUM -> MEDIUM
            Severity.HIGH -> HIGH
            Severity.CRITICAL -> CRITICAL
        }
    }
}

@Serializable
enum class Severity(val rank: Int, val label: String) {
    INFO(0, "Info"),
    LOW(1, "Niedrig"),
    MEDIUM(2, "Mittel"),
    HIGH(3, "Hoch"),
    CRITICAL(4, "Kritisch");

    companion object {
        /** CVSS v3/v4 qualitative rating scale. */
        fun fromCvss(score: Double?): Severity = when {
            score == null -> MEDIUM
            score >= 9.0 -> CRITICAL
            score >= 7.0 -> HIGH
            score >= 4.0 -> MEDIUM
            score > 0.0 -> LOW
            else -> INFO
        }

        fun parse(s: String?): Severity? = when (s?.uppercase()) {
            "CRITICAL" -> CRITICAL
            "HIGH" -> HIGH
            "MEDIUM", "MODERATE" -> MEDIUM
            "LOW" -> LOW
            "NONE", "INFO" -> INFO
            else -> null
        }
    }
}

/**
 * How certain it is that a device is affected by a vulnerability.
 * A public exploit alone never upgrades a finding to [CONFIRMED].
 */
@Serializable
enum class AffectedStatus(val label: String, val weight: Double) {
    CONFIRMED("Durch sichere Prüfverfahren bestätigt", 1.0),
    PROBABLE("Wahrscheinlich betroffen", 0.75),
    POTENTIAL("Potenziell betroffen", 0.4),
    UNVERIFIABLE("Nicht ausreichend überprüfbar", 0.2),
    NOT_AFFECTED("Nicht betroffen", 0.0);
}

@Serializable
enum class Proto { TCP, UDP }

@Serializable
enum class PortState(val label: String) {
    OPEN("offen"),
    OPEN_FILTERED("offen|gefiltert"),
    CLOSED("geschlossen"),
    FILTERED("gefiltert");
}

@Serializable
enum class ScanMode(val label: String, val description: String) {
    QUICK("Quick Scan", "Schnelle Geräteerkennung (ICMP, ARP/Nachbartabelle, mDNS, SSDP, NetBIOS, WS-Discovery)."),
    STANDARD("Standard Scan", "Geräte, wichtigste TCP/UDP-Ports, Dienste, Banner und Basis-Sicherheitsprüfungen inkl. CVE-Abgleich."),
    DEEP("Deep Security Scan", "Erweiterte Analyse: Top-1000-Ports, TLS-, SMB-, RDP-, SSH-, HTTP-Prüfungen, WLAN- und Segmentierungsanalyse."),
    SINGLE_DEVICE("Single Device Scan", "Gezielte Tiefenanalyse eines einzelnen Geräts (optional alle 65535 Ports)."),
    PASSIVE("Passive Monitoring", "Beobachtet lokale Netzwerkmetadaten (mDNS/SSDP/WSD-Ankündigungen, Nachbartabelle) ohne aktive Prüfungen."),
    CUSTOM("Custom Scan", "Frei konfigurierbare Prüfungen, Ports, Geschwindigkeit und Zielbereich."),
    REMEDIATION("Remediation Scan", "Überprüft gezielt die Befunde eines früheren Scans auf erfolgreiche Behebung.");
}

@Serializable
enum class ScanStatus(val label: String) {
    RUNNING("Läuft"),
    COMPLETED("Abgeschlossen"),
    CANCELLED("Abgebrochen"),
    FAILED("Fehlgeschlagen"),
    PARTIAL("Teilweise abgeschlossen");
}

@Serializable
enum class ScanPhase(val label: String) {
    PREPARING("Vorbereitung"),
    DISCOVERY("Geräteerkennung"),
    IDENTIFICATION("Identifikation"),
    PORT_SCAN("Portscan"),
    SERVICE_DETECTION("Diensterkennung"),
    SECURITY_CHECKS("Sicherheitsprüfungen"),
    CVE_MATCHING("CVE-Abgleich"),
    ANALYSIS("Bewertung & Topologie"),
    PASSIVE_MONITORING("Passive Überwachung"),
    DONE("Fertig");
}

@Serializable
enum class DiscoveryMethod(val label: String) {
    ICMP("ICMP Echo"),
    ICMPV6_MULTICAST("ICMPv6 Multicast (ff02::1)"),
    TCP_PING("TCP-Ping"),
    ARP("ARP / Nachbartabelle"),
    MDNS("mDNS / DNS-SD"),
    SSDP("SSDP / UPnP"),
    NETBIOS("NetBIOS-NS"),
    WS_DISCOVERY("WS-Discovery"),
    DNS("DNS (PTR)"),
    NMAP("nmap"),
    PASSIVE("Passive Beobachtung"),
    SELF("Eigene Schnittstelle"),
    ROUTE("Routing-Tabelle"),
    WIFI("WLAN-Verbindung");
}

/** Whether a piece of information was measured directly or is a heuristic estimate. */
@Serializable
enum class Evidence(val label: String) {
    MEASURED("gemessen"),
    REPORTED("vom Gerät gemeldet"),
    ESTIMATED("geschätzt");
}

@Serializable
enum class FindingCategory(val label: String) {
    CVE("Bekannte Schwachstelle (CVE)"),
    OUTDATED_SOFTWARE("Veraltete Software"),
    OUTDATED_FIRMWARE("Veraltete Firmware"),
    EOL_SYSTEM("Nicht mehr unterstütztes System"),
    INSECURE_PROTOCOL("Unsicheres Protokoll"),
    UNENCRYPTED("Unverschlüsselte Verbindung"),
    TLS("TLS-Konfiguration"),
    CERTIFICATE("Zertifikat"),
    SMB("SMB-Konfiguration"),
    ADMIN_INTERFACE("Administrationsschnittstelle"),
    EXPOSED_SERVICE("Unnötig erreichbarer Dienst"),
    MISCONFIGURATION("Fehlkonfiguration"),
    MISSING_AUTH("Fehlende Authentifizierung"),
    HTTP_HEADERS("HTTP-Sicherheitsheader"),
    INFORMATION_DISCLOSURE("Informationspreisgabe"),
    SEGMENTATION("Netzwerksegmentierung"),
    WIFI("WLAN-Sicherheit"),
    DEVICE_SELF("Eigenes Gerät"),
    NEW_DEVICE("Neues Gerät");
}

/** Remediation priority. */
@Serializable
enum class Priority(val label: String, val timeframe: String) {
    P1("Sofort", "innerhalb von 24–72 Stunden"),
    P2("Dringend", "innerhalb von 1–2 Wochen"),
    P3("Geplant", "innerhalb von 30 Tagen"),
    P4("Bei Gelegenheit", "bei der nächsten Wartung");
}

/** Three-valued logic for facts that may be unknown. */
@Serializable
enum class Tri(val label: String) { YES("Ja"), NO("Nein"), UNKNOWN("Unbekannt") }

@Serializable
enum class EdgeKind(val label: String) {
    PROVEN("Logisch nachgewiesen"),
    INFERRED("Vermutet");
}

@Serializable
enum class DeviceRole(val label: String) {
    GATEWAY("Standard-Gateway"),
    DNS_SERVER("DNS-Server"),
    DHCP_SERVER("DHCP-Server"),
    THIS_DEVICE("Dieses Smartphone"),
    WIFI_AP("WLAN-Access-Point (BSSID)"),
    UPNP_IGD("UPnP Internet Gateway");
}

@Serializable
enum class RootSolution(val label: String) {
    MAGISK("Magisk"),
    KERNELSU("KernelSU"),
    APATCH("APatch"),
    SUPERSU("SuperSU"),
    OTHER("Unbekannte su-Implementierung"),
    NONE("Kein Root");
}
