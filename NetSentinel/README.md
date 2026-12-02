<div align="center">

# 🛡️ NetSentinel

### Network Security Auditor · Android Root Edition

**Nicht-destruktive Sicherheitsanalyse Ihres eigenen, autorisierten Netzwerks – direkt vom gerooteten Smartphone.**

Kotlin · Jetpack Compose · Material 3 · Room + SQLCipher · ARM64 · IPv4/IPv6 · offline-fähig · keine Telemetrie

[📦 APK herunterladen](dist/) · [⚙️ Installation & Build](docs/INSTALLATION.md) · [🏗️ Architektur](docs/ARCHITEKTUR.md) · [⚖️ Lizenzen](docs/LIZENZEN.md)

</div>

---

> [!IMPORTANT]
> NetSentinel ist ausschließlich für **eigene oder ausdrücklich autorisierte Netzwerke** bestimmt. Die App führt nur
> **nicht-destruktive** Prüfungen durch: keine Exploits, keine Passwort- oder Standard-Zugangsdaten-Versuche,
> keine Anmeldungen, keine Persistenz, keine dauerhaften Systemänderungen. Öffentliche Adressbereiche werden nicht gescannt.
> Fremde WLANs und Bluetooth-Geräte werden nur **passiv** erfasst (siehe [Rechtlicher Rahmen](#rechtlicher-rahmen)).

## ✨ Highlights

| | Funktion | Kurzbeschreibung |
|---|---|---|
| 🔎 | **Automatische Netzwerkerkennung** | ICMP, ARP/NDP-Nachbartabelle (Root), TCP-Ping, mDNS/DNS-SD, SSDP/UPnP, NetBIOS, WS-Discovery, Reverse-DNS, IPv6 (ff02::1) |
| 🗺️ | **Interaktive Topologie** | Zoom, Verschieben, verschiebbare Knoten, Subnetz-Gruppen, Filter, Risikofarben, **nachgewiesene vs. vermutete Verbindungen** |
| 🧪 | **Schwachstellenscanner** | TLS (SSLv2–TLS 1.3, schwache Cipher, Zertifikate), SMB (SMBv1, Signing, NTLM-Infos), RDP (NLA), SSH (Terrapin, schwache Algorithmen), HTTP-Header, Telnet/FTP, offene Datenbanken, ADB, UPnP, WLAN, Segmentierung … |
| 🧬 | **CVE-Intelligence** | Offline: 6.730 NVD-CVEs, vollständiger CISA-KEV-Katalog, FIRST EPSS, Exploit-DB-Referenzen · Online-Update & Anreicherung (MITRE, GitHub Advisories, OSV) |
| ⚖️ | **Ehrliche Bewertung** | 5 Statusklassen (bestätigt · wahrscheinlich · potenziell · nicht überprüfbar · nicht betroffen), Backport-Erkennung, geschätzte Werte gekennzeichnet |
| 📊 | **Dashboard** | Animierter Security Score (0–100, nachvollziehbar berechnet), KPIs, Risikoverteilung, Trend, Veränderungen, Top-Maßnahmen |
| 📄 | **Berichte** | PDF · HTML (mit SVG-Topologie) · Markdown · JSON · CSV · TXT – optional anonymisiert |
| 🤖 | **Claude Remediation Brief** | Fertiger KI-Prompt + vollständiger technischer Maßnahmenbericht → exportieren oder in die Zwischenablage kopieren |
| 🔐 | **Root, aber sicher** | Magisk/KernelSU/APatch, Befehls-Whitelist, Injection-Schutz, Audit-Log, verschlüsselte Datenbank |
| 📡 | **Umgebung (passiv)** | WLAN-Netze mit Sicherheitsbewertung, Evil-Twin-Hinweisen und Kanalanalyse, Bluetooth/BLE-Geräte mit Einordnung, **Tracker-Erkennung** (AirTag/Find My, SmartTag, Tile, Google), **Kamera-Finder** |
| 🧰 | **16 Netzwerk-Werkzeuge** | Ping, Traceroute, Port-/Socket-Test, LAN-Portscanner, DNS (inkl. DNSSEC), Whois/RDAP, Website-/TLS-Check, E-Mail-Sicherheit, öffentliche IP + externe Sicht, Speedtest, LAN-Dienste, Wake-on-LAN, Subnetzrechner, MAC-Hersteller … |
| 📝 | **Aufträge & Freigaben** | Dokumentierte Autorisierung (Auftraggeber, Referenz, Bereich, Zeitraum, WLAN) – füllt den Scanbereich und steht als Nachweis in jedem Bericht |

## 📸 Oberfläche

<div align="center">

| Dashboard | Topologie | Geräte |
|:---:|:---:|:---:|
| <img src="docs/screenshots/dashboard.png" width="230"> | <img src="docs/screenshots/topology.png" width="230"> | <img src="docs/screenshots/devices.png" width="230"> |
| **Befunde** | **Befunddetails (CVE + KEV)** | **Berichte & Claude Brief** |
| <img src="docs/screenshots/findings.png" width="230"> | <img src="docs/screenshots/finding.png" width="230"> | <img src="docs/screenshots/reports.png" width="230"> |

<sub>Echte Renderings der App (Robolectric, native Grafik) mit Testdaten. HTML-Bericht: <a href="docs/screenshots/html-report.png">hell</a> · <a href="docs/screenshots/html-report-dark.png">dunkel</a></sub>

</div>

Anthrazitfarbenes Dark-Design mit dezenten Neon-Akzenten (Cyan, Grün, Violett), Glas-Karten, animierten Diagrammen
(Score-Gauge, Donut, Verlaufslinie), Radar-Animation während des Scans und Risikofarben nach Vorgabe:

| 🟢 Grün | 🟡 Gelb | 🟠 Orange | 🔴 Rot | 🟣 Violett | ⚪ Grau |
|---|---|---|---|---|---|
| keine bekannten Schwachstellen | niedrig | mittel | hoch | kritisch | unbekannt / nicht geprüft |

## 🚀 Schnellstart

```bash
adb install -r dist/NetSentinel-1.2.0-release.apk
```

1. App öffnen → Nutzung nur für autorisierte Netze bestätigen
2. **Root-Zugriff anfordern** (optional, empfohlen) · Standort- und Benachrichtigungsberechtigung erteilen
3. **Neuen Scan starten** → Modus wählen → Bereich (z. B. `192.168.178.0/24`) bestätigen → Start
4. Ergebnisse in Dashboard, Topologie, Geräten und Befunden prüfen
5. **Berichte → Claude Remediation Brief → „In Zwischenablage kopieren“** und in eine neue Claude-Unterhaltung einfügen

Details: [docs/INSTALLATION.md](docs/INSTALLATION.md)

## 🧭 Scan-Modi

| Modus | Inhalt | Dauer (/24) |
|---|---|---|
| ⚡ **Quick Scan** | Geräteerkennung (ICMP, ARP, mDNS, SSDP, NetBIOS, WSD), Hersteller, Namen | ≈ 30–60 s |
| 📡 **Standard Scan** | + ~180 TCP-Ports, UDP-Dienste, Banner, Basisprüfungen, CVE-Abgleich | ≈ 2–6 min |
| 🛡️ **Deep Security Scan** | + ~1.500 Ports, TLS-Tiefenanalyse (SSLv2/3, Export/NULL/Anon), Pfadprüfungen, SMB/RDP/SSH-Details | ≈ 8–30 min |
| 🎯 **Single Device Scan** | Tiefenanalyse eines Geräts (optional alle 65.535 Ports) | ≈ 1–5 min |
| 👂 **Passive Monitoring** | Nur Zuhören: mDNS-/SSDP-/WSD-Ankündigungen + Nachbartabelle, **sendet keine Pakete** | bis Stopp |
| 🎛️ **Custom Scan** | Frei wählbare Discovery-Verfahren, Ports, Prüfungen, Geschwindigkeit | variabel |
| 🩹 **Remediation Scan** | Prüft die Befunde eines früheren Scans erneut: *behoben · weiterhin vorhanden · nicht überprüfbar* | ≈ 1–5 min |

Alle Modi: Abbruch jederzeit (Teilergebnis bleibt erhalten), Timeouts, Geschwindigkeitsprofile
(*Schonend* 60/s · *Normal* 300/s · *Schnell* 1000/s Prüfungen), maximale Dauer, Bestätigung des autorisierten Bereichs.

## 🔬 Was wird erkannt und geprüft?

<details>
<summary><b>Netzwerkerkennung (klicken zum Aufklappen)</b></summary>

| Verfahren | Liefert | Root nötig |
|---|---|---|
| ICMP-Echo (Ping-Sockets) | Erreichbarkeit, RTT, TTL (OS-Schätzung) | nein |
| NetBIOS NBSTAT | Rechnername, Arbeitsgruppe, MAC (Windows/Samba) – triggert ARP | nein |
| TCP-Ping | Hosts, die ICMP filtern | nein |
| ARP-/NDP-Nachbartabelle | MAC-Adressen aller Geräte, auch mit Firewall | **ja** (Android 10+) |
| mDNS / DNS-SD | Hostnamen, Dienste, Modelle (AirPlay, Cast, HomeKit, Drucker …) | nein |
| SSDP / UPnP | Gerätetyp, Hersteller, Modell, Firmware, IGD (Router) | nein |
| WS-Discovery | Windows-PCs, Drucker, ONVIF-Kameras | nein |
| Reverse-DNS / mDNS-PTR | Namen aus dem Router-DNS | nein |
| IPv6 ff02::1 | IPv6-Knoten im Segment | nein (Zuordnung mit Root) |
| WLAN-Daten | SSID, BSSID, Verschlüsselung, WPS, PMF, Mesh-APs | Standortberechtigung |
| nmap (optional) | SYN-Scan, `-sV`, OS-Erkennung – [Einrichtung](docs/INSTALLATION.md#optional-nmap-einbinden) | **ja** |

</details>

<details>
<summary><b>Sicherheitsprüfungen</b></summary>

* **TLS:** Protokolle SSLv2 … TLS 1.3 per eigenem ClientHello (unabhängig von der lokalen TLS-Bibliothek), RC4/3DES/DES/EXPORT/NULL/Anon-Cipher, Kompression (CRIME), sichere Renegotiation, Heartbeat-Erweiterung (ohne Heartbleed-Ausnutzung), Zertifikat (Ablauf, Selbstsignierung, schwache Signatur/Schlüssel)
* **SMB:** SMBv1, Signierung erzwungen?, SMB 3.1.1-Kompression (SMBGhost-Vorbedingung), Windows-Build via NTLM-Challenge → EOL-Erkennung, MS17-010/SMBGhost nur als „potenziell“
* **RDP:** NLA erzwungen?, Standard-RDP-Security, BlueKeep-Risikoindikator
* **SSH:** Protokoll 1, schwache KEX/Cipher/MAC/Host-Keys, **Terrapin (CVE-2023-48795)** aus KEXINIT
* **HTTP:** Admin-/Login-Oberflächen über Klartext, Basic-Auth ohne TLS, Sicherheitsheader, Cookie-Flags, Verzeichnislisting, `.git`/`.env`/`server-status`, über 60 Geräte-/App-Fingerprints, Versions-Endpunkte
* **Dienste:** Telnet, FTP (AUTH TLS), SMTP/IMAP/POP3 (STARTTLS), Redis/Memcached/Elasticsearch/CouchDB/Docker-API ohne Auth, MongoDB/MySQL/MSSQL/PostgreSQL, VNC ohne Auth, **ADB über Netzwerk**, MQTT, SNMP (v3-Discovery), TFTP, NTP Mode 6, CoAP, SIP, RTSP, Intel AMT, TR-069, MikroTik Winbox, Industrieprotokolle (nur Verbindungsaufbau)
* **Software/Firmware:** CVE-Abgleich (NVD-Versionsbereiche) inkl. CISA KEV, EPSS, Exploit-Referenzen; End-of-Life (Windows-Builds, Debian/Ubuntu/CentOS, PHP, OpenSSL, MySQL …)
* **Netzwerk:** WLAN (offen/WEP/TKIP/WPA1, WPS, PMF, WPA3-Übergang), Segmentierung (IoT im selben Netz wie PCs/NAS), Verwaltungszugänge aus dem WLAN, UPnP-IGD, neue Geräte
* **Eigenes Smartphone:** ADB über Netzwerk, Patch-Level, SELinux-Modus, lauschende Sockets, Root-Status

</details>

## 📡 Umgebung: WLAN, Bluetooth, Tracker & Kameras

Über das Symbol **Umgebung** (oben rechts oder auf der Übersicht) erfasst NetSentinel die Funkumgebung – **passiv**, also nur
das, was jedes Gerät ohnehin empfängt:

| Bereich | Was NetSentinel zeigt | Auswählen & prüfen |
|---|---|---|
| **WLAN** | SSID, BSSID, Hersteller, Kanal/Band/Breite, Signal, Verschlüsselung (offen, WEP, WPA, WPA2, WPA3, OWE, Enterprise), WPS, PMF, verborgene Netze, Werks-SSIDs, **Evil-Twin-Hinweise**, Kanalgrafik mit Empfehlung | Passive Bewertung für jedes Netz. **Aktiver Scan nur im verbundenen, autorisierten Netz** – Verbindung über die Android-WLAN-Einstellungen (NetSentinel sieht keine Passwörter), dann „Autorisierten Netzwerk-Scan starten“ |
| **Bluetooth / BLE** | Name, Adresse und Adresstyp, Hersteller, Kategorie (Kopfhörer, Uhr, Telefon, Kamera …), Signal und grobe Entfernung, Dienste, Datenschutz-Hinweise (feste Adresse, Personenname im Gerätenamen, Sichtbarkeit) | „Mein Gerät“ markieren; **Geräteinformationen auslesen** (Hersteller, Modell, Firmware, Akku) nur für eigene Geräte, nur lesend, ohne Kopplung |
| **Tracker** | Find-My-Geräte (z. B. AirTag, auch „vom Besitzer getrennt“), Samsung SmartTag, Tile, Chipolo, Google „Mein Gerät finden“ | Warnhinweis mit Empfehlung (Android-Tracker-Warnung, ggf. Polizei) |
| **Kameras** | Kombiniert Hinweise aus dem letzten Netzwerk-Scan (RTSP, ONVIF, Hersteller), Kamera-Einrichtungs-WLANs und Bluetooth | Netzwerk-Kameras mit **„Gerät prüfen“** per nicht-destruktivem Einzelgerät-Scan (Autorisierung erforderlich). Videostreams werden nie geöffnet |

Ergebnisse bleiben **nur im Arbeitsspeicher**; der Umgebungsbericht (Markdown) ist standardmäßig **anonymisiert**.

## 🧰 Werkzeuge

| Gruppe | Werkzeug | Zielbereich |
|---|---|---|
| Erreichbarkeit | **Ping** (Verlust, Min/Ø/Max, Jitter, Diagramm) · **Traceroute** · **Port- & Socket-Test** (Banner, TLS, eine Textzeile senden) | Diagnose – auch öffentliche Ziele |
| | **Port-Scanner** (Schnell/Standard/1–1024/eigene Liste) | nur autorisiertes lokales Netz |
| DNS & Domains | **DNS-Lookup** (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SRV, CAA, DS, DNSKEY, HTTPS; DNSSEC-Status; UDP/TCP; Resolver wählbar) · **Whois/RDAP** (Domains, IP-Netze, AS-Nummern über die IANA-Verzeichnisse) | Diagnose / öffentliche Verzeichnisse |
| Web, TLS & E-Mail | **Website- & TLS-Check** (Weiterleitungen, Zertifikat, Vertrauenskette, Hostname, Ablauf, Cipher, HSTS/CSP/… , Cookies, security.txt, robots.txt) · **E-Mail-Sicherheit** (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, optional STARTTLS) | Diagnose |
| Lokales Netz | **Netzwerk-Info** · **LAN-Dienste** (Bonjour/mDNS, UPnP) · **Wake-on-LAN** · **Verbindungen & Tabellen** (ARP/NDP, Routen, offene Ports – Root) | eigenes Netz / dieses Gerät |
| Internet | **Öffentliche IP & externe Sicht** (Netz-Inhaber per RDAP, aus dem Internet sichtbare Ports per Shodan InternetDB) · **Speedtest** | öffentliche Dienste |
| Rechner | **Subnetzrechner** (IPv4/IPv6, Aufteilung) · **MAC-Hersteller** (IEEE OUI, Zufalls-MAC-Erkennung) | lokal |

Jedes Ergebnis lässt sich kopieren; jede Ausführung steht im Protokoll.

<a id="rechtlicher-rahmen"></a>

## ⚖️ Rechtlicher Rahmen der neuen Funktionen

NetSentinel ist so gebaut, dass die übliche Rechtslage (z. B. §§ 118a ff. StGB in Österreich, §§ 202a ff. StGB in Deutschland,
DSGVO) eingehalten werden kann. Das ersetzt keine Rechtsberatung und keinen schriftlichen Prüfauftrag.

* **Diagnose vs. Scan:** Einzelanfragen (Ping, DNS, eine TCP-Verbindung, eine Webseite) sind gewöhnlicher Netzverkehr und auch an
  öffentliche Ziele erlaubt – mit Mindestabständen und Obergrenzen. Mehrfachprüfungen (Portscan, LAN-Dienste, Schwachstellenscan)
  laufen nur in privaten bzw. lokalen Bereichen und nach ausdrücklicher Bestätigung der Berechtigung.
* **Fremde Netze und Geräte:** nur passiver Empfang. Kein Verbinden, kein Koppeln, kein Trennen fremder Verbindungen (Deauth),
  kein Mitschneiden von Handshakes, keine WPS-/Passwortangriffe, kein Öffnen von Kamerastreams.
* **Nachweis:** Aufträge dokumentieren Auftraggeber, Referenz, Bereich und Zeitraum; abgelaufene Aufträge sperren den Scan.
* **Datenschutz:** Umgebungsdaten nur im Arbeitsspeicher, Exporte anonymisiert, Markierungen eigener Geräte verschlüsselt gespeichert.

## 🧮 Nachvollziehbarer Security Score

```
Score = 100 × Π (1 − Abzugᵢ)

Abzugᵢ = Basis(Schweregrad) × Sicherheit(Status) × KEV-Faktor × EPSS-Faktor
         Basis:      kritisch 30 % · hoch 15 % · mittel 6 % · niedrig 2 % · info 0 %
         Sicherheit: bestätigt 1,0 · wahrscheinlich 0,75 · potenziell 0,4 · nicht überprüfbar 0,2
         KEV ×1,5 · EPSS ≥ 10 % ×1,2 · weitere CVEs desselben Dienstes ×0,25 (zusammen max. 50 % der ersten)
Unsicherheit: je nicht geprüftem Gerät −3 % (max. −30 %) – ungeprüfte Geräte gelten nie als sicher
```

Die App zeigt die vollständige Aufschlüsselung, die Prüfabdeckung und warnt, wenn der Score wegen geringer
Abdeckung nur eingeschränkt aussagekräftig ist.

## 🤖 Claude Remediation Brief

```mermaid
flowchart LR
    A[Scan] --> B[Befunde + CVEs<br/>+ KEV/EPSS/Exploit-Lage]
    B --> C[Claude Remediation Brief<br/>Prompt + Details je Befund]
    C -->|Exportieren .md| D[Datei-Upload in Claude]
    C -->|In Zwischenablage kopieren| E[Neue Claude-Unterhaltung]
    D & E --> F[Priorisierter Maßnahmenplan<br/>Befehle · Backups · Rollback · Erfolgskontrolle]
    F --> G[Remediation Scan]
```

Der Brief beginnt mit dem vorgegebenen Prompt und enthält je Befund: Gerät, Hersteller/Modell, Betriebssystem,
Firmware, IP, Dienst/Port, Softwareversion, CVE, CVSS, EPSS, KEV-Status, technische Beschreibung, Nachweise,
Vertrauensniveau, mögliche Folgen, Updates, Konfigurationsänderungen, Alternativen, Dokumentationslinks, Priorität
und das Verfahren zur Erfolgskontrolle. Fehlende Angaben werden ausdrücklich als *nicht ermittelt* markiert.
Optional werden IP-/MAC-Adressen, Namen und SSIDs vor dem Export anonymisiert (Dokumentations-Adressbereiche).

## 🏗️ Architektur

```mermaid
flowchart TB
    subgraph app["📱 :app (Android)"]
        UI[Compose UI<br/>Dashboard · Topologie · Geräte · Befunde · Berichte · Verlauf · Einstellungen]
        SVC[ScanService<br/>Vordergrunddienst]
        ROOT[RootManager<br/>su-Shell + Whitelist]
        DB[(Room + SQLCipher<br/>Keystore-Schlüssel)]
        UPD[CVE-Updater<br/>NVD · KEV · EPSS · Exploit-DB]
        PDF[PDF-Renderer]
    end
    subgraph core["🧠 :core (reines Kotlin, getestet)"]
        ORCH[ScanOrchestrator]
        DISC[Discovery]
        PS[NIO-Portscanner]
        PROBES[Protokoll-Probes]
        RULES[Regeln + Behebung]
        CVE[CVE-Matcher]
        RISK[Risiko & Score]
        TOPO[Topologie]
        REP[Berichte + Claude Brief + Anonymisierung]
    end
    UI --> SVC --> ORCH
    ORCH --> DISC & PS & PROBES --> RULES --> CVE --> RISK --> TOPO
    ORCH -.Root-Daten.-> ROOT
    CVE -.Abfragen.-> DB
    UPD --> DB
    UI --> REP & PDF
```

Mehr in [docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md) (Sicherheitskonzept, Scan-Ablauf, Bewertungsmodell).

## 📑 Beispielberichte

Erzeugt aus **simulierten Beobachtungen** eines fiktiven, typischen Heimnetzes – kein echter Scan (Router mit veraltetem Apache/dnsmasq, NAS mit SMBv1, Windows-7-PC mit RDP
ohne NLA, Kamera mit Telnet, Raspberry Pi mit offenem Redis …), bewertet mit der **echten Regel-Engine und der
Offline-CVE-Datenbank**:

| Datei | Format |
|---|---|
| [Beispiel-Security-Audit-Report.html](docs/beispiele/Beispiel-Security-Audit-Report.html) | HTML mit SVG-Topologie |
| [Beispiel-Security-Audit-Report-HTML-als-PDF.pdf](docs/beispiele/Beispiel-Security-Audit-Report-HTML-als-PDF.pdf) | HTML-Bericht als PDF (Chromium-Druck) |
| [Beispiel-Security-Audit-Report.md](docs/beispiele/Beispiel-Security-Audit-Report.md) | Markdown |
| [Beispiel-Befunde.csv](docs/beispiele/Beispiel-Befunde.csv) | CSV (Befunde) |
| [Beispiel-Claude-Remediation-Brief.md](docs/beispiele/Beispiel-Claude-Remediation-Brief.md) | Claude Remediation Brief |
| [Beispiel-Claude-Remediation-Brief-anonymisiert.md](docs/beispiele/Beispiel-Claude-Remediation-Brief-anonymisiert.md) | Claude Remediation Brief (anonymisiert) |

Der native PDF-Export der App (`android.graphics.pdf`) läuft nur auf dem Gerät; in der JVM-Testumgebung ist kein
PDF-Backend verfügbar, deshalb liegt hier die Chromium-Druckansicht des HTML-Berichts bei.

## ✅ Tests

| Testsuite | Umfang |
|---|---|
| `:core:test` | IP/CIDR/IPv6-Parser, Versionsvergleich (OpenSSL-Buchstaben, OpenSSH-`p1`, ntp-`pN`, RC), Scope-Validierung, DNS-Codec (Schleifenschutz), sicherer XML-Parser (XXE), CVE-Matcher (Backports, ungenaue Versionen, Plattform-Bedingungen), Banner-Analyse, Root-Befehls-Whitelist (Injection), nmap-XML, Risiko/Score |
| `:core:test` – **End-to-End** | Echter Scan gegen lokale Dienste (SSH-, HTTP-, Telnet-Server, JDK-TLS-Server, echtes Redis): Portscan, Diensterkennung, Terrapin-/TLS-/HTTP-/Redis-Befunde, CVE-Abgleich mit der echten Offline-Datenbank (z. B. CVE-2021-41773 inkl. KEV), Score, Topologie, alle Berichtsformate, Claude Brief, Anonymisierung |
| `:core:test` – **Werkzeuge & Umgebung** | Zielrichtlinie (Injection, öffentlich/privat), ping-/Traceroute-Auswertung, Subnetzrechner v4/v6, Wake-on-LAN, SPF/DMARC, Sicherheits-Header, security.txt, RDAP; **echte lokale Server**: DNS über UDP mit TCP-Fallback, HTTP-Weiterleitungen, HTTPS mit selbstsigniertem Zertifikat, SMTP mit STARTTLS; WLAN-Sicherheit, Evil Twin, Kanalempfehlung, BLE-Advertisement-Parser, Tracker-Erkennung, Kamera-Finder, anonymisierter Umgebungsbericht |
| `:app:testDebugUnitTest` | Robolectric-UI-Tests: App-Start, Navigation durch alle Screens, Scope-Validierung im Scan-Dialog, Claude Brief → Zwischenablage, Onboarding; Werkzeug-Katalog mit echter Berechnung, Umgebungs-Ansicht, Auftrag anlegen und im Scan-Dialog verwenden; Room-Migration 1 → 2 ohne Datenverlust; Root-Shell-Protokoll gegen eine echte POSIX-Shell; Berichtserzeugung aus einer echten Datenbank |

```bash
./gradlew :core:test :app:testDebugUnitTest
```

**Teststatus dieses Builds (1.2.0):** Alle 69 Core-Tests (inkl. End-to-End-Scan und Werkzeug-Tests gegen echte lokale
Server) und alle 11 App-Tests bestehen; der Screenshot-Generator läuft nur mit `NS_SCREENSHOTS=1`. Ein Test auf einem
physischen Android-Gerät bzw. Emulator war in der Build-Umgebung nicht möglich (keine Hardware-Virtualisierung) – die
Android-spezifischen Teile (Ping-Prozess und Ping-Sockets, WLAN- und Bluetooth-Scan, GATT-Lesen, su-Shell, SQLCipher,
PDF-Export, Vordergrunddienst) sind daher auf dem Zielgerät zu verifizieren.

## ⚠️ Grenzen der Analyse

* Versionserkennung basiert auf Bannern/Protokollantworten – Distributions-Backports und Hersteller-Patches sind nicht immer erkennbar (daher „potenziell betroffen“).
* Keine authentifizierten Prüfungen: Konfigurationen hinter einer Anmeldung bleiben unsichtbar.
* Die physische Topologie (Switch-Ports, AP-Zuordnung anderer Geräte) ist vom Smartphone aus nicht messbar.
* Ohne Root (Android 10+) fehlen MAC-Adressen und Geräte, die ICMP/TCP vollständig filtern.
* UDP-Dienste werden nur über protokollspezifische Probes erkannt.
* Firmware-Aktualität kann nur über bekannte CVEs/EOL-Daten bewertet werden, nicht über Herstellerportale.
* WLAN-Scans: Android erlaubt Apps im Vordergrund 4 Scans je 2 Minuten; danach werden die zuletzt empfangenen Netze angezeigt.
  Standortberechtigung und eingeschalteter Standortdienst sind Voraussetzung.
* Bluetooth: Klassifizierung, Entfernung und Tracker-Erkennung sind Schätzungen aus Advertisements; zufällige Adressen
  rotieren, ein Gerät kann daher mehrfach erscheinen. Chip-/Firmware-Schwachstellen (z. B. BrakTooth) sind passiv nicht feststellbar.

## 📁 Projektstruktur

```
NetSentinel/
├── app/            Android-App (UI, Datenbank, Root, Dienste, PDF)
├── core/           Scan-, CVE-, Risiko- und Report-Engine (JVM)
├── tools/          Generatoren für CVE-Seed und OUI-Datenbank
├── docs/           Installation, Architektur, Lizenzen, Screenshots
└── dist/           Fertige APKs
```

## ⚖️ Lizenzen & Datenquellen

Abhängigkeiten unter Apache-2.0 bzw. BSD (SQLCipher). Daten: NVD (*This product uses data from the NVD API but is
not endorsed or certified by the NVD*), CISA KEV (CC0), FIRST EPSS, Exploit-DB (nur Referenz-IDs), IEEE OUI.
nmap wird nicht mitgeliefert. Vollständige Übersicht: [docs/LIZENZEN.md](docs/LIZENZEN.md).
