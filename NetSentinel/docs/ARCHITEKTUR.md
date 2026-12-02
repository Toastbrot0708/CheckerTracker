# NetSentinel – Architektur

## Modulübersicht

```
NetSentinel/
├── core/                      Reines Kotlin/JVM – ohne Android-Abhängigkeiten, vollständig unit-testbar
│   ├── model/                 Domänenmodell (Geräte, Dienste, Befunde, Scans, Topologie, Score)
│   ├── util/                  IP-/CIDR-Parser ohne DNS, Versionsvergleich, sicherer XML-Parser, Rate-Limiter
│   ├── net/                   Scope-Guard, Socket-Helfer, DNS-Codec, Discovery, NIO-Portscanner, HTTP-Client
│   ├── probes/                Sichere Protokoll-Probes (SSH, TLS, SMB, RDP, HTTP, FTP, Telnet, Mail,
│   │                          MySQL/MSSQL/PostgreSQL/Redis/Memcached/MongoDB, VNC, RTSP, ADB, ActiveMQ,
│   │                          DNS, NTP, SNMPv3, SIP, TFTP, CoAP) + Banner-Analyse
│   ├── analysis/              Geräteklassifizierung, CVE-Befunde, Risiko-Engine & Security Score
│   ├── cve/                   Seed-Schema, Versionsabgleich (Backport-bewusst), CVSS, End-of-Life-Daten
│   ├── rules/                 Regelbasierte Sicherheitsprüfungen inkl. Behebungsanleitungen
│   ├── topology/              Logische Topologie (nachgewiesen/vermutet) + Layout
│   ├── scan/                  Orchestrator (7 Modi), Konfiguration, Passiv-Monitor, Diff, nmap-Integration
│   ├── root/                  Whitelist der Root-Befehle + Parser
│   ├── report/                Markdown, HTML (+SVG), JSON, CSV, TXT, Claude Remediation Brief, Anonymisierung
│   ├── tools/                 Werkzeug-Engine: Zielrichtlinie, Ping/Traceroute-Auswertung, DNS-Client (EDNS/DNSSEC, TCP),
│   │                          RDAP (IANA-Bootstrap), Subnetzrechner, Wake-on-LAN, Website-/TLS-/Header-Check,
│   │                          E-Mail-Sicherheit (SPF/DMARC/MTA-STS/TLS-RPT/STARTTLS), Socket-Test, öffentliche Daten
│   └── wireless/              Passive WLAN-Bewertung, Evil-Twin- und Kanalanalyse, BLE-Advertisement-Parser,
│                              Bluetooth-Einordnung, Tracker-Erkennung, Kamera-Finder, Umgebungsbericht
├── app/                       Android-App
│   ├── data/db                Room + SQLCipher (Schlüssel im Android Keystore)
│   ├── data/cve               Offline-CVE-Datenbank (Streaming-Import), Online-Updater, Anreicherung
│   ├── data/repo              Scans, Einstellungen, Audit-Log
│   ├── platform               ConnectivityManager/WifiManager, ICMP-Ping-Sockets, OUI, Selbst-Audit,
│   │                          WLAN-/Bluetooth-Scan, GATT-Leser (nur lesend), Werkzeug-Prozesse ohne Shell
│   ├── root                   Persistente su-Shell, Root-Erkennung, privilegierte Operationen, nmap-Runner
│   ├── scan                   Vordergrunddienst + Scan-Controller
│   ├── report                 PDF-Renderer, Export (SAF, Teilen, Zwischenablage)
│   └── ui                     Jetpack Compose (Material 3): Theme, Komponenten, Screens, Navigation,
│                              Werkzeuge (ui/tools), Umgebung, Aufträge & Freigaben
└── tools/
    ├── cve-seed/              Erzeugt app/src/main/assets/cvedb/seed.json.gz (NVD, KEV, EPSS, Exploit-DB)
    └── oui/                   Erzeugt app/src/main/assets/oui/oui.tsv.gz (IEEE MA-L/MA-M/MA-S)
```

## Scan-Ablauf

```
PREPARING ─► DISCOVERY ─► IDENTIFICATION ─► PORT_SCAN ─► SERVICE_DETECTION ─► SECURITY_CHECKS ─► CVE_MATCHING ─► ANALYSIS
   │            │               │                 │                │                    │               │              │
 Netzwerk-   ICMP-Sweep,     OUI, Rollen,     NIO-Connect-     Protokoll-        Regel-Engine,     NVD-Versions-   Klassifizierung,
 info,       NetBIOS/ARP,    TTL, AP-         Scanner mit      Probes, TLS-,     WLAN, Segmen-     bereiche,       Risiko, Score,
 Scope-      TCP-Ping,       Heuristik        Raten- und       SMB-, RDP-,       tierung, UPnP,    KEV, EPSS,      Topologie,
 Validierung Nachbartabelle,                  Parallelitäts-   SSH-, HTTP-       Selbst-Audit      Exploit-DB      Grenzen
             mDNS, SSDP,                      limit            Analyse, nmap
             WS-Discovery,
             Reverse-DNS
```

Jeder Schritt läuft in einer abbrechbaren Coroutine. Ein Abbruch (Nutzer oder maximale Dauer) erzeugt immer ein
gekennzeichnetes Teilergebnis statt Datenverlust.

## Sicherheitskonzept

| Prinzip | Umsetzung |
|---|---|
| Nur autorisierte Ziele | `ScopeValidator` akzeptiert nur private/lokale bzw. on-link Bereiche (max. /16); `ScopeGuard.check()` wird vor **jeder** Unicast-Verbindung geprüft; Nutzerbestätigung wird mit Zeitstempel gespeichert |
| Nicht-destruktiv | Keine Exploits, keine Passwort-/Default-Credential-Versuche, keine Anmeldungen; Ports von Druckern/Industriesteuerungen werden nur verbunden, nie mit Daten beschickt; Heartbleed/MS17-010/BlueKeep werden nicht ausgenutzt, sondern nur als „potenziell“ eingestuft |
| Ratenbegrenzung | Token-Bucket für Prüfungen/s, Limits für parallele Verbindungen und Hosts, Timeouts je Verbindung, maximale Scandauer |
| Root nur lesend | `RootCommand`-Whitelist mit typisierten, validierten Argumenten + Shell-Quoting; kein remount, kein setenforce, keine iptables-Änderungen; jede Ausführung im Audit-Log |
| Injection-Schutz | IP-Adressen werden rein syntaktisch geparst (kein DNS), Interface-Namen per Regex, Ports numerisch; Ping ohne Shell (Argument-Array) |
| Datenschutz | SQLCipher-verschlüsselte Datenbank, 256-Bit-Schlüssel per AES-GCM im Android Keystore geschützt; `allowBackup=false`; `FLAG_SECURE`; keine Telemetrie; Klartext-HTTP für App-eigene Verbindungen verboten |
| Robuste Parser | Alle Binärparser mit Längenprüfung (`ByteReader`), DNS-Kompressions-Schleifenschutz, XML ohne DTD/Entities, Größen- und Zeitlimits, Bereinigung aller fremden Texte |
| CSV-Sicherheit | Schutz vor Formel-Injection in CSV-Exporten |
| Werkzeuge: Diagnose vs. Scan | `ToolTargets` klassifiziert Ziele (privat/öffentlich/reserviert). Einzelanfragen dürfen öffentliche Ziele ansprechen (Ping ≥ 1 s Intervall, ≤ 100 Pakete; Traceroute ≤ 30 Stationen, ein Paket je Station; ≤ 5 Weiterleitungen; eine TCP-Verbindung je Socket-Test). Mehrfachprüfungen (Portscan, LAN-Dienste) nur über `ScopeValidator` + Bestätigung |
| Funkumgebung | Nur passiver Empfang (Beacons, Advertisements, Inquiry-Antworten); kein Verbinden mit fremden Geräten, kein Koppeln, keine Deauth-/Handshake-/WPS-Funktionen; GATT-Lesezugriff nur nach Eigentums-Bestätigung, ausschließlich lesend; Ergebnisse nur im Arbeitsspeicher, Exporte anonymisiert |
| Aufträge | Tabelle `authorizations` (Room-Migration 1 → 2 ohne Datenverlust, getestet); abgelaufene oder noch nicht gültige Aufträge sperren den Scan; Nachweis wird als `ScanScope.note` in allen Berichten ausgegeben (bei anonymisierten Exporten entfernt) |

## Bewertung

* **Statusklassen:** bestätigt · wahrscheinlich · potenziell · nicht überprüfbar · nicht betroffen.
* **Backports:** Pakete aus Debian/Ubuntu/RHEL (erkennbar an Paketrevisionen in Bannern) werden höchstens als „potenziell betroffen“ eingestuft.
* **Security Score:** `Score = 100 × Π(1 − Abzug_i)`; Abzüge nach Schweregrad × Erkennungssicherheit × KEV/EPSS-Faktor, weitere CVEs desselben Dienstes degressiv (je 25 %, zusammen max. 50 % des ersten); je ungeprüftem Gerät 3 % Unsicherheitsabzug (max. 30 %). Die Aufschlüsselung wird in App und Berichten angezeigt.
* **Topologie:** Durchgezogen = logisch nachgewiesen (Routing, WLAN-Assoziation, Antwort im lokalen Segment), gestrichelt = Vermutung. Physische Verkabelung wird nie als Tatsache dargestellt.
