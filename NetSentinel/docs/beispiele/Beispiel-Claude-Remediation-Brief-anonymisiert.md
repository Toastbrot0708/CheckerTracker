Du agierst als professioneller Cybersecurity Engineer und Netzwerkadministrator. Analysiere den folgenden Sicherheitsbericht meines autorisierten Netzwerks. Erstelle einen priorisierten und konkreten Maßnahmenplan zur Behebung aller festgestellten Schwachstellen. Gib mir gerätespezifische Anleitungen, geeignete Konfigurationsänderungen, sichere administrative Befehle, Update-Empfehlungen und Möglichkeiten zur Erfolgskontrolle. Berücksichtige Abhängigkeiten, Backups, mögliche Ausfallzeiten und Rollback-Möglichkeiten. Erfinde keine Informationen. Kennzeichne fehlende Angaben und unsichere Erkenntnisse ausdrücklich.

---

# Claude Remediation Brief – NetSentinel

## 0. Kontext dieses Berichts
- Erstellt: 01.12.2026 18:30:28 · Scan-Modus: Deep Security Scan · Status: Abgeschlossen
- Autorisierter Scanbereich: 192.0.2.0/24 (Autorisierung vom Betreiber bestätigt am 01.12.2026 18:19:28)
- Werkzeug: NetSentinel 1.0.0-debug auf einem Android-Smartphone im selben Netz; Root: ja; nmap: nein
- CVE-Datenbasis: NVD (6730 CVEs, Stand 2026-12-01T17:20:22Z), CISA KEV 2026.11.30, FIRST EPSS 2026-12-01
- Prüfmethodik: ausschließlich nicht-destruktive Prüfungen (Banner, Protokoll-Aushandlungen, TLS-ClientHello-Tests, unauthentifizierte Statusabfragen). Keine Exploits, keine Passwortversuche, keine Anmeldungen.
- **Anonymisiert:** IP-/MAC-Adressen, Hostnamen und SSIDs wurden durch Pseudonyme ersetzt (Adressbereiche 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Bitte die Pseudonyme in Anleitungen beibehalten.
- Statusklassen: **bestätigt** (sichere Prüfung) · **wahrscheinlich** (Version eindeutig im betroffenen Bereich) · **potenziell** (unsichere Zuordnung, z. B. Distributions-Backports) · **nicht überprüfbar** · **nicht betroffen**.
- Wichtig: Ein dokumentierter öffentlicher Exploit ist kein Nachweis, dass die Schwachstelle in diesem Netz ausnutzbar ist.

## 1. Gesamtbewertung
- Security Score: **0/100** (Sehr kritisch), Prüfabdeckung 88 %
- Geräte: 9 · offene TCP/UDP-Dienste: 14/2 · Befunde: 336 · kritische CVEs: 49 · CISA-KEV-Treffer: 8
- Am 01.12.2026 18:19:28 wurde ein Deep Security Scan des autorisierten Bereichs 192.0.2.0/24 durchgeführt (Status: Abgeschlossen, Dauer: 11 min 00 s).
- Es wurden 9 Geräte, 14 offene TCP- und 2 UDP-Dienste sowie 336 Befunde festgestellt (kritisch: 50, hoch: 169).
- Security Score: 0/100 ("Sehr kritisch"), Prüfabdeckung 88 %. 
- Achtung: 8 Befund(e) betreffen Schwachstellen, die laut CISA KEV aktiv ausgenutzt werden.
- 68 Befund(e) sollten sofort (innerhalb von 24–72 Stunden) behoben werden.
- 1 Gerät(e) wurden nur erkannt, aber nicht auf Schwachstellen geprüft – ihr Sicherheitsstatus ist unbekannt (nicht "sicher").

## 2. Netzwerk
- Verbindung: WLAN, Schnittstelle wlan0, eigenes Gerät 192.0.2.40
- Subnetz 192.0.2.0/24, Gateway 192.0.2.1, DNS 192.0.2.1, DHCP 192.0.2.1
- WLAN: SSID WLAN-1, Sicherheit WPA2, Capabilities [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS], Band 2437 MHz, weitere APs mit gleicher SSID: 0

### Logische Topologie
```
Internet / WAN
  │
  └─ router-1.example.internal [192.0.2.1] – Router / Gateway (geschätzt) – Risiko: Kritisch  (Gateway, Logisch nachgewiesen)
     └─ Subnetz 192.0.2.0/24
         ├── Dieses Smartphone [192.0.2.40] – Dieses Gerät – Risiko: Keine bekannten Schwachstellen
         ├── nas-1 [192.0.2.20] – NAS / Speicher (geschätzt) – Risiko: Kritisch
         ├── computer-1 [192.0.2.31] – Computer (geschätzt) – Risiko: Hoch
         ├── camera-1 [192.0.2.50] – Kamera / NVR (geschätzt) – Risiko: Hoch
         ├── raspberrypi [192.0.2.60] – Server (geschätzt) – Risiko: Kritisch
         ├── media-1 [192.0.2.70] – TV / Display (geschätzt) – Risiko: Keine bekannten Schwachstellen
         ├── iPhone [192.0.2.80] – Smartphone (geschätzt) – Risiko: Keine bekannten Schwachstellen
         └── Tuya Smart Inc.-Gerät [192.0.2.90] – IoT-Gerät (geschätzt) – Risiko: Unbekannt
         ┆┄ WLAN-AP WLAN-1 (vermutet)

Legende: ── / │ nachgewiesen, ┄┄ / ┆ vermutet.
Hinweis: Durchgezogene Linien: logisch nachgewiesene Verbindung (Routing, WLAN-Assoziation, Antwort im lokalen Subnetz).
Hinweis: Gestrichelte Linien: Vermutung. Die physische Verkabelung (Switch-Ports, an welchem AP ein Gerät hängt) ist ohne Zugriff auf Switch-/AP-Verwaltung nicht ermittelbar.
```

## 3. Geräteübersicht
| Gerät | IP | MAC | Hersteller (OUI) | Typ | Modell | Betriebssystem | Firmware | Risiko | Offene Dienste |
|---|---|---|---|---|---|---|---|---|---|
| router-1.example.internal | 192.0.2.1 | 3c:a6:2f:00:00:01 | AVM GmbH | Router / Gateway (geschätzt, 95 %) | AVM FRITZ!Box 7490 | Linux (geschätzt) | _nicht ermittelt_ | Kritisch | 53/udp, 80/tcp, 443/tcp, 1900/udp |
| Dieses Smartphone | 192.0.2.40 | 02:00:00:00:00:02 |  | Dieses Gerät | _nicht ermittelt_ | Android | _nicht ermittelt_ | Keine bekannten Schwachstellen | – |
| nas-1 | 192.0.2.20 | 00:11:32:00:00:03 | Synology Incorporated | NAS / Speicher (geschätzt, 60 %) | _nicht ermittelt_ | Linux/Unix (Samba) (geschätzt) | _nicht ermittelt_ | Kritisch | 22/tcp, 445/tcp, 5000/tcp |
| computer-1 | 192.0.2.31 | f0:de:f1:00:00:04 | Wistron InfoComm | Computer (geschätzt, 57 %) | _nicht ermittelt_ | Windows 7 / Server 2008 R2 (geschätzt) | _nicht ermittelt_ | Hoch | 135/tcp, 445/tcp, 3389/tcp |
| camera-1 | 192.0.2.50 | c0:56:e3:00:00:05 | Hangzhou Hikvision Digital Technology | Kamera / NVR (geschätzt, 57 %) | _nicht ermittelt_ | Linux/Unix/Android/iOS/macOS (geschätzt) | _nicht ermittelt_ | Hoch | 23/tcp, 554/tcp, 80/tcp |
| raspberrypi | 192.0.2.60 | b8:27:eb:00:00:06 | Raspberry Pi Foundation | Server (geschätzt, 33 %) | _nicht ermittelt_ | Linux (Raspberry Pi OS) (geschätzt) | _nicht ermittelt_ | Kritisch | 6379/tcp, 1883/tcp |
| media-1 | 192.0.2.70 | a8:23:fe:00:00:07 | LG Electronics | TV / Display (geschätzt, 37 %) | OLED55C1 | Linux/Unix/Android/iOS/macOS (geschätzt) | _nicht ermittelt_ | Keine bekannten Schwachstellen | 3000/tcp |
| iPhone | 192.0.2.80 | 02:00:00:00:00:08 | _nicht ermittelt_ | Smartphone (geschätzt, 48 %) | _nicht ermittelt_ | iOS (geschätzt) | _nicht ermittelt_ | Keine bekannten Schwachstellen | – |
| Tuya Smart Inc.-Gerät | 192.0.2.90 | 10:d5:61:00:00:09 | Tuya Smart Inc. | IoT-Gerät (geschätzt, 12 %) | _nicht ermittelt_ | Linux/Unix/Android/iOS/macOS (geschätzt) | _nicht ermittelt_ | Unbekannt | – |

## 4. Priorisierte Maßnahmenübersicht (Vorschlag von NetSentinel)
1. **[P1 – Sofort, innerhalb von 24–72 Stunden] Apache HTTP Server 2.4.49 aktualisieren** – 88 bekannte Schwachstelle(n), davon 42 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 2.4.69 (höchste in den betroffenen Bereichen genannte Fix-Version). Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
2. **[P1 – Sofort, innerhalb von 24–72 Stunden] nginx 1.16.1 aktualisieren** – 32 bekannte Schwachstelle(n), davon 1 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 1.30.7 (höchste in den betroffenen Bereichen genannte Fix-Version). _Betroffen:_ nas-1 (192.0.2.20). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
3. **[P1 – Sofort, innerhalb von 24–72 Stunden] Redis 6.0.9 aktualisieren** – 33 bekannte Schwachstelle(n), davon 1 kritisch. Ziel: Version ≥ 8.6.3 (höchste in den betroffenen Bereichen genannte Fix-Version). _Betroffen:_ raspberrypi (192.0.2.60). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
4. **[P1 – Sofort, innerhalb von 24–72 Stunden] MiniUPnPd 1.9 aktualisieren** – 6 bekannte Schwachstelle(n), davon 2 kritisch. Ziel: Version ≥ 2.3.10 (höchste in den betroffenen Bereichen genannte Fix-Version). _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
5. **[P1 – Sofort, innerhalb von 24–72 Stunden] Redis-Authentifizierung (ACL/requirepass) aktivieren und Bindung auf localhost bzw. internes Netz begrenzen.** – Redis ohne Authentifizierung erreichbar _Betroffen:_ raspberrypi (192.0.2.60). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
6. **[P1 – Sofort, innerhalb von 24–72 Stunden] dnsmasq 2.78 aktualisieren** – 15 bekannte Schwachstelle(n). Ziel: Version ≥ 2.93 (höchste in den betroffenen Bereichen genannte Fix-Version). _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
7. **[P2 – Dringend, innerhalb von 1–2 Wochen] OpenSSH 7.4p1 aktualisieren** – 45 bekannte Schwachstelle(n), davon 2 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 10.6 (höchste in den betroffenen Bereichen genannte Fix-Version). Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. _Betroffen:_ nas-1 (192.0.2.20). _Geschätzter Aufwand:_ ca. 30–90 Minuten (Update inkl. Test).
8. **[P2 – Dringend, innerhalb von 1–2 Wochen] Remote Desktop (RDP) aktualisieren** – 1 bekannte Schwachstelle(n), davon 1 kritisch. Aktuelle Herstellerversion installieren. Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. _Betroffen:_ computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
9. **[P2 – Dringend, innerhalb von 1–2 Wochen] SMBv1 auf Server und Clients deaktivieren.** – SMBv1 aktiviert _Betroffen:_ nas-1 (192.0.2.20), computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
10. **[P2 – Dringend, innerhalb von 1–2 Wochen] NLA erzwingen.** – RDP ohne erzwungene Network Level Authentication _Betroffen:_ computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
11. **[P2 – Dringend, innerhalb von 1–2 Wochen] Sicherheitsschicht auf "SSL (TLS 1.2)" bzw. NLA festlegen (GPO "Verwendung einer bestimmten Sicherheitsschicht …").** – RDP erlaubt "Standard RDP Security" (ohne TLS) _Betroffen:_ computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
12. **[P2 – Dringend, innerhalb von 1–2 Wochen] Telnet deaktivieren und – falls Fernzugriff nötig – SSH mit Schlüsselauthentifizierung verwenden.** – Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung) _Betroffen:_ camera-1 (192.0.2.50). _Geschätzter Aufwand:_ ca. 10–20 Minuten.
13. **[P2 – Dringend, innerhalb von 1–2 Wochen] Auf eine unterstützte Version aktualisieren (z. B. `do-release-upgrade` bzw. Debian-Upgrade-Anleitung).** – Veraltete Linux-Distribution: Debian 9 (stretch) _Betroffen:_ nas-1 (192.0.2.20). _Geschätzter Aufwand:_ ca. 1–3 Stunden.
14. **[P2 – Dringend, innerhalb von 1–2 Wochen] Auf eine unterstützte Windows-Version aktualisieren oder ESU prüfen; bis dahin Gerät isolieren.** – Nicht mehr unterstütztes Windows: Windows 7 / Server 2008 R2 _Betroffen:_ computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 2–4 Stunden pro System.
15. **[P2 – Dringend, innerhalb von 1–2 Wochen] Auf einen unterstützten Versionszweig aktualisieren.** – Redis 6.0 wird nicht mehr unterstützt (EOL seit 2023-08-31) _Betroffen:_ raspberrypi (192.0.2.60). _Geschätzter Aufwand:_ ca. 1–4 Stunden (inkl. Test).
16. **[P3 – Geplant, innerhalb von 30 Tagen] Microsoft SMB SMB 2.1 aktualisieren** – 1 bekannte Schwachstelle(n). Aktuelle Herstellerversion installieren. Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. _Betroffen:_ computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
17. **[P3 – Geplant, innerhalb von 30 Tagen] HTTPS für die Verwaltung aktivieren und HTTP auf HTTPS umleiten (bzw. HTTP-Verwaltung deaktivieren).** – Verwaltungsoberfläche über unverschlüsseltes HTTP (Router-Weboberfläche) _Betroffen:_ router-1.example.internal (192.0.2.1), camera-1 (192.0.2.50). _Geschätzter Aufwand:_ ca. 10–20 Minuten.
18. **[P3 – Geplant, innerhalb von 30 Tagen] SMB-Signierung auf Servern (und Clients) verpflichtend machen.** – SMB-Signierung nicht erzwungen _Betroffen:_ nas-1 (192.0.2.20), computer-1 (192.0.2.31). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
19. **[P3 – Geplant, innerhalb von 30 Tagen] TLS 1.0/1.1 deaktivieren, nur TLS 1.2+ erlauben.** – Veraltetes TLS 1.0 aktiviert _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
20. **[P3 – Geplant, innerhalb von 30 Tagen] 3DES/DES deaktivieren (`!3DES:!DES`).** – 64-Bit-Blockchiffre (3DES/DES) akzeptiert (SWEET32) _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
21. **[P3 – Geplant, innerhalb von 30 Tagen] Neues Zertifikat ausstellen und installieren (bei Geräten: Zertifikat in der Weboberfläche erneuern).** – TLS-Zertifikat abgelaufen _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
22. **[P3 – Geplant, innerhalb von 30 Tagen] Neues Schlüsselpaar mit RSA ≥ 3072 Bit oder ECDSA P-256 erzeugen.** – Zu kurzer Zertifikatsschlüssel (RSA 1024 Bit) _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
23. **[P3 – Geplant, innerhalb von 30 Tagen] Nur moderne Algorithmen zulassen.** – Schwache SSH-Algorithmen angeboten _Betroffen:_ nas-1 (192.0.2.20). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
24. **[P3 – Geplant, innerhalb von 30 Tagen] Im Router "WPA2 (AES)" bzw. "WPA2/WPA3" ohne TKIP auswählen.** – WLAN "WLAN-1" erlaubt zusätzlich TKIP (Mischmodus) _Betroffen:_ Netzwerk / WLAN. _Geschätzter Aufwand:_ ca. 15–30 Minuten.
25. **[P3 – Geplant, innerhalb von 30 Tagen] Anonyme Verbindungen verbieten, Benutzer/Passwort bzw. Zertifikate verwenden und TLS (8883) einsetzen.** – MQTT-Broker unverschlüsselt erreichbar (Port 1883) _Betroffen:_ raspberrypi (192.0.2.60). _Geschätzter Aufwand:_ ca. 15–30 Minuten.
26. **[P3 – Geplant, innerhalb von 30 Tagen] WPS in der Router-Oberfläche deaktivieren.** – WPS ist am Access Point aktiv _Betroffen:_ Netzwerk / WLAN. _Geschätzter Aufwand:_ ca. 5 Minuten.
27. **[P3 – Geplant, innerhalb von 30 Tagen] IoT-Geräte in ein separates Netz (Gast-WLAN, IoT-VLAN) verschieben und Zugriffe auf das Heim-/Büronetz sperren.** – Hinweis auf fehlende Netzwerksegmentierung (192.0.2.0/24) _Betroffen:_ Netzwerk / WLAN. _Geschätzter Aufwand:_ ca. 1–4 Stunden (abhängig von Router/Switch).
28. **[P4 – Bei Gelegenheit, bei der nächsten Wartung] Fehlende Sicherheitsheader im Webserver bzw. Reverse-Proxy ergänzen.** – Fehlende HTTP-Sicherheitsheader (Router-Weboberfläche) _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 15–30 Minuten (Server) – bei Geräten oft nicht konfigurierbar.
29. **[P4 – Bei Gelegenheit, bei der nächsten Wartung] UPnP-Portfreigaben im Router deaktivieren bzw. nur für einzelne Geräte erlauben; bestehende Freigaben prüfen.** – UPnP-Portfreigaben am Router aktiv _Betroffen:_ router-1.example.internal (192.0.2.1). _Geschätzter Aufwand:_ ca. 10 Minuten.
30. **[P4 – Bei Gelegenheit, bei der nächsten Wartung] PMF auf "optional" oder "erforderlich" setzen bzw. WPA3 verwenden.** – WLAN "WLAN-1" ohne Protected Management Frames _Betroffen:_ Netzwerk / WLAN. _Geschätzter Aufwand:_ ca. 15–30 Minuten.

## 5. Befunde im Detail
### router-1.example.internal (192.0.2.1)
#### P3 · Mittel · Verwaltungsoberfläche über unverschlüsseltes HTTP (Router-Weboberfläche)
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Festgestellte Nachweise:** Seitentitel: Router Login · HTTP-Status: HTTP/1.1 200 OK
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Anmeldeformular bzw. Admin-Oberfläche per HTTP ohne Umleitung auf HTTPS erreichbar.
- **Mögliche Folgen:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** In der Geräteverwaltung die Option "HTTPS/Sichere Verbindung" aktivieren und "HTTP-Zugriff" deaktivieren oder umleiten. → Verwaltung nur aus einem Admin-Netz bzw. über VPN erlauben. → Passwort der Weboberfläche ändern, falls es bislang über HTTP genutzt wurde.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** _nicht ermittelt_
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 10–20 Minuten
- **Erfolgskontrolle:** Remediation Scan: Port 80 liefert eine Umleitung auf https:// oder ist geschlossen.

#### P3 · Mittel · Veraltetes TLS 1.0 aktiviert
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** TLS 1.0 ist seit RFC 8996 (2021) veraltet und unterstützt keine modernen AEAD-Verfahren.
- **Festgestellte Nachweise:** Unterstützte Protokolle: TLSv1.2, TLSv1.0
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Durch einen eigenen ClientHello-Test festgestellt (Handshake wurde nicht abgeschlossen).
- **Mögliche Folgen:** TLS 1.0 ist seit RFC 8996 (2021) veraltet und unterstützt keine modernen AEAD-Verfahren.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** nginx: `ssl_protocols TLSv1.2 TLSv1.3;`; Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://ssl-config.mozilla.org/ · https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan bzw. `openssl s_client -connect 192.0.2.1:443 -tls1` (muss scheitern).

#### P3 · Mittel · 64-Bit-Blockchiffre (3DES/DES) akzeptiert (SWEET32)
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** CVE-2016-2183 · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** 3DES/DES mit 64-Bit-Blöcken ist durch SWEET32 angreifbar.
- **Festgestellte Nachweise:** Unterstützte Protokolle: TLSv1.2, TLSv1.0
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Durch einen eigenen ClientHello-Test festgestellt (Handshake wurde nicht abgeschlossen).
- **Mögliche Folgen:** 3DES/DES mit 64-Bit-Blöcken ist durch SWEET32 angreifbar.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://ssl-config.mozilla.org/ · https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan bzw. `openssl s_client -connect 192.0.2.1:443 -tls1` (muss scheitern).

#### P3 · Mittel · TLS-Zertifikat abgelaufen
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Abgelaufene Zertifikate führen zu Warnmeldungen, an die sich Nutzer gewöhnen – echte Man-in-the-Middle-Angriffe fallen dann nicht mehr auf.
- **Festgestellte Nachweise:** Zertifikat: CN=router-1.example.internal · Aussteller: CN=router-1.example.internal · Gültig: 14.06.2024 – 21.11.2026
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Ablaufdatum des Serverzertifikats ausgewertet.
- **Mögliche Folgen:** Abgelaufene Zertifikate führen zu Warnmeldungen, an die sich Nutzer gewöhnen – echte Man-in-the-Middle-Angriffe fallen dann nicht mehr auf.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://letsencrypt.org/docs/
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan: Ablaufdatum liegt in der Zukunft.

#### P3 · Mittel · Zu kurzer Zertifikatsschlüssel (RSA 1024 Bit)
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Schlüssel unter 2048 Bit (RSA) bzw. 224 Bit (EC) gelten nach BSI TR-02102 nicht mehr als sicher.
- **Festgestellte Nachweise:** Zertifikat: CN=router-1.example.internal · Aussteller: CN=router-1.example.internal · Gültig: 14.06.2024 – 21.11.2026
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Durch eine sichere, nicht-destruktive Protokollprüfung festgestellt.
- **Mögliche Folgen:** Schlüssel unter 2048 Bit (RSA) bzw. 224 Bit (EC) gelten nach BSI TR-02102 nicht mehr als sicher.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://letsencrypt.org/docs/
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P4 · Niedrig · Fehlende HTTP-Sicherheitsheader (Router-Weboberfläche)
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache httpd 2.4.49
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Sicherheitsheader schützen Browser-Nutzer vor Clickjacking, MIME-Sniffing und Downgrade-Angriffen. Fehlend: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy.
- **Festgestellte Nachweise:** Fehlende Header: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Antwort-Header von GET / ausgewertet.
- **Mögliche Folgen:** Sicherheitsheader schützen Browser-Nutzer vor Clickjacking, MIME-Sniffing und Downgrade-Angriffen. Fehlend: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** `X-Content-Type-Options: nosniff`; `X-Frame-Options: DENY` bzw. CSP `frame-ancestors 'none'`; `Content-Security-Policy: default-src 'self'` (an Anwendung anpassen)
- **Alternative Schutzmaßnahmen:** Bei Geräten ohne Konfigurationsmöglichkeit: Firmware-Update prüfen oder Zugriff über einen Reverse-Proxy mit Headern absichern.
- **Offizielle Dokumentation / Referenzen:** https://owasp.org/www-project-secure-headers/
- **Priorität der Behebung:** P4 – Bei Gelegenheit (bei der nächsten Wartung); geschätzter Aufwand: ca. 15–30 Minuten (Server) – bei Geräten oft nicht konfigurierbar
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P4 · Niedrig · UPnP-Portfreigaben am Router aktiv
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Über UPnP-IGD können Programme und Malware im LAN ohne Rückfrage Portweiterleitungen ins Internet anlegen.
- **Festgestellte Nachweise:** SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Gerät meldet sich per SSDP als InternetGatewayDevice.
- **Mögliche Folgen:** Über UPnP-IGD können Programme und Malware im LAN ohne Rückfrage Portweiterleitungen ins Internet anlegen.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Router-Oberfläche → Freigaben/Port-Forwarding → "Änderungen der Sicherheitseinstellungen über UPnP gestatten" deaktivieren (FRITZ!Box: pro Gerät). → Liste aktiver Portfreigaben auf unbekannte Einträge prüfen.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/Sicherheitstipps-Router/sicherheitstipps-router_node.html
- **Priorität der Behebung:** P4 – Bei Gelegenheit (bei der nächsten Wartung); geschätzter Aufwand: ca. 10 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### Apache HTTP Server 2.4.49 auf Port 80 – 88 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2021-41773 | 9.8 | 100,0 % | JA (2021-11-03) | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2021-42013 | 9.8 | 100,0 % | JA (2021-11-03) | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-38475 | 9.1 | 100,0 % | JA (2025-05-01) | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2021-44790 | 9.8 | 96,5 % | nein | Wahrscheinlich betroffen | 2.4.52 | P1 |
| CVE-2022-22720 | 9.8 | 28,2 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2022-23943 | 9.8 | 50,2 % | nein | Wahrscheinlich betroffen | 2.4.53 | P1 |
| CVE-2022-31813 | 9.8 | 3,5 % | nein | Wahrscheinlich betroffen | 2.4.54 | P1 |
| CVE-2023-25690 | 9.8 | 84,0 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-38474 | 9.8 | 2,5 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2024-38476 | 9.8 | 41,6 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2026-28780 | 9.8 | 1,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P1 |
| CVE-2026-29167 | 9.8 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-44631 | 9.8 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-56154 | 9.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2026-57941 | 9.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2026-59797 | 9.8 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2022-22721 | 9.1 | 41,9 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2022-28615 | 9.1 | 6,5 % | nein | Wahrscheinlich betroffen | 2.4.54 | P1 |
| CVE-2025-23048 | 9.1 | 1,0 % | nein | Wahrscheinlich betroffen | 2.4.64 | P1 |
| CVE-2026-42535 | 9.1 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2022-36760 | 9.0 | 2,0 % | nein | Wahrscheinlich betroffen | 2.4.55 | P1 |
| CVE-2021-44224 | 8.2 | 82,3 % | nein | Wahrscheinlich betroffen | 2.4.52 | P1 |
| CVE-2022-22719 | 7.5 | 69,8 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-27316 | 7.5 | 88,8 % | nein | Wahrscheinlich betroffen | 2.4.59 | P1 |
| CVE-2024-38472 | 7.5 | 69,5 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2024-39573 | 7.5 | 35,4 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2026-49975 | 7.5 | 31,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-24072 | 8.8 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-93546 | 8.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2025-58098 | 8.3 | 1,5 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2024-38473 | 8.1 | 25,9 % | nein | Wahrscheinlich betroffen | 2.4.60 | P2 |
| CVE-2026-73636 | 8.1 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2006-20001 | 7.5 | 3,7 % | nein | Wahrscheinlich betroffen | 2.4.55 | P2 |
| CVE-2021-41524 | 7.5 | 25,1 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-26377 | 7.5 | 21,1 % | nein | Wahrscheinlich betroffen | 2.4.54 | P2 |
| CVE-2022-29404 | 7.5 | 6,6 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-30556 | 7.5 | 5,4 % | nein | Wahrscheinlich betroffen | 2.4.54 | P2 |
| CVE-2023-27522 | 7.5 | 2,1 % | nein | Wahrscheinlich betroffen | 2.4.56 | P2 |
| CVE-2023-31122 | 7.5 | 3,0 % | nein | Wahrscheinlich betroffen | 2.4.58 | P2 |
| CVE-2024-38477 | 7.5 | 3,2 % | nein | Wahrscheinlich betroffen | 2.4.60 | P2 |
| CVE-2024-42516 | 7.5 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2024-43204 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2024-47252 | 7.5 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-49630 | 7.5 | 1,3 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-53020 | 7.5 | 4,9 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-55753 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2025-59775 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2026-29169 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-34059 | 7.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-34355 | 7.5 | 1,2 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-34356 | 7.5 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-42536 | 7.5 | 1,0 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-46729 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-48005 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-56153 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-56449 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-59685 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63045 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63292 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63686 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63718 | 7.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2025-49812 | 7.4 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2023-38709 | 7.3 | 3,9 % | nein | Wahrscheinlich betroffen | 2.4.59 | P2 |
| CVE-2026-29168 | 7.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-44185 | 7.3 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-44186 | 7.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-73637 | 7.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2024-40898 | 7.5 | 1,6 % | nein | Potenziell betroffen | 2.4.62 | P3 |
| CVE-2024-43394 | 7.5 | 1,3 % | nein | Potenziell betroffen | 2.4.64 | P3 |
| CVE-2025-65082 | 6.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.66 | P3 |
| CVE-2026-33523 | 6.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-43951 | 6.5 | 0,5 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2024-24795 | 6.3 | 2,9 % | nein | Wahrscheinlich betroffen | 2.4.59 | P3 |
| CVE-2026-29170 | 6.1 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P3 |
| CVE-2023-45802 | 5.9 | 3,2 % | nein | Wahrscheinlich betroffen | 2.4.58 | P3 |
| CVE-2026-44119 | 5.5 | 0,2 % | nein | Wahrscheinlich betroffen | 2.4.68 | P3 |
| CVE-2025-66200 | 5.4 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.66 | P3 |
| CVE-2022-28614 | 5.3 | 5,1 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2022-37436 | 5.3 | 52,7 % | nein | Wahrscheinlich betroffen | 2.4.55 | P3 |
| CVE-2026-33007 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-33857 | 5.3 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-34032 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-58415 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2026-79768 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2022-28330 | 5.3 | 3,9 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-33006 | 4.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-42528 | 4.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2026-42356 | 3.7 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P4 |

#### P1 · Kritisch · CVE-2021-41773 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-41773 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2021-11-03, Ransomware-bekannt
- **Technische Beschreibung:** A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
- **Betroffene Versionsbereiche (NVD):** Version 2.4.49
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: Version 2.4.49 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50383, EDB-50512
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html, http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html, http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2021-41773 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-41773 · https://www.cve.org/CVERecord?id=CVE-2021-41773 · http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html · http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html · http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2021-42013 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-42013 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2021-11-03, Ransomware-bekannt
- **Technische Beschreibung:** It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.
- **Betroffene Versionsbereiche (NVD):** Version 2.4.49; Version 2.4.50
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: Version 2.4.49; Version 2.4.50 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50406, EDB-50446, EDB-50512
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html, http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html, http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2021-42013 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-42013 · https://www.cve.org/CVERecord?id=CVE-2021-42013 · http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html · http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html · http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2024-38475 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2024-38475 · **CVSS:** 9.1 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2025-05-01
- **Technische Beschreibung:** Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows an attacker to map URLs to filesystem locations that are permitted to be served by the server but are not intentionally/directly reachable by any URL, resulting in code execution or source code disclosure.   Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected.  Some unsafe RewiteRules will be broken by this change and the rewrite flag "UnsafePrefixStat" can be used to opt back in once ensuring the substitution is appropriately constrained.
- **Betroffene Versionsbereiche (NVD):** ≥ 2.4.0 und < 2.4.60
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2025-05-01
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: keine
- **Empfohlene Updates:** Apache HTTP Server ≥ 2.4.60 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2024-38475 · https://www.cve.org/CVERecord?id=CVE-2024-38475 · https://github.com/apache/httpd/commit/9a6157d1e2f7ab15963020381054b48782bc18cf · https://security.netapp.com/advisory/ntap-20240712-0001/ · http://www.openwall.com/lists/oss-security/2024/07/01/8
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2021-44790 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-44790 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 96,5 % (Perzentil 99,9 %) · **CISA KEV:** nein
- **Technische Beschreibung:** A carefully crafted request body can cause a buffer overflow in the mod_lua multipart parser (r:parsebody() called from Lua scripts). The Apache httpd team is not aware of an exploit for the vulnerabilty though it might be possible to craft one. This issue affects Apache HTTP Server 2.4.51 and earlier.
- **Betroffene Versionsbereiche (NVD):** < 2.4.52
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 96,5 % (Perzentil 99,9 %) · Exploit-DB: EDB-51193
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.52).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html, https://www.exploit-db.com/exploits/51193); aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** Apache HTTP Server ≥ 2.4.52 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Apache HTTP Server ≥ 2.4.52 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-44790 · https://www.cve.org/CVERecord?id=CVE-2021-44790 · http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html · https://www.oracle.com/security-alerts/cpuapr2022.html · https://www.oracle.com/security-alerts/cpujan2022.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

#### Apache HTTP Server 2.4.49 auf Port 443 – 88 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2021-41773 | 9.8 | 100,0 % | JA (2021-11-03) | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2021-42013 | 9.8 | 100,0 % | JA (2021-11-03) | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-38475 | 9.1 | 100,0 % | JA (2025-05-01) | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2021-44790 | 9.8 | 96,5 % | nein | Wahrscheinlich betroffen | 2.4.52 | P1 |
| CVE-2022-22720 | 9.8 | 28,2 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2022-23943 | 9.8 | 50,2 % | nein | Wahrscheinlich betroffen | 2.4.53 | P1 |
| CVE-2022-31813 | 9.8 | 3,5 % | nein | Wahrscheinlich betroffen | 2.4.54 | P1 |
| CVE-2023-25690 | 9.8 | 84,0 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-38474 | 9.8 | 2,5 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2024-38476 | 9.8 | 41,6 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2026-28780 | 9.8 | 1,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P1 |
| CVE-2026-29167 | 9.8 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-44631 | 9.8 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-56154 | 9.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2026-57941 | 9.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2026-59797 | 9.8 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P1 |
| CVE-2022-22721 | 9.1 | 41,9 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2022-28615 | 9.1 | 6,5 % | nein | Wahrscheinlich betroffen | 2.4.54 | P1 |
| CVE-2025-23048 | 9.1 | 1,0 % | nein | Wahrscheinlich betroffen | 2.4.64 | P1 |
| CVE-2026-42535 | 9.1 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2022-36760 | 9.0 | 2,0 % | nein | Wahrscheinlich betroffen | 2.4.55 | P1 |
| CVE-2021-44224 | 8.2 | 82,3 % | nein | Wahrscheinlich betroffen | 2.4.52 | P1 |
| CVE-2022-22719 | 7.5 | 69,8 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2024-27316 | 7.5 | 88,8 % | nein | Wahrscheinlich betroffen | 2.4.59 | P1 |
| CVE-2024-38472 | 7.5 | 69,5 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2024-39573 | 7.5 | 35,4 % | nein | Wahrscheinlich betroffen | 2.4.60 | P1 |
| CVE-2026-49975 | 7.5 | 31,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P1 |
| CVE-2026-24072 | 8.8 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-93546 | 8.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2025-58098 | 8.3 | 1,5 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2024-38473 | 8.1 | 25,9 % | nein | Wahrscheinlich betroffen | 2.4.60 | P2 |
| CVE-2026-73636 | 8.1 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2006-20001 | 7.5 | 3,7 % | nein | Wahrscheinlich betroffen | 2.4.55 | P2 |
| CVE-2021-41524 | 7.5 | 25,1 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-26377 | 7.5 | 21,1 % | nein | Wahrscheinlich betroffen | 2.4.54 | P2 |
| CVE-2022-29404 | 7.5 | 6,6 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-30556 | 7.5 | 5,4 % | nein | Wahrscheinlich betroffen | 2.4.54 | P2 |
| CVE-2023-27522 | 7.5 | 2,1 % | nein | Wahrscheinlich betroffen | 2.4.56 | P2 |
| CVE-2023-31122 | 7.5 | 3,0 % | nein | Wahrscheinlich betroffen | 2.4.58 | P2 |
| CVE-2024-38477 | 7.5 | 3,2 % | nein | Wahrscheinlich betroffen | 2.4.60 | P2 |
| CVE-2024-42516 | 7.5 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2024-43204 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2024-47252 | 7.5 | 0,8 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-49630 | 7.5 | 1,3 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-53020 | 7.5 | 4,9 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2025-55753 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2025-59775 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.66 | P2 |
| CVE-2026-29169 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-34059 | 7.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-34355 | 7.5 | 1,2 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-34356 | 7.5 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-42536 | 7.5 | 1,0 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-46729 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-48005 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-56153 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-56449 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-59685 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63045 | 7.5 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63292 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63686 | 7.5 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2026-63718 | 7.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2025-49812 | 7.4 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.64 | P2 |
| CVE-2023-38709 | 7.3 | 3,9 % | nein | Wahrscheinlich betroffen | 2.4.59 | P2 |
| CVE-2026-29168 | 7.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P2 |
| CVE-2026-44185 | 7.3 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-44186 | 7.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.68 | P2 |
| CVE-2026-73637 | 7.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P2 |
| CVE-2024-40898 | 7.5 | 1,6 % | nein | Potenziell betroffen | 2.4.62 | P3 |
| CVE-2024-43394 | 7.5 | 1,3 % | nein | Potenziell betroffen | 2.4.64 | P3 |
| CVE-2025-65082 | 6.5 | 0,9 % | nein | Wahrscheinlich betroffen | 2.4.66 | P3 |
| CVE-2026-33523 | 6.5 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-43951 | 6.5 | 0,5 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2024-24795 | 6.3 | 2,9 % | nein | Wahrscheinlich betroffen | 2.4.59 | P3 |
| CVE-2026-29170 | 6.1 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.68 | P3 |
| CVE-2023-45802 | 5.9 | 3,2 % | nein | Wahrscheinlich betroffen | 2.4.58 | P3 |
| CVE-2026-44119 | 5.5 | 0,2 % | nein | Wahrscheinlich betroffen | 2.4.68 | P3 |
| CVE-2025-66200 | 5.4 | 0,7 % | nein | Wahrscheinlich betroffen | 2.4.66 | P3 |
| CVE-2022-28614 | 5.3 | 5,1 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2022-37436 | 5.3 | 52,7 % | nein | Wahrscheinlich betroffen | 2.4.55 | P3 |
| CVE-2026-33007 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-33857 | 5.3 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-34032 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-58415 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2026-79768 | 5.3 | 0,5 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2022-28330 | 5.3 | 3,9 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-33006 | 4.8 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.67 | P3 |
| CVE-2026-42528 | 4.3 | 0,6 % | nein | Wahrscheinlich betroffen | 2.4.69 | P3 |
| CVE-2026-42356 | 3.7 | 0,4 % | nein | Wahrscheinlich betroffen | 2.4.69 | P4 |

#### P1 · Kritisch · CVE-2021-41773 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-41773 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2021-11-03, Ransomware-bekannt
- **Technische Beschreibung:** A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
- **Betroffene Versionsbereiche (NVD):** Version 2.4.49
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: Version 2.4.49 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50383, EDB-50512
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html, http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html, http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2021-41773 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-41773 · https://www.cve.org/CVERecord?id=CVE-2021-41773 · http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html · http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html · http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2021-42013 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-42013 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2021-11-03, Ransomware-bekannt
- **Technische Beschreibung:** It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.
- **Betroffene Versionsbereiche (NVD):** Version 2.4.49; Version 2.4.50
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: Version 2.4.49; Version 2.4.50 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50406, EDB-50446, EDB-50512
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html, http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html, http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2021-42013 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-42013 · https://www.cve.org/CVERecord?id=CVE-2021-42013 · http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html · http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html · http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2024-38475 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2024-38475 · **CVSS:** 9.1 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2025-05-01
- **Technische Beschreibung:** Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows an attacker to map URLs to filesystem locations that are permitted to be served by the server but are not intentionally/directly reachable by any URL, resulting in code execution or source code disclosure.   Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected.  Some unsafe RewiteRules will be broken by this change and the rewrite flag "UnsafePrefixStat" can be used to opt back in once ensuring the substitution is appropriately constrained.
- **Betroffene Versionsbereiche (NVD):** ≥ 2.4.0 und < 2.4.60
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2025-05-01
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: keine
- **Empfohlene Updates:** Apache HTTP Server ≥ 2.4.60 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2024-38475 · https://www.cve.org/CVERecord?id=CVE-2024-38475 · https://github.com/apache/httpd/commit/9a6157d1e2f7ab15963020381054b48782bc18cf · https://security.netapp.com/advisory/ntap-20240712-0001/ · http://www.openwall.com/lists/oss-security/2024/07/01/8
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2021-44790 in Apache HTTP Server 2.4.49
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** https / 443/tcp
- **Softwareversion:** Apache HTTP Server 2.4.49
- **CVE-ID:** CVE-2021-44790 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 96,5 % (Perzentil 99,9 %) · **CISA KEV:** nein
- **Technische Beschreibung:** A carefully crafted request body can cause a buffer overflow in the mod_lua multipart parser (r:parsebody() called from Lua scripts). The Apache httpd team is not aware of an exploit for the vulnerabilty though it might be possible to craft one. This issue affects Apache HTTP Server 2.4.51 and earlier.
- **Betroffene Versionsbereiche (NVD):** < 2.4.52
- **Festgestellte Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: < 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 96,5 % (Perzentil 99,9 %) · Exploit-DB: EDB-51193
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (< 2.4.52).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html, https://www.exploit-db.com/exploits/51193); aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** Apache HTTP Server ≥ 2.4.52 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Apache HTTP Server ≥ 2.4.52 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://httpd.apache.org/security/vulnerabilities_24.html · https://nvd.nist.gov/vuln/detail/CVE-2021-44790 · https://www.cve.org/CVERecord?id=CVE-2021-44790 · http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html · https://www.oracle.com/security-alerts/cpuapr2022.html · https://www.oracle.com/security-alerts/cpujan2022.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

#### MiniUPnPd 1.9 auf Port 1900 – 6 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2017-8798 | 9.8 | 24,0 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2026-5720 | 9.1 | 0,9 % | nein | Wahrscheinlich betroffen | 2.3.10 | P1 |
| CVE-2017-1000494 | 7.8 | 0,5 % | nein | Wahrscheinlich betroffen | 2.0 | P2 |
| CVE-2019-12108 | 7.5 | 2,7 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2019-12109 | 7.5 | 2,7 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2019-12111 | 7.5 | 3,4 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |

#### P1 · Kritisch · CVE-2017-8798 in MiniUPnPd 1.9
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** upnp / 1900/udp
- **Softwareversion:** MiniUPnPd 1.9
- **CVE-ID:** CVE-2017-8798 · **CVSS:** 9.8 (3.0) CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 24,0 % (Perzentil 97,9 %) · **CISA KEV:** nein
- **Technische Beschreibung:** Integer signedness error in MiniUPnP MiniUPnPc v1.4.20101221 through v2.0 allows remote attackers to cause a denial of service or possibly have unspecified other impact.
- **Betroffene Versionsbereiche (NVD):** Version 1.4; Version 1.5; Version 1.7; Version 1.8; Version 1.9; Version 2.0
- **Festgestellte Nachweise:** Erkannte Software: MiniUPnPd 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) · Betroffene Versionen laut NVD: Version 1.4; Version 1.5; Version 1.7; Version 1.8; Version 1.9; Version 2.0 · CVSS 3.0: 9.8 CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 24,0 % (Perzentil 97,9 %) · Exploit-DB: EDB-43501
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) liegt im laut NVD betroffenen Bereich (Version 1.9).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (https://github.com/tintinweb/pub/tree/master/pocs/cve-2017-8798, https://www.exploit-db.com/exploits/43501); aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:1900/udp (upnp); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2017-8798 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 1900 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://miniupnp.tuxfamily.org/ · https://nvd.nist.gov/vuln/detail/CVE-2017-8798 · https://www.cve.org/CVERecord?id=CVE-2017-8798 · https://github.com/tintinweb/pub/tree/master/pocs/cve-2017-8798 · http://miniupnp.free.fr/files/changelog.php?file=miniupnpc-2.0.20170509.tar.gz · https://lists.debian.org/debian-lts-announce/2020/04/msg00027.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 1.4). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2026-5720 in MiniUPnPd 1.9
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** upnp / 1900/udp
- **Softwareversion:** MiniUPnPd 1.9
- **CVE-ID:** CVE-2026-5720 · **CVSS:** 9.1 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H · **EPSS:** 0,9 % (Perzentil 61,8 %) · **CISA KEV:** nein
- **Technische Beschreibung:** miniupnpd contains an integer underflow vulnerability in SOAPAction header parsing that allows remote attackers to cause a denial of service or information disclosure by sending a malformed SOAPAction header with a single quote. Attackers can trigger an out-of-bounds memory read by exploiting improper length validation in ParseHttpHeaders(), where the parsed length underflows to a large unsigned value when passed to memchr(), causing the process to scan memory far beyond the allocated HTTP request buffer.
- **Betroffene Versionsbereiche (NVD):** < 2.3.10
- **Festgestellte Nachweise:** Erkannte Software: MiniUPnPd 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) · Betroffene Versionen laut NVD: < 2.3.10 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H · EPSS: 0,9 % (Perzentil 61,8 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) liegt im laut NVD betroffenen Bereich (< 2.3.10).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:1900/udp (upnp); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: keine; Verfügbarkeit: hoch
- **Empfohlene Updates:** MiniUPnPd ≥ 2.3.10 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf MiniUPnPd ≥ 2.3.10 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 1900 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://miniupnp.tuxfamily.org/ · https://nvd.nist.gov/vuln/detail/CVE-2026-5720 · https://www.cve.org/CVERecord?id=CVE-2026-5720 · https://github.com/miniupnp/miniupnp/commit/f56bd09b2f2650126b832c5f30a65a09e28167fa · https://www.vulncheck.com/advisories/miniupnpd-integer-underflow-soapaction-header-parsing · https://github.com/miniupnp/miniupnp/
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.3.10). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

#### dnsmasq 2.78 auf Port 53 – 15 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2020-25681 | 8.1 | 88,3 % | nein | Wahrscheinlich betroffen | 2.83 | P1 |
| CVE-2020-25682 | 8.1 | 75,1 % | nein | Wahrscheinlich betroffen | 2.83 | P1 |
| CVE-2023-50387 | 7.5 | 100,0 % | nein | Wahrscheinlich betroffen | 2.90 | P1 |
| CVE-2017-15107 | 7.5 | 2,6 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-0934 | 7.5 | 2,8 % | nein | Wahrscheinlich betroffen | 2.87 | P2 |
| CVE-2023-28450 | 7.5 | 2,2 % | nein | Wahrscheinlich betroffen | 2.90 | P2 |
| CVE-2020-25683 | 5.9 | 88,8 % | nein | Wahrscheinlich betroffen | 2.83 | P3 |
| CVE-2020-25687 | 5.9 | 94,0 % | nein | Wahrscheinlich betroffen | 2.83 | P3 |
| CVE-2026-12725 | 5.9 | 0,5 % | nein | Wahrscheinlich betroffen | 2.93 | P3 |
| CVE-2026-12969 | 5.3 | 0,3 % | nein | Wahrscheinlich betroffen | 2.93 | P3 |
| CVE-2021-3448 | 4.0 | 2,3 % | nein | Wahrscheinlich betroffen | 2.85 | P3 |
| CVE-2019-14834 | 3.7 | 2,5 % | nein | Wahrscheinlich betroffen | 2.81 | P4 |
| CVE-2020-25684 | 3.7 | 4,2 % | nein | Wahrscheinlich betroffen | 2.83 | P4 |
| CVE-2020-25685 | 3.7 | 2,2 % | nein | Wahrscheinlich betroffen | 2.83 | P4 |
| CVE-2020-25686 | 3.7 | 5,5 % | nein | Wahrscheinlich betroffen | 2.83 | P4 |

#### P1 · Hoch · CVE-2020-25681 in dnsmasq 2.78
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** dns / 53/udp
- **Softwareversion:** dnsmasq 2.78
- **CVE-ID:** CVE-2020-25681 · **CVSS:** 8.1 (3.1) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 88,3 % (Perzentil 99,8 %) · **CISA KEV:** nein
- **Technische Beschreibung:** A flaw was found in dnsmasq before version 2.83. A heap-based buffer overflow was discovered in the way RRSets are sorted before validating with DNSSEC data. An attacker on the network, who can forge DNS replies such as that they are accepted as valid, could use this flaw to cause a buffer overflow with arbitrary data in a heap memory segment, possibly executing code on the machine. The highest threat from this vulnerability is to data confidentiality and integrity as well as system availability.
- **Betroffene Versionsbereiche (NVD):** < 2.83
- **Festgestellte Nachweise:** Erkannte Software: dnsmasq 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) · Betroffene Versionen laut NVD: < 2.83 · CVSS 3.1: 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 88,3 % (Perzentil 99,8 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) liegt im laut NVD betroffenen Bereich (< 2.83).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:53/udp (dns); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** dnsmasq ≥ 2.83 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf dnsmasq ≥ 2.83 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 53 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://thekelleys.org.uk/dnsmasq/CHANGELOG · https://nvd.nist.gov/vuln/detail/CVE-2020-25681 · https://www.cve.org/CVERecord?id=CVE-2020-25681 · https://bugzilla.redhat.com/show_bug.cgi?id=1881875 · https://lists.debian.org/debian-lts-announce/2021/03/msg00027.html · https://security.gentoo.org/glsa/202101-17
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.83). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2020-25682 in dnsmasq 2.78
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** dns / 53/udp
- **Softwareversion:** dnsmasq 2.78
- **CVE-ID:** CVE-2020-25682 · **CVSS:** 8.1 (3.1) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 75,1 % (Perzentil 99,5 %) · **CISA KEV:** nein
- **Technische Beschreibung:** A flaw was found in dnsmasq before 2.83. A buffer overflow vulnerability was discovered in the way dnsmasq extract names from DNS packets before validating them with DNSSEC data. An attacker on the network, who can create valid DNS replies, could use this flaw to cause an overflow with arbitrary data in a heap-allocated memory, possibly executing code on the machine. The flaw is in the rfc1035.c:extract_name() function, which writes data to the memory pointed by name assuming MAXDNAME*2 bytes are available in the buffer. However, in some code execution paths, it is possible extract_name() gets passed an offset from the base buffer, thus reducing, in practice, the number of available bytes th …
- **Betroffene Versionsbereiche (NVD):** < 2.83
- **Festgestellte Nachweise:** Erkannte Software: dnsmasq 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) · Betroffene Versionen laut NVD: < 2.83 · CVSS 3.1: 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 75,1 % (Perzentil 99,5 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) liegt im laut NVD betroffenen Bereich (< 2.83).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:53/udp (dns); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** dnsmasq ≥ 2.83 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf dnsmasq ≥ 2.83 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 53 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://thekelleys.org.uk/dnsmasq/CHANGELOG · https://nvd.nist.gov/vuln/detail/CVE-2020-25682 · https://www.cve.org/CVERecord?id=CVE-2020-25682 · https://bugzilla.redhat.com/show_bug.cgi?id=1882014 · https://lists.debian.org/debian-lts-announce/2021/03/msg00027.html · https://security.gentoo.org/glsa/202101-17
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.83). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2023-50387 in dnsmasq 2.78
- **Betroffenes Gerät:** router-1.example.internal · Typ Router / Gateway (geschätzt)
- **Hersteller und Modell:** AVM GmbH / AVM FRITZ!Box 7490
- **Betriebssystem:** Linux (geschätzt: SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.1 · MAC 3c:a6:2f:00:00:01
- **Betroffener Dienst / Port:** dns / 53/udp
- **Softwareversion:** dnsmasq 2.78
- **CVE-ID:** CVE-2023-50387 · **CVSS:** 7.5 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** nein
- **Technische Beschreibung:** Certain DNSSEC aspects of the DNS protocol (in RFC 4033, 4034, 4035, 6840, and related RFCs) allow remote attackers to cause a denial of service (CPU consumption) via one or more DNSSEC responses, aka the "KeyTrap" issue. One of the concerns is that, when there is a zone with many DNSKEY and RRSIG records, the protocol specification implies that an algorithm must evaluate all combinations of DNSKEY and RRSIG records.
- **Betroffene Versionsbereiche (NVD):** < 2.90
- **Festgestellte Nachweise:** Erkannte Software: dnsmasq 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) · Betroffene Versionen laut NVD: < 2.90 · CVSS 3.1: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H · EPSS: 100,0 % (Perzentil 100,0 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 2.78 (Protokoll-Probe: version.bind: dnsmasq-2.78) liegt im laut NVD betroffenen Bereich (< 2.90).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.1:53/udp (dns); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: keine; Integrität: keine; Verfügbarkeit: hoch
- **Empfohlene Updates:** dnsmasq ≥ 2.90 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf dnsmasq ≥ 2.90 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 53 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://thekelleys.org.uk/dnsmasq/CHANGELOG · https://nvd.nist.gov/vuln/detail/CVE-2023-50387 · https://www.cve.org/CVERecord?id=CVE-2023-50387 · https://gitlab.nic.cz/knot/knot-resolver/-/releases/v5.7.1 · https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-50387 · https://www.theregister.com/2024/02/13/dnssec_vulnerability_internet/
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.90). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

### nas-1 (192.0.2.20)
#### P2 · Hoch · SMBv1 aktiviert
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** smb / 445/tcp
- **Softwareversion:** Microsoft SMB SMB 3.1.1
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Festgestellte Nachweise:** Dialekte: SMB 1 (NT LM 0.12), SMB 3.1.1
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Der Server akzeptierte den SMB1-Dialekt "NT LM 0.12" (nur Aushandlung, keine Anmeldung).
- **Mögliche Folgen:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Windows (PowerShell als Admin): `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force` → Windows-Feature entfernen: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` → Samba (smb.conf): `server min protocol = SMB2_10` (besser `SMB3`) → NAS-Geräte: in den Dateidienst-Einstellungen "Minimale SMB-Version" auf SMB2/SMB3 setzen. → Alte Geräte (Scanner, Multifunktionsdrucker), die nur SMB1 können, identifizieren und aktualisieren/ersetzen.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 15–30 Minuten; Ausfallzeit: Neustart kann erforderlich sein
- **Erfolgskontrolle:** Remediation Scan: SMB1-Aushandlung wird abgelehnt. Windows: `Get-SmbServerConfiguration | Select EnableSMB1Protocol` = False.

#### P2 · Hoch · Veraltete Linux-Distribution: Debian 9 (stretch)
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Der reguläre Sicherheitssupport endete am 2022-06-30.
- **Festgestellte Nachweise:** Hinweis aus Banner: Debian 9
- **Vertrauensniveau:** Wahrscheinlich betroffen – Distribution aus Paketversion im Dienst-Banner abgeleitet (z. B. OpenSSH-Paketrevision).
- **Mögliche Folgen:** Der reguläre Sicherheitssupport endete am 2022-06-30.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://endoflife.date/
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 1–3 Stunden; Ausfallzeit: Neustart erforderlich
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · Schwache SSH-Algorithmen angeboten
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** ssh / 22/tcp
- **Softwareversion:** OpenSSH 7.4p1 (Paketquelle: Debian 9)
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Der Server bietet veraltete Schlüsselaustausch-, Verschlüsselungs- oder MAC-Verfahren an.
- **Festgestellte Nachweise:** Cipher: aes128-cbc · KEX: diffie-hellman-group1-sha1
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Algorithmenlisten aus SSH_MSG_KEXINIT ausgewertet.
- **Mögliche Folgen:** Der Server bietet veraltete Schlüsselaustausch-, Verschlüsselungs- oder MAC-Verfahren an.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** `KexAlgorithms user@example.invalid,curve25519-sha256,user@example.invalid`; `Ciphers user@example.invalid,user@example.invalid,aes256-ctr,aes128-ctr`; `MACs user@example.invalid,user@example.invalid`; `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256`
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://man.openbsd.org/sshd_config
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten; Ausfallzeit: Neustart des SSH-Dienstes (bestehende Sitzungen bleiben meist erhalten)
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · SMB-Signierung nicht erzwungen
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** smb / 445/tcp
- **Softwareversion:** Microsoft SMB SMB 3.1.1
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – SMB2-Negotiate: SecurityMode "signing enabled"=true, "required"=false.
- **Mögliche Folgen:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Windows: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force` (bzw. GPO "Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)"). → Samba: `server signing = mandatory` in smb.conf. → Auf ältere Clients achten, die keine Signierung unterstützen.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/troubleshoot/windows-server/networking/overview-server-message-block-signing
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan: Negotiate meldet "signing required".

#### nginx 1.16.1 auf Port 5000 – 32 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2023-44487 | 7.5 | 100,0 % | JA (2023-10-10) | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2026-97205 | 9.8 | 0,6 % | nein | Wahrscheinlich betroffen | 1.30.6 | P1 |
| CVE-2026-123007 | 8.1 | 46,1 % | nein | Wahrscheinlich betroffen | 1.30.7 | P1 |
| CVE-2026-42945 | 8.1 | 69,4 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P1 |
| CVE-2021-23017 | 7.7 | 53,5 % | nein | Wahrscheinlich betroffen | 1.20.1 | P1 |
| CVE-2026-27654 | 8.2 | 27,6 % | nein | Wahrscheinlich betroffen | 1.28.3 | P2 |
| CVE-2026-60005 | 8.2 | 0,7 % | nein | Wahrscheinlich betroffen | 1.30.4 | P2 |
| CVE-2026-113425 | 8.1 | 14,9 % | nein | Wahrscheinlich betroffen | 1.30.7 | P2 |
| CVE-2026-123634 | 8.1 | 18,3 % | nein | Wahrscheinlich betroffen | 1.30.7 | P2 |
| CVE-2026-15176 | 8.1 | 1,0 % | nein | Wahrscheinlich betroffen | 1.30.6 | P2 |
| CVE-2026-42055 | 8.1 | 5,4 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2026-42533 | 8.1 | 6,5 % | nein | Wahrscheinlich betroffen | 1.30.4 | P2 |
| CVE-2026-9256 | 8.1 | 8,3 % | nein | Wahrscheinlich betroffen | 1.30.2 | P2 |
| CVE-2022-41741 | 7.8 | 0,8 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2026-27784 | 7.8 | 1,2 % | nein | Wahrscheinlich betroffen | 1.28.3 | P2 |
| CVE-2026-32647 | 7.8 | 0,9 % | nein | Wahrscheinlich betroffen | 1.28.3 | P2 |
| CVE-2026-118899 | 7.5 | 3,8 % | nein | Wahrscheinlich betroffen | 1.30.7 | P2 |
| CVE-2026-27651 | 7.5 | 1,0 % | nein | Wahrscheinlich betroffen | 1.28.3 | P2 |
| CVE-2021-3618 | 7.4 | 2,0 % | nein | Wahrscheinlich betroffen | 1.21.0 | P2 |
| CVE-2026-42946 | 7.4 | 0,9 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2022-41742 | 7.1 | 1,2 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P2 |
| CVE-2026-56434 | 6.5 | 0,5 % | nein | Wahrscheinlich betroffen | 1.30.4 | P3 |
| CVE-2026-1642 | 5.9 | 0,4 % | nein | Wahrscheinlich betroffen | 1.28.2 | P3 |
| CVE-2019-20372 | 5.3 | 15,0 % | nein | Wahrscheinlich betroffen | 1.17.7 | P3 |
| CVE-2026-123640 | 5.3 | 0,7 % | nein | Wahrscheinlich betroffen | 1.30.7 | P3 |
| CVE-2026-125283 | 5.3 | 1,6 % | nein | Wahrscheinlich betroffen | 1.30.7 | P3 |
| CVE-2026-42934 | 4.8 | 0,7 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-48142 | 4.8 | 0,7 % | nein | Wahrscheinlich betroffen | _nicht ermittelt_ | P3 |
| CVE-2024-7347 | 4.7 | 0,3 % | nein | Wahrscheinlich betroffen | 1.26.2 | P3 |
| CVE-2025-23419 | 4.3 | 2,8 % | nein | Wahrscheinlich betroffen | 1.26.3 | P3 |
| CVE-2025-53859 | 3.7 | 0,5 % | nein | Wahrscheinlich betroffen | 1.29.1 | P4 |
| CVE-2026-28753 | 3.7 | 0,3 % | nein | Wahrscheinlich betroffen | 1.28.3 | P4 |

#### P1 · Hoch · CVE-2023-44487 in nginx 1.16.1
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** http / 5000/tcp
- **Softwareversion:** nginx 1.16.1
- **CVE-ID:** CVE-2023-44487 · **CVSS:** 7.5 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H · **EPSS:** 100,0 % (Perzentil 100,0 %) · **CISA KEV:** ja, seit 2023-10-10
- **Technische Beschreibung:** The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.
- **Betroffene Versionsbereiche (NVD):** ≥ 1.9.5 und ≤ 1.25.2
- **Festgestellte Nachweise:** Erkannte Software: nginx 1.16.1 (Protokoll-Probe: nginx/1.16.1) · Betroffene Versionen laut NVD: ≥ 1.9.5 und ≤ 1.25.2 · CVSS 3.1: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2023-10-10 · Exploit-DB: EDB-52426
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.16.1 (Protokoll-Probe: nginx/1.16.1) liegt im laut NVD betroffenen Bereich (≥ 1.9.5 und ≤ 1.25.2).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (https://github.com/micrictor/http2-rst-stream, https://security.netapp.com/advisory/ntap-20240621-0006/, https://www.exploit-db.com/exploits/52426); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.20:5000/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: keine; Integrität: keine; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2023-44487 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 5000 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://nginx.org/en/security_advisories.html · https://nvd.nist.gov/vuln/detail/CVE-2023-44487 · https://www.cve.org/CVERecord?id=CVE-2023-44487 · https://github.com/micrictor/http2-rst-stream · https://security.netapp.com/advisory/ntap-20240621-0006/ · https://cgit.freebsd.org/ports/commit/?id=c64c329c2c1752f46b73e3e6ce9f4329be6629f9
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 1.9.5 und ≤ 1.25.2). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Kritisch · CVE-2026-97205 in nginx 1.16.1
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** http / 5000/tcp
- **Softwareversion:** nginx 1.16.1
- **CVE-ID:** CVE-2026-97205 · **CVSS:** 9.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 0,6 % (Perzentil 49,2 %) · **CISA KEV:** nein
- **Technische Beschreibung:** NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_core_module module. When asynchronous file I/O (AIO) is enabled in certain configurations, processing a Server Side Includes (SSI) page containing “include virtual” commands may trigger a Use-After-Free (UAF) in the NGINX worker process. This may cause memory corruption or a worker process crash. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Impact: This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system, corrupt its memory, or possibly trigger code execution. There is no control …
- **Betroffene Versionsbereiche (NVD):** ≥ 0.8.11 und < 1.30.6; ≥ 1.31.0 und < 1.31.7
- **Festgestellte Nachweise:** Erkannte Software: nginx 1.16.1 (Protokoll-Probe: nginx/1.16.1) · Betroffene Versionen laut NVD: ≥ 0.8.11 und < 1.30.6; ≥ 1.31.0 und < 1.31.7 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 49,2 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.16.1 (Protokoll-Probe: nginx/1.16.1) liegt im laut NVD betroffenen Bereich (≥ 0.8.11 und < 1.30.6).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.20:5000/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** nginx ≥ 1.30.6 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf nginx ≥ 1.30.6 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 5000 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://nginx.org/en/security_advisories.html · https://nvd.nist.gov/vuln/detail/CVE-2026-97205 · https://www.cve.org/CVERecord?id=CVE-2026-97205 · https://my.f5.com/manage/s/article/K000162608
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 0.8.11 und < 1.30.6). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2026-123007 in nginx 1.16.1
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** http / 5000/tcp
- **Softwareversion:** nginx 1.16.1
- **CVE-ID:** CVE-2026-123007 · **CVSS:** 8.1 (3.1) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 46,1 % (Perzentil 98,8 %) · **CISA KEV:** nein
- **Technische Beschreibung:** This issue affects NGINX Plus or NGINX Open Source configurations that use HTTP/2. When NGINX processes undisclosed traffic, the flow control window can exceed the allowed threshold, potentially resulting in a heap buffer overflow typically followed by an NGINX worker segmentation fault. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Impact: An attacker could leverage this vulnerability to crash the NGINX worker process, corrupt its memory, or potentially execute code remotely. There is no control plane exposure; this is a data plane issue only.    Note: Software versions which have reached En …
- **Betroffene Versionsbereiche (NVD):** ≥ 1.9.5 und < 1.30.7; ≥ 1.31.0 und < 1.31.9
- **Festgestellte Nachweise:** Erkannte Software: nginx 1.16.1 (Protokoll-Probe: nginx/1.16.1) · Betroffene Versionen laut NVD: ≥ 1.9.5 und < 1.30.7; ≥ 1.31.0 und < 1.31.9 · CVSS 3.1: 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 46,1 % (Perzentil 98,8 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.16.1 (Protokoll-Probe: nginx/1.16.1) liegt im laut NVD betroffenen Bereich (≥ 1.9.5 und < 1.30.7).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/, https://xint.io/blog/nginx2root-remote-code-execution); aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.20:5000/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** nginx ≥ 1.30.7 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf nginx ≥ 1.30.7 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 5000 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://nginx.org/en/security_advisories.html · https://nvd.nist.gov/vuln/detail/CVE-2026-123007 · https://www.cve.org/CVERecord?id=CVE-2026-123007 · https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/ · https://xint.io/blog/nginx2root-remote-code-execution · https://github.com/chainguard-forks/ingress-nginx/pull/69
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 1.9.5 und < 1.30.7). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2026-42945 in nginx 1.16.1
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** http / 5000/tcp
- **Softwareversion:** nginx 1.16.1
- **CVE-ID:** CVE-2026-42945 · **CVSS:** 8.1 (3.1) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 69,4 % (Perzentil 99,4 %) · **CISA KEV:** nein
- **Technische Beschreibung:** NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_rewrite_module module. This vulnerability exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed Perl-Compatible Regular Expression (PCRE) capture (for example, $1, $2) with a replacement string that includes a question mark (?). An unauthenticated attacker along with conditions beyond its control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypa …
- **Betroffene Versionsbereiche (NVD):** ≥ 0.6.27 und ≤ 1.30.0
- **Festgestellte Nachweise:** Erkannte Software: nginx 1.16.1 (Protokoll-Probe: nginx/1.16.1) · Betroffene Versionen laut NVD: ≥ 0.6.27 und ≤ 1.30.0 · CVSS 3.1: 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 69,4 % (Perzentil 99,4 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 1.16.1 (Protokoll-Probe: nginx/1.16.1) liegt im laut NVD betroffenen Bereich (≥ 0.6.27 und ≤ 1.30.0).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (https://github.com/DepthFirstDisclosures/Nginx-Rift); aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.20:5000/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Herstellerhinweise zu CVE-2026-42945 prüfen und verfügbares Update einspielen. → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 5000 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://nginx.org/en/security_advisories.html · https://nvd.nist.gov/vuln/detail/CVE-2026-42945 · https://www.cve.org/CVERecord?id=CVE-2026-42945 · https://github.com/DepthFirstDisclosures/Nginx-Rift · https://my.f5.com/manage/s/article/K000161019 · https://depthfirst.com/nginx-rift
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 0.6.27 und ≤ 1.30.0). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

#### OpenSSH 7.4p1 auf Port 22 – 46 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2026-123158 | 8.1 | 89,6 % | JA (2026-11-09) | Potenziell betroffen | 10.6 | P2 |
| CVE-2023-38408 | 9.8 | 79,7 % | nein | Potenziell betroffen | 9.3 | P2 |
| CVE-2026-60002 | 9.4 | 0,4 % | nein | Potenziell betroffen | 10.4 | P2 |
| CVE-2008-3844 | 9.3 | 2,7 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-35385 | 8.1 | 0,6 % | nein | Potenziell betroffen | 10.3 | P3 |
| CVE-2026-35414 | 8.1 | 0,2 % | nein | Potenziell betroffen | 10.3 | P3 |
| CVE-2026-106583 | 7.8 | 0,2 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2026-106553 | 7.5 | 0,1 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2026-106555 | 7.5 | 0,1 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2026-59999 | 7.5 | 0,2 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2026-60000 | 7.5 | 0,6 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2020-15778 | 7.4 | 13,7 % | nein | Potenziell betroffen | 8.3 | P3 |
| CVE-2021-41617 | 7.0 | 1,5 % | nein | Potenziell betroffen | 8.8 | P3 |
| CVE-2023-51767 | 7.0 | 0,7 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2019-6109 | 6.8 | 3,8 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2019-6110 | 6.8 | 23,9 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2025-26465 | 6.8 | 5,2 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2023-51385 | 6.5 | 19,8 % | nein | Potenziell betroffen | 9.6 | P3 |
| CVE-2026-106552 | 6.5 | 0,4 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2026-106585 | 6.5 | 0,2 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2026-35387 | 6.5 | 0,3 % | nein | Potenziell betroffen | 10.3 | P3 |
| CVE-2026-59998 | 6.5 | 0,2 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2026-60001 | 6.5 | 0,3 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2023-48795 | 5.9 | – | nein | Durch sichere Prüfverfahren bestätigt | _nicht ermittelt_ | P3 |
| CVE-2019-6111 | 5.9 | 58,2 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2020-14145 | 5.9 | 2,9 % | nein | Potenziell betroffen | 8.4 | P3 |
| CVE-2023-48795 | 5.9 | 94,0 % | nein | Potenziell betroffen | 9.6 | P3 |
| CVE-2026-59995 | 5.4 | 0,3 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2026-59996 | 5.4 | 0,3 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2026-59997 | 5.4 | 0,2 % | nein | Potenziell betroffen | 10.4 | P3 |
| CVE-2016-20012 | 5.3 | 5,3 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2017-15906 | 5.3 | 3,4 % | nein | Potenziell betroffen | 7.6 | P3 |
| CVE-2018-15473 | 5.3 | 98,7 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2018-15919 | 5.3 | 3,5 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2018-20685 | 5.3 | 3,7 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-73282 | 4.8 | 0,2 % | nein | Potenziell betroffen | 10.5 | P3 |
| CVE-2007-2768 | 4.3 | 8,6 % | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |
| CVE-2026-106586 | 4.3 | 0,1 % | nein | Potenziell betroffen | 10.6 | P3 |
| CVE-2025-32728 | 3.8 | 0,2 % | nein | Potenziell betroffen | 10.0 | P4 |
| CVE-2021-36368 | 3.7 | 1,7 % | nein | Potenziell betroffen | 8.9 | P4 |
| CVE-2026-106582 | 3.7 | 0,2 % | nein | Potenziell betroffen | 10.6 | P4 |
| CVE-2026-73281 | 3.5 | 0,2 % | nein | Potenziell betroffen | 10.5 | P4 |
| CVE-2026-106584 | 3.3 | 0,1 % | nein | Potenziell betroffen | 10.6 | P4 |
| CVE-2026-106587 | 3.3 | 0,1 % | nein | Potenziell betroffen | 10.6 | P4 |
| CVE-2026-35388 | 2.5 | 0,2 % | nein | Potenziell betroffen | 10.3 | P4 |
| CVE-2026-73283 | 2.5 | 0,2 % | nein | Potenziell betroffen | 10.5 | P4 |

#### P2 · Hoch · CVE-2026-123158 in OpenSSH 7.4p1
- **Betroffenes Gerät:** nas-1 · Typ NAS / Speicher (geschätzt)
- **Hersteller und Modell:** Synology Incorporated / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix (Samba) (geschätzt: SMB NTLM-Version 6.1.0)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.20 · MAC 00:11:32:00:00:03
- **Betroffener Dienst / Port:** ssh / 22/tcp
- **Softwareversion:** OpenSSH 7.4p1 (Paketquelle: Debian 9)
- **CVE-ID:** CVE-2026-123158 · **CVSS:** 8.1 (3.1) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 89,6 % (Perzentil 99,8 %) · **CISA KEV:** ja, seit 2026-11-09
- **Technische Beschreibung:** sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.
- **Betroffene Versionsbereiche (NVD):** < 10.6; Version 10.6; Version 10.6 p1
- **Festgestellte Nachweise:** Erkannte Software: OpenSSH 7.4p1 (Protokoll-Probe: SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7) · Distributionshinweis: Debian 9 · Betroffene Versionen laut NVD: < 10.6; Version 10.6; Version 10.6 p1 · CVSS 3.1: 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 89,6 % (Perzentil 99,8 %) · CISA KEV seit 2026-11-09
- **Vertrauensniveau:** Potenziell betroffen – Version 7.4p1 liegt im betroffenen Bereich (< 10.6), die Schwachstelle gilt laut NVD jedoch nur in Kombination mit: o:alpinelinux:alpine_linux – nicht verifizierbar.
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ja (https://github.com/leonjza/sshhole-lab, https://github.com/predkambrij/sshhole-repro); aktiv ausgenutzt: ja (CISA KEV); Remote: Ja; Anmeldung erforderlich: Nein; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.20:22/tcp (ssh); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen; Konfiguration: nur in Kombination mit: o:alpinelinux:alpine_linux; Version ohne Distributions-Backport des Fixes
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** OpenSSH ≥ 10.6 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Zunächst den Paket-Patchstand prüfen (z. B. `apt changelog <paket>` bzw. `rpm -q --changelog <paket> | grep CVE-2026-123158`) – die Lücke ist evtl. bereits durch einen Distributions-Backport geschlossen. → Update auf OpenSSH ≥ 10.6 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 22 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://www.openssh.com/security.html · https://nvd.nist.gov/vuln/detail/CVE-2026-123158 · https://www.cve.org/CVERecord?id=CVE-2026-123158 · https://github.com/leonjza/sshhole-lab · https://github.com/predkambrij/sshhole-repro · https://github.com/openssh/openssh-portable/commit/4353fdc43ef646c43a8dda7025cc1a898caf1482
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 10.6). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

### raspberrypi (192.0.2.60)
#### P1 · Kritisch · Redis ohne Authentifizierung erreichbar
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** redis / 6379/tcp
- **Softwareversion:** Redis 6.0.9
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Jeder im Netz kann Daten lesen, verändern oder löschen. Über CONFIG SET/MODULE LOAD lassen sich bei Redis häufig Dateien schreiben und Code ausführen.
- **Festgestellte Nachweise:** INFO server: redis_version=6.0.9
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Der Befehl INFO wurde ohne Anmeldung beantwortet (rein lesende Abfrage).
- **Mögliche Folgen:** Jeder im Netz kann Daten lesen, verändern oder löschen. Über CONFIG SET/MODULE LOAD lassen sich bei Redis häufig Dateien schreiben und Code ausführen.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** `bind 127.0.0.1 -::1` (oder nur die benötigte interne IP); `protected-mode yes`; `requirepass <langes zufälliges Passwort>` bzw. ACL-Benutzer anlegen; `rename-command CONFIG ""` für nicht benötigte Admin-Befehle
- **Vorgeschlagene Schritte:** redis.conf anpassen (siehe Konfigurationsänderungen) und Redis neu starten. → Anwendungen mit dem neuen Passwort konfigurieren. → Firewall-Regel: Port 6379 nur für Anwendungsserver freigeben.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://redis.io/docs/latest/operate/oss_and_stack/management/security/
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 15–30 Minuten; Ausfallzeit: kurzer Neustart des Redis-Dienstes
- **Erfolgskontrolle:** `redis-cli -h 192.0.2.60 -p 6379 INFO` muss "-NOAUTH Authentication required" liefern.

#### P2 · Hoch · Redis 6.0 wird nicht mehr unterstützt (EOL seit 2023-08-31)
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** redis / 6379/tcp
- **Softwareversion:** Redis 6.0.9
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Für diesen Versionszweig erscheinen keine Sicherheitsupdates mehr. Neu entdeckte Schwachstellen bleiben dauerhaft offen.
- **Festgestellte Nachweise:** Erkannt: Redis 6.0.9 · End of Life: 2023-08-31
- **Vertrauensniveau:** Wahrscheinlich betroffen – Version 6.0.9 aus Banner/Header erkannt.
- **Mögliche Folgen:** Für diesen Versionszweig erscheinen keine Sicherheitsupdates mehr. Neu entdeckte Schwachstellen bleiben dauerhaft offen.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Backup der Anwendung/Daten erstellen. → Kompatibilität der Anwendungen mit dem neuen Versionszweig prüfen. → Update in Testumgebung, danach Produktivsystem aktualisieren.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://endoflife.date/
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 1–4 Stunden (inkl. Test); Ausfallzeit: geplante Wartung erforderlich
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · MQTT-Broker unverschlüsselt erreichbar (Port 1883)
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** mqtt / 1883/tcp
- **Softwareversion:** MQTT-Broker
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** MQTT steuert häufig Smart-Home-Geräte. Ohne TLS und Authentifizierung können Nachrichten mitgelesen und Geräte gesteuert werden.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Wahrscheinlich betroffen – Port 1883 offen. Ob anonyme Verbindungen erlaubt sind, wurde bewusst nicht getestet (kein Anmeldeversuch).
- **Mögliche Folgen:** MQTT steuert häufig Smart-Home-Geräte. Ohne TLS und Authentifizierung können Nachrichten mitgelesen und Geräte gesteuert werden.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Mosquitto: `allow_anonymous false`; `password_file /etc/mosquitto/passwd`; TLS-Listener: `listener 8883` mit `certfile`/`keyfile`
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://mosquitto.org/documentation/authentication-methods/
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** `mosquitto_sub -h 192.0.2.60 -t '#' -C 1` ohne Zugangsdaten muss mit "not authorised" scheitern.

#### Redis 6.0.9 auf Port 6379 – 33 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2025-49844 | 9.9 | 83,2 % | nein | Wahrscheinlich betroffen | 6.2.20 | P1 |
| CVE-2022-24834 | 8.8 | 41,4 % | nein | Wahrscheinlich betroffen | 6.0.20 | P1 |
| CVE-2021-32761 | 7.5 | 30,1 % | nein | Wahrscheinlich betroffen | 6.0.15 | P1 |
| CVE-2021-21309 | 8.8 | 5,0 % | nein | Wahrscheinlich betroffen | 6.0.11 | P2 |
| CVE-2021-29477 | 8.8 | 4,0 % | nein | Wahrscheinlich betroffen | 6.0.13 | P2 |
| CVE-2021-32625 | 8.8 | 4,1 % | nein | Wahrscheinlich betroffen | 6.0.14 | P2 |
| CVE-2021-32626 | 8.8 | 15,6 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2021-32762 | 8.8 | 2,6 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2024-31449 | 8.8 | 4,9 % | nein | Wahrscheinlich betroffen | 6.2.16 | P2 |
| CVE-2025-46817 | 8.8 | 3,9 % | nein | Wahrscheinlich betroffen | 6.2.20 | P2 |
| CVE-2026-25243 | 8.8 | 4,8 % | nein | Wahrscheinlich betroffen | 8.6.3 | P2 |
| CVE-2026-23631 | 8.1 | 3,1 % | nein | Wahrscheinlich betroffen | 8.6.3 | P2 |
| CVE-2022-24735 | 7.8 | 2,2 % | nein | Wahrscheinlich betroffen | 6.2.7 | P2 |
| CVE-2025-32023 | 7.8 | 6,5 % | nein | Wahrscheinlich betroffen | 6.2.19 | P2 |
| CVE-2021-32627 | 7.5 | 3,8 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2021-32628 | 7.5 | 13,0 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2021-32675 | 7.5 | 16,1 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2021-32687 | 7.5 | 4,1 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2021-41099 | 7.5 | 3,5 % | nein | Wahrscheinlich betroffen | 6.0.16 | P2 |
| CVE-2025-21605 | 7.5 | 0,9 % | nein | Wahrscheinlich betroffen | 6.2.18 | P2 |
| CVE-2025-48367 | 7.5 | 1,2 % | nein | Wahrscheinlich betroffen | 6.2.19 | P2 |
| CVE-2025-46818 | 7.3 | 0,9 % | nein | Wahrscheinlich betroffen | 6.2.20 | P2 |
| CVE-2025-46819 | 7.1 | 1,2 % | nein | Wahrscheinlich betroffen | 6.2.20 | P2 |
| CVE-2023-25155 | 6.5 | 0,9 % | nein | Wahrscheinlich betroffen | 6.0.18 | P3 |
| CVE-2023-28856 | 6.5 | 1,3 % | nein | Wahrscheinlich betroffen | 6.0.19 | P3 |
| CVE-2024-31228 | 6.5 | 1,0 % | nein | Wahrscheinlich betroffen | 6.2.16 | P3 |
| CVE-2021-31294 | 5.9 | 1,3 % | nein | Wahrscheinlich betroffen | 6.2.0 | P3 |
| CVE-2022-24736 | 5.5 | 1,5 % | nein | Wahrscheinlich betroffen | 6.2.7 | P3 |
| CVE-2022-35977 | 5.5 | 14,1 % | nein | Wahrscheinlich betroffen | 6.0.17 | P3 |
| CVE-2022-36021 | 5.5 | 59,8 % | nein | Wahrscheinlich betroffen | 6.0.18 | P3 |
| CVE-2021-32672 | 4.3 | 1,7 % | nein | Wahrscheinlich betroffen | 6.0.16 | P3 |
| CVE-2023-45145 | 3.6 | 0,4 % | nein | Wahrscheinlich betroffen | 6.2.14 | P4 |
| CVE-2022-3647 | 3.3 | 0,6 % | nein | Wahrscheinlich betroffen | 6.2.8 | P4 |

#### P1 · Kritisch · CVE-2025-49844 in Redis 6.0.9
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** redis / 6379/tcp
- **Softwareversion:** Redis 6.0.9
- **CVE-ID:** CVE-2025-49844 · **CVSS:** 9.9 (3.1) CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H · **EPSS:** 83,2 % (Perzentil 99,7 %) · **CISA KEV:** nein
- **Technische Beschreibung:** Redis is an open source, in-memory database that persists on disk. Versions 8.2.1 and below allow an authenticated user to use a specially crafted Lua script to manipulate the garbage collector, trigger a use-after-free and potentially lead to remote code execution. The problem exists in all versions of Redis with Lua scripting. This issue is fixed in version 8.2.2. To workaround this issue without patching the redis-server executable is to prevent users from executing Lua scripts. This can be done using ACL to restrict EVAL and EVALSHA commands.
- **Betroffene Versionsbereiche (NVD):** < 6.2.20; ≥ 7.0 und < 7.2.11; ≥ 7.4.0 und < 7.4.6; ≥ 8.0.0 und < 8.0.4; ≥ 8.2.0 und < 8.2.2
- **Festgestellte Nachweise:** Erkannte Software: Redis 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) · Betroffene Versionen laut NVD: < 6.2.20; ≥ 7.0 und < 7.2.11; ≥ 7.4.0 und < 7.4.6; ≥ 8.0.0 und < 8.0.4; ≥ 8.2.0 und < 8.2.2 · CVSS 3.1: 9.9 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H · EPSS: 83,2 % (Perzentil 99,7 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) liegt im laut NVD betroffenen Bereich (< 6.2.20).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Ja; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.60:6379/tcp (redis); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Gültiges Benutzerkonto mit geringen Rechten erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch; Auswirkungen über die verwundbare Komponente hinaus möglich (Scope changed)
- **Empfohlene Updates:** Redis ≥ 6.2.20 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Redis ≥ 6.2.20 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 6379 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://github.com/redis/redis/security/advisories · https://nvd.nist.gov/vuln/detail/CVE-2025-49844 · https://www.cve.org/CVERecord?id=CVE-2025-49844 · https://github.com/redis/redis/commit/d5728cb5795c966c5b5b1e0f0ac576a7e69af539 · https://github.com/redis/redis/security/advisories/GHSA-4789-qfc9-5f9q · http://www.openwall.com/lists/oss-security/2025/10/07/2
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 6.2.20). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2022-24834 in Redis 6.0.9
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** redis / 6379/tcp
- **Softwareversion:** Redis 6.0.9
- **CVE-ID:** CVE-2022-24834 · **CVSS:** 8.8 (3.1) CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 41,4 % (Perzentil 98,7 %) · **CISA KEV:** nein
- **Technische Beschreibung:** Redis is an in-memory database that persists on disk. A specially crafted Lua script executing in Redis can trigger a heap overflow in the cjson library, and result with heap corruption and potentially remote code execution. The problem exists in all versions of Redis with Lua scripting support, starting from 2.6, and affects only authenticated and authorized users. The problem is fixed in versions 7.0.12, 6.2.13, and 6.0.20.
- **Betroffene Versionsbereiche (NVD):** ≥ 2.6.0 und < 6.0.20; ≥ 6.2.0 und < 6.2.13; ≥ 7.0.0 und < 7.0.12
- **Festgestellte Nachweise:** Erkannte Software: Redis 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) · Betroffene Versionen laut NVD: ≥ 2.6.0 und < 6.0.20; ≥ 6.2.0 und < 6.2.13; ≥ 7.0.0 und < 7.0.12 · CVSS 3.1: 8.8 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H · EPSS: 41,4 % (Perzentil 98,7 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) liegt im laut NVD betroffenen Bereich (≥ 2.6.0 und < 6.0.20).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Ja; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.60:6379/tcp (redis); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Gültiges Benutzerkonto mit geringen Rechten erforderlich
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** Redis ≥ 6.0.20 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Redis ≥ 6.0.20 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 6379 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://github.com/redis/redis/security/advisories · https://nvd.nist.gov/vuln/detail/CVE-2022-24834 · https://www.cve.org/CVERecord?id=CVE-2022-24834 · https://github.com/redis/redis/security/advisories/GHSA-p8x2-9v9q-c838 · https://lists.fedoraproject.org/archives/list/user@example.invalid/message/MIF5MAGYARYUMRFK7PQI7HYXMK2HZE5T/ · https://lists.fedoraproject.org/archives/list/user@example.invalid/message/TDNNH2ONMVNBQ6LUIAOAGDNFPKXNST5K/
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.6.0 und < 6.0.20). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

#### P1 · Hoch · CVE-2021-32761 in Redis 6.0.9
- **Betroffenes Gerät:** raspberrypi · Typ Server (geschätzt)
- **Hersteller und Modell:** Raspberry Pi Foundation / _nicht ermittelt_
- **Betriebssystem:** Linux (Raspberry Pi OS) (geschätzt: OUI Raspberry Pi)
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.60 · MAC b8:27:eb:00:00:06
- **Betroffener Dienst / Port:** redis / 6379/tcp
- **Softwareversion:** Redis 6.0.9
- **CVE-ID:** CVE-2021-32761 · **CVSS:** 7.5 (3.1) CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H · **EPSS:** 30,1 % (Perzentil 98,2 %) · **CISA KEV:** nein
- **Technische Beschreibung:** Redis is an in-memory database that persists on disk. A vulnerability involving out-of-bounds read and integer overflow to buffer overflow exists starting with version 2.2 and prior to versions 5.0.13, 6.0.15, and 6.2.5. On 32-bit systems, Redis `*BIT*` command are vulnerable to integer overflow that can potentially be exploited to corrupt the heap, leak arbitrary heap contents or trigger remote code execution. The vulnerability involves changing the default `proto-max-bulk-len` configuration parameter to a very large value and constructing specially crafted commands bit commands. This problem only affects Redis on 32-bit platforms, or compiled as a 32-bit binary. Redis versions 5.0.`3m 6.0. …
- **Betroffene Versionsbereiche (NVD):** ≥ 2.2.0 und < 5.0.13; ≥ 6.0 und < 6.0.15; ≥ 6.2.0 und < 6.2.5
- **Festgestellte Nachweise:** Erkannte Software: Redis 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) · Betroffene Versionen laut NVD: ≥ 2.2.0 und < 5.0.13; ≥ 6.0 und < 6.0.15; ≥ 6.2.0 und < 6.2.5 · CVSS 3.1: 7.5 CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H · EPSS: 30,1 % (Perzentil 98,2 %)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Erkannte Version 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) liegt im laut NVD betroffenen Bereich (≥ 6.0 und < 6.0.15).
- **Exploit-Lage:** öffentlicher Exploit dokumentiert: nein/unbekannt; aktiv ausgenutzt: nicht bekannt; Remote: Ja; Anmeldung erforderlich: Ja; Benutzerinteraktion: Nein
- **Voraussetzungen:** Netzwerkzugriff auf 192.0.2.60:6379/tcp (redis); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Gültiges Benutzerkonto mit geringen Rechten erforderlich; Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen
- **Mögliche Folgen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Empfohlene Updates:** Redis ≥ 6.0.15 (laut NVD-Versionsbereich nicht mehr betroffen)
- **Empfohlene Konfigurationsänderungen:** Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen. → Update auf Redis ≥ 6.0.15 einspielen (Herstellerhinweise beachten). → Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 6379 per Firewall/VLAN auf notwendige Clients beschränken.; Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.; Nicht benötigte Dienste deaktivieren.
- **Offizielle Dokumentation / Referenzen:** https://github.com/redis/redis/security/advisories · https://nvd.nist.gov/vuln/detail/CVE-2021-32761 · https://www.cve.org/CVERecord?id=CVE-2021-32761 · https://github.com/redis/redis/security/advisories/GHSA-8wxq-j7rp-g8wj · https://lists.debian.org/debian-lts-announce/2021/07/msg00017.html · https://lists.debian.org/debian-lts-announce/2021/08/msg00026.html
- **Priorität der Behebung:** P1 – Sofort (innerhalb von 24–72 Stunden); geschätzter Aufwand: ca. 30–90 Minuten (Update inkl. Test); Ausfallzeit: Neustart des Dienstes/Geräts
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.2.0 und < 5.0.13). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).

_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._

### computer-1 (192.0.2.31)
#### P2 · Hoch · SMBv1 aktiviert
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** smb / 445/tcp
- **Softwareversion:** Microsoft SMB SMB 2.1
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Festgestellte Nachweise:** Dialekte: 
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Der Server akzeptierte den SMB1-Dialekt "NT LM 0.12" (nur Aushandlung, keine Anmeldung).
- **Mögliche Folgen:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Windows (PowerShell als Admin): `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force` → Windows-Feature entfernen: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` → Samba (smb.conf): `server min protocol = SMB2_10` (besser `SMB3`) → NAS-Geräte: in den Dateidienst-Einstellungen "Minimale SMB-Version" auf SMB2/SMB3 setzen. → Alte Geräte (Scanner, Multifunktionsdrucker), die nur SMB1 können, identifizieren und aktualisieren/ersetzen.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 15–30 Minuten; Ausfallzeit: Neustart kann erforderlich sein
- **Erfolgskontrolle:** Remediation Scan: SMB1-Aushandlung wird abgelehnt. Windows: `Get-SmbServerConfiguration | Select EnableSMB1Protocol` = False.

#### P2 · Hoch · RDP ohne erzwungene Network Level Authentication
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** rdp / 3389/tcp
- **Softwareversion:** Remote Desktop (RDP)
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Ohne NLA wird die Anmeldemaske vor jeder Authentifizierung angezeigt – das erhöht die Angriffsfläche (u. a. BlueKeep, Brute-Force, DoS).
- **Festgestellte Nachweise:** Ausgewähltes Protokoll: TLS (ohne NLA)
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Der Server akzeptierte eine Verbindung mit reiner TLS-Sicherheit ohne CredSSP.
- **Mögliche Folgen:** Ohne NLA wird die Anmeldemaske vor jeder Authentifizierung angezeigt – das erhöht die Angriffsfläche (u. a. BlueKeep, Brute-Force, DoS).
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Systemeigenschaften → Remote → "Verbindungen nur von Computern zulassen, auf denen Remotedesktop mit Authentifizierung auf Netzwerkebene ausgeführt wird" aktivieren. → Per GPO: Computerkonfiguration → Administrative Vorlagen → Windows-Komponenten → Remotedesktopdienste → Sicherheit → "Benutzerauthentifizierung mit NLA erforderlich".
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan: Server antwortet bei reiner TLS-Anfrage mit HYBRID_REQUIRED_BY_SERVER.

#### P2 · Hoch · RDP erlaubt "Standard RDP Security" (ohne TLS)
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** rdp / 3389/tcp
- **Softwareversion:** Remote Desktop (RDP)
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Die alte RDP-Verschlüsselung ist anfällig für Man-in-the-Middle-Angriffe.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Server akzeptierte PROTOCOL_RDP.
- **Mögliche Folgen:** Die alte RDP-Verschlüsselung ist anfällig für Man-in-the-Middle-Angriffe.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** _nicht ermittelt_
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P2 · Hoch · Nicht mehr unterstütztes Windows: Windows 7 / Server 2008 R2
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Für Windows 7 / Server 2008 R2 gibt es seit 2020-01-14 keine regulären Sicherheitsupdates mehr.
- **Festgestellte Nachweise:** SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Windows-Version/Build aus der NTLM-Challenge (SMB) ermittelt. Erweiterte, kostenpflichtige Updates (ESU) sind nicht erkennbar.
- **Mögliche Folgen:** Für Windows 7 / Server 2008 R2 gibt es seit 2020-01-14 keine regulären Sicherheitsupdates mehr.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Datensicherung erstellen. → Hardware-Kompatibilität für Windows 11 prüfen (TPM 2.0, Secure Boot). → Inplace-Upgrade oder Neuinstallation durchführen. → Falls nicht möglich: Gerät vom Internet trennen bzw. in isoliertes Netz verschieben.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/lifecycle/
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 2–4 Stunden pro System
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · SMB-Signierung nicht erzwungen
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** smb / 445/tcp
- **Softwareversion:** Microsoft SMB SMB 2.1
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – SMB2-Negotiate: SecurityMode "signing enabled"=null, "required"=false.
- **Mögliche Folgen:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Windows: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force` (bzw. GPO "Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)"). → Samba: `server signing = mandatory` in smb.conf. → Auf ältere Clients achten, die keine Signierung unterstützen.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/troubleshoot/windows-server/networking/overview-server-message-block-signing
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** Remediation Scan: Negotiate meldet "signing required".

#### Remote Desktop (RDP)  auf Port 3389 – 1 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2019-0708 | 9.8 | – | nein | Potenziell betroffen | _nicht ermittelt_ | P2 |

#### P2 · Kritisch · BlueKeep (CVE-2019-0708) nicht ausgeschlossen
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** rdp / 3389/tcp
- **Softwareversion:** Remote Desktop (RDP)
- **CVE-ID:** CVE-2019-0708 · **CVSS:** 9.8 (?) CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Wurmfähige Codeausführung ohne Anmeldung über RDP in Windows XP bis Windows 7/Server 2008 R2.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Potenziell betroffen – Älteres Windows (Windows 7 / Server 2008 R2) mit RDP ohne NLA; Patchstand ohne Ausnutzung nicht prüfbar.
- **Mögliche Folgen:** Wurmfähige Codeausführung ohne Anmeldung über RDP in Windows XP bis Windows 7/Server 2008 R2.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### Microsoft SMB SMB 2.1 auf Port 445 – 1 CVE(s)
| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |
|---|---|---|---|---|---|---|
| CVE-2017-0144 | 8.1 | – | nein | Potenziell betroffen | _nicht ermittelt_ | P3 |

#### P3 · Hoch · EternalBlue / MS17-010 nicht ausgeschlossen
- **Betroffenes Gerät:** computer-1 · Typ Computer (geschätzt)
- **Hersteller und Modell:** Wistron InfoComm / _nicht ermittelt_
- **Betriebssystem:** Windows 7 / Server 2008 R2 (geschätzt: SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.31 · MAC f0:de:f1:00:00:04
- **Betroffener Dienst / Port:** smb / 445/tcp
- **Softwareversion:** Microsoft SMB SMB 2.1
- **CVE-ID:** CVE-2017-0144 · **CVSS:** 8.1 (?) CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Die über EternalBlue ausgenutzte SMBv1-Schwachstelle erlaubt Codeausführung ohne Anmeldung (WannaCry). Betroffen sind ungepatchte Windows-Systeme mit SMBv1.
- **Festgestellte Nachweise:** _nicht ermittelt_
- **Vertrauensniveau:** Potenziell betroffen – SMBv1 aktiv auf Windows 7 / Server 2008 R2 (NT 6.1 Build 7601). Ob das Update MS17-010 installiert ist, wurde bewusst nicht geprüft (die bekannte "sichere" Prüfung erfordert eine anonyme Sitzung).
- **Mögliche Folgen:** Die über EternalBlue ausgenutzte SMBv1-Schwachstelle erlaubt Codeausführung ohne Anmeldung (WannaCry). Betroffen sind ungepatchte Windows-Systeme mit SMBv1.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://learn.microsoft.com/de-de/security-updates/securitybulletins/2017/ms17-010
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

### camera-1 (192.0.2.50)
#### P2 · Hoch · Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung)
- **Betroffenes Gerät:** camera-1 · Typ Kamera / NVR (geschätzt)
- **Hersteller und Modell:** Hangzhou Hikvision Digital Technology / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix/Android/iOS/macOS (geschätzt: TTL 64 (Startwert 64))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.50 · MAC c0:56:e3:00:00:05
- **Betroffener Dienst / Port:** telnet / 23/tcp
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Telnet überträgt Benutzernamen, Passwörter und alle Befehle im Klartext. Jedes Gerät im selben Netzsegment kann mitlesen. Telnet ist zudem der häufigste Einfallsweg von IoT-Botnetzen (z. B. Mirai), die Standardpasswörter durchprobieren.
- **Festgestellte Nachweise:** Banner: BusyBox v1.19.4 built-in shell · login: · TCP-Port 23 auf 192.0.2.50 offen
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Telnet-Aushandlung/Login-Aufforderung empfangen.
- **Mögliche Folgen:** Telnet überträgt Benutzernamen, Passwörter und alle Befehle im Klartext. Jedes Gerät im selben Netzsegment kann mitlesen. Telnet ist zudem der häufigste Einfallsweg von IoT-Botnetzen (z. B. Mirai), die Standardpasswörter durchprobieren.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Weboberfläche bzw. Verwaltung des Geräts öffnen und den Telnet-Dienst deaktivieren (oft unter System/Verwaltung/Dienste). → Falls die Option fehlt: Firmware-Update des Herstellers einspielen (neuere Firmware deaktiviert Telnet meist standardmäßig). → Alle Zugangsdaten des Geräts ändern, da sie bereits im Klartext übertragen worden sein könnten. → Falls Fernwartung benötigt wird: SSH (Port 22) mit Public-Key-Authentifizierung aktivieren.
- **Alternative Schutzmaßnahmen:** Wenn Telnet nicht abschaltbar ist: Gerät in ein separates VLAN/Gastnetz verschieben und Port 23 per Firewall nur für eine Admin-Station freigeben.
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html
- **Priorität der Behebung:** P2 – Dringend (innerhalb von 1–2 Wochen); geschätzter Aufwand: ca. 10–20 Minuten
- **Erfolgskontrolle:** Remediation Scan ausführen – TCP-Port 23 muss als geschlossen/gefiltert erscheinen. · Gegenprobe von einem PC: `nc -vz 192.0.2.50 23` → "Connection refused".

#### P3 · Mittel · Verwaltungsoberfläche über unverschlüsseltes HTTP (Hikvision)
- **Betroffenes Gerät:** camera-1 · Typ Kamera / NVR (geschätzt)
- **Hersteller und Modell:** Hangzhou Hikvision Digital Technology / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix/Android/iOS/macOS (geschätzt: TTL 64 (Startwert 64))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.50 · MAC c0:56:e3:00:00:05
- **Betroffener Dienst / Port:** http / 80/tcp
- **Softwareversion:** Hikvision Web Server
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Festgestellte Nachweise:** Seitentitel: Hikvision · HTTP-Status: 200
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Anmeldeformular bzw. Admin-Oberfläche per HTTP ohne Umleitung auf HTTPS erreichbar.
- **Mögliche Folgen:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** In der Geräteverwaltung die Option "HTTPS/Sichere Verbindung" aktivieren und "HTTP-Zugriff" deaktivieren oder umleiten. → Verwaltung nur aus einem Admin-Netz bzw. über VPN erlauben. → Passwort der Weboberfläche ändern, falls es bislang über HTTP genutzt wurde.
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** _nicht ermittelt_
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 10–20 Minuten
- **Erfolgskontrolle:** Remediation Scan: Port 80 liefert eine Umleitung auf https:// oder ist geschlossen.

### Netzwerkweite Befunde (WLAN/Segmentierung)
#### P3 · Mittel · WLAN "WLAN-1" erlaubt zusätzlich TKIP (Mischmodus)
- **Betroffenes Gerät:** Netzwerk/WLAN · Typ _nicht ermittelt_
- **Hersteller und Modell:** _nicht ermittelt_ / _nicht ermittelt_
- **Betriebssystem:** _nicht ermittelt_
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** _nicht ermittelt_
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Der Router erlaubt neben AES auch TKIP. Das schwächt die Sicherheit und die Geschwindigkeit.
- **Festgestellte Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:00:00:0a
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Aus den WLAN-Verbindungs- und Scandaten des Smartphones ermittelt.
- **Mögliche Folgen:** Der Router erlaubt neben AES auch TKIP. Das schwächt die Sicherheit und die Geschwindigkeit.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html · https://www.wi-fi.org/discover-wi-fi/security
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · WPS ist am Access Point aktiv
- **Betroffenes Gerät:** Netzwerk/WLAN · Typ _nicht ermittelt_
- **Hersteller und Modell:** _nicht ermittelt_ / _nicht ermittelt_
- **Betriebssystem:** _nicht ermittelt_
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** _nicht ermittelt_
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Die WPS-PIN-Methode ist bei vielen Geräten per Brute-Force (z. B. Pixie-Dust) angreifbar. Auch Push-Button-WPS erlaubt kurzzeitig ungeschützten Beitritt.
- **Festgestellte Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:00:00:0a
- **Vertrauensniveau:** Wahrscheinlich betroffen – Access Point kündigt WPS im Beacon an (WLAN-Scan).
- **Mögliche Folgen:** Die WPS-PIN-Methode ist bei vielen Geräten per Brute-Force (z. B. Pixie-Dust) angreifbar. Auch Push-Button-WPS erlaubt kurzzeitig ungeschützten Beitritt.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html · https://www.wi-fi.org/discover-wi-fi/security
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 5 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

#### P3 · Mittel · Hinweis auf fehlende Netzwerksegmentierung (192.0.2.0/24)
- **Betroffenes Gerät:** Netzwerk/WLAN · Typ _nicht ermittelt_
- **Hersteller und Modell:** _nicht ermittelt_ / _nicht ermittelt_
- **Betriebssystem:** _nicht ermittelt_
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** _nicht ermittelt_
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** IoT-/Unterhaltungsgeräte (2) befinden sich im selben Netzsegment wie Computer/NAS/Server (3). Ein kompromittiertes IoT-Gerät könnte direkt auf sensible Systeme zugreifen.
- **Festgestellte Nachweise:** IoT-ähnliche Geräte: camera-1 (192.0.2.50), media-1 (192.0.2.70) · Sensible Geräte: nas-1 (192.0.2.20), computer-1 (192.0.2.31), raspberrypi (192.0.2.60)
- **Vertrauensniveau:** Wahrscheinlich betroffen – Abgeleitet aus der (geschätzten) Gerätetyp-Verteilung im selben Subnetz. Ob VLANs/Client-Isolation existieren, ist von diesem Standpunkt nicht vollständig prüfbar.
- **Mögliche Folgen:** IoT-/Unterhaltungsgeräte (2) befinden sich im selben Netzsegment wie Computer/NAS/Server (3). Ein kompromittiertes IoT-Gerät könnte direkt auf sensible Systeme zugreifen.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** Einfachste Variante: IoT-Geräte ins Gast-WLAN des Routers verschieben (Geräte untereinander isoliert, kein Zugriff aufs Heimnetz). → Professionell: eigenes VLAN für IoT mit Firewall-Regeln (IoT → Internet erlaubt, IoT → LAN verboten, LAN → IoT nur für benötigte Dienste). → Für Smart-Home-Zentralen, die IoT und LAN verbinden müssen, gezielte Ausnahmen definieren (z. B. mDNS-Reflektor).
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/IT-Grundschutz/it-grundschutz_node.html
- **Priorität der Behebung:** P3 – Geplant (innerhalb von 30 Tagen); geschätzter Aufwand: ca. 1–4 Stunden (abhängig von Router/Switch)
- **Erfolgskontrolle:** Remediation Scan aus dem Heimnetz: IoT-Geräte dürfen nicht mehr direkt erreichbar sein.

#### P4 · Niedrig · WLAN "WLAN-1" ohne Protected Management Frames
- **Betroffenes Gerät:** Netzwerk/WLAN · Typ _nicht ermittelt_
- **Hersteller und Modell:** _nicht ermittelt_ / _nicht ermittelt_
- **Betriebssystem:** _nicht ermittelt_
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** _nicht ermittelt_
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Ohne PMF (802.11w) können Angreifer Geräte gezielt vom WLAN trennen (Deauthentication).
- **Festgestellte Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:00:00:0a
- **Vertrauensniveau:** Wahrscheinlich betroffen – Aus den WLAN-Verbindungs- und Scandaten des Smartphones ermittelt.
- **Mögliche Folgen:** Ohne PMF (802.11w) können Angreifer Geräte gezielt vom WLAN trennen (Deauthentication).
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html · https://www.wi-fi.org/discover-wi-fi/security
- **Priorität der Behebung:** P4 – Bei Gelegenheit (bei der nächsten Wartung); geschätzter Aufwand: ca. 15–30 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen

### Tuya Smart Inc.-Gerät (192.0.2.90)
#### P4 · Info · Neues Gerät im Netzwerk: Tuya Smart Inc.-Gerät
- **Betroffenes Gerät:** Tuya Smart Inc.-Gerät · Typ IoT-Gerät (geschätzt)
- **Hersteller und Modell:** Tuya Smart Inc. / _nicht ermittelt_
- **Betriebssystem:** Linux/Unix/Android/iOS/macOS (geschätzt: TTL 64 (Startwert 64))
- **Firmwareversion:** _nicht ermittelt_
- **IP-Adresse:** 192.0.2.90 · MAC 10:d5:61:00:00:09
- **Betroffener Dienst / Port:** _nicht ermittelt_ / _nicht ermittelt_
- **Softwareversion:** _nicht ermittelt_
- **CVE-ID:** _nicht ermittelt_ · **CVSS:** _nicht ermittelt_ · **EPSS:** _nicht ermittelt_ · **CISA KEV:** nein
- **Technische Beschreibung:** Seit dem letzten Scan ist ein bisher unbekanntes Gerät hinzugekommen. Prüfen Sie, ob es Ihnen gehört.
- **Festgestellte Nachweise:** IP: 192.0.2.90 · MAC: 10:d5:61:00:00:09 · Hersteller: Tuya Smart Inc.
- **Vertrauensniveau:** Durch sichere Prüfverfahren bestätigt – Gerät war in keinem früheren Scan bekannt.
- **Mögliche Folgen:** Seit dem letzten Scan ist ein bisher unbekanntes Gerät hinzugekommen. Prüfen Sie, ob es Ihnen gehört.
- **Empfohlene Updates:** _nicht ermittelt_
- **Empfohlene Konfigurationsänderungen:** _nicht ermittelt_
- **Alternative Schutzmaßnahmen:** _nicht ermittelt_
- **Offizielle Dokumentation / Referenzen:** _nicht ermittelt_
- **Priorität der Behebung:** P4 – Bei Gelegenheit (bei der nächsten Wartung); geschätzter Aufwand: ca. 5–15 Minuten
- **Erfolgskontrolle:** NetSentinel Remediation Scan ausführen


## 7. Fehlende Angaben, Unsicherheiten und Grenzen
- Beispielbericht: erzeugt aus simulierten Beobachtungen eines typischen Heimnetzes, bewertet mit der echten Regel-Engine und der Offline-CVE-Datenbank.
- Dieser Bericht wurde anonymisiert: IP-/MAC-Adressen, Namen und SSIDs sind durch Pseudonyme ersetzt (Dokumentations-Adressbereiche nach RFC 5737/3849). Freitext-Banner können weitere identifizierende Angaben enthalten.
- Bei 4 Netzwerk-/IoT-Gerät(en) ist die Firmwareversion unbekannt – bitte am Gerät prüfen.

## 8. Gewünschtes Ergebnis
1. Priorisierter Maßnahmenplan (Sofort / 1–2 Wochen / 30 Tage / Wartung) mit Begründung.
2. Pro Gerät: konkrete Schritte, Befehle bzw. Menüpfade, benötigte Backups, erwartete Ausfallzeit, Rollback-Plan.
3. Abhängigkeiten zwischen Maßnahmen (z. B. erst Firmware-Update, dann Konfiguration).
4. Erfolgskontrolle je Maßnahme (danach NetSentinel "Remediation Scan" ausführen).
5. Ausdrückliche Kennzeichnung, wo Informationen fehlen oder unsicher sind (z. B. potenzielle CVEs bei Distributions-Paketen).
