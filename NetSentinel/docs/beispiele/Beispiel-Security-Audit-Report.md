# NetSentinel – Security Audit Report

| | |
|---|---|
| Datum/Uhrzeit | 01.12.2026 18:19:28 – 01.12.2026 18:30:28 |
| Scan-Modus | Deep Security Scan |
| Status | Abgeschlossen |
| Autorisierter Bereich | 192.168.178.0/24 (bestätigt am 01.12.2026 18:19:28) |
| Security Score | **0/100** (Sehr kritisch, Prüfabdeckung 88 %) |
| Werkzeug | NetSentinel 1.0.0-debug, Root: ja (Magisk), nmap: nein |

## 1. Zusammenfassung für den Netzwerkbetreiber
- Am 01.12.2026 18:19:28 wurde ein Deep Security Scan des autorisierten Bereichs 192.168.178.0/24 durchgeführt (Status: Abgeschlossen, Dauer: 11 min 00 s).
- Es wurden 9 Geräte, 14 offene TCP- und 2 UDP-Dienste sowie 336 Befunde festgestellt (kritisch: 50, hoch: 169).
- Security Score: 0/100 ("Sehr kritisch"), Prüfabdeckung 88 %. 
- Achtung: 8 Befund(e) betreffen Schwachstellen, die laut CISA KEV aktiv ausgenutzt werden.
- 68 Befund(e) sollten sofort (innerhalb von 24–72 Stunden) behoben werden.
- 1 Gerät(e) wurden nur erkannt, aber nicht auf Schwachstellen geprüft – ihr Sicherheitsstatus ist unbekannt (nicht "sicher").

## 2. Netzwerkübersicht
- Schnittstelle: wlan0 (WLAN)
- IPv4: 192.168.178.40 · Subnetz: 192.168.178.0/24 · Gateway: 192.168.178.1
- DNS-Server: 192.168.178.1 · DHCP-Server: 192.168.178.1
- WLAN: SSID Familie Muster, BSSID 3c:a6:2f:12:34:57, Sicherheit WPA2, 2437 MHz

## 3. Netzwerktopologie (logisch)
```
Internet / WAN
  │
  └─ router.local [192.168.178.1] – Router / Gateway (geschätzt) – Risiko: Kritisch  (Gateway, Logisch nachgewiesen)
     └─ Subnetz 192.168.178.0/24
         ├── Dieses Smartphone [192.168.178.40] – Dieses Gerät – Risiko: Keine bekannten Schwachstellen
         ├── diskstation [192.168.178.20] – NAS / Speicher (geschätzt) – Risiko: Kritisch
         ├── DESKTOP-ALT [192.168.178.31] – Computer (geschätzt) – Risiko: Hoch
         ├── ipcam-garten [192.168.178.50] – Kamera / NVR (geschätzt) – Risiko: Hoch
         ├── raspberrypi [192.168.178.60] – Server (geschätzt) – Risiko: Kritisch
         ├── wohnzimmer-tv [192.168.178.70] – TV / Display (geschätzt) – Risiko: Keine bekannten Schwachstellen
         ├── iPhone [192.168.178.80] – Smartphone (geschätzt) – Risiko: Keine bekannten Schwachstellen
         └── Tuya Smart Inc.-Gerät [192.168.178.90] – IoT-Gerät (geschätzt) – Risiko: Unbekannt
         ┆┄ WLAN-AP Familie Muster (vermutet)

Legende: ── / │ nachgewiesen, ┄┄ / ┆ vermutet.
Hinweis: Durchgezogene Linien: logisch nachgewiesene Verbindung (Routing, WLAN-Assoziation, Antwort im lokalen Subnetz).
Hinweis: Gestrichelte Linien: Vermutung. Die physische Verkabelung (Switch-Ports, an welchem AP ein Gerät hängt) ist ohne Zugriff auf Switch-/AP-Verwaltung nicht ermittelbar.
```

## 4. Geräteliste
| IP | MAC | Name | Hersteller | Typ | Betriebssystem | Risiko | Offene Dienste |
|---|---|---|---|---|---|---|---|
| 192.168.178.1 | 3c:a6:2f:12:34:56 | router.local | AVM GmbH | Router / Gateway (geschätzt, 95 %) | Linux (geschätzt) | Kritisch | 4 |
| 192.168.178.40 | 02:00:00:44:44:44 | Dieses Smartphone |  | Dieses Gerät | Android | Keine bekannten Schwachstellen | 0 |
| 192.168.178.20 | 00:11:32:ab:cd:ef | diskstation | Synology Incorporated | NAS / Speicher (geschätzt, 60 %) | Linux/Unix (Samba) (geschätzt) | Kritisch | 3 |
| 192.168.178.31 | f0:de:f1:11:22:33 | DESKTOP-ALT | Wistron InfoComm | Computer (geschätzt, 57 %) | Windows 7 / Server 2008 R2 (geschätzt) | Hoch | 3 |
| 192.168.178.50 | c0:56:e3:44:55:66 | ipcam-garten | Hangzhou Hikvision Digital Technology | Kamera / NVR (geschätzt, 57 %) | Linux/Unix/Android/iOS/macOS (geschätzt) | Hoch | 3 |
| 192.168.178.60 | b8:27:eb:aa:bb:cc | raspberrypi | Raspberry Pi Foundation | Server (geschätzt, 33 %) | Linux (Raspberry Pi OS) (geschätzt) | Kritisch | 2 |
| 192.168.178.70 | a8:23:fe:01:02:03 | wohnzimmer-tv | LG Electronics | TV / Display (geschätzt, 37 %) | Linux/Unix/Android/iOS/macOS (geschätzt) | Keine bekannten Schwachstellen | 1 |
| 192.168.178.80 | da:a1:19:99:88:77 (random) | iPhone | – | Smartphone (geschätzt, 48 %) | iOS (geschätzt) | Keine bekannten Schwachstellen | 0 |
| 192.168.178.90 | 10:d5:61:00:00:01 | Tuya Smart Inc.-Gerät 🆕 | Tuya Smart Inc. | IoT-Gerät (geschätzt, 12 %) | Linux/Unix/Android/iOS/macOS (geschätzt) | Unbekannt | 0 |

## 5. Erkannte Dienste und offene Ports
### router.local – 192.168.178.1
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 53/udp | dns | dnsmasq 2.78 | Protokoll-Probe (90 %) |
| 80/tcp | http | Apache httpd 2.4.49 · "Router Login" | Protokoll-Probe (90 %) |
| 443/tcp | https | Apache httpd 2.4.49 · TLS: TLSv1.2/TLSv1.0 | Protokoll-Probe (90 %) |
| 1900/udp | upnp | MiniUPnPd 1.9 | Protokoll-Probe (90 %) |

### diskstation – 192.168.178.20
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 22/tcp | ssh | OpenSSH 7.4p1 | Protokoll-Probe (90 %) |
| 445/tcp | smb | Microsoft SMB SMB 3.1.1 · SMB 3.1.1 + SMBv1 | Protokoll-Probe (90 %) |
| 5000/tcp | http | nginx 1.16.1 | Protokoll-Probe (90 %) |

### DESKTOP-ALT – 192.168.178.31
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 135/tcp | msrpc | msrpc | Protokoll-Probe (90 %) |
| 445/tcp | smb | Microsoft SMB SMB 2.1 · SMB 2.1 + SMBv1 | Protokoll-Probe (90 %) |
| 3389/tcp | rdp | Remote Desktop (RDP) | Protokoll-Probe (90 %) |

### ipcam-garten – 192.168.178.50
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 23/tcp | telnet | telnet | Protokoll-Probe (90 %) |
| 554/tcp | rtsp | Hikvision RTSP | Protokoll-Probe (90 %) |
| 80/tcp | http | Hikvision Web Server · "Hikvision" | Protokoll-Probe (90 %) |

### raspberrypi – 192.168.178.60
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 6379/tcp | redis | Redis 6.0.9 | Protokoll-Probe (90 %) |
| 1883/tcp | mqtt | MQTT-Broker | Protokoll-Probe (90 %) |

### wohnzimmer-tv – 192.168.178.70
| Port | Dienst | Produkt / Version | Erkennung |
|---|---|---|---|
| 3000/tcp | http | LG webOS | Protokoll-Probe (90 %) |

## 6. Priorisierte Handlungsempfehlungen
| Priorität | Maßnahme | Betroffen | Aufwand |
|---|---|---|---|
| P1 – Sofort (innerhalb von 24–72 Stunden) | **Apache HTTP Server 2.4.49 aktualisieren**<br>88 bekannte Schwachstelle(n), davon 42 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 2.4.69 (höchste in den betroffenen Bereichen genannte Fix-Version). Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. | router.local (192.168.178.1) | ca. 30–90 Minuten (Update inkl. Test) |
| P1 – Sofort (innerhalb von 24–72 Stunden) | **nginx 1.16.1 aktualisieren**<br>32 bekannte Schwachstelle(n), davon 1 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 1.30.7 (höchste in den betroffenen Bereichen genannte Fix-Version). | diskstation (192.168.178.20) | ca. 30–90 Minuten (Update inkl. Test) |
| P1 – Sofort (innerhalb von 24–72 Stunden) | **Redis 6.0.9 aktualisieren**<br>33 bekannte Schwachstelle(n), davon 1 kritisch. Ziel: Version ≥ 8.6.3 (höchste in den betroffenen Bereichen genannte Fix-Version). | raspberrypi (192.168.178.60) | ca. 30–90 Minuten (Update inkl. Test) |
| P1 – Sofort (innerhalb von 24–72 Stunden) | **MiniUPnPd 1.9 aktualisieren**<br>6 bekannte Schwachstelle(n), davon 2 kritisch. Ziel: Version ≥ 2.3.10 (höchste in den betroffenen Bereichen genannte Fix-Version). | router.local (192.168.178.1) | ca. 30–90 Minuten (Update inkl. Test) |
| P1 – Sofort (innerhalb von 24–72 Stunden) | **Redis-Authentifizierung (ACL/requirepass) aktivieren und Bindung auf localhost bzw. internes Netz begrenzen.**<br>Redis ohne Authentifizierung erreichbar | raspberrypi (192.168.178.60) | ca. 15–30 Minuten |
| P1 – Sofort (innerhalb von 24–72 Stunden) | **dnsmasq 2.78 aktualisieren**<br>15 bekannte Schwachstelle(n). Ziel: Version ≥ 2.93 (höchste in den betroffenen Bereichen genannte Fix-Version). | router.local (192.168.178.1) | ca. 30–90 Minuten (Update inkl. Test) |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **OpenSSH 7.4p1 aktualisieren**<br>45 bekannte Schwachstelle(n), davon 2 kritisch, inkl. aktiv ausgenutzter (CISA KEV). Ziel: Version ≥ 10.6 (höchste in den betroffenen Bereichen genannte Fix-Version). Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. | diskstation (192.168.178.20) | ca. 30–90 Minuten (Update inkl. Test) |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Remote Desktop (RDP) aktualisieren**<br>1 bekannte Schwachstelle(n), davon 1 kritisch. Aktuelle Herstellerversion installieren. Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. | DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **SMBv1 auf Server und Clients deaktivieren.**<br>SMBv1 aktiviert | diskstation (192.168.178.20), DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **NLA erzwingen.**<br>RDP ohne erzwungene Network Level Authentication | DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Sicherheitsschicht auf "SSL (TLS 1.2)" bzw. NLA festlegen (GPO "Verwendung einer bestimmten Sicherheitsschicht …").**<br>RDP erlaubt "Standard RDP Security" (ohne TLS) | DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Telnet deaktivieren und – falls Fernzugriff nötig – SSH mit Schlüsselauthentifizierung verwenden.**<br>Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung) | ipcam-garten (192.168.178.50) | ca. 10–20 Minuten |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Auf eine unterstützte Version aktualisieren (z. B. `do-release-upgrade` bzw. Debian-Upgrade-Anleitung).**<br>Veraltete Linux-Distribution: Debian 9 (stretch) | diskstation (192.168.178.20) | ca. 1–3 Stunden |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Auf eine unterstützte Windows-Version aktualisieren oder ESU prüfen; bis dahin Gerät isolieren.**<br>Nicht mehr unterstütztes Windows: Windows 7 / Server 2008 R2 | DESKTOP-ALT (192.168.178.31) | ca. 2–4 Stunden pro System |
| P2 – Dringend (innerhalb von 1–2 Wochen) | **Auf einen unterstützten Versionszweig aktualisieren.**<br>Redis 6.0 wird nicht mehr unterstützt (EOL seit 2023-08-31) | raspberrypi (192.168.178.60) | ca. 1–4 Stunden (inkl. Test) |
| P3 – Geplant (innerhalb von 30 Tagen) | **Microsoft SMB SMB 2.1 aktualisieren**<br>1 bekannte Schwachstelle(n). Aktuelle Herstellerversion installieren. Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen. | DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **HTTPS für die Verwaltung aktivieren und HTTP auf HTTPS umleiten (bzw. HTTP-Verwaltung deaktivieren).**<br>Verwaltungsoberfläche über unverschlüsseltes HTTP (Router-Weboberfläche) | router.local (192.168.178.1), ipcam-garten (192.168.178.50) | ca. 10–20 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **SMB-Signierung auf Servern (und Clients) verpflichtend machen.**<br>SMB-Signierung nicht erzwungen | diskstation (192.168.178.20), DESKTOP-ALT (192.168.178.31) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **TLS 1.0/1.1 deaktivieren, nur TLS 1.2+ erlauben.**<br>Veraltetes TLS 1.0 aktiviert | router.local (192.168.178.1) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **3DES/DES deaktivieren (`!3DES:!DES`).**<br>64-Bit-Blockchiffre (3DES/DES) akzeptiert (SWEET32) | router.local (192.168.178.1) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **Neues Zertifikat ausstellen und installieren (bei Geräten: Zertifikat in der Weboberfläche erneuern).**<br>TLS-Zertifikat abgelaufen | router.local (192.168.178.1) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **Neues Schlüsselpaar mit RSA ≥ 3072 Bit oder ECDSA P-256 erzeugen.**<br>Zu kurzer Zertifikatsschlüssel (RSA 1024 Bit) | router.local (192.168.178.1) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **Nur moderne Algorithmen zulassen.**<br>Schwache SSH-Algorithmen angeboten | diskstation (192.168.178.20) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **Im Router "WPA2 (AES)" bzw. "WPA2/WPA3" ohne TKIP auswählen.**<br>WLAN "Familie Muster" erlaubt zusätzlich TKIP (Mischmodus) | Netzwerk / WLAN | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **Anonyme Verbindungen verbieten, Benutzer/Passwort bzw. Zertifikate verwenden und TLS (8883) einsetzen.**<br>MQTT-Broker unverschlüsselt erreichbar (Port 1883) | raspberrypi (192.168.178.60) | ca. 15–30 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **WPS in der Router-Oberfläche deaktivieren.**<br>WPS ist am Access Point aktiv | Netzwerk / WLAN | ca. 5 Minuten |
| P3 – Geplant (innerhalb von 30 Tagen) | **IoT-Geräte in ein separates Netz (Gast-WLAN, IoT-VLAN) verschieben und Zugriffe auf das Heim-/Büronetz sperren.**<br>Hinweis auf fehlende Netzwerksegmentierung (192.168.178.0/24) | Netzwerk / WLAN | ca. 1–4 Stunden (abhängig von Router/Switch) |
| P4 – Bei Gelegenheit (bei der nächsten Wartung) | **Fehlende Sicherheitsheader im Webserver bzw. Reverse-Proxy ergänzen.**<br>Fehlende HTTP-Sicherheitsheader (Router-Weboberfläche) | router.local (192.168.178.1) | ca. 15–30 Minuten (Server) – bei Geräten oft nicht konfigurierbar |
| P4 – Bei Gelegenheit (bei der nächsten Wartung) | **UPnP-Portfreigaben im Router deaktivieren bzw. nur für einzelne Geräte erlauben; bestehende Freigaben prüfen.**<br>UPnP-Portfreigaben am Router aktiv | router.local (192.168.178.1) | ca. 10 Minuten |
| P4 – Bei Gelegenheit (bei der nächsten Wartung) | **PMF auf "optional" oder "erforderlich" setzen bzw. WPA3 verwenden.**<br>WLAN "Familie Muster" ohne Protected Management Frames | Netzwerk / WLAN | ca. 15–30 Minuten |

## 7. Schwachstellen und Befunde
### [Kritisch] Redis ohne Authentifizierung erreichbar
- **Gerät:** raspberrypi (192.168.178.60) · Port 6379/tcp (redis)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Der Befehl INFO wurde ohne Anmeldung beantwortet (rein lesende Abfrage).
- **Beschreibung:** Jeder im Netz kann Daten lesen, verändern oder löschen. Über CONFIG SET/MODULE LOAD lassen sich bei Redis häufig Dateien schreiben und Code ausführen.
- **Nachweise:** INFO server: redis_version=6.0.9
- **Empfehlung:** Redis-Authentifizierung (ACL/requirepass) aktivieren und Bindung auf localhost bzw. internes Netz begrenzen. (Aufwand: ca. 15–30 Minuten, Ausfallzeit: kurzer Neustart des Redis-Dienstes)
  1. redis.conf anpassen (siehe Konfigurationsänderungen) und Redis neu starten.
  1. Anwendungen mit dem neuen Passwort konfigurieren.
  1. Firewall-Regel: Port 6379 nur für Anwendungsserver freigeben.
- **Konfiguration:** `bind 127.0.0.1 -::1` (oder nur die benötigte interne IP) · `protected-mode yes` · `requirepass <langes zufälliges Passwort>` bzw. ACL-Benutzer anlegen · `rename-command CONFIG ""` für nicht benötigte Admin-Befehle
- **Erfolgskontrolle:** `redis-cli -h 192.168.178.60 -p 6379 INFO` muss "-NOAUTH Authentication required" liefern.
- **Referenzen:** [Redis Security](https://redis.io/docs/latest/operate/oss_and_stack/management/security/)

### [Hoch] SMBv1 aktiviert
- **Gerät:** diskstation (192.168.178.20) · Port 445/tcp (smb)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Der Server akzeptierte den SMB1-Dialekt "NT LM 0.12" (nur Aushandlung, keine Anmeldung).
- **Beschreibung:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Nachweise:** Dialekte: SMB 1 (NT LM 0.12), SMB 3.1.1
- **Empfehlung:** SMBv1 auf Server und Clients deaktivieren. (Aufwand: ca. 15–30 Minuten, Ausfallzeit: Neustart kann erforderlich sein)
  1. Windows (PowerShell als Admin): `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`
  1. Windows-Feature entfernen: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`
  1. Samba (smb.conf): `server min protocol = SMB2_10` (besser `SMB3`)
  1. NAS-Geräte: in den Dateidienst-Einstellungen "Minimale SMB-Version" auf SMB2/SMB3 setzen.
  1. Alte Geräte (Scanner, Multifunktionsdrucker), die nur SMB1 können, identifizieren und aktualisieren/ersetzen.
- **Erfolgskontrolle:** Remediation Scan: SMB1-Aushandlung wird abgelehnt. Windows: `Get-SmbServerConfiguration \| Select EnableSMB1Protocol` = False.
- **Referenzen:** [Microsoft: SMBv1 erkennen, aktivieren und deaktivieren](https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)

### [Hoch] SMBv1 aktiviert
- **Gerät:** DESKTOP-ALT (192.168.178.31) · Port 445/tcp (smb)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Der Server akzeptierte den SMB1-Dialekt "NT LM 0.12" (nur Aushandlung, keine Anmeldung).
- **Beschreibung:** SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung.
- **Nachweise:** Dialekte: 
- **Empfehlung:** SMBv1 auf Server und Clients deaktivieren. (Aufwand: ca. 15–30 Minuten, Ausfallzeit: Neustart kann erforderlich sein)
  1. Windows (PowerShell als Admin): `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`
  1. Windows-Feature entfernen: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`
  1. Samba (smb.conf): `server min protocol = SMB2_10` (besser `SMB3`)
  1. NAS-Geräte: in den Dateidienst-Einstellungen "Minimale SMB-Version" auf SMB2/SMB3 setzen.
  1. Alte Geräte (Scanner, Multifunktionsdrucker), die nur SMB1 können, identifizieren und aktualisieren/ersetzen.
- **Erfolgskontrolle:** Remediation Scan: SMB1-Aushandlung wird abgelehnt. Windows: `Get-SmbServerConfiguration \| Select EnableSMB1Protocol` = False.
- **Referenzen:** [Microsoft: SMBv1 erkennen, aktivieren und deaktivieren](https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)

### [Hoch] RDP ohne erzwungene Network Level Authentication
- **Gerät:** DESKTOP-ALT (192.168.178.31) · Port 3389/tcp (rdp)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Der Server akzeptierte eine Verbindung mit reiner TLS-Sicherheit ohne CredSSP.
- **Beschreibung:** Ohne NLA wird die Anmeldemaske vor jeder Authentifizierung angezeigt – das erhöht die Angriffsfläche (u. a. BlueKeep, Brute-Force, DoS).
- **Nachweise:** Ausgewähltes Protokoll: TLS (ohne NLA)
- **Empfehlung:** NLA erzwingen. (Aufwand: ca. 15–30 Minuten)
  1. Systemeigenschaften → Remote → "Verbindungen nur von Computern zulassen, auf denen Remotedesktop mit Authentifizierung auf Netzwerkebene ausgeführt wird" aktivieren.
  1. Per GPO: Computerkonfiguration → Administrative Vorlagen → Windows-Komponenten → Remotedesktopdienste → Sicherheit → "Benutzerauthentifizierung mit NLA erforderlich".
- **Erfolgskontrolle:** Remediation Scan: Server antwortet bei reiner TLS-Anfrage mit HYBRID_REQUIRED_BY_SERVER.
- **Referenzen:** [Microsoft: Remotedesktop-Zugriff](https://learn.microsoft.com/de-de/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access)

### [Hoch] RDP erlaubt "Standard RDP Security" (ohne TLS)
- **Gerät:** DESKTOP-ALT (192.168.178.31) · Port 3389/tcp (rdp)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Server akzeptierte PROTOCOL_RDP.
- **Beschreibung:** Die alte RDP-Verschlüsselung ist anfällig für Man-in-the-Middle-Angriffe.
- **Empfehlung:** Sicherheitsschicht auf "SSL (TLS 1.2)" bzw. NLA festlegen (GPO "Verwendung einer bestimmten Sicherheitsschicht …"). (Aufwand: ca. 15–30 Minuten)

### [Hoch] Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung)
- **Gerät:** ipcam-garten (192.168.178.50) · Port 23/tcp (telnet)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Telnet-Aushandlung/Login-Aufforderung empfangen.
- **Beschreibung:** Telnet überträgt Benutzernamen, Passwörter und alle Befehle im Klartext. Jedes Gerät im selben Netzsegment kann mitlesen. Telnet ist zudem der häufigste Einfallsweg von IoT-Botnetzen (z. B. Mirai), die Standardpasswörter durchprobieren.
- **Nachweise:** Banner: BusyBox v1.19.4 built-in shell · login: · TCP-Port 23 auf 192.168.178.50 offen
- **Empfehlung:** Telnet deaktivieren und – falls Fernzugriff nötig – SSH mit Schlüsselauthentifizierung verwenden. (Aufwand: ca. 10–20 Minuten)
  1. Weboberfläche bzw. Verwaltung des Geräts öffnen und den Telnet-Dienst deaktivieren (oft unter System/Verwaltung/Dienste).
  1. Falls die Option fehlt: Firmware-Update des Herstellers einspielen (neuere Firmware deaktiviert Telnet meist standardmäßig).
  1. Alle Zugangsdaten des Geräts ändern, da sie bereits im Klartext übertragen worden sein könnten.
  1. Falls Fernwartung benötigt wird: SSH (Port 22) mit Public-Key-Authentifizierung aktivieren.
- **Alternative Schutzmaßnahmen:** Wenn Telnet nicht abschaltbar ist: Gerät in ein separates VLAN/Gastnetz verschieben und Port 23 per Firewall nur für eine Admin-Station freigeben.
- **Erfolgskontrolle:** Remediation Scan ausführen – TCP-Port 23 muss als geschlossen/gefiltert erscheinen. · Gegenprobe von einem PC: `nc -vz 192.168.178.50 23` → "Connection refused".
- **Referenzen:** [BSI: Sicherheitsempfehlungen Router/WLAN](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html)

### [Hoch] Veraltete Linux-Distribution: Debian 9 (stretch)
- **Gerät:** diskstation (192.168.178.20)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Distribution aus Paketversion im Dienst-Banner abgeleitet (z. B. OpenSSH-Paketrevision).
- **Beschreibung:** Der reguläre Sicherheitssupport endete am 2022-06-30.
- **Nachweise:** Hinweis aus Banner: Debian 9
- **Empfehlung:** Auf eine unterstützte Version aktualisieren (z. B. `do-release-upgrade` bzw. Debian-Upgrade-Anleitung). (Aufwand: ca. 1–3 Stunden, Ausfallzeit: Neustart erforderlich)
- **Referenzen:** [endoflife.date](https://endoflife.date/)

### [Hoch] Nicht mehr unterstütztes Windows: Windows 7 / Server 2008 R2
- **Gerät:** DESKTOP-ALT (192.168.178.31)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Windows-Version/Build aus der NTLM-Challenge (SMB) ermittelt. Erweiterte, kostenpflichtige Updates (ESU) sind nicht erkennbar.
- **Beschreibung:** Für Windows 7 / Server 2008 R2 gibt es seit 2020-01-14 keine regulären Sicherheitsupdates mehr.
- **Nachweise:** SMB/NTLM: Windows 7 / Server 2008 R2 (NT 6.1 Build 7601)
- **Empfehlung:** Auf eine unterstützte Windows-Version aktualisieren oder ESU prüfen; bis dahin Gerät isolieren. (Aufwand: ca. 2–4 Stunden pro System)
  1. Datensicherung erstellen.
  1. Hardware-Kompatibilität für Windows 11 prüfen (TPM 2.0, Secure Boot).
  1. Inplace-Upgrade oder Neuinstallation durchführen.
  1. Falls nicht möglich: Gerät vom Internet trennen bzw. in isoliertes Netz verschieben.
- **Referenzen:** [Microsoft Lifecycle-Richtlinie](https://learn.microsoft.com/de-de/lifecycle/)

### [Hoch] Redis 6.0 wird nicht mehr unterstützt (EOL seit 2023-08-31)
- **Gerät:** raspberrypi (192.168.178.60) · Port 6379/tcp (redis)
- **Priorität:** P2 – Dringend (innerhalb von 1–2 Wochen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Version 6.0.9 aus Banner/Header erkannt.
- **Beschreibung:** Für diesen Versionszweig erscheinen keine Sicherheitsupdates mehr. Neu entdeckte Schwachstellen bleiben dauerhaft offen.
- **Nachweise:** Erkannt: Redis 6.0.9 · End of Life: 2023-08-31
- **Empfehlung:** Auf einen unterstützten Versionszweig aktualisieren. (Aufwand: ca. 1–4 Stunden (inkl. Test), Ausfallzeit: geplante Wartung erforderlich)
  1. Backup der Anwendung/Daten erstellen.
  1. Kompatibilität der Anwendungen mit dem neuen Versionszweig prüfen.
  1. Update in Testumgebung, danach Produktivsystem aktualisieren.
- **Referenzen:** [endoflife.date](https://endoflife.date/)

### [Mittel] Verwaltungsoberfläche über unverschlüsseltes HTTP (Router-Weboberfläche)
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Anmeldeformular bzw. Admin-Oberfläche per HTTP ohne Umleitung auf HTTPS erreichbar.
- **Beschreibung:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Nachweise:** Seitentitel: Router Login · HTTP-Status: HTTP/1.1 200 OK
- **Empfehlung:** HTTPS für die Verwaltung aktivieren und HTTP auf HTTPS umleiten (bzw. HTTP-Verwaltung deaktivieren). (Aufwand: ca. 10–20 Minuten)
  1. In der Geräteverwaltung die Option "HTTPS/Sichere Verbindung" aktivieren und "HTTP-Zugriff" deaktivieren oder umleiten.
  1. Verwaltung nur aus einem Admin-Netz bzw. über VPN erlauben.
  1. Passwort der Weboberfläche ändern, falls es bislang über HTTP genutzt wurde.
- **Erfolgskontrolle:** Remediation Scan: Port 80 liefert eine Umleitung auf https:// oder ist geschlossen.

### [Mittel] Veraltetes TLS 1.0 aktiviert
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Durch einen eigenen ClientHello-Test festgestellt (Handshake wurde nicht abgeschlossen).
- **Beschreibung:** TLS 1.0 ist seit RFC 8996 (2021) veraltet und unterstützt keine modernen AEAD-Verfahren.
- **Nachweise:** Unterstützte Protokolle: TLSv1.2, TLSv1.0
- **Empfehlung:** TLS 1.0/1.1 deaktivieren, nur TLS 1.2+ erlauben. (Aufwand: ca. 15–30 Minuten)
- **Konfiguration:** nginx: `ssl_protocols TLSv1.2 TLSv1.3;` · Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`
- **Erfolgskontrolle:** Remediation Scan bzw. `openssl s_client -connect 192.168.178.1:443 -tls1` (muss scheitern).
- **Referenzen:** [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) · [BSI TR-02102-2 (TLS)](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)

### [Mittel] 64-Bit-Blockchiffre (3DES/DES) akzeptiert (SWEET32)
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Durch einen eigenen ClientHello-Test festgestellt (Handshake wurde nicht abgeschlossen).
- **CVE:** CVE-2016-2183 · CVSS –  · EPSS – · KEV: nein
- **Beschreibung:** 3DES/DES mit 64-Bit-Blöcken ist durch SWEET32 angreifbar.
- **Nachweise:** Unterstützte Protokolle: TLSv1.2, TLSv1.0
- **Empfehlung:** 3DES/DES deaktivieren (`!3DES:!DES`). (Aufwand: ca. 15–30 Minuten)
- **Erfolgskontrolle:** Remediation Scan bzw. `openssl s_client -connect 192.168.178.1:443 -tls1` (muss scheitern).
- **Referenzen:** [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) · [BSI TR-02102-2 (TLS)](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)

### [Mittel] TLS-Zertifikat abgelaufen
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Ablaufdatum des Serverzertifikats ausgewertet.
- **Beschreibung:** Abgelaufene Zertifikate führen zu Warnmeldungen, an die sich Nutzer gewöhnen – echte Man-in-the-Middle-Angriffe fallen dann nicht mehr auf.
- **Nachweise:** Zertifikat: CN=router.local · Aussteller: CN=router.local · Gültig: 14.06.2024 – 21.11.2026
- **Empfehlung:** Neues Zertifikat ausstellen und installieren (bei Geräten: Zertifikat in der Weboberfläche erneuern). (Aufwand: ca. 15–30 Minuten)
- **Erfolgskontrolle:** Remediation Scan: Ablaufdatum liegt in der Zukunft.
- **Referenzen:** [Let's Encrypt Dokumentation](https://letsencrypt.org/docs/)

### [Mittel] Zu kurzer Zertifikatsschlüssel (RSA 1024 Bit)
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Durch eine sichere, nicht-destruktive Protokollprüfung festgestellt.
- **Beschreibung:** Schlüssel unter 2048 Bit (RSA) bzw. 224 Bit (EC) gelten nach BSI TR-02102 nicht mehr als sicher.
- **Nachweise:** Zertifikat: CN=router.local · Aussteller: CN=router.local · Gültig: 14.06.2024 – 21.11.2026
- **Empfehlung:** Neues Schlüsselpaar mit RSA ≥ 3072 Bit oder ECDSA P-256 erzeugen. (Aufwand: ca. 15–30 Minuten)
- **Referenzen:** [Let's Encrypt Dokumentation](https://letsencrypt.org/docs/)

### [Mittel] Schwache SSH-Algorithmen angeboten
- **Gerät:** diskstation (192.168.178.20) · Port 22/tcp (ssh)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Algorithmenlisten aus SSH_MSG_KEXINIT ausgewertet.
- **Beschreibung:** Der Server bietet veraltete Schlüsselaustausch-, Verschlüsselungs- oder MAC-Verfahren an.
- **Nachweise:** Cipher: aes128-cbc · KEX: diffie-hellman-group1-sha1
- **Empfehlung:** Nur moderne Algorithmen zulassen. (Aufwand: ca. 15–30 Minuten, Ausfallzeit: Neustart des SSH-Dienstes (bestehende Sitzungen bleiben meist erhalten))
- **Konfiguration:** `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org` · `Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr` · `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com` · `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256`
- **Referenzen:** [sshd_config(5)](https://man.openbsd.org/sshd_config)

### [Mittel] SMB-Signierung nicht erzwungen
- **Gerät:** diskstation (192.168.178.20) · Port 445/tcp (smb)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** SMB2-Negotiate: SecurityMode "signing enabled"=true, "required"=false.
- **Beschreibung:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Empfehlung:** SMB-Signierung auf Servern (und Clients) verpflichtend machen. (Aufwand: ca. 15–30 Minuten)
  1. Windows: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force` (bzw. GPO "Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)").
  1. Samba: `server signing = mandatory` in smb.conf.
  1. Auf ältere Clients achten, die keine Signierung unterstützen.
- **Erfolgskontrolle:** Remediation Scan: Negotiate meldet "signing required".
- **Referenzen:** [Microsoft: SMB-Signierung](https://learn.microsoft.com/de-de/troubleshoot/windows-server/networking/overview-server-message-block-signing)

### [Mittel] SMB-Signierung nicht erzwungen
- **Gerät:** DESKTOP-ALT (192.168.178.31) · Port 445/tcp (smb)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** SMB2-Negotiate: SecurityMode "signing enabled"=null, "required"=false.
- **Beschreibung:** Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich.
- **Empfehlung:** SMB-Signierung auf Servern (und Clients) verpflichtend machen. (Aufwand: ca. 15–30 Minuten)
  1. Windows: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force` (bzw. GPO "Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)").
  1. Samba: `server signing = mandatory` in smb.conf.
  1. Auf ältere Clients achten, die keine Signierung unterstützen.
- **Erfolgskontrolle:** Remediation Scan: Negotiate meldet "signing required".
- **Referenzen:** [Microsoft: SMB-Signierung](https://learn.microsoft.com/de-de/troubleshoot/windows-server/networking/overview-server-message-block-signing)

### [Mittel] Verwaltungsoberfläche über unverschlüsseltes HTTP (Hikvision)
- **Gerät:** ipcam-garten (192.168.178.50) · Port 80/tcp (http)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Anmeldeformular bzw. Admin-Oberfläche per HTTP ohne Umleitung auf HTTPS erreichbar.
- **Beschreibung:** Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden.
- **Nachweise:** Seitentitel: Hikvision · HTTP-Status: 200
- **Empfehlung:** HTTPS für die Verwaltung aktivieren und HTTP auf HTTPS umleiten (bzw. HTTP-Verwaltung deaktivieren). (Aufwand: ca. 10–20 Minuten)
  1. In der Geräteverwaltung die Option "HTTPS/Sichere Verbindung" aktivieren und "HTTP-Zugriff" deaktivieren oder umleiten.
  1. Verwaltung nur aus einem Admin-Netz bzw. über VPN erlauben.
  1. Passwort der Weboberfläche ändern, falls es bislang über HTTP genutzt wurde.
- **Erfolgskontrolle:** Remediation Scan: Port 80 liefert eine Umleitung auf https:// oder ist geschlossen.

### [Mittel] WLAN "Familie Muster" erlaubt zusätzlich TKIP (Mischmodus)
- **Gerät:** Netzwerk
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Aus den WLAN-Verbindungs- und Scandaten des Smartphones ermittelt.
- **Beschreibung:** Der Router erlaubt neben AES auch TKIP. Das schwächt die Sicherheit und die Geschwindigkeit.
- **Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:12:34:57
- **Empfehlung:** Im Router "WPA2 (AES)" bzw. "WPA2/WPA3" ohne TKIP auswählen. (Aufwand: ca. 15–30 Minuten)
- **Referenzen:** [BSI: Router, WLAN & VPN sicher einrichten](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html) · [Wi-Fi Alliance: Security](https://www.wi-fi.org/discover-wi-fi/security)

### [Mittel] MQTT-Broker unverschlüsselt erreichbar (Port 1883)
- **Gerät:** raspberrypi (192.168.178.60) · Port 1883/tcp (mqtt)
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Port 1883 offen. Ob anonyme Verbindungen erlaubt sind, wurde bewusst nicht getestet (kein Anmeldeversuch).
- **Beschreibung:** MQTT steuert häufig Smart-Home-Geräte. Ohne TLS und Authentifizierung können Nachrichten mitgelesen und Geräte gesteuert werden.
- **Empfehlung:** Anonyme Verbindungen verbieten, Benutzer/Passwort bzw. Zertifikate verwenden und TLS (8883) einsetzen. (Aufwand: ca. 15–30 Minuten)
- **Konfiguration:** Mosquitto: `allow_anonymous false` · `password_file /etc/mosquitto/passwd` · TLS-Listener: `listener 8883` mit `certfile`/`keyfile`
- **Erfolgskontrolle:** `mosquitto_sub -h 192.168.178.60 -t '#' -C 1` ohne Zugangsdaten muss mit "not authorised" scheitern.
- **Referenzen:** [Mosquitto Authentication](https://mosquitto.org/documentation/authentication-methods/)

### [Mittel] WPS ist am Access Point aktiv
- **Gerät:** Netzwerk
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Access Point kündigt WPS im Beacon an (WLAN-Scan).
- **Beschreibung:** Die WPS-PIN-Methode ist bei vielen Geräten per Brute-Force (z. B. Pixie-Dust) angreifbar. Auch Push-Button-WPS erlaubt kurzzeitig ungeschützten Beitritt.
- **Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:12:34:57
- **Empfehlung:** WPS in der Router-Oberfläche deaktivieren. (Aufwand: ca. 5 Minuten)
- **Referenzen:** [BSI: Router, WLAN & VPN sicher einrichten](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html) · [Wi-Fi Alliance: Security](https://www.wi-fi.org/discover-wi-fi/security)

### [Mittel] Hinweis auf fehlende Netzwerksegmentierung (192.168.178.0/24)
- **Gerät:** Netzwerk
- **Priorität:** P3 – Geplant (innerhalb von 30 Tagen) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Abgeleitet aus der (geschätzten) Gerätetyp-Verteilung im selben Subnetz. Ob VLANs/Client-Isolation existieren, ist von diesem Standpunkt nicht vollständig prüfbar.
- **Beschreibung:** IoT-/Unterhaltungsgeräte (2) befinden sich im selben Netzsegment wie Computer/NAS/Server (3). Ein kompromittiertes IoT-Gerät könnte direkt auf sensible Systeme zugreifen.
- **Nachweise:** IoT-ähnliche Geräte: ipcam-garten (192.168.178.50), wohnzimmer-tv (192.168.178.70) · Sensible Geräte: diskstation (192.168.178.20), DESKTOP-ALT (192.168.178.31), raspberrypi (192.168.178.60)
- **Empfehlung:** IoT-Geräte in ein separates Netz (Gast-WLAN, IoT-VLAN) verschieben und Zugriffe auf das Heim-/Büronetz sperren. (Aufwand: ca. 1–4 Stunden (abhängig von Router/Switch))
  1. Einfachste Variante: IoT-Geräte ins Gast-WLAN des Routers verschieben (Geräte untereinander isoliert, kein Zugriff aufs Heimnetz).
  1. Professionell: eigenes VLAN für IoT mit Firewall-Regeln (IoT → Internet erlaubt, IoT → LAN verboten, LAN → IoT nur für benötigte Dienste).
  1. Für Smart-Home-Zentralen, die IoT und LAN verbinden müssen, gezielte Ausnahmen definieren (z. B. mDNS-Reflektor).
- **Erfolgskontrolle:** Remediation Scan aus dem Heimnetz: IoT-Geräte dürfen nicht mehr direkt erreichbar sein.
- **Referenzen:** [BSI IT-Grundschutz](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/IT-Grundschutz/it-grundschutz_node.html)

### [Niedrig] Fehlende HTTP-Sicherheitsheader (Router-Weboberfläche)
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P4 – Bei Gelegenheit (bei der nächsten Wartung) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Antwort-Header von GET / ausgewertet.
- **Beschreibung:** Sicherheitsheader schützen Browser-Nutzer vor Clickjacking, MIME-Sniffing und Downgrade-Angriffen. Fehlend: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy.
- **Nachweise:** Fehlende Header: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy
- **Empfehlung:** Fehlende Sicherheitsheader im Webserver bzw. Reverse-Proxy ergänzen. (Aufwand: ca. 15–30 Minuten (Server) – bei Geräten oft nicht konfigurierbar)
- **Konfiguration:** `X-Content-Type-Options: nosniff` · `X-Frame-Options: DENY` bzw. CSP `frame-ancestors 'none'` · `Content-Security-Policy: default-src 'self'` (an Anwendung anpassen)
- **Alternative Schutzmaßnahmen:** Bei Geräten ohne Konfigurationsmöglichkeit: Firmware-Update prüfen oder Zugriff über einen Reverse-Proxy mit Headern absichern.
- **Referenzen:** [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

### [Niedrig] UPnP-Portfreigaben am Router aktiv
- **Gerät:** router.local (192.168.178.1)
- **Priorität:** P4 – Bei Gelegenheit (bei der nächsten Wartung) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Gerät meldet sich per SSDP als InternetGatewayDevice.
- **Beschreibung:** Über UPnP-IGD können Programme und Malware im LAN ohne Rückfrage Portweiterleitungen ins Internet anlegen.
- **Nachweise:** SSDP SERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9
- **Empfehlung:** UPnP-Portfreigaben im Router deaktivieren bzw. nur für einzelne Geräte erlauben; bestehende Freigaben prüfen. (Aufwand: ca. 10 Minuten)
  1. Router-Oberfläche → Freigaben/Port-Forwarding → "Änderungen der Sicherheitseinstellungen über UPnP gestatten" deaktivieren (FRITZ!Box: pro Gerät).
  1. Liste aktiver Portfreigaben auf unbekannte Einträge prüfen.
- **Referenzen:** [BSI: Sicherheitstipps für Router](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/Sicherheitstipps-Router/sicherheitstipps-router_node.html)

### [Niedrig] WLAN "Familie Muster" ohne Protected Management Frames
- **Gerät:** Netzwerk
- **Priorität:** P4 – Bei Gelegenheit (bei der nächsten Wartung) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Aus den WLAN-Verbindungs- und Scandaten des Smartphones ermittelt.
- **Beschreibung:** Ohne PMF (802.11w) können Angreifer Geräte gezielt vom WLAN trennen (Deauthentication).
- **Nachweise:** Capabilities: [WPA2-PSK-TKIP+CCMP][RSN-PSK-TKIP+CCMP][ESS][WPS] · Sicherheitstyp (Android): WPA2 · BSSID: 3c:a6:2f:12:34:57
- **Empfehlung:** PMF auf "optional" oder "erforderlich" setzen bzw. WPA3 verwenden. (Aufwand: ca. 15–30 Minuten)
- **Referenzen:** [BSI: Router, WLAN & VPN sicher einrichten](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html) · [Wi-Fi Alliance: Security](https://www.wi-fi.org/discover-wi-fi/security)

### [Info] Neues Gerät im Netzwerk: Tuya Smart Inc.-Gerät
- **Gerät:** Tuya Smart Inc.-Gerät (192.168.178.90)
- **Priorität:** P4 – Bei Gelegenheit (bei der nächsten Wartung) · **Status:** ✔ bestätigt
- **Begründung der Einstufung:** Gerät war in keinem früheren Scan bekannt.
- **Beschreibung:** Seit dem letzten Scan ist ein bisher unbekanntes Gerät hinzugekommen. Prüfen Sie, ob es Ihnen gehört.
- **Nachweise:** IP: 192.168.178.90 · MAC: 10:d5:61:00:00:01 · Hersteller: Tuya Smart Inc.
- **Empfehlung:** Gerät identifizieren; unbekannte Geräte im Router sperren und WLAN-Passwort ändern. (Aufwand: ca. 5–15 Minuten)

### CVE-Übersicht (310)
| CVE | Gerät | Dienst | Version | CVSS | EPSS | KEV | Exploit | Status | Fix ab |
|---|---|---|---|---|---|---|---|---|---|
| [CVE-2025-49844](https://nvd.nist.gov/vuln/detail/CVE-2025-49844) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 9.9 | 83,2 % | – | – | ● wahrscheinlich | 6.2.20 |
| [CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 100,0 % | **JA** | dokumentiert | ● wahrscheinlich | – |
| [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 100,0 % | **JA** | dokumentiert | ● wahrscheinlich | – |
| [CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 100,0 % | **JA** | dokumentiert | ● wahrscheinlich | – |
| [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 100,0 % | **JA** | dokumentiert | ● wahrscheinlich | – |
| [CVE-2021-44790](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 96,5 % | – | dokumentiert | ● wahrscheinlich | 2.4.52 |
| [CVE-2022-22720](https://nvd.nist.gov/vuln/detail/CVE-2022-22720) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 28,2 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-23943](https://nvd.nist.gov/vuln/detail/CVE-2022-23943) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 50,2 % | – | – | ● wahrscheinlich | 2.4.53 |
| [CVE-2022-31813](https://nvd.nist.gov/vuln/detail/CVE-2022-31813) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 3,5 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2023-25690](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 84,0 % | – | – | ● wahrscheinlich | – |
| [CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 2,5 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-38476](https://nvd.nist.gov/vuln/detail/CVE-2024-38476) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 41,6 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-28780](https://nvd.nist.gov/vuln/detail/CVE-2026-28780) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 1,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-29167](https://nvd.nist.gov/vuln/detail/CVE-2026-29167) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-44631](https://nvd.nist.gov/vuln/detail/CVE-2026-44631) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-56154](https://nvd.nist.gov/vuln/detail/CVE-2026-56154) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-57941](https://nvd.nist.gov/vuln/detail/CVE-2026-57941) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.8 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2021-44790](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 96,5 % | – | dokumentiert | ● wahrscheinlich | 2.4.52 |
| [CVE-2022-22720](https://nvd.nist.gov/vuln/detail/CVE-2022-22720) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 28,2 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-23943](https://nvd.nist.gov/vuln/detail/CVE-2022-23943) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 50,2 % | – | – | ● wahrscheinlich | 2.4.53 |
| [CVE-2022-31813](https://nvd.nist.gov/vuln/detail/CVE-2022-31813) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 3,5 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2023-25690](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 84,0 % | – | – | ● wahrscheinlich | – |
| [CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 2,5 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-38476](https://nvd.nist.gov/vuln/detail/CVE-2024-38476) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 41,6 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-28780](https://nvd.nist.gov/vuln/detail/CVE-2026-28780) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 1,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-29167](https://nvd.nist.gov/vuln/detail/CVE-2026-29167) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-44631](https://nvd.nist.gov/vuln/detail/CVE-2026-44631) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-56154](https://nvd.nist.gov/vuln/detail/CVE-2026-56154) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-57941](https://nvd.nist.gov/vuln/detail/CVE-2026-57941) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.8 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2017-8798](https://nvd.nist.gov/vuln/detail/CVE-2017-8798) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 9.8 | 24,0 % | – | dokumentiert | ● wahrscheinlich | – |
| [CVE-2026-97205](https://nvd.nist.gov/vuln/detail/CVE-2026-97205) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 9.8 | 0,6 % | – | – | ● wahrscheinlich | 1.30.6 |
| [CVE-2024-38475](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.1 | 100,0 % | **JA** | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-38475](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.1 | 100,0 % | **JA** | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2022-22721](https://nvd.nist.gov/vuln/detail/CVE-2022-22721) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.1 | 41,9 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-28615](https://nvd.nist.gov/vuln/detail/CVE-2022-28615) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.1 | 6,5 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2025-23048](https://nvd.nist.gov/vuln/detail/CVE-2025-23048) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.1 | 1,0 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2026-42535](https://nvd.nist.gov/vuln/detail/CVE-2026-42535) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.1 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2022-22721](https://nvd.nist.gov/vuln/detail/CVE-2022-22721) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.1 | 41,9 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-28615](https://nvd.nist.gov/vuln/detail/CVE-2022-28615) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.1 | 6,5 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2025-23048](https://nvd.nist.gov/vuln/detail/CVE-2025-23048) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.1 | 1,0 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2026-42535](https://nvd.nist.gov/vuln/detail/CVE-2026-42535) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.1 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-5720](https://nvd.nist.gov/vuln/detail/CVE-2026-5720) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 9.1 | 0,9 % | – | – | ● wahrscheinlich | 2.3.10 |
| [CVE-2022-36760](https://nvd.nist.gov/vuln/detail/CVE-2022-36760) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 9.0 | 2,0 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2022-36760](https://nvd.nist.gov/vuln/detail/CVE-2022-36760) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 9.0 | 2,0 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2022-24834](https://nvd.nist.gov/vuln/detail/CVE-2022-24834) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 41,4 % | – | – | ● wahrscheinlich | 6.0.20 |
| [CVE-2021-44224](https://nvd.nist.gov/vuln/detail/CVE-2021-44224) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.2 | 82,3 % | – | – | ● wahrscheinlich | 2.4.52 |
| [CVE-2021-44224](https://nvd.nist.gov/vuln/detail/CVE-2021-44224) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.2 | 82,3 % | – | – | ● wahrscheinlich | 2.4.52 |
| [CVE-2020-25681](https://nvd.nist.gov/vuln/detail/CVE-2020-25681) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 8.1 | 88,3 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2020-25682](https://nvd.nist.gov/vuln/detail/CVE-2020-25682) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 8.1 | 75,1 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2026-123007](https://nvd.nist.gov/vuln/detail/CVE-2026-123007) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 46,1 % | – | dokumentiert | ● wahrscheinlich | 1.30.7 |
| [CVE-2026-42945](https://nvd.nist.gov/vuln/detail/CVE-2026-42945) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 69,4 % | – | dokumentiert | ● wahrscheinlich | – |
| [CVE-2021-23017](https://nvd.nist.gov/vuln/detail/CVE-2021-23017) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.7 | 53,5 % | – | dokumentiert | ● wahrscheinlich | 1.20.1 |
| [CVE-2023-44487](https://nvd.nist.gov/vuln/detail/CVE-2023-44487) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.5 | 100,0 % | **JA** | dokumentiert | ● wahrscheinlich | – |
| [CVE-2023-50387](https://nvd.nist.gov/vuln/detail/CVE-2023-50387) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 7.5 | 100,0 % | – | – | ● wahrscheinlich | 2.90 |
| [CVE-2022-22719](https://nvd.nist.gov/vuln/detail/CVE-2022-22719) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 69,8 % | – | – | ● wahrscheinlich | – |
| [CVE-2024-27316](https://nvd.nist.gov/vuln/detail/CVE-2024-27316) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 88,8 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2024-38472](https://nvd.nist.gov/vuln/detail/CVE-2024-38472) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 69,5 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-39573](https://nvd.nist.gov/vuln/detail/CVE-2024-39573) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 35,4 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-49975](https://nvd.nist.gov/vuln/detail/CVE-2026-49975) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 31,7 % | – | dokumentiert | ● wahrscheinlich | 2.4.68 |
| [CVE-2022-22719](https://nvd.nist.gov/vuln/detail/CVE-2022-22719) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 69,8 % | – | – | ● wahrscheinlich | – |
| [CVE-2024-27316](https://nvd.nist.gov/vuln/detail/CVE-2024-27316) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 88,8 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2024-38472](https://nvd.nist.gov/vuln/detail/CVE-2024-38472) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 69,5 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-39573](https://nvd.nist.gov/vuln/detail/CVE-2024-39573) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 35,4 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-49975](https://nvd.nist.gov/vuln/detail/CVE-2026-49975) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 31,7 % | – | dokumentiert | ● wahrscheinlich | 2.4.68 |
| [CVE-2021-32761](https://nvd.nist.gov/vuln/detail/CVE-2021-32761) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 30,1 % | – | – | ● wahrscheinlich | 6.0.15 |
| [CVE-2023-38408](https://nvd.nist.gov/vuln/detail/CVE-2023-38408) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 9.8 | 79,7 % | – | dokumentiert | ◐ potenziell | 9.3 |
| [CVE-2019-0708](https://nvd.nist.gov/vuln/detail/CVE-2019-0708) | DESKTOP-ALT (192.168.178.31) | 3389/rdp | Remote Desktop (RDP) – | 9.8 | – | – | – | ◐ potenziell | – |
| [CVE-2026-60002](https://nvd.nist.gov/vuln/detail/CVE-2026-60002) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 9.4 | 0,4 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-24072](https://nvd.nist.gov/vuln/detail/CVE-2026-24072) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.8 | 0,8 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-93546](https://nvd.nist.gov/vuln/detail/CVE-2026-93546) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-24072](https://nvd.nist.gov/vuln/detail/CVE-2026-24072) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.8 | 0,8 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-93546](https://nvd.nist.gov/vuln/detail/CVE-2026-93546) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2021-21309](https://nvd.nist.gov/vuln/detail/CVE-2021-21309) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 5,0 % | – | – | ● wahrscheinlich | 6.0.11 |
| [CVE-2021-29477](https://nvd.nist.gov/vuln/detail/CVE-2021-29477) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 4,0 % | – | – | ● wahrscheinlich | 6.0.13 |
| [CVE-2021-32625](https://nvd.nist.gov/vuln/detail/CVE-2021-32625) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 4,1 % | – | – | ● wahrscheinlich | 6.0.14 |
| [CVE-2021-32626](https://nvd.nist.gov/vuln/detail/CVE-2021-32626) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 15,6 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2021-32762](https://nvd.nist.gov/vuln/detail/CVE-2021-32762) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 2,6 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2024-31449](https://nvd.nist.gov/vuln/detail/CVE-2024-31449) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 4,9 % | – | – | ● wahrscheinlich | 6.2.16 |
| [CVE-2025-46817](https://nvd.nist.gov/vuln/detail/CVE-2025-46817) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 3,9 % | – | – | ● wahrscheinlich | 6.2.20 |
| [CVE-2026-25243](https://nvd.nist.gov/vuln/detail/CVE-2026-25243) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.8 | 4,8 % | – | – | ● wahrscheinlich | 8.6.3 |
| [CVE-2025-58098](https://nvd.nist.gov/vuln/detail/CVE-2025-58098) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.3 | 1,5 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2025-58098](https://nvd.nist.gov/vuln/detail/CVE-2025-58098) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.3 | 1,5 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-27654](https://nvd.nist.gov/vuln/detail/CVE-2026-27654) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.2 | 27,6 % | – | – | ● wahrscheinlich | 1.28.3 |
| [CVE-2026-60005](https://nvd.nist.gov/vuln/detail/CVE-2026-60005) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.2 | 0,7 % | – | – | ● wahrscheinlich | 1.30.4 |
| [CVE-2026-123158](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 8.1 | 89,6 % | **JA** | dokumentiert | ◐ potenziell | 10.6 |
| [CVE-2024-38473](https://nvd.nist.gov/vuln/detail/CVE-2024-38473) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.1 | 25,9 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-73636](https://nvd.nist.gov/vuln/detail/CVE-2026-73636) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 8.1 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2024-38473](https://nvd.nist.gov/vuln/detail/CVE-2024-38473) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.1 | 25,9 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2026-73636](https://nvd.nist.gov/vuln/detail/CVE-2026-73636) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 8.1 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-113425](https://nvd.nist.gov/vuln/detail/CVE-2026-113425) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 14,9 % | – | – | ● wahrscheinlich | 1.30.7 |
| [CVE-2026-123634](https://nvd.nist.gov/vuln/detail/CVE-2026-123634) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 18,3 % | – | – | ● wahrscheinlich | 1.30.7 |
| [CVE-2026-15176](https://nvd.nist.gov/vuln/detail/CVE-2026-15176) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 1,0 % | – | – | ● wahrscheinlich | 1.30.6 |
| [CVE-2026-42055](https://nvd.nist.gov/vuln/detail/CVE-2026-42055) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 5,4 % | – | – | ● wahrscheinlich | – |
| [CVE-2026-42533](https://nvd.nist.gov/vuln/detail/CVE-2026-42533) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 6,5 % | – | – | ● wahrscheinlich | 1.30.4 |
| [CVE-2026-9256](https://nvd.nist.gov/vuln/detail/CVE-2026-9256) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 8.1 | 8,3 % | – | – | ● wahrscheinlich | 1.30.2 |
| [CVE-2026-23631](https://nvd.nist.gov/vuln/detail/CVE-2026-23631) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 8.1 | 3,1 % | – | – | ● wahrscheinlich | 8.6.3 |
| [CVE-2017-1000494](https://nvd.nist.gov/vuln/detail/CVE-2017-1000494) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 7.8 | 0,5 % | – | dokumentiert | ● wahrscheinlich | 2.0 |
| [CVE-2022-41741](https://nvd.nist.gov/vuln/detail/CVE-2022-41741) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.8 | 0,8 % | – | – | ● wahrscheinlich | – |
| [CVE-2026-27784](https://nvd.nist.gov/vuln/detail/CVE-2026-27784) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.8 | 1,2 % | – | – | ● wahrscheinlich | 1.28.3 |
| [CVE-2026-32647](https://nvd.nist.gov/vuln/detail/CVE-2026-32647) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.8 | 0,9 % | – | – | ● wahrscheinlich | 1.28.3 |
| [CVE-2022-24735](https://nvd.nist.gov/vuln/detail/CVE-2022-24735) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.8 | 2,2 % | – | dokumentiert | ● wahrscheinlich | 6.2.7 |
| [CVE-2025-32023](https://nvd.nist.gov/vuln/detail/CVE-2025-32023) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.8 | 6,5 % | – | dokumentiert | ● wahrscheinlich | 6.2.19 |
| [CVE-2017-15107](https://nvd.nist.gov/vuln/detail/CVE-2017-15107) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 7.5 | 2,6 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-0934](https://nvd.nist.gov/vuln/detail/CVE-2022-0934) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 7.5 | 2,8 % | – | – | ● wahrscheinlich | 2.87 |
| [CVE-2023-28450](https://nvd.nist.gov/vuln/detail/CVE-2023-28450) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 7.5 | 2,2 % | – | – | ● wahrscheinlich | 2.90 |
| [CVE-2006-20001](https://nvd.nist.gov/vuln/detail/CVE-2006-20001) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 3,7 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2021-41524](https://nvd.nist.gov/vuln/detail/CVE-2021-41524) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 25,1 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-26377](https://nvd.nist.gov/vuln/detail/CVE-2022-26377) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 21,1 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2022-29404](https://nvd.nist.gov/vuln/detail/CVE-2022-29404) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 6,6 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-30556](https://nvd.nist.gov/vuln/detail/CVE-2022-30556) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 5,4 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2023-27522](https://nvd.nist.gov/vuln/detail/CVE-2023-27522) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 2,1 % | – | – | ● wahrscheinlich | 2.4.56 |
| [CVE-2023-31122](https://nvd.nist.gov/vuln/detail/CVE-2023-31122) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 3,0 % | – | – | ● wahrscheinlich | 2.4.58 |
| [CVE-2024-38477](https://nvd.nist.gov/vuln/detail/CVE-2024-38477) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 3,2 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-42516](https://nvd.nist.gov/vuln/detail/CVE-2024-42516) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,8 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2024-43204](https://nvd.nist.gov/vuln/detail/CVE-2024-43204) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2024-47252](https://nvd.nist.gov/vuln/detail/CVE-2024-47252) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,8 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-49630](https://nvd.nist.gov/vuln/detail/CVE-2025-49630) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 1,3 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-53020](https://nvd.nist.gov/vuln/detail/CVE-2025-53020) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 4,9 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-55753](https://nvd.nist.gov/vuln/detail/CVE-2025-55753) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2025-59775](https://nvd.nist.gov/vuln/detail/CVE-2025-59775) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-29169](https://nvd.nist.gov/vuln/detail/CVE-2026-29169) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34059](https://nvd.nist.gov/vuln/detail/CVE-2026-34059) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34355](https://nvd.nist.gov/vuln/detail/CVE-2026-34355) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 1,2 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-34356](https://nvd.nist.gov/vuln/detail/CVE-2026-34356) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-42536](https://nvd.nist.gov/vuln/detail/CVE-2026-42536) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 1,0 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-46729](https://nvd.nist.gov/vuln/detail/CVE-2026-46729) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-48005](https://nvd.nist.gov/vuln/detail/CVE-2026-48005) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-56153](https://nvd.nist.gov/vuln/detail/CVE-2026-56153) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-56449](https://nvd.nist.gov/vuln/detail/CVE-2026-56449) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-59685](https://nvd.nist.gov/vuln/detail/CVE-2026-59685) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63045](https://nvd.nist.gov/vuln/detail/CVE-2026-63045) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63292](https://nvd.nist.gov/vuln/detail/CVE-2026-63292) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63686](https://nvd.nist.gov/vuln/detail/CVE-2026-63686) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63718](https://nvd.nist.gov/vuln/detail/CVE-2026-63718) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2006-20001](https://nvd.nist.gov/vuln/detail/CVE-2006-20001) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 3,7 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2021-41524](https://nvd.nist.gov/vuln/detail/CVE-2021-41524) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 25,1 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-26377](https://nvd.nist.gov/vuln/detail/CVE-2022-26377) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 21,1 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2022-29404](https://nvd.nist.gov/vuln/detail/CVE-2022-29404) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 6,6 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-30556](https://nvd.nist.gov/vuln/detail/CVE-2022-30556) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 5,4 % | – | – | ● wahrscheinlich | 2.4.54 |
| [CVE-2023-27522](https://nvd.nist.gov/vuln/detail/CVE-2023-27522) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 2,1 % | – | – | ● wahrscheinlich | 2.4.56 |
| [CVE-2023-31122](https://nvd.nist.gov/vuln/detail/CVE-2023-31122) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 3,0 % | – | – | ● wahrscheinlich | 2.4.58 |
| [CVE-2024-38477](https://nvd.nist.gov/vuln/detail/CVE-2024-38477) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 3,2 % | – | – | ● wahrscheinlich | 2.4.60 |
| [CVE-2024-42516](https://nvd.nist.gov/vuln/detail/CVE-2024-42516) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,8 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2024-43204](https://nvd.nist.gov/vuln/detail/CVE-2024-43204) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2024-47252](https://nvd.nist.gov/vuln/detail/CVE-2024-47252) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,8 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-49630](https://nvd.nist.gov/vuln/detail/CVE-2025-49630) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 1,3 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-53020](https://nvd.nist.gov/vuln/detail/CVE-2025-53020) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 4,9 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-55753](https://nvd.nist.gov/vuln/detail/CVE-2025-55753) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2025-59775](https://nvd.nist.gov/vuln/detail/CVE-2025-59775) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-29169](https://nvd.nist.gov/vuln/detail/CVE-2026-29169) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34059](https://nvd.nist.gov/vuln/detail/CVE-2026-34059) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34355](https://nvd.nist.gov/vuln/detail/CVE-2026-34355) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 1,2 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-34356](https://nvd.nist.gov/vuln/detail/CVE-2026-34356) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-42536](https://nvd.nist.gov/vuln/detail/CVE-2026-42536) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 1,0 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-46729](https://nvd.nist.gov/vuln/detail/CVE-2026-46729) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-48005](https://nvd.nist.gov/vuln/detail/CVE-2026-48005) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-56153](https://nvd.nist.gov/vuln/detail/CVE-2026-56153) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-56449](https://nvd.nist.gov/vuln/detail/CVE-2026-56449) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-59685](https://nvd.nist.gov/vuln/detail/CVE-2026-59685) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63045](https://nvd.nist.gov/vuln/detail/CVE-2026-63045) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63292](https://nvd.nist.gov/vuln/detail/CVE-2026-63292) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63686](https://nvd.nist.gov/vuln/detail/CVE-2026-63686) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-63718](https://nvd.nist.gov/vuln/detail/CVE-2026-63718) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2019-12108](https://nvd.nist.gov/vuln/detail/CVE-2019-12108) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 7.5 | 2,7 % | – | dokumentiert | ● wahrscheinlich | – |
| [CVE-2019-12109](https://nvd.nist.gov/vuln/detail/CVE-2019-12109) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 7.5 | 2,7 % | – | dokumentiert | ● wahrscheinlich | – |
| [CVE-2019-12111](https://nvd.nist.gov/vuln/detail/CVE-2019-12111) | router.local (192.168.178.1) | 1900/upnp | MiniUPnPd 1.9 | 7.5 | 3,4 % | – | dokumentiert | ● wahrscheinlich | – |
| [CVE-2026-118899](https://nvd.nist.gov/vuln/detail/CVE-2026-118899) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.5 | 3,8 % | – | – | ● wahrscheinlich | 1.30.7 |
| [CVE-2026-27651](https://nvd.nist.gov/vuln/detail/CVE-2026-27651) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.5 | 1,0 % | – | – | ● wahrscheinlich | 1.28.3 |
| [CVE-2021-32627](https://nvd.nist.gov/vuln/detail/CVE-2021-32627) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 3,8 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2021-32628](https://nvd.nist.gov/vuln/detail/CVE-2021-32628) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 13,0 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2021-32675](https://nvd.nist.gov/vuln/detail/CVE-2021-32675) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 16,1 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2021-32687](https://nvd.nist.gov/vuln/detail/CVE-2021-32687) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 4,1 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2021-41099](https://nvd.nist.gov/vuln/detail/CVE-2021-41099) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 3,5 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2025-21605](https://nvd.nist.gov/vuln/detail/CVE-2025-21605) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 0,9 % | – | – | ● wahrscheinlich | 6.2.18 |
| [CVE-2025-48367](https://nvd.nist.gov/vuln/detail/CVE-2025-48367) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.5 | 1,2 % | – | – | ● wahrscheinlich | 6.2.19 |
| [CVE-2025-49812](https://nvd.nist.gov/vuln/detail/CVE-2025-49812) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.4 | 0,7 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2025-49812](https://nvd.nist.gov/vuln/detail/CVE-2025-49812) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.4 | 0,7 % | – | – | ● wahrscheinlich | 2.4.64 |
| [CVE-2021-3618](https://nvd.nist.gov/vuln/detail/CVE-2021-3618) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.4 | 2,0 % | – | – | ● wahrscheinlich | 1.21.0 |
| [CVE-2026-42946](https://nvd.nist.gov/vuln/detail/CVE-2026-42946) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.4 | 0,9 % | – | – | ● wahrscheinlich | – |
| [CVE-2023-38709](https://nvd.nist.gov/vuln/detail/CVE-2023-38709) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.3 | 3,9 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2026-29168](https://nvd.nist.gov/vuln/detail/CVE-2026-29168) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-44185](https://nvd.nist.gov/vuln/detail/CVE-2026-44185) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.3 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-44186](https://nvd.nist.gov/vuln/detail/CVE-2026-44186) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-73637](https://nvd.nist.gov/vuln/detail/CVE-2026-73637) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2023-38709](https://nvd.nist.gov/vuln/detail/CVE-2023-38709) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.3 | 3,9 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2026-29168](https://nvd.nist.gov/vuln/detail/CVE-2026-29168) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-44185](https://nvd.nist.gov/vuln/detail/CVE-2026-44185) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.3 | 0,7 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-44186](https://nvd.nist.gov/vuln/detail/CVE-2026-44186) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-73637](https://nvd.nist.gov/vuln/detail/CVE-2026-73637) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2025-46818](https://nvd.nist.gov/vuln/detail/CVE-2025-46818) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.3 | 0,9 % | – | – | ● wahrscheinlich | 6.2.20 |
| [CVE-2022-41742](https://nvd.nist.gov/vuln/detail/CVE-2022-41742) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 7.1 | 1,2 % | – | – | ● wahrscheinlich | – |
| [CVE-2025-46819](https://nvd.nist.gov/vuln/detail/CVE-2025-46819) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 7.1 | 1,2 % | – | – | ● wahrscheinlich | 6.2.20 |
| [CVE-2008-3844](https://nvd.nist.gov/vuln/detail/CVE-2008-3844) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 9.3 | 2,7 % | – | – | ◐ potenziell | – |
| [CVE-2026-35385](https://nvd.nist.gov/vuln/detail/CVE-2026-35385) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 8.1 | 0,6 % | – | – | ◐ potenziell | 10.3 |
| [CVE-2026-35414](https://nvd.nist.gov/vuln/detail/CVE-2026-35414) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 8.1 | 0,2 % | – | – | ◐ potenziell | 10.3 |
| [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | DESKTOP-ALT (192.168.178.31) | 445/smb | Microsoft SMB SMB 2.1 | 8.1 | – | – | – | ◐ potenziell | – |
| [CVE-2026-106583](https://nvd.nist.gov/vuln/detail/CVE-2026-106583) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.8 | 0,2 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2024-40898](https://nvd.nist.gov/vuln/detail/CVE-2024-40898) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 1,6 % | – | – | ◐ potenziell | 2.4.62 |
| [CVE-2024-43394](https://nvd.nist.gov/vuln/detail/CVE-2024-43394) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 7.5 | 1,3 % | – | – | ◐ potenziell | 2.4.64 |
| [CVE-2024-40898](https://nvd.nist.gov/vuln/detail/CVE-2024-40898) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 1,6 % | – | – | ◐ potenziell | 2.4.62 |
| [CVE-2024-43394](https://nvd.nist.gov/vuln/detail/CVE-2024-43394) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 7.5 | 1,3 % | – | – | ◐ potenziell | 2.4.64 |
| [CVE-2026-106553](https://nvd.nist.gov/vuln/detail/CVE-2026-106553) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.5 | 0,1 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-106555](https://nvd.nist.gov/vuln/detail/CVE-2026-106555) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.5 | 0,1 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-59999](https://nvd.nist.gov/vuln/detail/CVE-2026-59999) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.5 | 0,2 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-60000](https://nvd.nist.gov/vuln/detail/CVE-2026-60000) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.5 | 0,6 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2020-15778](https://nvd.nist.gov/vuln/detail/CVE-2020-15778) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.4 | 13,7 % | – | dokumentiert | ◐ potenziell | 8.3 |
| [CVE-2021-41617](https://nvd.nist.gov/vuln/detail/CVE-2021-41617) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.0 | 1,5 % | – | – | ◐ potenziell | 8.8 |
| [CVE-2023-51767](https://nvd.nist.gov/vuln/detail/CVE-2023-51767) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 7.0 | 0,7 % | – | – | ◐ potenziell | – |
| [CVE-2019-6109](https://nvd.nist.gov/vuln/detail/CVE-2019-6109) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.8 | 3,8 % | – | – | ◐ potenziell | – |
| [CVE-2019-6110](https://nvd.nist.gov/vuln/detail/CVE-2019-6110) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.8 | 23,9 % | – | dokumentiert | ◐ potenziell | – |
| [CVE-2025-26465](https://nvd.nist.gov/vuln/detail/CVE-2025-26465) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.8 | 5,2 % | – | – | ◐ potenziell | – |
| [CVE-2025-65082](https://nvd.nist.gov/vuln/detail/CVE-2025-65082) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 6.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-33523](https://nvd.nist.gov/vuln/detail/CVE-2026-33523) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 6.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-43951](https://nvd.nist.gov/vuln/detail/CVE-2026-43951) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 6.5 | 0,5 % | – | – | ● wahrscheinlich | – |
| [CVE-2025-65082](https://nvd.nist.gov/vuln/detail/CVE-2025-65082) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 6.5 | 0,9 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-33523](https://nvd.nist.gov/vuln/detail/CVE-2026-33523) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 6.5 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-43951](https://nvd.nist.gov/vuln/detail/CVE-2026-43951) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 6.5 | 0,5 % | – | – | ● wahrscheinlich | – |
| [CVE-2026-56434](https://nvd.nist.gov/vuln/detail/CVE-2026-56434) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 6.5 | 0,5 % | – | – | ● wahrscheinlich | 1.30.4 |
| [CVE-2023-25155](https://nvd.nist.gov/vuln/detail/CVE-2023-25155) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 6.5 | 0,9 % | – | – | ● wahrscheinlich | 6.0.18 |
| [CVE-2023-28856](https://nvd.nist.gov/vuln/detail/CVE-2023-28856) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 6.5 | 1,3 % | – | – | ● wahrscheinlich | 6.0.19 |
| [CVE-2024-31228](https://nvd.nist.gov/vuln/detail/CVE-2024-31228) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 6.5 | 1,0 % | – | – | ● wahrscheinlich | 6.2.16 |
| [CVE-2023-51385](https://nvd.nist.gov/vuln/detail/CVE-2023-51385) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 19,8 % | – | – | ◐ potenziell | 9.6 |
| [CVE-2026-106552](https://nvd.nist.gov/vuln/detail/CVE-2026-106552) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 0,4 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-106585](https://nvd.nist.gov/vuln/detail/CVE-2026-106585) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 0,2 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-35387](https://nvd.nist.gov/vuln/detail/CVE-2026-35387) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 0,3 % | – | – | ◐ potenziell | 10.3 |
| [CVE-2026-59998](https://nvd.nist.gov/vuln/detail/CVE-2026-59998) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 0,2 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-60001](https://nvd.nist.gov/vuln/detail/CVE-2026-60001) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 6.5 | 0,3 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2024-24795](https://nvd.nist.gov/vuln/detail/CVE-2024-24795) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 6.3 | 2,9 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2024-24795](https://nvd.nist.gov/vuln/detail/CVE-2024-24795) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 6.3 | 2,9 % | – | – | ● wahrscheinlich | 2.4.59 |
| [CVE-2026-29170](https://nvd.nist.gov/vuln/detail/CVE-2026-29170) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 6.1 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-29170](https://nvd.nist.gov/vuln/detail/CVE-2026-29170) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 6.1 | 0,5 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2023-48795](https://nvd.nist.gov/vuln/detail/CVE-2023-48795) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.9 | – | – | – | ✔ bestätigt | – |
| [CVE-2020-25683](https://nvd.nist.gov/vuln/detail/CVE-2020-25683) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 5.9 | 88,8 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2020-25687](https://nvd.nist.gov/vuln/detail/CVE-2020-25687) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 5.9 | 94,0 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2026-12725](https://nvd.nist.gov/vuln/detail/CVE-2026-12725) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 5.9 | 0,5 % | – | – | ● wahrscheinlich | 2.93 |
| [CVE-2023-45802](https://nvd.nist.gov/vuln/detail/CVE-2023-45802) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.9 | 3,2 % | – | – | ● wahrscheinlich | 2.4.58 |
| [CVE-2023-45802](https://nvd.nist.gov/vuln/detail/CVE-2023-45802) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.9 | 3,2 % | – | – | ● wahrscheinlich | 2.4.58 |
| [CVE-2026-1642](https://nvd.nist.gov/vuln/detail/CVE-2026-1642) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 5.9 | 0,4 % | – | – | ● wahrscheinlich | 1.28.2 |
| [CVE-2021-31294](https://nvd.nist.gov/vuln/detail/CVE-2021-31294) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 5.9 | 1,3 % | – | dokumentiert | ● wahrscheinlich | 6.2.0 |
| [CVE-2019-6111](https://nvd.nist.gov/vuln/detail/CVE-2019-6111) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.9 | 58,2 % | – | dokumentiert | ◐ potenziell | – |
| [CVE-2020-14145](https://nvd.nist.gov/vuln/detail/CVE-2020-14145) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.9 | 2,9 % | – | – | ◐ potenziell | 8.4 |
| [CVE-2023-48795](https://nvd.nist.gov/vuln/detail/CVE-2023-48795) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.9 | 94,0 % | – | dokumentiert | ◐ potenziell | 9.6 |
| [CVE-2026-44119](https://nvd.nist.gov/vuln/detail/CVE-2026-44119) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.5 | 0,2 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2026-44119](https://nvd.nist.gov/vuln/detail/CVE-2026-44119) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.5 | 0,2 % | – | – | ● wahrscheinlich | 2.4.68 |
| [CVE-2022-24736](https://nvd.nist.gov/vuln/detail/CVE-2022-24736) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 5.5 | 1,5 % | – | dokumentiert | ● wahrscheinlich | 6.2.7 |
| [CVE-2022-35977](https://nvd.nist.gov/vuln/detail/CVE-2022-35977) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 5.5 | 14,1 % | – | – | ● wahrscheinlich | 6.0.17 |
| [CVE-2022-36021](https://nvd.nist.gov/vuln/detail/CVE-2022-36021) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 5.5 | 59,8 % | – | – | ● wahrscheinlich | 6.0.18 |
| [CVE-2025-66200](https://nvd.nist.gov/vuln/detail/CVE-2025-66200) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.4 | 0,7 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2025-66200](https://nvd.nist.gov/vuln/detail/CVE-2025-66200) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.4 | 0,7 % | – | – | ● wahrscheinlich | 2.4.66 |
| [CVE-2026-59995](https://nvd.nist.gov/vuln/detail/CVE-2026-59995) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.4 | 0,3 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-59996](https://nvd.nist.gov/vuln/detail/CVE-2026-59996) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.4 | 0,3 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-59997](https://nvd.nist.gov/vuln/detail/CVE-2026-59997) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.4 | 0,2 % | – | – | ◐ potenziell | 10.4 |
| [CVE-2026-12969](https://nvd.nist.gov/vuln/detail/CVE-2026-12969) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 5.3 | 0,3 % | – | – | ● wahrscheinlich | 2.93 |
| [CVE-2022-28614](https://nvd.nist.gov/vuln/detail/CVE-2022-28614) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 5,1 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-37436](https://nvd.nist.gov/vuln/detail/CVE-2022-37436) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 52,7 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2026-33007](https://nvd.nist.gov/vuln/detail/CVE-2026-33007) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-33857](https://nvd.nist.gov/vuln/detail/CVE-2026-33857) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34032](https://nvd.nist.gov/vuln/detail/CVE-2026-34032) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-58415](https://nvd.nist.gov/vuln/detail/CVE-2026-58415) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-79768](https://nvd.nist.gov/vuln/detail/CVE-2026-79768) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2022-28614](https://nvd.nist.gov/vuln/detail/CVE-2022-28614) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 5,1 % | – | – | ● wahrscheinlich | – |
| [CVE-2022-37436](https://nvd.nist.gov/vuln/detail/CVE-2022-37436) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 52,7 % | – | – | ● wahrscheinlich | 2.4.55 |
| [CVE-2026-33007](https://nvd.nist.gov/vuln/detail/CVE-2026-33007) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-33857](https://nvd.nist.gov/vuln/detail/CVE-2026-33857) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 0,4 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-34032](https://nvd.nist.gov/vuln/detail/CVE-2026-34032) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-58415](https://nvd.nist.gov/vuln/detail/CVE-2026-58415) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-79768](https://nvd.nist.gov/vuln/detail/CVE-2026-79768) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 0,5 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2019-20372](https://nvd.nist.gov/vuln/detail/CVE-2019-20372) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 5.3 | 15,0 % | – | dokumentiert | ● wahrscheinlich | 1.17.7 |
| [CVE-2026-123640](https://nvd.nist.gov/vuln/detail/CVE-2026-123640) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 5.3 | 0,7 % | – | – | ● wahrscheinlich | 1.30.7 |
| [CVE-2026-125283](https://nvd.nist.gov/vuln/detail/CVE-2026-125283) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 5.3 | 1,6 % | – | – | ● wahrscheinlich | 1.30.7 |
| [CVE-2022-28330](https://nvd.nist.gov/vuln/detail/CVE-2022-28330) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 5.3 | 3,9 % | – | – | ◐ potenziell | – |
| [CVE-2022-28330](https://nvd.nist.gov/vuln/detail/CVE-2022-28330) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 5.3 | 3,9 % | – | – | ◐ potenziell | – |
| [CVE-2016-20012](https://nvd.nist.gov/vuln/detail/CVE-2016-20012) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.3 | 5,3 % | – | dokumentiert | ◐ potenziell | – |
| [CVE-2017-15906](https://nvd.nist.gov/vuln/detail/CVE-2017-15906) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.3 | 3,4 % | – | – | ◐ potenziell | 7.6 |
| [CVE-2018-15473](https://nvd.nist.gov/vuln/detail/CVE-2018-15473) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.3 | 98,7 % | – | dokumentiert | ◐ potenziell | – |
| [CVE-2018-15919](https://nvd.nist.gov/vuln/detail/CVE-2018-15919) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.3 | 3,5 % | – | – | ◐ potenziell | – |
| [CVE-2018-20685](https://nvd.nist.gov/vuln/detail/CVE-2018-20685) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 5.3 | 3,7 % | – | – | ◐ potenziell | – |
| [CVE-2026-33006](https://nvd.nist.gov/vuln/detail/CVE-2026-33006) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 4.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-33006](https://nvd.nist.gov/vuln/detail/CVE-2026-33006) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 4.8 | 0,6 % | – | – | ● wahrscheinlich | 2.4.67 |
| [CVE-2026-42934](https://nvd.nist.gov/vuln/detail/CVE-2026-42934) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 4.8 | 0,7 % | – | – | ● wahrscheinlich | – |
| [CVE-2026-48142](https://nvd.nist.gov/vuln/detail/CVE-2026-48142) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 4.8 | 0,7 % | – | – | ● wahrscheinlich | – |
| [CVE-2026-73282](https://nvd.nist.gov/vuln/detail/CVE-2026-73282) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 4.8 | 0,2 % | – | – | ◐ potenziell | 10.5 |
| [CVE-2024-7347](https://nvd.nist.gov/vuln/detail/CVE-2024-7347) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 4.7 | 0,3 % | – | – | ● wahrscheinlich | 1.26.2 |
| [CVE-2026-42528](https://nvd.nist.gov/vuln/detail/CVE-2026-42528) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 4.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-42528](https://nvd.nist.gov/vuln/detail/CVE-2026-42528) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 4.3 | 0,6 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2025-23419](https://nvd.nist.gov/vuln/detail/CVE-2025-23419) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 4.3 | 2,8 % | – | – | ● wahrscheinlich | 1.26.3 |
| [CVE-2021-32672](https://nvd.nist.gov/vuln/detail/CVE-2021-32672) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 4.3 | 1,7 % | – | – | ● wahrscheinlich | 6.0.16 |
| [CVE-2007-2768](https://nvd.nist.gov/vuln/detail/CVE-2007-2768) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 4.3 | 8,6 % | – | – | ◐ potenziell | – |
| [CVE-2026-106586](https://nvd.nist.gov/vuln/detail/CVE-2026-106586) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 4.3 | 0,1 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2021-3448](https://nvd.nist.gov/vuln/detail/CVE-2021-3448) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 4.0 | 2,3 % | – | dokumentiert | ● wahrscheinlich | 2.85 |
| [CVE-2025-32728](https://nvd.nist.gov/vuln/detail/CVE-2025-32728) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.8 | 0,2 % | – | – | ◐ potenziell | 10.0 |
| [CVE-2019-14834](https://nvd.nist.gov/vuln/detail/CVE-2019-14834) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 3.7 | 2,5 % | – | – | ● wahrscheinlich | 2.81 |
| [CVE-2020-25684](https://nvd.nist.gov/vuln/detail/CVE-2020-25684) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 3.7 | 4,2 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2020-25685](https://nvd.nist.gov/vuln/detail/CVE-2020-25685) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 3.7 | 2,2 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2020-25686](https://nvd.nist.gov/vuln/detail/CVE-2020-25686) | router.local (192.168.178.1) | 53/dns | dnsmasq 2.78 | 3.7 | 5,5 % | – | – | ● wahrscheinlich | 2.83 |
| [CVE-2026-42356](https://nvd.nist.gov/vuln/detail/CVE-2026-42356) | router.local (192.168.178.1) | 80/http | Apache HTTP Server 2.4.49 | 3.7 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2026-42356](https://nvd.nist.gov/vuln/detail/CVE-2026-42356) | router.local (192.168.178.1) | 443/https | Apache HTTP Server 2.4.49 | 3.7 | 0,4 % | – | – | ● wahrscheinlich | 2.4.69 |
| [CVE-2025-53859](https://nvd.nist.gov/vuln/detail/CVE-2025-53859) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 3.7 | 0,5 % | – | – | ● wahrscheinlich | 1.29.1 |
| [CVE-2026-28753](https://nvd.nist.gov/vuln/detail/CVE-2026-28753) | diskstation (192.168.178.20) | 5000/http | nginx 1.16.1 | 3.7 | 0,3 % | – | – | ● wahrscheinlich | 1.28.3 |
| [CVE-2021-36368](https://nvd.nist.gov/vuln/detail/CVE-2021-36368) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.7 | 1,7 % | – | – | ◐ potenziell | 8.9 |
| [CVE-2026-106582](https://nvd.nist.gov/vuln/detail/CVE-2026-106582) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.7 | 0,2 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2023-45145](https://nvd.nist.gov/vuln/detail/CVE-2023-45145) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 3.6 | 0,4 % | – | – | ● wahrscheinlich | 6.2.14 |
| [CVE-2026-73281](https://nvd.nist.gov/vuln/detail/CVE-2026-73281) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.5 | 0,2 % | – | – | ◐ potenziell | 10.5 |
| [CVE-2022-3647](https://nvd.nist.gov/vuln/detail/CVE-2022-3647) | raspberrypi (192.168.178.60) | 6379/redis | Redis 6.0.9 | 3.3 | 0,6 % | – | dokumentiert | ● wahrscheinlich | 6.2.8 |
| [CVE-2026-106584](https://nvd.nist.gov/vuln/detail/CVE-2026-106584) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.3 | 0,1 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-106587](https://nvd.nist.gov/vuln/detail/CVE-2026-106587) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 3.3 | 0,1 % | – | – | ◐ potenziell | 10.6 |
| [CVE-2026-35388](https://nvd.nist.gov/vuln/detail/CVE-2026-35388) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 2.5 | 0,2 % | – | – | ◐ potenziell | 10.3 |
| [CVE-2026-73283](https://nvd.nist.gov/vuln/detail/CVE-2026-73283) | diskstation (192.168.178.20) | 22/ssh | OpenSSH 7.4p1 | 2.5 | 0,2 % | – | – | ◐ potenziell | 10.5 |

#### Details der wichtigsten CVEs
### [Kritisch] CVE-2025-49844 in Redis 6.0.9
- **Gerät:** raspberrypi (192.168.178.60) · Port 6379/tcp (redis)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) liegt im laut NVD betroffenen Bereich (< 6.2.20).
- **CVE:** CVE-2025-49844 · CVSS 9.9 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H · EPSS 83,2 % · KEV: nein
- **Beschreibung:** Redis is an open source, in-memory database that persists on disk. Versions 8.2.1 and below allow an authenticated user to use a specially crafted Lua script to manipulate the garbage collector, trigger a use-after-free and potentially lead to remote code execution. The problem exists in all versions of Redis with Lua scripting. This issue is fixed in version 8.2.2. To workaround this issue without patching the redis-server executable is to prevent users from executing Lua scripts. This can be done using ACL to restrict EVAL and EVALSHA commands.
- **Nachweise:** Erkannte Software: Redis 6.0.9 (Protokoll-Probe: Redis 6.0.9 (ohne Authentifizierung)) · Betroffene Versionen laut NVD: < 6.2.20; ≥ 7.0 und < 7.2.11; ≥ 7.4.0 und < 7.4.6; ≥ 8.0.0 und < 8.0.4; ≥ 8.2.0 und < 8.2.2 · CVSS 3.1: 9.9 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H · EPSS: 83,2 % (Perzentil 99,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Ja; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.60:6379/tcp (redis); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Gültiges Benutzerkonto mit geringen Rechten erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch; Auswirkungen über die verwundbare Komponente hinaus möglich (Scope changed)
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Redis auf Version 6.2.20 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Redis ≥ 6.2.20 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 6379 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 6.2.20). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Redis](https://github.com/redis/redis/security/advisories) · [NVD CVE-2025-49844](https://nvd.nist.gov/vuln/detail/CVE-2025-49844) · [CVE.org CVE-2025-49844](https://www.cve.org/CVERecord?id=CVE-2025-49844) · [https://github.com/redis/redis/commit/d5728cb5795c966c5b5b1e](https://github.com/redis/redis/commit/d5728cb5795c966c5b5b1e0f0ac576a7e69af539) · [https://github.com/redis/redis/security/advisories/GHSA-4789](https://github.com/redis/redis/security/advisories/GHSA-4789-qfc9-5f9q) · [http://www.openwall.com/lists/oss-security/2025/10/07/2](http://www.openwall.com/lists/oss-security/2025/10/07/2) · [https://github.com/redis/redis/releases/tag/8.2.2](https://github.com/redis/redis/releases/tag/8.2.2) · [https://github.com/lastvocher/redis-CVE-2025-49844](https://github.com/lastvocher/redis-CVE-2025-49844)

### [Kritisch] CVE-2021-41773 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **CVE:** CVE-2021-41773 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 100,0 % · KEV: ja (seit 2021-11-03)
- **Beschreibung:** A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: Version 2.4.49 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50383, EDB-50512
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2021-41773 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) · [CVE.org CVE-2021-41773](https://www.cve.org/CVERecord?id=CVE-2021-41773) · [http://packetstormsecurity.com/files/164418/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164418/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html) · [http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.](http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164941/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164941/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://www.openwall.com/lists/oss-security/2021/10/08/1](http://www.openwall.com/lists/oss-security/2021/10/08/1)

### [Kritisch] CVE-2021-42013 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **CVE:** CVE-2021-42013 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 100,0 % · KEV: ja (seit 2021-11-03)
- **Beschreibung:** It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: Version 2.4.49; Version 2.4.50 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50406, EDB-50446, EDB-50512
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2021-42013 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) · [CVE.org CVE-2021-42013](https://www.cve.org/CVERecord?id=CVE-2021-42013) · [http://packetstormsecurity.com/files/164501/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html) · [http://packetstormsecurity.com/files/164609/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.](http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164941/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164941/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/167397/Apache-2.4.50-Re](http://packetstormsecurity.com/files/167397/Apache-2.4.50-Remote-Code-Execution.html)

### [Kritisch] CVE-2021-41773 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **CVE:** CVE-2021-41773 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 100,0 % · KEV: ja (seit 2021-11-03)
- **Beschreibung:** A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: Version 2.4.49 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50383, EDB-50512
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2021-41773 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) · [CVE.org CVE-2021-41773](https://www.cve.org/CVERecord?id=CVE-2021-41773) · [http://packetstormsecurity.com/files/164418/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164418/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html) · [http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.](http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164941/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164941/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://www.openwall.com/lists/oss-security/2021/10/08/1](http://www.openwall.com/lists/oss-security/2021/10/08/1)

### [Kritisch] CVE-2021-42013 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (Version 2.4.49).
- **CVE:** CVE-2021-42013 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 100,0 % · KEV: ja (seit 2021-11-03)
- **Beschreibung:** It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: Version 2.4.49; Version 2.4.50 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2021-11-03 – bekannt aus Ransomware-Kampagnen · Exploit-DB: EDB-50406, EDB-50446, EDB-50512
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2021-42013 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 2.4.49). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) · [CVE.org CVE-2021-42013](https://www.cve.org/CVERecord?id=CVE-2021-42013) · [http://packetstormsecurity.com/files/164501/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164501/Apache-HTTP-Server-2.4.50-Path-Traversal-Code-Execution.html) · [http://packetstormsecurity.com/files/164609/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164609/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.](http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/164941/Apache-HTTP-Serv](http://packetstormsecurity.com/files/164941/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html) · [http://packetstormsecurity.com/files/167397/Apache-2.4.50-Re](http://packetstormsecurity.com/files/167397/Apache-2.4.50-Remote-Code-Execution.html)

### [Kritisch] CVE-2021-44790 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.52).
- **CVE:** CVE-2021-44790 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 96,5 % · KEV: nein
- **Beschreibung:** A carefully crafted request body can cause a buffer overflow in the mod_lua multipart parser (r:parsebody() called from Lua scripts). The Apache httpd team is not aware of an exploit for the vulnerabilty though it might be possible to craft one. This issue affects Apache HTTP Server 2.4.51 and earlier.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 96,5 % (Perzentil 99,9 %) · Exploit-DB: EDB-51193
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.52 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.52 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-44790](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) · [CVE.org CVE-2021-44790](https://www.cve.org/CVERecord?id=CVE-2021-44790) · [http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buf](http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [https://www.oracle.com/security-alerts/cpujan2022.html](https://www.oracle.com/security-alerts/cpujan2022.html) · [http://httpd.apache.org/security/vulnerabilities_24.html](http://httpd.apache.org/security/vulnerabilities_24.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33)

### [Kritisch] CVE-2022-22720 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≤ 2.4.52).
- **CVE:** CVE-2022-22720 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 28,2 % · KEV: nein
- **Beschreibung:** Apache HTTP Server 2.4.52 and earlier fails to close inbound connection when errors are encountered discarding the request body, exposing the server to HTTP Request Smuggling
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≤ 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 28,2 % (Perzentil 98,1 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2022-22720 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≤ 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-22720](https://nvd.nist.gov/vuln/detail/CVE-2022-22720) · [CVE.org CVE-2022-22720](https://www.cve.org/CVERecord?id=CVE-2022-22720) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33) · [http://seclists.org/fulldisclosure/2022/May/35](http://seclists.org/fulldisclosure/2022/May/35) · [http://seclists.org/fulldisclosure/2022/May/38](http://seclists.org/fulldisclosure/2022/May/38) · [http://www.openwall.com/lists/oss-security/2022/03/14/3](http://www.openwall.com/lists/oss-security/2022/03/14/3)

### [Kritisch] CVE-2022-23943 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.53).
- **CVE:** CVE-2022-23943 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 50,2 % · KEV: nein
- **Beschreibung:** Out-of-bounds Write vulnerability in mod_sed of Apache HTTP Server allows an attacker to overwrite heap memory with possibly attacker provided data. This issue affects Apache HTTP Server 2.4 version 2.4.52 and prior versions.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.53 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 50,2 % (Perzentil 98,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.53 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.53 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.53). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-23943](https://nvd.nist.gov/vuln/detail/CVE-2022-23943) · [CVE.org CVE-2022-23943](https://www.cve.org/CVERecord?id=CVE-2022-23943) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://www.openwall.com/lists/oss-security/2022/03/14/1](http://www.openwall.com/lists/oss-security/2022/03/14/1) · [https://lists.debian.org/debian-lts-announce/2022/03/msg0003](https://lists.debian.org/debian-lts-announce/2022/03/msg00033.html) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/RGWILBORT67SHMSLYSQZG2NMXGCMPUZO/) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/X73C35MMMZGBVPQQCH7LQZUMYZNQA5FO/)

### [Kritisch] CVE-2022-31813 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.54).
- **CVE:** CVE-2022-31813 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 3,5 % · KEV: nein
- **Beschreibung:** Apache HTTP Server 2.4.53 and earlier may not send the X-Forwarded-* headers to the origin server based on client side Connection header hop-by-hop mechanism. This may be used to bypass IP based authentication on the origin server/application.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.54 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 3,5 % (Perzentil 89,6 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.54 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.54 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.54). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-31813](https://nvd.nist.gov/vuln/detail/CVE-2022-31813) · [CVE.org CVE-2022-31813](https://www.cve.org/CVERecord?id=CVE-2022-31813) · [http://www.openwall.com/lists/oss-security/2022/06/08/8](http://www.openwall.com/lists/oss-security/2022/06/08/8) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/7QUGG2QZWHTITMABFLVXA4DNYUOTPWYQ/) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/YPY2BLEVJWFH34AX77ZJPLD2OOBYR6ND/) · [https://security.gentoo.org/glsa/202208-20](https://security.gentoo.org/glsa/202208-20) · [https://security.netapp.com/advisory/ntap-20220624-0005/](https://security.netapp.com/advisory/ntap-20220624-0005/)

### [Kritisch] CVE-2023-25690 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und ≤ 2.4.55).
- **CVE:** CVE-2023-25690 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 84,0 % · KEV: nein
- **Beschreibung:** Some mod_proxy configurations on Apache HTTP Server versions 2.4.0 through 2.4.55 allow a HTTP Request Smuggling attack.     Configurations are affected when mod_proxy is enabled along with some form of RewriteRule  or ProxyPassMatch in which a non-specific pattern matches  some portion of the user-supplied request-target (URL) data and is then  re-inserted into the proxied request-target using variable  substitution. For example, something like:     RewriteEngine on RewriteRule "^/here/(.*)" "http://example.com:8080/elsewhere?$1"; [P] ProxyPassReverse /here/ http://example.com:8080/   Request splitting/smuggling could result in bypass of access controls in the proxy server, proxying unintended URLs to existing origin servers, and cache poisoning. Users are recommended to update to at least version 2.4.56 of Apache HTTP Server.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und ≤ 2.4.55 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 84,0 % (Perzentil 99,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2023-25690 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und ≤ 2.4.55). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2023-25690](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) · [CVE.org CVE-2023-25690](https://www.cve.org/CVERecord?id=CVE-2023-25690) · [http://packetstormsecurity.com/files/176334/Apache-2.4.55-mo](http://packetstormsecurity.com/files/176334/Apache-2.4.55-mod_proxy-HTTP-Request-Smuggling.html) · [https://lists.debian.org/debian-lts-announce/2023/04/msg0002](https://lists.debian.org/debian-lts-announce/2023/04/msg00028.html) · [https://security.gentoo.org/glsa/202309-01](https://security.gentoo.org/glsa/202309-01)

### [Kritisch] CVE-2024-38474 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38474 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 2,5 % · KEV: nein
- **Beschreibung:** Substitution encoding issue in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows attacker to execute scripts in directories permitted by the configuration but not directly reachable by any URL or source disclosure of scripts meant to only to be executed as CGI.  Users are recommended to upgrade to version 2.4.60, which fixes this issue.  Some RewriteRules that capture and substitute unsafely will now fail unless rewrite flag "UnsafeAllow3F" is specified.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 2,5 % (Perzentil 84,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) · [CVE.org CVE-2024-38474](https://www.cve.org/CVERecord?id=CVE-2024-38474) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/7](http://www.openwall.com/lists/oss-security/2024/07/01/7)

### [Kritisch] CVE-2024-38476 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38476 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 41,6 % · KEV: nein
- **Beschreibung:** Vulnerability in core of Apache HTTP Server 2.4.59 and earlier are vulnerably to information disclosure, SSRF or local script execution via backend applications whose response headers are malicious or exploitable.  Users are recommended to upgrade to version 2.4.60, which fixes this issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 41,6 % (Perzentil 98,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38476](https://nvd.nist.gov/vuln/detail/CVE-2024-38476) · [CVE.org CVE-2024-38476](https://www.cve.org/CVERecord?id=CVE-2024-38476) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/9](http://www.openwall.com/lists/oss-security/2024/07/01/9) · [http://seclists.org/fulldisclosure/2024/Oct/11](http://seclists.org/fulldisclosure/2024/Oct/11)

### [Kritisch] CVE-2026-28780 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.67).
- **CVE:** CVE-2026-28780 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 1,4 % · KEV: nein
- **Beschreibung:** Heap-based Buffer Overflow vulnerability in mod_proxy_ajp of Apache HTTP Server. If mod_proxy_ajp connects to a malicious AJP server this AJP server can send a malicious AJP message back to mod_proxy_ajp and cause it to write 4 attacker controlled bytes after the end of a heap based buffer.  This issue affects Apache HTTP Server: through 2.4.66.  Users are recommended to upgrade to version 2.4.67, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.67 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 1,4 % (Perzentil 72,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.67 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.67 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.67). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-28780](https://nvd.nist.gov/vuln/detail/CVE-2026-28780) · [CVE.org CVE-2026-28780](https://www.cve.org/CVERecord?id=CVE-2026-28780) · [http://www.openwall.com/lists/oss-security/2026/05/05/9](http://www.openwall.com/lists/oss-security/2026/05/05/9) · [https://access.redhat.com/errata/RHSA-2026:21391](https://access.redhat.com/errata/RHSA-2026:21391) · [https://access.redhat.com/errata/RHSA-2026:21433](https://access.redhat.com/errata/RHSA-2026:21433) · [https://access.redhat.com/errata/RHSA-2026:22140](https://access.redhat.com/errata/RHSA-2026:22140) · [https://access.redhat.com/errata/RHSA-2026:27200](https://access.redhat.com/errata/RHSA-2026:27200)

### [Kritisch] CVE-2026-29167 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.68).
- **CVE:** CVE-2026-29167 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,7 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server with mod_ldap in per-directory configuration  This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.  Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.68 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,7 % (Perzentil 54,0 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.68 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.68 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.68). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-29167](https://nvd.nist.gov/vuln/detail/CVE-2026-29167) · [CVE.org CVE-2026-29167](https://www.cve.org/CVERecord?id=CVE-2026-29167) · [http://www.openwall.com/lists/oss-security/2026/06/08/4](http://www.openwall.com/lists/oss-security/2026/06/08/4) · [http://www.openwall.com/lists/oss-security/2026/06/09/1](http://www.openwall.com/lists/oss-security/2026/06/09/1)

### [Kritisch] CVE-2026-44631 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.68).
- **CVE:** CVE-2026-44631 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,5 % · KEV: nein
- **Beschreibung:** Buffer Underwrite vulnerability in Apache HTTP Server on crafted regular expressions in the configuration.  This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.  Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.68 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,5 % (Perzentil 44,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.68 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.68 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.68). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-44631](https://nvd.nist.gov/vuln/detail/CVE-2026-44631) · [CVE.org CVE-2026-44631](https://www.cve.org/CVERecord?id=CVE-2026-44631) · [http://www.openwall.com/lists/oss-security/2026/06/08/14](http://www.openwall.com/lists/oss-security/2026/06/08/14)

### [Kritisch] CVE-2026-56154 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-56154 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,6 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server's mod_rewrite when using lookahead (%{LA-U:HTTP:...})    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 47,8 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-56154](https://nvd.nist.gov/vuln/detail/CVE-2026-56154) · [CVE.org CVE-2026-56154](https://www.cve.org/CVERecord?id=CVE-2026-56154) · [http://www.openwall.com/lists/oss-security/2026/10/01/17](http://www.openwall.com/lists/oss-security/2026/10/01/17)

### [Kritisch] CVE-2026-57941 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-57941 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,6 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server's mod_http2 via shared session->bbtmp re-entrancy    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 52,4 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-57941](https://nvd.nist.gov/vuln/detail/CVE-2026-57941) · [CVE.org CVE-2026-57941](https://www.cve.org/CVERecord?id=CVE-2026-57941) · [http://www.openwall.com/lists/oss-security/2026/10/01/19](http://www.openwall.com/lists/oss-security/2026/10/01/19)

### [Kritisch] CVE-2026-59797 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-59797 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,5 % · KEV: nein
- **Beschreibung:** Improper Privilege Management vulnerability in Apache HTTP Server's mod_ssl via SSLRequire and file-related expressions.    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,5 % (Perzentil 45,3 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797) · [CVE.org CVE-2026-59797](https://www.cve.org/CVERecord?id=CVE-2026-59797) · [http://www.openwall.com/lists/oss-security/2026/10/01/22](http://www.openwall.com/lists/oss-security/2026/10/01/22)

### [Kritisch] CVE-2021-44790 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (< 2.4.52).
- **CVE:** CVE-2021-44790 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 96,5 % · KEV: nein
- **Beschreibung:** A carefully crafted request body can cause a buffer overflow in the mod_lua multipart parser (r:parsebody() called from Lua scripts). The Apache httpd team is not aware of an exploit for the vulnerabilty though it might be possible to craft one. This issue affects Apache HTTP Server 2.4.51 and earlier.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: < 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 96,5 % (Perzentil 99,9 %) · Exploit-DB: EDB-51193
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.52 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.52 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2021-44790](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) · [CVE.org CVE-2021-44790](https://www.cve.org/CVERecord?id=CVE-2021-44790) · [http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buf](http://packetstormsecurity.com/files/171631/Apache-2.4.x-Buffer-Overflow.html) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [https://www.oracle.com/security-alerts/cpujan2022.html](https://www.oracle.com/security-alerts/cpujan2022.html) · [http://httpd.apache.org/security/vulnerabilities_24.html](http://httpd.apache.org/security/vulnerabilities_24.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33)

### [Kritisch] CVE-2022-22720 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≤ 2.4.52).
- **CVE:** CVE-2022-22720 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 28,2 % · KEV: nein
- **Beschreibung:** Apache HTTP Server 2.4.52 and earlier fails to close inbound connection when errors are encountered discarding the request body, exposing the server to HTTP Request Smuggling
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≤ 2.4.52 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 28,2 % (Perzentil 98,1 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2022-22720 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≤ 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-22720](https://nvd.nist.gov/vuln/detail/CVE-2022-22720) · [CVE.org CVE-2022-22720](https://www.cve.org/CVERecord?id=CVE-2022-22720) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33) · [http://seclists.org/fulldisclosure/2022/May/35](http://seclists.org/fulldisclosure/2022/May/35) · [http://seclists.org/fulldisclosure/2022/May/38](http://seclists.org/fulldisclosure/2022/May/38) · [http://www.openwall.com/lists/oss-security/2022/03/14/3](http://www.openwall.com/lists/oss-security/2022/03/14/3)

### [Kritisch] CVE-2022-23943 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.53).
- **CVE:** CVE-2022-23943 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 50,2 % · KEV: nein
- **Beschreibung:** Out-of-bounds Write vulnerability in mod_sed of Apache HTTP Server allows an attacker to overwrite heap memory with possibly attacker provided data. This issue affects Apache HTTP Server 2.4 version 2.4.52 and prior versions.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.53 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 50,2 % (Perzentil 98,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.53 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.53 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.53). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-23943](https://nvd.nist.gov/vuln/detail/CVE-2022-23943) · [CVE.org CVE-2022-23943](https://www.cve.org/CVERecord?id=CVE-2022-23943) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://www.openwall.com/lists/oss-security/2022/03/14/1](http://www.openwall.com/lists/oss-security/2022/03/14/1) · [https://lists.debian.org/debian-lts-announce/2022/03/msg0003](https://lists.debian.org/debian-lts-announce/2022/03/msg00033.html) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/RGWILBORT67SHMSLYSQZG2NMXGCMPUZO/) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/X73C35MMMZGBVPQQCH7LQZUMYZNQA5FO/)

### [Kritisch] CVE-2022-31813 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (< 2.4.54).
- **CVE:** CVE-2022-31813 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 3,5 % · KEV: nein
- **Beschreibung:** Apache HTTP Server 2.4.53 and earlier may not send the X-Forwarded-* headers to the origin server based on client side Connection header hop-by-hop mechanism. This may be used to bypass IP based authentication on the origin server/application.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: < 2.4.54 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 3,5 % (Perzentil 89,6 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.54 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.54 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.54). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-31813](https://nvd.nist.gov/vuln/detail/CVE-2022-31813) · [CVE.org CVE-2022-31813](https://www.cve.org/CVERecord?id=CVE-2022-31813) · [http://www.openwall.com/lists/oss-security/2022/06/08/8](http://www.openwall.com/lists/oss-security/2022/06/08/8) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/7QUGG2QZWHTITMABFLVXA4DNYUOTPWYQ/) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/YPY2BLEVJWFH34AX77ZJPLD2OOBYR6ND/) · [https://security.gentoo.org/glsa/202208-20](https://security.gentoo.org/glsa/202208-20) · [https://security.netapp.com/advisory/ntap-20220624-0005/](https://security.netapp.com/advisory/ntap-20220624-0005/)

### [Kritisch] CVE-2023-25690 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und ≤ 2.4.55).
- **CVE:** CVE-2023-25690 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 84,0 % · KEV: nein
- **Beschreibung:** Some mod_proxy configurations on Apache HTTP Server versions 2.4.0 through 2.4.55 allow a HTTP Request Smuggling attack.     Configurations are affected when mod_proxy is enabled along with some form of RewriteRule  or ProxyPassMatch in which a non-specific pattern matches  some portion of the user-supplied request-target (URL) data and is then  re-inserted into the proxied request-target using variable  substitution. For example, something like:     RewriteEngine on RewriteRule "^/here/(.*)" "http://example.com:8080/elsewhere?$1"; [P] ProxyPassReverse /here/ http://example.com:8080/   Request splitting/smuggling could result in bypass of access controls in the proxy server, proxying unintended URLs to existing origin servers, and cache poisoning. Users are recommended to update to at least version 2.4.56 of Apache HTTP Server.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und ≤ 2.4.55 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 84,0 % (Perzentil 99,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2023-25690 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und ≤ 2.4.55). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2023-25690](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) · [CVE.org CVE-2023-25690](https://www.cve.org/CVERecord?id=CVE-2023-25690) · [http://packetstormsecurity.com/files/176334/Apache-2.4.55-mo](http://packetstormsecurity.com/files/176334/Apache-2.4.55-mod_proxy-HTTP-Request-Smuggling.html) · [https://lists.debian.org/debian-lts-announce/2023/04/msg0002](https://lists.debian.org/debian-lts-announce/2023/04/msg00028.html) · [https://security.gentoo.org/glsa/202309-01](https://security.gentoo.org/glsa/202309-01)

### [Kritisch] CVE-2024-38474 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38474 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 2,5 % · KEV: nein
- **Beschreibung:** Substitution encoding issue in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows attacker to execute scripts in directories permitted by the configuration but not directly reachable by any URL or source disclosure of scripts meant to only to be executed as CGI.  Users are recommended to upgrade to version 2.4.60, which fixes this issue.  Some RewriteRules that capture and substitute unsafely will now fail unless rewrite flag "UnsafeAllow3F" is specified.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 2,5 % (Perzentil 84,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) · [CVE.org CVE-2024-38474](https://www.cve.org/CVERecord?id=CVE-2024-38474) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/7](http://www.openwall.com/lists/oss-security/2024/07/01/7)

### [Kritisch] CVE-2024-38476 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38476 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 41,6 % · KEV: nein
- **Beschreibung:** Vulnerability in core of Apache HTTP Server 2.4.59 and earlier are vulnerably to information disclosure, SSRF or local script execution via backend applications whose response headers are malicious or exploitable.  Users are recommended to upgrade to version 2.4.60, which fixes this issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 41,6 % (Perzentil 98,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38476](https://nvd.nist.gov/vuln/detail/CVE-2024-38476) · [CVE.org CVE-2024-38476](https://www.cve.org/CVERecord?id=CVE-2024-38476) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/9](http://www.openwall.com/lists/oss-security/2024/07/01/9) · [http://seclists.org/fulldisclosure/2024/Oct/11](http://seclists.org/fulldisclosure/2024/Oct/11)

### [Kritisch] CVE-2026-28780 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (< 2.4.67).
- **CVE:** CVE-2026-28780 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 1,4 % · KEV: nein
- **Beschreibung:** Heap-based Buffer Overflow vulnerability in mod_proxy_ajp of Apache HTTP Server. If mod_proxy_ajp connects to a malicious AJP server this AJP server can send a malicious AJP message back to mod_proxy_ajp and cause it to write 4 attacker controlled bytes after the end of a heap based buffer.  This issue affects Apache HTTP Server: through 2.4.66.  Users are recommended to upgrade to version 2.4.67, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: < 2.4.67 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 1,4 % (Perzentil 72,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.67 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.67 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.67). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-28780](https://nvd.nist.gov/vuln/detail/CVE-2026-28780) · [CVE.org CVE-2026-28780](https://www.cve.org/CVERecord?id=CVE-2026-28780) · [http://www.openwall.com/lists/oss-security/2026/05/05/9](http://www.openwall.com/lists/oss-security/2026/05/05/9) · [https://access.redhat.com/errata/RHSA-2026:21391](https://access.redhat.com/errata/RHSA-2026:21391) · [https://access.redhat.com/errata/RHSA-2026:21433](https://access.redhat.com/errata/RHSA-2026:21433) · [https://access.redhat.com/errata/RHSA-2026:22140](https://access.redhat.com/errata/RHSA-2026:22140) · [https://access.redhat.com/errata/RHSA-2026:27200](https://access.redhat.com/errata/RHSA-2026:27200)

### [Kritisch] CVE-2026-29167 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.68).
- **CVE:** CVE-2026-29167 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,7 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server with mod_ldap in per-directory configuration  This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.  Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.68 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,7 % (Perzentil 54,0 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.68 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.68 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.68). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-29167](https://nvd.nist.gov/vuln/detail/CVE-2026-29167) · [CVE.org CVE-2026-29167](https://www.cve.org/CVERecord?id=CVE-2026-29167) · [http://www.openwall.com/lists/oss-security/2026/06/08/4](http://www.openwall.com/lists/oss-security/2026/06/08/4) · [http://www.openwall.com/lists/oss-security/2026/06/09/1](http://www.openwall.com/lists/oss-security/2026/06/09/1)

### [Kritisch] CVE-2026-44631 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.68).
- **CVE:** CVE-2026-44631 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,5 % · KEV: nein
- **Beschreibung:** Buffer Underwrite vulnerability in Apache HTTP Server on crafted regular expressions in the configuration.  This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.  Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.68 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,5 % (Perzentil 44,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.68 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.68 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.68). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-44631](https://nvd.nist.gov/vuln/detail/CVE-2026-44631) · [CVE.org CVE-2026-44631](https://www.cve.org/CVERecord?id=CVE-2026-44631) · [http://www.openwall.com/lists/oss-security/2026/06/08/14](http://www.openwall.com/lists/oss-security/2026/06/08/14)

### [Kritisch] CVE-2026-56154 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-56154 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,6 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server's mod_rewrite when using lookahead (%{LA-U:HTTP:...})    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 47,8 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-56154](https://nvd.nist.gov/vuln/detail/CVE-2026-56154) · [CVE.org CVE-2026-56154](https://www.cve.org/CVERecord?id=CVE-2026-56154) · [http://www.openwall.com/lists/oss-security/2026/10/01/17](http://www.openwall.com/lists/oss-security/2026/10/01/17)

### [Kritisch] CVE-2026-57941 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-57941 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,6 % · KEV: nein
- **Beschreibung:** Use After Free vulnerability in Apache HTTP Server's mod_http2 via shared session->bbtmp re-entrancy    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 52,4 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-57941](https://nvd.nist.gov/vuln/detail/CVE-2026-57941) · [CVE.org CVE-2026-57941](https://www.cve.org/CVERecord?id=CVE-2026-57941) · [http://www.openwall.com/lists/oss-security/2026/10/01/19](http://www.openwall.com/lists/oss-security/2026/10/01/19)

### [Kritisch] CVE-2026-59797 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.69).
- **CVE:** CVE-2026-59797 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,5 % · KEV: nein
- **Beschreibung:** Improper Privilege Management vulnerability in Apache HTTP Server's mod_ssl via SSLRequire and file-related expressions.    This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.69 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,5 % (Perzentil 45,3 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.69 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.69 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.69). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797) · [CVE.org CVE-2026-59797](https://www.cve.org/CVERecord?id=CVE-2026-59797) · [http://www.openwall.com/lists/oss-security/2026/10/01/22](http://www.openwall.com/lists/oss-security/2026/10/01/22)

### [Kritisch] CVE-2017-8798 in MiniUPnPd 1.9
- **Gerät:** router.local (192.168.178.1) · Port 1900/udp (upnp)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) liegt im laut NVD betroffenen Bereich (Version 1.9).
- **CVE:** CVE-2017-8798 · CVSS 9.8 CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 24,0 % · KEV: nein
- **Beschreibung:** Integer signedness error in MiniUPnP MiniUPnPc v1.4.20101221 through v2.0 allows remote attackers to cause a denial of service or possibly have unspecified other impact.
- **Nachweise:** Erkannte Software: MiniUPnPd 1.9 (Protokoll-Probe: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9) · Betroffene Versionen laut NVD: Version 1.4; Version 1.5; Version 1.7; Version 1.8; Version 1.9; Version 2.0 · CVSS 3.0: 9.8 CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 24,0 % (Perzentil 97,9 %) · Exploit-DB: EDB-43501
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ja; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:1900/udp (upnp); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** MiniUPnPd auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2017-8798 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 1900 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (Version 1.4). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: MiniUPnPd](https://miniupnp.tuxfamily.org/) · [NVD CVE-2017-8798](https://nvd.nist.gov/vuln/detail/CVE-2017-8798) · [CVE.org CVE-2017-8798](https://www.cve.org/CVERecord?id=CVE-2017-8798) · [https://github.com/tintinweb/pub/tree/master/pocs/cve-2017-8](https://github.com/tintinweb/pub/tree/master/pocs/cve-2017-8798) · [http://miniupnp.free.fr/files/changelog.php?file=miniupnpc-2](http://miniupnp.free.fr/files/changelog.php?file=miniupnpc-2.0.20170509.tar.gz) · [https://lists.debian.org/debian-lts-announce/2020/04/msg0002](https://lists.debian.org/debian-lts-announce/2020/04/msg00027.html)

### [Kritisch] CVE-2026-97205 in nginx 1.16.1
- **Gerät:** diskstation (192.168.178.20) · Port 5000/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 1.16.1 (Protokoll-Probe: nginx/1.16.1) liegt im laut NVD betroffenen Bereich (≥ 0.8.11 und < 1.30.6).
- **CVE:** CVE-2026-97205 · CVSS 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS 0,6 % · KEV: nein
- **Beschreibung:** NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_core_module module. When asynchronous file I/O (AIO) is enabled in certain configurations, processing a Server Side Includes (SSI) page containing “include virtual” commands may trigger a Use-After-Free (UAF) in the NGINX worker process. This may cause memory corruption or a worker process crash. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Impact: This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system, corrupt its memory, or possibly trigger code execution. There is no control plane exposure; this is a data plane issue only.     Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.
- **Nachweise:** Erkannte Software: nginx 1.16.1 (Protokoll-Probe: nginx/1.16.1) · Betroffene Versionen laut NVD: ≥ 0.8.11 und < 1.30.6; ≥ 1.31.0 und < 1.31.7 · CVSS 3.1: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · EPSS: 0,6 % (Perzentil 49,2 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.20:5000/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** nginx auf Version 1.30.6 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf nginx ≥ 1.30.6 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 5000 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 0.8.11 und < 1.30.6). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: nginx](https://nginx.org/en/security_advisories.html) · [NVD CVE-2026-97205](https://nvd.nist.gov/vuln/detail/CVE-2026-97205) · [CVE.org CVE-2026-97205](https://www.cve.org/CVERecord?id=CVE-2026-97205) · [https://my.f5.com/manage/s/article/K000162608](https://my.f5.com/manage/s/article/K000162608)

### [Kritisch] CVE-2024-38475 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38475 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS 100,0 % · KEV: ja (seit 2025-05-01)
- **Beschreibung:** Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows an attacker to map URLs to filesystem locations that are permitted to be served by the server but are not intentionally/directly reachable by any URL, resulting in code execution or source code disclosure.   Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected.  Some unsafe RewiteRules will be broken by this change and the rewrite flag "UnsafePrefixStat" can be used to opt back in once ensuring the substitution is appropriately constrained.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2025-05-01
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: keine
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38475](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) · [CVE.org CVE-2024-38475](https://www.cve.org/CVERecord?id=CVE-2024-38475) · [https://github.com/apache/httpd/commit/9a6157d1e2f7ab1596302](https://github.com/apache/httpd/commit/9a6157d1e2f7ab15963020381054b48782bc18cf) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/8](http://www.openwall.com/lists/oss-security/2024/07/01/8) · [https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0018) · [https://www.blackhat.com/us-24/briefings/schedule/index.html](https://www.blackhat.com/us-24/briefings/schedule/index.html#confusion-attacks-exploiting-hidden-semantic-ambiguity-in-apache-http-server-pre-recorded-40227)

### [Kritisch] CVE-2024-38475 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≥ 2.4.0 und < 2.4.60).
- **CVE:** CVE-2024-38475 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS 100,0 % · KEV: ja (seit 2025-05-01)
- **Beschreibung:** Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows an attacker to map URLs to filesystem locations that are permitted to be served by the server but are not intentionally/directly reachable by any URL, resulting in code execution or source code disclosure.   Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected.  Some unsafe RewiteRules will be broken by this change and the rewrite flag "UnsafePrefixStat" can be used to opt back in once ensuring the substitution is appropriately constrained.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≥ 2.4.0 und < 2.4.60 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS: 100,0 % (Perzentil 100,0 %) · CISA KEV seit 2025-05-01
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: ja; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: keine
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.60 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.60 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.0 und < 2.4.60). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2024-38475](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) · [CVE.org CVE-2024-38475](https://www.cve.org/CVERecord?id=CVE-2024-38475) · [https://github.com/apache/httpd/commit/9a6157d1e2f7ab1596302](https://github.com/apache/httpd/commit/9a6157d1e2f7ab15963020381054b48782bc18cf) · [https://security.netapp.com/advisory/ntap-20240712-0001/](https://security.netapp.com/advisory/ntap-20240712-0001/) · [http://www.openwall.com/lists/oss-security/2024/07/01/8](http://www.openwall.com/lists/oss-security/2024/07/01/8) · [https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0018) · [https://www.blackhat.com/us-24/briefings/schedule/index.html](https://www.blackhat.com/us-24/briefings/schedule/index.html#confusion-attacks-exploiting-hidden-semantic-ambiguity-in-apache-http-server-pre-recorded-40227)

### [Kritisch] CVE-2022-22721 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≤ 2.4.52).
- **CVE:** CVE-2022-22721 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS 41,9 % · KEV: nein
- **Beschreibung:** If LimitXMLRequestBody is set to allow request bodies larger than 350MB (defaults to 1M) on 32 bit systems an integer overflow happens which later causes out of bounds writes. This issue affects Apache HTTP Server 2.4.52 and earlier.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≤ 2.4.52 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS: 41,9 % (Perzentil 98,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: keine; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2022-22721 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≤ 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-22721](https://nvd.nist.gov/vuln/detail/CVE-2022-22721) · [CVE.org CVE-2022-22721](https://www.cve.org/CVERecord?id=CVE-2022-22721) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33) · [http://seclists.org/fulldisclosure/2022/May/35](http://seclists.org/fulldisclosure/2022/May/35) · [http://seclists.org/fulldisclosure/2022/May/38](http://seclists.org/fulldisclosure/2022/May/38) · [http://www.openwall.com/lists/oss-security/2022/03/14/2](http://www.openwall.com/lists/oss-security/2022/03/14/2)

### [Kritisch] CVE-2022-28615 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.54).
- **CVE:** CVE-2022-28615 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H · EPSS 6,5 % · KEV: nein
- **Beschreibung:** Apache HTTP Server 2.4.53 and earlier may crash or disclose information due to a read beyond bounds in ap_strcmp_match() when provided with an extremely large input buffer. While no code distributed with the server can be coerced into such a call, third-party modules or lua scripts that use ap_strcmp_match() may hypothetically be affected.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.54 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H · EPSS: 6,5 % (Perzentil 93,9 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: keine; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.54 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.54 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.54). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-28615](https://nvd.nist.gov/vuln/detail/CVE-2022-28615) · [CVE.org CVE-2022-28615](https://www.cve.org/CVERecord?id=CVE-2022-28615) · [http://www.openwall.com/lists/oss-security/2022/06/08/9](http://www.openwall.com/lists/oss-security/2022/06/08/9) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/7QUGG2QZWHTITMABFLVXA4DNYUOTPWYQ/) · [https://lists.fedoraproject.org/archives/list/package-announ](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/YPY2BLEVJWFH34AX77ZJPLD2OOBYR6ND/) · [https://security.gentoo.org/glsa/202208-20](https://security.gentoo.org/glsa/202208-20) · [https://security.netapp.com/advisory/ntap-20220624-0005/](https://security.netapp.com/advisory/ntap-20220624-0005/)

### [Kritisch] CVE-2025-23048 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (≥ 2.4.35 und < 2.4.64).
- **CVE:** CVE-2025-23048 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS 1,0 % · KEV: nein
- **Beschreibung:** In some mod_ssl configurations on Apache HTTP Server 2.4.35 through to 2.4.63, an access control bypass by trusted clients is possible using TLS 1.3 session resumption.  Configurations are affected when mod_ssl is configured for multiple virtual hosts, with each restricted to a different set of trusted client certificates (for example with a different SSLCACertificateFile/Path setting). In such a case, a client trusted to access one virtual host may be able to access another virtual host, if SSLStrictSNIVHostCheck is not enabled in either virtual host.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: ≥ 2.4.35 und < 2.4.64 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N · EPSS: 1,0 % (Perzentil 64,8 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: hoch; Integrität: hoch; Verfügbarkeit: keine
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.64 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.64 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≥ 2.4.35 und < 2.4.64). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2025-23048](https://nvd.nist.gov/vuln/detail/CVE-2025-23048) · [CVE.org CVE-2025-23048](https://www.cve.org/CVERecord?id=CVE-2025-23048) · [http://www.openwall.com/lists/oss-security/2025/07/10/2](http://www.openwall.com/lists/oss-security/2025/07/10/2) · [http://www.openwall.com/lists/oss-security/2025/07/10/8](http://www.openwall.com/lists/oss-security/2025/07/10/8) · [https://lists.debian.org/debian-lts-announce/2025/08/msg0000](https://lists.debian.org/debian-lts-announce/2025/08/msg00009.html)

### [Kritisch] CVE-2026-42535 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 80/tcp (http)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) liegt im laut NVD betroffenen Bereich (< 2.4.68).
- **CVE:** CVE-2026-42535 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS 0,5 % · KEV: nein
- **Beschreibung:** A path handling issue in mod_dav_fs in Apache 2.4.67 and earlier allows a WebDAV content author to directly manipulate trusted DAV property databases, potentially causing child process crashes.  Users are recommended to upgrade to version 2.4.68, which fixes this issue.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache/2.4.49 (Unix)) · Betroffene Versionen laut NVD: < 2.4.68 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS: 0,5 % (Perzentil 46,8 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:80/tcp (http); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: keine; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf Version 2.4.68 oder neuer aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Update auf Apache HTTP Server ≥ 2.4.68 einspielen (Herstellerhinweise beachten).
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 80 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (< 2.4.68). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2026-42535](https://nvd.nist.gov/vuln/detail/CVE-2026-42535) · [CVE.org CVE-2026-42535](https://www.cve.org/CVERecord?id=CVE-2026-42535) · [http://www.openwall.com/lists/oss-security/2026/06/08/8](http://www.openwall.com/lists/oss-security/2026/06/08/8)

### [Kritisch] CVE-2022-22721 in Apache HTTP Server 2.4.49
- **Gerät:** router.local (192.168.178.1) · Port 443/tcp (https)
- **Priorität:** P1 – Sofort (innerhalb von 24–72 Stunden) · **Status:** ● wahrscheinlich
- **Begründung der Einstufung:** Erkannte Version 2.4.49 (Protokoll-Probe: Apache httpd) liegt im laut NVD betroffenen Bereich (≤ 2.4.52).
- **CVE:** CVE-2022-22721 · CVSS 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS 41,9 % · KEV: nein
- **Beschreibung:** If LimitXMLRequestBody is set to allow request bodies larger than 350MB (defaults to 1M) on 32 bit systems an integer overflow happens which later causes out of bounds writes. This issue affects Apache HTTP Server 2.4.52 and earlier.
- **Nachweise:** Erkannte Software: Apache HTTP Server 2.4.49 (Protokoll-Probe: Apache httpd) · Betroffene Versionen laut NVD: ≤ 2.4.52 · CVSS 3.1: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H · EPSS: 41,9 % (Perzentil 98,7 %)
- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: nein; aktiv ausgenutzt: nein; aus der Ferne: Ja; Anmeldung nötig: Nein; Patch verfügbar: Ja; Dringlichkeit: Hoch – kritische Schwachstelle, Version im betroffenen Bereich
- **Voraussetzungen:** Netzwerkzugriff auf 192.168.178.1:443/tcp (https); Angriffsvektor: Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar); Keine Anmeldung erforderlich
- **Mögliche Auswirkungen:** Vertraulichkeit: keine; Integrität: hoch; Verfügbarkeit: hoch
- **Zuverlässigkeit der Zuordnung:** Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen.
- _Die Existenz eines öffentlichen Exploits ist kein Nachweis einer erfolgreichen Ausnutzbarkeit in diesem Netzwerk._
- **Empfehlung:** Apache HTTP Server auf die aktuelle, vom Hersteller unterstützte Version aktualisieren. (Aufwand: ca. 30–90 Minuten (Update inkl. Test), Ausfallzeit: Neustart des Dienstes/Geräts)
  1. Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.
  1. Herstellerhinweise zu CVE-2022-22721 prüfen und verfügbares Update einspielen.
  1. Dienst neu starten und Funktion prüfen.
- **Alternative Schutzmaßnahmen:** Falls kein Update möglich: Erreichbarkeit von Port 443 per Firewall/VLAN auf notwendige Clients beschränken. · Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben. · Nicht benötigte Dienste deaktivieren.
- **Erfolgskontrolle:** Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (≤ 2.4.52). · Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).
- **Referenzen:** [Herstellerhinweise: Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities_24.html) · [NVD CVE-2022-22721](https://nvd.nist.gov/vuln/detail/CVE-2022-22721) · [CVE.org CVE-2022-22721](https://www.cve.org/CVERecord?id=CVE-2022-22721) · [https://www.oracle.com/security-alerts/cpuapr2022.html](https://www.oracle.com/security-alerts/cpuapr2022.html) · [http://seclists.org/fulldisclosure/2022/May/33](http://seclists.org/fulldisclosure/2022/May/33) · [http://seclists.org/fulldisclosure/2022/May/35](http://seclists.org/fulldisclosure/2022/May/35) · [http://seclists.org/fulldisclosure/2022/May/38](http://seclists.org/fulldisclosure/2022/May/38) · [http://www.openwall.com/lists/oss-security/2022/03/14/2](http://www.openwall.com/lists/oss-security/2022/03/14/2)

_Weitere 270 CVEs sind in der Tabelle oben sowie im JSON-/CSV-Export vollständig enthalten._

## 9. Unsicherheiten und Grenzen der Analyse
- Beispielbericht: erzeugt aus simulierten Beobachtungen eines typischen Heimnetzes, bewertet mit der echten Regel-Engine und der Offline-CVE-Datenbank.

## 10. Methodik und Bewertung
- Statusklassen: bestätigt (sichere Protokollprüfung), wahrscheinlich (Version eindeutig im betroffenen Bereich), potenziell (unsichere Zuordnung, z. B. Backports), nicht überprüfbar (zu wenig Informationen), nicht betroffen.
- Ein dokumentierter öffentlicher Exploit ist kein Nachweis einer erfolgreichen Ausnutzbarkeit.
- Score-Berechnung: Score = 100 × Π(1 − Abzug je Befund). Abzüge: kritisch 30 %, hoch 15 %, mittel 6 %, niedrig 2 %; gewichtet nach Sicherheit der Erkennung (bestätigt 100 %, wahrscheinlich 75 %, potenziell 40 %, nicht überprüfbar 20 %), ×1,5 bei CISA-KEV, ×1,2 bei EPSS ≥ 10 %; weitere CVEs desselben Dienstes zählen zu 25 % (zusammen max. 50 % des ersten). Jedes nicht geprüfte Gerät senkt den Score um 3 % (max. 30 %). Prüfabdeckung: 88 %.

| Faktor | Anzahl | max. Abzug je Befund | Punkte |
|---|---|---|---|
| Kritisch · Durch sichere Prüfverfahren bestätigt | 1 | 30.0 % | −30.0 |
| Kritisch · Wahrscheinlich betroffen · CISA KEV | 6 | 40.5 % | −53.8 |
| Kritisch · Wahrscheinlich betroffen | 4 | 27.0 % | −8.5 |
| Kritisch · Potenziell betroffen | 3 | 12.0 % | −1.3 |
| Hoch · Durch sichere Prüfverfahren bestätigt | 5 | 15.0 % | −3.6 |
| Hoch · Wahrscheinlich betroffen · CISA KEV | 1 | 20.2 % | −0.6 |
| Hoch · Wahrscheinlich betroffen | 17 | 13.5 % | −1.3 |
| Hoch · Potenziell betroffen · CISA KEV | 1 | 10.8 % | −0.1 |
| Hoch · Potenziell betroffen | 1 | 6.0 % | −0.1 |
| Mittel · Durch sichere Prüfverfahren bestätigt | 10 | 6.0 % | −0.4 |
| Mittel · Wahrscheinlich betroffen | 3 | 4.5 % | −0.1 |
| Niedrig · Durch sichere Prüfverfahren bestätigt | 2 | 2.0 % | −0.0 |
| Niedrig · Wahrscheinlich betroffen | 1 | 1.5 % | −0.0 |
| Nicht geprüfte Geräte (Unsicherheitsabzug) | 1 | 3.0 % | −0.0 |

## 11. Quellen
- NVD: Diese Anwendung verwendet Daten der NVD-API, ist aber nicht von der NVD unterstützt oder zertifiziert (CVE-Datenstand: 2026-12-01T17:20:22Z, 6730 CVEs).
- CISA Known Exploited Vulnerabilities Catalog (Version 2026.11.30).
- FIRST EPSS – Exploit Prediction Scoring System (Stand 2026-12-01), https://www.first.org/epss/
- Exploit-DB (Offensive Security) – nur Referenz-IDs, kein Exploit-Code.
- MITRE CVE / CVE.org, GitHub Security Advisories (Online-Anreicherung auf Anforderung).
- IEEE Registration Authority (OUI-Herstellerzuordnung).
