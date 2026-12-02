# Lizenzübersicht

## Software-Abhängigkeiten (in der APK enthalten)

| Komponente | Version | Lizenz | Zweck |
|---|---|---|---|
| Kotlin Standard Library | 2.2.21 | Apache-2.0 | Sprache |
| kotlinx.coroutines | 1.10.2 | Apache-2.0 | Nebenläufigkeit, Abbruch |
| kotlinx.serialization | 1.9.0 | Apache-2.0 | JSON (Berichte, Datenbank-Snapshots) |
| AndroidX Core, Activity, Lifecycle, Navigation | 1.17 / 1.11 / 2.9 / 2.9 | Apache-2.0 | App-Grundgerüst |
| Jetpack Compose (BOM 2025.10.01), Material 3, Material Icons Extended | – | Apache-2.0 | Benutzeroberfläche |
| AndroidX Room, AndroidX SQLite | 2.7.2 / 2.5.2 | Apache-2.0 | Lokale Datenbank |
| SQLCipher for Android (Community Edition) | 4.10.0 | BSD-3-Clause-artig (Zetetic) | Verschlüsselung der Datenbank |

Nur für Tests (nicht in der APK): JUnit 4 (EPL-1.0), Robolectric (MIT), AndroidX Test (Apache-2.0),
Compose UI Test (Apache-2.0).

## Daten (in der APK enthalten, `app/src/main/assets`)

| Quelle | Lizenz / Nutzungsbedingungen | Hinweis |
|---|---|---|
| NIST National Vulnerability Database (NVD API 2.0) | US-Regierungswerk, gemeinfrei | „This product uses data from the NVD API but is not endorsed or certified by the NVD.“ |
| CISA Known Exploited Vulnerabilities Catalog | CC0 1.0 | vollständiger Katalog |
| FIRST EPSS | frei nutzbar mit Quellenangabe | „EPSS scores provided by FIRST.org“ |
| Exploit-DB (OffSec) | Repository GPL-2.0 | nur EDB-ID-Referenzen (Fakten), **kein Exploit-Code** |
| IEEE Registration Authority (OUI MA-L/MA-M/MA-S) | öffentlich zugängliche Registrierungsdaten | Herstellerzuordnung von MAC-Adressen |
| Bluetooth SIG Assigned Numbers (kleiner Auszug, im Code) | Fakten aus dem öffentlich einsehbaren Verzeichnis; die vollständigen Listen sind proprietär und werden **nicht** weitergegeben | ca. 50 Hersteller-IDs, 16-Bit-Dienst-UUIDs und Appearance-Kategorien zur Geräteeinordnung, gegen die offizielle Liste geprüft |

## Online-Quellen (nur auf Anforderung, keine Daten in der APK)

| Quelle | Lizenz |
|---|---|
| MITRE CVE / CVE.org (CVE Services API) | CVE® Terms of Use (MITRE) |
| GitHub Advisory Database | CC-BY-4.0 |
| OSV.dev | CC-BY-4.0 bzw. Lizenz der jeweiligen Quelle |
| IANA RDAP Bootstrap (data.iana.org/rdap) + RDAP-Server der Registries | öffentliche Verzeichnisdienste (RFC 9224/9083) | Werkzeug Whois/RDAP |
| Shodan InternetDB (internetdb.shodan.io) | kostenlos für nicht-kommerzielle Nutzung; nicht in kostenpflichtige Produkte einbauen | Werkzeug „Öffentliche IP & externe Sicht“, Quellenangabe in der App |
| ipify (api.ipify.org) | freier Dienst | Ermittlung der eigenen öffentlichen IP |
| Cloudflare Speed Test (speed.cloudflare.com) | öffentliche Messendpunkte | Werkzeug Speedtest |

## Externe Werkzeuge (nicht enthalten)

| Werkzeug | Lizenz | Einbindung |
|---|---|---|
| nmap | Nmap Public Source License (NPSL) | wird **nicht** mitgeliefert; eine separat installierte Version (z. B. Termux) kann optional über Root aufgerufen werden |

## Eigener Code

Der Quellcode von NetSentinel (Verzeichnisse `core/`, `app/`, `tools/`) wurde für dieses Projekt neu geschrieben.
Port-Listen, Fingerprints, Regeln und Behebungstexte sind eigene Zusammenstellungen (auf Basis öffentlicher
Standards und Herstellerdokumentation, verlinkt in den jeweiligen Befunden).
