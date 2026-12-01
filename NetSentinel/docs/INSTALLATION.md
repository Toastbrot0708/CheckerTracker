# Installation & Build

## 1. Fertige APK installieren

Die gebaute APK liegt unter [`dist/`](../dist/). Unterstützt wird **Android 8.0 (API 26) oder neuer auf ARM64 (arm64-v8a)**.

### Per ADB (empfohlen)

```bash
adb install -r dist/NetSentinel-1.0.0-release.apk
```

### Direkt auf dem Smartphone

1. APK auf das Gerät kopieren.
2. In den Einstellungen „Installation aus unbekannten Quellen“ für den Dateimanager erlauben.
3. APK öffnen und installieren.

> Die Release-APK ist mit dem Debug-Schlüssel dieser Build-Umgebung signiert (Sideloading). Wenn Sie die App
> später selbst mit einem anderen Schlüssel bauen, deinstallieren Sie die alte Version zuerst (Signaturwechsel).

### Erster Start

1. Nutzungsbedingungen bestätigen (nur eigene/autorisierte Netzwerke).
2. **Root-Zugriff anfordern** – Magisk/KernelSU/APatch zeigt einen Dialog; mit „Gewähren“ bestätigen.
   Ohne Root arbeitet die App im eingeschränkten Modus weiter.
3. **Standort-Berechtigung** erteilen (Android gibt SSID/BSSID/WLAN-Scans nur damit frei) und
   **Benachrichtigungen** erlauben (Scan-Fortschritt). Der Standortdienst muss für WLAN-Infos eingeschaltet sein.
4. Die Offline-Schwachstellendatenbank wird beim ersten Start importiert (einige Sekunden).
5. „Neuen Scan starten“ → Modus wählen → Scanbereich prüfen → Autorisierung bestätigen → Start.

### Optional: nmap einbinden

NetSentinel liefert nmap aus Lizenzgründen nicht mit, kann eine vorhandene Installation aber über Root nutzen:

```bash
# in Termux
pkg install nmap
```

Danach in **Einstellungen → nmap → „nmap suchen“**. Erkannt werden u. a.
`/data/data/com.termux/files/usr/bin/nmap`, `/system/bin/nmap`, `/data/local/tmp/nmap`.

## 2. Aus dem Quellcode bauen

### Voraussetzungen

* JDK 17 oder neuer (getestet mit JDK 21)
* Android SDK mit `platforms;android-36` und `build-tools;35.0.1`
* Internetzugang für Gradle-Abhängigkeiten (Google Maven, Maven Central)

### Android Studio

`NetSentinel/` als Projekt öffnen (Android Studio Narwhal oder neuer) → Gradle-Sync → *Run*.

### Kommandozeile

```bash
cd NetSentinel
echo "sdk.dir=/pfad/zum/android-sdk" > local.properties

./gradlew :core:test                 # Unit- und Integrationstests der Scan-/CVE-/Report-Engine
./gradlew :app:testDebugUnitTest     # Robolectric-UI-Tests der App
./gradlew :app:assembleDebug         # app/build/outputs/apk/debug/app-debug.apk
./gradlew :app:assembleRelease       # app/build/outputs/apk/release/app-release.apk (R8-minimiert)
```

### Eigener Release-Schlüssel

```bash
keytool -genkeypair -v -keystore ~/netsentinel-release.jks -alias netsentinel -keyalg RSA -keysize 4096 -validity 10000
cat > keystore.properties <<EOF
storeFile=/home/ich/netsentinel-release.jks
storePassword=…
keyAlias=netsentinel
keyPassword=…
EOF
./gradlew :app:assembleRelease
```

`keystore.properties` und `*.jks` sind per `.gitignore` von Commits ausgeschlossen.

### Offline-Datenbanken neu erzeugen

```bash
python3 tools/cve-seed/build_seed.py          # NVD + CISA KEV + FIRST EPSS + Exploit-DB → seed.json.gz (~15 min ohne API-Key)
NVD_API_KEY=… python3 tools/cve-seed/build_seed.py   # deutlich schneller
python3 tools/oui/build_oui.py                # IEEE OUI → oui.tsv.gz
```

In der App selbst: **Einstellungen → Schwachstellendatenbank → „Alles aktualisieren“**.
