# Installation & Build

## 1. Fertige APK installieren

Die gebaute APK liegt unter [`dist/`](../dist/). Unterstützt wird **Android 8.0 (API 26) oder neuer auf ARM64 (arm64-v8a)**.

### Per ADB (empfohlen)

```bash
adb install -r dist/NetSentinel-1.2.0-release.apk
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
4a. Für **Umgebung** (WLAN/Bluetooth) fragt die App beim ersten Scan nach Standort und – ab Android 12 – nach
   **„Geräte in der Nähe“**. Der Standortdienst muss eingeschaltet sein, sonst liefert Android keine Scanergebnisse.
5. „Neuen Scan starten“ → Modus wählen → Scanbereich prüfen → Autorisierung bestätigen → Start.

### Optional: nmap einbinden

NetSentinel liefert nmap aus Lizenzgründen nicht mit, kann eine vorhandene Installation aber über Root nutzen.

**1. nmap installieren** – am einfachsten in Termux (F-Droid- oder GitHub-Version):

```bash
pkg install nmap
```

**2. Pfad herausfinden** (meist nicht nötig – siehe Schritt 3) – direkt am Smartphone in Termux, ohne Computer:

```bash
command -v nmap        # → /data/data/com.termux/files/usr/bin/nmap  (keine Ausgabe = nicht installiert)
```

Andere Installationen (Magisk-Modul, eigene Binärdatei) mit Root suchen – ebenfalls in Termux; Magisk fragt dabei
einmalig, ob Termux Root erhalten darf:

```bash
su -c 'find /data/adb/modules /system /vendor /data/local -name nmap -type f 2>/dev/null'
```

Vom Computer aus funktioniert dasselbe mit vorangestelltem `adb shell` – dafür müssen die Android Platform Tools
installiert sein (macOS: `brew install --cask android-platform-tools`, Debian/Ubuntu: `sudo apt install adb`) und
auf dem Smartphone USB-Debugging aktiviert sein.

**3. In der App eintragen:** *Einstellungen → Karte „nmap (optional, extern)“*

* Feld **leer lassen** und **„nmap suchen“** tippen – die App sucht automatisch an diesen Orten:
  `/data/data/com.termux/files/usr/bin/nmap`, `/data/adb/modules/nmap/system/bin/nmap`, `/system/bin/nmap`,
  `/system/xbin/nmap`, `/vendor/bin/nmap`, `/data/local/bin/nmap`, `/data/local/tmp/nmap`
* oder den ermittelten Pfad in **„Pfad (optional)“** eintragen und **„nmap suchen“** tippen
  (ist Root noch nicht erteilt, heißt der Button „Root anfordern & nmap suchen“).
* Erfolg: Status **„gefunden: … (Version)“**. Der Pfad wird gespeichert und nach einem Neustart der App
  automatisch wieder verwendet.

**4. Verwenden:** Optional „nmap standardmäßig anbieten“ einschalten; im Scan-Dialog lässt sich nmap pro Scan
zu- oder abschalten (inkl. Betriebssystemerkennung `-O`).

Regeln für den Pfad (Schutz vor Command Injection): absolut (beginnt mit `/`), Dateiname genau `nmap`, nur
Buchstaben, Ziffern und `_ . - /` (keine Leerzeichen, kein `..`), die Datei muss ausführbar sein.

**Funktioniert nicht?**

* Button ausgegraut → es wurde kein Root gefunden (Magisk, KernelSU oder APatch nötig).
* Gegenprobe in Termux – genau so ruft die App nmap auf:
  ```bash
  su -c 'LD_LIBRARY_PATH=/data/data/com.termux/files/usr/lib /data/data/com.termux/files/usr/bin/nmap --version'
  ```
  Erscheint „Nmap version …“, funktioniert es auch in der App.
* Gegenprobe klappt, die App meldet trotzdem „nicht gefunden“ → die Root-Shell der App sieht die Termux-Dateien
  nicht. Seit Android 11 sieht jede App – und eine Root-Shell, die ihren Mount-Namespace erbt – nur ihre eigenen
  Daten. NetSentinel startet die Root-Shell deshalb mit `su --mount-master` im globalen Namespace (unterstützt von
  Magisk, KernelSU, APatch und SuperSU); unter *Einstellungen → Root-Zugriff → Mount-Namespace* steht, welcher aktiv
  ist. Steht dort „nur App“, im Root-Manager umstellen: Magisk → Einstellungen → *Mount-Namespace-Modus* →
  *Globaler Namespace*; KernelSU → App-Profil von NetSentinel → Namespace *Global*. Danach die App neu starten.
* Die Datei heißt anders (z. B. `nmap-7.95`) → in `nmap` umbenennen.
* Eine einzelne Binärdatei ohne die nmap-Datendateien (`nmap-services`, `nmap-service-probes`, `nmap-os-db`)
  erkennt Dienste und Betriebssysteme nur eingeschränkt – Termux installiert alles Nötige mit.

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
