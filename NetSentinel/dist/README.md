# 📦 NetSentinel – APK

| | |
|---|---|
| Datei | [`NetSentinel-1.2.0-release.apk`](NetSentinel-1.2.0-release.apk) |
| Version | 1.2.0 (versionCode 3) |
| Paket | `com.netsentinel.app` |
| Android | ab 8.0 (API 26), Target API 36 |
| Architektur | arm64-v8a |
| Größe | 10,2 MB (R8-minimiert) |
| Signatur | APK Signature Scheme v2, Debug-Schlüssel der Build-Umgebung (zum Sideloading) |
| SHA-256 | siehe [`NetSentinel-1.2.0-release.apk.sha256`](NetSentinel-1.2.0-release.apk.sha256) |

```bash
sha256sum -c NetSentinel-1.2.0-release.apk.sha256
adb install -r NetSentinel-1.2.0-release.apk
```

**Prüfstatus:** Gebaut mit `./gradlew :app:assembleRelease`, Signatur mit `apksigner verify` geprüft. Die Unit-,
Integrations- und Robolectric-Tests bestehen. Auf einem echten Gerät oder Emulator wurde diese APK **nicht**
getestet (in der Build-Umgebung war keine Hardware-Virtualisierung verfügbar).

Für eine eigene Signatur siehe [Installation & Build](../docs/INSTALLATION.md#eigener-release-schlüssel).
