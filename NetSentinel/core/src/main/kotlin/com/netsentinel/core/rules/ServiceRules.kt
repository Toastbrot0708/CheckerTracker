package com.netsentinel.core.rules

import com.netsentinel.core.cve.Eol
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory as C
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity as S
import com.netsentinel.core.probes.TlsScanner
import java.time.LocalDate

/** Rule based (non-CVE) security checks per device and service. */
object ServiceRules {

    fun evaluate(d: Device, now: Long = System.currentTimeMillis()): List<Finding> {
        val out = ArrayList<Finding>()
        for (s in d.services.filter { it.state == PortState.OPEN }) {
            out += protocolRules(d, s)
            s.tls?.let { out += tlsRules(d, s, now) }
            s.http?.let { out += httpRules(d, s) }
            s.smb?.let { out += smbRules(d, s) }
            s.rdp?.let { out += rdpRules(d, s) }
            s.ssh?.let { out += sshRules(d, s) }
            out += eolSoftware(d, s)
        }
        out += eolOs(d)
        return out.distinctBy { it.id }
    }

    private fun ip(d: Device) = d.primaryAddress

    // ------------------------------------------------------------------------------------------------ protocols
    private fun protocolRules(d: Device, s: ServiceInfo): List<Finding> {
        val out = ArrayList<Finding>()
        val f = s.facts
        val p = s.port
        when {
            s.name == "telnet" || (p == 23 && s.protocol == Proto.TCP) -> out += finding("R-TELNET", C.INSECURE_PROTOCOL, S.HIGH, "Telnet-Dienst aktiv (unverschlüsselte Fernverwaltung)", d, s) {
                status = if (s.name == "telnet") AffectedStatus.CONFIRMED else AffectedStatus.PROBABLE
                statusReason = if (s.name == "telnet") "Telnet-Aushandlung/Login-Aufforderung empfangen." else "Port 23 offen; Protokoll nicht eindeutig bestätigt."
                description = "Telnet überträgt Benutzernamen, Passwörter und alle Befehle im Klartext. Jedes Gerät im selben Netzsegment kann mitlesen. " +
                    "Telnet ist zudem der häufigste Einfallsweg von IoT-Botnetzen (z. B. Mirai), die Standardpasswörter durchprobieren."
                s.banner?.let { evidence += "Banner: ${it.take(160)}" }
                evidence += "TCP-Port $p auf ${ip(d)} offen"
                summary = "Telnet deaktivieren und – falls Fernzugriff nötig – SSH mit Schlüsselauthentifizierung verwenden."
                steps += listOf(
                    "Weboberfläche bzw. Verwaltung des Geräts öffnen und den Telnet-Dienst deaktivieren (oft unter System/Verwaltung/Dienste).",
                    "Falls die Option fehlt: Firmware-Update des Herstellers einspielen (neuere Firmware deaktiviert Telnet meist standardmäßig).",
                    "Alle Zugangsdaten des Geräts ändern, da sie bereits im Klartext übertragen worden sein könnten.",
                    "Falls Fernwartung benötigt wird: SSH (Port 22) mit Public-Key-Authentifizierung aktivieren.",
                )
                alternatives += "Wenn Telnet nicht abschaltbar ist: Gerät in ein separates VLAN/Gastnetz verschieben und Port 23 per Firewall nur für eine Admin-Station freigeben."
                verification += "Remediation Scan ausführen – TCP-Port $p muss als geschlossen/gefiltert erscheinen."
                verification += "Gegenprobe von einem PC: `nc -vz ${ip(d)} $p` → \"Connection refused\"."
                effort = "ca. 10–20 Minuten"
                doc(Docs.BSI_ROUTER, "BSI: Sicherheitsempfehlungen Router/WLAN")
            }
            s.name == "ftp" -> {
                val tls = f["ftp.authTls"] == "yes"
                out += finding(if (tls) "R-FTP-TLS-OPTIONAL" else "R-FTP-CLEAR", C.UNENCRYPTED, if (tls) S.LOW else S.MEDIUM,
                    if (tls) "FTP erlaubt unverschlüsselte Anmeldung (TLS nur optional)" else "FTP ohne Verschlüsselung (kein AUTH TLS)", d, s) {
                    statusReason = "FEAT-Antwort des Servers ausgewertet (keine Anmeldung versucht)."
                    description = "FTP überträgt Zugangsdaten und Dateien standardmäßig im Klartext." + if (tls) " Der Server bietet zwar AUTH TLS an, ob TLS erzwungen wird, ist ohne Anmeldung nicht prüfbar." else " Der Server bietet keine TLS-Verschlüsselung (AUTH TLS) an."
                    evidence += "FEAT: ${f["ftp.feat"]?.take(160) ?: "-"}"
                    s.banner?.let { evidence += "Banner: ${it.take(120)}" }
                    summary = if (tls) "TLS für alle FTP-Verbindungen erzwingen (FTPS) oder auf SFTP umstellen." else "FTP abschalten und auf SFTP/FTPS umstellen."
                    steps += listOf(
                        "Prüfen, ob FTP überhaupt benötigt wird – andernfalls den Dienst deaktivieren.",
                        "Für Dateiübertragungen SFTP (über SSH) oder SMB 3 mit Verschlüsselung verwenden.",
                        if (tls) "In der Serverkonfiguration TLS erzwingen (z. B. vsftpd: `force_local_logins_ssl=YES`, `force_local_data_ssl=YES`; ProFTPD: `TLSRequired on`)." else "Falls FTP nötig: FTPS aktivieren (z. B. vsftpd `ssl_enable=YES`, ProFTPD `mod_tls` mit `TLSRequired on`).",
                    )
                    verification += "Remediation Scan: Port $p geschlossen oder FEAT meldet AUTH TLS und Klartext-Login wird abgewiesen."
                    effort = "ca. 20–45 Minuten"
                }
            }
            s.name == "smtp" && f["smtp.starttls"] == "no" -> out += finding("R-SMTP-NO-TLS", C.UNENCRYPTED, if (f["smtp.auth"] != null) S.MEDIUM else S.LOW, "SMTP ohne STARTTLS", d, s) {
                statusReason = "EHLO-Antwort ausgewertet."
                description = "Der Mailserver bietet kein STARTTLS an. E-Mails${if (f["smtp.auth"] != null) " und SMTP-Zugangsdaten (AUTH ${f["smtp.auth"]})" else ""} werden unverschlüsselt übertragen."
                evidence += "EHLO ohne STARTTLS" ; f["smtp.auth"]?.let { evidence += "AUTH-Verfahren: $it" }
                summary = "STARTTLS mit gültigem Zertifikat aktivieren und Authentifizierung nur nach TLS erlauben."
                steps += listOf("TLS-Zertifikat und -Schlüssel im Mailserver hinterlegen (Postfix: `smtpd_tls_cert_file`, `smtpd_tls_key_file`, `smtpd_tls_security_level = may`).",
                    "Authentifizierung nur über TLS zulassen (Postfix: `smtpd_tls_auth_only = yes`).")
                verification += "`openssl s_client -starttls smtp -connect ${ip(d)}:$p` muss eine TLS-Sitzung aufbauen."
            }
            (s.name == "pop3" && f["pop3.stls"] == "no") || (s.name == "imap" && f["imap.starttls"] == "no") -> out += finding("R-MAILBOX-NO-TLS", C.UNENCRYPTED, S.MEDIUM, "${s.name!!.uppercase()} ohne STARTTLS (Zugangsdaten im Klartext)", d, s) {
                statusReason = "Capability-Abfrage ausgewertet."
                description = "Der Postfach-Dienst bietet keine Verschlüsselung per STARTTLS an; Benutzername und Passwort werden im Klartext übertragen."
                summary = "TLS aktivieren (STARTTLS bzw. IMAPS 993 / POP3S 995) und Klartext-Anmeldung deaktivieren."
                steps += listOf("Dovecot: `ssl = required` und `disable_plaintext_auth = yes` setzen.", "Clients auf Port 993/995 (TLS) umstellen.")
                verification += "Remediation Scan: Capability-Liste enthält STARTTLS bzw. Port ist geschlossen."
            }
            s.name == "vnc" -> {
                val noauth = f["vnc.noauth"] == "yes"
                out += finding(if (noauth) "R-VNC-NOAUTH" else "R-VNC-EXPOSED", if (noauth) C.MISSING_AUTH else C.EXPOSED_SERVICE, if (noauth) S.CRITICAL else S.MEDIUM,
                    if (noauth) "VNC-Fernzugriff ohne Authentifizierung" else "VNC-Fernzugriff im Netz erreichbar", d, s) {
                    statusReason = "Vom Server angebotene Sicherheitstypen ausgewertet (keine Anmeldung)."
                    description = if (noauth) "Der VNC-Server bietet den Sicherheitstyp \"None\" an. Jeder im Netz kann den Bildschirm sehen und Maus/Tastatur steuern." else
                        "VNC ist erreichbar. Die klassische VNC-Authentifizierung nutzt DES mit max. 8 Zeichen und überträgt die Sitzung meist unverschlüsselt."
                    evidence += "Sicherheitstypen: ${f["vnc.securityTypes"] ?: "?"}"; evidence += "Protokoll: ${f["vnc.version"] ?: "?"}"
                    summary = if (noauth) "Authentifizierung sofort aktivieren oder VNC deaktivieren." else "VNC nur über verschlüsselten Tunnel (SSH/VPN) nutzen und starkes Passwort setzen."
                    steps += listOf("VNC-Server-Einstellungen öffnen und Authentifizierung (Passwort bzw. Systemanmeldung) erzwingen.",
                        "VNC nur an localhost binden und per SSH-Tunnel (`ssh -L 5901:localhost:5901 user@host`) oder VPN nutzen.",
                        "Nicht benötigte VNC-Server deinstallieren bzw. den Dienst deaktivieren.")
                    verification += "Remediation Scan: Sicherheitstyp \"None\" wird nicht mehr angeboten bzw. Port $p ist geschlossen."
                    effort = "ca. 15–30 Minuten"
                }
            }
            s.name == "redis" && f["redis.noauth"] == "yes" -> out += finding("R-REDIS-NOAUTH", C.MISSING_AUTH, S.CRITICAL, "Redis ohne Authentifizierung erreichbar", d, s) {
                statusReason = "Der Befehl INFO wurde ohne Anmeldung beantwortet (rein lesende Abfrage)."
                description = "Jeder im Netz kann Daten lesen, verändern oder löschen. Über CONFIG SET/MODULE LOAD lassen sich bei Redis häufig Dateien schreiben und Code ausführen."
                evidence += "INFO server: redis_version=${s.version ?: "?"}"
                summary = "Redis-Authentifizierung (ACL/requirepass) aktivieren und Bindung auf localhost bzw. internes Netz begrenzen."
                config += listOf("`bind 127.0.0.1 -::1` (oder nur die benötigte interne IP)", "`protected-mode yes`", "`requirepass <langes zufälliges Passwort>` bzw. ACL-Benutzer anlegen", "`rename-command CONFIG \"\"` für nicht benötigte Admin-Befehle")
                steps += listOf("redis.conf anpassen (siehe Konfigurationsänderungen) und Redis neu starten.", "Anwendungen mit dem neuen Passwort konfigurieren.", "Firewall-Regel: Port $p nur für Anwendungsserver freigeben.")
                verification += "`redis-cli -h ${ip(d)} -p $p INFO` muss \"-NOAUTH Authentication required\" liefern."
                downtime = "kurzer Neustart des Redis-Dienstes"
                doc(Docs.REDIS_SEC, "Redis Security")
            }
            s.name == "memcached" -> out += finding("R-MEMCACHED-OPEN", C.MISSING_AUTH, if (f["memcached.udp"] == "yes") S.HIGH else S.MEDIUM, "Memcached ohne Zugriffsschutz${if (f["memcached.udp"] == "yes") " (UDP aktiv – DDoS-Verstärker)" else ""}", d, s) {
                statusReason = "Befehl \"version\" ohne Anmeldung beantwortet."
                description = "Memcached besitzt standardmäßig keine Authentifizierung. Zwischengespeicherte Daten (z. B. Sitzungen) können gelesen und manipuliert werden." +
                    if (f["memcached.udp"] == "yes") " Über UDP kann der Dienst für Reflection-DDoS-Angriffe mit extremem Verstärkungsfaktor missbraucht werden." else ""
                summary = "Memcached nur an localhost binden und UDP deaktivieren."
                config += listOf("Startparameter `-l 127.0.0.1` (bzw. interne IP)", "`-U 0` (UDP deaktivieren)", "Optional SASL-Authentifizierung (`-S`)")
                verification += "Remediation Scan: Port $p nicht mehr erreichbar oder Antwort nur nach Authentifizierung."
            }
            s.name == "mongodb" -> out += finding("R-MONGO-EXPOSED", C.EXPOSED_SERVICE, S.MEDIUM, "MongoDB im Netzwerk erreichbar", d, s) {
                status = AffectedStatus.UNVERIFIABLE
                statusReason = "Ob eine Authentifizierung erzwungen wird, wurde bewusst nicht geprüft (kein Datenzugriff)."
                description = "Die Datenbank ist im Netz erreichbar. Viele Datenlecks entstanden durch MongoDB-Instanzen ohne aktivierte Zugriffskontrolle."
                f["mongo.version"]?.let { evidence += "buildInfo: Version $it" }
                summary = "Zugriffskontrolle (`security.authorization: enabled`) aktivieren und `bindIp` einschränken."
                config += listOf("mongod.conf: `security: authorization: enabled`", "`net: bindIp: 127.0.0.1,<interne IP>`", "TLS aktivieren: `net.tls.mode: requireTLS`")
                verification += "`mongosh --host ${ip(d)} --eval 'db.adminCommand({listDatabases:1})'` muss ohne Anmeldung mit \"requires authentication\" scheitern."
                doc(Docs.MONGO_SEC, "MongoDB Security Checklist")
            }
            s.name == "mysql" && f["mysql.version"] != null -> out += finding("R-DB-EXPOSED", C.EXPOSED_SERVICE, S.LOW, "MySQL/MariaDB im Netzwerk erreichbar", d, s) {
                statusReason = "Server-Begrüßungspaket empfangen."
                description = "Der Datenbankserver nimmt Verbindungen aus dem Netz an und gibt seine Version preis. Datenbanken sollten nur für die Anwendungsserver erreichbar sein."
                evidence += "Version: ${f["mysql.version"]}"
                summary = "Netzwerkzugriff auf die Datenbank einschränken."
                config += listOf("my.cnf: `bind-address = 127.0.0.1` (oder interne Anwendungs-IP)", "Benutzerkonten nur für konkrete Hosts (`'app'@'10.0.0.5'`) statt `%` anlegen", "`require_secure_transport = ON`")
                verification += "Remediation Scan: Port $p nicht erreichbar bzw. nur von den Anwendungsservern."
            }
            s.name == "mssql" -> {
                val enc = f["mssql.encryption"]
                out += finding("R-MSSQL-EXPOSED", C.EXPOSED_SERVICE, if (enc == "off" || enc == "notsup") S.MEDIUM else S.LOW,
                    "Microsoft SQL Server erreichbar${if (enc == "off" || enc == "notsup") " (Verschlüsselung nicht erzwungen)" else ""}", d, s) {
                    statusReason = "PRELOGIN-Antwort ausgewertet."
                    description = "SQL Server ${f["mssql.version"] ?: ""} ist im Netz erreichbar. Verschlüsselungsmodus laut PRELOGIN: ${enc ?: "unbekannt"}."
                    summary = "Zugriff per Firewall beschränken und \"Force Encryption\" aktivieren."
                    steps += listOf("SQL Server Configuration Manager → Netzwerkkonfiguration → Protokolle → \"Verschlüsselung erzwingen\" = Ja.", "Windows-Firewall: Port $p nur für Anwendungsserver öffnen.")
                    verification += "Remediation Scan: PRELOGIN meldet Verschlüsselung \"required\"."
                }
            }
            s.name == "postgresql" && f["pg.ssl"] == "no" -> out += finding("R-PG-NO-SSL", C.UNENCRYPTED, S.LOW, "PostgreSQL ohne TLS-Unterstützung", d, s) {
                statusReason = "SSLRequest wurde mit 'N' beantwortet."
                description = "Verbindungen zur Datenbank (inkl. Anmeldung, je nach Verfahren) werden unverschlüsselt übertragen."
                summary = "TLS aktivieren (`ssl = on`) und in pg_hba.conf `hostssl` erzwingen."
                verification += "Remediation Scan: SSLRequest wird mit 'S' beantwortet."
            }
            s.name == "adb" -> {
                val open = f["adb.state"] == "open"
                out += finding(if (open) "R-ADB-OPEN" else "R-ADB-AUTH", C.ADMIN_INTERFACE, if (open) S.CRITICAL else S.MEDIUM,
                    if (open) "Android Debug Bridge ohne Authentifizierung (volle Shell-Kontrolle)" else "Android Debug Bridge (ADB) über Netzwerk aktiv", d, s) {
                    statusReason = "ADB-Verbindungsaufbau (CNXN) ausgewertet – die Verbindung wurde sofort wieder getrennt."
                    description = if (open) "Der ADB-Dienst akzeptiert Verbindungen ohne Schlüsselbestätigung. Jeder im Netz erhält eine Shell, kann Apps installieren und Daten auslesen. Häufig bei Android-TV-Boxen/IoT-Geräten, auch von Malware-Botnetzen ausgenutzt." else
                        "ADB über TCP ist aktiv. Verbindungen erfordern zwar eine Schlüsselbestätigung auf dem Gerät, die Debug-Schnittstelle sollte im Normalbetrieb aber deaktiviert sein."
                    f["adb.banner"]?.let { evidence += "Gerätebanner: ${it.take(160)}" }
                    summary = "ADB über Netzwerk deaktivieren (Entwickleroptionen → Debugging über WLAN/Netzwerk aus)."
                    steps += listOf("Auf dem Gerät: Einstellungen → Entwickleroptionen → \"USB-Debugging\" und \"Debugging über WLAN\" deaktivieren.",
                        "Bei Root/Shell-Zugriff: `setprop service.adb.tcp.port -1` und `stop adbd; start adbd` (nur temporär) – dauerhafte Abschaltung über die Einstellungen.",
                        "Bei Geräten unbekannter Herkunft (Billig-TV-Boxen): Austausch erwägen, da oft vorinstallierte Malware.")
                    verification += "Remediation Scan: Port $p geschlossen."
                    doc(Docs.ADB, "Android Debug Bridge")
                }
            }
            s.name == "mqtt" -> out += finding("R-MQTT-PLAIN", C.UNENCRYPTED, S.MEDIUM, "MQTT-Broker unverschlüsselt erreichbar (Port 1883)", d, s) {
                status = AffectedStatus.PROBABLE
                statusReason = "Port 1883 offen. Ob anonyme Verbindungen erlaubt sind, wurde bewusst nicht getestet (kein Anmeldeversuch)."
                description = "MQTT steuert häufig Smart-Home-Geräte. Ohne TLS und Authentifizierung können Nachrichten mitgelesen und Geräte gesteuert werden."
                summary = "Anonyme Verbindungen verbieten, Benutzer/Passwort bzw. Zertifikate verwenden und TLS (8883) einsetzen."
                config += listOf("Mosquitto: `allow_anonymous false`", "`password_file /etc/mosquitto/passwd`", "TLS-Listener: `listener 8883` mit `certfile`/`keyfile`")
                verification += "`mosquitto_sub -h ${ip(d)} -t '#' -C 1` ohne Zugangsdaten muss mit \"not authorised\" scheitern."
                doc(Docs.MOSQUITTO_AUTH, "Mosquitto Authentication")
            }
            s.name == "snmp" -> out += finding("R-SNMP-EXPOSED", C.EXPOSED_SERVICE, S.MEDIUM, "SNMP-Agent erreichbar", d, s) {
                status = AffectedStatus.UNVERIFIABLE
                statusReason = "SNMPv3-Engine-Discovery beantwortet. Ob SNMPv1/v2c mit Standard-Community aktiv ist, wurde nicht geprüft (wäre ein Zugangsdatenversuch)."
                description = "SNMP gibt häufig umfangreiche Konfigurationsdaten preis. SNMPv1/v2c nutzt Klartext-\"Community\"-Strings, oft \"public\"/\"private\"."
                f["snmp.vendor"]?.let { evidence += "Hersteller laut EngineID: $it" }
                f["snmp.engineId"]?.let { evidence += "EngineID: $it" }
                summary = "SNMP deaktivieren, falls nicht benötigt; sonst ausschließlich SNMPv3 mit authPriv (SHA/AES) verwenden."
                steps += listOf("In der Geräteverwaltung prüfen, welche SNMP-Versionen aktiv sind.", "SNMPv1/v2c deaktivieren bzw. Standard-Communities entfernen.", "SNMPv3-Benutzer mit Auth+Priv anlegen; Zugriff per ACL auf das Monitoring-System begrenzen.")
                verification += "Mit eigenem Monitoring-Tool prüfen: `snmpwalk -v2c -c public ${ip(d)}` muss scheitern."
                doc(Docs.SNMPV3, "RFC 3414 (SNMPv3 USM)")
            }
            s.name == "tftp" -> out += finding("R-TFTP-OPEN", C.INSECURE_PROTOCOL, S.MEDIUM, "TFTP-Server aktiv (ohne Authentifizierung)", d, s) {
                statusReason = "Leseanfrage für eine nicht existierende Datei wurde beantwortet."
                description = "TFTP kennt keine Authentifizierung. Ist der Dienst nicht zwingend nötig (PXE/VoIP-Provisionierung), sollte er abgeschaltet werden – Konfigurationsdateien enthalten oft Passwörter."
                summary = "TFTP deaktivieren oder auf das Provisionierungs-VLAN beschränken."
                verification += "Remediation Scan: UDP-Port 69 antwortet nicht mehr."
            }
            s.name == "ntp" && f["ntp.mode6"] == "yes" -> out += finding("R-NTP-MODE6", C.INFORMATION_DISCLOSURE, S.LOW, "NTP-Steuerabfragen (Mode 6) erlaubt", d, s) {
                statusReason = "READVAR-Anfrage beantwortet."
                description = "Der NTP-Server beantwortet Steuerabfragen und gibt Version/Systemdetails preis; ältere ntpd-Versionen sind zudem für Verstärkungsangriffe missbrauchbar."
                f["ntp.version"]?.let { evidence += "Version: $it" }
                summary = "Abfragen einschränken: `restrict default kod nomodify notrap nopeer noquery` in ntp.conf."
                verification += "Remediation Scan: keine Antwort auf Mode-6-Abfragen."
            }
            s.name == "coap" -> out += finding("R-COAP-OPEN", C.EXPOSED_SERVICE, S.LOW, "CoAP-Endpunkt erreichbar (IoT)", d, s) {
                statusReason = "GET /.well-known/core beantwortet."
                description = "CoAP-Dienste sind oft ungeschützt und können für UDP-Verstärkungsangriffe missbraucht werden."
                f["coap.resources"]?.takeIf { it.isNotBlank() }?.let { evidence += "Ressourcen: ${it.take(160)}" }
                summary = "Gerät in ein isoliertes IoT-Netz verschieben; Herstellerfirmware aktualisieren."
            }
            s.name == "sip" -> out += finding("R-SIP-EXPOSED", C.EXPOSED_SERVICE, S.LOW, "SIP-Dienst antwortet (VoIP)", d, s) {
                statusReason = "SIP-OPTIONS beantwortet."
                description = "VoIP-Dienste sind beliebte Ziele für Gebührenbetrug. Im LAN ist das üblich – stellen Sie sicher, dass SIP nicht aus dem Internet erreichbar ist."
                f["sip.agent"]?.let { evidence += "User-Agent/Server: $it" }
                summary = "SIP nur intern bzw. über den Provider-Registrar erreichbar machen; starke SIP-Passwörter verwenden."
            }
        }
        if (s.protocol == Proto.TCP) when (p) {
            512, 513, 514 -> out += finding("R-RSERVICES", C.INSECURE_PROTOCOL, S.HIGH, "Veraltete r-Dienste (rexec/rlogin/rsh) erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port $p offen (r-Dienste typischerweise ohne Protokollbestätigung)."
                description = "rexec/rlogin/rsh übertragen Daten unverschlüsselt und nutzen schwache, hostbasierte Vertrauensbeziehungen."
                summary = "r-Dienste deaktivieren und durch SSH ersetzen."
            }
            502, 102, 20000, 44818, 2404 -> out += finding("R-ICS", C.EXPOSED_SERVICE, S.HIGH, "Industrielles Steuerungsprotokoll erreichbar (Port $p)", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port offen; aus Sicherheitsgründen wurden keine Protokolldaten gesendet."
                description = "Protokolle wie Modbus/TCP, S7, DNP3 oder EtherNet/IP kennen meist keine Authentifizierung. Wer das Gerät erreicht, kann Werte lesen und Steuerbefehle senden."
                summary = "Steuerungen strikt in ein eigenes Netzsegment mit Firewall isolieren."
                steps += listOf("Gerät in ein separates VLAN/OT-Netz verschieben.", "Zugriffe nur von definierten Leitstellen-IP-Adressen erlauben.", "Fernzugriff ausschließlich über VPN.")
                effort = "ca. 2–8 Stunden (Netzsegmentierung)"
            }
            9100 -> out += finding("R-PRINTER-RAW", C.EXPOSED_SERVICE, S.LOW, "Direktdruck-Port (JetDirect 9100) offen", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port offen; es wurden keine Daten gesendet (Druckschutz)."
                description = "Über Port 9100 kann jeder im Netz ohne Authentifizierung drucken und per PJL teils Einstellungen ändern oder Speicher auslesen."
                summary = "Wenn möglich nur IPP/IPPS (631) erlauben, 9100 deaktivieren oder per ACL auf den Druckserver beschränken; Drucker-Firmware aktuell halten."
            }
            16992, 16993 -> out += finding("R-INTEL-AMT", C.ADMIN_INTERFACE, S.MEDIUM, "Intel AMT/ME-Fernverwaltung erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "AMT-Port offen."
                description = "Intel Active Management Technology erlaubt Fernsteuerung unterhalb des Betriebssystems. Ältere Firmware war von kritischen Lücken betroffen (z. B. INTEL-SA-00075 / CVE-2017-5689)."
                summary = "AMT deaktivieren, falls nicht genutzt (BIOS/MEBx), sonst ME-Firmware aktualisieren und starkes Passwort setzen."
                doc(Docs.INTEL_AMT, "Intel Security Advisory INTEL-SA-00075")
            }
            7547 -> out += finding("R-TR069", C.ADMIN_INTERFACE, S.MEDIUM, "TR-069/CWMP-Verwaltungsport im LAN erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port 7547 offen."
                description = "TR-069 dient der Fernverwaltung durch den Provider. Schwachstellen in CWMP-Implementierungen wurden in der Vergangenheit massenhaft ausgenutzt."
                summary = "Router-Firmware aktuell halten; Fernwartung deaktivieren, wenn nicht vom Provider benötigt."
            }
            8291, 8728 -> out += finding("R-WINBOX", C.ADMIN_INTERFACE, S.MEDIUM, "MikroTik Winbox/API-Verwaltung erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port $p offen."
                description = "Die Winbox-/API-Schnittstelle erlaubt die vollständige Router-Verwaltung. Ältere RouterOS-Versionen waren von kritischen Lücken (z. B. CVE-2018-14847) betroffen."
                summary = "RouterOS aktualisieren und Verwaltungsdienste per `/ip service` auf Admin-Netze beschränken."
                config += "`/ip service set winbox address=192.168.88.0/24` (Admin-Netz) bzw. `disabled=yes` für ungenutzte Dienste (api, telnet, ftp, www)."
                doc(Docs.MIKROTIK, "MikroTik Security")
            }
            111, 2049 -> out += finding("R-NFS", C.EXPOSED_SERVICE, S.MEDIUM, "RPC/NFS-Dienste erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port $p offen."
                description = "NFS-Freigaben sind häufig nur per IP-Adresse geschützt. Fehlerhafte Exporte (`*`, `no_root_squash`) ermöglichen Vollzugriff."
                summary = "NFS-Exporte auf konkrete Hosts beschränken, `root_squash` verwenden, nicht benötigte RPC-Dienste deaktivieren."
                verification += "`showmount -e ${ip(d)}` prüfen: nur erwartete Freigaben/Hosts."
            }
            1080 -> out += finding("R-SOCKS", C.EXPOSED_SERVICE, S.MEDIUM, "SOCKS-Proxy erreichbar", d, s) {
                status = AffectedStatus.PROBABLE; statusReason = "Port 1080 offen."
                description = "Ein offener Proxy kann Netzwerksegmentierung umgehen oder für anonymisierten Missbrauch verwendet werden."
                summary = "Proxy-Authentifizierung erzwingen oder Dienst deaktivieren."
            }
            2375 -> if (s.http?.pathFindings?.containsKey("/version") == true || s.facts["probe.error"] == null) out += finding("R-DOCKER-API", C.MISSING_AUTH, S.CRITICAL, "Docker-API ohne TLS/Authentifizierung", d, s) {
                status = if (s.http?.pathFindings?.containsKey("/version") == true) AffectedStatus.CONFIRMED else AffectedStatus.PROBABLE
                statusReason = if (status == AffectedStatus.CONFIRMED) "GET /version wurde ohne Authentifizierung beantwortet." else "Port 2375 (unverschlüsselte Docker-API) offen."
                description = "Wer die Docker-API erreicht, kann Container mit Root-Rechten auf dem Host starten – das entspricht vollständiger Kontrolle über den Server."
                summary = "TCP-Socket der Docker-API deaktivieren oder mit TLS-Client-Zertifikaten (Port 2376) absichern."
                config += listOf("daemon.json: `\"hosts\": [\"unix:///var/run/docker.sock\"]`", "falls Fernzugriff nötig: `tlsverify`, `tlscacert`, `tlscert`, `tlskey` (Port 2376)")
                downtime = "Neustart des Docker-Daemons (laufende Container ggf. kurz betroffen)"
                doc(Docs.DOCKER_SEC, "Protect the Docker daemon socket")
            }
        }
        // Web exposure path findings
        s.http?.pathFindings?.forEach { (path, text) ->
            when (path) {
                "/.git/HEAD" -> out += finding("R-HTTP-GIT", C.INFORMATION_DISCLOSURE, S.HIGH, "Git-Repository über Webserver abrufbar", d, s) {
                    statusReason = "GET $path lieferte Git-Metadaten (Inhalt wurde nicht gespeichert)."
                    description = "Über das .git-Verzeichnis lässt sich oft der komplette Quellcode inkl. Zugangsdaten rekonstruieren."
                    evidence += text
                    summary = "Zugriff auf .git-Verzeichnisse im Webserver sperren und das Verzeichnis aus dem Webroot entfernen."
                    config += listOf("nginx: `location ~ /\\.git { deny all; }`", "Apache: `RedirectMatch 404 /\\.git`")
                }
                "/.env" -> out += finding("R-HTTP-ENV", C.INFORMATION_DISCLOSURE, S.HIGH, "Konfigurationsdatei .env öffentlich abrufbar", d, s) {
                    statusReason = "GET $path lieferte KEY=VALUE-Zeilen (Inhalt wurde nicht gespeichert)."
                    description = ".env-Dateien enthalten typischerweise Datenbank-Passwörter, API-Schlüssel und Secrets."
                    summary = "Datei aus dem Webroot entfernen, Zugriff sperren und ALLE enthaltenen Secrets rotieren."
                    steps += "Alle Passwörter/Schlüssel aus der Datei als kompromittiert betrachten und erneuern."
                }
                "/server-status" -> out += finding("R-HTTP-STATUS", C.INFORMATION_DISCLOSURE, S.MEDIUM, "Apache mod_status öffentlich", d, s) {
                    statusReason = "GET $path lieferte die Statusseite."
                    description = "Die Statusseite zeigt aktuelle Anfragen inkl. URLs, Client-IP-Adressen und virtuelle Hosts."
                    summary = "`<Location /server-status>` auf `Require local` beschränken."
                }
                "/_all_dbs" -> out += finding("R-COUCHDB-NOAUTH", C.MISSING_AUTH, S.CRITICAL, "CouchDB ohne Authentifizierung (\"Admin Party\")", d, s) {
                    statusReason = "GET $path wurde ohne Anmeldung beantwortet."
                    description = "Die Datenbankliste ist ohne Anmeldung abrufbar – Daten können gelesen und verändert werden."
                    summary = "Admin-Benutzer anlegen und `require_valid_user = true` setzen."
                }
                "/version" -> {}
            }
        }
        return out
    }

    // --------------------------------------------------------------------------------------------------- TLS
    private fun tlsRules(d: Device, s: ServiceInfo, now: Long): List<Finding> {
        val t = s.tls ?: return emptyList()
        val out = ArrayList<Finding>()
        val protos = t.supportedProtocols.toSet()
        fun tlsBase(b: FindingBuilder) {
            b.statusReason = "Durch einen eigenen ClientHello-Test festgestellt (Handshake wurde nicht abgeschlossen)."
            b.evidence += "Unterstützte Protokolle: ${t.supportedProtocols.joinToString()}"
            b.doc(Docs.MOZILLA_TLS, "Mozilla SSL Configuration Generator")
            b.doc(Docs.BSI_TLS, "BSI TR-02102-2 (TLS)")
            b.verification += "Remediation Scan bzw. `openssl s_client -connect ${ip(d)}:${s.port} -tls1` (muss scheitern)."
        }
        if ("SSLv2" in protos) out += finding("R-TLS-SSLV2", C.TLS, S.HIGH, "SSLv2 aktiviert (DROWN)", d, s) {
            tlsBase(this); cveId = "CVE-2016-0800"
            description = "SSLv2 ist seit 2011 verboten (RFC 6176) und kryptografisch gebrochen. Über DROWN können sogar TLS-Verbindungen mit demselben Schlüssel entschlüsselt werden."
            summary = "SSLv2 vollständig deaktivieren; Firmware/Software aktualisieren."
        }
        if ("SSLv3" in protos) out += finding("R-TLS-SSLV3", C.TLS, S.MEDIUM, "SSLv3 aktiviert (POODLE)", d, s) {
            tlsBase(this); cveId = "CVE-2014-3566"
            description = "SSLv3 ist durch POODLE angreifbar und seit RFC 7568 verboten."
            summary = "SSLv3 deaktivieren (nur TLS 1.2 und 1.3 erlauben)."
        }
        if ("TLSv1.0" in protos) out += finding("R-TLS-TLS10", C.TLS, S.MEDIUM, "Veraltetes TLS 1.0 aktiviert", d, s) {
            tlsBase(this)
            description = "TLS 1.0 ist seit RFC 8996 (2021) veraltet und unterstützt keine modernen AEAD-Verfahren."
            summary = "TLS 1.0/1.1 deaktivieren, nur TLS 1.2+ erlauben."
            config += listOf("nginx: `ssl_protocols TLSv1.2 TLSv1.3;`", "Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`")
        }
        if ("TLSv1.1" in protos && "TLSv1.0" !in protos) out += finding("R-TLS-TLS11", C.TLS, S.LOW, "Veraltetes TLS 1.1 aktiviert", d, s) {
            tlsBase(this)
            description = "TLS 1.1 ist seit RFC 8996 veraltet."
            summary = "TLS 1.1 deaktivieren, nur TLS 1.2+ erlauben."
        }
        if ("TLSv1.2" !in protos && "TLSv1.3" !in protos && protos.isNotEmpty()) out += finding("R-TLS-NO-MODERN", C.TLS, S.HIGH, "Kein TLS 1.2/1.3 verfügbar", d, s) {
            tlsBase(this)
            description = "Der Dienst unterstützt ausschließlich veraltete Protokolle. Moderne Clients verweigern die Verbindung, Angreifer können die Verschlüsselung schwächen."
            summary = "Firmware/Software aktualisieren; bei fehlendem Update Gerät ersetzen."
            effort = "ca. 30–60 Minuten (Update) bzw. Gerätetausch"
        }
        val weak = t.weakCipherClasses
        if ("EXPORT" in weak) out += finding("R-TLS-EXPORT", C.TLS, S.HIGH, "EXPORT-Cipher akzeptiert (FREAK/Logjam)", d, s) { tlsBase(this); cveId = "CVE-2015-0204"
            description = "Der Server akzeptiert absichtlich geschwächte 40/56-Bit-Exportverfahren."; summary = "Export-Cipher deaktivieren (`!EXPORT`)." }
        if ("NULL" in weak) out += finding("R-TLS-NULL", C.TLS, S.HIGH, "NULL-Cipher akzeptiert (keine Verschlüsselung)", d, s) { tlsBase(this)
            description = "Der Server akzeptiert Cipher-Suites ganz ohne Verschlüsselung."; summary = "NULL-Cipher deaktivieren (`!eNULL`)." }
        if ("ANON" in weak) out += finding("R-TLS-ANON", C.TLS, S.HIGH, "Anonyme Cipher akzeptiert (keine Server-Authentifizierung)", d, s) { tlsBase(this)
            description = "Anonyme (A)DH-Verfahren erlauben triviale Man-in-the-Middle-Angriffe."; summary = "Anonyme Cipher deaktivieren (`!aNULL`)." }
        if ("RC4" in weak) out += finding("R-TLS-RC4", C.TLS, S.MEDIUM, "RC4-Cipher akzeptiert", d, s) { tlsBase(this); cveId = "CVE-2015-2808"
            description = "RC4 ist gebrochen (RFC 7465) – Teile verschlüsselter Daten können rekonstruiert werden."; summary = "RC4 deaktivieren (`!RC4`)." }
        if ("3DES" in weak || "DES" in weak) out += finding("R-TLS-3DES", C.TLS, S.MEDIUM, "64-Bit-Blockchiffre (3DES/DES) akzeptiert (SWEET32)", d, s) { tlsBase(this); cveId = "CVE-2016-2183"
            description = "3DES/DES mit 64-Bit-Blöcken ist durch SWEET32 angreifbar."; summary = "3DES/DES deaktivieren (`!3DES:!DES`)." }
        if (t.compressionEnabled == true) out += finding("R-TLS-COMPRESSION", C.TLS, S.MEDIUM, "TLS-Kompression aktiv (CRIME)", d, s) { tlsBase(this); cveId = "CVE-2012-4929"
            description = "TLS-Kompression ermöglicht das Erraten geheimer Werte (z. B. Session-Cookies)."; summary = "TLS-Kompression deaktivieren (OpenSSL: `SSL_OP_NO_COMPRESSION`)." }
        if (t.secureRenegotiation == false && ("TLSv1.2" in protos || "TLSv1.0" in protos || "TLSv1.1" in protos)) out += finding("R-TLS-RENEG", C.TLS, S.LOW, "Keine sichere Renegotiation (RFC 5746)", d, s) {
            tlsBase(this); status = AffectedStatus.PROBABLE; statusReason = "ServerHello enthielt keine renegotiation_info-Erweiterung."; cveId = "CVE-2009-3555"
            description = "Ohne RFC-5746-Unterstützung sind Renegotiation-Injection-Angriffe möglich."; summary = "TLS-Bibliothek/Firmware aktualisieren."
        }
        if (t.heartbeatExtension == true) out += finding("R-TLS-HEARTBEAT", C.TLS, S.LOW, "TLS-Heartbeat-Erweiterung aktiv (Heartbleed nicht ausgeschlossen)", d, s) {
            tlsBase(this); status = AffectedStatus.UNVERIFIABLE; cveId = "CVE-2014-0160"
            statusReason = "Der Server handelt die Heartbeat-Erweiterung aus. Ein Heartbleed-Speicherauslesetest wird bewusst NICHT durchgeführt (wäre eine Ausnutzung)."
            description = "Die Heartbeat-Erweiterung ist Voraussetzung für Heartbleed (OpenSSL 1.0.1–1.0.1f). Ob die eingesetzte Version betroffen ist, lässt sich ohne Ausnutzung nicht feststellen."
            summary = "OpenSSL-Version prüfen und aktualisieren; Heartbeat-Erweiterung deaktivieren."
        }
        t.certificate?.let { c ->
            fun certBase(b: FindingBuilder) {
                b.evidence += "Zertifikat: ${c.subject.take(120)}"
                b.evidence += "Aussteller: ${c.issuer.take(120)}"
                b.evidence += "Gültig: ${TlsScanner.formatDate(c.notBefore)} – ${TlsScanner.formatDate(c.notAfter)}"
                b.doc(Docs.CERT_LETSENCRYPT, "Let's Encrypt Dokumentation")
            }
            if (TlsScanner.isExpired(c, now)) out += finding("R-CERT-EXPIRED", C.CERTIFICATE, S.MEDIUM, "TLS-Zertifikat abgelaufen", d, s) {
                certBase(this); statusReason = "Ablaufdatum des Serverzertifikats ausgewertet."
                description = "Abgelaufene Zertifikate führen zu Warnmeldungen, an die sich Nutzer gewöhnen – echte Man-in-the-Middle-Angriffe fallen dann nicht mehr auf."
                summary = "Neues Zertifikat ausstellen und installieren (bei Geräten: Zertifikat in der Weboberfläche erneuern)."
                verification += "Remediation Scan: Ablaufdatum liegt in der Zukunft."
            } else if (TlsScanner.expiresWithinDays(c, 30, now)) out += finding("R-CERT-EXPIRING", C.CERTIFICATE, S.LOW, "TLS-Zertifikat läuft in weniger als 30 Tagen ab", d, s) {
                certBase(this); statusReason = "Ablaufdatum ausgewertet."
                description = "Das Zertifikat läuft bald ab."; summary = "Zertifikat rechtzeitig erneuern, idealerweise automatisiert (ACME)."
            }
            if (TlsScanner.notYetValid(c, now)) out += finding("R-CERT-NOTYET", C.CERTIFICATE, S.LOW, "TLS-Zertifikat noch nicht gültig", d, s) {
                certBase(this); description = "Das Zertifikat ist erst ab ${TlsScanner.formatDate(c.notBefore)} gültig – häufig falsche Systemzeit des Geräts."
                summary = "Systemzeit/NTP des Geräts prüfen und Zertifikat neu ausstellen."
            }
            val sig = c.signatureAlgorithm.uppercase()
            if (!c.selfSigned && (sig.contains("MD5") || sig.contains("SHA1"))) out += finding("R-CERT-WEAKSIG", C.CERTIFICATE, S.MEDIUM, "Zertifikat mit schwacher Signatur (${c.signatureAlgorithm})", d, s) {
                certBase(this); description = "MD5/SHA-1-Signaturen gelten als unsicher (Kollisionsangriffe)."; summary = "Zertifikat mit SHA-256 (oder besser) neu ausstellen."
            }
            if ((c.publicKeyAlgorithm == "RSA" && c.publicKeyBits in 1..2047) || (c.publicKeyAlgorithm.startsWith("EC") && c.publicKeyBits in 1..223)) out += finding("R-CERT-WEAKKEY", C.CERTIFICATE, S.MEDIUM, "Zu kurzer Zertifikatsschlüssel (${c.publicKeyAlgorithm} ${c.publicKeyBits} Bit)", d, s) {
                certBase(this); description = "Schlüssel unter 2048 Bit (RSA) bzw. 224 Bit (EC) gelten nach BSI TR-02102 nicht mehr als sicher."
                summary = "Neues Schlüsselpaar mit RSA ≥ 3072 Bit oder ECDSA P-256 erzeugen."
            }
            if (c.selfSigned && s.http?.looksLikeAdmin == true) out += finding("R-CERT-SELFSIGNED", C.CERTIFICATE, S.INFO, "Selbstsigniertes Zertifikat auf Verwaltungsoberfläche", d, s) {
                certBase(this); description = "Selbstsignierte Zertifikate sind bei Heimgeräten üblich, verhindern aber, dass Browser Man-in-the-Middle-Angriffe erkennen."
                summary = "Optional: Zertifikat einer eigenen internen CA oder per ACME/DNS-Challenge ausstellen; Fingerprint beim ersten Zugriff prüfen."
                effort = "ca. 30–60 Minuten"
            }
        }
        return out
    }

    // -------------------------------------------------------------------------------------------------- HTTP
    private fun httpRules(d: Device, s: ServiceInfo): List<Finding> {
        val h = s.http ?: return emptyList()
        val out = ArrayList<Finding>()
        val isTls = s.tunnel == "ssl" || s.tls != null
        val app = h.application ?: s.product ?: "Weboberfläche"
        if (!isTls && h.looksLikeAdmin && h.redirectsToHttps != true) out += finding("R-HTTP-ADMIN-CLEAR", C.ADMIN_INTERFACE, S.MEDIUM, "Verwaltungsoberfläche über unverschlüsseltes HTTP ($app)", d, s) {
            statusReason = "Anmeldeformular bzw. Admin-Oberfläche per HTTP ohne Umleitung auf HTTPS erreichbar."
            description = "Zugangsdaten zur Geräteverwaltung werden im Klartext übertragen und können im LAN/WLAN mitgeschnitten werden."
            h.title?.let { evidence += "Seitentitel: $it" }
            evidence += "HTTP-Status: ${h.statusLine ?: h.statusCode}"
            summary = "HTTPS für die Verwaltung aktivieren und HTTP auf HTTPS umleiten (bzw. HTTP-Verwaltung deaktivieren)."
            steps += listOf("In der Geräteverwaltung die Option \"HTTPS/Sichere Verbindung\" aktivieren und \"HTTP-Zugriff\" deaktivieren oder umleiten.",
                "Verwaltung nur aus einem Admin-Netz bzw. über VPN erlauben.", "Passwort der Weboberfläche ändern, falls es bislang über HTTP genutzt wurde.")
            verification += "Remediation Scan: Port ${s.port} liefert eine Umleitung auf https:// oder ist geschlossen."
            effort = "ca. 10–20 Minuten"
        }
        if (!isTls && h.authScheme.equals("Basic", true)) out += finding("R-HTTP-BASIC-CLEAR", C.UNENCRYPTED, S.MEDIUM, "HTTP-Basic-Authentifizierung ohne Verschlüsselung", d, s) {
            statusReason = "WWW-Authenticate: Basic über unverschlüsseltes HTTP."
            description = "Basic-Auth überträgt Benutzername und Passwort lediglich Base64-kodiert – faktisch im Klartext."
            h.authRealm?.let { evidence += "Realm: $it" }
            summary = "HTTPS erzwingen; Basic-Auth nur innerhalb von TLS verwenden."
        }
        if (h.missingSecurityHeaders.isNotEmpty() && (h.looksLikeAdmin || isTls)) out += finding("R-HTTP-HEADERS", C.HTTP_HEADERS, S.LOW, "Fehlende HTTP-Sicherheitsheader ($app)", d, s) {
            statusReason = "Antwort-Header von GET / ausgewertet."
            description = "Sicherheitsheader schützen Browser-Nutzer vor Clickjacking, MIME-Sniffing und Downgrade-Angriffen. Fehlend: ${h.missingSecurityHeaders.joinToString()}."
            evidence += "Fehlende Header: ${h.missingSecurityHeaders.joinToString()}"
            summary = "Fehlende Sicherheitsheader im Webserver bzw. Reverse-Proxy ergänzen."
            config += buildList {
                if ("Strict-Transport-Security" in h.missingSecurityHeaders) add("`Strict-Transport-Security: max-age=31536000; includeSubDomains`")
                if ("X-Content-Type-Options" in h.missingSecurityHeaders) add("`X-Content-Type-Options: nosniff`")
                if ("X-Frame-Options" in h.missingSecurityHeaders) add("`X-Frame-Options: DENY` bzw. CSP `frame-ancestors 'none'`")
                if ("Content-Security-Policy" in h.missingSecurityHeaders) add("`Content-Security-Policy: default-src 'self'` (an Anwendung anpassen)")
                if ("Referrer-Policy" in h.missingSecurityHeaders) add("`Referrer-Policy: strict-origin-when-cross-origin`")
            }
            alternatives += "Bei Geräten ohne Konfigurationsmöglichkeit: Firmware-Update prüfen oder Zugriff über einen Reverse-Proxy mit Headern absichern."
            doc(Docs.OWASP_HEADERS, "OWASP Secure Headers Project")
            effort = "ca. 15–30 Minuten (Server) – bei Geräten oft nicht konfigurierbar"
        }
        if (h.insecureCookies.isNotEmpty() && h.looksLikeAdmin) out += finding("R-HTTP-COOKIES", C.HTTP_HEADERS, S.LOW, "Cookies ohne Sicherheitsattribute", d, s) {
            statusReason = "Set-Cookie-Header ausgewertet."
            description = "Sitzungs-Cookies ohne Secure/HttpOnly/SameSite können gestohlen oder bei Cross-Site-Angriffen missbraucht werden."
            evidence += h.insecureCookies.take(5)
            summary = "Cookies mit `Secure; HttpOnly; SameSite=Lax|Strict` setzen."
        }
        if (h.directoryListing) out += finding("R-HTTP-DIRLIST", C.INFORMATION_DISCLOSURE, S.MEDIUM, "Verzeichnisauflistung aktiviert", d, s) {
            statusReason = "Seitentitel \"Index of /\"."
            description = "Der Webserver listet Dateien auf – sensible Dateien (Backups, Konfigurationen) werden auffindbar."
            summary = "Verzeichnisauflistung deaktivieren (Apache `Options -Indexes`, nginx `autoindex off`)."
        }
        // Elasticsearch: GET / answered with cluster information → no authentication
        if (h.application == "Elasticsearch" && h.statusCode == 200) out += finding("R-ELASTIC-NOAUTH", C.MISSING_AUTH, S.CRITICAL, "Elasticsearch ohne Authentifizierung", d, s) {
            statusReason = "GET / lieferte Cluster-Informationen ohne Anmeldung."
            description = "Ohne aktivierte Security können alle Indizes gelesen, verändert und gelöscht werden."
            summary = "Elasticsearch-Security aktivieren (`xpack.security.enabled: true`) und Passwörter setzen."
            doc(Docs.ELASTIC_SEC, "Elasticsearch minimal security")
        }
        return out
    }

    // --------------------------------------------------------------------------------------------------- SMB
    private fun smbRules(d: Device, s: ServiceInfo): List<Finding> {
        val m = s.smb ?: return emptyList()
        val out = ArrayList<Finding>()
        if (m.smb1Enabled == true) out += finding("R-SMB1", C.SMB, S.HIGH, "SMBv1 aktiviert", d, s) {
            statusReason = "Der Server akzeptierte den SMB1-Dialekt \"NT LM 0.12\" (nur Aushandlung, keine Anmeldung)."
            description = "SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue, MS17-010). Microsoft empfiehlt die vollständige Deaktivierung."
            evidence += "Dialekte: ${m.dialects.joinToString()}"
            summary = "SMBv1 auf Server und Clients deaktivieren."
            steps += listOf("Windows (PowerShell als Admin): `Set-SmbServerConfiguration -EnableSMB1Protocol \$false -Force`",
                "Windows-Feature entfernen: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`",
                "Samba (smb.conf): `server min protocol = SMB2_10` (besser `SMB3`)", "NAS-Geräte: in den Dateidienst-Einstellungen \"Minimale SMB-Version\" auf SMB2/SMB3 setzen.",
                "Alte Geräte (Scanner, Multifunktionsdrucker), die nur SMB1 können, identifizieren und aktualisieren/ersetzen.")
            verification += "Remediation Scan: SMB1-Aushandlung wird abgelehnt. Windows: `Get-SmbServerConfiguration | Select EnableSMB1Protocol` = False."
            downtime = "Neustart kann erforderlich sein"
            doc(Docs.MS_SMB1, "Microsoft: SMBv1 erkennen, aktivieren und deaktivieren")
        }
        if (m.signingRequired == false) out += finding("R-SMB-SIGNING", C.SMB, S.MEDIUM, "SMB-Signierung nicht erzwungen", d, s) {
            statusReason = "SMB2-Negotiate: SecurityMode \"signing enabled\"=${m.signingEnabled}, \"required\"=false."
            description = "Ohne erzwungene Signierung sind NTLM-Relay- und Man-in-the-Middle-Angriffe auf SMB-Verbindungen möglich."
            summary = "SMB-Signierung auf Servern (und Clients) verpflichtend machen."
            steps += listOf("Windows: `Set-SmbServerConfiguration -RequireSecuritySignature \$true -Force` (bzw. GPO \"Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)\").",
                "Samba: `server signing = mandatory` in smb.conf.", "Auf ältere Clients achten, die keine Signierung unterstützen.")
            verification += "Remediation Scan: Negotiate meldet \"signing required\"."
            doc(Docs.MS_SMB_SIGNING, "Microsoft: SMB-Signierung")
        }
        val build = m.osBuild
        val win = m.osVersion
        if (m.compressionAdvertised == true && m.highestDialect == "SMB 3.1.1") {
            val vulnerableBuild = build == 18362 || build == 18363
            if (vulnerableBuild || build == null) out += finding("R-SMBGHOST", C.CVE, S.CRITICAL, "SMBGhost (CVE-2020-0796) möglich", d, s) {
                cveId = "CVE-2020-0796"; cvss = 10.0; cvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                status = if (vulnerableBuild) AffectedStatus.PROBABLE else AffectedStatus.POTENTIAL
                statusReason = if (vulnerableBuild) "SMB 3.1.1 mit Kompression und Windows-Build $build (1903/1909). Der Patch-Stand (KB4551762) ist ohne Anmeldung nicht prüfbar." else
                    "SMB 3.1.1 mit Kompression angeboten; Windows-Build unbekannt."
                description = "Eine Schwachstelle in der SMBv3-Kompression erlaubt Codeausführung ohne Anmeldung (wurmfähig). Betroffen: Windows 10/Server 1903 und 1909 ohne Update vom März 2020."
                evidence += "Höchster Dialekt: ${m.highestDialect}, Kompression angeboten"; win?.let { evidence += "Betriebssystem: $it" }
                summary = "Windows-Updates installieren (KB4551762 oder neuer kumulatives Update)."
                alternatives += "Workaround: SMBv3-Kompression deaktivieren: `Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' DisableCompression -Type DWORD -Value 1 -Force`"
                verification += "Windows Update-Verlauf prüfen; Build-Revision ≥ 18362.720 bzw. 18363.720."
                doc(Docs.SMBGHOST, "Microsoft Security Update Guide CVE-2020-0796")
            }
        }
        if (m.smb1Enabled == true && build != null && win != null && build <= 9600 && !win.startsWith("Samba")) out += finding("R-MS17-010", C.CVE, S.HIGH, "EternalBlue / MS17-010 nicht ausgeschlossen", d, s) {
            cveId = "CVE-2017-0144"; cvss = 8.1; cvssVector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
            status = AffectedStatus.POTENTIAL
            statusReason = "SMBv1 aktiv auf $win. Ob das Update MS17-010 installiert ist, wurde bewusst nicht geprüft (die bekannte \"sichere\" Prüfung erfordert eine anonyme Sitzung)."
            description = "Die über EternalBlue ausgenutzte SMBv1-Schwachstelle erlaubt Codeausführung ohne Anmeldung (WannaCry). Betroffen sind ungepatchte Windows-Systeme mit SMBv1."
            summary = "MS17-010 bzw. aktuelle kumulative Updates installieren und SMBv1 deaktivieren; nicht mehr unterstützte Windows-Versionen ersetzen."
            doc(Docs.MS17_010, "Microsoft Security Bulletin MS17-010")
        }
        return out
    }

    // --------------------------------------------------------------------------------------------------- RDP
    private fun rdpRules(d: Device, s: ServiceInfo): List<Finding> {
        val r = s.rdp ?: return emptyList()
        val out = ArrayList<Finding>()
        if (r.nlaRequired == false) out += finding("R-RDP-NO-NLA", C.MISCONFIGURATION, S.HIGH, "RDP ohne erzwungene Network Level Authentication", d, s) {
            statusReason = "Der Server akzeptierte eine Verbindung mit reiner TLS-Sicherheit ohne CredSSP."
            description = "Ohne NLA wird die Anmeldemaske vor jeder Authentifizierung angezeigt – das erhöht die Angriffsfläche (u. a. BlueKeep, Brute-Force, DoS)."
            evidence += "Ausgewähltes Protokoll: ${r.selectedProtocol ?: "?"}"
            summary = "NLA erzwingen."
            steps += listOf("Systemeigenschaften → Remote → \"Verbindungen nur von Computern zulassen, auf denen Remotedesktop mit Authentifizierung auf Netzwerkebene ausgeführt wird\" aktivieren.",
                "Per GPO: Computerkonfiguration → Administrative Vorlagen → Windows-Komponenten → Remotedesktopdienste → Sicherheit → \"Benutzerauthentifizierung mit NLA erforderlich\".")
            verification += "Remediation Scan: Server antwortet bei reiner TLS-Anfrage mit HYBRID_REQUIRED_BY_SERVER."
            doc(Docs.MS_RDP_NLA, "Microsoft: Remotedesktop-Zugriff")
        }
        if (r.standardRdpSecurityAllowed == true) out += finding("R-RDP-STDSEC", C.TLS, S.HIGH, "RDP erlaubt \"Standard RDP Security\" (ohne TLS)", d, s) {
            statusReason = "Server akzeptierte PROTOCOL_RDP."
            description = "Die alte RDP-Verschlüsselung ist anfällig für Man-in-the-Middle-Angriffe."
            summary = "Sicherheitsschicht auf \"SSL (TLS 1.2)\" bzw. NLA festlegen (GPO \"Verwendung einer bestimmten Sicherheitsschicht …\")."
        }
        val os = d.os?.value ?: ""
        if (r.nlaRequired == false && Regex("Windows (XP|Vista|7|Server 2003|Server 2008)|Windows 7 / Server 2008").containsMatchIn(os)) out += finding("R-BLUEKEEP", C.CVE, S.CRITICAL, "BlueKeep (CVE-2019-0708) nicht ausgeschlossen", d, s) {
            cveId = "CVE-2019-0708"; cvss = 9.8; cvssVector = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            status = AffectedStatus.POTENTIAL
            statusReason = "Älteres Windows ($os) mit RDP ohne NLA; Patchstand ohne Ausnutzung nicht prüfbar."
            description = "Wurmfähige Codeausführung ohne Anmeldung über RDP in Windows XP bis Windows 7/Server 2008 R2."
            summary = "Sicherheitsupdate installieren, NLA erzwingen, System auf unterstützte Windows-Version migrieren."
            doc(Docs.BLUEKEEP, "Microsoft Security Update Guide CVE-2019-0708")
        }
        if (r.nlaRequired != false) out += finding("R-RDP-EXPOSED", C.EXPOSED_SERVICE, S.LOW, "Remotedesktop (RDP) im Netz erreichbar", d, s) {
            statusReason = "RDP-Verbindungsaushandlung beantwortet."
            description = "RDP ist häufiges Ziel von Passwortangriffen. Im LAN unkritisch, sofern NLA aktiv ist und RDP nicht ins Internet weitergeleitet wird."
            summary = "RDP nur bei Bedarf aktivieren, nie direkt ins Internet freigeben (VPN verwenden), Kontosperrrichtlinie und MFA nutzen."
        }
        return out
    }

    // --------------------------------------------------------------------------------------------------- SSH
    private fun sshRules(d: Device, s: ServiceInfo): List<Finding> {
        val ssh = s.ssh ?: return emptyList()
        val out = ArrayList<Finding>()
        if (s.facts["ssh.v1"] == "true") out += finding("R-SSH-V1", C.INSECURE_PROTOCOL, S.HIGH, "SSH-Protokollversion 1 aktiviert", d, s) {
            statusReason = "Identifikationsstring meldet ${ssh.protocolVersion}."
            description = "SSHv1 ist kryptografisch gebrochen (u. a. CRC-32-Kompensationsangriff)."
            summary = "SSHv1 deaktivieren (`Protocol 2`) bzw. Software aktualisieren."
        }
        if (s.facts["ssh.terrapin"] == "true") out += finding("R-SSH-TERRAPIN", C.CVE, S.MEDIUM, "Terrapin-Angriff möglich (CVE-2023-48795)", d, s) {
            cveId = "CVE-2023-48795"; cvss = 5.9; cvssVector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"
            statusReason = "Server bietet ChaCha20-Poly1305 bzw. CBC+EtM an und unterstützt kein \"strict kex\" (aus KEXINIT ermittelt)."
            description = "Ein Angreifer in Man-in-the-Middle-Position kann Nachrichten am Verbindungsanfang entfernen und so Sicherheitserweiterungen abschwächen."
            evidence += "Strict KEX: nein"; evidence += "Ciphers: ${ssh.ciphers.take(8).joinToString()}"
            summary = "SSH-Server aktualisieren (OpenSSH ≥ 9.6 unterstützt strict kex) oder betroffene Algorithmen deaktivieren."
            config += "Workaround sshd_config: `Ciphers -chacha20-poly1305@openssh.com` und `MACs -*etm@openssh.com`"
            doc(Docs.TERRAPIN, "Terrapin Attack")
            doc(Docs.OPENSSH_CFG, "sshd_config(5)")
        }
        if (ssh.weakAlgorithms.isNotEmpty()) out += finding("R-SSH-WEAKALGO", C.TLS, if (ssh.weakAlgorithms.any { it.startsWith("Cipher") || it.startsWith("KEX:") }) S.MEDIUM else S.LOW, "Schwache SSH-Algorithmen angeboten", d, s) {
            statusReason = "Algorithmenlisten aus SSH_MSG_KEXINIT ausgewertet."
            description = "Der Server bietet veraltete Schlüsselaustausch-, Verschlüsselungs- oder MAC-Verfahren an."
            evidence += ssh.weakAlgorithms.take(10)
            summary = "Nur moderne Algorithmen zulassen."
            config += listOf("`KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org`",
                "`Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr`",
                "`MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`", "`HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256`")
            downtime = "Neustart des SSH-Dienstes (bestehende Sitzungen bleiben meist erhalten)"
            doc(Docs.OPENSSH_CFG, "sshd_config(5)")
        }
        return out
    }

    // ---------------------------------------------------------------------------------------------- EOL
    private fun eolSoftware(d: Device, s: ServiceInfo): List<Finding> {
        val pid = s.productId ?: return emptyList()
        val v = s.version ?: return emptyList()
        val e = Eol.softwareEol(pid, v) ?: return emptyList()
        if (e.eol.isAfter(LocalDate.now())) return emptyList()
        return listOf(finding("R-EOL-SW", C.OUTDATED_SOFTWARE, S.HIGH, "${e.name} wird nicht mehr unterstützt (EOL seit ${e.eol})", d, s, idSuffix = pid) {
            status = if (s.distroHint != null) AffectedStatus.POTENTIAL else AffectedStatus.PROBABLE
            statusReason = if (s.distroHint != null) "Version $v erkannt; Distribution (${s.distroHint}) bietet ggf. eigenen Langzeit-Support." else "Version $v aus Banner/Header erkannt."
            description = "Für diesen Versionszweig erscheinen keine Sicherheitsupdates mehr. Neu entdeckte Schwachstellen bleiben dauerhaft offen."
            evidence += "Erkannt: ${s.product} $v"; evidence += "End of Life: ${e.eol}"
            summary = "Auf einen unterstützten Versionszweig aktualisieren."
            steps += listOf("Backup der Anwendung/Daten erstellen.", "Kompatibilität der Anwendungen mit dem neuen Versionszweig prüfen.", "Update in Testumgebung, danach Produktivsystem aktualisieren.")
            effort = "ca. 1–4 Stunden (inkl. Test)"
            downtime = "geplante Wartung erforderlich"
            doc(Docs.ENDOFLIFE, "endoflife.date")
        })
    }

    private fun eolOs(d: Device): List<Finding> {
        val out = ArrayList<Finding>()
        // Windows via SMB/NTLM build
        val smb = d.services.firstNotNullOfOrNull { it.smb }
        if (smb?.osBuild != null && smb.osVersion != null && !smb.osVersion.startsWith("Samba")) {
            val nt = Regex("NT (\\d+)\\.(\\d+) Build (\\d+)").find(smb.osVersion)
            val win = nt?.let { Eol.windowsByVersion(it.groupValues[1].toInt(), it.groupValues[2].toInt(), it.groupValues[3].toInt()) }
            if (win?.eol != null && win.eol.isBefore(LocalDate.now())) out += finding("R-EOL-WINDOWS", C.EOL_SYSTEM, S.HIGH, "Nicht mehr unterstütztes Windows: ${win.name}", d, null) {
                status = AffectedStatus.PROBABLE
                statusReason = "Windows-Version/Build aus der NTLM-Challenge (SMB) ermittelt. Erweiterte, kostenpflichtige Updates (ESU) sind nicht erkennbar."
                description = "Für ${win.name} gibt es seit ${win.eol} keine regulären Sicherheitsupdates mehr."
                evidence += "SMB/NTLM: ${smb.osVersion}"
                summary = "Auf eine unterstützte Windows-Version aktualisieren oder ESU prüfen; bis dahin Gerät isolieren."
                steps += listOf("Datensicherung erstellen.", "Hardware-Kompatibilität für Windows 11 prüfen (TPM 2.0, Secure Boot).", "Inplace-Upgrade oder Neuinstallation durchführen.", "Falls nicht möglich: Gerät vom Internet trennen bzw. in isoliertes Netz verschieben.")
                effort = "ca. 2–4 Stunden pro System"
                doc(Docs.MS_LIFECYCLE, "Microsoft Lifecycle-Richtlinie")
            }
        }
        // Linux distribution via banners
        val distro = d.services.firstNotNullOfOrNull { it.distroHint }
        val e = Eol.distroEol(distro)
        if (e != null && e.eol.isBefore(LocalDate.now())) out += finding("R-EOL-DISTRO", C.EOL_SYSTEM, if (e.note.contains("ESM")) S.MEDIUM else S.HIGH, "Veraltete Linux-Distribution: ${e.name}", d, null) {
            status = AffectedStatus.PROBABLE
            statusReason = "Distribution aus Paketversion im Dienst-Banner abgeleitet (z. B. OpenSSH-Paketrevision)."
            description = "Der reguläre Sicherheitssupport endete am ${e.eol}${if (e.note.isNotEmpty()) " (${e.note})" else ""}."
            evidence += "Hinweis aus Banner: $distro"
            summary = "Auf eine unterstützte Version aktualisieren (z. B. `do-release-upgrade` bzw. Debian-Upgrade-Anleitung)."
            effort = "ca. 1–3 Stunden"
            downtime = "Neustart erforderlich"
            doc(Docs.ENDOFLIFE, "endoflife.date")
        }
        return out
    }

    /** Device types that should normally not share a segment with workstations/NAS. */
    val IOT_LIKE = setOf(DeviceType.IOT, DeviceType.CAMERA, DeviceType.TV, DeviceType.MEDIA_PLAYER, DeviceType.SPEAKER, DeviceType.SMART_HOME_HUB, DeviceType.GAME_CONSOLE)
    val SENSITIVE = setOf(DeviceType.COMPUTER, DeviceType.NAS, DeviceType.SERVER)

    fun isInfrastructure(d: Device) = d.type.value in setOf(DeviceType.ROUTER, DeviceType.SWITCH, DeviceType.ACCESS_POINT, DeviceType.FIREWALL) || DeviceRole.GATEWAY in d.roles
}
