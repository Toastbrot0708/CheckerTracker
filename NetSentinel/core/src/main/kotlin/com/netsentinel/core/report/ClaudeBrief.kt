package com.netsentinel.core.report

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.report.ReportBuilder.date
import com.netsentinel.core.report.ReportBuilder.pct
import com.netsentinel.core.scan.ScanComparison

/**
 * "Claude Remediation Brief": a self-contained Markdown document that can be pasted into a new Claude
 * conversation (or uploaded as a file). It starts with a ready-made prompt and contains all technical details
 * needed for a step-by-step hardening plan. Missing information is explicitly marked.
 */
object ClaudeBrief {

    const val PROMPT = "Du agierst als professioneller Cybersecurity Engineer und Netzwerkadministrator. Analysiere den folgenden Sicherheitsbericht meines autorisierten Netzwerks. " +
        "Erstelle einen priorisierten und konkreten Maßnahmenplan zur Behebung aller festgestellten Schwachstellen. Gib mir gerätespezifische Anleitungen, geeignete " +
        "Konfigurationsänderungen, sichere administrative Befehle, Update-Empfehlungen und Möglichkeiten zur Erfolgskontrolle. Berücksichtige Abhängigkeiten, Backups, " +
        "mögliche Ausfallzeiten und Rollback-Möglichkeiten. Erfinde keine Informationen. Kennzeichne fehlende Angaben und unsichere Erkenntnisse ausdrücklich."

    private const val NA = "_nicht ermittelt_"
    private fun v(s: String?) = s?.takeIf { it.isNotBlank() }?.replace("\n", " ") ?: NA
    private const val MAX_DETAILED_CVES = 30
    private const val MAX_DESC = 700

    fun render(scan: ScanResult, comparison: ScanComparison? = null, anonymized: Boolean = false): String = buildString {
        appendLine(PROMPT)
        appendLine()
        appendLine("---")
        appendLine()
        appendLine("# Claude Remediation Brief – NetSentinel")
        appendLine()
        appendLine("## 0. Kontext dieses Berichts")
        appendLine("- Erstellt: ${date(scan.finishedAt ?: scan.startedAt)} · Scan-Modus: ${scan.mode.label} · Status: ${scan.status.label}")
        appendLine("- Autorisierter Scanbereich: ${scan.scope.targets.joinToString()} (Autorisierung vom Betreiber bestätigt am ${date(scan.scope.confirmedAt)})")
        scan.scope.note?.let { appendLine("- Autorisierungsnachweis: $it") }
        appendLine("- Werkzeug: NetSentinel ${scan.tool.appVersion} auf einem Android-Smartphone im selben Netz; Root: ${if (scan.tool.rootUsed) "ja" else "nein"}; nmap: ${if (scan.tool.nmapUsed) "ja" else "nein"}")
        appendLine("- CVE-Datenbasis: NVD (${scan.tool.cveCount} CVEs, Stand ${v(scan.tool.cveDbVersion)}), CISA KEV ${v(scan.tool.kevCatalogVersion)}, FIRST EPSS ${v(scan.tool.epssDate)}")
        appendLine("- Prüfmethodik: ausschließlich nicht-destruktive Prüfungen (Banner, Protokoll-Aushandlungen, TLS-ClientHello-Tests, unauthentifizierte Statusabfragen). Keine Exploits, keine Passwortversuche, keine Anmeldungen.")
        if (anonymized) appendLine("- **Anonymisiert:** IP-/MAC-Adressen, Hostnamen und SSIDs wurden durch Pseudonyme ersetzt (Adressbereiche 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Bitte die Pseudonyme in Anleitungen beibehalten.")
        appendLine("- Statusklassen: **bestätigt** (sichere Prüfung) · **wahrscheinlich** (Version eindeutig im betroffenen Bereich) · **potenziell** (unsichere Zuordnung, z. B. Distributions-Backports) · **nicht überprüfbar** · **nicht betroffen**.")
        appendLine("- Wichtig: Ein dokumentierter öffentlicher Exploit ist kein Nachweis, dass die Schwachstelle in diesem Netz ausnutzbar ist.")
        appendLine()
        appendLine("## 1. Gesamtbewertung")
        scan.score?.let { appendLine("- Security Score: **${it.value}/100** (${it.label}), Prüfabdeckung ${it.coveragePercent} %") }
        appendLine("- Geräte: ${scan.stats.devices} · offene TCP/UDP-Dienste: ${scan.stats.openTcpPorts}/${scan.stats.openUdpPorts} · Befunde: ${scan.stats.findings} · kritische CVEs: ${scan.stats.criticalCves} · CISA-KEV-Treffer: ${scan.stats.kevCount}")
        ReportBuilder.executiveSummary(scan).forEach { appendLine("- $it") }
        appendLine()
        appendLine("## 2. Netzwerk")
        val n = scan.network
        appendLine("- Verbindung: ${n.transport}, Schnittstelle ${v(n.interfaceName)}, eigenes Gerät ${v(n.ipv4Address)}")
        appendLine("- Subnetz ${v(n.ipv4Subnet)}, Gateway ${v(n.gateways.joinToString())}, DNS ${v(n.dnsServers.joinToString())}, DHCP ${v(n.dhcpServer)}")
        if (n.ipv6Prefixes.isNotEmpty()) appendLine("- IPv6-Präfixe: ${n.ipv6Prefixes.joinToString()}")
        n.wifi?.let { w -> appendLine("- WLAN: SSID ${v(w.ssid)}, Sicherheit ${v(w.security)}, Capabilities ${v(w.capabilities)}, Band ${w.frequencyMhz?.let { "$it MHz" } ?: NA}, weitere APs mit gleicher SSID: ${w.otherBssidsSameSsid.size}") }
        appendLine()
        appendLine("### Logische Topologie")
        appendLine("```")
        append(ReportBuilder.asciiTopology(scan))
        appendLine("```")
        appendLine()
        appendLine("## 3. Geräteübersicht")
        appendLine("| Gerät | IP | MAC | Hersteller (OUI) | Typ | Modell | Betriebssystem | Firmware | Risiko | Offene Dienste |")
        appendLine("|---|---|---|---|---|---|---|---|---|---|")
        scan.devices.forEach { d ->
            appendLine("| ${d.displayName} | ${d.primaryAddress} | ${d.mac ?: NA} | ${d.vendor ?: NA} | ${d.type.value.label}${if (d.type.isEstimate) " (geschätzt, ${d.type.confidence} %)" else ""} | ${d.model?.value ?: NA} | ${d.os?.let { "${it.value}${if (it.isEstimate) " (geschätzt)" else ""}" } ?: NA} | ${d.firmware?.value ?: NA} | ${d.risk.label} | ${d.openServices.joinToString(", ") { "${it.port}/${it.protocol.name.lowercase()}" }.ifEmpty { "–" }} |")
        }
        appendLine()
        appendLine("## 4. Priorisierte Maßnahmenübersicht (Vorschlag von NetSentinel)")
        ReportBuilder.actions(scan).forEachIndexed { i, a ->
            appendLine("${i + 1}. **[${a.priority.name} – ${a.priority.label}, ${a.priority.timeframe}] ${a.title}** – ${a.detail} _Betroffen:_ ${a.devices.joinToString()}. _Geschätzter Aufwand:_ ${a.effort}.")
        }
        appendLine()
        appendLine("## 5. Befunde im Detail")
        val open = ReportBuilder.openFindings(scan).sortedWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.kev != null }.thenByDescending { it.severity.rank }.thenByDescending { it.cvssScore ?: 0.0 })
        var detailed = 0
        var detailedCves = 0
        val byDevice = open.groupBy { it.deviceKey }
        val deviceOrder = byDevice.keys.sortedBy { key -> byDevice[key]!!.minOf { it.priority.ordinal } }
        for (key in deviceOrder) {
            val list = byDevice[key]!!
            val d = scan.devices.firstOrNull { it.key == key }
            appendLine("### ${d?.let { "${it.displayName} (${it.primaryAddress})" } ?: "Netzwerkweite Befunde (WLAN/Segmentierung)"}")
            val cves = list.filter { it.category == FindingCategory.CVE }
            val others = list.filter { it.category != FindingCategory.CVE }
            for (f in others) { appendFinding(scan, d, f); detailed++ }
            if (cves.isNotEmpty()) {
                val bySvc = cves.groupBy { "${it.port}|${it.detectedProduct}" }
                for ((_, svcList) in bySvc) {
                    val first = svcList.first()
                    appendLine("#### ${first.detectedProduct} ${first.detectedVersion ?: ""} auf Port ${first.port ?: NA} – ${svcList.size} CVE(s)")
                    appendLine("| CVE | CVSS | EPSS | KEV | Status | Fix-Version | Priorität |")
                    appendLine("|---|---|---|---|---|---|---|")
                    svcList.forEach { f -> appendLine("| ${f.cveId} | ${f.cvssScore ?: NA} | ${pct(f.epss)} | ${if (f.kev != null) "JA (${f.kev.dateAdded})" else "nein"} | ${f.status.label} | ${f.fixedVersion ?: NA} | ${f.priority.name} |") }
                    appendLine()
                    svcList.filter { it.kev != null || it.priority == Priority.P1 }.take(4).ifEmpty { svcList.take(1) }.forEach {
                        if (detailedCves < MAX_DETAILED_CVES) { appendFinding(scan, d, it); detailedCves++ }
                    }
                    if (svcList.size > 1) appendLine("_Die übrigen CVEs dieses Dienstes sind in der Tabelle oben aufgeführt; die Behebung erfolgt gemeinsam durch das Update auf die neueste Version._\n")
                }
            }
        }
        if (open.isEmpty()) appendLine("Keine offenen Befunde. Bitte trotzdem allgemeine Härtungsempfehlungen für die erkannten Geräte geben (und dabei kennzeichnen, dass keine konkreten Schwachstellen vorlagen).")
        appendLine()
        comparison?.let { c ->
            appendLine("## 6. Veränderungen seit dem letzten Scan (${date(c.olderDate)})")
            appendLine("- Score ${c.scoreBefore ?: NA} → ${c.scoreAfter ?: NA}; neue Geräte: ${c.newDevices.joinToString().ifEmpty { "keine" }}; neu geöffnete Ports: ${c.newOpenPorts.joinToString { "${it.ip}:${it.port}" }.ifEmpty { "keine" }}")
            appendLine("- Neue Befunde: ${c.newFindings.size}; nicht mehr festgestellt: ${c.resolvedFindings.size}")
            appendLine()
        }
        appendLine("## 7. Fehlende Angaben, Unsicherheiten und Grenzen")
        scan.limitations.forEach { appendLine("- $it") }
        val unknownOs = scan.devices.count { it.os == null }
        if (unknownOs > 0) appendLine("- Bei $unknownOs Gerät(en) konnte das Betriebssystem nicht ermittelt werden.")
        val noFw = scan.devices.count { it.firmware == null && it.type.value.name in setOf("ROUTER", "ACCESS_POINT", "CAMERA", "NAS", "PRINTER", "IOT", "SWITCH") }
        if (noFw > 0) appendLine("- Bei $noFw Netzwerk-/IoT-Gerät(en) ist die Firmwareversion unbekannt – bitte am Gerät prüfen.")
        appendLine()
        appendLine("## 8. Gewünschtes Ergebnis")
        appendLine("1. Priorisierter Maßnahmenplan (Sofort / 1–2 Wochen / 30 Tage / Wartung) mit Begründung.")
        appendLine("2. Pro Gerät: konkrete Schritte, Befehle bzw. Menüpfade, benötigte Backups, erwartete Ausfallzeit, Rollback-Plan.")
        appendLine("3. Abhängigkeiten zwischen Maßnahmen (z. B. erst Firmware-Update, dann Konfiguration).")
        appendLine("4. Erfolgskontrolle je Maßnahme (danach NetSentinel \"Remediation Scan\" ausführen).")
        appendLine("5. Ausdrückliche Kennzeichnung, wo Informationen fehlen oder unsicher sind (z. B. potenzielle CVEs bei Distributions-Paketen).")
    }

    private fun StringBuilder.appendFinding(scan: ScanResult, d: Device?, f: Finding) {
        val s: ServiceInfo? = d?.services?.firstOrNull { it.port == f.port && it.protocol == f.protocol }
        appendLine("#### ${f.priority.name} · ${f.severity.label} · ${f.title}")
        appendLine("- **Betroffenes Gerät:** ${d?.displayName ?: "Netzwerk/WLAN"} · Typ ${d?.type?.value?.label ?: NA}${if (d?.type?.isEstimate == true) " (geschätzt)" else ""}")
        appendLine("- **Hersteller und Modell:** ${v(d?.vendor)} / ${v(d?.model?.value ?: d?.upnp?.modelName)}")
        appendLine("- **Betriebssystem:** ${d?.os?.let { "${it.value}${if (it.isEstimate) " (geschätzt: ${it.basis.take(2).joinToString()})" else ""}" } ?: NA}")
        appendLine("- **Firmwareversion:** ${v(d?.firmware?.value ?: d?.upnp?.firmwareVersion)}")
        appendLine("- **IP-Adresse:** ${v(f.ip ?: d?.primaryAddress)}${d?.mac?.let { " · MAC $it" } ?: ""}")
        appendLine("- **Betroffener Dienst / Port:** ${v(f.service)} / ${f.port?.let { "$it/${f.protocol?.name?.lowercase()}" } ?: NA}")
        appendLine("- **Softwareversion:** ${v(listOfNotNull(f.detectedProduct, f.detectedVersion).joinToString(" ").ifBlank { null } ?: s?.let { listOfNotNull(it.product, it.version).joinToString(" ") })}${s?.distroHint?.let { " (Paketquelle: $it)" } ?: ""}")
        appendLine("- **CVE-ID:** ${v(f.cveId)} · **CVSS:** ${f.cvssScore?.let { "$it (${f.cvssVersion ?: "?"}) ${f.cvssVector ?: ""}" } ?: NA} · **EPSS:** ${f.epss?.let { "${pct(it)} (Perzentil ${pct(f.epssPercentile)})" } ?: NA} · **CISA KEV:** ${f.kev?.let { "ja, seit ${it.dateAdded}${if (it.ransomware) ", Ransomware-bekannt" else ""}" } ?: "nein"}")
        appendLine("- **Technische Beschreibung:** ${v(f.description.let { if (it.length > MAX_DESC) it.take(MAX_DESC) + " …" else it })}")
        if (f.affectedRanges.isNotEmpty()) appendLine("- **Betroffene Versionsbereiche (NVD):** ${f.affectedRanges.joinToString("; ")}")
        appendLine("- **Festgestellte Nachweise:** ${if (f.evidence.isEmpty()) NA else f.evidence.joinToString(" · ")}")
        appendLine("- **Vertrauensniveau:** ${f.status.label} – ${f.statusReason}")
        f.exploit?.let { e ->
            appendLine("- **Exploit-Lage:** öffentlicher Exploit dokumentiert: ${if (e.publicExploitDocumented) "ja (${e.exploitReferences.take(3).joinToString { it.url }})" else "nein/unbekannt"}; aktiv ausgenutzt: ${if (e.activelyExploited) "ja (CISA KEV)" else "nicht bekannt"}; Remote: ${e.remoteExploitable.label}; Anmeldung erforderlich: ${e.authenticationRequired.label}; Benutzerinteraktion: ${e.userInteractionRequired.label}")
            appendLine("- **Voraussetzungen:** ${e.prerequisites.joinToString("; ")}")
        }
        appendLine("- **Mögliche Folgen:** ${f.exploit?.impact?.joinToString("; ") ?: v(f.description.take(240))}")
        appendLine("- **Empfohlene Updates:** ${if (f.remediation.updates.isEmpty()) (f.fixedVersion?.let { "Version ≥ $it" } ?: NA) else f.remediation.updates.joinToString("; ")}")
        appendLine("- **Empfohlene Konfigurationsänderungen:** ${if (f.remediation.configChanges.isEmpty()) (f.remediation.steps.joinToString(" → ").ifEmpty { NA }) else f.remediation.configChanges.joinToString("; ")}")
        if (f.remediation.configChanges.isNotEmpty() && f.remediation.steps.isNotEmpty()) appendLine("- **Vorgeschlagene Schritte:** ${f.remediation.steps.joinToString(" → ")}")
        appendLine("- **Alternative Schutzmaßnahmen:** ${f.remediation.alternatives.joinToString("; ").ifEmpty { NA }}")
        val docs = (f.remediation.documentation + f.references).distinctBy { it.url }.take(6)
        appendLine("- **Offizielle Dokumentation / Referenzen:** ${if (docs.isEmpty()) NA else docs.joinToString(" · ") { it.url }}")
        appendLine("- **Priorität der Behebung:** ${f.priority.name} – ${f.priority.label} (${f.priority.timeframe}); geschätzter Aufwand: ${f.remediation.effort}${f.remediation.downtime?.let { "; Ausfallzeit: $it" } ?: ""}")
        appendLine("- **Erfolgskontrolle:** ${f.remediation.verification.joinToString(" · ").ifEmpty { "NetSentinel Remediation Scan ausführen" }}")
        appendLine()
    }
}
