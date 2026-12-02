package com.netsentinel.core.report

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Tri
import com.netsentinel.core.report.ReportBuilder.date
import com.netsentinel.core.report.ReportBuilder.pct
import com.netsentinel.core.scan.ScanComparison
import com.netsentinel.core.util.Text
import kotlinx.serialization.json.Json

/** Markdown security audit report. */
object MarkdownReport {

    private fun md(s: String?) = Text.escapeMarkdown(s ?: "–")

    fun serviceSummary(s: ServiceInfo): String = buildString {
        append(s.product ?: s.name ?: "unbekannt")
        s.version?.let { append(" ").append(it) }
        s.tls?.let { t -> append(" · TLS: ").append(t.supportedProtocols.joinToString("/")) }
        s.smb?.let { m -> append(" · ").append(m.highestDialect ?: "SMB"); if (m.smb1Enabled == true) append(" + SMBv1") }
        s.http?.title?.let { append(" · \"").append(it.take(40)).append("\"") }
    }

    fun render(scan: ScanResult, comparison: ScanComparison? = null): String = buildString {
        appendLine("# NetSentinel – Security Audit Report")
        appendLine()
        appendLine("| | |")
        appendLine("|---|---|")
        appendLine("| Datum/Uhrzeit | ${date(scan.startedAt)} – ${date(scan.finishedAt)} |")
        appendLine("| Scan-Modus | ${scan.mode.label} |")
        appendLine("| Status | ${scan.status.label} |")
        appendLine("| Autorisierter Bereich | ${md(scan.scope.targets.joinToString())} (bestätigt am ${date(scan.scope.confirmedAt)}) |")
        scan.scope.note?.let { appendLine("| Autorisierungsnachweis | ${md(it)} |") }
        appendLine("| Security Score | **${scan.score?.value ?: "–"}/100** (${scan.score?.label ?: "–"}, Prüfabdeckung ${scan.score?.coveragePercent ?: 0} %) |")
        appendLine("| Werkzeug | NetSentinel ${scan.tool.appVersion}, Root: ${if (scan.tool.rootUsed) "ja (${scan.tool.rootSolution})" else "nein"}, nmap: ${if (scan.tool.nmapUsed) "ja" else "nein"} |")
        appendLine()
        appendLine("## 1. Zusammenfassung für den Netzwerkbetreiber")
        ReportBuilder.executiveSummary(scan).forEach { appendLine("- $it") }
        appendLine()
        appendLine("## 2. Netzwerkübersicht")
        val n = scan.network
        appendLine("- Schnittstelle: ${md(n.interfaceName)} (${n.transport})")
        appendLine("- IPv4: ${md(n.ipv4Address)} · Subnetz: ${md(n.ipv4Subnet)} · Gateway: ${md(n.gateways.joinToString())}")
        appendLine("- DNS-Server: ${md(n.dnsServers.joinToString())} · DHCP-Server: ${md(n.dhcpServer)}")
        if (n.ipv6Addresses.isNotEmpty()) appendLine("- IPv6: ${md(n.ipv6Addresses.take(4).joinToString())}")
        n.wifi?.let { w -> appendLine("- WLAN: SSID ${md(w.ssid)}, BSSID ${md(w.bssid)}, Sicherheit ${md(w.security ?: w.capabilities)}, ${w.frequencyMhz ?: "?"} MHz") }
        appendLine()
        appendLine("## 3. Netzwerktopologie (logisch)")
        appendLine("```")
        append(ReportBuilder.asciiTopology(scan))
        appendLine("```")
        appendLine()
        appendLine("## 4. Geräteliste")
        appendLine("| IP | MAC | Name | Hersteller | Typ | Betriebssystem | Risiko | Offene Dienste |")
        appendLine("|---|---|---|---|---|---|---|---|")
        for (d in scan.devices) {
            appendLine("| ${md(d.primaryAddress)} | ${md(d.mac)}${if (d.macRandomized) " (random)" else ""} | ${md(d.displayName)}${if (d.isNew) " 🆕" else ""} | ${md(d.vendor)} | ${d.type.value.label}${if (d.type.isEstimate) " (geschätzt, ${d.type.confidence} %)" else ""} | ${md(d.os?.value)}${if (d.os?.isEstimate == true) " (geschätzt)" else ""} | ${d.risk.label} | ${d.openServices.size} |")
        }
        appendLine()
        appendLine("## 5. Erkannte Dienste und offene Ports")
        for (d in scan.devices.filter { it.openServices.isNotEmpty() }) {
            appendLine("### ${md(d.displayName)} – ${md(d.primaryAddress)}")
            appendLine("| Port | Dienst | Produkt / Version | Erkennung |")
            appendLine("|---|---|---|---|")
            d.openServices.forEach { s -> appendLine("| ${s.port}/${s.protocol.name.lowercase()} | ${md(s.name)} | ${md(serviceSummary(s))} | ${md(s.detection)} (${s.confidence} %) |") }
            appendLine()
        }
        appendLine("## 6. Priorisierte Handlungsempfehlungen")
        val actions = ReportBuilder.actions(scan)
        if (actions.isEmpty()) appendLine("Keine Maßnahmen erforderlich.") else {
            appendLine("| Priorität | Maßnahme | Betroffen | Aufwand |")
            appendLine("|---|---|---|---|")
            actions.forEach { a -> appendLine("| ${a.priority.name} – ${a.priority.label} (${a.priority.timeframe}) | **${md(a.title)}**<br>${md(a.detail)} | ${md(a.devices.take(5).joinToString())} | ${md(a.effort)} |") }
        }
        appendLine()
        appendLine("## 7. Schwachstellen und Befunde")
        val open = ReportBuilder.openFindings(scan).sortedWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.severity.rank }.thenByDescending { it.cvssScore ?: 0.0 })
        val nonCve = open.filter { it.category != FindingCategory.CVE }
        val cve = open.filter { it.category == FindingCategory.CVE }
        for (f in nonCve) appendFinding(scan, f)
        if (cve.isNotEmpty()) {
            appendLine("### CVE-Übersicht (${cve.size})")
            appendLine("| CVE | Gerät | Dienst | Version | CVSS | EPSS | KEV | Exploit | Status | Fix ab |")
            appendLine("|---|---|---|---|---|---|---|---|---|---|")
            cve.forEach { f ->
                appendLine("| [${f.cveId}](https://nvd.nist.gov/vuln/detail/${f.cveId}) | ${md(ReportBuilder.deviceLabel(scan, f.deviceKey))} | ${f.port ?: "–"}/${md(f.service)} | ${md(f.detectedProduct)} ${md(f.detectedVersion)} | ${f.cvssScore ?: "–"} | ${pct(f.epss)} | ${if (f.kev != null) "**JA**" else "–"} | ${if (f.exploit?.publicExploitDocumented == true) "dokumentiert" else "–"} | ${ReportBuilder.statusIcon(f.status)} | ${md(f.fixedVersion)} |")
            }
            appendLine()
            appendLine("#### Details der wichtigsten CVEs")
            cve.take(40).forEach { appendFinding(scan, it) }
            if (cve.size > 40) appendLine("_Weitere ${cve.size - 40} CVEs sind in der Tabelle oben sowie im JSON-/CSV-Export vollständig enthalten._\n")
        }
        comparison?.let { c ->
            appendLine("## 8. Veränderungen gegenüber dem vorherigen Scan (${date(c.olderDate)})")
            appendLine("- Score: ${c.scoreBefore ?: "–"} → ${c.scoreAfter ?: "–"} (${c.scoreDelta?.let { if (it >= 0) "+$it" else "$it" } ?: "–"})")
            appendLine("- Neue Geräte: ${c.newDevices.size}${if (c.newDevices.isNotEmpty()) " – " + md(c.newDevices.take(10).joinToString()) else ""}")
            appendLine("- Nicht mehr gesehene Geräte: ${c.removedDevices.size}")
            appendLine("- Neu geöffnete Ports: ${c.newOpenPorts.size}${if (c.newOpenPorts.isNotEmpty()) " – " + md(c.newOpenPorts.take(10).joinToString { "${it.ip}:${it.port}" }) else ""}")
            appendLine("- Neue Befunde: ${c.newFindings.size}, behoben/nicht mehr festgestellt: ${c.resolvedFindings.size}")
            appendLine()
        }
        scan.remediation?.let { r ->
            appendLine("## Remediation-Überprüfung")
            appendLine("| Befund | Gerät | Ergebnis | Detail |")
            appendLine("|---|---|---|---|")
            r.checks.forEach { appendLine("| ${md(it.title)} | ${md(it.deviceLabel)} | ${it.outcome.label} | ${md(it.detail)} |") }
            appendLine()
        }
        appendLine("## 9. Unsicherheiten und Grenzen der Analyse")
        scan.limitations.forEach { appendLine("- ${md(it)}") }
        appendLine()
        appendLine("## 10. Methodik und Bewertung")
        appendLine("- Statusklassen: bestätigt (sichere Protokollprüfung), wahrscheinlich (Version eindeutig im betroffenen Bereich), potenziell (unsichere Zuordnung, z. B. Backports), nicht überprüfbar (zu wenig Informationen), nicht betroffen.")
        appendLine("- Ein dokumentierter öffentlicher Exploit ist kein Nachweis einer erfolgreichen Ausnutzbarkeit.")
        scan.score?.let { s ->
            appendLine("- Score-Berechnung: ${md(s.explanation)}")
            if (s.breakdown.isNotEmpty()) {
                appendLine()
                appendLine("| Faktor | Anzahl | max. Abzug je Befund | Punkte |")
                appendLine("|---|---|---|---|")
                s.breakdown.forEach { appendLine("| ${md(it.label)} | ${it.count} | ${it.perItemPercent} % | −${it.points} |") }
            }
        }
        appendLine()
        appendLine("## 11. Quellen")
        ReportBuilder.sources(scan).forEach { appendLine("- $it") }
    }

    private fun StringBuilder.appendFinding(scan: ScanResult, f: Finding) {
        appendLine("### [${f.severity.label}] ${md(f.title)}")
        appendLine("- **Gerät:** ${md(ReportBuilder.deviceLabel(scan, f.deviceKey))}${f.port?.let { " · Port $it/${f.protocol?.name?.lowercase()} (${md(f.service)})" } ?: ""}")
        appendLine("- **Priorität:** ${f.priority.name} – ${f.priority.label} (${f.priority.timeframe}) · **Status:** ${ReportBuilder.statusIcon(f.status)}")
        appendLine("- **Begründung der Einstufung:** ${md(f.statusReason)}")
        f.cveId?.let { appendLine("- **CVE:** $it · CVSS ${f.cvssScore ?: "–"} ${f.cvssVector ?: ""} · EPSS ${pct(f.epss)} · KEV: ${if (f.kev != null) "ja (seit ${f.kev.dateAdded})" else "nein"}") }
        appendLine("- **Beschreibung:** ${md(f.description)}")
        if (f.evidence.isNotEmpty()) appendLine("- **Nachweise:** ${md(f.evidence.joinToString(" · "))}")
        f.exploit?.let { e ->
            appendLine("- **Exploit-/Risikobewertung:** öffentlicher Exploit dokumentiert: ${if (e.publicExploitDocumented) "ja" else "nein"}; aktiv ausgenutzt: ${if (e.activelyExploited) "ja" else "nein"}; aus der Ferne: ${e.remoteExploitable.label}; Anmeldung nötig: ${e.authenticationRequired.label}; Patch verfügbar: ${e.patchAvailable.label}; Dringlichkeit: ${md(e.urgency)}")
            appendLine("- **Voraussetzungen:** ${md(e.prerequisites.joinToString("; "))}")
            appendLine("- **Mögliche Auswirkungen:** ${md(e.impact.joinToString("; "))}")
            appendLine("- **Zuverlässigkeit der Zuordnung:** ${md(e.mappingReliability)}")
            appendLine("- _${e.disclaimer}_")
        }
        appendLine("- **Empfehlung:** ${md(f.remediation.summary)} (Aufwand: ${md(f.remediation.effort)}${f.remediation.downtime?.let { ", Ausfallzeit: ${md(it)}" } ?: ""})")
        f.remediation.steps.forEach { appendLine("  1. ${md(it)}") }
        if (f.remediation.configChanges.isNotEmpty()) appendLine("- **Konfiguration:** ${md(f.remediation.configChanges.joinToString(" · "))}")
        if (f.remediation.alternatives.isNotEmpty()) appendLine("- **Alternative Schutzmaßnahmen:** ${md(f.remediation.alternatives.joinToString(" · "))}")
        if (f.remediation.verification.isNotEmpty()) appendLine("- **Erfolgskontrolle:** ${md(f.remediation.verification.joinToString(" · "))}")
        val refs = (f.remediation.documentation + f.references).distinctBy { it.url }.take(8)
        if (refs.isNotEmpty()) appendLine("- **Referenzen:** " + refs.joinToString(" · ") { "[${md(it.title ?: it.url.take(60))}](${it.url})" })
        appendLine()
    }
}

/** Plain text report (TXT). */
object TextReport {
    fun render(scan: ScanResult): String = buildString {
        val line = "=".repeat(78)
        appendLine(line); appendLine("NETSENTINEL – SECURITY AUDIT REPORT"); appendLine(line)
        appendLine("Datum:      ${date(scan.startedAt)}")
        appendLine("Modus:      ${scan.mode.label} (${scan.status.label})")
        appendLine("Bereich:    ${scan.scope.targets.joinToString()}")
        scan.scope.note?.let { appendLine("Nachweis:   $it") }
        appendLine("Score:      ${scan.score?.value ?: "-"}/100 (${scan.score?.label ?: "-"}), Abdeckung ${scan.score?.coveragePercent ?: 0} %")
        appendLine()
        appendLine("ZUSAMMENFASSUNG"); appendLine("-".repeat(78))
        ReportBuilder.executiveSummary(scan).forEach { appendLine("* $it") }
        appendLine()
        appendLine("TOPOLOGIE (logisch)"); appendLine("-".repeat(78)); append(ReportBuilder.asciiTopology(scan)); appendLine()
        appendLine("GERÄTE"); appendLine("-".repeat(78))
        scan.devices.forEach { d: Device ->
            appendLine("${d.primaryAddress.padEnd(16)} ${(d.mac ?: "-").padEnd(18)} ${d.displayName.take(28).padEnd(28)} ${d.type.value.label}${if (d.type.isEstimate) "*" else ""} | Risiko: ${d.risk.label}")
            d.services.filter { it.state == PortState.OPEN }.forEach { s -> appendLine("    ${(s.port.toString() + "/" + s.protocol.name.lowercase()).padEnd(10)} ${MarkdownReport.serviceSummary(s)}") }
        }
        appendLine("(* = geschätzt)")
        appendLine()
        appendLine("MASSNAHMEN (priorisiert)"); appendLine("-".repeat(78))
        ReportBuilder.actions(scan).forEachIndexed { i, a -> appendLine("${i + 1}. [${a.priority.name} ${a.priority.label}] ${a.title}\n   ${a.detail}\n   Betroffen: ${a.devices.take(5).joinToString()} | Aufwand: ${a.effort}") }
        appendLine()
        appendLine("BEFUNDE"); appendLine("-".repeat(78))
        ReportBuilder.openFindings(scan).sortedBy { it.priority.ordinal }.forEach { f ->
            appendLine("[${f.severity.label}/${f.priority.name}] ${f.title}")
            appendLine("   Gerät: ${ReportBuilder.deviceLabel(scan, f.deviceKey)}${f.port?.let { " Port $it" } ?: ""} | Status: ${f.status.label}")
            f.cveId?.let { appendLine("   ${it}: CVSS ${f.cvssScore ?: "-"}, EPSS ${pct(f.epss)}, KEV ${if (f.kev != null) "ja" else "nein"}, Exploit ${if (f.exploit?.publicExploitDocumented == true) "dokumentiert" else "-"}") }
            appendLine("   Empfehlung: ${f.remediation.summary}")
        }
        appendLine()
        appendLine("GRENZEN DER ANALYSE"); appendLine("-".repeat(78))
        scan.limitations.forEach { appendLine("* $it") }
        appendLine()
        appendLine("QUELLEN"); appendLine("-".repeat(78))
        ReportBuilder.sources(scan).forEach { appendLine("* $it") }
    }
}

object JsonReport {
    private val json = Json { prettyPrint = true; encodeDefaults = true }
    fun render(scan: ScanResult): String = json.encodeToString(ScanResult.serializer(), scan)
}

/** CSV exports (semicolon separated for German spreadsheet software, formula-injection safe). */
object CsvReport {
    private fun row(vararg v: Any?) = v.joinToString(";") { Text.csv(it?.toString()) }

    fun findings(scan: ScanResult): String = buildString {
        appendLine(row("ID", "Priorität", "Schweregrad", "Status", "Kategorie", "Titel", "CVE", "CVSS", "CVSS-Vektor", "EPSS", "EPSS-Perzentil", "CISA KEV", "KEV seit", "Öffentlicher Exploit",
            "Remote", "Authentifizierung nötig", "Patch verfügbar", "Gerät", "IP", "Port", "Protokoll", "Dienst", "Produkt", "Version", "Fix-Version", "Betroffene Versionen",
            "Empfehlung", "Aufwand", "Begründung", "Nachweise", "Referenzen"))
        ReportBuilder.openFindings(scan).sortedBy { it.priority.ordinal }.forEach { f ->
            appendLine(row(f.id, f.priority.name, f.severity.label, f.status.label, f.category.label, f.title, f.cveId, f.cvssScore, f.cvssVector, f.epss, f.epssPercentile,
                if (f.kev != null) "ja" else "nein", f.kev?.dateAdded, if (f.exploit?.publicExploitDocumented == true) "ja" else "nein",
                f.exploit?.remoteExploitable?.label, f.exploit?.authenticationRequired?.label, f.exploit?.patchAvailable?.label ?: Tri.UNKNOWN.label,
                ReportBuilder.deviceLabel(scan, f.deviceKey), f.ip, f.port, f.protocol?.name, f.service, f.detectedProduct, f.detectedVersion, f.fixedVersion,
                f.affectedRanges.joinToString(" | "), f.remediation.summary, f.remediation.effort, f.statusReason, f.evidence.joinToString(" | "),
                f.references.take(5).joinToString(" ") { it.url }))
        }
    }

    fun devices(scan: ScanResult): String = buildString {
        appendLine(row("IP", "IPv6", "MAC", "MAC randomisiert", "Hersteller", "Name", "Typ", "Typ geschätzt", "Typ-Konfidenz %", "Betriebssystem", "OS geschätzt", "Modell",
            "Risiko", "Prüftiefe", "Neu", "Rollen", "Port", "Protokoll", "Dienst", "Produkt", "Version", "TLS", "Erkennung"))
        scan.devices.forEach { d ->
            val services = d.openServices.ifEmpty { listOf(null) }
            services.forEach { s ->
                appendLine(row(d.ipv4, d.ipv6.joinToString(" "), d.mac, d.macRandomized, d.vendor, d.displayName, d.type.value.label, d.type.isEstimate, d.type.confidence,
                    d.os?.value, d.os?.isEstimate, d.model?.value, d.risk.label, d.assessment.label, d.isNew, d.roles.joinToString(" ") { it.label },
                    s?.port, s?.protocol?.name, s?.name, s?.product, s?.version, s?.tls?.supportedProtocols?.joinToString("/"), s?.detection))
            }
        }
    }
}
