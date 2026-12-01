package com.netsentinel.core.report

import com.netsentinel.core.analysis.CveFindings
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.NodeKind
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.EdgeKind
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Aggregated, prioritised action derived from one or more findings. */
data class ActionItem(
    val priority: Priority,
    val title: String,
    val detail: String,
    val devices: List<String>,
    val findingIds: List<String>,
    val cves: List<String>,
    val maxSeverity: Severity,
    val effort: String,
    val kev: Boolean,
)

object ReportBuilder {

    val df = SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.GERMANY)
    fun date(ms: Long?): String = ms?.let { df.format(Date(it)) } ?: "–"
    fun duration(ms: Long): String {
        val s = ms / 1000
        return if (s >= 3600) "%d h %02d min".format(s / 3600, (s % 3600) / 60) else if (s >= 60) "%d min %02d s".format(s / 60, s % 60) else "$s s"
    }

    fun openFindings(scan: ScanResult): List<Finding> = scan.findings.filter { it.userState != FindingUserState.FALSE_POSITIVE && it.status != AffectedStatus.NOT_AFFECTED }

    fun deviceLabel(scan: ScanResult, key: String?): String {
        val d = scan.devices.firstOrNull { it.key == key } ?: return key ?: "Netzwerk"
        return "${d.displayName} (${d.primaryAddress})"
    }

    /** Groups findings to concrete actions: all CVEs of one product on one device → one update action. */
    fun actions(scan: ScanResult): List<ActionItem> {
        val open = openFindings(scan).filter { it.severity >= Severity.LOW && it.userState == FindingUserState.OPEN }
        val groups = open.groupBy { f ->
            if (f.category == FindingCategory.CVE && f.detectedProduct != null) "cve|${f.deviceKey}|${f.detectedProduct}" else "rule|${f.ruleId ?: f.cveId}|${f.remediation.summary}"
        }
        return groups.map { (k, list) ->
            val top = list.minWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.severity.rank })
            val devices = list.mapNotNull { it.deviceKey }.distinct().map { deviceLabel(scan, it) }.ifEmpty { listOf("Netzwerk / WLAN") }
            val cves = list.mapNotNull { it.cveId }.distinct()
            if (k.startsWith("cve|")) {
                val fixed = list.mapNotNull { it.fixedVersion }.maxWithOrNull { a, b -> com.netsentinel.core.util.Versions.compare(a, b) }
                val crit = list.count { it.severity == Severity.CRITICAL }
                ActionItem(
                    priority = top.priority,
                    title = "${top.detectedProduct} ${top.detectedVersion ?: ""} aktualisieren".replace("  ", " "),
                    detail = buildString {
                        append("${cves.size} bekannte Schwachstelle(n)")
                        if (crit > 0) append(", davon $crit kritisch")
                        if (list.any { it.kev != null }) append(", inkl. aktiv ausgenutzter (CISA KEV)")
                        append(". ")
                        append(fixed?.let { "Ziel: Version ≥ $it (höchste in den betroffenen Bereichen genannte Fix-Version)." } ?: "Aktuelle Herstellerversion installieren.")
                        if (list.any { it.status == AffectedStatus.POTENTIAL }) append(" Teilweise nur potenziell betroffen (z. B. Distributions-Backports) – vorher Patchstand prüfen.")
                    },
                    devices = devices, findingIds = list.map { it.id }, cves = cves, maxSeverity = list.maxOf { it.severity },
                    effort = top.remediation.effort, kev = list.any { it.kev != null },
                )
            } else {
                ActionItem(top.priority, top.remediation.summary, top.title, devices, list.map { it.id }, cves, list.maxOf { it.severity }, top.remediation.effort, list.any { it.kev != null })
            }
        }.sortedWith(compareBy<ActionItem> { it.priority.ordinal }.thenByDescending { it.kev }.thenByDescending { it.maxSeverity.rank }.thenByDescending { it.findingIds.size })
    }

    fun executiveSummary(scan: ScanResult): List<String> {
        val open = openFindings(scan)
        val score = scan.score
        val crit = open.count { it.severity == Severity.CRITICAL }
        val high = open.count { it.severity == Severity.HIGH }
        val kev = open.count { it.kev != null }
        val p1 = open.count { it.priority == Priority.P1 }
        val unassessed = scan.devices.count { it.assessment == com.netsentinel.core.model.AssessmentDepth.DISCOVERED && DeviceRole.THIS_DEVICE !in it.roles }
        return buildList {
            add("Am ${date(scan.startedAt)} wurde ein ${scan.mode.label} des autorisierten Bereichs ${scan.scope.targets.joinToString()} durchgeführt (Status: ${scan.status.label}, Dauer: ${duration(scan.stats.durationMs)}).")
            add("Es wurden ${scan.stats.devices} Geräte, ${scan.stats.openTcpPorts} offene TCP- und ${scan.stats.openUdpPorts} UDP-Dienste sowie ${open.size} Befunde festgestellt (kritisch: $crit, hoch: $high).")
            score?.let { add("Security Score: ${it.value}/100 (\"${it.label}\"), Prüfabdeckung ${it.coveragePercent} %. ${if (it.coveragePercent < 80) "Wegen eingeschränkter Abdeckung ist der Score nur bedingt aussagekräftig. " else ""}") }
            if (kev > 0) add("Achtung: $kev Befund(e) betreffen Schwachstellen, die laut CISA KEV aktiv ausgenutzt werden.")
            if (p1 > 0) add("$p1 Befund(e) sollten sofort (innerhalb von 24–72 Stunden) behoben werden.")
            if (unassessed > 0) add("$unassessed Gerät(e) wurden nur erkannt, aber nicht auf Schwachstellen geprüft – ihr Sicherheitsstatus ist unbekannt (nicht \"sicher\").")
            if (open.isEmpty() && scan.stats.assessedDevices > 0) add("Bei den durchgeführten nicht-destruktiven Prüfungen wurden keine Schwachstellen festgestellt. Das ist kein Nachweis vollständiger Sicherheit.")
        }
    }

    /** Text based topology for Markdown/TXT exports. */
    fun asciiTopology(scan: ScanResult): String {
        val t = scan.topology
        val sb = StringBuilder()
        val byKey = scan.devices.associateBy { it.key }
        fun dev(id: String) = id.removePrefix("dev:").let { byKey[it] }
        fun line(d: Device) = "${d.displayName} [${d.primaryAddress}] – ${d.type.value.label}${if (d.type.isEstimate) " (geschätzt)" else ""} – Risiko: ${d.risk.label}"
        val internet = t.nodes.firstOrNull { it.kind == NodeKind.INTERNET }
        if (internet != null) sb.append("Internet / WAN\n")
        val gwEdges = t.edges.filter { it.from == "internet" }
        gwEdges.forEach { e -> dev(e.to)?.let { sb.append("  ${if (e.kind == EdgeKind.PROVEN) "│" else "┆"}\n  └─ ").append(line(it)).append("  (Gateway, ${e.kind.label})\n") } }
        t.nodes.filter { it.kind == NodeKind.SUBNET }.forEach { sn ->
            sb.append("     └─ Subnetz ${sn.label}\n")
            val edges = t.edges.filter { it.from == sn.id && it.to.startsWith("dev:") }
            edges.forEachIndexed { i, e ->
                val d = dev(e.to) ?: return@forEachIndexed
                if (DeviceRole.GATEWAY in d.roles) return@forEachIndexed
                val last = i == edges.lastIndex
                sb.append("         ${if (last) "└" else "├"}${if (e.kind == EdgeKind.PROVEN) "──" else "┄┄"} ").append(line(d)).append('\n')
            }
            t.nodes.filter { it.kind == NodeKind.ACCESS_POINT_VIRTUAL && it.subnet == sn.subnet }.forEach { ap -> sb.append("         ┆┄ ${ap.label} (vermutet)\n") }
        }
        sb.append("\nLegende: ── / │ nachgewiesen, ┄┄ / ┆ vermutet.\n")
        t.notes.forEach { sb.append("Hinweis: ").append(it).append('\n') }
        return sb.toString()
    }

    fun statusIcon(s: AffectedStatus) = when (s) {
        AffectedStatus.CONFIRMED -> "✔ bestätigt"
        AffectedStatus.PROBABLE -> "● wahrscheinlich"
        AffectedStatus.POTENTIAL -> "◐ potenziell"
        AffectedStatus.UNVERIFIABLE -> "? nicht überprüfbar"
        AffectedStatus.NOT_AFFECTED -> "✖ nicht betroffen"
    }

    fun pct(v: Double?) = CveFindings.pct(v)

    fun sources(scan: ScanResult): List<String> = listOf(
        "NVD: Diese Anwendung verwendet Daten der NVD-API, ist aber nicht von der NVD unterstützt oder zertifiziert (CVE-Datenstand: ${scan.tool.cveDbVersion ?: "unbekannt"}, ${scan.tool.cveCount} CVEs).",
        "CISA Known Exploited Vulnerabilities Catalog (Version ${scan.tool.kevCatalogVersion ?: "unbekannt"}).",
        "FIRST EPSS – Exploit Prediction Scoring System (Stand ${scan.tool.epssDate ?: "unbekannt"}), https://www.first.org/epss/",
        "Exploit-DB (Offensive Security) – nur Referenz-IDs, kein Exploit-Code.",
        "MITRE CVE / CVE.org, GitHub Security Advisories (Online-Anreicherung auf Anforderung).",
        "IEEE Registration Authority (OUI-Herstellerzuordnung).",
    )
}
