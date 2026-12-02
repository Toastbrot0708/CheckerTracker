package com.netsentinel.core.report

import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.EdgeKind
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.NodeKind
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.Severity
import com.netsentinel.core.report.ReportBuilder.date
import com.netsentinel.core.report.ReportBuilder.pct
import com.netsentinel.core.scan.ScanComparison
import com.netsentinel.core.topology.TopologyLayout
import com.netsentinel.core.util.Text
import kotlin.math.cos
import kotlin.math.sin

/** Self-contained HTML report (inline CSS + SVG, no external resources). */
object HtmlReport {

    fun riskColor(r: RiskLevel) = when (r) {
        RiskLevel.NONE -> "#2ecc71"; RiskLevel.LOW -> "#f1c40f"; RiskLevel.MEDIUM -> "#f39c12"
        RiskLevel.HIGH -> "#e74c3c"; RiskLevel.CRITICAL -> "#9b59b6"; RiskLevel.UNKNOWN -> "#95a5a6"
    }

    fun sevColor(s: Severity) = riskColor(RiskLevel.fromSeverity(s)).let { if (s == Severity.INFO) "#5dade2" else it }

    fun typeGlyph(t: DeviceType) = when (t) {
        DeviceType.ROUTER -> "RTR"; DeviceType.FIREWALL -> "FW"; DeviceType.SWITCH -> "SW"; DeviceType.ACCESS_POINT -> "AP"
        DeviceType.SERVER -> "SRV"; DeviceType.NAS -> "NAS"; DeviceType.COMPUTER -> "PC"; DeviceType.SMARTPHONE -> "TEL"
        DeviceType.TABLET -> "TAB"; DeviceType.PRINTER -> "PRN"; DeviceType.CAMERA -> "CAM"; DeviceType.TV -> "TV"
        DeviceType.MEDIA_PLAYER -> "MED"; DeviceType.SPEAKER -> "SPK"; DeviceType.GAME_CONSOLE -> "GAM"; DeviceType.SMART_HOME_HUB -> "HUB"
        DeviceType.IOT -> "IoT"; DeviceType.VOIP -> "VoIP"; DeviceType.VIRTUAL -> "VM"; DeviceType.THIS_DEVICE -> "ICH"; DeviceType.UNKNOWN -> "?"
    }

    private fun h(s: String?) = Text.escapeHtml(s ?: "–")

    fun topologySvg(scan: ScanResult, width: Int = 1000): String {
        val pos = TopologyLayout.layout(scan.topology, scan.devices)
        if (pos.isEmpty()) return "<p>Keine Topologiedaten.</p>"
        val minX = pos.values.minOf { it.x } - 70; val maxX = pos.values.maxOf { it.x } + 70
        val minY = pos.values.minOf { it.y } - 60; val maxY = pos.values.maxOf { it.y } + 70
        val w = maxX - minX; val hgt = maxY - minY
        val byKey = scan.devices.associateBy { it.key }
        val sb = StringBuilder()
        sb.append("<svg class=\"topo\" viewBox=\"${minX.toInt()} ${minY.toInt()} ${w.toInt()} ${hgt.toInt()}\" width=\"100%\" style=\"max-width:${width}px;max-height:620px\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Netzwerktopologie\">")
        for (e in scan.topology.edges) {
            val a = pos[e.from] ?: continue; val b = pos[e.to] ?: continue
            val dash = if (e.kind == EdgeKind.INFERRED) " stroke-dasharray=\"6 5\"" else ""
            sb.append("<line x1=\"${a.x}\" y1=\"${a.y}\" x2=\"${b.x}\" y2=\"${b.y}\" stroke=\"${if (e.kind == EdgeKind.PROVEN) "#5d7a99" else "#9aa7b5"}\" stroke-width=\"2\"$dash><title>${h(e.kind.label + ": " + e.reason)}</title></line>")
        }
        for (n in scan.topology.nodes) {
            val p = pos[n.id] ?: continue
            when (n.kind) {
                NodeKind.INTERNET -> sb.append("<g><ellipse cx=\"${p.x}\" cy=\"${p.y}\" rx=\"46\" ry=\"26\" fill=\"#1b2b3d\" stroke=\"#00b8d4\" stroke-width=\"2\"/><text x=\"${p.x}\" y=\"${p.y + 5}\" text-anchor=\"middle\" class=\"lbl-w\">Internet</text></g>")
                NodeKind.SUBNET -> sb.append("<g><rect x=\"${p.x - 62}\" y=\"${p.y - 18}\" width=\"124\" height=\"36\" rx=\"18\" fill=\"#0f2235\" stroke=\"#00b8d4\" stroke-width=\"1.5\"/><text x=\"${p.x}\" y=\"${p.y + 5}\" text-anchor=\"middle\" class=\"lbl-w\">${h(n.label)}</text></g>")
                NodeKind.ACCESS_POINT_VIRTUAL -> sb.append("<g><circle cx=\"${p.x}\" cy=\"${p.y}\" r=\"18\" fill=\"#ffffff\" stroke=\"#7f8c8d\" stroke-dasharray=\"4 3\" stroke-width=\"2\"/><text x=\"${p.x}\" y=\"${p.y + 4}\" text-anchor=\"middle\" class=\"glyph\">AP</text><text x=\"${p.x}\" y=\"${p.y + 34}\" text-anchor=\"middle\" class=\"lbl\">${h(n.label.take(22))}</text></g>")
                NodeKind.DEVICE -> {
                    val d = n.deviceKey?.let { byKey[it] } ?: continue
                    val col = riskColor(d.risk)
                    sb.append("<g><title>${h(d.displayName)} – ${h(d.primaryAddress)} – ${h(d.type.value.label)} – Risiko ${h(d.risk.label)}</title>")
                    sb.append("<circle cx=\"${p.x}\" cy=\"${p.y}\" r=\"21\" fill=\"$col\" fill-opacity=\"0.18\" stroke=\"$col\" stroke-width=\"3\"/>")
                    if (d.isNew) sb.append("<circle cx=\"${p.x + 16}\" cy=\"${p.y - 16}\" r=\"6\" fill=\"#00e5ff\"/>")
                    sb.append("<text x=\"${p.x}\" y=\"${p.y + 4}\" text-anchor=\"middle\" class=\"glyph\">${typeGlyph(d.type.value)}</text>")
                    sb.append("<text x=\"${p.x}\" y=\"${p.y + 36}\" text-anchor=\"middle\" class=\"lbl\">${h(d.displayName.take(20))}</text>")
                    sb.append("<text x=\"${p.x}\" y=\"${p.y + 49}\" text-anchor=\"middle\" class=\"ip\">${h(d.primaryAddress)}</text></g>")
                }
            }
        }
        sb.append("</svg>")
        return sb.toString()
    }

    private fun gauge(score: Int, label: String): String {
        val angle = Math.toRadians(180.0 + 180.0 * score / 100.0)
        val x = 100 + 80 * cos(angle); val y = 100 + 80 * sin(angle)
        val col = when { score >= 90 -> "#2ecc71"; score >= 75 -> "#a3d977"; score >= 50 -> "#f39c12"; score >= 25 -> "#e74c3c"; else -> "#9b59b6" }
        return """<svg viewBox="0 0 200 120" width="220" aria-label="Security Score"><path d="M20 100 A80 80 0 0 1 180 100" stroke="#2c3e50" stroke-width="16" fill="none" stroke-linecap="round"/>
<path d="M20 100 A80 80 0 0 1 ${"%.1f".format(java.util.Locale.US, x)} ${"%.1f".format(java.util.Locale.US, y)}" stroke="$col" stroke-width="16" fill="none" stroke-linecap="round"/>
<text x="100" y="92" text-anchor="middle" font-size="38" font-weight="700" fill="$col">$score</text><text x="100" y="114" text-anchor="middle" font-size="12" fill="#9fb3c8">${h(label)}</text></svg>"""
    }

    fun render(scan: ScanResult, comparison: ScanComparison? = null): String {
        val open = ReportBuilder.openFindings(scan)
        val score = scan.score
        val css = """
:root{--bg:#f5f7fa;--card:#fff;--ink:#1c2530;--muted:#5b6b7c;--line:#dfe5ec;--accent:#00a7c4}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171d24;--ink:#e6edf3;--muted:#9fb3c8;--line:#26313d;--accent:#00e5ff}}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.5}
header{background:linear-gradient(135deg,#0b1220,#11263b);color:#e6f7ff;padding:28px 32px}header h1{margin:0;font-size:26px}header .sub{color:#8fd8e8;margin-top:4px}
main{max-width:1100px;margin:0 auto;padding:20px}section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:16px 0}
h2{margin:0 0 12px;font-size:19px;border-left:4px solid var(--accent);padding-left:10px}h3{font-size:16px;margin:18px 0 6px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.kpi{border:1px solid var(--line);border-radius:12px;padding:12px}.kpi b{display:block;font-size:26px}.kpi span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;color:#fff}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.finding{border:1px solid var(--line);border-left:6px solid #999;border-radius:10px;padding:10px 14px;margin:10px 0}.finding p{margin:4px 0}.muted{color:var(--muted)}
.topo{background:#f9fbfd;border-radius:12px}@media (prefers-color-scheme:dark){.topo{background:#0c1117}}.topo .lbl{font-size:11px;fill:var(--ink)}.topo .ip{font-size:10px;fill:var(--muted);font-family:monospace}
.topo .glyph{font-size:10px;font-weight:700;fill:var(--ink)}.topo .lbl-w{font-size:12px;fill:#e6f7ff}.legend span{margin-right:14px;font-size:13px}
.bar{display:flex;height:16px;border-radius:8px;overflow:hidden;margin:6px 0}.bar div{height:100%}
@media print{header{-webkit-print-color-adjust:exact;print-color-adjust:exact}section{break-inside:avoid-page}}
"""
        val sb = StringBuilder()
        sb.append("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>NetSentinel Security Audit Report – ${h(date(scan.startedAt))}</title><style>$css</style></head><body>")
        sb.append("<header><h1>NetSentinel – Security Audit Report</h1><div class=\"sub\">${h(scan.mode.label)} · ${h(date(scan.startedAt))} · Bereich ${h(scan.scope.targets.joinToString())} · Status ${h(scan.status.label)}</div>${scan.scope.note?.let { "<div class=\"sub\">Autorisierungsnachweis: ${h(it)}</div>" } ?: ""}</header><main>")
        // Summary
        sb.append("<section><h2>Zusammenfassung für den Netzwerkbetreiber</h2><div style=\"display:flex;flex-wrap:wrap;gap:20px;align-items:center\">")
        score?.let { sb.append(gauge(it.value, it.label)) }
        sb.append("<div class=\"kpis\" style=\"flex:1\">")
        fun kpi(v: Any, l: String) = sb.append("<div class=\"kpi\"><b>$v</b><span>${h(l)}</span></div>")
        kpi(scan.stats.devices, "Geräte"); kpi(scan.stats.openTcpPorts + scan.stats.openUdpPorts, "Offene Ports"); kpi(scan.stats.vulnerabilities, "Befunde (ab „niedrig“)")
        kpi(scan.stats.criticalCves, "Kritische CVEs"); kpi(scan.stats.kevCount, "Aktiv ausgenutzt (KEV)"); kpi("${score?.coveragePercent ?: 0} %", "Prüfabdeckung")
        sb.append("</div></div><ul>")
        ReportBuilder.executiveSummary(scan).forEach { sb.append("<li>${h(it)}</li>") }
        sb.append("</ul>")
        val total = scan.devices.size.coerceAtLeast(1)
        sb.append("<div class=\"bar\">")
        RiskLevel.entries.forEach { r -> val c = scan.devices.count { it.risk == r }; if (c > 0) sb.append("<div title=\"${h(r.label)}: $c\" style=\"width:${c * 100.0 / total}%;background:${riskColor(r)}\"></div>") }
        sb.append("</div><div class=\"legend\">")
        RiskLevel.entries.forEach { r -> sb.append("<span><span class=\"badge\" style=\"background:${riskColor(r)}\">${scan.devices.count { it.risk == r }}</span> ${h(r.label)}</span>") }
        sb.append("</div></section>")
        // Network
        val n = scan.network
        sb.append("<section><h2>Netzwerkübersicht</h2><table><tr><th>Schnittstelle</th><td>${h(n.interfaceName)} (${h(n.transport)})</td></tr><tr><th>IPv4 / Subnetz</th><td class=\"mono\">${h(n.ipv4Address)} · ${h(n.ipv4Subnet)}</td></tr>")
        sb.append("<tr><th>Gateway</th><td class=\"mono\">${h(n.gateways.joinToString())}</td></tr><tr><th>DNS / DHCP</th><td class=\"mono\">${h(n.dnsServers.joinToString())} · ${h(n.dhcpServer)}</td></tr>")
        if (n.ipv6Addresses.isNotEmpty()) sb.append("<tr><th>IPv6</th><td class=\"mono\">${h(n.ipv6Addresses.take(4).joinToString())}</td></tr>")
        n.wifi?.let { w -> sb.append("<tr><th>WLAN</th><td>${h(w.ssid)} · BSSID <span class=\"mono\">${h(w.bssid)}</span> · ${h(w.security ?: w.capabilities)} · ${w.frequencyMhz ?: "?"} MHz</td></tr>") }
        sb.append("</table></section>")
        // Topology
        sb.append("<section><h2>Netzwerktopologie (logische Sicht)</h2>${topologySvg(scan)}<div class=\"legend\"><span>━ nachgewiesen</span><span>┅ vermutet</span>")
        RiskLevel.entries.forEach { r -> sb.append("<span><span class=\"badge\" style=\"background:${riskColor(r)}\">&nbsp;</span> ${h(r.label)}</span>") }
        sb.append("</div>")
        scan.topology.notes.forEach { sb.append("<p class=\"muted\">${h(it)}</p>") }
        sb.append("</section>")
        // Actions
        sb.append("<section><h2>Priorisierte Handlungsempfehlungen</h2><table><tr><th>Priorität</th><th>Maßnahme</th><th>Betroffen</th><th>Aufwand</th></tr>")
        ReportBuilder.actions(scan).forEach { a ->
            sb.append("<tr><td><span class=\"badge\" style=\"background:${sevColor(a.maxSeverity)}\">${a.priority.name}</span><br><span class=\"muted\">${h(a.priority.timeframe)}</span></td><td><b>${h(a.title)}</b><br>${h(a.detail)}</td><td>${h(a.devices.take(6).joinToString())}</td><td>${h(a.effort)}</td></tr>")
        }
        sb.append("</table></section>")
        // Devices
        sb.append("<section><h2>Geräteliste</h2><table><tr><th>IP</th><th>MAC / Hersteller</th><th>Name</th><th>Typ</th><th>Betriebssystem</th><th>Risiko</th><th>Dienste</th></tr>")
        scan.devices.forEach { d ->
            sb.append("<tr><td class=\"mono\">${h(d.primaryAddress)}</td><td><span class=\"mono\">${h(d.mac)}</span>${if (d.macRandomized) " <span class=\"muted\">(random)</span>" else ""}<br><span class=\"muted\">${h(d.vendor)}</span></td>")
            sb.append("<td>${h(d.displayName)}${if (d.isNew) " <span class=\"badge\" style=\"background:#00acc1\">NEU</span>" else ""}</td><td>${h(d.type.value.label)}${if (d.type.isEstimate) " <span class=\"muted\">(geschätzt ${d.type.confidence} %)</span>" else ""}</td>")
            sb.append("<td>${h(d.os?.value)}${if (d.os?.isEstimate == true) " <span class=\"muted\">(geschätzt)</span>" else ""}</td><td><span class=\"badge\" style=\"background:${riskColor(d.risk)}\">${h(d.risk.label)}</span></td>")
            sb.append("<td>${d.openServices.joinToString(", ") { "${it.port}/${it.protocol.name.lowercase()} ${h(it.name)}" }}</td></tr>")
        }
        sb.append("</table></section>")
        // Services
        sb.append("<section><h2>Erkannte Dienste und offene Ports</h2>")
        scan.devices.filter { it.openServices.isNotEmpty() }.forEach { d ->
            sb.append("<h3>${h(d.displayName)} <span class=\"mono muted\">${h(d.primaryAddress)}</span></h3><table><tr><th>Port</th><th>Dienst</th><th>Produkt / Version</th><th>Erkennung</th></tr>")
            d.openServices.forEach { s -> sb.append("<tr><td class=\"mono\">${s.port}/${s.protocol.name.lowercase()}</td><td>${h(s.name)}</td><td>${h(MarkdownReport.serviceSummary(s))}</td><td class=\"muted\">${h(s.detection)} (${s.confidence} %)</td></tr>") }
            sb.append("</table>")
        }
        sb.append("</section>")
        // Findings
        sb.append("<section><h2>Schwachstellen und Befunde</h2>")
        val ordered = open.sortedWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.severity.rank }.thenByDescending { it.cvssScore ?: 0.0 })
        val cves = ordered.filter { it.category == FindingCategory.CVE }
        ordered.filter { it.category != FindingCategory.CVE }.forEach { sb.append(findingCard(scan, it)) }
        if (cves.isNotEmpty()) {
            sb.append("<h3>CVE-Referenzen (${cves.size})</h3><table><tr><th>CVE</th><th>Gerät / Dienst</th><th>Version</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Exploit</th><th>Status</th><th>Fix ab</th></tr>")
            cves.forEach { f ->
                sb.append("<tr><td><a href=\"https://nvd.nist.gov/vuln/detail/${h(f.cveId)}\">${h(f.cveId)}</a></td><td>${h(ReportBuilder.deviceLabel(scan, f.deviceKey))}<br><span class=\"muted\">${f.port ?: "–"}/${h(f.service)}</span></td>")
                sb.append("<td>${h(f.detectedProduct)} ${h(f.detectedVersion)}</td><td><span class=\"badge\" style=\"background:${sevColor(f.severity)}\">${f.cvssScore ?: "–"}</span></td><td>${pct(f.epss)}</td><td>${if (f.kev != null) "<b>ja</b>" else "–"}</td>")
                sb.append("<td>${if (f.exploit?.publicExploitDocumented == true) "dokumentiert" else "–"}</td><td>${h(ReportBuilder.statusIcon(f.status))}</td><td>${h(f.fixedVersion)}</td></tr>")
            }
            sb.append("</table><h3>Details der wichtigsten CVEs</h3>")
            cves.take(30).forEach { sb.append(findingCard(scan, it)) }
        }
        sb.append("</section>")
        comparison?.let { c ->
            sb.append("<section><h2>Veränderungen gegenüber ${h(date(c.olderDate))}</h2><ul><li>Score: ${c.scoreBefore ?: "–"} → ${c.scoreAfter ?: "–"}</li><li>Neue Geräte: ${c.newDevices.size} ${h(c.newDevices.take(8).joinToString())}</li>")
            sb.append("<li>Neu geöffnete Ports: ${c.newOpenPorts.size}</li><li>Neue Befunde: ${c.newFindings.size} · nicht mehr festgestellt: ${c.resolvedFindings.size}</li></ul></section>")
        }
        scan.remediation?.let { r ->
            sb.append("<section><h2>Remediation-Überprüfung</h2><table><tr><th>Befund</th><th>Gerät</th><th>Ergebnis</th><th>Detail</th></tr>")
            r.checks.forEach { sb.append("<tr><td>${h(it.title)}</td><td>${h(it.deviceLabel)}</td><td><b>${h(it.outcome.label)}</b></td><td>${h(it.detail)}</td></tr>") }
            sb.append("</table></section>")
        }
        sb.append("<section><h2>Unsicherheiten und Grenzen der Analyse</h2><ul>")
        scan.limitations.forEach { sb.append("<li>${h(it)}</li>") }
        sb.append("</ul>")
        score?.let { s ->
            sb.append("<h3>Berechnung des Security Score</h3><p>${h(s.explanation)}</p><table><tr><th>Faktor</th><th>Anzahl</th><th>max. Abzug je Befund</th><th>Punkte</th></tr>")
            s.breakdown.forEach { sb.append("<tr><td>${h(it.label)}</td><td>${it.count}</td><td>${it.perItemPercent} %</td><td>−${it.points}</td></tr>") }
            sb.append("</table>")
        }
        sb.append("<h3>Quellen</h3><ul>")
        ReportBuilder.sources(scan).forEach { sb.append("<li>${h(it)}</li>") }
        sb.append("</ul></section><p class=\"muted\" style=\"text-align:center\">Erstellt mit NetSentinel ${h(scan.tool.appVersion)} · nicht-destruktive Prüfungen eines autorisierten Netzwerks</p></main></body></html>")
        return sb.toString()
    }

    private fun findingCard(scan: ScanResult, f: Finding): String = buildString {
        append("<div class=\"finding\" style=\"border-left-color:${sevColor(f.severity)}\">")
        append("<p><span class=\"badge\" style=\"background:${sevColor(f.severity)}\">${h(f.severity.label)}</span> <span class=\"badge\" style=\"background:#34495e\">${f.priority.name} · ${h(f.priority.label)}</span> <b>${h(f.title)}</b></p>")
        append("<p class=\"muted\">${h(ReportBuilder.deviceLabel(scan, f.deviceKey))}${f.port?.let { " · Port $it/${f.protocol?.name?.lowercase()} (${h(f.service)})" } ?: ""} · Status: <b>${h(f.status.label)}</b></p>")
        f.cveId?.let { append("<p class=\"mono\">$it · CVSS ${f.cvssScore ?: "–"} ${h(f.cvssVector)} · EPSS ${pct(f.epss)} · KEV ${if (f.kev != null) "ja (${h(f.kev.dateAdded)})" else "nein"}</p>") }
        append("<p>${h(f.description)}</p>")
        append("<p class=\"muted\"><i>Einstufung:</i> ${h(f.statusReason)}</p>")
        if (f.evidence.isNotEmpty()) append("<p><i>Nachweise:</i> ${h(f.evidence.joinToString(" · "))}</p>")
        f.exploit?.let { e ->
            append("<p><i>Exploit-Bewertung:</i> öffentlicher Exploit: ${if (e.publicExploitDocumented) "dokumentiert" else "nicht bekannt"} · aktiv ausgenutzt: ${if (e.activelyExploited) "ja" else "nein"} · remote: ${e.remoteExploitable.label} · Anmeldung nötig: ${e.authenticationRequired.label} · Patch: ${e.patchAvailable.label}</p>")
            append("<p><i>Voraussetzungen:</i> ${h(e.prerequisites.joinToString("; "))}<br><i>Auswirkungen:</i> ${h(e.impact.joinToString("; "))}<br><i>Dringlichkeit:</i> ${h(e.urgency)}</p><p class=\"muted\">${h(e.disclaimer)}</p>")
        }
        append("<p><b>Empfehlung:</b> ${h(f.remediation.summary)} <span class=\"muted\">(Aufwand: ${h(f.remediation.effort)})</span></p>")
        if (f.remediation.steps.isNotEmpty()) { append("<ol>"); f.remediation.steps.forEach { append("<li>${h(it)}</li>") }; append("</ol>") }
        if (f.remediation.configChanges.isNotEmpty()) append("<p><i>Konfiguration:</i> <span class=\"mono\">${h(f.remediation.configChanges.joinToString(" · "))}</span></p>")
        if (f.remediation.verification.isNotEmpty()) append("<p><i>Erfolgskontrolle:</i> ${h(f.remediation.verification.joinToString(" · "))}</p>")
        val refs = (f.remediation.documentation + f.references).distinctBy { it.url }.take(6)
        if (refs.isNotEmpty()) append("<p class=\"muted\">" + refs.joinToString(" · ") { "<a href=\"${h(it.url)}\">${h(it.title ?: it.url.take(70))}</a>" } + "</p>")
        append("</div>")
    }
}
