package com.netsentinel.app.report

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import com.netsentinel.core.model.EdgeKind
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.NodeKind
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.Severity
import com.netsentinel.core.report.HtmlReport
import com.netsentinel.core.report.MarkdownReport
import com.netsentinel.core.report.ReportBuilder
import com.netsentinel.core.report.ReportBuilder.date
import com.netsentinel.core.report.ReportBuilder.pct
import com.netsentinel.core.scan.ScanComparison
import com.netsentinel.core.topology.TopologyLayout
import java.io.ByteArrayOutputStream

/** Native PDF report (android.graphics.pdf) with flowing text layout, tables, findings and topology graphic. */
class PdfReportRenderer {
    private val pageW = 595
    private val pageH = 842
    private val margin = 40f
    private val contentW get() = pageW - 2 * margin

    private lateinit var doc: PdfDocument
    private var page: PdfDocument.Page? = null
    private lateinit var canvas: Canvas
    private var y = 0f
    private var pageNo = 0
    private var title = ""

    private fun tp(size: Float, bold: Boolean = false, color: Int = Color.rgb(28, 37, 48), mono: Boolean = false) = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = size; this.color = color
        typeface = Typeface.create(if (mono) Typeface.MONOSPACE else Typeface.SANS_SERIF, if (bold) Typeface.BOLD else Typeface.NORMAL)
    }

    private val body = tp(9.5f)
    private val small = tp(8f, color = Color.rgb(91, 107, 124))
    private val h1 = tp(16f, true)
    private val h2 = tp(12.5f, true, Color.rgb(0, 120, 150))
    private val h3 = tp(10.5f, true)

    private fun color(r: RiskLevel) = Color.parseColor(HtmlReport.riskColor(r))
    private fun sevColor(s: Severity) = Color.parseColor(HtmlReport.sevColor(s))

    /** Severity bar of a finding card that may continue across a page break: (startY, paint). */
    private var pendingBar: Pair<Float, Paint>? = null

    private fun newPage() {
        page?.let {
            pendingBar?.let { (sy, p) -> canvas.drawRect(margin, sy, margin + 4, pageH - margin - 10, p) }
            finishPage(it)
        }
        pageNo++
        val p = doc.startPage(PdfDocument.PageInfo.Builder(pageW, pageH, pageNo).create())
        page = p
        canvas = p.canvas
        y = margin
        if (pageNo > 1) {
            canvas.drawText(title, margin, 24f, small)
            canvas.drawLine(margin, 30f, pageW - margin, 30f, Paint().apply { color = Color.rgb(223, 229, 236) })
            y = 44f
        }
        pendingBar = pendingBar?.let { y to it.second }
    }

    private fun finishPage(p: PdfDocument.Page) {
        p.canvas.drawText("Seite $pageNo · NetSentinel · vertraulich", margin, pageH - 20f, small)
        doc.finishPage(p)
    }

    private fun ensure(h: Float) { if (y + h > pageH - margin - 10) newPage() }

    private fun layout(text: String, paint: TextPaint, width: Float = contentW): StaticLayout =
        StaticLayout.Builder.obtain(text, 0, text.length, paint, width.toInt()).setAlignment(Layout.Alignment.ALIGN_NORMAL).setLineSpacing(1.5f, 1f).build()

    private fun text(t: String, paint: TextPaint = body, indent: Float = 0f, spaceAfter: Float = 4f) {
        val l = layout(t, paint, contentW - indent)
        if (l.height > pageH - 2 * margin - 40) {
            // very long text: split by paragraphs
            t.split("\n").forEach { text(it, paint, indent, 2f) }
            return
        }
        ensure(l.height.toFloat())
        canvas.save(); canvas.translate(margin + indent, y); l.draw(canvas); canvas.restore()
        y += l.height + spaceAfter
    }

    private fun heading(t: String, level: Int) {
        ensure(if (level == 2) 40f else 26f)
        if (level == 2) {
            y += 8
            canvas.drawRect(margin, y, margin + 4, y + 16, Paint().apply { color = Color.rgb(0, 167, 196) })
            canvas.drawText(t, margin + 10, y + 13, h2)
            y += 24
        } else {
            y += 4
            text(t, h3, spaceAfter = 3f)
        }
    }

    private fun bullet(t: String, indent: Float = 0f) {
        val l = layout(t, body, contentW - indent - 12)
        ensure(l.height.toFloat())
        canvas.drawCircle(margin + indent + 3, y + 6, 1.8f, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(0, 120, 150) })
        canvas.save(); canvas.translate(margin + indent + 12, y); l.draw(canvas); canvas.restore()
        y += l.height + 3
    }

    private fun table(headers: List<String>, rows: List<List<String>>, weights: List<Float>, rowColors: List<Int?> = emptyList()) {
        val total = weights.sum()
        val widths = weights.map { it / total * contentW }
        val headPaint = tp(8.5f, true, Color.rgb(91, 107, 124))
        val cellPaint = tp(8.3f)
        fun drawRow(cells: List<String>, paint: TextPaint, bg: Int?) {
            val layouts = cells.mapIndexed { i, c -> layout(c, paint, widths[i] - 6) }
            val h = (layouts.maxOfOrNull { it.height } ?: 10) + 6f
            ensure(h)
            bg?.let { canvas.drawRect(margin, y, margin + contentW, y + h, Paint().apply { color = it }) }
            var x = margin
            layouts.forEachIndexed { i, l -> canvas.save(); canvas.translate(x + 3, y + 3); l.draw(canvas); canvas.restore(); x += widths[i] }
            canvas.drawLine(margin, y + h, margin + contentW, y + h, Paint().apply { color = Color.rgb(223, 229, 236) })
            y += h
        }
        drawRow(headers, headPaint, Color.rgb(244, 247, 250))
        rows.forEachIndexed { i, r -> drawRow(r, cellPaint, rowColors.getOrNull(i)) }
        y += 6
    }

    private fun topology(scan: ScanResult) {
        val pos = TopologyLayout.layout(scan.topology, scan.devices)
        if (pos.isEmpty()) { text("Keine Topologiedaten."); return }
        val minX = pos.values.minOf { it.x } - 60; val maxX = pos.values.maxOf { it.x } + 60
        val minY = pos.values.minOf { it.y } - 50; val maxY = pos.values.maxOf { it.y } + 60
        val boxH = 360f
        val scale = minOf(contentW / (maxX - minX), boxH / (maxY - minY), 1.2f)
        val h = (maxY - minY) * scale
        ensure(h + 10)
        val ox = margin + (contentW - (maxX - minX) * scale) / 2
        val oy = y
        canvas.drawRoundRect(RectF(margin, oy, margin + contentW, oy + h), 10f, 10f, Paint().apply { color = Color.rgb(247, 250, 252) })
        fun px(x: Float) = ox + (x - minX) * scale
        fun py(yv: Float) = oy + (yv - minY) * scale
        val proven = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(93, 122, 153); strokeWidth = 1.4f }
        val inferred = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(154, 167, 181); strokeWidth = 1.2f; pathEffect = DashPathEffect(floatArrayOf(5f, 4f), 0f) }
        for (e in scan.topology.edges) {
            val a = pos[e.from] ?: continue; val b = pos[e.to] ?: continue
            canvas.drawLine(px(a.x), py(a.y), px(b.x), py(b.y), if (e.kind == EdgeKind.PROVEN) proven else inferred)
        }
        val byKey = scan.devices.associateBy { it.key }
        val lbl = tp(6.5f); val glyph = tp(6.5f, true); val ipP = tp(5.8f, color = Color.rgb(91, 107, 124), mono = true)
        val r = 13f * scale.coerceAtLeast(0.6f)
        for (n in scan.topology.nodes) {
            val p = pos[n.id] ?: continue
            val x = px(p.x); val yy = py(p.y)
            when (n.kind) {
                NodeKind.INTERNET -> { canvas.drawOval(RectF(x - 30, yy - 14, x + 30, yy + 14), Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(17, 38, 59) }); canvas.drawText("Internet", x - lbl.measureText("Internet") / 2, yy + 3, tp(7f, true, Color.WHITE)) }
                NodeKind.SUBNET -> { canvas.drawRoundRect(RectF(x - 42, yy - 10, x + 42, yy + 10), 10f, 10f, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(15, 34, 53) }); val t = n.label; canvas.drawText(t, x - tp(6.5f).measureText(t) / 2, yy + 3, tp(6.5f, false, Color.WHITE)) }
                NodeKind.ACCESS_POINT_VIRTUAL -> { canvas.drawCircle(x, yy, r, inferred); canvas.drawText("AP", x - glyph.measureText("AP") / 2, yy + 2.5f, glyph) }
                NodeKind.DEVICE -> {
                    val d = n.deviceKey?.let { byKey[it] } ?: continue
                    val c = color(d.risk)
                    canvas.drawCircle(x, yy, r, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = c; alpha = 50 })
                    canvas.drawCircle(x, yy, r, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = c; style = Paint.Style.STROKE; strokeWidth = 2f })
                    val g = HtmlReport.typeGlyph(d.type.value)
                    canvas.drawText(g, x - glyph.measureText(g) / 2, yy + 2.5f, glyph)
                    val name = d.displayName.take(18)
                    canvas.drawText(name, x - lbl.measureText(name) / 2, yy + r + 8, lbl)
                    canvas.drawText(d.primaryAddress, x - ipP.measureText(d.primaryAddress) / 2, yy + r + 15, ipP)
                }
            }
        }
        y += h + 6
        text("Legende: durchgezogen = logisch nachgewiesen · gestrichelt = vermutet · Farben: grün keine bekannten Schwachstellen, gelb niedrig, orange mittel, rot hoch, violett kritisch, grau unbekannt.", small)
    }

    private fun finding(scan: ScanResult, f: Finding) {
        val head = "[${f.severity.label} · ${f.priority.name} ${f.priority.label}] ${f.title}"
        val lines = buildList {
            add("Gerät: ${ReportBuilder.deviceLabel(scan, f.deviceKey)}${f.port?.let { " · Port $it/${f.protocol?.name?.lowercase()} (${f.service ?: "?"})" } ?: ""}")
            add("Status: ${f.status.label} – ${f.statusReason}")
            f.cveId?.let { add("$it · CVSS ${f.cvssScore ?: "–"} · EPSS ${pct(f.epss)} · CISA KEV: ${if (f.kev != null) "ja (seit ${f.kev!!.dateAdded})" else "nein"}") }
            add(f.description.take(900))
            if (f.evidence.isNotEmpty()) add("Nachweise: " + f.evidence.take(5).joinToString(" · "))
            f.exploit?.let { e -> add("Exploit-Bewertung: öffentl. Exploit ${if (e.publicExploitDocumented) "dokumentiert" else "nicht bekannt"} · aktiv ausgenutzt ${if (e.activelyExploited) "ja" else "nein"} · remote ${e.remoteExploitable.label} · Anmeldung nötig ${e.authenticationRequired.label} · Patch ${e.patchAvailable.label}. ${e.disclaimer}") }
            add("Empfehlung: ${f.remediation.summary} (Aufwand: ${f.remediation.effort})")
            f.remediation.steps.take(5).forEachIndexed { i, s -> add("${i + 1}. $s") }
            if (f.remediation.verification.isNotEmpty()) add("Erfolgskontrolle: " + f.remediation.verification.joinToString(" · "))
        }
        val headL = layout(head, h3, contentW - 12)
        ensure(headL.height + 30f)
        val bar = Paint().apply { color = sevColor(f.severity) }
        pendingBar = y to bar
        canvas.save(); canvas.translate(margin + 10, y); headL.draw(canvas); canvas.restore()
        y += headL.height + 3
        lines.forEach { text(it, body, indent = 10f, spaceAfter = 2f) }
        pendingBar?.let { (sy, p) -> canvas.drawRect(margin, sy, margin + 4, y, p) }
        pendingBar = null
        y += 8
    }

    fun render(scan: ScanResult, comparison: ScanComparison? = null): ByteArray {
        doc = PdfDocument()
        pageNo = 0
        page = null
        title = "NetSentinel Security Audit Report – ${date(scan.startedAt)}"
        newPage()
        // Title band
        canvas.drawRect(0f, 0f, pageW.toFloat(), 110f, Paint().apply { color = Color.rgb(11, 18, 32) })
        canvas.drawText("NetSentinel – Security Audit Report", margin, 48f, tp(19f, true, Color.WHITE))
        canvas.drawText("${scan.mode.label} · ${date(scan.startedAt)} · Status: ${scan.status.label}", margin, 70f, tp(9.5f, false, Color.rgb(143, 216, 232)))
        canvas.drawText("Autorisierter Bereich: ${scan.scope.targets.joinToString()}", margin, 86f, tp(9.5f, false, Color.rgb(143, 216, 232)))
        scan.scope.note?.let { canvas.drawText("Nachweis: ${it.take(110)}", margin, 101f, tp(8.5f, false, Color.rgb(143, 216, 232))) }
        y = 130f
        // Score + KPIs
        scan.score?.let { s ->
            val c = when { s.value >= 90 -> Color.rgb(46, 204, 113); s.value >= 75 -> Color.rgb(163, 217, 119); s.value >= 50 -> Color.rgb(243, 156, 18); s.value >= 25 -> Color.rgb(231, 76, 60); else -> Color.rgb(155, 89, 182) }
            val arcP = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 10f; strokeCap = Paint.Cap.ROUND }
            val rect = RectF(margin, y, margin + 110, y + 110)
            canvas.drawArc(rect, 180f, 180f, false, arcP.apply { color = Color.rgb(223, 229, 236) })
            canvas.drawArc(rect, 180f, 180f * s.value / 100f, false, arcP.apply { color = c })
            val sp = tp(26f, true, c)
            canvas.drawText("${s.value}", margin + 55 - sp.measureText("${s.value}") / 2, y + 52, sp)
            canvas.drawText(s.label, margin + 55 - small.measureText(s.label) / 2, y + 68, small)
            val kp = listOf("Geräte" to scan.stats.devices, "Offene Ports" to (scan.stats.openTcpPorts + scan.stats.openUdpPorts), "Befunde" to scan.stats.vulnerabilities,
                "Kritische CVEs" to scan.stats.criticalCves, "Aktiv ausgenutzt (KEV)" to scan.stats.kevCount, "Prüfabdeckung %" to s.coveragePercent)
            kp.forEachIndexed { i, (l, v) ->
                val col = i % 3; val row = i / 3
                val x = margin + 135 + col * 125f; val yy = y + row * 48f
                canvas.drawRoundRect(RectF(x, yy, x + 115, yy + 40), 8f, 8f, Paint().apply { color = Color.rgb(244, 247, 250) })
                canvas.drawText("$v", x + 8, yy + 20, tp(14f, true))
                canvas.drawText(l, x + 8, yy + 33, small)
            }
            y += 110
        }
        heading("1. Zusammenfassung für den Netzwerkbetreiber", 2)
        ReportBuilder.executiveSummary(scan).forEach { bullet(it) }
        heading("2. Netzwerkübersicht", 2)
        val n = scan.network
        table(listOf("Eigenschaft", "Wert"), listOfNotNull(
            listOf("Schnittstelle", "${n.interfaceName ?: "–"} (${n.transport})"),
            listOf("IPv4 / Subnetz", "${n.ipv4Address ?: "–"} · ${n.ipv4Subnet ?: "–"}"),
            listOf("Gateway", n.gateways.joinToString().ifEmpty { "–" }),
            listOf("DNS / DHCP", "${n.dnsServers.joinToString().ifEmpty { "–" }} · ${n.dhcpServer ?: "–"}"),
            n.wifi?.let { w -> listOf("WLAN", "${w.ssid ?: "–"} · ${w.security ?: w.capabilities ?: "–"} · ${w.frequencyMhz ?: "?"} MHz") },
        ), listOf(1f, 3f))
        heading("3. Netzwerktopologie (logische Sicht)", 2)
        topology(scan)
        heading("4. Priorisierte Handlungsempfehlungen", 2)
        val actions = ReportBuilder.actions(scan)
        if (actions.isEmpty()) text("Keine Maßnahmen erforderlich.") else
            table(listOf("Prio", "Maßnahme", "Betroffen", "Aufwand"), actions.map { listOf("${it.priority.name}\n${it.priority.timeframe}", "${it.title}\n${it.detail}", it.devices.take(4).joinToString(), it.effort) },
                listOf(0.9f, 3.2f, 1.7f, 1.1f), actions.map { if (it.maxSeverity >= Severity.HIGH) Color.argb(18, 231, 76, 60) else null })
        heading("5. Geräteliste", 2)
        table(listOf("IP", "MAC / Hersteller", "Name", "Typ", "Betriebssystem", "Risiko"), scan.devices.map { d ->
            listOf(d.primaryAddress, "${d.mac ?: "–"}${if (d.macRandomized) " (random)" else ""}\n${d.vendor ?: ""}", d.displayName + if (d.isNew) " (NEU)" else "",
                d.type.value.label + if (d.type.isEstimate) " (geschätzt)" else "", (d.os?.value ?: "–") + if (d.os?.isEstimate == true) " (geschätzt)" else "", d.risk.label)
        }, listOf(1.1f, 1.6f, 1.5f, 1.2f, 1.4f, 0.8f), scan.devices.map { Color.argb(28, Color.red(color(it.risk)), Color.green(color(it.risk)), Color.blue(color(it.risk))) })
        heading("6. Dienste und offene Ports", 2)
        scan.devices.filter { it.openServices.isNotEmpty() }.forEach { d ->
            heading("${d.displayName} – ${d.primaryAddress}", 3)
            table(listOf("Port", "Dienst", "Produkt / Version", "Erkennung"), d.openServices.map { s ->
                listOf("${s.port}/${s.protocol.name.lowercase()}", s.name ?: "–", MarkdownReport.serviceSummary(s), "${s.detection} (${s.confidence} %)")
            }, listOf(0.8f, 1f, 3f, 1.4f))
        }
        heading("7. Schwachstellen und Befunde", 2)
        val open = ReportBuilder.openFindings(scan).sortedWith(compareBy<Finding> { it.priority.ordinal }.thenByDescending { it.severity.rank }.thenByDescending { it.cvssScore ?: 0.0 })
        open.filter { it.category != FindingCategory.CVE }.forEach { finding(scan, it) }
        val cves = open.filter { it.category == FindingCategory.CVE }
        if (cves.isNotEmpty()) {
            heading("CVE-Referenzen (${cves.size})", 3)
            table(listOf("CVE", "Gerät / Port", "Version", "CVSS", "EPSS", "KEV", "Exploit", "Status", "Fix ab"), cves.map { f ->
                listOf(f.cveId ?: "", "${ReportBuilder.deviceLabel(scan, f.deviceKey)}\n${f.port ?: "–"}", "${f.detectedProduct ?: ""} ${f.detectedVersion ?: ""}", "${f.cvssScore ?: "–"}",
                    pct(f.epss), if (f.kev != null) "JA" else "–", if (f.exploit?.publicExploitDocumented == true) "dok." else "–", f.status.label, f.fixedVersion ?: "–")
            }, listOf(1.3f, 1.8f, 1.3f, 0.5f, 0.6f, 0.45f, 0.55f, 1.1f, 0.7f), cves.map { if (it.kev != null) Color.argb(30, 155, 89, 182) else null })
            heading("Details der wichtigsten CVEs", 3)
            cves.take(25).forEach { finding(scan, it) }
        }
        comparison?.let { c ->
            heading("8. Veränderungen seit ${date(c.olderDate)}", 2)
            bullet("Score: ${c.scoreBefore ?: "–"} → ${c.scoreAfter ?: "–"}")
            bullet("Neue Geräte: ${c.newDevices.size} ${c.newDevices.take(6).joinToString()}")
            bullet("Neu geöffnete Ports: ${c.newOpenPorts.size}; geschlossene Ports: ${c.closedPorts.size}")
            bullet("Neue Befunde: ${c.newFindings.size}; nicht mehr festgestellt: ${c.resolvedFindings.size}")
        }
        scan.remediation?.let { r ->
            heading("Remediation-Überprüfung", 2)
            table(listOf("Befund", "Gerät", "Ergebnis", "Detail"), r.checks.map { listOf(it.title, it.deviceLabel, it.outcome.label, it.detail) }, listOf(2.5f, 1.5f, 1f, 2f))
        }
        heading("9. Unsicherheiten und Grenzen der Analyse", 2)
        scan.limitations.forEach { bullet(it) }
        scan.score?.let { s ->
            heading("Berechnung des Security Score", 3)
            text(s.explanation, small)
            if (s.breakdown.isNotEmpty()) table(listOf("Faktor", "Anzahl", "max. Abzug", "Punkte"), s.breakdown.map { listOf(it.label, "${it.count}", "${it.perItemPercent} %", "−${it.points}") }, listOf(3f, 0.8f, 1f, 0.8f))
        }
        heading("10. Quellen", 2)
        ReportBuilder.sources(scan).forEach { bullet(it) }
        page?.let { finishPage(it) }
        page = null
        val out = ByteArrayOutputStream()
        doc.writeTo(out)
        doc.close()
        return out.toByteArray()
    }
}
