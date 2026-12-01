package com.netsentinel.app.report

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.core.content.FileProvider
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.report.Anonymizer
import com.netsentinel.core.report.ClaudeBrief
import com.netsentinel.core.report.CsvReport
import com.netsentinel.core.report.HtmlReport
import com.netsentinel.core.report.JsonReport
import com.netsentinel.core.report.MarkdownReport
import com.netsentinel.core.report.TextReport
import com.netsentinel.core.scan.ScanComparison
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ExportFormat(val label: String, val ext: String, val mime: String) {
    PDF("PDF-Bericht", "pdf", "application/pdf"),
    HTML("HTML-Bericht", "html", "text/html"),
    MARKDOWN("Markdown", "md", "text/markdown"),
    JSON("JSON (vollständig)", "json", "application/json"),
    CSV_FINDINGS("CSV – Befunde", "csv", "text/csv"),
    CSV_DEVICES("CSV – Geräte & Ports", "csv", "text/csv"),
    TXT("Text (TXT)", "txt", "text/plain"),
    CLAUDE_BRIEF("Claude Remediation Brief", "md", "text/markdown"),
}

class ExportPayload(val bytes: ByteArray, val fileName: String, val mime: String)

/** Renders reports and hands them to the Storage Access Framework, the share sheet or the clipboard. */
class ExportManager(private val context: Context, private val audit: AuditLogger) {

    fun fileName(scan: ScanResult, f: ExportFormat): String {
        val ts = SimpleDateFormat("yyyyMMdd-HHmm", Locale.GERMANY).format(Date(scan.startedAt))
        val base = when (f) {
            ExportFormat.CLAUDE_BRIEF -> "Claude-Remediation-Brief"
            ExportFormat.CSV_FINDINGS -> "NetSentinel-Befunde"
            ExportFormat.CSV_DEVICES -> "NetSentinel-Geraete"
            else -> "NetSentinel-Audit"
        }
        return "$base-$ts.${f.ext}"
    }

    suspend fun render(scan: ScanResult, f: ExportFormat, anonymize: Boolean, comparison: ScanComparison?): ExportPayload = withContext(Dispatchers.Default) {
        val s = if (anonymize) Anonymizer.anonymize(scan).scan else scan
        val cmp = if (anonymize) null else comparison
        val bytes = when (f) {
            ExportFormat.PDF -> PdfReportRenderer().render(s, cmp)
            ExportFormat.HTML -> HtmlReport.render(s, cmp).toByteArray()
            ExportFormat.MARKDOWN -> MarkdownReport.render(s, cmp).toByteArray()
            ExportFormat.JSON -> JsonReport.render(s).toByteArray()
            ExportFormat.CSV_FINDINGS -> ("﻿" + CsvReport.findings(s)).toByteArray()
            ExportFormat.CSV_DEVICES -> ("﻿" + CsvReport.devices(s)).toByteArray()
            ExportFormat.TXT -> TextReport.render(s).toByteArray()
            ExportFormat.CLAUDE_BRIEF -> ClaudeBrief.render(s, cmp, anonymize).toByteArray()
        }
        ExportPayload(bytes, fileName(scan, f), f.mime)
    }

    suspend fun brief(scan: ScanResult, anonymize: Boolean, comparison: ScanComparison?): String = withContext(Dispatchers.Default) {
        val s = if (anonymize) Anonymizer.anonymize(scan).scan else scan
        ClaudeBrief.render(s, if (anonymize) null else comparison, anonymize)
    }

    suspend fun writeTo(uri: Uri, payload: ExportPayload) = withContext(Dispatchers.IO) {
        context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(payload.bytes) } ?: throw java.io.IOException("Ziel nicht beschreibbar")
        audit.log(AuditLogger.EXPORT, "Export gespeichert: ${payload.fileName} (${payload.bytes.size / 1024} KB)")
    }

    /** Writes to the private cache and returns a share intent (FileProvider, read permission only for the receiver). */
    suspend fun shareIntent(payload: ExportPayload): Intent = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        dir.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 3_600_000 }?.forEach { it.delete() }
        val file = File(dir, payload.fileName)
        file.writeBytes(payload.bytes)
        val uri = FileProvider.getUriForFile(context, context.packageName + ".exports", file)
        audit.log(AuditLogger.EXPORT, "Export geteilt: ${payload.fileName}")
        Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = payload.mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, payload.fileName)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }, "Bericht teilen")
    }

    fun copyToClipboard(label: String, text: String) {
        val cm = context.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, text)
        // Mark as sensitive so it is not shown in clipboard previews (Android 13+)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= 33) putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) else putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        audit.log(AuditLogger.EXPORT, "$label in die Zwischenablage kopiert (${text.length} Zeichen)")
    }
}
