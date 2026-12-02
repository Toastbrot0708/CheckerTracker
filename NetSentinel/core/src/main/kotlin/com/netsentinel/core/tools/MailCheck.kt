package com.netsentinel.core.tools

import com.netsentinel.core.net.closeOnCancel
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader

data class SmtpProbe(
    val host: String,
    val ip: String?,
    val banner: String?,
    val starttls: Boolean,
    val tls: TlsSessionInfo?,
    val error: String?,
)

data class MailCheckReport(
    val domain: String,
    val mx: List<Pair<Int, String>>,
    val nullMx: Boolean,
    val spf: List<String>,
    val dmarc: List<String>,
    val mtaSts: List<String>,
    val tlsRpt: List<String>,
    val dkim: List<Pair<String, String?>>,
    val caa: List<String>,
    val checks: List<CheckItem>,
    val smtp: List<SmtpProbe>,
)

/** SPF (RFC 7208) record analysis. */
object Spf {
    private val LOOKUP_MECHANISMS = setOf("include", "a", "mx", "ptr", "exists", "redirect")

    fun analyze(txt: List<String>): List<CheckItem> {
        val records = txt.filter { it.trim().startsWith("v=spf1", true) }
        if (records.isEmpty()) return listOf(CheckItem("SPF", CheckStatus.WARN, null, "Kein SPF-Eintrag – jeder Server kann im Namen der Domain senden."))
        if (records.size > 1) return listOf(CheckItem("SPF", CheckStatus.BAD, "${records.size} Einträge", "Mehrere SPF-Einträge sind ungültig (permerror)."))
        val rec = records.first().trim()
        val terms = rec.split(Regex("\\s+")).drop(1)
        val out = ArrayList<CheckItem>()
        val all = terms.firstOrNull { it.trimStart('+', '-', '~', '?').equals("all", true) }
        out += when (all?.firstOrNull()) {
            '-' -> CheckItem("SPF", CheckStatus.GOOD, rec.take(200), "Strikt (-all): nicht gelistete Server werden abgewiesen.")
            '~' -> CheckItem("SPF", CheckStatus.INFO, rec.take(200), "Softfail (~all): zusammen mit DMARC üblich; -all ist strenger.")
            '?' -> CheckItem("SPF", CheckStatus.WARN, rec.take(200), "Neutral (?all) schützt praktisch nicht.")
            '+', 'a' -> CheckItem("SPF", CheckStatus.BAD, rec.take(200), "+all erlaubt jedem Server den Versand im Namen der Domain.")
            else -> if (terms.any { it.startsWith("redirect=", true) }) CheckItem("SPF", CheckStatus.GOOD, rec.take(200), "Richtlinie per redirect= delegiert.")
            else CheckItem("SPF", CheckStatus.WARN, rec.take(200), "Kein abschließender all-Mechanismus.")
        }
        val lookups = terms.count { t -> LOOKUP_MECHANISMS.any { m -> t.trimStart('+', '-', '~', '?').lowercase().let { it == m || it.startsWith("$m:") || it.startsWith("$m/") || it.startsWith("$m=") } } }
        if (lookups > 10) out += CheckItem("SPF-DNS-Abfragen", CheckStatus.BAD, "$lookups", "Mehr als 10 DNS-Mechanismen führen zu permerror.")
        else if (lookups >= 8) out += CheckItem("SPF-DNS-Abfragen", CheckStatus.INFO, "$lookups (oberste Ebene)", "Nahe am Limit von 10 – verschachtelte include-Einträge zählen mit.")
        if (terms.any { it.trimStart('+', '-', '~', '?').startsWith("ptr", true) }) out += CheckItem("SPF ptr", CheckStatus.WARN, null, "Der ptr-Mechanismus ist veraltet (RFC 7208, 5.5).")
        return out
    }
}

/** DMARC (RFC 7489) record analysis. */
object Dmarc {
    fun tags(record: String): Map<String, String> = record.split(';').mapNotNull { p ->
        val k = p.substringBefore('=', "").trim().lowercase()
        val v = p.substringAfter('=', "").trim()
        if (k.isEmpty()) null else k to v
    }.toMap()

    fun analyze(txt: List<String>): List<CheckItem> {
        val records = txt.filter { it.trim().startsWith("v=DMARC1", true) }
        if (records.isEmpty()) return listOf(CheckItem("DMARC", CheckStatus.WARN, null, "Kein DMARC-Eintrag unter _dmarc – Spoofing der Absenderdomain wird nicht abgewehrt."))
        if (records.size > 1) return listOf(CheckItem("DMARC", CheckStatus.BAD, "${records.size} Einträge", "Mehrere DMARC-Einträge sind ungültig."))
        val t = tags(records.first())
        val out = ArrayList<CheckItem>()
        val p = t["p"]?.lowercase()
        val pct = t["pct"]?.toIntOrNull() ?: 100
        out += when (p) {
            "reject" -> CheckItem("DMARC-Richtlinie", if (pct < 100) CheckStatus.INFO else CheckStatus.GOOD, "p=reject${if (pct < 100) ", pct=$pct" else ""}", "Gefälschte Mails werden abgewiesen.")
            "quarantine" -> CheckItem("DMARC-Richtlinie", CheckStatus.INFO, "p=quarantine${if (pct < 100) ", pct=$pct" else ""}", "Gefälschte Mails landen im Spam; p=reject ist das Ziel.")
            "none" -> CheckItem("DMARC-Richtlinie", CheckStatus.WARN, "p=none", "Nur Beobachtung – gefälschte Mails werden zugestellt.")
            else -> CheckItem("DMARC-Richtlinie", CheckStatus.BAD, p ?: "fehlt", "Ungültiger oder fehlender p-Tag.")
        }
        t["sp"]?.let { sp -> if (sp.equals("none", true) && p != "none") out += CheckItem("DMARC Subdomains", CheckStatus.WARN, "sp=none", "Subdomains sind nicht geschützt.") }
        out += if (t["rua"].isNullOrBlank()) CheckItem("DMARC-Berichte", CheckStatus.INFO, null, "Kein rua= – ohne Aggregat-Berichte bleiben Missbrauch und Fehlkonfigurationen unbemerkt.")
        else CheckItem("DMARC-Berichte", CheckStatus.GOOD, t["rua"]!!.take(120))
        return out
    }
}

/**
 * Mail security of a domain: MX, SPF, DMARC, MTA-STS, TLS-RPT, optional DKIM selectors and CAA via DNS, plus an
 * optional STARTTLS check of the mail servers (connect, EHLO, STARTTLS, QUIT – no mail is sent, no login).
 */
object MailChecker {

    suspend fun check(domain: String, resolver: String, dkimSelectors: List<String> = emptyList(), smtpProbe: Boolean = false, timeoutMs: Int = 4000): MailCheckReport {
        val d = ToolTargets.normalizeHostname(domain) ?: throw IllegalArgumentException("Ungültige Domain")
        suspend fun txt(name: String) = DnsClient.query(resolver, name, DnsType.TXT, timeoutMs).answers.filter { it.type == DnsType.TXT }.map { r -> r.txt.joinToString("") }
        val mxRes = DnsClient.query(resolver, d, DnsType.MX, timeoutMs)
        val mx = mxRes.answers.filter { it.type == DnsType.MX }.mapNotNull { r -> r.priority?.let { it to (r.target ?: "") } }.sortedBy { it.first }
        val nullMx = mx.size == 1 && (mx[0].second.isEmpty() || mx[0].second == ".")
        val spf = txt(d)
        val dmarc = txt("_dmarc.$d")
        val mtaSts = txt("_mta-sts.$d")
        val tlsRpt = txt("_smtp._tls.$d")
        val caa = DnsClient.query(resolver, d, DnsType.CAA, timeoutMs).answers.filter { it.type == DnsType.CAA }.map { it.data }
        val dkim = dkimSelectors.map { it.trim() }.filter { Regex("^[A-Za-z0-9._-]{1,63}$").matches(it) }.take(ToolLimits.DKIM_MAX_SELECTORS).map { sel ->
            sel to txt("$sel._domainkey.$d").firstOrNull { it.contains("p=") }
        }
        val checks = ArrayList<CheckItem>()
        checks += when {
            mxRes.error != null -> CheckItem("MX", CheckStatus.INFO, "nicht abfragbar", mxRes.error)
            nullMx -> CheckItem("MX", CheckStatus.GOOD, "Null-MX (RFC 7505)", "Die Domain empfängt ausdrücklich keine Mails.")
            mx.isEmpty() -> CheckItem("MX", CheckStatus.INFO, "keine", "Ohne MX wird an den A-Eintrag zugestellt.")
            else -> CheckItem("MX", CheckStatus.GOOD, mx.joinToString { "${it.first} ${it.second}" })
        }
        checks += Spf.analyze(spf)
        checks += Dmarc.analyze(dmarc)
        checks += if (mtaSts.any { it.startsWith("v=STSv1", true) }) CheckItem("MTA-STS", CheckStatus.GOOD, mtaSts.first().take(80), "Erzwingt TLS beim Empfang (Richtlinie unter https://mta-sts.$d/.well-known/mta-sts.txt).")
        else CheckItem("MTA-STS", CheckStatus.INFO, null, "Nicht eingerichtet – eingehende Mails können ohne TLS zugestellt werden (Downgrade).")
        checks += if (tlsRpt.any { it.startsWith("v=TLSRPTv1", true) }) CheckItem("TLS-RPT", CheckStatus.GOOD, tlsRpt.first().take(120))
        else CheckItem("TLS-RPT", CheckStatus.INFO, null, "Keine Berichte über TLS-Zustellprobleme (RFC 8460).")
        dkim.forEach { (sel, rec) ->
            checks += if (rec != null) CheckItem("DKIM $sel", CheckStatus.GOOD, rec.take(80) + if (rec.length > 80) "…" else "")
            else CheckItem("DKIM $sel", CheckStatus.INFO, "nicht gefunden", "Unter $sel._domainkey.$d liegt kein Schlüssel.")
        }
        checks += if (caa.isNotEmpty()) CheckItem("CAA", CheckStatus.GOOD, caa.joinToString().take(160), "Nur die genannten Zertifizierungsstellen dürfen Zertifikate ausstellen.")
        else CheckItem("CAA", CheckStatus.INFO, null, "Kein CAA – jede Zertifizierungsstelle darf Zertifikate für die Domain ausstellen.")
        val probes = if (smtpProbe && !nullMx) mx.take(2).map { probeSmtp(it.second.trimEnd('.'), timeoutMs + 4000) } else emptyList()
        probes.forEach { p ->
            checks += when {
                p.error != null -> CheckItem("SMTP ${p.host}", CheckStatus.INFO, "nicht erreichbar", p.error)
                !p.starttls -> CheckItem("SMTP ${p.host}", CheckStatus.BAD, "kein STARTTLS", "Mails an diesen Server werden unverschlüsselt übertragen.")
                p.tls == null -> CheckItem("SMTP ${p.host}", CheckStatus.WARN, "STARTTLS fehlgeschlagen")
                else -> CheckItem("SMTP ${p.host}", if (p.tls.trusted && p.tls.hostnameMatches != false) CheckStatus.GOOD else CheckStatus.WARN,
                    "${p.tls.protocol}, Zertifikat ${if (p.tls.trusted) "gültig" else "nicht vertrauenswürdig"}", p.tls.trustError ?: "")
            }
        }
        return MailCheckReport(d, mx, nullMx, spf, dmarc, mtaSts, tlsRpt, dkim, caa, checks, probes)
    }

    /** Connect, read the greeting, EHLO, STARTTLS, TLS handshake, QUIT. No MAIL FROM, no AUTH. */
    suspend fun probeSmtp(host: String, timeoutMs: Int, port: Int = 25): SmtpProbe = withContext(Dispatchers.IO) {
        var ip: String? = null
        try {
            val name = ToolTargets.normalizeHostname(host) ?: return@withContext SmtpProbe(host, null, null, false, null, "Ungültiger Hostname")
            val addr = ToolNet.resolve(name).first()
            ip = IpUtils.inetToString(addr)
            val socket = ToolNet.connect(addr, port, timeoutMs)
            closeOnCancel(socket) {
                socket.use { s ->
                    val r = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.ISO_8859_1))
                    val w = s.getOutputStream()
                    fun reply(): List<String> {
                        val lines = ArrayList<String>()
                        while (lines.size < 50) {
                            val l = r.readLine() ?: break
                            lines += l
                            if (l.length < 4 || l[3] != '-') break
                        }
                        return lines
                    }
                    val greeting = reply()
                    val banner = greeting.firstOrNull()?.let { Text.sanitize(it, 200) }
                    if (greeting.firstOrNull()?.startsWith("220") != true) return@closeOnCancel SmtpProbe(name, ip, banner, false, null, "Unerwartete Begrüßung")
                    w.write("EHLO netsentinel.invalid\r\n".toByteArray()); w.flush()
                    val ehlo = reply()
                    val starttls = ehlo.any { it.length > 4 && it.substring(4).trim().equals("STARTTLS", true) }
                    if (!starttls) {
                        runCatching { w.write("QUIT\r\n".toByteArray()); w.flush() }
                        return@closeOnCancel SmtpProbe(name, ip, banner, false, null, null)
                    }
                    w.write("STARTTLS\r\n".toByteArray()); w.flush()
                    val go = reply()
                    if (go.firstOrNull()?.startsWith("220") != true) return@closeOnCancel SmtpProbe(name, ip, banner, true, null, "STARTTLS abgelehnt: ${go.firstOrNull()?.take(80)}")
                    val (ssl, tm) = ToolNet.tls(s, name, port)
                    val info = ToolNet.sessionInfo(ssl, tm, name)
                    runCatching { ssl.outputStream.write("QUIT\r\n".toByteArray()); ssl.outputStream.flush() }
                    runCatching { ssl.close() }
                    SmtpProbe(name, ip, banner, true, info, null)
                }
            }
        } catch (e: Exception) {
            SmtpProbe(host, ip, null, false, null, if (e is java.net.SocketTimeoutException || e is java.net.ConnectException)
                "Port $port nicht erreichbar (Port 25 wird von vielen Mobilfunk- und Internetanbietern ausgehend gesperrt)" else WebInspector.describe(e, host, port))
        }
    }
}
