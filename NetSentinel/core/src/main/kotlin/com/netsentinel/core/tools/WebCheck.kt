package com.netsentinel.core.tools

import com.netsentinel.core.net.closeOnCancel
import com.netsentinel.core.net.http.HttpResponse
import com.netsentinel.core.net.http.RawHttp
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.ConnectException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.time.OffsetDateTime
import javax.net.ssl.SSLException

data class WebHop(
    val url: String,
    val ip: String?,
    val statusCode: Int?,
    val statusLine: String?,
    val location: String?,
    val durationMs: Long,
    val tls: TlsSessionInfo?,
    val error: String?,
)

data class SecurityTxtInfo(
    val url: String,
    val contacts: List<String>,
    val expires: String?,
    val expired: Boolean?,
    val encryption: List<String>,
    val policy: List<String>,
    val preferredLanguages: String?,
    val canonical: List<String>,
    val signed: Boolean,
    val checks: List<CheckItem>,
)

data class RobotsInfo(val url: String, val userAgents: Int, val disallow: List<String>, val sitemaps: List<String>, val sensitiveHints: List<String>)

data class WebInspection(
    val inputUrl: String,
    val finalUrl: String?,
    val hops: List<WebHop>,
    val headers: List<Pair<String, String>>,
    val title: String?,
    val server: String?,
    val headerChecks: List<CheckItem>,
    val cookieChecks: List<CheckItem>,
    val tlsChecks: List<CheckItem>,
    val httpToHttps: CheckItem?,
    val securityTxt: SecurityTxtInfo?,
    val robots: RobotsInfo?,
    val error: String?,
)

/** Evaluation of HTTP response headers (OWASP Secure Headers recommendations). */
object SecurityHeaders {
    fun audit(headers: List<Pair<String, String>>, https: Boolean): List<CheckItem> {
        fun h(name: String) = headers.firstOrNull { it.first.equals(name, true) }?.second
        val out = ArrayList<CheckItem>()
        val csp = h("Content-Security-Policy")
        if (https) {
            val hsts = h("Strict-Transport-Security")
            out += if (hsts == null) CheckItem("Strict-Transport-Security", CheckStatus.WARN, null, "Fehlt – Browser könnten über unverschlüsseltes HTTP umgeleitet werden (SSL-Stripping).")
            else {
                val maxAge = Regex("max-age\\s*=\\s*\"?(\\d+)", RegexOption.IGNORE_CASE).find(hsts)?.groupValues?.get(1)?.toLongOrNull() ?: 0
                when {
                    maxAge < 15_552_000 -> CheckItem("Strict-Transport-Security", CheckStatus.INFO, hsts, "max-age unter 180 Tagen; empfohlen sind mindestens 6–12 Monate.")
                    else -> CheckItem("Strict-Transport-Security", CheckStatus.GOOD, hsts, if (hsts.contains("includeSubDomains", true)) "" else "Optional: includeSubDomains ergänzen.")
                }
            }
        }
        out += when {
            csp == null -> CheckItem("Content-Security-Policy", CheckStatus.WARN, null, "Fehlt – begrenzt die Auswirkungen von Cross-Site-Scripting.")
            Regex("'unsafe-eval'").containsMatchIn(csp) -> CheckItem("Content-Security-Policy", CheckStatus.WARN, csp.take(160), "Erlaubt 'unsafe-eval'.")
            Regex("(script-src|default-src)[^;]*'unsafe-inline'").containsMatchIn(csp) && !csp.contains("'nonce-") && !csp.contains("'strict-dynamic'") ->
                CheckItem("Content-Security-Policy", CheckStatus.INFO, csp.take(160), "Erlaubt Inline-Skripte ('unsafe-inline') ohne Nonce.")
            else -> CheckItem("Content-Security-Policy", CheckStatus.GOOD, csp.take(160))
        }
        val xfo = h("X-Frame-Options")
        val frameAncestors = csp?.contains("frame-ancestors", true) == true
        out += when {
            xfo != null && (xfo.equals("DENY", true) || xfo.equals("SAMEORIGIN", true)) -> CheckItem("X-Frame-Options", CheckStatus.GOOD, xfo)
            frameAncestors -> CheckItem("X-Frame-Options", CheckStatus.GOOD, xfo, "Clickjacking-Schutz über CSP frame-ancestors.")
            else -> CheckItem("X-Frame-Options", CheckStatus.WARN, xfo, "Kein Schutz gegen Clickjacking (X-Frame-Options oder CSP frame-ancestors).")
        }
        val xcto = h("X-Content-Type-Options")
        out += if (xcto.equals("nosniff", true)) CheckItem("X-Content-Type-Options", CheckStatus.GOOD, xcto)
        else CheckItem("X-Content-Type-Options", CheckStatus.WARN, xcto, "\"nosniff\" setzen, damit Browser keine Inhaltstypen raten.")
        val rp = h("Referrer-Policy")
        out += when {
            rp == null -> CheckItem("Referrer-Policy", CheckStatus.INFO, null, "Fehlt – moderne Browser verwenden dann strict-origin-when-cross-origin.")
            rp.contains("unsafe-url", true) || rp.equals("no-referrer-when-downgrade", true) -> CheckItem("Referrer-Policy", CheckStatus.WARN, rp, "Gibt vollständige URLs an Dritte weiter.")
            else -> CheckItem("Referrer-Policy", CheckStatus.GOOD, rp)
        }
        out += h("Permissions-Policy")?.let { CheckItem("Permissions-Policy", CheckStatus.GOOD, it.take(120)) }
            ?: CheckItem("Permissions-Policy", CheckStatus.INFO, null, "Optional: Browser-Funktionen (Kamera, Mikrofon, Standort) einschränken.")
        out += h("Cross-Origin-Opener-Policy")?.let { CheckItem("Cross-Origin-Opener-Policy", CheckStatus.GOOD, it) }
            ?: CheckItem("Cross-Origin-Opener-Policy", CheckStatus.INFO, null, "Optional: same-origin isoliert das Fenster von fremden Seiten.")
        h("Server")?.let { s ->
            if (Regex("\\d+\\.\\d+").containsMatchIn(s)) out += CheckItem("Server", CheckStatus.INFO, s, "Versionsangabe verrät eingesetzte Software – Angabe kürzen.")
        }
        h("X-Powered-By")?.let { out += CheckItem("X-Powered-By", CheckStatus.WARN, it, "Verrät Framework/Version – Header entfernen.") }
        h("X-AspNet-Version")?.let { out += CheckItem("X-AspNet-Version", CheckStatus.WARN, it, "Verrät die ASP.NET-Version – Header entfernen.") }
        h("Access-Control-Allow-Origin")?.let { if (it.trim() == "*") out += CheckItem("Access-Control-Allow-Origin", CheckStatus.INFO, it, "Jede Website darf Antworten lesen – nur für öffentliche Inhalte geeignet.") }
        return out
    }

    fun cookies(headers: List<Pair<String, String>>, https: Boolean): List<CheckItem> =
        headers.filter { it.first.equals("Set-Cookie", true) }.take(20).map { (_, v) ->
            val name = v.substringBefore('=').trim().take(40)
            val attrs = v.split(';').drop(1).map { it.trim().lowercase() }
            val secure = "secure" in attrs
            val httpOnly = "httponly" in attrs
            val sameSite = attrs.firstOrNull { it.startsWith("samesite") }?.substringAfter('=')?.trim()
            val problems = ArrayList<String>()
            var status = CheckStatus.GOOD
            if (https && !secure) { problems += "ohne Secure"; status = CheckStatus.WARN }
            if (!httpOnly) { problems += "ohne HttpOnly"; if (status == CheckStatus.GOOD) status = CheckStatus.INFO }
            if (sameSite == null) { problems += "ohne SameSite"; if (status == CheckStatus.GOOD) status = CheckStatus.INFO }
            if (sameSite == "none" && !secure) { problems += "SameSite=None ohne Secure"; status = CheckStatus.WARN }
            CheckItem("Cookie $name", status, attrs.joinToString("; ").take(120), problems.joinToString(", ").ifEmpty { "Secure, HttpOnly und SameSite gesetzt." })
        }
}

/** RFC 9116 security.txt. */
object SecurityTxt {
    fun parse(url: String, text: String, now: Long = System.currentTimeMillis()): SecurityTxtInfo {
        val fields = LinkedHashMap<String, MutableList<String>>()
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") && it.contains(':') }.forEach { l ->
            val k = l.substringBefore(':').trim().lowercase()
            val v = l.substringAfter(':').trim()
            if (k.length <= 40 && v.isNotEmpty()) fields.getOrPut(k) { mutableListOf() } += v.take(300)
        }
        val contacts = fields["contact"].orEmpty()
        val expires = fields["expires"]?.firstOrNull()
        val expiresAt = expires?.let { runCatching { OffsetDateTime.parse(it).toInstant().toEpochMilli() }.getOrNull() }
        val checks = ArrayList<CheckItem>()
        checks += if (contacts.isEmpty()) CheckItem("Contact", CheckStatus.WARN, null, "Pflichtfeld fehlt.") else CheckItem("Contact", CheckStatus.GOOD, contacts.joinToString())
        checks += when {
            expires == null -> CheckItem("Expires", CheckStatus.WARN, null, "Pflichtfeld fehlt.")
            expiresAt == null -> CheckItem("Expires", CheckStatus.WARN, expires, "Kein gültiges Datum nach RFC 3339.")
            expiresAt < now -> CheckItem("Expires", CheckStatus.WARN, expires, "Abgelaufen – Datei aktualisieren.")
            expiresAt - now > 366L * 86_400_000 -> CheckItem("Expires", CheckStatus.INFO, expires, "Mehr als ein Jahr in der Zukunft (RFC empfiehlt weniger).")
            else -> CheckItem("Expires", CheckStatus.GOOD, expires)
        }
        return SecurityTxtInfo(
            url = url,
            contacts = contacts,
            expires = expires,
            expired = expiresAt?.let { it < now },
            encryption = fields["encryption"].orEmpty(),
            policy = fields["policy"].orEmpty(),
            preferredLanguages = fields["preferred-languages"]?.firstOrNull(),
            canonical = fields["canonical"].orEmpty(),
            signed = text.contains("-----BEGIN PGP SIGNED MESSAGE-----"),
            checks = checks,
        )
    }
}

object RobotsTxt {
    private val SENSITIVE = listOf("admin", "backup", "private", "secret", "intern", "config", ".git", ".env", "test", "dev", "staging", "dump", "sql", "phpmyadmin", "wp-admin", "login")

    fun parse(url: String, text: String): RobotsInfo {
        var agents = 0
        val disallow = ArrayList<String>()
        val sitemaps = ArrayList<String>()
        text.lineSequence().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.forEach { l ->
            val k = l.substringBefore(':').trim().lowercase()
            val v = l.substringAfter(':', "").trim()
            when (k) {
                "user-agent" -> agents++
                "disallow" -> if (v.isNotEmpty() && disallow.size < 200) disallow += v.take(200)
                "sitemap" -> if (sitemaps.size < 20) sitemaps += v.take(300)
            }
        }
        val hints = disallow.filter { d -> SENSITIVE.any { d.contains(it, true) } }.distinct().take(15)
        return RobotsInfo(url, agents, disallow.distinct(), sitemaps, hints)
    }
}

/**
 * Website check: follows redirects (at most [ToolLimits.WEB_MAX_REDIRECTS]), validates TLS against the system trust
 * store, evaluates security headers and cookies, and reads security.txt and robots.txt. Every request is an ordinary
 * GET – exactly what a browser sends when opening the page.
 */
object WebInspector {

    fun normalizeUrl(input: String): String? {
        val t = input.trim()
        val withScheme = if (t.contains("://")) t else "https://$t"
        val uri = runCatching { URI(withScheme) }.getOrNull() ?: return null
        if (uri.scheme?.lowercase() !in setOf("http", "https")) return null
        val host = uri.host?.removePrefix("[")?.removeSuffix("]") ?: return null
        if (!IpUtils.isValidIp(host) && ToolTargets.normalizeHostname(host) == null) return null
        return withScheme
    }

    suspend fun inspect(input: String, timeoutMs: Int = 8000, extras: Boolean = true): WebInspection = withContext(Dispatchers.IO) {
        val start = normalizeUrl(input) ?: return@withContext WebInspection(input, null, emptyList(), emptyList(), null, null, emptyList(), emptyList(), emptyList(), null, null, null, "Ungültige Adresse")
        val hops = ArrayList<WebHop>()
        var url = start
        var last: HttpResponse? = null
        var tlsOfFinal: TlsSessionInfo? = null
        var error: String? = null
        for (i in 0..ToolLimits.WEB_MAX_REDIRECTS) {
            val (hop, resp) = fetch(url, timeoutMs, if (i == 0) 196_608 else 65_536)
            hops += hop
            if (resp == null) { error = hop.error; break }
            last = resp
            tlsOfFinal = hop.tls
            if (resp.statusCode in 300..399 && hop.location != null) {
                val next = runCatching { URI(url).resolve(hop.location).toString() }.getOrNull()
                if (next == null || !(next.startsWith("http://") || next.startsWith("https://"))) break
                if (i == ToolLimits.WEB_MAX_REDIRECTS) { error = "Mehr als ${ToolLimits.WEB_MAX_REDIRECTS} Weiterleitungen"; break }
                url = next
                continue
            }
            break
        }
        val finalUri = runCatching { URI(url) }.getOrNull()
        val https = finalUri?.scheme.equals("https", true)
        val headers = last?.headers.orEmpty()
        val host = finalUri?.host?.removePrefix("[")?.removeSuffix("]")
        val origin = finalUri?.let { "${it.scheme}://${it.rawAuthority}" }
        var httpToHttps: CheckItem? = null
        var sec: SecurityTxtInfo? = null
        var robots: RobotsInfo? = null
        if (extras && last != null && host != null && origin != null) {
            if (https && !start.startsWith("http://")) httpToHttps = httpRedirectCheck(host, timeoutMs)
            sec = fetchText("$origin/.well-known/security.txt", timeoutMs)?.let { SecurityTxt.parse("$origin/.well-known/security.txt", it) }
            robots = fetchText("$origin/robots.txt", timeoutMs)?.let { RobotsTxt.parse("$origin/robots.txt", it) }
        }
        val title = last?.bodyText()?.let { Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).find(it)?.groupValues?.get(1) }
            ?.replace(Regex("\\s+"), " ")?.let { Text.sanitize(it, 160) }
        WebInspection(
            inputUrl = input,
            finalUrl = if (last != null) url else null,
            hops = hops,
            headers = headers,
            title = title,
            server = last?.header("Server")?.let { Text.sanitize(it, 120) },
            headerChecks = if (last != null) SecurityHeaders.audit(headers, https) else emptyList(),
            cookieChecks = if (last != null) SecurityHeaders.cookies(headers, https) else emptyList(),
            tlsChecks = tlsOfFinal?.let { ToolNet.tlsChecks(it) } ?: if (https) emptyList() else listOf(CheckItem("Verschlüsselung", CheckStatus.WARN, "HTTP", "Seite wird unverschlüsselt ausgeliefert.")),
            httpToHttps = httpToHttps,
            securityTxt = sec,
            robots = robots,
            error = error,
        )
    }

    /** One GET request (no redirect following). */
    suspend fun fetch(url: String, timeoutMs: Int, maxBytes: Int = 65_536): Pair<WebHop, HttpResponse?> {
        val t0 = System.currentTimeMillis()
        val uri = runCatching { URI(url) }.getOrNull() ?: return WebHop(url, null, null, null, null, 0, null, "Ungültige URL") to null
        val https = uri.scheme.equals("https", true)
        val host = uri.host?.removePrefix("[")?.removeSuffix("]") ?: return WebHop(url, null, null, null, null, 0, null, "Kein Hostname") to null
        val port = if (uri.port > 0) uri.port else if (https) 443 else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
        var ip: String? = null
        return try {
            val addr = ToolNet.resolve(host).first()
            ip = IpUtils.inetToString(addr)
            val socket: Socket = ToolNet.connect(addr, port, timeoutMs)
            closeOnCancel(socket) {
                socket.use { plain ->
                    var tls: TlsSessionInfo? = null
                    val s: Socket = if (https) {
                        val (ssl, tm) = ToolNet.tls(plain, host, port)
                        tls = ToolNet.sessionInfo(ssl, tm, host)
                        ssl
                    } else plain
                    val hostHeader = (if (IpUtils.isValidIpv6(host)) "[$host]" else host) + if ((https && port == 443) || (!https && port == 80)) "" else ":$port"
                    val resp = RawHttp.request(s, hostHeader, if (path.any { it == ' ' }) path.replace(" ", "%20") else path, maxBytes = maxBytes, timeoutMs = timeoutMs)
                    runCatching { s.close() }
                    val hop = WebHop(url, ip, resp?.statusCode, resp?.statusLine?.let { Text.sanitize(it, 120) }, resp?.header("Location")?.let { Text.sanitize(it, 500) },
                        System.currentTimeMillis() - t0, tls, if (resp == null) "Keine gültige HTTP-Antwort" else null)
                    hop to resp
                }
            }
        } catch (e: Exception) {
            WebHop(url, ip, null, null, null, System.currentTimeMillis() - t0, null, describe(e, host, port)) to null
        }
    }

    suspend fun httpRedirectCheck(host: String, timeoutMs: Int): CheckItem {
        val (hop, resp) = fetch("http://" + (if (IpUtils.isValidIpv6(host)) "[$host]" else host) + "/", timeoutMs, 16_384)
        return when {
            resp == null && hop.error?.contains("abgelehnt") == true -> CheckItem("HTTP → HTTPS", CheckStatus.GOOD, "Port 80 geschlossen", "Kein unverschlüsselter Zugang.")
            resp == null -> CheckItem("HTTP → HTTPS", CheckStatus.INFO, "nicht prüfbar", hop.error ?: "")
            resp.statusCode in 300..399 && hop.location?.startsWith("https://", true) == true -> CheckItem("HTTP → HTTPS", CheckStatus.GOOD, "${resp.statusCode} → ${hop.location}")
            resp.statusCode in 300..399 -> CheckItem("HTTP → HTTPS", CheckStatus.WARN, "${resp.statusCode} → ${hop.location}", "Weiterleitung führt nicht auf HTTPS.")
            else -> CheckItem("HTTP → HTTPS", CheckStatus.WARN, "HTTP ${resp.statusCode}", "Die Seite ist ohne Weiterleitung unverschlüsselt erreichbar.")
        }
    }

    private suspend fun fetchText(url: String, timeoutMs: Int): String? {
        val (_, resp) = fetch(url, timeoutMs, 32_768)
        if (resp == null || resp.statusCode != 200) return null
        val type = resp.header("Content-Type") ?: ""
        if (type.isNotEmpty() && !type.contains("text/plain", true)) return null // e.g. HTML error pages delivered with 200
        return resp.bodyText().take(32_768)
    }

    fun describe(e: Exception, host: String, port: Int): String = when (e) {
        is UnknownHostException -> "Hostname $host konnte nicht aufgelöst werden"
        is ConnectException -> "Verbindung zu Port $port abgelehnt"
        is SocketTimeoutException -> "Zeitüberschreitung bei Port $port"
        is SSLException -> "TLS-Fehler: ${e.message?.take(200)}"
        else -> e.message?.take(200) ?: e.javaClass.simpleName
    }
}
