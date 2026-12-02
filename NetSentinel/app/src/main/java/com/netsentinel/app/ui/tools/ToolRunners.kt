package com.netsentinel.app.ui.tools

import com.netsentinel.app.AppContainer
import com.netsentinel.app.platform.ToolPlatform
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.ScopeGuard
import com.netsentinel.core.net.ScopeValidation
import com.netsentinel.core.net.ScopeValidator
import com.netsentinel.core.net.Timing
import com.netsentinel.core.net.discovery.MdnsDiscovery
import com.netsentinel.core.net.discovery.SsdpDiscovery
import com.netsentinel.core.net.dns.DnsFlags
import com.netsentinel.core.net.dns.DnsType
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.net.portscan.PortTarget
import com.netsentinel.core.net.portscan.TcpConnectScanner
import com.netsentinel.core.model.PortState
import com.netsentinel.core.probes.TlsScanner
import com.netsentinel.core.tools.CheckItem
import com.netsentinel.core.tools.CheckStatus
import com.netsentinel.core.tools.DnsClient
import com.netsentinel.core.tools.DnsLookupResult
import com.netsentinel.core.tools.InternetDb
import com.netsentinel.core.tools.MailChecker
import com.netsentinel.core.tools.PingLine
import com.netsentinel.core.tools.PingParser
import com.netsentinel.core.tools.PingStats
import com.netsentinel.core.tools.PublicIp
import com.netsentinel.core.tools.PublicResolvers
import com.netsentinel.core.tools.Rdap
import com.netsentinel.core.tools.RdapKind
import com.netsentinel.core.tools.RdapQuery
import com.netsentinel.core.tools.SocketTester
import com.netsentinel.core.tools.SpeedMath
import com.netsentinel.core.tools.SubnetCalc
import com.netsentinel.core.tools.SubnetResult
import com.netsentinel.core.tools.TargetClass
import com.netsentinel.core.tools.TlsSessionInfo
import com.netsentinel.core.tools.ToolNet
import com.netsentinel.core.tools.ToolTargets
import com.netsentinel.core.tools.TraceParser
import com.netsentinel.core.tools.WakeOnLan
import com.netsentinel.core.tools.WebInspector
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet6Address
import java.util.concurrent.ConcurrentHashMap

/** Shared, in-memory caches of the tools (session only). */
object ToolCache {
    val rdapBootstrap = ConcurrentHashMap<RdapKind, Pair<Long, List<Pair<List<String>, List<String>>>>>()
}

/** Usable resolvers: the network's own DNS servers first (no link-local IPv6 without zone), then public presets. */
fun resolverChoices(net: NetworkInfo?): List<Pair<String, String>> {
    val system = net?.dnsServers.orEmpty().filter { IpUtils.isValidIp(it) && !IpUtils.isLinkLocalIpv6(it) }.map { it to "Netzwerk-DNS" }
    return (system + PublicResolvers.PRESETS).distinctBy { it.first }
}

fun scopeFor(net: NetworkInfo?, targets: List<String>): ScopeValidation =
    ScopeValidator.validate(targets, listOfNotNull(net?.ipv4Subnet?.let { Ipv4Cidr.parse(it) }), net?.ipv6Prefixes.orEmpty().mapNotNull { Ipv6Prefix.parse(it) })


// ------------------------------------------------------------------------------------------------ ping & traceroute

suspend fun ToolSink.runPing(input: String, count: Int, intervalMs: Long, size: Int) {
    val t = ToolTargets.parse(input, allowPort = false) ?: return error("Ungültiges Ziel – Hostname oder IP-Adresse eingeben.")
    val addr = withContext(Dispatchers.IO) { runCatching { ToolNet.resolve(t.host).first() }.getOrNull() } ?: return error("${t.host} konnte nicht aufgelöst werden.")
    val ip = IpUtils.inetToString(addr)
    val cls = ToolTargets.classify(ip)
    if (cls == TargetClass.SPECIAL) return error("$ip ist eine reservierte bzw. Multicast-Adresse.")
    val interval = maxOf(intervalMs, ToolTargets.minPingIntervalMs(ip))
    heading("Ping ${t.host}${if (!t.isIp) " ($ip)" else ""}")
    row("Ziel", "${cls.label} · $count Pakete · Intervall ${interval / 1000.0} s · $size Byte")
    if (interval > intervalMs) note("Intervall für öffentliche Ziele auf mindestens 1 s angehoben.")
    val prefix = ToolPlatform.pingCommand(addr is Inet6Address)
    val args = ToolPlatform.withPrefix(prefix, TraceParser.pingArgs(prefix.first(), ip, ttl = null, count = count, timeoutSec = 2, intervalMs = interval, size = size))
    val rtts = ArrayList<Double>()
    var summary: PingLine.Summary? = null
    var done = 0
    ToolPlatform.stream(args, timeoutMs = count * interval + 5_000) { l ->
        when (val p = PingParser.parse(l)) {
            is PingLine.Reply -> {
                rtts += p.timeMs ?: 0.0; done++
                line("Antwort von ${p.from}: Seq ${p.seq ?: "?"}  Zeit ${p.timeMs ?: "?"} ms  TTL ${p.ttl ?: "?"}", Tone.GOOD)
                progress(done.toFloat() / count)
            }
            is PingLine.Error -> { done++; line("${p.from ?: "?"}: ${p.message}", Tone.BAD); progress(done.toFloat() / count) }
            is PingLine.Summary -> summary = p
            else -> {}
        }
    }
    val sent = summary?.transmitted ?: count
    val lost = (sent - rtts.size).coerceAtLeast(0)
    val st = PingStats.of(rtts.map<Double, Double?> { it } + List(lost) { null })
    heading("Statistik")
    row("Gesendet / empfangen", "${st.sent} / ${st.received}")
    row("Paketverlust", "${st.lossPercent} %", if (st.lossPercent == 0.0) CheckStatus.GOOD else if (st.lossPercent < 10) CheckStatus.WARN else CheckStatus.BAD)
    if (st.avgMs != null) {
        row("Min / Ø / Max", "${st.minMs} / ${st.avgMs} / ${st.maxMs} ms")
        row("Streuung (mdev)", "${st.mdevMs} ms")
        st.jitterMs?.let { row("Jitter", "$it ms", if (it < 10) CheckStatus.GOOD else if (it < 30) CheckStatus.INFO else CheckStatus.WARN) }
        chart("Antwortzeiten", rtts.mapIndexed { i, v -> "#${i + 1}" to v }, "ms")
    }
    if (st.received == 0) note("Keine Antwort: Das Ziel ist nicht erreichbar oder blockiert ICMP (viele Firewalls tun das bewusst).")
}

suspend fun ToolSink.runTraceroute(input: String, maxHops: Int, resolveNames: Boolean) {
    val t = ToolTargets.parse(input, allowPort = false) ?: return error("Ungültiges Ziel.")
    val addr = withContext(Dispatchers.IO) { runCatching { ToolNet.resolve(t.host).first() }.getOrNull() } ?: return error("${t.host} konnte nicht aufgelöst werden.")
    val ip = IpUtils.inetToString(addr)
    if (ToolTargets.classify(ip) == TargetClass.SPECIAL) return error("$ip ist eine reservierte Adresse.")
    val prefix = ToolPlatform.pingCommand(addr is Inet6Address)
    heading("Traceroute zu ${t.host}${if (!t.isIp) " ($ip)" else ""}")
    note("Ein ICMP-Paket pro Station (TTL 1…$maxHops). Zeiten der Zwischenstationen sind Näherungswerte.")
    // Measure the start-up time of the ping process to correct the hop timings.
    val base = run {
        val loop = if (addr is Inet6Address) "::1" else "127.0.0.1"
        val p0 = System.currentTimeMillis()
        val out = ToolPlatform.run(ToolPlatform.withPrefix(prefix, TraceParser.pingArgs(prefix.first(), loop, ttl = null, timeoutSec = 1)), 3000)
        val rtt = (PingParser.parse(out.lineSequence().firstOrNull { it.contains("bytes from") } ?: "") as? PingLine.Reply)?.timeMs ?: 0.0
        (System.currentTimeMillis() - p0 - rtt).coerceAtLeast(0.0)
    }
    var silent = 0
    for (ttl in 1..maxHops.coerceIn(1, 30)) {
        val t0 = System.currentTimeMillis()
        val out = ToolPlatform.run(ToolPlatform.withPrefix(prefix, TraceParser.pingArgs(prefix.first(), ip, ttl = ttl, count = 1, timeoutSec = 2)), 5000)
        val hop = TraceParser.hop(ttl, out, System.currentTimeMillis() - t0)
        val rtt = when {
            hop.address == null -> null
            hop.approximate -> (hop.rttMs!! - base).coerceAtLeast(0.1)
            else -> hop.rttMs
        }
        val name = if (resolveNames && hop.address != null) ToolPlatform.reverseName(hop.address!!) else null
        val rttText = rtt?.let { (if (hop.approximate) "≈" else "") + "%.1f ms".format(it) } ?: "*"
        line("%2d  %-39s %s".format(ttl, (hop.address ?: "*") + (name?.let { " ($it)" } ?: ""), rttText), if (hop.reached) Tone.GOOD else if (hop.address == null) Tone.MUTED else Tone.NORMAL)
        progress(ttl.toFloat() / maxHops)
        if (hop.reached) {
            hop.note?.let { note("Station meldet: $it") }
            return note("Ziel nach $ttl Stationen erreicht.")
        }
        silent = if (hop.address == null) silent + 1 else 0
        if (silent >= 6) return note("Sechs Stationen ohne Antwort – Abbruch (Firewall filtert vermutlich ICMP).")
    }
    note("Ziel innerhalb von $maxHops Stationen nicht erreicht.")
}

// ------------------------------------------------------------------------------------------------ DNS & RDAP

val DNS_TYPES = listOf("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA", "DS", "DNSKEY", "HTTPS", "Alle")

suspend fun ToolSink.runDns(input: String, typeName: String, resolver: String, tcp: Boolean) {
    if (!IpUtils.isValidIp(resolver)) return error("Resolver muss eine IP-Adresse sein.")
    val isIp = IpUtils.isValidIp(input.trim())
    val types = when {
        isIp -> listOf("PTR")
        typeName == "Alle" -> listOf("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
        else -> listOf(typeName)
    }
    if (isIp && typeName != "PTR" && typeName != "Alle") note("IP-Adresse erkannt – es wird der zugehörige Name (PTR) abgefragt.")
    for (tn in types) {
        val type = DnsType.parse(tn) ?: continue
        val name = DnsClient.queryName(input, type) ?: return error("\"${input.take(60)}\" ist kein gültiger Name.")
        renderDns(DnsClient.query(resolver, name, type, forceTcp = tcp))
    }
}

private fun ToolSink.renderDns(r: DnsLookupResult) {
    heading("${DnsType.name(r.type)} ${r.name}")
    if (r.error != null) return error(r.error!!)
    row("Antwort", "${r.rcodeName} · ${r.durationMs} ms · ${r.transport} · @${r.server}", if (r.rcode == 0) null else CheckStatus.WARN)
    row("DNSSEC", if (r.dnssecValidated) "vom Resolver validiert (AD-Flag)" else "nicht validiert bzw. nicht signiert", if (r.dnssecValidated) CheckStatus.GOOD else null)
    if (r.flags and DnsFlags.AA != 0) row("Autoritativ", "ja")
    if (r.answers.isEmpty()) note(if (r.rcode == 3) "Der Name existiert nicht (NXDOMAIN)." else "Keine Einträge dieses Typs.")
    r.answers.forEach { a -> line("${DnsType.name(a.type).padEnd(6)} ${a.ttl.toString().padStart(6)}s  ${a.data}") }
    if (r.answers.isEmpty()) r.authority.filter { it.type == DnsType.SOA }.forEach { line("SOA (Zone): ${it.data}", Tone.MUTED) }
}

suspend fun ToolSink.runRdap(input: String) {
    val q: RdapQuery = Rdap.classify(input) ?: return error("Bitte eine Domain, IP-Adresse oder AS-Nummer (z. B. AS3320) eingeben.")
    if ((q.kind == RdapKind.IPV4 || q.kind == RdapKind.IPV6) && ToolTargets.classify(q.value) != TargetClass.PUBLIC) {
        return error("${q.value} ist keine öffentliche Adresse – private Netze sind nicht in RDAP registriert.")
    }
    heading("${q.kind.label}: ${q.value}")
    val cached = ToolCache.rdapBootstrap[q.kind]?.takeIf { System.currentTimeMillis() - it.first < 86_400_000 }?.second
    val services = cached ?: run {
        val r = ToolPlatform.httpsGet(q.bootstrapUrl, "application/json")
        if (r.status != 200) return error("IANA-Verzeichnis nicht erreichbar (HTTP ${r.status}).")
        Rdap.parseBootstrap(r.body).also { ToolCache.rdapBootstrap[q.kind] = System.currentTimeMillis() to it }
    }
    val base = Rdap.baseUrl(services, q) ?: return error("Für diese Endung/dieses Netz ist kein RDAP-Server registriert (nur klassisches Whois).")
    val url = Rdap.queryUrl(base, q)
    row("Quelle", url, mono = true)
    val r = ToolPlatform.httpsGet(url, "application/rdap+json, application/json")
    if (r.status == 404) return error("Kein Eintrag gefunden (HTTP 404).")
    if (r.status != 200) return error("RDAP-Server antwortet mit HTTP ${r.status}.")
    val s = Rdap.parse(r.body)
    row("Objekt", s.objectClass)
    row("Name", s.name); row("Handle", s.handle, mono = true)
    if (s.status.isNotEmpty()) row("Status", s.status.joinToString())
    s.events.forEach { (a, d) -> row(Rdap.eventLabel(a), d.take(10)) }
    if (s.nameservers.isNotEmpty()) row("Nameserver", s.nameservers.joinToString(), mono = true)
    s.dnssecSigned?.let { row("DNSSEC", if (it) "signiert" else "nicht signiert", if (it) CheckStatus.GOOD else CheckStatus.INFO) }
    if (s.startAddress != null) row("Adressbereich", "${s.startAddress} – ${s.endAddress}", mono = true)
    if (s.cidrs.isNotEmpty()) row("CIDR", s.cidrs.joinToString(), mono = true)
    row("Netztyp", s.networkType); row("Land", s.country); row("Übergeordnet", s.parentHandle)
    if (s.startAutnum != null) row("AS-Bereich", "${s.startAutnum}–${s.endAutnum}")
    if (s.entities.isNotEmpty()) heading("Beteiligte")
    s.entities.take(12).forEach { e ->
        val who = listOfNotNull(e.name?.takeIf { it.isNotBlank() }, e.organization, e.email, e.phone, e.country, e.address).joinToString(" · ").ifBlank { e.handle ?: "–" }
        row(e.roles.joinToString { Rdap.roleLabel(it) }.ifBlank { "Kontakt" }, who)
    }
    s.remarks.take(3).forEach { note(it) }
    row("Whois (Port 43)", s.port43)
}

// ------------------------------------------------------------------------------------------------ sockets, ports, web, mail

suspend fun ToolSink.runSocket(input: String, port: Int, tls: Boolean, send: String?) {
    val t = ToolTargets.parse(input, allowPort = false) ?: return error("Ungültiges Ziel.")
    heading("TCP ${t.host}:$port${if (tls) " (TLS)" else ""}")
    val r = SocketTester.test(t.host, port, tls, send?.takeIf { it.isNotBlank() }, timeoutMs = 6000)
    row("Adresse", r.ip, mono = true)
    if (!r.connected) return error(r.error ?: "Keine Verbindung")
    row("Port", "offen · Verbindungsaufbau ${r.connectMs} ms", CheckStatus.GOOD)
    row("Erkannt", r.identified)
    PortLists.SERVICE_NAMES[port]?.let { row("Üblicher Dienst", it) }
    r.banner?.let { heading("Begrüßung (Banner)"); it.lines().take(30).forEach { l -> line(l) } } ?: note("Der Dienst sendet keine Begrüßung (z. B. HTTP wartet auf eine Anfrage).")
    r.tls?.let { renderTls(it) }
    r.response?.let { heading("Antwort"); it.lines().take(60).forEach { l -> line(l) } }
}

fun ToolSink.renderTls(t: TlsSessionInfo) {
    heading("TLS")
    row("Protokoll", t.protocol); row("Cipher-Suite", t.cipherSuite, mono = true)
    t.chain.firstOrNull()?.let { c ->
        row("Zertifikat für", c.subjectAltNames.take(5).joinToString().ifBlank { c.subject })
        row("Aussteller", c.issuer)
        row("Gültig", "${TlsScanner.formatDate(c.notBefore)} – ${TlsScanner.formatDate(c.notAfter)}")
        row("SHA-256", c.sha256Fingerprint, mono = true)
    }
    row("Kettenlänge", t.chain.size.toString())
    checks(ToolNet.tlsChecks(t))
}

suspend fun ToolSink.runPortScan(c: AppContainer, net: NetworkInfo?, targetsText: String, ports: List<Int>) {
    val targets = targetsText.split(',', ' ', ';', '\n').map { it.trim() }.filter { it.isNotEmpty() }
    val v = scopeFor(net, targets)
    val guard: ScopeGuard = v.guard ?: return error(v.errors.joinToString("\n"))
    val hosts = guard.ipv4Hosts(256).map { IpUtils.ipv4ToString(it) } + guard.ipv6Hosts
    if (hosts.isEmpty()) return error("Keine Zieladressen.")
    val list = hosts.flatMap { h -> ports.map { PortTarget(h, it) } }
    if (list.size > 65_536) return error("Zu viele Prüfungen (${list.size}) – Bereich oder Portliste verkleinern (max. 65.536).")
    heading("Portscan (TCP-Connect)")
    row("Bereich", guard.describe().joinToString(), mono = true)
    row("Umfang", "${hosts.size} Adressen × ${ports.size} Ports = ${list.size} Verbindungsversuche")
    note("Es werden nur Verbindungen aufgebaut und sofort wieder geschlossen – keine Daten, keine Anmeldungen.")
    val ctx = ProbeContext(guard, Timing.NORMAL)
    val open = java.util.Collections.synchronizedList(ArrayList<Pair<String, Int>>())
    TcpConnectScanner(ctx).scan(list, onResult = { r -> if (r.state == PortState.OPEN) { open += r.ip to r.port; line("${r.ip.padEnd(15)} ${r.port.toString().padStart(5)}/tcp offen  ${PortLists.SERVICE_NAMES[r.port] ?: ""}", Tone.GOOD) } },
        onProgress = { d, total -> if (total > 0 && d % 50 == 0) progress(d.toFloat() / total) })
    heading("Ergebnis")
    val byHost = open.groupBy({ it.first }, { it.second })
    row("Hosts mit offenen Ports", byHost.size.toString())
    row("Offene Ports gesamt", open.size.toString())
    if (open.isEmpty()) note("Keine offenen Ports gefunden (Ports geschlossen oder gefiltert).")
    else note("Für Dienstversionen, CVEs und Konfigurationsprüfungen das Gerät mit „Einzelgerät-Scan“ prüfen.")
    c.audit.log(com.netsentinel.app.data.repo.AuditLogger.TOOLS, "Portscan abgeschlossen: ${open.size} offene Ports auf ${byHost.size} Hosts")
}

suspend fun ToolSink.runWebsite(input: String) {
    val url = WebInspector.normalizeUrl(input) ?: return error("Ungültige Adresse – z. B. example.com oder https://example.com/pfad")
    heading("Website-Check $url")
    val r = WebInspector.inspect(url)
    r.hops.forEachIndexed { i, h ->
        val s = h.statusCode?.toString() ?: "–"
        line("${i + 1}. [$s] ${h.url}  (${h.durationMs} ms${h.ip?.let { ", $it" } ?: ""})", when { h.error != null -> Tone.BAD; (h.statusCode ?: 0) in 300..399 -> Tone.MUTED; else -> Tone.GOOD })
        h.error?.let { e -> line("   $e", Tone.BAD) }
    }
    if (r.finalUrl == null) return error(r.error ?: "Keine Antwort")
    r.error?.let { error(it) }
    row("Titel", r.title); row("Server", r.server)
    r.hops.lastOrNull()?.tls?.let { renderTls(it) } ?: checks(r.tlsChecks)
    r.httpToHttps?.let { check(it) }
    heading("Sicherheits-Header"); checks(r.headerChecks)
    if (r.cookieChecks.isNotEmpty()) { heading("Cookies"); checks(r.cookieChecks) }
    heading("security.txt")
    r.securityTxt?.let { st -> row("Datei", st.url, mono = true); checks(st.checks); if (st.policy.isNotEmpty()) row("Policy", st.policy.joinToString()); if (st.signed) row("Signatur", "PGP-signiert", CheckStatus.GOOD) }
        ?: check(CheckItem("security.txt", CheckStatus.INFO, "nicht vorhanden", "RFC 9116: Kontakt für Sicherheitsmeldungen unter /.well-known/security.txt hinterlegen."))
    r.robots?.let { rb ->
        heading("robots.txt")
        row("Regeln", "${rb.userAgents} User-Agent-Gruppen, ${rb.disallow.size} Disallow-Einträge, ${rb.sitemaps.size} Sitemaps")
        if (rb.sensitiveHints.isNotEmpty()) check(CheckItem("Möglicherweise sensible Pfade", CheckStatus.INFO, rb.sensitiveHints.joinToString(),
            "robots.txt ist öffentlich – geschützte Bereiche brauchen eine Zugangskontrolle statt eines Eintrags hier."))
    }
    heading("Antwort-Header")
    r.headers.take(60).forEach { (k, v) -> line("$k: ${v.take(200)}", Tone.MUTED) }
}

suspend fun ToolSink.runMail(net: NetworkInfo?, domain: String, selectors: String, smtp: Boolean) {
    val d = ToolTargets.normalizeHostname(domain.trim().substringAfter('@')) ?: return error("Ungültige Domain.")
    val resolver = resolverChoices(net).firstOrNull { IpUtils.isValidIpv4(it.first) }?.first ?: "1.1.1.1"
    heading("E-Mail-Sicherheit $d")
    row("Resolver", resolver, mono = true)
    val sel = selectors.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }
    val r = MailChecker.check(d, resolver, sel, smtpProbe = smtp)
    checks(r.checks)
    if (r.spf.isNotEmpty()) { heading("TXT-Einträge der Domain"); r.spf.take(15).forEach { line(it.take(300), Tone.MUTED) } }
    r.smtp.forEach { p ->
        heading("SMTP ${p.host}")
        row("Adresse", p.ip, mono = true); row("Begrüßung", p.banner, mono = true)
        p.error?.let { note(it) }
        p.tls?.let { renderTls(it) }
    }
    if (!smtp) note("Der optionale STARTTLS-Test verbindet sich mit Port 25 der Mailserver (ohne Mail zu senden). Viele Mobilfunknetze sperren Port 25.")
}

// ------------------------------------------------------------------------------------------------ internet

suspend fun ToolSink.runPublicIp(c: AppContainer, includeExposure: Boolean, overrideIp: String?) {
    heading("Öffentliche Adresse")
    val v4 = runCatching { PublicIp.fromIpify(ToolPlatform.httpsGet(PublicIp.IPIFY_V4).body) }.getOrNull()
    val v6 = runCatching { PublicIp.fromIpify(ToolPlatform.httpsGet(PublicIp.IPIFY_V6).body) }.getOrNull()?.takeIf { it.contains(':') }
    row("IPv4", v4 ?: "nicht ermittelbar", mono = true)
    row("IPv6", v6 ?: "keine (oder nicht nach außen sichtbar)", mono = true)
    note("Abgefragt über api.ipify.org. Die Anfrage übermittelt nur Ihre Adresse an den Dienst.")
    val ip = overrideIp?.trim()?.takeIf { it.isNotEmpty() } ?: v4 ?: v6
    if (ip == null) return
    if (!IpUtils.isValidIp(ip) || ToolTargets.classify(ip) != TargetClass.PUBLIC) return error("$ip ist keine öffentliche IP-Adresse.")
    runCatching { runRdapInline(ip) }.onFailure { note("RDAP-Abfrage fehlgeschlagen: ${it.message}") }
    if (!includeExposure) return
    heading("Externe Sicht (Shodan InternetDB)")
    val r = ToolPlatform.httpsGet(InternetDb.url(ip), "application/json")
    val h = InternetDb.parse(ip, r.status, r.body)
    if (!h.found) return note("Für $ip liegen keine Daten vor – Shodan hat dort keine offenen Dienste gesehen (Stand: wöchentliche Erfassung).")
    row("Aus dem Internet sichtbare Ports", h.ports.joinToString().ifBlank { "keine" }, if (h.ports.isEmpty()) CheckStatus.GOOD else CheckStatus.WARN, mono = true)
    if (h.hostnames.isNotEmpty()) row("Hostnamen", h.hostnames.take(10).joinToString())
    if (h.tags.isNotEmpty()) row("Merkmale", h.tags.joinToString())
    h.cpes.take(15).forEach { line(it, Tone.MUTED) }
    if (h.vulns.isNotEmpty()) {
        heading("Gemeldete CVEs (${h.vulns.size})")
        note("Shodan leitet CVEs aus Versionsangaben ab – sie sind Hinweise, keine Nachweise (Backports möglich).")
        h.vulns.take(40).forEach { id ->
            val rec = runCatching { c.cve.byId(id) }.getOrNull()
            val kev = rec?.kev != null
            line("$id${rec?.cvssScore?.let { "  CVSS $it" } ?: ""}${if (kev) "  CISA KEV – aktiv ausgenutzt" else ""}", if (kev) Tone.BAD else if ((rec?.cvssScore ?: 0.0) >= 7.0) Tone.WARN else Tone.NORMAL)
        }
    }
    note("Daten: Shodan InternetDB (internetdb.shodan.io) – passiv erhoben, das Ziel wird nicht kontaktiert. Kostenlos für nicht-kommerzielle Nutzung; nicht in kostenpflichtige Produkte einbauen.")
}

private suspend fun ToolSink.runRdapInline(ip: String) {
    val q = Rdap.classify(ip) ?: return
    val services = ToolCache.rdapBootstrap[q.kind]?.second ?: Rdap.parseBootstrap(ToolPlatform.httpsGet(q.bootstrapUrl).body).also { ToolCache.rdapBootstrap[q.kind] = System.currentTimeMillis() to it }
    val base = Rdap.baseUrl(services, q) ?: return
    val r = ToolPlatform.httpsGet(Rdap.queryUrl(base, q), "application/rdap+json, application/json")
    if (r.status != 200) return
    val s = Rdap.parse(r.body)
    heading("Netz-Inhaber (RDAP)")
    row("Netz", listOfNotNull(s.name, s.handle).joinToString(" · "))
    if (s.cidrs.isNotEmpty()) row("CIDR", s.cidrs.joinToString(), mono = true)
    row("Land", s.country)
    s.entities.firstOrNull { "registrant" in it.roles }?.let { row("Inhaber", listOfNotNull(it.name, it.organization).joinToString(" · ")) }
    s.entities.firstOrNull { "abuse" in it.roles }?.email?.let { row("Abuse-Kontakt", it) }
}

suspend fun ToolSink.runSpeedTest() {
    val base = "https://speed.cloudflare.com"
    heading("Speedtest")
    note("Messung gegen speed.cloudflare.com (nächstgelegenes Rechenzentrum). Datenverbrauch ca. 45 MB.")
    val lat = ArrayList<Double>()
    repeat(10) { i -> ToolPlatform.latencyMs("$base/__down?bytes=0")?.let { lat += it }; progress(0.1f * (i + 1) / 10) }
    val med = SpeedMath.median(lat)
    row("Latenz (Median)", med?.let { "%.1f ms".format(it) } ?: "nicht messbar")
    if (lat.size >= 2) row("Jitter", "%.1f ms".format(lat.zipWithNext { a, b -> kotlin.math.abs(a - b) }.average()))
    val downs = ArrayList<Double>()
    for ((i, size) in listOf(1_000_000, 10_000_000, 25_000_000).withIndex()) {
        val (bytes, ns) = ToolPlatform.timedDownload("$base/__down?bytes=$size")
        downs += SpeedMath.mbps(bytes, ns)
        line("Download ${SpeedMath.bytes(bytes)}: ${SpeedMath.mbps(bytes, ns)} Mbit/s", Tone.MUTED)
        progress(0.1f + 0.5f * (i + 1) / 3)
    }
    val ups = ArrayList<Double>()
    for ((i, size) in listOf(1_000_000, 5_000_000).withIndex()) {
        val ns = ToolPlatform.timedUpload("$base/__up", size)
        ups += SpeedMath.mbps(size.toLong(), ns)
        line("Upload ${SpeedMath.bytes(size.toLong())}: ${SpeedMath.mbps(size.toLong(), ns)} Mbit/s", Tone.MUTED)
        progress(0.6f + 0.4f * (i + 1) / 2)
    }
    heading("Ergebnis")
    row("Download", "${downs.last()} Mbit/s", CheckStatus.GOOD)
    row("Upload", "${ups.last()} Mbit/s", CheckStatus.GOOD)
    note("Die größte Übertragung ist am aussagekräftigsten; WLAN-Qualität und andere Geräte beeinflussen das Ergebnis.")
}

// ------------------------------------------------------------------------------------------------ local network

suspend fun ToolSink.runLanServices(c: AppContainer, netInfo: NetworkInfo?) {
    val net = netInfo ?: return error("Keine Netzwerkinformationen verfügbar.")
    val subnet = net.ipv4Subnet ?: return error("Kein lokales IPv4-Netz verbunden.")
    val v = scopeFor(net, listOf(subnet))
    val guard = v.guard ?: return error(v.errors.joinToString())
    heading("Dienste im lokalen Netz $subnet")
    note("Bonjour/mDNS- und UPnP/SSDP-Abfragen per Multicast – so, wie Betriebssysteme Drucker oder Streaming-Geräte finden.")
    val ctx = ProbeContext(guard, Timing.NORMAL)
    val lock = c.multicast.acquire()
    try {
        progress(0.1f)
        val mdns = runCatching { MdnsDiscovery(ctx, net.interfaceName).browse(4000) }.getOrDefault(emptyMap())
        progress(0.55f)
        val ssdp = runCatching { SsdpDiscovery(ctx, net.interfaceName).search(3000) }.getOrDefault(emptyList())
        val upnp = runCatching { SsdpDiscovery(ctx, net.interfaceName).describe(ssdp) }.getOrDefault(emptyMap())
        progress(0.95f)
        val ips = (mdns.keys + ssdp.map { it.ip }).distinct().sortedBy { IpUtils.sortKey(it) }
        if (ips.isEmpty()) return note("Keine Antworten. Manche Router blockieren Multicast zwischen WLAN-Geräten (Client-Isolation).")
        row("Geräte mit Diensten", ips.size.toString())
        for (ip in ips) {
            val m = mdns[ip]
            val u = upnp[ip]
            heading(listOfNotNull(m?.hostnames?.firstOrNull(), u?.friendlyName).firstOrNull()?.let { "$it ($ip)" } ?: ip)
            u?.let { info ->
                row("UPnP", listOfNotNull(info.manufacturer, info.modelName, info.modelNumber).joinToString(" "))
                row("Gerätetyp", info.deviceType?.substringAfter("device:")?.substringBefore(':'))
                row("Firmware", info.firmwareVersion)
                row("Server", info.server)
            }
            m?.services?.take(15)?.forEach { s ->
                line("${s.type}  ${s.instance}${s.port?.let { " : $it" } ?: ""}${if (s.txt.isNotEmpty()) "  [" + s.txt.keys.take(6).joinToString() + "]" else ""}")
            }
        }
    } finally {
        runCatching { lock.close() }
    }
}

suspend fun ToolSink.runWakeOnLan(net: NetworkInfo?, macInput: String, targetInput: String, port: Int, secureOn: String) {
    val mac = WakeOnLan.parseMac(macInput) ?: return error("Ungültige MAC-Adresse.")
    val pwd = if (secureOn.isBlank()) null else WakeOnLan.parseSecureOn(secureOn) ?: return error("SecureOn-Passwort: 6 Byte (wie eine MAC) oder IPv4-Schreibweise.")
    val targets = targetInput.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty {
        listOfNotNull(net?.ipv4Address?.let { ip -> net?.ipv4PrefixLength?.let { WakeOnLan.directedBroadcast(ip, it) } }, "255.255.255.255")
    }
    targets.firstOrNull { !WakeOnLan.isAllowedTarget(it) }?.let { return error("$it ist keine Broadcast-Adresse eines lokalen Netzes – Wake-on-LAN bleibt im eigenen Netz.") }
    val packet = WakeOnLan.magicPacket(mac, pwd)
    heading("Wake-on-LAN")
    row("Ziel-MAC", macInput.uppercase(), mono = true)
    for (t in targets) {
        runCatching { ToolPlatform.sendUdp(t, port, packet) }
            .onSuccess { line("3 × Magic Packet (${packet.size} Byte) an $t:$port gesendet", Tone.GOOD) }
            .onFailure { line("$t: ${it.message}", Tone.BAD) }
    }
    note("Das Gerät muss Wake-on-LAN im BIOS/UEFI und im Netzwerkadapter aktiviert haben und per Kabel verbunden sein.")
}

fun ToolSink.runSubnet(input: String, split: Int?) {
    when (val r = SubnetCalc.calculate(input)) {
        is SubnetResult.Invalid -> error(r.message)
        is SubnetResult.V4 -> {
            val i = r.info
            heading("IPv4 ${i.address}/${i.prefix}")
            row("Netzwerk", "${i.network}/${i.prefix}", mono = true)
            row("Netzmaske", i.netmask, mono = true); row("Wildcard", i.wildcard, mono = true)
            row("Broadcast", i.broadcast ?: "– (/31, /32)", mono = true)
            row("Erste / letzte Adresse", "${i.firstHost} – ${i.lastHost}", mono = true)
            row("Adressen / nutzbar", "${i.totalAddresses} / ${i.usableHosts}")
            row("Typ", i.type); row("Klasse (historisch)", i.addressClass)
            row("Binär", i.binaryAddress, mono = true); row("Maske binär", i.binaryMask, mono = true)
            row("Hex", i.hexAddress, mono = true); row("Reverse-Zone", i.reverseZone, mono = true)
            row("Vorheriges Netz", i.previousNetwork, mono = true); row("Nächstes Netz", i.nextNetwork, mono = true)
            if (split != null && split > i.prefix && split <= 32) {
                val subs = SubnetCalc.split(Ipv4Cidr.parse("${i.network}/${i.prefix}")!!, split)
                heading("Aufteilung in /$split (${1L shl (split - i.prefix)} Netze${if (subs.size < (1L shl (split - i.prefix))) ", erste ${subs.size} angezeigt" else ""})")
                subs.forEach { s -> line("$s   ${IpUtils.ipv4ToString(s.first)} – ${IpUtils.ipv4ToString(s.last)}") }
            }
        }
        is SubnetResult.V6 -> {
            val i = r.info
            heading("IPv6 ${i.address}/${i.prefix}")
            row("Netzwerk", i.network, mono = true)
            row("Erste Adresse", i.firstAddress, mono = true); row("Letzte Adresse", i.lastAddress, mono = true)
            row("Ausgeschrieben", i.expanded, mono = true)
            row("Adressen", i.totalAddresses.toString())
            i.subnets64?.let { row("Anzahl /64-Netze", it.toString()) }
            row("Typ", i.type); row("Reverse-Zone", i.reverseZone, mono = true)
        }
    }
}

fun ToolSink.runMacLookup(c: AppContainer, input: String) {
    val hex = input.filter { it.isLetterOrDigit() }.uppercase()
    if (hex.length < 6 || hex.length > 12 || !hex.all { it in '0'..'9' || it in 'A'..'F' }) return error("Bitte eine MAC-Adresse oder mindestens die ersten 6 Hex-Zeichen (OUI) eingeben.")
    val full = hex.padEnd(12, '0')
    val mac = full.chunked(2).joinToString(":")
    heading("MAC $mac")
    val first = full.substring(0, 2).toInt(16)
    val local = first and 0x02 != 0
    val multicast = first and 0x01 != 0
    row("Hersteller", c.oui.vendor(mac) ?: if (local) "– (lokal verwaltete Adresse)" else "nicht im IEEE-Verzeichnis")
    row("Adresstyp", if (multicast) "Gruppenadresse (Multicast)" else "Einzeladresse (Unicast)")
    row("Vergabe", if (local) "lokal verwaltet – meist eine zufällige Datenschutz-MAC (Android/iOS/Windows) oder virtuelle Schnittstelle" else "weltweit eindeutig (vom Hersteller vergeben)",
        if (local) CheckStatus.INFO else null)
    note("Herstellerverzeichnis: IEEE OUI (MA-L/MA-M/MA-S), offline in der App.")
}

fun ToolSink.runNetInfo(net: NetworkInfo?) {
    if (net == null) return error("Keine Netzwerkinformationen verfügbar.")
    heading("Verbindung")
    row("Art", "${net.transport}${net.interfaceName?.let { " ($it)" } ?: ""}")
    row("Internet", if (net.internetValidated) "erreichbar (von Android geprüft)" else "nicht bestätigt", if (net.internetValidated) CheckStatus.GOOD else CheckStatus.WARN)
    row("VPN", if (net.vpnActive) "aktiv" else "nein"); row("Privates DNS (DoT)", if (net.privateDnsActive) "aktiv" else "nein")
    net.wifi?.let { w ->
        heading("WLAN")
        row("SSID", w.ssid ?: "verborgen (Standortberechtigung?)"); row("BSSID", w.bssid, mono = true)
        row("Sicherheit", w.security); row("Frequenz", w.frequencyMhz?.let { "$it MHz (Kanal ${com.netsentinel.core.wireless.WifiChannels.channel(it) ?: "?"})" })
        row("Signal", w.rssi?.let { "$it dBm (${com.netsentinel.core.wireless.WifiAssessor.signalLabel(it)})" })
        row("Datenrate", w.linkSpeedMbps?.let { "$it Mbit/s" }); row("Standard", w.wifiStandard)
        row("WPS", w.wpsEnabled?.let { if (it) "aktiv" else "aus" }, if (w.wpsEnabled == true) CheckStatus.WARN else null); row("PMF", w.pmf)
    }
    heading("Adressen")
    row("IPv4", net.ipv4Address?.let { "$it/${net.ipv4PrefixLength}" }, mono = true); row("Subnetz", net.ipv4Subnet, mono = true)
    net.ipv6Addresses.forEach { row("IPv6", it, mono = true) }
    row("Gateway", net.gateways.joinToString(), mono = true); row("DNS", net.dnsServers.joinToString(), mono = true)
    row("DHCP-Server", net.dhcpServer, mono = true); row("Domain", net.domain)
    if (net.interfaces.isNotEmpty()) heading("Schnittstellen")
    net.interfaces.forEach { i -> line("${i.name}  ${(i.ipv4 + i.ipv6).joinToString()}${i.mtu?.let { "  MTU $it" } ?: ""}") }
    if (net.routes.isNotEmpty()) { heading("Routen"); net.routes.take(30).forEach { line(it, Tone.MUTED) } }
}

suspend fun ToolSink.runConnections(c: AppContainer) {
    val priv = c.root.privilegedOps()
    if (priv == null) {
        heading("Ohne Root")
        note("Android erlaubt Apps seit Version 10 keinen Zugriff auf Nachbar- und Verbindungstabellen. Mit Root-Freigabe zeigt dieses Werkzeug ARP/NDP-Tabelle, Routen und offene Ports dieses Geräts.")
        val arp = c.networkInfo.neighborsUnprivileged()
        if (arp.isNotEmpty()) { heading("ARP-Tabelle"); arp.forEach { line("${it.ip.padEnd(16)} ${it.mac ?: "(unvollständig)"}  ${it.iface ?: ""}") } }
        return
    }
    heading("Nachbartabelle (ARP/NDP)")
    priv.neighborTable().forEach { n -> line("${n.ip.padEnd(28)} ${n.mac ?: "–"}  ${n.iface ?: ""}  ${n.state ?: ""}", if (n.reachable) Tone.GOOD else Tone.MUTED) }
    heading("Routen")
    priv.routes().forEach { line(it, Tone.MUTED) }
    heading("Lauschende Sockets dieses Geräts")
    val sockets = priv.listeningSockets()
    if (sockets.isEmpty()) note("Keine Angaben.") else sockets.take(80).forEach { line(it) }
    note("Lesend über die Root-Whitelist (ip neigh, ip route, ss/netstat); jede Ausführung steht im Protokoll.")
}
