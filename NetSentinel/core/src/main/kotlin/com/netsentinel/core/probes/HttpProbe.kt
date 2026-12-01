package com.netsentinel.core.probes

import com.netsentinel.core.model.DeviceType
import com.netsentinel.core.model.HttpInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.http.HttpResponse
import com.netsentinel.core.net.http.RawHttp
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Text
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Known web applications / device UIs. */
data class WebFingerprint(
    val name: String,
    val pattern: Regex,
    val type: DeviceType? = null,
    val admin: Boolean = true,
    val productId: String? = null,
    /** Unauthenticated version endpoint: path and extractor (JSON key path or regex group 1). */
    val versionPath: String? = null,
    val versionJsonKey: String? = null,
    val versionRegex: Regex? = null,
)

data class HttpProbeResult(val info: HttpInfo, val products: List<ProductId>, val deviceType: DeviceType?, val appVersion: ProductId?)

/**
 * Safe HTTP(S) analysis: GET / (no redirects followed), header/security-header evaluation, cookie flags,
 * authentication scheme, device/application fingerprint and – for known applications – one request to a
 * documented unauthenticated version endpoint. In deep mode a few well-known exposure paths are checked
 * with GET requests (no parameters, no payloads).
 */
object HttpProbe {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    val FINGERPRINTS: List<WebFingerprint> = listOf(
        WebFingerprint("AVM FRITZ!Box", Regex("FRITZ!Box|FRITZ!Repeater|fritz\\.box", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("TP-Link", Regex("TP-?LINK|Archer [A-Z]{1,2}\\d+|tplinkwifi", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("NETGEAR", Regex("NETGEAR|routerlogin", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("ASUS Router", Regex("ASUSWRT|ASUS Login|RT-AX\\d+|RT-AC\\d+|ZenWiFi", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("Linksys", Regex("Linksys Smart Wi-Fi|Linksys", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("D-Link", Regex("D-LINK|DIR-\\d{3}", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("Zyxel", Regex("ZyXEL|Zyxel", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("Huawei Router", Regex("HUAWEI|HG8\\d{3}|B5\\d{2}", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("Telekom Speedport", Regex("Speedport", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("Vodafone Station", Regex("Vodafone Station|EasyBox", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("MikroTik RouterOS", Regex("RouterOS|mikrotik|webfig", RegexOption.IGNORE_CASE), DeviceType.ROUTER, productId = "routeros",
            versionRegex = Regex("RouterOS v?(\\d+\\.\\d+(?:\\.\\d+)?)", RegexOption.IGNORE_CASE)),
        WebFingerprint("OpenWrt LuCI", Regex("LuCI|OpenWrt", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("DD-WRT", Regex("DD-WRT", RegexOption.IGNORE_CASE), DeviceType.ROUTER),
        WebFingerprint("pfSense", Regex("pfSense", RegexOption.IGNORE_CASE), DeviceType.FIREWALL),
        WebFingerprint("OPNsense", Regex("OPNsense", RegexOption.IGNORE_CASE), DeviceType.FIREWALL),
        WebFingerprint("Sophos", Regex("Sophos", RegexOption.IGNORE_CASE), DeviceType.FIREWALL),
        WebFingerprint("Ubiquiti UniFi", Regex("UniFi", RegexOption.IGNORE_CASE), DeviceType.ACCESS_POINT),
        WebFingerprint("Ubiquiti airOS", Regex("airOS", RegexOption.IGNORE_CASE), DeviceType.ACCESS_POINT),
        WebFingerprint("Synology DSM", Regex("Synology|DiskStation|webman", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("QNAP QTS", Regex("QNAP|QTS|Turbo NAS", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("TrueNAS", Regex("TrueNAS|FreeNAS", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("OpenMediaVault", Regex("openmediavault", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("Unraid", Regex("Unraid", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("WD My Cloud", Regex("My ?Cloud|WDMyCloud", RegexOption.IGNORE_CASE), DeviceType.NAS),
        WebFingerprint("Proxmox VE", Regex("Proxmox Virtual Environment|pve-", RegexOption.IGNORE_CASE), DeviceType.SERVER),
        WebFingerprint("VMware ESXi", Regex("VMware ESXi|ID_EESX_Welcome", RegexOption.IGNORE_CASE), DeviceType.SERVER),
        WebFingerprint("Home Assistant", Regex("Home Assistant", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("ioBroker", Regex("ioBroker", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("openHAB", Regex("openHAB", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("Homebridge", Regex("Homebridge", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("Node-RED", Regex("Node-RED", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("Philips Hue Bridge", Regex("hue personal wireless lighting|Philips hue", RegexOption.IGNORE_CASE), DeviceType.SMART_HOME_HUB),
        WebFingerprint("Shelly", Regex("Shelly", RegexOption.IGNORE_CASE), DeviceType.IOT),
        WebFingerprint("Tasmota", Regex("Tasmota", RegexOption.IGNORE_CASE), DeviceType.IOT),
        WebFingerprint("ESPHome", Regex("ESPHome", RegexOption.IGNORE_CASE), DeviceType.IOT),
        WebFingerprint("Pi-hole", Regex("Pi-hole", RegexOption.IGNORE_CASE), DeviceType.SERVER),
        WebFingerprint("AdGuard Home", Regex("AdGuard Home", RegexOption.IGNORE_CASE), DeviceType.SERVER),
        WebFingerprint("Hikvision", Regex("Hikvision|/doc/page/login\\.asp|DNVRS-Webs", RegexOption.IGNORE_CASE), DeviceType.CAMERA),
        WebFingerprint("Dahua", Regex("Dahua|DHI-|WEB SERVICE", RegexOption.IGNORE_CASE), DeviceType.CAMERA),
        WebFingerprint("Reolink", Regex("Reolink", RegexOption.IGNORE_CASE), DeviceType.CAMERA),
        WebFingerprint("AXIS Camera", Regex("AXIS [A-Z]?\\d{3,4}|axis-cgi", RegexOption.IGNORE_CASE), DeviceType.CAMERA),
        WebFingerprint("Xiongmai NETSurveillance", Regex("NETSurveillance|uc-httpd", RegexOption.IGNORE_CASE), DeviceType.CAMERA),
        WebFingerprint("HP Drucker", Regex("HP (LaserJet|OfficeJet|DeskJet|ENVY|Color LaserJet|PageWide)|HP Smart", RegexOption.IGNORE_CASE), DeviceType.PRINTER),
        WebFingerprint("Brother Drucker", Regex("Brother (HL|MFC|DCP)-?\\w+|brother", RegexOption.IGNORE_CASE), DeviceType.PRINTER),
        WebFingerprint("Epson Drucker", Regex("EPSON", RegexOption.IGNORE_CASE), DeviceType.PRINTER),
        WebFingerprint("Canon Drucker", Regex("Canon (PIXMA|i-SENSYS|imageRUNNER|MAXIFY)|Remote UI", RegexOption.IGNORE_CASE), DeviceType.PRINTER),
        WebFingerprint("Kyocera", Regex("KYOCERA|Command Center RX", RegexOption.IGNORE_CASE), DeviceType.PRINTER),
        WebFingerprint("CUPS", Regex("CUPS \\d|Common UNIX Printing System", RegexOption.IGNORE_CASE), DeviceType.SERVER, productId = "cups"),
        WebFingerprint("Plex Media Server", Regex("Plex", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, "plex", "/identity", versionRegex = Regex("version=\"(\\d+\\.\\d+\\.\\d+)")),
        WebFingerprint("Jellyfin", Regex("Jellyfin", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, null, "/System/Info/Public", "Version"),
        WebFingerprint("Emby", Regex("Emby", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, null, "/emby/System/Info/Public", "Version"),
        WebFingerprint("Grafana", Regex("Grafana", RegexOption.IGNORE_CASE), DeviceType.SERVER, true, "grafana", "/api/health", "version"),
        WebFingerprint("Jenkins", Regex("Jenkins", RegexOption.IGNORE_CASE), DeviceType.SERVER, true, "jenkins"),
        WebFingerprint("Kibana", Regex("Kibana|kbn-name", RegexOption.IGNORE_CASE), DeviceType.SERVER, true, "kibana"),
        WebFingerprint("Elasticsearch", Regex("\"cluster_name\"|You Know, for Search", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, "elasticsearch"),
        WebFingerprint("Apache CouchDB", Regex("\"couchdb\"\\s*:\\s*\"Welcome\"", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, "couchdb"),
        WebFingerprint("Docker Engine API", Regex("\"ApiVersion\"|Docker/\\d"), DeviceType.SERVER, true, "docker"),
        WebFingerprint("Portainer", Regex("Portainer", RegexOption.IGNORE_CASE), DeviceType.SERVER, true, null, "/api/status", "Version"),
        WebFingerprint("Nextcloud", Regex("Nextcloud", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, null, "/status.php", "versionstring"),
        WebFingerprint("Gitea", Regex("Gitea", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, null, "/api/v1/version", "version"),
        WebFingerprint("Webmin", Regex("Webmin|MiniServ", RegexOption.IGNORE_CASE), DeviceType.SERVER, true, "webmin"),
        WebFingerprint("Cockpit", Regex("Cockpit", RegexOption.IGNORE_CASE), DeviceType.SERVER, true),
        WebFingerprint("phpMyAdmin", Regex("phpMyAdmin", RegexOption.IGNORE_CASE), DeviceType.SERVER, true),
        WebFingerprint("Apache Tomcat", Regex("Apache Tomcat", RegexOption.IGNORE_CASE), DeviceType.SERVER, false, "tomcat", versionRegex = Regex("Apache Tomcat/(\\d+\\.\\d+\\.\\d+)")),
        WebFingerprint("Kodi", Regex("Kodi", RegexOption.IGNORE_CASE), DeviceType.MEDIA_PLAYER, false),
        WebFingerprint("Sonos", Regex("Sonos", RegexOption.IGNORE_CASE), DeviceType.SPEAKER, false),
        WebFingerprint("Transmission", Regex("Transmission", RegexOption.IGNORE_CASE), DeviceType.SERVER, false),
        WebFingerprint("qBittorrent", Regex("qBittorrent", RegexOption.IGNORE_CASE), DeviceType.SERVER, false),
        WebFingerprint("Syncthing", Regex("Syncthing", RegexOption.IGNORE_CASE), DeviceType.SERVER, true),
        WebFingerprint("Intel AMT", Regex("Intel\\(R\\) Active Management Technology|Intel\\(R\\) AMT", RegexOption.IGNORE_CASE), DeviceType.COMPUTER, true),
        WebFingerprint("IIS Default", Regex("IIS Windows Server|iisstart", RegexOption.IGNORE_CASE), DeviceType.SERVER, false),
        WebFingerprint("Ollama", Regex("Ollama is running", RegexOption.IGNORE_CASE), DeviceType.SERVER, false),
        WebFingerprint("Netdata", Regex("netdata", RegexOption.IGNORE_CASE), DeviceType.SERVER, true),
    )

    private val SECURITY_HEADERS_HTTPS = listOf("Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy")
    private val SECURITY_HEADERS_HTTP = listOf("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy")

    data class Fetch(val resp: HttpResponse?, val error: String?)

    suspend fun get(ctx: ProbeContext, ip: String, port: Int, tls: Boolean, path: String = "/", maxBytes: Int = 196608): Fetch = try {
        val host = if (IpUtils.isValidIpv6(ip)) "[$ip]:$port" else "$ip:$port"
        val r = ctx.tcp(ip, port, readTimeoutMs = ctx.timing.readTimeoutMs + 1500) { s ->
            val sock = if (tls) ctx.startTls(s, null, port) else s
            RawHttp.request(sock, host, path, maxBytes = maxBytes, timeoutMs = ctx.timing.readTimeoutMs + 1500)
        }
        Fetch(r, null)
    } catch (e: Exception) {
        Fetch(null, e.message)
    }

    fun analyze(resp: HttpResponse, tls: Boolean): Triple<HttpInfo, List<ProductId>, WebFingerprint?> {
        val body = resp.bodyText().take(200_000)
        val title = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).find(body)?.groupValues?.get(1)
            ?.replace(Regex("\\s+"), " ")?.let { Text.sanitize(it, 120) }
        val server = resp.header("Server")?.let { Text.sanitize(it, 160) }
        val powered = resp.header("X-Powered-By")?.let { Text.sanitize(it, 120) }
        val auth = resp.header("WWW-Authenticate")
        val authScheme = auth?.substringBefore(' ')?.trim()
        val realm = auth?.let { Regex("realm=\"([^\"]*)\"", RegexOption.IGNORE_CASE).find(it)?.groupValues?.get(1) }?.let { Text.sanitize(it, 120) }
        val location = resp.header("Location")?.let { Text.sanitize(it, 200) }
        val wanted = if (tls) SECURITY_HEADERS_HTTPS else SECURITY_HEADERS_HTTP
        val missing = wanted.filter { h ->
            resp.header(h) == null && !(h == "X-Frame-Options" && resp.header("Content-Security-Policy")?.contains("frame-ancestors", true) == true)
        }
        val insecureCookies = resp.headers("Set-Cookie").mapNotNull { c ->
            val name = c.substringBefore('=').trim().take(40)
            val issues = buildList {
                if (tls && !c.contains("Secure", true)) add("Secure")
                if (!c.contains("HttpOnly", true)) add("HttpOnly")
                if (!c.contains("SameSite", true)) add("SameSite")
            }
            if (issues.isEmpty()) null else "$name (fehlt: ${issues.joinToString()})"
        }.take(10)
        val lower = body.lowercase()
        val looksLogin = lower.contains("type=\"password\"") || lower.contains("type='password'") || lower.contains("type=password") ||
            authScheme != null || Regex("log ?in|anmelden|sign in|password|passwort", RegexOption.IGNORE_CASE).containsMatchIn(title ?: "")
        val generator = Regex("<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.let { Text.sanitize(it, 80) }
        val haystack = listOfNotNull(title, server, realm, powered, generator, resp.header("X-Jenkins")?.let { "Jenkins" }, resp.header("kbn-name")?.let { "Kibana" }).joinToString(" | ") + " | " + body.take(20000)
        val fp = FINGERPRINTS.firstOrNull { it.pattern.containsMatchIn(haystack) }
        val products = ArrayList<ProductId>()
        server?.let { products += BannerAnalyzer.httpServer(it) }
        powered?.let { products += BannerAnalyzer.poweredBy(it) }
        resp.header("X-Jenkins")?.let { v -> Regex("^(\\d+\\.\\d+(?:\\.\\d+)?)").find(v.trim())?.let { products += ProductId("Jenkins", it.groupValues[1], "jenkins") } }
        resp.header("kbn-version")?.let { v -> products += ProductId("Kibana", v.trim().take(20), "kibana") }
        fp?.versionRegex?.let { rx -> rx.find(haystack)?.let { products += ProductId(fp.name, it.groupValues[1], fp.productId) } }
        // Elasticsearch / CouchDB root JSON
        if (body.trimStart().startsWith("{")) {
            runCatching {
                val obj = json.parseToJsonElement(body).jsonObject
                (obj["version"] as? JsonObject)?.get("number")?.jsonPrimitive?.content?.let { products += ProductId("Elasticsearch", it, "elasticsearch") }
                if (obj["couchdb"] != null) obj["version"]?.jsonPrimitive?.content?.let { products += ProductId("Apache CouchDB", it, "couchdb") }
            }
        }
        val info = HttpInfo(
            statusCode = resp.statusCode,
            statusLine = Text.sanitize(resp.statusLine, 120),
            server = server,
            poweredBy = powered,
            title = title,
            headers = resp.headers.take(40).associate { (k, v) -> k.take(60) to (Text.sanitize(v, 200) ?: "") },
            missingSecurityHeaders = if (resp.statusCode in 200..299 || resp.statusCode == 401) missing else emptyList(),
            insecureCookies = insecureCookies,
            authScheme = authScheme,
            authRealm = realm,
            redirectLocation = location,
            redirectsToHttps = location?.startsWith("https://", true),
            looksLikeLogin = looksLogin,
            looksLikeAdmin = (fp?.admin == true) || looksLogin,
            directoryListing = title?.startsWith("Index of /", true) == true || lower.contains("<h1>index of /"),
            generator = generator,
            application = fp?.name,
        )
        return Triple(info, products.distinctBy { it.productId to it.version }, fp)
    }

    /** GET / plus optional version endpoint and safe exposure checks. */
    suspend fun probe(ctx: ProbeContext, ip: String, port: Int, tls: Boolean, deep: Boolean): HttpProbeResult? {
        val first = get(ctx, ip, port, tls)
        val resp = first.resp ?: return null
        var (info, products, fp) = analyze(resp, tls)
        var appVersion: ProductId? = products.firstOrNull { it.productId != null && fp?.productId == it.productId }
        if (fp?.versionPath != null && appVersion == null) {
            val v = get(ctx, ip, port, tls, fp.versionPath, 65536).resp
            if (v != null && v.statusCode == 200) {
                val text = v.bodyText()
                val ver = when {
                    fp.versionJsonKey != null -> runCatching { json.parseToJsonElement(text).jsonObject[fp.versionJsonKey]?.jsonPrimitive?.content }.getOrNull()
                    fp.versionRegex != null -> fp.versionRegex.find(text)?.groupValues?.get(1)
                    else -> null
                }
                if (ver != null) {
                    appVersion = ProductId(fp.name, Text.sanitize(ver, 40), fp.productId)
                    products = products + appVersion
                }
            }
        }
        if (deep) {
            val paths = HashMap<String, String>()
            // Exposed VCS metadata (read only the first bytes; content is not stored)
            get(ctx, ip, port, tls, "/.git/HEAD", 2048).resp?.let { r ->
                if (r.statusCode == 200 && r.bodyText().startsWith("ref: ")) paths["/.git/HEAD"] = "Git-Repository-Metadaten öffentlich abrufbar"
            }
            get(ctx, ip, port, tls, "/.env", 4096).resp?.let { r ->
                val t = r.bodyText()
                if (r.statusCode == 200 && Regex("(?m)^[A-Z][A-Z0-9_]{2,}=").containsMatchIn(t) && !t.contains("<html", true)) paths["/.env"] = "Umgebungsdatei (.env) mit Konfigurationswerten abrufbar"
            }
            get(ctx, ip, port, tls, "/server-status", 8192).resp?.let { r ->
                if (r.statusCode == 200 && r.bodyText().contains("Apache Server Status", true)) paths["/server-status"] = "Apache mod_status öffentlich"
            }
            if (fp?.name == "Docker Engine API" || port == 2375) {
                get(ctx, ip, port, tls, "/version", 8192).resp?.let { r ->
                    if (r.statusCode == 200 && r.bodyText().contains("ApiVersion")) {
                        paths["/version"] = "Docker Engine API ohne Authentifizierung erreichbar"
                        runCatching { json.parseToJsonElement(r.bodyText()).jsonObject["Version"]?.jsonPrimitive?.content }.getOrNull()?.let {
                            products = products + ProductId("Docker Engine", it, "docker")
                        }
                    }
                }
            }
            if (fp?.name == "Apache CouchDB") {
                get(ctx, ip, port, tls, "/_all_dbs", 8192).resp?.let { r ->
                    if (r.statusCode == 200 && r.bodyText().trimStart().startsWith("[")) paths["/_all_dbs"] = "CouchDB-Datenbankliste ohne Authentifizierung abrufbar"
                }
            }
            if (paths.isNotEmpty()) info = info.copy(pathFindings = paths)
        }
        return HttpProbeResult(info, products, fp?.type, appVersion)
    }
}
