package com.netsentinel.core.probes

import com.netsentinel.core.cve.Eol
import com.netsentinel.core.util.Versions

/** Product identification extracted from a banner/header. */
data class ProductId(
    val product: String,
    val version: String?,
    val productId: String?,
    val extra: String? = null,
    val distro: String? = null,
    val deviceHint: String? = null,
    val osHint: String? = null,
)

/**
 * Regex based product/version extraction for common network services. Patterns are deliberately strict
 * to avoid wrong CVE assignments: when the version is not clearly present, version stays null.
 */
object BannerAnalyzer {

    private val SSH = Regex("^SSH-(\\d+\\.\\d+)-(\\S+)(?:\\s+(.*))?$")

    fun ssh(banner: String): ProductId? {
        val m = SSH.find(banner.trim()) ?: return null
        val sw = m.groupValues[2]
        val comment = m.groupValues.getOrNull(3)?.takeIf { it.isNotBlank() }
        return when {
            sw.startsWith("OpenSSH_for_Windows_", true) -> ProductId("OpenSSH for Windows", sw.substringAfter("OpenSSH_for_Windows_"), "openssh", comment, null, null, "Windows")
            sw.startsWith("OpenSSH_", true) -> {
                val v = sw.substringAfter('_')
                val distro = comment?.let { Eol.distroFromBanner(it, v) }
                ProductId("OpenSSH", v, "openssh", comment, distro, null, distro?.let { "Linux ($it)" })
            }
            sw.startsWith("dropbear", true) -> ProductId("Dropbear SSH", sw.substringAfter('_', "").ifEmpty { null }, "dropbear", comment, null, "embedded", "Linux (Embedded)")
            sw.startsWith("ROSSSH", true) -> ProductId("MikroTik RouterOS SSH", null, null, comment, null, "router", "MikroTik RouterOS")
            sw.startsWith("Cisco", true) -> ProductId("Cisco SSH", sw.substringAfter('-', "").ifEmpty { null }, null, comment, null, "network", "Cisco IOS")
            sw.startsWith("libssh", true) -> ProductId("libssh", sw.substringAfter('_', "").substringAfter('-').ifEmpty { null }, null, comment)
            sw.startsWith("HUAWEI", true) -> ProductId("Huawei SSH", null, null, comment, null, "network", "Huawei VRP")
            sw.startsWith("Comware", true) -> ProductId("H3C Comware SSH", sw.substringAfter('-', "").ifEmpty { null }, null, comment, null, "network", "H3C Comware")
            sw.contains("RomSShell", true) -> ProductId("Allegro RomSShell", sw.substringAfter('_', "").ifEmpty { null }, null, comment, null, "embedded")
            sw.startsWith("FortiSSH", true) -> ProductId("FortiSSH", null, null, comment, null, "firewall", "FortiOS")
            sw.startsWith("SSHD-UNKNOWN", true) || sw.startsWith("SSHD-CORE", true) -> ProductId("Apache MINA SSHD", sw.substringAfter("SSHD-CORE-", "").ifEmpty { null }, null)
            sw.startsWith("WeOnlyDo", true) -> ProductId("WeOnlyDo wodSSHServer", null, null, comment, null, null, "Windows")
            sw.startsWith("Bitvise", true) -> ProductId("Bitvise SSH Server", null, null, comment, null, null, "Windows")
            else -> ProductId(sw.substringBefore('_'), sw.substringAfter('_', "").ifEmpty { null }, null, comment)
        }
    }

    fun ftp(banner: String): ProductId? {
        val b = banner.replace("\r", "")
        Regex("vsFTPd (\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(b)?.let { return ProductId("vsftpd", it.groupValues[1], "vsftpd") }
        Regex("ProFTPD (\\d+\\.\\d+\\.\\d+[a-z]?(?:rc\\d+)?)", RegexOption.IGNORE_CASE).find(b)?.let {
            return ProductId("ProFTPD", it.groupValues[1], "proftpd", distro = Eol.distroFromBanner(b))
        }
        if (b.contains("ProFTPD", true)) return ProductId("ProFTPD", null, "proftpd")
        if (b.contains("Pure-FTPd", true)) return ProductId("Pure-FTPd", null, "pureftpd")
        Regex("FileZilla Server(?: version)? ([0-9.]+(?: beta)?)", RegexOption.IGNORE_CASE).find(b)?.let { return ProductId("FileZilla Server", it.groupValues[1].replace(" beta", ""), "filezilla_server", osHint = "Windows") }
        if (b.contains("Microsoft FTP Service", true)) return ProductId("Microsoft IIS FTP", null, null, osHint = "Windows")
        Regex("MikroTik FTP server \\(MikroTik ([0-9.]+)\\)", RegexOption.IGNORE_CASE).find(b)?.let { return ProductId("MikroTik RouterOS FTP", it.groupValues[1], "routeros", deviceHint = "router", osHint = "MikroTik RouterOS") }
        Regex("FRITZ!Box ?([A-Za-z0-9 ]+)? FTP", RegexOption.IGNORE_CASE).find(b)?.let { return ProductId("AVM FRITZ!Box FTP", null, null, deviceHint = "router", osHint = "FRITZ!OS") }
        if (b.contains("DiskStation", true)) return ProductId("Synology DSM FTP", null, null, deviceHint = "nas", osHint = "Synology DSM")
        if (b.contains("NASFTPD", true) || b.contains("QNAP", true)) return ProductId("QNAP FTP", null, null, deviceHint = "nas", osHint = "QNAP QTS")
        Regex("Serv-U FTP Server v([0-9.]+)", RegexOption.IGNORE_CASE).find(b)?.let { return ProductId("Serv-U", it.groupValues[1], null, osHint = "Windows") }
        if (b.contains("bftpd", true)) return ProductId("bftpd", Regex("bftpd ([0-9.]+)").find(b)?.groupValues?.get(1), null, deviceHint = "embedded")
        return null
    }

    fun smtp(banner: String): ProductId? {
        Regex("Exim (\\d+\\.\\d+(?:\\.\\d+)?)", RegexOption.IGNORE_CASE).find(banner)?.let { return ProductId("Exim", it.groupValues[1], "exim", distro = Eol.distroFromBanner(banner)) }
        if (banner.contains("Postfix", true)) return ProductId("Postfix", null, "postfix", distro = Eol.distroFromBanner(banner))
        Regex("Sendmail ([0-9.]+)", RegexOption.IGNORE_CASE).find(banner)?.let { return ProductId("Sendmail", it.groupValues[1], null) }
        if (banner.contains("Microsoft ESMTP", true)) return ProductId("Microsoft Exchange/IIS SMTP", null, null, osHint = "Windows")
        if (banner.contains("hMailServer", true)) return ProductId("hMailServer", null, null, osHint = "Windows")
        return null
    }

    fun mailbox(banner: String): ProductId? {
        if (banner.contains("Dovecot", true)) return ProductId("Dovecot", null, "dovecot", distro = Eol.distroFromBanner(banner))
        if (banner.contains("Cyrus", true)) return ProductId("Cyrus IMAP", Regex("v(\\d+\\.\\d+\\.\\d+)").find(banner)?.groupValues?.get(1), null)
        if (banner.contains("Courier", true)) return ProductId("Courier", null, null)
        if (banner.contains("Microsoft Exchange", true)) return ProductId("Microsoft Exchange", null, null, osHint = "Windows")
        return null
    }

    /** Parses an HTTP Server header (may contain several products, e.g. "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"). */
    fun httpServer(server: String): List<ProductId> {
        val out = ArrayList<ProductId>()
        val distro = Eol.distroFromBanner(server)
        Regex("Apache/(\\d+\\.\\d+(?:\\.\\d+)?)").find(server)?.let {
            out += ProductId("Apache httpd", it.groupValues[1], "apache_httpd", distro = distro, osHint = distro?.let { d -> "Linux ($d)" })
        } ?: run { if (Regex("^Apache(\\s|$)").containsMatchIn(server)) out += ProductId("Apache httpd", null, "apache_httpd") }
        Regex("nginx/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("nginx", it.groupValues[1], "nginx", distro = distro) }
            ?: run { if (server.startsWith("nginx", true)) out += ProductId("nginx", null, "nginx") }
        Regex("openresty/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("OpenResty", it.groupValues[1], null) }
        Regex("lighttpd/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("lighttpd", it.groupValues[1], "lighttpd") }
        Regex("Microsoft-IIS/(\\d+\\.\\d+)").find(server)?.let { out += ProductId("Microsoft IIS", it.groupValues[1], "iis", osHint = iisToWindows(it.groupValues[1])) }
        Regex("OpenSSL/(\\d+\\.\\d+\\.\\d+[a-z]{0,2})").find(server)?.let { out += ProductId("OpenSSL", it.groupValues[1], "openssl", distro = distro) }
        Regex("PHP/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("PHP", it.groupValues[1], "php", distro = distro) }
        Regex("Boa/(\\d+\\.\\d+\\.\\d+\\w*)").find(server)?.let { out += ProductId("Boa", it.groupValues[1], "boa", deviceHint = "embedded") }
        Regex("GoAhead-(?:Webs|http)(?:/(\\d+\\.\\d+\\.\\d+))?").find(server)?.let { out += ProductId("GoAhead", it.groupValues[1].ifEmpty { null }, "goahead", deviceHint = "embedded") }
        Regex("mini_httpd/(\\d+\\.\\d+)").find(server)?.let { out += ProductId("mini_httpd", it.groupValues[1], "mini_httpd", deviceHint = "embedded") }
        Regex("thttpd/(\\d+\\.\\d+[a-z]?)").find(server)?.let { out += ProductId("thttpd", it.groupValues[1], "thttpd", deviceHint = "embedded") }
        Regex("RomPager/(\\d+\\.\\d+)").find(server)?.let { out += ProductId("Allegro RomPager", it.groupValues[1], "rompager", deviceHint = "router") }
        Regex("Jetty\\((\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("Jetty", it.groupValues[1], "jetty") }
        Regex("MiniServ/(\\d+\\.\\d+)").find(server)?.let { out += ProductId("Webmin (MiniServ)", it.groupValues[1], "webmin") }
        Regex("CUPS/(\\d+\\.\\d+(?:\\.\\d+)?)").find(server)?.let { out += ProductId("CUPS", it.groupValues[1], "cups", deviceHint = "printserver") }
        Regex("squid/(\\d+\\.\\d+(?:\\.\\d+)?)").find(server)?.let { out += ProductId("Squid", it.groupValues[1], "squid") }
        Regex("MiniUPnPd/(\\d+\\.\\d+(?:\\.\\d+)?)", RegexOption.IGNORE_CASE).find(server)?.let { out += ProductId("MiniUPnPd", it.groupValues[1], "miniupnpd", deviceHint = "router") }
        Regex("(?:Portable SDK for UPnP devices|libupnp)/(\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(server)?.let { out += ProductId("libupnp", it.groupValues[1], "libupnp", deviceHint = "embedded") }
        Regex("AVM FRITZ!Box[^0-9]*([0-9]{3,4})?[^0-9]*(\\d{2,3})\\.(\\d{2})\\.(\\d{2})", RegexOption.IGNORE_CASE).find(server)?.let { m ->
            // "AVM FRITZ!Box 7590 154.07.57" → FRITZ!OS 7.57
            out += ProductId("AVM FRITZ!OS", "${m.groupValues[3].trimStart('0').ifEmpty { "0" }}.${m.groupValues[4]}", "fritzos", deviceHint = "router", osHint = "FRITZ!OS")
        }
        if (server.contains("Apache-Coyote", true)) out += ProductId("Apache Tomcat (Coyote)", null, "tomcat")
        if (server.contains("Microsoft-HTTPAPI", true)) out += ProductId("Microsoft HTTP.sys", null, null, osHint = "Windows")
        if (server.contains("uc-httpd", true)) out += ProductId("uc-httpd (Xiongmai)", null, null, deviceHint = "camera")
        if (server.contains("Hikvision-Webs", true) || server.contains("DNVRS-Webs", true) || server.contains("DVRDVS-Webs", true)) out += ProductId("Hikvision Web Server", null, null, deviceHint = "camera")
        if (server.contains("AirTunes", true)) out += ProductId("Apple AirTunes", Regex("AirTunes/([0-9.]+)").find(server)?.groupValues?.get(1), null, deviceHint = "apple")
        if (server.contains("Kestrel", true)) out += ProductId("ASP.NET Kestrel", null, null)
        Regex("Werkzeug/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("Werkzeug (Python)", it.groupValues[1], null) }
        Regex("Caddy").find(server)?.let { out += ProductId("Caddy", null, null) }
        if (server.contains("lwIP", true)) out += ProductId("lwIP", null, null, deviceHint = "embedded")
        Regex("Embedthis-(?:http|Appweb)/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("Embedthis Appweb", it.groupValues[1], null, deviceHint = "embedded") }
        Regex("Plex Media Server/(\\d+\\.\\d+\\.\\d+)").find(server)?.let { out += ProductId("Plex Media Server", it.groupValues[1], "plex") }
        return out
    }

    fun poweredBy(header: String): List<ProductId> {
        val out = ArrayList<ProductId>()
        Regex("PHP/(\\d+\\.\\d+\\.\\d+)").find(header)?.let { out += ProductId("PHP", it.groupValues[1], "php", distro = Eol.distroFromBanner(header)) }
        if (header.contains("ASP.NET", true)) out += ProductId("ASP.NET", null, null, osHint = "Windows")
        if (header.contains("Express", true)) out += ProductId("Express (Node.js)", null, null)
        return out
    }

    /** DNS version.bind answers, e.g. "dnsmasq-2.85", "9.16.1-Ubuntu", "unbound 1.13.1". */
    fun dnsVersion(txt: String): ProductId? {
        Regex("dnsmasq-(\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(txt)?.let { return ProductId("dnsmasq", it.groupValues[1], "dnsmasq", deviceHint = "router") }
        Regex("unbound (\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(txt)?.let { return ProductId("Unbound", it.groupValues[1], "unbound") }
        Regex("^(9\\.\\d+\\.\\d+)(?:-(\\S+))?").find(txt.trim())?.let {
            return ProductId("ISC BIND", it.groupValues[1], "bind", distro = Eol.distroFromBanner(txt))
        }
        if (txt.contains("PowerDNS", true)) return ProductId("PowerDNS", Regex("(\\d+\\.\\d+\\.\\d+)").find(txt)?.groupValues?.get(1), null)
        if (txt.contains("Microsoft", true)) return ProductId("Microsoft DNS", null, null, osHint = "Windows Server")
        return null
    }

    fun ntpVersion(readvar: String): ProductId? {
        Regex("ntpd (\\d+\\.\\d+\\.\\d+(?:p\\d+)?)").find(readvar)?.let { return ProductId("ntpd", it.groupValues[1], "ntpd") }
        return null
    }

    fun sipAgent(ua: String): ProductId? {
        Regex("Asterisk PBX (\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(ua)?.let { return ProductId("Asterisk", it.groupValues[1], "asterisk") }
        if (ua.contains("FRITZ!OS", true) || ua.contains("AVM", false)) return ProductId("AVM FRITZ!Box SIP", null, null, deviceHint = "router")
        if (ua.contains("FreeSWITCH", true)) return ProductId("FreeSWITCH", Regex("(\\d+\\.\\d+\\.\\d+)").find(ua)?.groupValues?.get(1), null)
        return ProductId(ua.take(60), null, null)
    }

    fun mysql(version: String): ProductId {
        val distro = Eol.distroFromBanner(version)
        return if (version.contains("MariaDB", true)) {
            val v = Regex("(\\d+\\.\\d+\\.\\d+)-MariaDB").find(version)?.groupValues?.get(1) ?: Versions.upstream(version.removePrefix("5.5.5-"))
            ProductId("MariaDB", v, "mariadb", version, distro)
        } else {
            ProductId("MySQL", Versions.upstream(version), "mysql", version, distro)
        }
    }

    fun iisToWindows(v: String): String? = when (v) {
        "5.0" -> "Windows 2000"
        "5.1" -> "Windows XP"
        "6.0" -> "Windows Server 2003"
        "7.0" -> "Windows Server 2008 / Vista"
        "7.5" -> "Windows Server 2008 R2 / 7"
        "8.0" -> "Windows Server 2012 / 8"
        "8.5" -> "Windows Server 2012 R2 / 8.1"
        "10.0" -> "Windows Server 2016+ / 10+"
        else -> null
    }

    /** Maps an nmap/NVD CPE ("cpe:/a:openbsd:openssh:8.9p1") to a catalogue product id. */
    fun productIdForCpe(cpe: String): String? {
        val p = cpe.removePrefix("cpe:/").removePrefix("cpe:2.3:").split(':')
        if (p.size < 3) return null
        val key = "${p[1]}:${p[2]}".lowercase()
        return CPE_MAP[key]
    }

    private val CPE_MAP = mapOf(
        "openbsd:openssh" to "openssh", "matt_johnston:dropbear_ssh_server" to "dropbear", "dropbear_ssh_project:dropbear_ssh" to "dropbear",
        "apache:http_server" to "apache_httpd", "igor_sysoev:nginx" to "nginx", "nginx:nginx" to "nginx", "f5:nginx" to "nginx",
        "lighttpd:lighttpd" to "lighttpd", "microsoft:internet_information_services" to "iis", "microsoft:iis" to "iis",
        "openssl:openssl" to "openssl", "thekelleys:dnsmasq" to "dnsmasq", "isc:bind" to "bind", "nlnetlabs:unbound" to "unbound",
        "samba:samba" to "samba", "beasts:vsftpd" to "vsftpd", "proftpd:proftpd" to "proftpd", "pureftpd:pure-ftpd" to "pureftpd",
        "filezilla-project:filezilla_server" to "filezilla_server", "oracle:mysql" to "mysql", "mysql:mysql" to "mysql",
        "mariadb:mariadb" to "mariadb", "redis:redis" to "redis", "redislabs:redis" to "redis", "memcached:memcached" to "memcached",
        "mongodb:mongodb" to "mongodb", "elastic:elasticsearch" to "elasticsearch", "elasticsearch:elasticsearch" to "elasticsearch",
        "elastic:kibana" to "kibana", "apache:couchdb" to "couchdb", "apache:activemq" to "activemq", "exim:exim" to "exim",
        "postfix:postfix" to "postfix", "dovecot:dovecot" to "dovecot", "ntp:ntp" to "ntpd", "miniupnp_project:miniupnpd" to "miniupnpd",
        "miniupnp:miniupnpd" to "miniupnpd", "libupnp_project:libupnp" to "libupnp", "embedthis:goahead" to "goahead",
        "allegrosoft:rompager" to "rompager", "acme:mini_httpd" to "mini_httpd", "acme:thttpd" to "thttpd", "boa:boa" to "boa",
        "apache:tomcat" to "tomcat", "eclipse:jetty" to "jetty", "mortbay:jetty" to "jetty", "php:php" to "php",
        "squid-cache:squid" to "squid", "jenkins:jenkins" to "jenkins", "grafana:grafana" to "grafana", "webmin:webmin" to "webmin",
        "mikrotik:routeros" to "routeros", "digium:asterisk" to "asterisk", "sangoma:asterisk" to "asterisk",
        "apple:cups" to "cups", "openprinting:cups" to "cups", "plex:media_server" to "plex", "docker:docker" to "docker",
        "mobyproject:moby" to "docker", "openvpn:openvpn" to "openvpn", "eclipse:mosquitto" to "mosquitto",
    )
}
