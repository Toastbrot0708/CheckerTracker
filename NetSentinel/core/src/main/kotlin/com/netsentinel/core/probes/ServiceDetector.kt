package com.netsentinel.core.probes

import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.asciiString
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.net.readBanner
import com.netsentinel.core.net.writeBytes

/** Options controlling which service probes are executed. */
data class DetectionOptions(
    val bannerGrab: Boolean = true,
    val tls: Boolean = true,
    val tlsDeep: Boolean = false,
    val http: Boolean = true,
    val httpDeepPaths: Boolean = false,
    val smb: Boolean = true,
    val rdp: Boolean = true,
    val ssh: Boolean = true,
    val databases: Boolean = true,
)

/** Port-specific service identification with safe probes. Returns an enriched [ServiceInfo]. */
class ServiceDetector(private val ctx: ProbeContext, private val opt: DetectionOptions) {

    private val t get() = ctx.timing.readTimeoutMs

    suspend fun detect(ip: String, port: Int): ServiceInfo {
        val base = ServiceInfo(port, Proto.TCP, PortState.OPEN, name = PortLists.SERVICE_NAMES[port], detection = "Port-Zuordnung", confidence = 30)
        if (!opt.bannerGrab || port in PortLists.CONNECT_ONLY) {
            return base.copy(detection = if (port in PortLists.CONNECT_ONLY) "nur Verbindungsaufbau (Schutz empfindlicher Geräte)" else base.detection)
        }
        return try {
            detectInternal(ip, port, base)
        } catch (e: Exception) {
            base.copy(facts = mapOf("probe.error" to (e.message ?: e.javaClass.simpleName).take(120)))
        }
    }

    private suspend fun detectInternal(ip: String, port: Int, base: ServiceInfo): ServiceInfo {
        when (port) {
            22, 2222 -> if (opt.ssh) SshProbe.probe(ctx, ip, port)?.let { return fromSsh(base, it) }
            21 -> ctx.tcp(ip, port) { MiscProbes.ftp(it, t) }?.let { return apply(base, it) }
            23, 2323 -> ctx.tcp(ip, port) { MiscProbes.telnet(it, t + 1000) }?.let { return apply(base, it) }
            25, 587 -> ctx.tcp(ip, port) { MiscProbes.smtp(it, t) }?.let { return apply(base, it) }
            110 -> ctx.tcp(ip, port) { MiscProbes.pop3(it, t) }?.let { return apply(base, it) }
            143 -> ctx.tcp(ip, port) { MiscProbes.imap(it, t) }?.let { return apply(base, it) }
            139, 445 -> if (opt.smb) SmbProbe.probe(ctx, ip, port)?.let { smb ->
                return base.copy(name = "smb", product = smb.osVersion?.let { if (it.startsWith("Samba")) "Samba" else "Microsoft SMB" } ?: "SMB",
                    version = smb.highestDialect, detection = "SMB-Negotiate", confidence = 95, smb = smb)
            }
            3389 -> if (opt.rdp) RdpProbe.probe(ctx, ip, port)?.let { return base.copy(name = "rdp", product = "Remote Desktop (RDP)", detection = "RDP-Negotiation", confidence = 95, rdp = it) }
            3306 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.mysql(it, t) }?.let { return apply(base, it) }
            1433 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.mssql(it, t) }?.let { return apply(base, it) }
            5432 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.postgres(it, t) }?.let { return apply(base, it) }
            6379 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.redis(it, t) }?.let { return apply(base, it) }
            11211 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.memcached(it, t) }?.let { return apply(base, it) }
            27017, 27018 -> if (opt.databases) ctx.tcp(ip, port) { MiscProbes.mongo(it, t) }?.let { return apply(base, it) }
            5555 -> ctx.tcp(ip, port) { MiscProbes.adb(it, t) }?.let { return apply(base, it) }
            554, 8554 -> ctx.tcp(ip, port) { MiscProbes.rtsp(it, ip, port, t) }?.let { return apply(base, it) }
            61616 -> ctx.tcp(ip, port) { MiscProbes.activemq(it, t) }?.let { return apply(base, it) }
            1883 -> return base.copy(name = "mqtt", product = "MQTT-Broker", detection = "Port (keine Anmeldung versucht)", confidence = 60, facts = mapOf("mqtt.plain" to "yes"))
        }
        if (port in 5900..5910) ctx.tcp(ip, port) { MiscProbes.vnc(it, t) }?.let { return apply(base, it) }

        // Generic path: TLS ports first, then banner, then HTTP.
        val likelyTls = port in PortLists.TLS_PORTS
        if (likelyTls && opt.tls) tlsService(ip, port, base)?.let { return it }
        val banner = runCatching { ctx.tcp(ip, port) { s -> s.readBanner(2048, minOf(t, 2500)) } }.getOrDefault(ByteArray(0))
        if (banner.isNotEmpty()) {
            if (banner[0] == 0x16.toByte() || banner[0] == 0x15.toByte()) {
                // Server speaks TLS first? Unusual – treat as TLS service
                if (opt.tls) tlsService(ip, port, base)?.let { return it }
            }
            MiscProbes.identifyBanner(banner.asciiString())?.let { o ->
                // Re-run the specific probe for richer information where available
                return when (o.service) {
                    "ssh" -> SshProbe.probe(ctx, ip, port)?.let { fromSsh(base, it) } ?: apply(base, o)
                    "ftp" -> ctx.tcp(ip, port) { MiscProbes.ftp(it, t) }?.let { apply(base, it) } ?: apply(base, o)
                    "smtp" -> ctx.tcp(ip, port) { MiscProbes.smtp(it, t) }?.let { apply(base, it) } ?: apply(base, o)
                    "vnc" -> ctx.tcp(ip, port) { MiscProbes.vnc(it, t) }?.let { apply(base, it) } ?: apply(base, o)
                    "telnet" -> ctx.tcp(ip, port) { MiscProbes.telnet(it, t + 1000) }?.let { apply(base, it) } ?: apply(base, o)
                    else -> apply(base, o)
                }
            }
            return base.copy(banner = com.netsentinel.core.util.Text.printable(banner, 200), detection = "Banner", confidence = 40)
        }
        if (opt.http) {
            httpService(ip, port, base, tls = false)?.let { return it }
        }
        if (opt.tls && !likelyTls) tlsService(ip, port, base)?.let { return it }
        // Silent services that close on HTTP (e.g. Redis protects itself against cross-protocol requests)
        if (opt.databases && runCatching { ctx.tcp(ip, port) { MiscProbes.respPing(it, minOf(t, 2000)) } }.getOrDefault(false)) {
            ctx.tcp(ip, port) { MiscProbes.redis(it, t) }?.let { return apply(base, it) }
        }
        return base
    }

    private suspend fun tlsService(ip: String, port: Int, base: ServiceInfo): ServiceInfo? {
        val tls = TlsScanner.analyze(ctx, ip, port, deep = opt.tlsDeep) ?: return null
        if (tls.supportedProtocols.isEmpty()) return null
        val httpRes = if (opt.http) runCatching { HttpProbe.probe(ctx, ip, port, tls = true, deep = opt.httpDeepPaths) }.getOrNull() else null
        val products = httpRes?.products.orEmpty()
        val main = products.firstOrNull { it.productId != null && it.productId != "openssl" } ?: products.firstOrNull()
        return base.copy(
            name = if (httpRes != null) "https" else (base.name ?: "ssl/tls"),
            product = main?.product ?: httpRes?.info?.application,
            version = main?.version,
            productId = main?.productId,
            distroHint = main?.distro,
            tunnel = "ssl",
            detection = if (httpRes != null) "TLS-Handshake + HTTP" else "TLS-Handshake",
            confidence = if (httpRes != null) 90 else 75,
            tls = tls,
            http = httpRes?.info,
            banner = httpRes?.info?.server,
            facts = productFacts(products) + (httpRes?.deviceType?.let { mapOf("device.type" to it.name) } ?: emptyMap()),
        )
    }

    private suspend fun httpService(ip: String, port: Int, base: ServiceInfo, tls: Boolean): ServiceInfo? {
        val res = HttpProbe.probe(ctx, ip, port, tls, deep = opt.httpDeepPaths) ?: return null
        val products = res.products
        val main = products.firstOrNull { it.productId != null && it.productId != "openssl" && it.productId != "php" } ?: products.firstOrNull()
        return base.copy(
            name = "http",
            product = main?.product ?: res.info.application,
            version = main?.version,
            productId = main?.productId,
            distroHint = main?.distro,
            detection = "HTTP-Anfrage",
            confidence = 85,
            http = res.info,
            banner = res.info.server,
            facts = productFacts(products) + (res.deviceType?.let { mapOf("device.type" to it.name) } ?: emptyMap()),
        )
    }

    /** Additional products on the same service (e.g. OpenSSL/PHP next to Apache) for CVE matching. */
    private fun productFacts(products: List<ProductId>): Map<String, String> =
        products.filter { it.productId != null && it.version != null }.mapIndexed { i, p ->
            "product.$i" to listOf(p.productId, p.version, p.product, p.distro ?: "").joinToString("|")
        }.toMap()

    private fun fromSsh(base: ServiceInfo, r: SshProbe.Result): ServiceInfo {
        val p = BannerAnalyzer.ssh(r.info.banner)
        return base.copy(
            name = "ssh", product = p?.product, version = p?.version, productId = p?.productId, extraInfo = p?.extra,
            distroHint = p?.distro, banner = r.info.banner, detection = "SSH-Banner + KEXINIT", confidence = 95, ssh = r.info,
            facts = buildMap {
                r.terrapinVulnerable?.let { put("ssh.terrapin", it.toString()) }
                if (r.sshV1) put("ssh.v1", "true")
                p?.osHint?.let { put("os.hint", it) }
                p?.deviceHint?.let { put("device.hint", it) }
            },
        )
    }

    private fun apply(base: ServiceInfo, o: ProbeOutcome): ServiceInfo {
        val p = o.product
        val facts = o.facts.toMutableMap()
        p?.osHint?.let { facts["os.hint"] = it }
        p?.deviceHint?.let { facts["device.hint"] = it }
        p?.extra?.let { facts["product.extra"] = it }
        return base.copy(
            name = o.service, product = p?.product, version = p?.version, productId = p?.productId, extraInfo = p?.extra,
            distroHint = p?.distro, banner = o.banner, detection = "Protokoll-Probe", confidence = o.confidence, tunnel = o.tunnel,
            facts = facts,
        )
    }

    // ------------------------------------------------------------------------------------------- UDP services
    suspend fun udpServices(ip: String, enabled: Set<Int>): List<ServiceInfo> {
        val out = ArrayList<ServiceInfo>()
        suspend fun add(o: UdpProbes.UdpOutcome) {
            if (!o.open) return
            val pr = o.outcome
            out += ServiceInfo(
                port = o.port, protocol = Proto.UDP, state = PortState.OPEN, name = pr?.service ?: PortLists.SERVICE_NAMES[o.port],
                product = pr?.product?.product, version = pr?.product?.version, productId = pr?.product?.productId,
                banner = pr?.banner, detection = "UDP-Protokoll-Probe", confidence = 90, facts = pr?.facts.orEmpty(),
            )
        }
        if (53 in enabled) add(UdpProbes.dns(ctx, ip))
        if (123 in enabled) add(UdpProbes.ntp(ctx, ip))
        if (161 in enabled) add(UdpProbes.snmp(ctx, ip))
        if (5060 in enabled) add(UdpProbes.sip(ctx, ip))
        if (69 in enabled) add(UdpProbes.tftp(ctx, ip))
        if (5683 in enabled) add(UdpProbes.coap(ctx, ip))
        if (11211 in enabled) add(UdpProbes.memcachedUdp(ctx, ip))
        return out
    }
}
