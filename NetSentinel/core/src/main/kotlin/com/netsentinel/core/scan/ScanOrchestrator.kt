package com.netsentinel.core.scan

import com.netsentinel.core.analysis.CveFindings
import com.netsentinel.core.analysis.DeviceClassifier
import com.netsentinel.core.analysis.RiskEngine
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DiscoveryMethod
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.NetworkInfo
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.Proto
import com.netsentinel.core.model.RemediationCheck
import com.netsentinel.core.model.RemediationOutcome
import com.netsentinel.core.model.RemediationResult
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ScanMode
import com.netsentinel.core.model.ScanPhase
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ScanScope
import com.netsentinel.core.model.ScanStats
import com.netsentinel.core.model.ScanStatus
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.ToolInfo
import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.ScopeGuard
import com.netsentinel.core.net.ScopeValidator
import com.netsentinel.core.net.discovery.DnsLookup
import com.netsentinel.core.net.discovery.MdnsDiscovery
import com.netsentinel.core.net.discovery.NetBios
import com.netsentinel.core.net.discovery.SsdpDiscovery
import com.netsentinel.core.net.discovery.WsDiscovery
import com.netsentinel.core.net.portscan.PortLists
import com.netsentinel.core.net.portscan.PortTarget
import com.netsentinel.core.net.portscan.TcpConnectScanner
import com.netsentinel.core.probes.BannerAnalyzer
import com.netsentinel.core.probes.ServiceDetector
import com.netsentinel.core.rules.NetworkRules
import com.netsentinel.core.rules.ServiceRules
import com.netsentinel.core.topology.TopologyBuilder
import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Runs a complete scan in phases and produces a [ScanResult]. Cancellation (user, timeout) always yields a
 * partial, clearly marked result instead of losing the data collected so far.
 */
class ScanOrchestrator(private val env: ScanEnvironment) {

    @Volatile private var work: Job? = null
    @Volatile private var cancelledByUser = false

    fun cancel() {
        cancelledByUser = true
        work?.cancel()
    }

    private inner class State(val config: ScanConfig, val started: Long, val onProgress: (ScanProgress) -> Unit) {
        val hosts = ConcurrentHashMap<String, DeviceBuilder>() // keyed by IPv4 (or IPv6 for v6-only)
        val findings = java.util.Collections.synchronizedList(ArrayList<Finding>())
        val log = java.util.Collections.synchronizedList(ArrayList<String>())
        val limitations = linkedSetOf<String>()
        var phase = ScanPhase.PREPARING
        var phaseProgress = 0.0
        var network = NetworkInfo()
        var guard: ScopeGuard? = null
        var ctx: ProbeContext? = null
        var self: SelfAuditInfo? = null
        var failure: String? = null
        var rootUsed = false
        var nmapUsed = false
        var internetValidated = false
        val openPorts = AtomicInteger()
        var lastEmit = 0L

        fun host(ip: String): DeviceBuilder = hosts.getOrPut(ip) { DeviceBuilder(if (IpUtils.isValidIpv4(ip)) ip else null).also { b -> if (!IpUtils.isValidIpv4(ip)) b.ipv6 += ip } }

        fun log(msg: String) {
            val line = "[${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.GERMANY).format(java.util.Date())}] $msg"
            log += line
            env.log(msg)
            emit(force = true)
        }

        fun emit(force: Boolean = false) {
            val now = System.currentTimeMillis()
            if (!force && now - lastEmit < 250) return
            lastEmit = now
            val weights = mapOf(
                ScanPhase.PREPARING to 0.0, ScanPhase.DISCOVERY to 0.02, ScanPhase.IDENTIFICATION to 0.30, ScanPhase.PORT_SCAN to 0.38,
                ScanPhase.SERVICE_DETECTION to 0.68, ScanPhase.SECURITY_CHECKS to 0.88, ScanPhase.CVE_MATCHING to 0.92, ScanPhase.ANALYSIS to 0.96,
                ScanPhase.PASSIVE_MONITORING to 0.0, ScanPhase.DONE to 1.0,
            )
            val order = weights.keys.toList()
            val start = weights[phase] ?: 0.0
            val next = order.drop(order.indexOf(phase) + 1).firstNotNullOfOrNull { p -> weights[p]?.takeIf { it > start } } ?: 1.0
            val pct = ((start + (next - start) * phaseProgress.coerceIn(0.0, 1.0)) * 100).toInt().coerceIn(0, 100)
            onProgress(ScanProgress(
                phase = phase, percent = if (phase == ScanPhase.DONE) 100 else pct, message = log.lastOrNull()?.substringAfter("] ") ?: phase.label,
                devicesFound = hosts.size, openPorts = openPorts.get(), findings = findings.size, elapsedMs = now - started,
                probesSent = ctx?.probes?.get() ?: 0, recentLog = synchronized(log) { log.takeLast(40) },
                recentDevices = hosts.values.take(200).mapNotNull { it.ipv4 ?: it.ipv6.firstOrNull() },
            ))
        }

        fun phase(p: ScanPhase, msg: String) { phase = p; phaseProgress = 0.0; log(msg) }
    }

    suspend fun run(config: ScanConfig, baseline: ScanResult? = null, onProgress: (ScanProgress) -> Unit = {}): ScanResult = coroutineScope {
        require(config.authorizationConfirmed) { "Der Scanbereich wurde nicht als autorisiert bestätigt." }
        val st = State(config, System.currentTimeMillis(), onProgress)
        cancelledByUser = false
        var timedOut = false
        val job = launch {
            try {
                phases(st, baseline)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                st.failure = e.message ?: e.javaClass.simpleName
                st.log("Fehler: ${st.failure}")
            }
        }
        work = job
        val watchdog = launch {
            delay(config.maxDurationMinutes * 60_000L)
            timedOut = true
            st.log("Maximale Scandauer (${config.maxDurationMinutes} min) erreicht – Scan wird beendet.")
            job.cancel()
        }
        job.join()
        watchdog.cancel()
        val status = when {
            st.failure != null && st.hosts.isEmpty() -> ScanStatus.FAILED
            st.failure != null -> ScanStatus.PARTIAL
            cancelledByUser -> ScanStatus.CANCELLED
            timedOut -> ScanStatus.PARTIAL
            else -> ScanStatus.COMPLETED
        }
        if (status != ScanStatus.COMPLETED) st.limitations += "Scan wurde nicht vollständig ausgeführt (${status.label}). Ergebnisse sind unvollständig."
        finalize(st, status, baseline)
    }

    // ------------------------------------------------------------------------------------------------------- phases
    private suspend fun phases(st: State, baseline: ScanResult?) = coroutineScope {
        val cfg = st.config
        st.phase(ScanPhase.PREPARING, "Netzwerk wird analysiert …")
        st.network = env.networkInfo()
        st.internetValidated = st.network.internetValidated
        val onLinkV4 = listOfNotNull(st.network.ipv4Subnet?.let { Ipv4Cidr.parse(it) })
        val onLinkV6 = st.network.ipv6Prefixes.mapNotNull { Ipv6Prefix.parse(it) }
        val validation = ScopeValidator.validate(cfg.targets, onLinkV4, onLinkV6)
        if (validation.guard == null) throw IllegalArgumentException("Ungültiger Scanbereich: " + validation.errors.joinToString("; "))
        validation.warnings.forEach { st.log("Hinweis: $it") }
        val guard = validation.guard
        st.guard = guard
        val ctx = ProbeContext(guard, cfg.speed.timing()) { }
        st.ctx = ctx
        st.log("Autorisierter Bereich: ${guard.describe().joinToString()} (${guard.ipv4HostCount()} IPv4-Adressen)")
        if (st.network.vpnActive) st.limitations += "Ein VPN war aktiv – Teile des Verkehrs könnten über das VPN geleitet worden sein."
        val priv = env.privileged
        st.rootUsed = priv != null
        if (priv == null) st.limitations += "Ohne Root-Zugriff sind MAC-Adressen (Android 10+) und die ARP-Nachbartabelle nicht verfügbar; Hosts, die ICMP/TCP filtern, werden ggf. nicht erkannt."

        // own device
        st.network.ipv4Address?.let { ownIp ->
            if (guard.isAllowed(ownIp)) st.host(ownIp).apply {
                roles += DeviceRole.THIS_DEVICE; method(DiscoveryMethod.SELF); mac(st.network.ownMac)
                name("Dieses Smartphone", "Eigenes Gerät"); subnet = st.network.ipv4Subnet
            }
        }

        if (cfg.mode == ScanMode.PASSIVE) {
            passive(st, guard)
            return@coroutineScope
        }

        // ------------------------------------------------------------------------------------------- discovery
        st.phase(ScanPhase.DISCOVERY, "Geräteerkennung startet …")
        val remediationTargets: Set<String>? = if (cfg.mode == ScanMode.REMEDIATION && baseline != null) {
            baseline.devices.filter { d -> baseline.findings.any { it.deviceKey == d.key } }.mapNotNull { it.ipv4 }.filter { guard.isAllowed(it) }.toSet()
        } else null
        discovery(st, guard, ctx, remediationTargets)
        checkCancel()

        // ----------------------------------------------------------------------------------------- identification
        st.phase(ScanPhase.IDENTIFICATION, "Geräte werden identifiziert …")
        identification(st, ctx)
        checkCancel()

        // --------------------------------------------------------------------------------------------- port scan
        val ports = if (cfg.mode == ScanMode.REMEDIATION && baseline != null) emptyList() else cfg.tcpPorts()
        val portsPerHost: Map<String, List<Int>> = if (cfg.mode == ScanMode.REMEDIATION && baseline != null) {
            baseline.devices.mapNotNull { d ->
                val ip = d.ipv4 ?: return@mapNotNull null
                val p = (baseline.findings.filter { it.deviceKey == d.key && it.protocol != Proto.UDP }.mapNotNull { it.port } + d.openServices.filter { it.protocol == Proto.TCP }.map { it.port }).distinct()
                ip to p
            }.toMap()
        } else st.hosts.keys.filter { IpUtils.isValidIpv4(it) }.associateWith { ports }
        val targetCount = portsPerHost.values.sumOf { it.size }
        if (targetCount > 0) {
            st.phase(ScanPhase.PORT_SCAN, "TCP-Portscan: ${portsPerHost.size} Hosts, $targetCount Prüfungen …")
            val targets = portsPerHost.flatMap { (ip, ps) -> ps.map { PortTarget(ip, it) } }
            TcpConnectScanner(ctx).scan(targets, onResult = { r ->
                if (r.state == PortState.OPEN) {
                    st.openPorts.incrementAndGet()
                    st.host(r.ip).apply { method(DiscoveryMethod.TCP_PING); service(ServiceInfo(r.port, Proto.TCP, PortState.OPEN, name = PortLists.SERVICE_NAMES[r.port], detection = "TCP-Connect", confidence = 25)) }
                } else if (r.state == PortState.CLOSED) {
                    st.hosts[r.ip]?.method(DiscoveryMethod.TCP_PING)
                }
            }, onProgress = { done, total -> st.phaseProgress = done.toDouble() / total.coerceAtLeast(1); st.emit() })
            st.hosts.values.forEach { it.depth(AssessmentDepth.PORTS) }
            st.log("Portscan abgeschlossen: ${st.openPorts.get()} offene TCP-Ports")
        }
        checkCancel()

        // ------------------------------------------------------------------------------------- service detection
        if (cfg.serviceDetection || cfg.udpProbes) {
            st.phase(ScanPhase.SERVICE_DETECTION, "Dienste und Versionen werden ermittelt …")
            val detector = ServiceDetector(ctx, cfg.detectionOptions())
            val hostList = st.hosts.values.filter { it.ipv4 != null }
            val sem = Semaphore(cfg.speed.timing().maxParallelHosts.coerceIn(1, 32))
            val done = AtomicInteger()
            hostList.map { h ->
                async {
                    sem.withPermit {
                        val ip = h.ipv4!!
                        if (cfg.serviceDetection) {
                            val open = h.services.values.filter { it.protocol == Proto.TCP && it.state == PortState.OPEN }.map { it.port }
                            val inner = Semaphore(3)
                            open.map { p -> async { inner.withPermit { h.service(detector.detect(ip, p)) } } }.awaitAll()
                        }
                        if (cfg.udpProbes) {
                            val udp = detector.udpServices(ip, PortLists.UDP_PROBED.toSet() - setOf(137, 1900, 5353, 3702))
                            udp.forEach { h.service(it) }
                            st.openPorts.addAndGet(udp.size)
                        }
                        h.depth(if (cfg.serviceDetection && cfg.tlsAnalysis && cfg.httpChecks) AssessmentDepth.FULL else AssessmentDepth.SERVICES)
                        st.phaseProgress = done.incrementAndGet().toDouble() / hostList.size.coerceAtLeast(1)
                        st.emit()
                    }
                }
            }.awaitAll()
            if (cfg.useNmap) nmap(st, ctx)
            st.log("Diensterkennung abgeschlossen")
        }
        checkCancel()

        // --------------------------------------------------------------------------------------- security checks
        st.phase(ScanPhase.SECURITY_CHECKS, "Sicherheitsprüfungen werden ausgewertet …")
        if (cfg.wifiAudit) env.wifiDetails()?.let { w -> st.network = st.network.copy(wifi = w) }
        if (cfg.selfAudit) st.self = runCatching { env.selfAudit() }.getOrNull()
        checkCancel()

        // CVE matching happens in finalize() (also for partial results)
    }

    private suspend fun discovery(st: State, guard: ScopeGuard, ctx: ProbeContext, only: Set<String>?) = coroutineScope {
        val cfg = st.config
        val d = cfg.discovery
        val iface = st.network.interfaceName
        val own = st.network.ipv4Address
        val sweep = (only?.mapNotNull { IpUtils.parseIpv4(it) } ?: guard.ipv4Hosts()).map { IpUtils.ipv4ToString(it) }.filter { it != own }
        val single = cfg.mode == ScanMode.SINGLE_DEVICE || only != null
        val mcast = env.acquireMulticast()
        try {
            val mdnsJob = if (d.mdns && !single) async { runCatching { MdnsDiscovery(ctx, iface).browse(4000) }.getOrElse { st.log("mDNS nicht verfügbar: ${it.message}"); emptyMap() } } else null
            val ssdpJob = if (d.ssdp && !single) async { runCatching { SsdpDiscovery(ctx, iface).let { s -> s.describe(s.search(3500)) } }.getOrElse { st.log("SSDP nicht verfügbar: ${it.message}"); emptyMap() } } else null
            val wsdJob = if (d.wsDiscovery && !single) async { runCatching { WsDiscovery(ctx, iface).probe(3000) }.getOrElse { emptyMap() } } else null

            if (d.icmp && sweep.isNotEmpty()) {
                st.log("ICMP-Sweep über ${sweep.size} Adressen …")
                val replies = AtomicInteger()
                runCatching {
                    env.pinger.sweep(sweep, timeoutMs = 1500, ratePerSecond = cfg.speed.timing().maxProbesPerSecond) { r ->
                        if (guard.isAllowed(r.ip)) {
                            st.host(r.ip).apply { method(DiscoveryMethod.ICMP); rttMs = r.rttMs; r.ttl?.let { ttl = it } }
                            replies.incrementAndGet()
                            st.emit()
                        }
                    }
                }.onFailure { st.limitations += "ICMP-Sweep nicht möglich: ${it.message}" }
                ctx.probes.addAndGet(sweep.size.toLong())
                st.phaseProgress = 0.3
                st.log("ICMP: ${replies.get()} Antworten")
            }
            if (d.netbios && sweep.isNotEmpty()) {
                st.log("NetBIOS-/ARP-Abfrage …")
                val sem = Semaphore(48)
                sweep.map { ip ->
                    async {
                        sem.withPermit {
                            NetBios.query(ctx, ip, 700)?.let { nb ->
                                st.host(ip).apply { method(DiscoveryMethod.NETBIOS); netbios = nb; name(nb.computerName, "NetBIOS"); mac(nb.mac) }
                            }
                        }
                    }
                }.awaitAll()
                st.phaseProgress = 0.55
            }
            if (d.tcpPing && sweep.isNotEmpty()) {
                val pending = sweep.filter { it !in st.hosts.keys }
                if (pending.isNotEmpty()) {
                    st.log("TCP-Ping für ${pending.size} nicht antwortende Adressen …")
                    val pp = PortLists.DISCOVERY_TCP.take(if (single) 16 else 8)
                    TcpConnectScanner(ctx).scan(pending.flatMap { ip -> pp.map { PortTarget(ip, it) } }, connectTimeoutMs = 900, onResult = { r ->
                        if (r.state == PortState.OPEN || r.state == PortState.CLOSED) {
                            st.host(r.ip).apply {
                                method(DiscoveryMethod.TCP_PING)
                                if (r.state == PortState.OPEN) service(ServiceInfo(r.port, Proto.TCP, PortState.OPEN, name = PortLists.SERVICE_NAMES[r.port], detection = "TCP-Connect", confidence = 25))
                            }
                        }
                    })
                }
                st.phaseProgress = 0.75
            }
            // neighbour table (after the sweeps populated the kernel cache)
            if (d.neighborTable) {
                val priv = env.privileged
                val entries = runCatching { priv?.neighborTable() ?: env.neighborsUnprivileged() }.getOrElse { emptyList() }
                var added = 0
                for (e in entries) {
                    if (!e.reachable || !guard.isAllowed(e.ip)) continue
                    if (IpUtils.isValidIpv4(e.ip)) {
                        if (only != null && e.ip !in only) continue
                        if (e.ip == own) continue
                        val existed = st.hosts.containsKey(e.ip)
                        st.host(e.ip).apply { method(DiscoveryMethod.ARP); mac(e.mac) }
                        if (!existed) added++
                    }
                }
                // IPv6 neighbours are attached to IPv4 devices by MAC
                val byMac = st.hosts.values.filter { it.mac != null }.associateBy { it.mac!! }
                entries.filter { IpUtils.isValidIpv6(it.ip) && it.mac != null }.forEach { e -> byMac[e.mac]?.ipv6?.add(IpUtils.canonicalIpv6(e.ip) ?: e.ip) }
                if (entries.isNotEmpty()) st.log("Nachbartabelle: ${entries.size} Einträge, $added zusätzliche Geräte (nur per ARP sichtbar)")
            }
            if (d.ipv6 && iface != null && !single) {
                val v6 = runCatching { env.pinger.pingAllNodesV6(iface, 2000) }.getOrDefault(emptyList())
                if (v6.isNotEmpty()) st.log("IPv6: ${v6.size} Knoten antworten auf ff02::1")
                val unmatched = v6.count { r -> st.hosts.values.none { r.ip in it.ipv6 } }
                if (unmatched > 0) st.limitations += "$unmatched IPv6-Knoten antworteten, konnten aber ohne Root (MAC-Zuordnung) keinem Gerät zugeordnet werden."
            }
            mdnsJob?.await()?.forEach { (ip, h) ->
                val target = if (IpUtils.isValidIpv4(ip)) ip else st.hosts.values.firstOrNull { b -> h.hostnames.any { n -> b.names.keys.any { it.equals(n, true) } } }?.ipv4
                if (target == null || !guard.isAllowed(target) || (only != null && target !in only)) return@forEach
                st.host(target).apply {
                    method(DiscoveryMethod.MDNS)
                    h.hostnames.forEach { name(it, "mDNS") }
                    mdns += h.services
                    h.addresses.filter { IpUtils.isValidIpv6(it) }.forEach { ipv6 += IpUtils.canonicalIpv6(it) ?: it }
                }
            }
            ssdpJob?.await()?.forEach { (ip, info) ->
                if (!guard.isAllowed(ip) || (only != null && ip !in only)) return@forEach
                st.host(ip).apply {
                    method(DiscoveryMethod.SSDP); upnp = info; name(info.friendlyName, "UPnP")
                    if (info.deviceType?.contains("InternetGatewayDevice", true) == true || info.searchTargets.any { it.contains("InternetGatewayDevice", true) }) roles += DeviceRole.UPNP_IGD
                    info.server?.let { srv -> BannerAnalyzer.httpServer(srv).filter { it.productId != null && it.version != null }.forEach { p ->
                        service(ServiceInfo(1900, Proto.UDP, PortState.OPEN, name = "upnp", product = p.product, version = p.version, productId = p.productId,
                            banner = srv, detection = "SSDP SERVER-Header", confidence = 80))
                    } }
                }
            }
            wsdJob?.await()?.forEach { (ip, info) ->
                if (!guard.isAllowed(ip) || (only != null && ip !in only)) return@forEach
                st.host(ip).apply {
                    method(DiscoveryMethod.WS_DISCOVERY); wsd = info
                    info.scopes.firstNotNullOfOrNull { Regex("Computer:([^/]+)").find(it)?.groupValues?.get(1) }?.let { name(it, "WS-Discovery") }
                }
            }
        } finally {
            runCatching { mcast.close() }
        }
        // single device mode: make sure the target exists even if it did not answer discovery
        if (single) {
            sweep.forEach { ip -> if (!st.hosts.containsKey(ip)) st.host(ip).notes += "Gerät antwortete nicht auf Discovery-Anfragen – Prüfung trotzdem durchgeführt." }
        }
        // reverse DNS
        if (d.reverseDns) {
            val dnsServers = st.network.dnsServers.filter { guard.isAllowed(it) }
            val sem = Semaphore(16)
            st.hosts.values.filter { it.ipv4 != null && DeviceRole.THIS_DEVICE !in it.roles }.map { h ->
                async {
                    sem.withPermit {
                        val ip = h.ipv4!!
                        dnsServers.firstOrNull()?.let { srv -> DnsLookup.reverse(ctx, srv, ip)?.let { h.name(it, "DNS (PTR)"); h.method(DiscoveryMethod.DNS) } }
                        if (h.names.isEmpty() && d.mdns) MdnsDiscovery(ctx, iface).reverseLookup(ip)?.let { h.name(it, "mDNS (PTR)") }
                    }
                }
            }.awaitAll()
        }
        st.phaseProgress = 1.0
        st.log("Geräteerkennung abgeschlossen: ${st.hosts.size} Geräte")
    }

    private suspend fun identification(st: State, ctx: ProbeContext) = coroutineScope {
        val net = st.network
        val sem = Semaphore(16)
        val all = st.hosts.values.toList()
        all.map { h ->
            async {
                sem.withPermit {
                    val ip = h.ipv4
                    if (ip != null) {
                        h.subnet = h.subnet ?: net.ipv4Subnet?.takeIf { s -> Ipv4Cidr.parse(s)?.let { c -> IpUtils.parseIpv4(ip)?.let { it in c } } == true }
                            ?: Ipv4Cidr.of(ip, 24)?.toString()
                        if (ip in net.gateways) { h.roles += DeviceRole.GATEWAY; h.method(DiscoveryMethod.ROUTE) }
                        if (ip in net.dnsServers) h.roles += DeviceRole.DNS_SERVER
                        if (ip == net.dhcpServer) h.roles += DeviceRole.DHCP_SERVER
                        if (h.ttl == null && DeviceRole.THIS_DEVICE !in h.roles) runCatching { env.pinger.pingWithTtl(ip, 1000) }.getOrNull()?.let { r -> h.ttl = r.ttl; if (h.rttMs == null) h.rttMs = r.rttMs }
                    }
                    h.mac?.let { m -> if (!IpUtils.isLocallyAdministered(m)) h.vendor = env.vendorForMac(m) }
                }
            }
        }.awaitAll()
        // Access point heuristic: device MAC close to the BSSID of the connected Wi-Fi
        net.wifi?.bssid?.let { IpUtils.normalizeMac(it) }?.let { bssid ->
            val b = bssid.replace(":", "").toLong(16)
            st.hosts.values.filter { it.mac != null && DeviceRole.THIS_DEVICE !in it.roles }.minByOrNull { kotlin.math.abs(it.mac!!.replace(":", "").toLong(16) - b) }?.let { cand ->
                val diff = kotlin.math.abs(cand.mac!!.replace(":", "").toLong(16) - b)
                if (diff in 0..16) { cand.roles += DeviceRole.WIFI_AP; cand.notes += "MAC-Adresse liegt nahe der WLAN-BSSID $bssid (Access Point vermutet)" }
            }
        }
        st.log("Identifikation abgeschlossen")
    }

    private suspend fun nmap(st: State, ctx: ProbeContext) {
        val runner = env.nmap ?: run { st.limitations += "nmap wurde angefordert, ist aber nicht installiert."; return }
        val ips = st.hosts.values.mapNotNull { it.ipv4 }.filter { ctx.guard.isAllowed(it) }
        if (ips.isEmpty()) return
        st.log("nmap ${runner.version ?: ""} wird ausgeführt (${ips.size} Hosts) …")
        val opt = NmapSupport.Options(serviceVersion = true, osDetection = st.config.nmapOsDetection && env.privileged != null, synScan = env.privileged != null,
            maxRate = st.config.speed.timing().maxProbesPerSecond.coerceIn(10, 2000))
        val ports = st.config.tcpPorts().ifEmpty { PortLists.STANDARD_TCP }
        val xml = runCatching { runner.run(NmapSupport.buildArgs(ips, ports, opt), 45 * 60_000L) }.getOrNull()
        if (xml == null) { st.limitations += "nmap lieferte kein Ergebnis."; return }
        st.nmapUsed = true
        for (h in NmapSupport.parse(xml)) {
            val ip = h.ipv4 ?: continue
            if (!ctx.guard.isAllowed(ip)) continue
            st.host(ip).apply {
                method(DiscoveryMethod.NMAP); mac(h.mac); h.hostnames.forEach { name(it, "nmap") }
                if (vendor == null) vendor = h.macVendor
                for (p in h.ports.filter { it.state == "open" }) {
                    val key = "${p.protocol}/${p.port}"
                    val existing = services[key]
                    val pid = p.cpes.firstNotNullOfOrNull { BannerAnalyzer.productIdForCpe(it) }
                    val nm = ServiceInfo(p.port, if (p.protocol == "udp") Proto.UDP else Proto.TCP, PortState.OPEN, name = p.service, product = p.product,
                        version = p.version, productId = pid, extraInfo = p.extraInfo, cpes = p.cpes, detection = "nmap -sV", confidence = (p.confidence ?: 5) * 10)
                    service(if (existing == null) nm else existing.copy(
                        product = existing.product ?: nm.product, version = existing.version ?: nm.version, productId = existing.productId ?: nm.productId,
                        cpes = (existing.cpes + nm.cpes).distinct(), extraInfo = existing.extraInfo ?: nm.extraInfo,
                        facts = existing.facts + (h.osMatches.firstOrNull()?.let { mapOf("nmap.os" to "${it.first} (${it.second} %)") } ?: emptyMap()),
                    ))
                }
                h.osMatches.firstOrNull()?.let { notes += "nmap OS-Erkennung: ${it.first} (Genauigkeit ${it.second} %)" }
            }
        }
    }

    private suspend fun passive(st: State, guard: ScopeGuard) {
        st.phase(ScanPhase.PASSIVE_MONITORING, "Passive Überwachung aktiv – es werden keine Pakete an Geräte gesendet.")
        val monitor = PassiveMonitor(env, guard, st.network.interfaceName)
        monitor.run(st.config.maxDurationMinutes * 60_000L) { ev ->
            val h = st.host(ev.ip)
            h.method(DiscoveryMethod.PASSIVE)
            ev.mac?.let { h.mac(it) }
            ev.name?.let { h.name(it, ev.source) }
            ev.mdns?.let { h.mdns += it }
            ev.ssdpServer?.let { srv -> h.notes += "SSDP-Ankündigung: $srv" }
            h.subnet = st.network.ipv4Subnet
            st.log("${ev.source}: ${ev.ip}${ev.name?.let { " ($it)" } ?: ""}")
        }
        st.limitations += "Passive Überwachung: Geräte wurden nur anhand eigener Ankündigungen bzw. der Nachbartabelle erkannt; es fanden keine Sicherheitsprüfungen statt."
    }

    private suspend fun checkCancel() = com.netsentinel.core.net.checkActive()

    // ------------------------------------------------------------------------------------------------------ finalize
    private suspend fun finalize(st: State, status: ScanStatus, baseline: ScanResult?): ScanResult = kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
        val cfg = st.config
        st.phase = ScanPhase.CVE_MATCHING
        val known = runCatching { env.knownDeviceKeys() }.getOrDefault(emptySet())
        var devices = st.hosts.values.map { it.build() }
        devices = devices.map { d ->
            val c = DeviceClassifier.classify(d)
            d.copy(type = c.type, os = c.os, model = c.model, firmware = c.firmware, isNew = known.isNotEmpty() && d.key !in known && DeviceRole.THIS_DEVICE !in d.roles)
        }
        val findings = ArrayList<Finding>()
        if (cfg.mode != ScanMode.PASSIVE && cfg.mode != ScanMode.QUICK) {
            devices.forEach { d -> findings += ServiceRules.evaluate(d) }
            if (cfg.cveMatching) {
                val cve = CveFindings(env.cve)
                for (d in devices) for (s in d.openServices) runCatching { findings += cve.evaluate(d, s) }
            }
            findings += NetworkRules.segmentation(devices, st.network)
            findings += NetworkRules.upnp(devices)
        }
        if (cfg.wifiAudit) findings += NetworkRules.wifi(st.network.wifi)
        if (cfg.selfAudit) findings += NetworkRules.self(st.self, devices.firstOrNull { DeviceRole.THIS_DEVICE in it.roles })
        findings += NetworkRules.newDevices(devices)
        st.phase = ScanPhase.ANALYSIS
        val annotated = RiskEngine.annotate(findings.distinctBy { it.id })
        devices = devices.map { d -> d.copy(risk = RiskEngine.deviceRisk(d, annotated)) }
            .sortedWith(compareBy({ DeviceRole.THIS_DEVICE !in it.roles && DeviceRole.GATEWAY !in it.roles }, { IpUtils.sortKey(it.ipv4) }))
        val score = RiskEngine.score(devices, annotated)
        val topology = TopologyBuilder.build(devices, st.network, st.internetValidated)
        val stats = ScanStats(
            hostsInScope = st.guard?.ipv4HostCount()?.toInt() ?: 0,
            devices = devices.size,
            assessedDevices = devices.count { it.assessment != AssessmentDepth.DISCOVERED },
            openTcpPorts = devices.sumOf { d -> d.services.count { it.protocol == Proto.TCP && it.state == PortState.OPEN } },
            openUdpPorts = devices.sumOf { d -> d.services.count { it.protocol == Proto.UDP && it.state == PortState.OPEN } },
            findings = annotated.size,
            vulnerabilities = annotated.count { it.severity >= Severity.LOW && it.status != AffectedStatus.NOT_AFFECTED },
            criticalCves = annotated.count { it.cveId != null && it.severity == Severity.CRITICAL && it.status != AffectedStatus.NOT_AFFECTED },
            kevCount = annotated.count { it.kev != null },
            probesSent = st.ctx?.probes?.get() ?: 0,
            durationMs = System.currentTimeMillis() - st.started,
            bySeverity = Severity.entries.associate { s -> s.name to annotated.count { it.severity == s && it.userState == FindingUserState.OPEN } },
            byRisk = RiskLevel.entries.associate { r -> r.name to devices.count { it.risk == r } },
        )
        val limitations = buildList {
            addAll(st.limitations)
            add("Versionserkennung basiert auf Bannern/Protokollantworten; Distributions-Backports und Hersteller-Patches können nicht immer erkannt werden.")
            add("Es wurden keine authentifizierten Prüfungen, keine Exploits und keine Passwortversuche durchgeführt.")
            add("UDP-Dienste werden nur für bekannte Protokolle mit spezifischen Probes erkannt.")
            add("Die physische Netzwerktopologie ist nicht ermittelbar; dargestellt wird die logische Sicht des Smartphones.")
            if (cfg.mode == ScanMode.QUICK) add("Quick Scan: Es wurden keine Ports und Dienste geprüft – Geräte gelten als \"unbekannt\", nicht als sicher.")
        }
        val stats0 = runCatching { env.cve.stats() }.getOrNull()
        val remediation = if (cfg.mode == ScanMode.REMEDIATION && baseline != null) remediationResult(baseline, devices, annotated) else null
        st.phase = ScanPhase.DONE
        st.phaseProgress = 1.0
        st.emit(force = true)
        ScanResult(
            mode = cfg.mode,
            startedAt = st.started,
            finishedAt = System.currentTimeMillis(),
            status = status,
            scope = ScanScope(cfg.targets, cfg.authorizationConfirmed, st.started, cfg.authorizationNote),
            network = st.network,
            devices = devices,
            findings = annotated,
            topology = topology,
            score = score,
            stats = stats,
            limitations = limitations,
            tool = ToolInfo(
                appVersion = env.appVersion, rootUsed = st.rootUsed, rootSolution = env.privileged?.solution?.label, nmapUsed = st.nmapUsed,
                nmapVersion = env.nmap?.version, cveDbVersion = stats0?.seedGeneratedAt, cveCount = stats0?.cveCount ?: 0,
                kevCatalogVersion = stats0?.kevCatalogVersion, epssDate = stats0?.epssDate,
            ),
            log = synchronized(st.log) { st.log.takeLast(400) },
            remediation = remediation,
        )
    }

    private fun remediationResult(baseline: ScanResult, devices: List<Device>, findings: List<Finding>): RemediationResult {
        val now = findings.associateBy { it.id }
        val byIp = devices.associateBy { it.ipv4 }
        val checks = baseline.findings.filter { it.userState == FindingUserState.OPEN && it.deviceKey != null }.map { f ->
            val oldDevice = baseline.devices.firstOrNull { it.key == f.deviceKey }
            val dev = devices.firstOrNull { it.key == f.deviceKey } ?: oldDevice?.ipv4?.let { byIp[it] }
            val label = oldDevice?.displayName ?: f.ip ?: "?"
            when {
                dev == null -> RemediationCheck(f.id, f.title, label, RemediationOutcome.NOT_VERIFIABLE, "Gerät war beim erneuten Scan nicht erreichbar.")
                now.containsKey(f.id) || findings.any { it.deviceKey == dev.key && it.port == f.port && ((it.cveId != null && it.cveId == f.cveId) || (it.ruleId != null && it.ruleId == f.ruleId)) } ->
                    RemediationCheck(f.id, f.title, label, RemediationOutcome.STILL_PRESENT, "Befund wurde erneut festgestellt.")
                f.port != null && dev.services.none { it.port == f.port && it.state == PortState.OPEN } ->
                    RemediationCheck(f.id, f.title, label, RemediationOutcome.FIXED, "Port ${f.port} ist nicht mehr erreichbar.")
                f.cveId != null && dev.services.firstOrNull { it.port == f.port }?.version == null ->
                    RemediationCheck(f.id, f.title, label, RemediationOutcome.NOT_VERIFIABLE, "Die Version konnte nicht erneut ermittelt werden.")
                else -> RemediationCheck(f.id, f.title, label, RemediationOutcome.FIXED, "Befund wurde nicht mehr festgestellt.")
            }
        }
        return RemediationResult(baseline.id, checks)
    }
}
