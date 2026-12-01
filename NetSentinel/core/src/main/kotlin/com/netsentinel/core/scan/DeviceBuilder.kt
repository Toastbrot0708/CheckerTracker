package com.netsentinel.core.scan

import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.DiscoveryMethod
import com.netsentinel.core.model.MdnsServiceInfo
import com.netsentinel.core.model.NameRecord
import com.netsentinel.core.model.NetbiosInfo
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.UpnpInfo
import com.netsentinel.core.model.WsdInfo
import com.netsentinel.core.util.IpUtils

/** Mutable accumulator for everything learned about one host during a scan. Thread-safe via synchronized. */
class DeviceBuilder(var ipv4: String?) {
    val ipv6 = linkedSetOf<String>()
    var mac: String? = null
    var vendor: String? = null
    val names = LinkedHashMap<String, String>() // name -> source
    val roles = linkedSetOf<DeviceRole>()
    val methods = linkedSetOf<DiscoveryMethod>()
    var rttMs: Int? = null
    var ttl: Int? = null
    var subnet: String? = null
    val services = LinkedHashMap<String, ServiceInfo>()
    val mdns = ArrayList<MdnsServiceInfo>()
    var upnp: UpnpInfo? = null
    var netbios: NetbiosInfo? = null
    var wsd: WsdInfo? = null
    var assessment: AssessmentDepth = AssessmentDepth.DISCOVERED
    val notes = ArrayList<String>()

    @Synchronized fun method(m: DiscoveryMethod) = apply { methods += m }
    @Synchronized fun name(n: String?, source: String) = apply {
        val clean = n?.trim()?.trimEnd('.')?.takeIf { it.isNotEmpty() && it.length <= 120 && !IpUtils.isValidIp(it) } ?: return@apply
        if (names.keys.none { it.equals(clean, true) }) names[clean] = source
    }
    @Synchronized fun mac(m: String?) = apply { if (mac == null) mac = IpUtils.normalizeMac(m) }
    @Synchronized fun service(s: ServiceInfo) = apply {
        val existing = services[s.key]
        services[s.key] = if (existing == null || s.confidence >= existing.confidence) s else existing
    }
    @Synchronized fun depth(d: AssessmentDepth) = apply { if (d.ordinal > assessment.ordinal) assessment = d }

    val key: String
        get() = mac?.let { "mac:$it" } ?: ipv4?.let { "ip:$it" } ?: ipv6.firstOrNull()?.let { "ip6:$it" } ?: "unknown"

    @Synchronized
    fun build(): Device = Device(
        key = key,
        ipv4 = ipv4,
        ipv6 = ipv6.toList(),
        mac = mac,
        macRandomized = mac?.let { IpUtils.isLocallyAdministered(it) } ?: false,
        vendor = vendor,
        hostnames = names.entries.map { NameRecord(it.key, it.value) },
        roles = roles.toSet(),
        discoveredBy = methods.toSet(),
        alive = true,
        rttMs = rttMs,
        ttl = ttl,
        subnet = subnet,
        services = services.values.sortedWith(compareBy({ it.protocol }, { it.port })),
        mdns = mdns.distinctBy { it.instance to it.type },
        upnp = upnp,
        netbios = netbios,
        wsd = wsd,
        assessment = assessment,
        notes = notes.distinct(),
    )
}
