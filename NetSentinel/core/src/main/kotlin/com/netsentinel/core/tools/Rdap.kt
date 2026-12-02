package com.netsentinel.core.tools

import com.netsentinel.core.util.IpUtils
import com.netsentinel.core.util.Ipv4Cidr
import com.netsentinel.core.util.Ipv6Prefix
import com.netsentinel.core.util.Text
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * RDAP (RFC 9082/9083) – the structured successor of Whois. The responsible registry server is found through the
 * official IANA bootstrap files (RFC 9224), so no third-party redirect service is involved.
 */
enum class RdapKind(val label: String, val bootstrapFile: String, val path: String) {
    DOMAIN("Domain", "dns.json", "domain"),
    IPV4("IPv4-Netz", "ipv4.json", "ip"),
    IPV6("IPv6-Netz", "ipv6.json", "ip"),
    ASN("Autonomes System", "asn.json", "autnum"),
}

data class RdapQuery(val kind: RdapKind, val value: String) {
    val bootstrapUrl: String get() = "https://data.iana.org/rdap/${kind.bootstrapFile}"
}

data class RdapEntity(
    val roles: List<String>,
    val handle: String?,
    val name: String?,
    val organization: String?,
    val email: String?,
    val phone: String?,
    val country: String?,
    val address: String?,
)

data class RdapSummary(
    val objectClass: String,
    val handle: String?,
    val name: String?,
    val status: List<String>,
    val events: List<Pair<String, String>>,
    val nameservers: List<String>,
    val entities: List<RdapEntity>,
    val startAddress: String?,
    val endAddress: String?,
    val cidrs: List<String>,
    val country: String?,
    val networkType: String?,
    val parentHandle: String?,
    val startAutnum: Long?,
    val endAutnum: Long?,
    val dnssecSigned: Boolean?,
    val port43: String?,
    val remarks: List<String>,
    val links: List<String>,
)

object Rdap {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    /** Detects what the user asked for: domain, IPv4/IPv6 address, or AS number ("AS3320" / "3320"). */
    fun classify(input: String): RdapQuery? {
        val s = input.trim()
        val asn = Regex("^(?:AS)?(\\d{1,10})$", RegexOption.IGNORE_CASE).find(s)?.groupValues?.get(1)?.toLongOrNull()
        if (asn != null && asn in 1..4294967295L && (s.startsWith("AS", true) || !IpUtils.isValidIpv4(s))) return RdapQuery(RdapKind.ASN, asn.toString())
        if (IpUtils.isValidIpv4(s)) return RdapQuery(RdapKind.IPV4, s)
        if (IpUtils.isValidIpv6(s)) return RdapQuery(RdapKind.IPV6, IpUtils.canonicalIpv6(s) ?: s)
        val target = ToolTargets.parse(s, allowPort = false) ?: return null
        if (target.isIp) return classify(target.host)
        return RdapQuery(RdapKind.DOMAIN, target.host)
    }

    /** Parses an IANA bootstrap file into (entries, base URLs) pairs. */
    fun parseBootstrap(text: String): List<Pair<List<String>, List<String>>> {
        val root = json.parseToJsonElement(text).jsonObject
        val services = root["services"] as? JsonArray ?: return emptyList()
        return services.mapNotNull { svc ->
            val arr = svc as? JsonArray ?: return@mapNotNull null
            if (arr.size < 2) return@mapNotNull null
            val entries = (arr[0] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: return@mapNotNull null
            val urls = (arr[1] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: return@mapNotNull null
            entries to urls
        }
    }

    /** Finds the RDAP base URL for [q] (longest match, HTTPS preferred). */
    fun baseUrl(services: List<Pair<List<String>, List<String>>>, q: RdapQuery): String? {
        var best: Pair<Int, List<String>>? = null
        for ((entries, urls) in services) {
            for (e in entries) {
                val score = when (q.kind) {
                    RdapKind.DOMAIN -> {
                        val tld = e.lowercase().trimEnd('.')
                        if (q.value == tld || q.value.endsWith(".$tld")) tld.count { it == '.' } + 1 else -1
                    }
                    RdapKind.IPV4 -> Ipv4Cidr.parse(e)?.let { c -> if (IpUtils.parseIpv4(q.value)?.let { it in c } == true) c.prefix else -1 } ?: -1
                    RdapKind.IPV6 -> Ipv6Prefix.parse(e)?.let { p -> if (IpUtils.parseIpv6(q.value)?.let { p.contains(it) } == true) p.prefix else -1 } ?: -1
                    RdapKind.ASN -> {
                        val n = q.value.toLong()
                        val range = e.split('-').mapNotNull { it.trim().toLongOrNull() }
                        val hit = when (range.size) { 1 -> n == range[0]; 2 -> n in range[0]..range[1]; else -> false }
                        if (hit) 1 else -1
                    }
                }
                if (score >= 0 && (best == null || score > best!!.first)) best = score to urls
            }
        }
        val urls = best?.second ?: return null
        val url = urls.firstOrNull { it.startsWith("https://") } ?: return null
        return if (url.endsWith("/")) url else "$url/"
    }

    fun queryUrl(base: String, q: RdapQuery): String = base + q.kind.path + "/" + q.value

    fun parse(text: String): RdapSummary {
        val o = json.parseToJsonElement(text).jsonObject
        val objectClass = o.str("objectClassName") ?: "?"
        val events = (o["events"] as? JsonArray).orEmpty().mapNotNull { ev ->
            val e = ev as? JsonObject ?: return@mapNotNull null
            val action = e.str("eventAction") ?: return@mapNotNull null
            val date = e.str("eventDate") ?: return@mapNotNull null
            action to date
        }
        val nameservers = (o["nameservers"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.str("ldhName")?.lowercase() }
        val entities = ArrayList<RdapEntity>()
        fun collect(arr: JsonArray?, depth: Int) {
            arr.orEmpty().forEach { el ->
                val e = el as? JsonObject ?: return@forEach
                entities += entity(e)
                if (depth < 2) collect(e["entities"] as? JsonArray, depth + 1)
            }
        }
        collect(o["entities"] as? JsonArray, 0)
        val cidrs = (o["cidr0_cidrs"] as? JsonArray).orEmpty().mapNotNull { c ->
            val co = c as? JsonObject ?: return@mapNotNull null
            val prefix = co.str("v4prefix") ?: co.str("v6prefix") ?: return@mapNotNull null
            "$prefix/${co.str("length") ?: "?"}"
        }
        val remarks = (o["remarks"] as? JsonArray).orEmpty().flatMap { r ->
            val ro = r as? JsonObject ?: return@flatMap emptyList()
            (ro["description"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
        }.mapNotNull { Text.sanitize(it, 300) }.take(10)
        val links = (o["links"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.str("href") }.distinct().take(5)
        return RdapSummary(
            objectClass = objectClass,
            handle = o.str("handle"),
            name = o.str("ldhName")?.lowercase() ?: o.str("name"),
            status = (o["status"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull },
            events = events,
            nameservers = nameservers,
            entities = entities.distinctBy { listOf(it.handle, it.roles, it.name, it.organization) },
            startAddress = o.str("startAddress"),
            endAddress = o.str("endAddress"),
            cidrs = cidrs,
            country = o.str("country"),
            networkType = o.str("type"),
            parentHandle = o.str("parentHandle"),
            startAutnum = o.str("startAutnum")?.toLongOrNull(),
            endAutnum = o.str("endAutnum")?.toLongOrNull(),
            dnssecSigned = (o["secureDNS"] as? JsonObject)?.get("delegationSigned")?.jsonPrimitive?.contentOrNull?.toBooleanStrictOrNull(),
            port43 = o.str("port43"),
            remarks = remarks,
            links = links,
        )
    }

    private fun entity(e: JsonObject): RdapEntity {
        var fn: String? = null; var org: String? = null; var email: String? = null; var tel: String? = null
        var cc: String? = null; var adr: String? = null
        val vcard = (e["vcardArray"] as? JsonArray)?.getOrNull(1) as? JsonArray
        vcard.orEmpty().forEach { prop ->
            val p = prop as? JsonArray ?: return@forEach
            if (p.size < 4) return@forEach
            val key = (p[0] as? JsonPrimitive)?.contentOrNull?.lowercase() ?: return@forEach
            val value = p[3]
            when (key) {
                "fn" -> fn = value.text()
                "org" -> org = value.text()
                "email" -> email = value.text()
                "tel" -> tel = value.text()
                "adr" -> {
                    cc = (p[1] as? JsonObject)?.str("cc") ?: cc
                    adr = (p[1] as? JsonObject)?.str("label")?.replace("\n", ", ")
                        ?: (value as? JsonArray)?.flatMap { part -> if (part is JsonArray) part.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } else listOfNotNull((part as? JsonPrimitive)?.contentOrNull) }
                            ?.filter { it.isNotBlank() }?.joinToString(", ")
                }
            }
        }
        return RdapEntity(
            roles = (e["roles"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull },
            handle = e.str("handle"),
            name = Text.sanitize(fn, 200),
            organization = Text.sanitize(org, 200),
            email = Text.sanitize(email, 200),
            phone = Text.sanitize(tel, 60),
            country = cc?.uppercase(),
            address = Text.sanitize(adr, 300),
        )
    }

    private fun JsonElement.text(): String? = when (this) {
        is JsonPrimitive -> contentOrNull
        is JsonArray -> mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.filter { it.isNotBlank() }.joinToString(" ").ifBlank { null }
        else -> null
    }

    private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun JsonArray?.orEmpty(): List<JsonElement> = this ?: emptyList()

    /** German labels for RDAP event actions. */
    fun eventLabel(action: String): String = when (action.lowercase()) {
        "registration" -> "Registriert"
        "expiration" -> "Läuft ab"
        "last changed" -> "Zuletzt geändert"
        "last update of rdap database" -> "Stand der RDAP-Daten"
        "transfer" -> "Übertragen"
        "reregistration" -> "Neu registriert"
        else -> action
    }

    fun roleLabel(role: String): String = when (role.lowercase()) {
        "registrant" -> "Inhaber"
        "registrar" -> "Registrar"
        "administrative" -> "Admin-Kontakt"
        "technical" -> "Technik-Kontakt"
        "abuse" -> "Missbrauchskontakt"
        "noc" -> "NOC"
        "billing" -> "Rechnung"
        "sponsor" -> "Sponsor"
        "reseller" -> "Reseller"
        else -> role
    }
}
