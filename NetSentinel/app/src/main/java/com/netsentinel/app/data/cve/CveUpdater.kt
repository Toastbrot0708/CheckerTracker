package com.netsentinel.app.data.cve

import androidx.room.withTransaction
import com.netsentinel.app.data.db.AppDatabase
import com.netsentinel.app.data.db.CveEntity
import com.netsentinel.app.data.db.CveMatchEntity
import com.netsentinel.app.data.db.EnrichmentEntity
import com.netsentinel.app.data.db.KevEntity
import com.netsentinel.app.data.db.MetaEntity
import com.netsentinel.app.data.repo.AuditLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.zip.GZIPInputStream
import javax.net.ssl.HttpsURLConnection

data class UpdateState(val running: Boolean = false, val step: String = "", val progress: Float = 0f, val log: List<String> = emptyList(), val error: String? = null)

/** Online enrichment for one CVE (MITRE CVE record, GitHub Security Advisories, OSV incl. distribution fixes). */
@Serializable
data class Enrichment(
    val cveId: String,
    val mitreTitle: String? = null,
    val mitreDescription: String? = null,
    val mitreCna: String? = null,
    val mitreReferences: List<String> = emptyList(),
    val ghsa: List<GhsaItem> = emptyList(),
    val osvAffected: List<String> = emptyList(),
    val osvAliases: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val fetchedAt: Long = 0,
)

@Serializable
data class GhsaItem(val id: String, val summary: String, val severity: String?, val url: String, val packages: List<String>)

/**
 * Updates the offline database from the public sources. Runs only on explicit user request (no background job).
 * All requests use HTTPS with the platform trust store. No personal data is transmitted.
 */
class CveUpdater(
    private val db: AppDatabase,
    private val repo: CveRepository,
    private val audit: AuditLogger,
    private val apiKey: () -> String?,
) {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val _state = MutableStateFlow(UpdateState())
    val state: StateFlow<UpdateState> = _state.asStateFlow()

    private fun log(msg: String) {
        _state.value = _state.value.copy(step = msg, log = (_state.value.log + msg).takeLast(200))
    }

    private fun open(url: String, accept: String = "application/json", timeoutMs: Int = 60_000): HttpURLConnection {
        require(url.startsWith("https://"))
        val c = URL(url).openConnection() as HttpsURLConnection
        c.connectTimeout = 20_000
        c.readTimeout = timeoutMs
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", "NetSentinel/1.0 (Android; vulnerability database update)")
        c.setRequestProperty("Accept", accept)
        c.setRequestProperty("Accept-Encoding", "gzip")
        if (url.startsWith("https://services.nvd.nist.gov/")) apiKey()?.takeIf { it.isNotBlank() }?.let { c.setRequestProperty("apiKey", it) }
        if (url.startsWith("https://api.github.com/")) {
            c.setRequestProperty("Accept", "application/vnd.github+json")
            c.setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
        }
        return c
    }

    private fun stream(c: HttpURLConnection): InputStream {
        val code = c.responseCode
        if (code !in 200..299) throw java.io.IOException("HTTP $code von ${c.url.host}")
        val s = c.inputStream
        return if (c.contentEncoding.equals("gzip", true)) GZIPInputStream(s, 65536) else s
    }

    private suspend fun getText(url: String, retries: Int = 4): String {
        var attempt = 0
        while (true) {
            try {
                val c = open(url)
                return stream(c).use { it.readBytes().toString(Charsets.UTF_8) }
            } catch (e: Exception) {
                attempt++
                if (attempt > retries) throw e
                delay(2000L * attempt * attempt)
            }
        }
    }

    // --------------------------------------------------------------------------------------------- full update
    suspend fun updateAll(nvd: Boolean = true, kev: Boolean = true, epss: Boolean = true, edb: Boolean = true) = withContext(Dispatchers.IO) {
        if (_state.value.running) return@withContext
        _state.value = UpdateState(running = true, step = "Aktualisierung startet …")
        audit.log(AuditLogger.DB, "Online-Aktualisierung der Schwachstellendatenbank gestartet")
        val errors = ArrayList<String>()
        try {
            if (kev) runCatching { updateKev() }.onFailure { errors += "KEV: ${it.message}"; log("KEV fehlgeschlagen: ${it.message}") }
            _state.value = _state.value.copy(progress = 0.1f)
            if (nvd) runCatching { updateNvd() }.onFailure { errors += "NVD: ${it.message}"; log("NVD fehlgeschlagen: ${it.message}") }
            _state.value = _state.value.copy(progress = 0.8f)
            if (epss) runCatching { updateEpss() }.onFailure { errors += "EPSS: ${it.message}"; log("EPSS fehlgeschlagen: ${it.message}") }
            _state.value = _state.value.copy(progress = 0.9f)
            if (edb) runCatching { updateExploitDb() }.onFailure { errors += "Exploit-DB: ${it.message}"; log("Exploit-DB fehlgeschlagen: ${it.message}") }
        } finally {
            repo.invalidateCache()
            val msg = if (errors.isEmpty()) "Aktualisierung abgeschlossen" else "Aktualisierung mit Fehlern abgeschlossen"
            audit.log(AuditLogger.DB, msg, errors.joinToString("; ").ifEmpty { null }, errors.isEmpty())
            _state.value = _state.value.copy(running = false, progress = 1f, step = msg, error = errors.joinToString("\n").ifEmpty { null })
        }
    }

    // --------------------------------------------------------------------------------------------------- KEV
    suspend fun updateKev() {
        log("CISA KEV-Katalog wird geladen …")
        val text = getText("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        val root = json.parseToJsonElement(text).jsonObject
        val version = root["catalogVersion"]?.jsonPrimitive?.contentOrNull
        val list = root["vulnerabilities"]!!.jsonArray.mapNotNull { e ->
            val o = e.jsonObject
            fun s(k: String) = o[k]?.jsonPrimitive?.contentOrNull
            val id = s("cveID") ?: return@mapNotNull null
            KevEntity(id, s("vendorProject") ?: "", s("product") ?: "", s("vulnerabilityName") ?: "", s("dateAdded") ?: "", s("shortDescription") ?: "",
                s("requiredAction") ?: "", s("dueDate"), s("knownRansomwareCampaignUse"), s("notes"), null)
        }
        db.withTransaction { db.cve().clearKev(); list.chunked(500).forEach { db.cve().insertKev(it) } }
        version?.let { db.meta().put(MetaEntity(CveRepository.META_KEV_VERSION, it)) }
        log("KEV: ${list.size} Einträge (Version $version)")
    }

    // --------------------------------------------------------------------------------------------------- NVD
    suspend fun updateNvd() {
        val products = repo.catalog.products
        val last = db.meta().get(CveRepository.META_NVD_UPDATE)?.toLongOrNull()
            ?: db.meta().get(CveRepository.META_SEED)?.let { runCatching { Instant.parse(it).toEpochMilli() }.getOrNull() }
        val now = Instant.now()
        val incremental = last != null && ChronoUnit.DAYS.between(Instant.ofEpochMilli(last), now) < 115
        val delayMs = if (apiKey().isNullOrBlank()) 6500L else 800L
        log(if (incremental) "NVD: inkrementelle Aktualisierung seit ${Instant.ofEpochMilli(last!!)}" else "NVD: vollständige Aktualisierung (kann ohne API-Schlüssel 10–20 Minuten dauern)")
        var total = 0
        products.forEachIndexed { pi, p ->
            for (cpe in p.cpes) {
                var start = 0
                do {
                    val match = "cpe:2.3:$cpe"
                    var url = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=" + URLEncoder.encode(match, "UTF-8") + "&resultsPerPage=500&startIndex=$start"
                    if (incremental) {
                        val from = Instant.ofEpochMilli(last!!).minus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS).toString().replace("Z", ".000Z")
                        val to = now.truncatedTo(ChronoUnit.SECONDS).toString().replace("Z", ".000Z")
                        url += "&lastModStartDate=" + URLEncoder.encode(from, "UTF-8") + "&lastModEndDate=" + URLEncoder.encode(to, "UTF-8")
                    }
                    val page = json.parseToJsonElement(getText(url)).jsonObject
                    val totalResults = page["totalResults"]?.jsonPrimitive?.intOrNull ?: 0
                    val vulns = page["vulnerabilities"]?.jsonArray.orEmpty()
                    val (cves, matches) = parseNvd(vulns, p.id, cpe)
                    db.withTransaction {
                        db.cve().insertCves(cves)
                        cves.forEach { db.cve().deleteMatchesFor(it.id, p.id) }
                        matches.chunked(900).forEach { db.cve().insertMatches(it) }
                    }
                    total += cves.size
                    start += vulns.size
                    _state.value = _state.value.copy(progress = 0.1f + 0.7f * (pi + 1) / products.size, step = "NVD: ${p.name} – $start/$totalResults")
                    delay(delayMs)
                } while (vulns.isNotEmpty() && start < totalResults)
            }
        }
        db.meta().put(MetaEntity(CveRepository.META_NVD_UPDATE, now.toEpochMilli().toString()))
        log("NVD: $total CVE-Datensätze aktualisiert")
    }

    private suspend fun parseNvd(vulns: List<JsonElement>, productId: String, cpe: String): Pair<List<CveEntity>, List<CveMatchEntity>> {
        val cves = ArrayList<CveEntity>()
        val matches = ArrayList<CveMatchEntity>()
        val wanted = cpe.lowercase()
        for (v in vulns) {
            val c = v.jsonObject["cve"]?.jsonObject ?: continue
            fun s(o: JsonObject?, k: String) = o?.get(k)?.jsonPrimitive?.contentOrNull
            val id = s(c, "id") ?: continue
            if (s(c, "vulnStatus") == "Rejected") continue
            val desc = c["descriptions"]?.jsonArray?.firstOrNull { s(it.jsonObject, "lang") == "en" }?.let { s(it.jsonObject, "value") } ?: ""
            var score: Double? = null; var ver: String? = null; var vector: String? = null; var sev: String? = null
            val metrics = c["metrics"]?.jsonObject
            for (key in listOf("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")) {
                val arr = metrics?.get(key)?.jsonArray ?: continue
                val m = (arr.firstOrNull { s(it.jsonObject, "type") == "Primary" } ?: arr.firstOrNull())?.jsonObject ?: continue
                val data = m["cvssData"]?.jsonObject
                score = data?.get("baseScore")?.jsonPrimitive?.doubleOrNull
                ver = s(data, "version"); vector = s(data, "vectorString")
                sev = s(data, "baseSeverity") ?: s(m, "baseSeverity")
                break
            }
            val cwes = c["weaknesses"]?.jsonArray?.flatMap { w -> w.jsonObject["description"]?.jsonArray.orEmpty().mapNotNull { s(it.jsonObject, "value") } }
                ?.filter { it.startsWith("CWE-") }?.distinct().orEmpty()
            val refs = c["references"]?.jsonArray?.mapNotNull { r ->
                val o = r.jsonObject
                val u = s(o, "url") ?: return@mapNotNull null
                RefJson(u, o["tags"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty())
            }.orEmpty().sortedByDescending { it.t.size }.distinctBy { it.u }.take(20)
            val existing = db.cve().cve(id)
            for (conf in c["configurations"]?.jsonArray.orEmpty()) {
                val co = conf.jsonObject
                val nodes = co["nodes"]?.jsonArray.orEmpty()
                val isAnd = s(co, "operator") == "AND"
                val platforms = if (isAnd) nodes.flatMap { n -> n.jsonObject["cpeMatch"]?.jsonArray.orEmpty() }
                    .filter { it.jsonObject["vulnerable"]?.jsonPrimitive?.booleanOrNull == false }.mapNotNull { s(it.jsonObject, "criteria")?.removePrefix("cpe:2.3:")?.split(':')?.take(3)?.joinToString(":") }.distinct().take(5) else emptyList()
                for (n in nodes) for (m in n.jsonObject["cpeMatch"]?.jsonArray.orEmpty()) {
                    val mo = m.jsonObject
                    if (mo["vulnerable"]?.jsonPrimitive?.booleanOrNull != true) continue
                    val crit = s(mo, "criteria") ?: continue
                    val parts = splitCpe(crit)
                    if (parts.size < 6) continue
                    if ("${parts[2]}:${parts[3]}:${parts[4]}".lowercase() != wanted) continue
                    val vv = parts[5]
                    if (vv == "-") continue
                    val uu = parts.getOrNull(6)?.takeIf { it != "*" && it != "-" }
                    matches += CveMatchEntity(cveId = id, productId = productId, cpe = cpe, version = vv, updateVal = uu,
                        si = s(mo, "versionStartIncluding"), se = s(mo, "versionStartExcluding"), ei = s(mo, "versionEndIncluding"), ee = s(mo, "versionEndExcluding"),
                        ctx = if (platforms.isNotEmpty()) "nur in Kombination mit: ${platforms.joinToString()}" else null)
                }
            }
            cves += CveEntity(id, s(c, "published")?.take(10), s(c, "lastModified")?.take(10), desc, score, ver, vector, sev, cwes.joinToString(","),
                json.encodeToString(ListSerializer(RefJson.serializer()), refs), existing?.edb ?: "", existing?.epss, existing?.epssPercentile, "nvd")
        }
        return cves to matches
    }

    /** Splits a CPE 2.3 formatted string honouring backslash escapes. Index 0 = "cpe", 1 = "2.3", 2 = part, … */
    private fun splitCpe(s: String): List<String> {
        val out = ArrayList<String>(); val sb = StringBuilder(); var i = 0
        while (i < s.length) {
            val ch = s[i]
            when {
                ch == '\\' && i + 1 < s.length -> { sb.append(ch).append(s[i + 1]); i += 2; continue }
                ch == ':' -> { out += sb.toString(); sb.setLength(0) }
                else -> sb.append(ch)
            }
            i++
        }
        out += sb.toString()
        return out
    }

    // -------------------------------------------------------------------------------------------------- EPSS
    suspend fun updateEpss() {
        log("FIRST EPSS-Werte werden geladen …")
        val ids = (db.cve().allIds()).toHashSet()
        val c = open("https://epss.cyentia.com/epss_scores-current.csv.gz", "*/*", 180_000)
        var date: String? = null
        var updated = 0
        val batch = ArrayList<Triple<String, Double, Double>>()
        suspend fun flush() { if (batch.isEmpty()) return; db.withTransaction { batch.forEach { (id, e, p) -> db.cve().updateEpss(id, e, p) } }; updated += batch.size; batch.clear() }
        val code = c.responseCode
        if (code !in 200..299) throw java.io.IOException("HTTP $code")
        BufferedReader(InputStreamReader(GZIPInputStream(c.inputStream, 65536), Charsets.UTF_8)).use { r ->
            while (true) {
                val line = r.readLine() ?: break
                if (line.startsWith("#")) { date = Regex("score_date:([0-9-]+)").find(line)?.groupValues?.get(1); continue }
                if (line.startsWith("cve,")) continue
                val p = line.split(',')
                if (p.size < 3 || p[0] !in ids) continue
                batch += Triple(p[0], p[1].toDoubleOrNull() ?: continue, p[2].toDoubleOrNull() ?: continue)
                if (batch.size >= 1000) flush()
            }
        }
        flush()
        date?.let { db.meta().put(MetaEntity(CveRepository.META_EPSS_DATE, it)) }
        log("EPSS: $updated Werte aktualisiert (Stand ${date ?: "?"})")
    }

    // -------------------------------------------------------------------------------------------- Exploit-DB
    suspend fun updateExploitDb() {
        log("Exploit-DB-Index wird geladen (nur Referenz-IDs) …")
        val ids = db.cve().allIds().toHashSet()
        val c = open("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", "text/csv", 180_000)
        val map = HashMap<String, MutableSet<Int>>()
        BufferedReader(InputStreamReader(stream(c), Charsets.UTF_8)).use { r ->
            val header = parseCsvLine(r.readLine() ?: return)
            val idIdx = header.indexOf("id"); val codesIdx = header.indexOf("codes")
            if (idIdx < 0 || codesIdx < 0) throw java.io.IOException("Unbekanntes CSV-Format")
            while (true) {
                val line = r.readLine() ?: break
                val f = parseCsvLine(line)
                val edb = f.getOrNull(idIdx)?.toIntOrNull() ?: continue
                f.getOrNull(codesIdx)?.split(';')?.map { it.trim() }?.filter { it.startsWith("CVE-") && it in ids }?.forEach { map.getOrPut(it) { sortedSetOf() } += edb }
            }
        }
        db.withTransaction { map.forEach { (cve, e) -> db.cve().updateEdb(cve, e.sorted().joinToString(",")) } }
        db.meta().put(MetaEntity(CveRepository.META_EDB_UPDATE, System.currentTimeMillis().toString()))
        log("Exploit-DB: ${map.size} CVEs mit Exploit-Referenzen")
    }

    private fun parseCsvLine(line: String): List<String> {
        val out = ArrayList<String>(); val sb = StringBuilder(); var q = false; var i = 0
        while (i < line.length) {
            val ch = line[i]
            when {
                q && ch == '"' && i + 1 < line.length && line[i + 1] == '"' -> { sb.append('"'); i++ }
                ch == '"' -> q = !q
                ch == ',' && !q -> { out += sb.toString(); sb.setLength(0) }
                else -> sb.append(ch)
            }
            i++
        }
        out += sb.toString()
        return out
    }

    // ------------------------------------------------------------------------------------ on-demand enrichment
    suspend fun enrich(cveId: String, force: Boolean = false): Enrichment = withContext(Dispatchers.IO) {
        require(Regex("^CVE-\\d{4}-\\d{4,7}$").matches(cveId))
        if (!force) db.cve().enrichment(cveId)?.let { cached ->
            if (System.currentTimeMillis() - cached.fetchedAt < 7 * 86_400_000L) return@withContext json.decodeFromString(Enrichment.serializer(), cached.json)
        }
        val errors = ArrayList<String>()
        var title: String? = null; var desc: String? = null; var cna: String? = null; var refs = emptyList<String>()
        runCatching {
            val o = json.parseToJsonElement(getText("https://cveawg.mitre.org/api/cve/$cveId", 1)).jsonObject
            val cnaObj = o["containers"]?.jsonObject?.get("cna")?.jsonObject
            title = cnaObj?.get("title")?.jsonPrimitive?.contentOrNull
            desc = cnaObj?.get("descriptions")?.jsonArray?.firstOrNull { it.jsonObject["lang"]?.jsonPrimitive?.contentOrNull?.startsWith("en") == true }?.jsonObject?.get("value")?.jsonPrimitive?.contentOrNull
            cna = cnaObj?.get("providerMetadata")?.jsonObject?.get("shortName")?.jsonPrimitive?.contentOrNull
            refs = cnaObj?.get("references")?.jsonArray?.mapNotNull { it.jsonObject["url"]?.jsonPrimitive?.contentOrNull }.orEmpty().take(20)
        }.onFailure { errors += "MITRE: ${it.message}" }
        val ghsa = runCatching {
            (json.parseToJsonElement(getText("https://api.github.com/advisories?cve_id=$cveId&per_page=10", 1)) as JsonArray).map { a ->
                val o = a.jsonObject
                GhsaItem(
                    id = o["ghsa_id"]?.jsonPrimitive?.contentOrNull ?: "?",
                    summary = o["summary"]?.jsonPrimitive?.contentOrNull ?: "",
                    severity = o["severity"]?.jsonPrimitive?.contentOrNull,
                    url = o["html_url"]?.jsonPrimitive?.contentOrNull ?: "https://github.com/advisories",
                    packages = o["vulnerabilities"]?.jsonArray?.mapNotNull { v ->
                        val vo = v.jsonObject
                        val pkg = vo["package"]?.jsonObject
                        val name = pkg?.get("name")?.jsonPrimitive?.contentOrNull ?: return@mapNotNull null
                        val eco = pkg["ecosystem"]?.jsonPrimitive?.contentOrNull ?: ""
                        val range = vo["vulnerable_version_range"]?.jsonPrimitive?.contentOrNull ?: ""
                        val fixed = (vo["first_patched_version"] as? JsonObject)?.get("identifier")?.jsonPrimitive?.contentOrNull
                            ?: (vo["first_patched_version"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                        "$eco/$name $range${fixed?.let { " → behoben in $it" } ?: ""}"
                    }.orEmpty(),
                )
            }
        }.getOrElse { errors += "GitHub: ${it.message}"; emptyList() }
        var osvAffected = emptyList<String>(); var aliases = emptyList<String>()
        runCatching {
            val o = json.parseToJsonElement(getText("https://api.osv.dev/v1/vulns/$cveId", 1)).jsonObject
            aliases = o["aliases"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
            osvAffected = o["affected"]?.jsonArray?.mapNotNull { a -> osvLine(a) }.orEmpty().take(30)
        }.onFailure { errors += "OSV: ${it.message}" }
        val result = Enrichment(cveId, title, desc, cna, refs, ghsa, osvAffected, aliases, errors, System.currentTimeMillis())
        db.cve().putEnrichment(EnrichmentEntity(cveId, json.encodeToString(Enrichment.serializer(), result), result.fetchedAt))
        audit.log(AuditLogger.DB, "Online-Anreicherung für $cveId abgerufen", errors.joinToString().ifEmpty { null }, errors.size < 3)
        result
    }

    private fun osvLine(a: JsonElement): String? {
        val o = a.jsonObject
        val pkg = o["package"]?.jsonObject ?: return null
        val name = pkg["name"]?.jsonPrimitive?.contentOrNull ?: return null
        val eco = pkg["ecosystem"]?.jsonPrimitive?.contentOrNull ?: ""
        val fixed = o["ranges"]?.jsonArray?.flatMap { r -> r.jsonObject["events"]?.jsonArray.orEmpty() }
            ?.mapNotNull { it.jsonObject["fixed"]?.jsonPrimitive?.contentOrNull }?.distinct()?.take(3).orEmpty()
        return "$eco: $name${if (fixed.isNotEmpty()) " – behoben in ${fixed.joinToString()}" else ""}"
    }
}
