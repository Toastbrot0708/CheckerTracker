package com.netsentinel.app.data.cve

import android.content.Context
import android.util.JsonReader
import android.util.JsonToken
import androidx.room.withTransaction
import com.netsentinel.app.data.db.AppDatabase
import com.netsentinel.app.data.db.CveEntity
import com.netsentinel.app.data.db.CveMatchEntity
import com.netsentinel.app.data.db.KevEntity
import com.netsentinel.app.data.db.MetaEntity
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.core.cve.CpeMatch
import com.netsentinel.core.cve.CveDataSource
import com.netsentinel.core.cve.CveDbStats
import com.netsentinel.core.cve.CveRecord
import com.netsentinel.core.cve.ProductCatalog
import com.netsentinel.core.model.KevInfo
import com.netsentinel.core.model.Reference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.InputStreamReader
import java.util.zip.GZIPInputStream

@Serializable
data class RefJson(val u: String, val t: List<String> = emptyList())

data class DbState(
    val ready: Boolean = false,
    val importing: Boolean = false,
    val progress: Float = 0f,
    val message: String = "",
    val stats: CveDbStats? = null,
)

/**
 * Local vulnerability database (Room/SQLCipher) implementing [CveDataSource].
 * On first start the bundled seed (NVD + CISA KEV + FIRST EPSS + Exploit-DB references) is imported with a
 * streaming JSON reader to keep memory usage low.
 */
class CveRepository(private val context: Context, private val db: AppDatabase, private val audit: AuditLogger) : CveDataSource {

    private val json = Json { ignoreUnknownKeys = true }
    private val importMutex = Mutex()
    private val cache = object : LinkedHashMap<String, List<CveRecord>>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, List<CveRecord>>?) = size > 24
    }
    private val _state = MutableStateFlow(DbState())
    val state: StateFlow<DbState> = _state.asStateFlow()

    val catalog: ProductCatalog by lazy {
        context.assets.open("cvedb/products.json").use { ProductCatalog.parse(it.readBytes().toString(Charsets.UTF_8)) }
    }

    // ------------------------------------------------------------------------------------------ CveDataSource
    override suspend fun forProduct(productId: String): List<CveRecord> = withContext(Dispatchers.IO) {
        synchronized(cache) { cache[productId] }?.let { return@withContext it }
        val cves = db.cve().cvesForProduct(productId)
        if (cves.isEmpty()) return@withContext emptyList()
        val matches = db.cve().matchesForProduct(productId).groupBy { it.cveId }
        val kev = cves.map { it.id }.chunked(500).flatMap { db.cve().kevFor(it) }.associateBy { it.cveId }
        val list = cves.map { toRecord(it, matches[it.id].orEmpty(), kev[it.id]) }
        synchronized(cache) { cache[productId] = list }
        list
    }

    override suspend fun byId(id: String): CveRecord? = withContext(Dispatchers.IO) {
        val c = db.cve().cve(id) ?: return@withContext null
        toRecord(c, db.cve().matchesForCve(id), db.cve().kev(id))
    }

    override suspend fun stats(): CveDbStats = withContext(Dispatchers.IO) {
        CveDbStats(
            cveCount = db.cve().cveCount(),
            kevCount = db.cve().kevCount(),
            seedGeneratedAt = db.meta().get(META_SEED),
            kevCatalogVersion = db.meta().get(META_KEV_VERSION),
            epssDate = db.meta().get(META_EPSS_DATE),
            lastOnlineUpdate = db.meta().get(META_NVD_UPDATE)?.toLongOrNull(),
        )
    }

    override fun advisoryUrl(productId: String): String? = catalog.get(productId)?.advisory
    override fun productName(productId: String): String? = catalog.get(productId)?.name

    fun invalidateCache() = synchronized(cache) { cache.clear() }

    private fun toRecord(c: CveEntity, matches: List<CveMatchEntity>, kev: KevEntity?): CveRecord = CveRecord(
        id = c.id, published = c.published, lastModified = c.lastModified, description = c.description, cvssScore = c.cvss,
        cvssVersion = c.cvssVersion, cvssVector = c.vector, severity = c.severity,
        cwes = c.cwes.split(',').filter { it.isNotBlank() },
        matches = matches.map { CpeMatch(it.productId, it.cpe, it.version, it.updateVal, it.si, it.se, it.ei, it.ee, it.ctx) },
        references = runCatching { json.decodeFromString<List<RefJson>>(c.refsJson) }.getOrDefault(emptyList()).map { Reference(it.u, null, it.t) },
        exploitDbIds = c.edb.split(',').mapNotNull { it.trim().toIntOrNull() },
        epss = c.epss, epssPercentile = c.epssPercentile,
        kev = kev?.let { KevInfo(it.added, it.name, it.action, it.due, it.ransomware.equals("Known", true), it.notes) },
    )

    // ------------------------------------------------------------------------------------------ seed import
    /** Imports the bundled seed if the database is empty or the bundled seed is newer. */
    suspend fun ensureSeeded() = importMutex.withLock {
        withContext(Dispatchers.IO) {
            val bundled = readSeedGeneratedAt()
            val installed = db.meta().get(META_SEED)
            val count = db.cve().cveCount()
            if (count > 0 && installed != null && (bundled == null || installed >= bundled)) {
                _state.value = DbState(ready = true, stats = stats())
                return@withContext
            }
            importSeed()
        }
    }

    private fun readSeedGeneratedAt(): String? = runCatching {
        JsonReader(InputStreamReader(GZIPInputStream(context.assets.open("cvedb/seed.json.gz")), Charsets.UTF_8)).use { r ->
            r.beginObject()
            while (r.hasNext()) {
                if (r.nextName() == "generatedAt") return@use r.nextString() else r.skipValue()
            }
            null
        }
    }.getOrNull()

    private suspend fun importSeed() {
        _state.value = DbState(importing = true, message = "Offline-Schwachstellendatenbank wird eingerichtet …")
        val started = System.currentTimeMillis()
        var imported = 0
        var generatedAt: String? = null
        var kevVersion: String? = null
        var epssDate: String? = null
        try {
            db.withTransaction {
                db.cve().clearMatches(); db.cve().clearCves(); db.cve().clearKev()
            }
            JsonReader(InputStreamReader(GZIPInputStream(context.assets.open("cvedb/seed.json.gz"), 65536), Charsets.UTF_8)).use { r ->
                r.beginObject()
                while (r.hasNext()) {
                    when (r.nextName()) {
                        "generatedAt" -> generatedAt = r.nextString()
                        "sources" -> {
                            r.beginObject()
                            while (r.hasNext()) {
                                when (r.nextName()) {
                                    "kev" -> { r.beginObject(); while (r.hasNext()) { if (r.nextName() == "catalogVersion") kevVersion = r.nextString() else r.skipValue() }; r.endObject() }
                                    "epss" -> { r.beginObject(); while (r.hasNext()) { if (r.nextName() == "scoreDate") epssDate = r.nextString() else r.skipValue() }; r.endObject() }
                                    else -> r.skipValue()
                                }
                            }
                            r.endObject()
                        }
                        "cves" -> {
                            r.beginArray()
                            val batchC = ArrayList<CveEntity>(400)
                            val batchM = ArrayList<CveMatchEntity>(4000)
                            while (r.hasNext()) {
                                val (c, m) = readSeedCve(r)
                                batchC += c; batchM += m
                                if (batchC.size >= 400) {
                                    flush(batchC, batchM); imported += batchC.size; batchC.clear(); batchM.clear()
                                    _state.value = _state.value.copy(progress = (imported / 7000f).coerceAtMost(0.95f), message = "$imported CVEs importiert …")
                                }
                            }
                            r.endArray()
                            if (batchC.isNotEmpty()) { flush(batchC, batchM); imported += batchC.size }
                        }
                        "kev" -> {
                            r.beginArray()
                            val list = ArrayList<KevEntity>()
                            while (r.hasNext()) list += readSeedKev(r)
                            r.endArray()
                            list.chunked(500).forEach { db.cve().insertKev(it) }
                        }
                        else -> r.skipValue()
                    }
                }
                r.endObject()
            }
            db.meta().put(MetaEntity(META_SEED, generatedAt ?: "unbekannt"))
            kevVersion?.let { db.meta().put(MetaEntity(META_KEV_VERSION, it)) }
            epssDate?.let { db.meta().put(MetaEntity(META_EPSS_DATE, it)) }
            invalidateCache()
            audit.log(AuditLogger.DB, "Offline-CVE-Datenbank importiert: $imported CVEs (Stand $generatedAt) in ${(System.currentTimeMillis() - started) / 1000} s")
            _state.value = DbState(ready = true, stats = stats(), message = "Datenbank bereit")
        } catch (e: Exception) {
            audit.log(AuditLogger.DB, "Import der CVE-Datenbank fehlgeschlagen", e.message, success = false)
            _state.value = DbState(ready = false, message = "Import fehlgeschlagen: ${e.message}")
        }
    }

    private suspend fun flush(c: List<CveEntity>, m: List<CveMatchEntity>) {
        db.withTransaction {
            db.cve().insertCves(c)
            m.chunked(900).forEach { db.cve().insertMatches(it) }
        }
    }

    private fun JsonReader.nextStringOrNull(): String? = if (peek() == JsonToken.NULL) { nextNull(); null } else nextString()
    private fun JsonReader.nextDoubleOrNull(): Double? = if (peek() == JsonToken.NULL) { nextNull(); null } else nextDouble()

    private fun readStringArray(r: JsonReader): List<String> {
        if (r.peek() == JsonToken.NULL) { r.nextNull(); return emptyList() }
        val out = ArrayList<String>(); r.beginArray(); while (r.hasNext()) r.nextStringOrNull()?.let { out += it }; r.endArray(); return out
    }

    private fun readSeedCve(r: JsonReader): Pair<CveEntity, List<CveMatchEntity>> {
        var id = ""; var pub: String? = null; var mod: String? = null; var desc = ""; var cvss: Double? = null; var ver: String? = null
        var vector: String? = null; var sev: String? = null; var cwe = emptyList<String>(); var epss: Double? = null; var pct: Double? = null
        val matches = ArrayList<CveMatchEntity>(); val refs = ArrayList<RefJson>(); val edb = ArrayList<Int>()
        r.beginObject()
        while (r.hasNext()) {
            when (r.nextName()) {
                "id" -> id = r.nextString()
                "pub" -> pub = r.nextStringOrNull()
                "mod" -> mod = r.nextStringOrNull()
                "desc" -> desc = r.nextStringOrNull() ?: ""
                "cvss" -> cvss = r.nextDoubleOrNull()
                "cvssVer" -> ver = r.nextStringOrNull()
                "vector" -> vector = r.nextStringOrNull()
                "sev" -> sev = r.nextStringOrNull()
                "cwe" -> cwe = readStringArray(r)
                "epss" -> epss = r.nextDoubleOrNull()
                "epssPct" -> pct = r.nextDoubleOrNull()
                "edb" -> { r.beginArray(); while (r.hasNext()) edb += r.nextInt(); r.endArray() }
                "refs" -> {
                    r.beginArray()
                    while (r.hasNext()) {
                        var u = ""; var t = emptyList<String>()
                        r.beginObject(); while (r.hasNext()) when (r.nextName()) { "u" -> u = r.nextString(); "t" -> t = readStringArray(r); else -> r.skipValue() }; r.endObject()
                        if (u.isNotEmpty()) refs += RefJson(u, t)
                    }
                    r.endArray()
                }
                "match" -> {
                    r.beginArray()
                    while (r.hasNext()) {
                        var p = ""; var cpe = ""; var v: String? = null; var u: String? = null; var si: String? = null; var se: String? = null
                        var ei: String? = null; var ee: String? = null; var ctx: String? = null
                        r.beginObject()
                        while (r.hasNext()) when (r.nextName()) {
                            "p" -> p = r.nextString(); "cpe" -> cpe = r.nextString(); "v" -> v = r.nextStringOrNull(); "u" -> u = r.nextStringOrNull()
                            "si" -> si = r.nextStringOrNull(); "se" -> se = r.nextStringOrNull(); "ei" -> ei = r.nextStringOrNull(); "ee" -> ee = r.nextStringOrNull()
                            "ctx" -> ctx = r.nextStringOrNull(); else -> r.skipValue()
                        }
                        r.endObject()
                        matches += CveMatchEntity(cveId = id, productId = p, cpe = cpe, version = v, updateVal = u, si = si, se = se, ei = ei, ee = ee, ctx = ctx)
                    }
                    r.endArray()
                }
                else -> r.skipValue()
            }
        }
        r.endObject()
        val fixed = matches.map { it.copy(cveId = id) }
        return CveEntity(id, pub, mod, desc, cvss, ver, vector, sev, cwe.joinToString(","), json.encodeToString(kotlinx.serialization.builtins.ListSerializer(RefJson.serializer()), refs),
            edb.joinToString(","), epss, pct, "seed") to fixed
    }

    private fun readSeedKev(r: JsonReader): KevEntity {
        var cve = ""; var vendor = ""; var product = ""; var name = ""; var added = ""; var desc = ""; var action = ""
        var due: String? = null; var ransomware: String? = null; var notes: String? = null; var epss: Double? = null
        r.beginObject()
        while (r.hasNext()) when (r.nextName()) {
            "cve" -> cve = r.nextString(); "vendor" -> vendor = r.nextStringOrNull() ?: ""; "product" -> product = r.nextStringOrNull() ?: ""
            "name" -> name = r.nextStringOrNull() ?: ""; "added" -> added = r.nextStringOrNull() ?: ""; "desc" -> desc = r.nextStringOrNull() ?: ""
            "action" -> action = r.nextStringOrNull() ?: ""; "due" -> due = r.nextStringOrNull(); "ransomware" -> ransomware = r.nextStringOrNull()
            "notes" -> notes = r.nextStringOrNull(); "epss" -> epss = r.nextDoubleOrNull(); else -> r.skipValue()
        }
        r.endObject()
        return KevEntity(cve, vendor, product, name, added, desc, action, due, ransomware, notes, epss)
    }

    suspend fun kevEntry(id: String) = db.cve().kev(id)

    companion object {
        const val META_SEED = "seed.generatedAt"
        const val META_KEV_VERSION = "kev.catalogVersion"
        const val META_EPSS_DATE = "epss.date"
        const val META_NVD_UPDATE = "nvd.lastUpdate"
        const val META_EDB_UPDATE = "edb.lastUpdate"
    }
}
