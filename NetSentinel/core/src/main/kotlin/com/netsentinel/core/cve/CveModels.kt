package com.netsentinel.core.cve

import com.netsentinel.core.model.KevInfo
import com.netsentinel.core.model.Reference
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

// -------------------------------------------------------------------------------------------
// Seed file schema (assets/cvedb/seed.json.gz, produced by tools/cve-seed/build_seed.py)
// -------------------------------------------------------------------------------------------

@Serializable
data class SeedFile(
    val schemaVersion: Int = 1,
    val generatedAt: String = "",
    val sources: SeedSources = SeedSources(),
    val cves: List<SeedCve> = emptyList(),
    val kev: List<SeedKev> = emptyList(),
)

@Serializable
data class SeedSources(
    val nvd: SeedNvd? = null,
    val kev: SeedKevMeta? = null,
    val epss: SeedEpssMeta? = null,
    val exploitdb: SeedEdbMeta? = null,
)

@Serializable data class SeedNvd(val retrievedAt: String = "", val products: Map<String, Int> = emptyMap())
@Serializable data class SeedKevMeta(val catalogVersion: String = "", val dateReleased: String = "", val count: Int = 0)
@Serializable data class SeedEpssMeta(val scoreDate: String = "", val modelVersion: String = "", val count: Int = 0)
@Serializable data class SeedEdbMeta(val retrievedAt: String = "", val mappedCves: Int = 0)

@Serializable
data class SeedCve(
    val id: String,
    val pub: String? = null,
    val mod: String? = null,
    val desc: String = "",
    val cvss: Double? = null,
    val cvssVer: String? = null,
    val vector: String? = null,
    val sev: String? = null,
    val cwe: List<String> = emptyList(),
    val match: List<SeedMatch> = emptyList(),
    val refs: List<SeedRef> = emptyList(),
    val edb: List<Int> = emptyList(),
    val epss: Double? = null,
    val epssPct: Double? = null,
)

@Serializable
data class SeedMatch(
    val p: String,
    val cpe: String,
    val v: String? = "*",
    val u: String? = null,
    val si: String? = null,
    val se: String? = null,
    val ei: String? = null,
    val ee: String? = null,
    val ctx: String? = null,
)

@Serializable
data class SeedRef(val u: String, val t: List<String> = emptyList())

@Serializable
data class SeedKev(
    val cve: String,
    val vendor: String = "",
    val product: String = "",
    val name: String = "",
    val added: String = "",
    val desc: String = "",
    val action: String = "",
    val due: String? = null,
    val ransomware: String? = null,
    val notes: String? = null,
    val cwes: List<String> = emptyList(),
    val epss: Double? = null,
    val epssPct: Double? = null,
)

// -------------------------------------------------------------------------------------------
// Runtime model
// -------------------------------------------------------------------------------------------

data class CpeMatch(
    val productId: String,
    val cpe: String,
    val version: String?,
    val update: String?,
    val startIncluding: String?,
    val startExcluding: String?,
    val endIncluding: String?,
    val endExcluding: String?,
    val context: String?,
) {
    val isRange: Boolean get() = startIncluding != null || startExcluding != null || endIncluding != null || endExcluding != null
    val isAllVersions: Boolean get() = (version == null || version == "*") && !isRange

    fun describe(): String = when {
        !isRange && version != null && version != "*" -> "Version ${version}${update?.let { " $it" } ?: ""}"
        isAllVersions -> "alle Versionen (laut NVD)"
        else -> buildString {
            when {
                startIncluding != null -> append("≥ ").append(startIncluding)
                startExcluding != null -> append("> ").append(startExcluding)
            }
            if (isNotEmpty() && (endIncluding != null || endExcluding != null)) append(" und ")
            when {
                endExcluding != null -> append("< ").append(endExcluding)
                endIncluding != null -> append("≤ ").append(endIncluding)
            }
        }
    }

    companion object {
        fun from(m: SeedMatch) = CpeMatch(m.p, m.cpe, m.v, m.u, m.si, m.se, m.ei, m.ee, m.ctx)
    }
}

data class CveRecord(
    val id: String,
    val published: String?,
    val lastModified: String?,
    val description: String,
    val cvssScore: Double?,
    val cvssVersion: String?,
    val cvssVector: String?,
    val severity: String?,
    val cwes: List<String>,
    val matches: List<CpeMatch>,
    val references: List<Reference>,
    val exploitDbIds: List<Int>,
    val epss: Double?,
    val epssPercentile: Double?,
    val kev: KevInfo?,
) {
    val exploitReferences: List<Reference>
        get() = references.filter { r -> r.tags.any { it.equals("Exploit", true) } } +
            exploitDbIds.map { Reference("https://www.exploit-db.com/exploits/$it", "Exploit-DB EDB-ID $it", listOf("Exploit")) }

    companion object {
        fun from(c: SeedCve, kev: KevInfo?) = CveRecord(
            id = c.id, published = c.pub, lastModified = c.mod, description = c.desc, cvssScore = c.cvss,
            cvssVersion = c.cvssVer, cvssVector = c.vector, severity = c.sev, cwes = c.cwe,
            matches = c.match.map { CpeMatch.from(it) },
            references = c.refs.map { Reference(it.u, null, it.t) }, exploitDbIds = c.edb,
            epss = c.epss, epssPercentile = c.epssPct, kev = kev,
        )

        fun kevInfo(k: SeedKev) = KevInfo(
            dateAdded = k.added, name = k.name, requiredAction = k.action, dueDate = k.due,
            ransomware = k.ransomware.equals("Known", true), notes = k.notes,
        )
    }
}

data class CveDbStats(
    val cveCount: Int,
    val kevCount: Int,
    val seedGeneratedAt: String?,
    val kevCatalogVersion: String?,
    val epssDate: String?,
    val lastOnlineUpdate: Long?,
)

/** Access to the local (offline) vulnerability database. Implemented by the app (Room/SQLCipher). */
interface CveDataSource {
    suspend fun forProduct(productId: String): List<CveRecord>
    suspend fun byId(id: String): CveRecord?
    suspend fun stats(): CveDbStats
    /** Vendor security advisory page from the product catalogue. */
    fun advisoryUrl(productId: String): String?
    fun productName(productId: String): String?
}

// -------------------------------------------------------------------------------------------
// Product catalogue (assets/cvedb/products.json)
// -------------------------------------------------------------------------------------------

@Serializable
data class ProductEntry(val id: String, val name: String, val cpes: List<String>, val advisory: String? = null)

@Serializable
data class ProductCatalog(val schemaVersion: Int = 1, val products: List<ProductEntry> = emptyList()) {
    private val byId by lazy { products.associateBy { it.id } }
    fun get(id: String): ProductEntry? = byId[id]

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        fun parse(text: String): ProductCatalog = json.decodeFromString(serializer(), text)
    }
}

/** In-memory implementation (used for tests and as a fallback). */
class InMemoryCveDataSource(
    records: List<CveRecord>,
    private val catalog: ProductCatalog = ProductCatalog(),
) : CveDataSource {
    private val byProduct = records.flatMap { r -> r.matches.map { it.productId to r } }.groupBy({ it.first }, { it.second }).mapValues { (_, v) -> v.distinctBy { it.id } }
    private val byId = records.associateBy { it.id }
    override suspend fun forProduct(productId: String) = byProduct[productId].orEmpty()
    override suspend fun byId(id: String) = byId[id]
    override suspend fun stats() = CveDbStats(byId.size, byId.values.count { it.kev != null }, null, null, null, null)
    override fun advisoryUrl(productId: String) = catalog.get(productId)?.advisory
    override fun productName(productId: String) = catalog.get(productId)?.name

    companion object {
        fun fromSeed(seed: SeedFile, catalog: ProductCatalog = ProductCatalog()): InMemoryCveDataSource {
            val kev = seed.kev.associate { it.cve to CveRecord.kevInfo(it) }
            return InMemoryCveDataSource(seed.cves.map { CveRecord.from(it, kev[it.id]) }, catalog)
        }
    }
}
