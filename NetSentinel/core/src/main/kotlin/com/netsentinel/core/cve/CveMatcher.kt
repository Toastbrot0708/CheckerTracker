package com.netsentinel.core.cve

import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.util.Versions

/** A product + version detected on a service, prepared for CVE matching. */
data class DetectedProduct(
    val productId: String,
    val productName: String,
    /** Version as reported (e.g. "8.9p1" or "8.0.32-0ubuntu0.20.04.2"). */
    val rawVersion: String,
    /** Distribution/vendor packaging hint (e.g. "Ubuntu 22.04", "Debian 11"). Implies possible backports. */
    val distroHint: String? = null,
    /** Free-text source of the version (banner, header, API). */
    val source: String,
    /** True when the version came from a reliable, unauthenticated version API (e.g. Redis INFO). */
    val authoritative: Boolean = false,
) {
    val version: String = Versions.upstream(rawVersion) ?: rawVersion
    val backportLikely: Boolean get() = distroHint != null
}

data class CveMatchResult(
    val record: CveRecord,
    val status: AffectedStatus,
    val reason: String,
    val matchedRanges: List<String>,
    val fixedVersion: String?,
)

/**
 * Matches a detected product version against NVD CPE applicability data.
 *
 * Avoiding false positives:
 *  - A distribution package (Debian/Ubuntu/RHEL…) usually contains back-ported security fixes while keeping the
 *    old upstream version number → such matches are only "potenziell betroffen".
 *  - Imprecise versions (e.g. "2.4" when the range boundary is "2.4.49") cannot be decided → "nicht ausreichend überprüfbar".
 *  - NVD entries without version bounds ("all versions") or with platform conditions → "potenziell betroffen".
 *  - OpenSSH "p1" suffixes denote the portable release, not a patch level, and are ignored for range checks.
 */
object CveMatcher {

    fun match(product: DetectedProduct, records: List<CveRecord>): List<CveMatchResult> {
        val out = ArrayList<CveMatchResult>()
        val ver = normalize(product.productId, product.version)
        val precision = Versions.precision(ver)
        if (precision == 0) return emptyList()
        for (rec in records) {
            val relevant = rec.matches.filter { it.productId == product.productId }
            if (relevant.isEmpty()) continue
            var exact: CpeMatch? = null
            var ambiguousMatch: CpeMatch? = null
            var allMatch: CpeMatch? = null
            for (cm in relevant) {
                when (evaluate(product.productId, ver, precision, cm)) {
                    Eval.HIT -> exact = cm
                    Eval.AMBIGUOUS -> if (ambiguousMatch == null) ambiguousMatch = cm
                    Eval.ALL -> if (allMatch == null) allMatch = cm
                    Eval.MISS -> {}
                }
                if (exact != null) break
            }
            val m = exact ?: ambiguousMatch ?: allMatch ?: continue
            val exactHit = exact != null
            val ambiguous = ambiguousMatch != null
            val allVersions = allMatch != null
            val fixed = relevant.mapNotNull { fixedVersionOf(it) }.filter { Versions.compare(it, ver) > 0 }.minWithOrNull { a, b -> Versions.compare(a, b) }
            val ranges = relevant.map { it.describe() }.distinct().take(6)
            val (status, reason) = when {
                exactHit && m.context != null ->
                    AffectedStatus.POTENTIAL to "Version ${product.version} liegt im betroffenen Bereich (${m.describe()}), die Schwachstelle gilt laut NVD jedoch ${m.context} – nicht verifizierbar."
                exactHit && product.backportLikely ->
                    AffectedStatus.POTENTIAL to "Upstream-Version ${product.version} liegt im betroffenen Bereich (${m.describe()}). Das Paket stammt aus ${product.distroHint}; Distributionen portieren Sicherheitskorrekturen häufig zurück (Backports), ohne die Versionsnummer zu ändern. Ohne Paket-Patchstand nicht entscheidbar."
                exactHit ->
                    AffectedStatus.PROBABLE to "Erkannte Version ${product.version} (${product.source}) liegt im laut NVD betroffenen Bereich (${m.describe()})."
                ambiguous ->
                    AffectedStatus.UNVERIFIABLE to "Die erkannte Version \"${product.version}\" ist zu ungenau, um den Bereich ${m.describe()} sicher zuzuordnen."
                allVersions ->
                    AffectedStatus.POTENTIAL to "NVD nennt für ${product.productName} keine Versionsgrenzen (alle Versionen) – Zuordnung unsicher."
                else -> continue
            }
            out += CveMatchResult(rec, status, reason, ranges, fixed)
        }
        return out
    }

    private enum class Eval { HIT, MISS, AMBIGUOUS, ALL }

    private fun normalize(productId: String, v: String): String =
        if (productId == "openssh" || productId == "dropbear") Versions.stripPortable(v) else v

    private fun evaluate(productId: String, ver: String, precision: Int, m: CpeMatch): Eval {
        if (m.isAllVersions) return Eval.ALL
        if (!m.isRange) {
            val v = m.version ?: return Eval.MISS
            val target = when {
                productId == "openssh" -> v
                m.update != null && m.update != "*" && m.update != "-" -> v + m.update
                else -> v
            }
            val targetNorm = normalize(productId, target)
            return when {
                Versions.compare(ver, targetNorm) == 0 -> Eval.HIT
                Versions.precision(targetNorm) > precision && targetNorm.startsWith("$ver.") -> Eval.AMBIGUOUS
                else -> Eval.MISS
            }
        }
        val bounds = listOfNotNull(m.startIncluding, m.startExcluding, m.endIncluding, m.endExcluding).map { normalize(productId, it) }
        val inRange = Versions.inRange(
            ver,
            m.startIncluding?.let { normalize(productId, it) }, m.startExcluding?.let { normalize(productId, it) },
            m.endIncluding?.let { normalize(productId, it) }, m.endExcluding?.let { normalize(productId, it) },
        )
        // A version is ambiguous if a boundary is more precise and shares the detected prefix (e.g. "2.4" vs "2.4.49").
        val ambiguous = bounds.any { b -> Versions.precision(b) > precision && (b == ver || b.startsWith("$ver.")) }
        return when {
            ambiguous -> Eval.AMBIGUOUS
            inRange -> Eval.HIT
            else -> Eval.MISS
        }
    }

    private fun fixedVersionOf(m: CpeMatch): String? = when {
        m.endExcluding != null -> m.endExcluding
        else -> null
    }
}
