package com.netsentinel.core.analysis

import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.AssessmentDepth
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.DeviceRole
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.FindingUserState
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.ScoreItem
import com.netsentinel.core.model.SecurityScore
import com.netsentinel.core.model.Severity
import kotlin.math.roundToInt

/**
 * Transparent risk model.
 *
 * Effective severity: CONFIRMED/PROBABLE findings count with their severity, POTENTIAL findings one level lower,
 * UNVERIFIABLE findings at most "low". KEV-listed vulnerabilities are never downgraded below "high".
 *
 * Security score: score = 100 × Π (1 − d_i). Every finding reduces the *remaining* score by a deduction d_i:
 *   base: critical 30 %, high 15 %, medium 6 %, low 2 %, info 0 %
 *   × certainty weight: confirmed 1.0, probable 0.75, potential 0.4, unverifiable 0.2
 *   × 1.5 if listed in CISA KEV, × 1.2 if EPSS ≥ 10 %
 *   additional CVEs on the same service count with 25 %, in total at most 50 % of the first one
 * Uncertainty: every discovered but unassessed device reduces the score by 3 % (max. 30 %) – unverified devices
 * are never treated as secure. Findings marked by the user as accepted/false positive are excluded.
 */
object RiskEngine {

    private val BASE = mapOf(Severity.CRITICAL to 0.30, Severity.HIGH to 0.15, Severity.MEDIUM to 0.06, Severity.LOW to 0.02, Severity.INFO to 0.0)

    fun effectiveSeverity(f: Finding): Severity {
        val s = f.severity
        return when (f.status) {
            AffectedStatus.CONFIRMED, AffectedStatus.PROBABLE -> s
            AffectedStatus.POTENTIAL -> if (f.kev != null) maxOf(s, Severity.HIGH).let { if (it == Severity.CRITICAL) Severity.HIGH else it } else lower(s)
            AffectedStatus.UNVERIFIABLE -> minOf(s, Severity.LOW)
            AffectedStatus.NOT_AFFECTED -> Severity.INFO
        }
    }

    private fun lower(s: Severity) = when (s) {
        Severity.CRITICAL -> Severity.HIGH
        Severity.HIGH -> Severity.MEDIUM
        Severity.MEDIUM -> Severity.LOW
        else -> s
    }

    fun priority(f: Finding): Priority {
        val sev = f.severity
        val sure = f.status == AffectedStatus.CONFIRMED || f.status == AffectedStatus.PROBABLE
        val epss = f.epss ?: 0.0
        return when {
            f.status == AffectedStatus.NOT_AFFECTED -> Priority.P4
            sure && sev == Severity.CRITICAL -> Priority.P1
            sure && sev >= Severity.HIGH && (f.kev != null || epss >= 0.3) -> Priority.P1
            f.kev != null && f.status != AffectedStatus.UNVERIFIABLE -> Priority.P2
            sure && sev == Severity.HIGH -> Priority.P2
            f.status == AffectedStatus.POTENTIAL && sev == Severity.CRITICAL -> Priority.P2
            sev >= Severity.MEDIUM && f.status != AffectedStatus.UNVERIFIABLE -> Priority.P3
            else -> Priority.P4
        }
    }

    fun deduction(f: Finding, firstOnService: Boolean): Double {
        if (f.userState == FindingUserState.ACCEPTED || f.userState == FindingUserState.FALSE_POSITIVE) return 0.0
        var d = (BASE[f.severity] ?: 0.0) * f.status.weight
        if (f.kev != null) d *= 1.5
        if ((f.epss ?: 0.0) >= 0.1) d *= 1.2
        if (f.category == FindingCategory.CVE && !firstOnService) d *= 0.25
        return d.coerceIn(0.0, 0.6)
    }

    /**
     * Assigns priority and score impact to all findings. CVE findings on the same service are weighted degressively:
     * the most severe CVE counts fully, every further CVE with 25 %, and all further CVEs of that service together
     * never deduct more than half of the first one (an outdated package is one problem that one update fixes).
     */
    fun annotate(findings: List<Finding>): List<Finding> {
        val firstDeduction = HashMap<String, Double>()
        val extraUsed = HashMap<String, Double>()
        val ordered = findings.sortedWith(compareByDescending<Finding> { it.kev != null }.thenByDescending { it.severity.rank }.thenByDescending { it.status.weight }.thenByDescending { it.cvssScore ?: 0.0 })
        return ordered.map { f ->
            val key = "${f.deviceKey}|${f.port}|${f.protocol}"
            val d = if (f.category != FindingCategory.CVE) deduction(f, true) else {
                val first = firstDeduction[key]
                if (first == null) deduction(f, true).also { firstDeduction[key] = it }
                else {
                    val cap = first * 0.5
                    val used = extraUsed[key] ?: 0.0
                    val extra = minOf(deduction(f, false), (cap - used).coerceAtLeast(0.0))
                    extraUsed[key] = used + extra
                    extra
                }
            }
            f.copy(priority = priority(f), scoreImpact = (d * 1000).roundToInt() / 10.0)
        }
    }

    fun deviceRisk(d: Device, findings: List<Finding>): RiskLevel {
        val own = findings.filter { it.deviceKey == d.key && it.userState != FindingUserState.FALSE_POSITIVE && it.category != FindingCategory.NEW_DEVICE }
        if (DeviceRole.THIS_DEVICE in d.roles && own.isEmpty()) return RiskLevel.NONE
        if (d.assessment == AssessmentDepth.DISCOVERED || (d.assessment == AssessmentDepth.PORTS && own.isEmpty())) {
            return if (own.isEmpty()) RiskLevel.UNKNOWN else RiskLevel.fromSeverity(own.maxOf { effectiveSeverity(it) })
        }
        if (own.isEmpty()) return RiskLevel.NONE
        val max = own.filter { it.userState != FindingUserState.ACCEPTED }.maxOfOrNull { effectiveSeverity(it) } ?: return RiskLevel.NONE
        return RiskLevel.fromSeverity(max)
    }

    fun score(devices: List<Device>, findings: List<Finding>): SecurityScore {
        var remaining = 1.0
        val items = ArrayList<ScoreItem>()
        val groups = findings.filter { it.scoreImpact > 0 }.groupBy { Triple(it.severity, it.status, it.kev != null) }
        for ((key, list) in groups.entries.sortedByDescending { it.key.first.rank * 10 + (it.key.second.weight * 5).toInt() }) {
            val before = remaining
            for (f in list) remaining *= (1.0 - f.scoreImpact / 100.0)
            val (sev, status, kev) = key
            items += ScoreItem(
                label = "${sev.label} · ${status.label}${if (kev) " · CISA KEV" else ""}",
                count = list.size,
                perItemPercent = list.maxOf { it.scoreImpact },
                points = ((before - remaining) * 100 * 10).roundToInt() / 10.0,
            )
        }
        val relevant = devices.filter { DeviceRole.THIS_DEVICE !in it.roles }
        val unassessed = relevant.count { it.assessment == AssessmentDepth.DISCOVERED }
        val coverage = if (relevant.isEmpty()) 0 else ((relevant.size - unassessed) * 100.0 / relevant.size).roundToInt()
        if (unassessed > 0) {
            val before = remaining
            val factor = (0.03 * unassessed).coerceAtMost(0.30)
            remaining *= (1.0 - factor)
            items += ScoreItem("Nicht geprüfte Geräte (Unsicherheitsabzug)", unassessed, 3.0, ((before - remaining) * 1000).roundToInt() / 10.0)
        }
        val value = (remaining * 100).roundToInt().coerceIn(0, 100)
        val label = when {
            relevant.isEmpty() -> "Keine Daten"
            value >= 90 -> "Gut"
            value >= 75 -> "Akzeptabel"
            value >= 50 -> "Verbesserungsbedarf"
            value >= 25 -> "Kritisch"
            else -> "Sehr kritisch"
        }
        val explanation = buildString {
            append("Score = 100 × Π(1 − Abzug je Befund). Abzüge: kritisch 30 %, hoch 15 %, mittel 6 %, niedrig 2 %; ")
            append("gewichtet nach Sicherheit der Erkennung (bestätigt 100 %, wahrscheinlich 75 %, potenziell 40 %, nicht überprüfbar 20 %), ")
            append("×1,5 bei CISA-KEV, ×1,2 bei EPSS ≥ 10 %; weitere CVEs desselben Dienstes zählen zu 25 % (zusammen max. 50 % des ersten). ")
            append("Jedes nicht geprüfte Gerät senkt den Score um 3 % (max. 30 %). Prüfabdeckung: $coverage %.")
            if (coverage < 80) append(" Der Score ist wegen geringer Prüfabdeckung nur eingeschränkt aussagekräftig.")
        }
        return SecurityScore(value, label, coverage, items, explanation)
    }
}
