package com.netsentinel.core.cve

import com.netsentinel.core.model.Tri

/** Parsed CVSS base metrics (v2, v3.x and v4.0 vectors are supported). */
data class CvssMetrics(
    val version: String,
    val attackVector: String?,      // N, A, L, P
    val attackComplexity: String?,  // L, H
    val privilegesRequired: String?, // N, L, H   (v2: Au N/S/M mapped to N/L/H)
    val userInteraction: String?,   // N, R (v4: N, P, A)
    val scopeChanged: Boolean?,
    val confidentiality: String?,   // N, L, H (v2: N, P, C)
    val integrity: String?,
    val availability: String?,
    val attackRequirements: String? = null, // v4 AT
) {
    val remote: Tri
        get() = when (attackVector) {
            "N", "A" -> Tri.YES
            "L", "P" -> Tri.NO
            else -> Tri.UNKNOWN
        }
    val authRequired: Tri
        get() = when (privilegesRequired) {
            "N" -> Tri.NO
            "L", "H" -> Tri.YES
            else -> Tri.UNKNOWN
        }
    val userInteractionRequired: Tri
        get() = when (userInteraction) {
            "N" -> Tri.NO
            "R", "P", "A" -> Tri.YES
            else -> Tri.UNKNOWN
        }

    fun attackVectorLabel(): String = when (attackVector) {
        "N" -> "Netzwerk (aus der Ferne, ggf. auch aus dem Internet, falls erreichbar)"
        "A" -> "Benachbartes Netz (gleiches LAN/WLAN-Segment)"
        "L" -> "Lokal (Zugriff auf das Gerät erforderlich)"
        "P" -> "Physisch (direkter Gerätezugriff)"
        else -> "unbekannt"
    }

    companion object {
        fun parse(vector: String?): CvssMetrics? {
            if (vector.isNullOrBlank()) return null
            val parts = vector.split('/').mapNotNull { p ->
                val i = p.indexOf(':')
                if (i <= 0) null else p.substring(0, i) to p.substring(i + 1)
            }.toMap()
            return when {
                vector.startsWith("CVSS:4") -> CvssMetrics(
                    version = "4.0",
                    attackVector = parts["AV"], attackComplexity = parts["AC"], privilegesRequired = parts["PR"],
                    userInteraction = parts["UI"], scopeChanged = (parts["SC"] ?: "N") != "N" || (parts["SI"] ?: "N") != "N",
                    confidentiality = parts["VC"], integrity = parts["VI"], availability = parts["VA"], attackRequirements = parts["AT"],
                )
                vector.startsWith("CVSS:3") -> CvssMetrics(
                    version = vector.substringAfter("CVSS:").substringBefore('/'),
                    attackVector = parts["AV"], attackComplexity = parts["AC"], privilegesRequired = parts["PR"],
                    userInteraction = parts["UI"], scopeChanged = parts["S"] == "C",
                    confidentiality = parts["C"], integrity = parts["I"], availability = parts["A"],
                )
                parts.containsKey("Au") -> CvssMetrics(
                    version = "2.0",
                    attackVector = parts["AV"], attackComplexity = parts["AC"]?.let { if (it == "M") "H" else it },
                    privilegesRequired = when (parts["Au"]) { "N" -> "N"; "S" -> "L"; "M" -> "H"; else -> null },
                    userInteraction = null, scopeChanged = null,
                    confidentiality = mapV2(parts["C"]), integrity = mapV2(parts["I"]), availability = mapV2(parts["A"]),
                )
                else -> null
            }
        }

        private fun mapV2(v: String?) = when (v) { "N" -> "N"; "P" -> "L"; "C" -> "H"; else -> null }
    }
}
