package com.netsentinel.core.wireless

import kotlinx.serialization.Serializable

/**
 * Result of the *passive* environment analysis. Observations about third-party networks or devices are facts any
 * receiver can see (beacons, advertisements) – they are not vulnerability findings and never lead to active tests.
 */
@Serializable
enum class ObsLevel(val label: String, val rank: Int) {
    INFO("Info", 0),
    LOW("Niedrig", 1),
    MEDIUM("Mittel", 2),
    HIGH("Hoch", 3),
}

@Serializable
data class EnvObservation(
    val level: ObsLevel,
    val title: String,
    val detail: String,
    val advice: String? = null,
    /** Stable key, e.g. "wifi.open", to group and filter observations. */
    val code: String = "",
)

/** How sure a heuristic classification is. */
@Serializable
enum class Confidence(val label: String, val rank: Int) {
    LOW("Indiz", 0),
    MEDIUM("wahrscheinlich", 1),
    HIGH("sicher erkannt", 2),
}
