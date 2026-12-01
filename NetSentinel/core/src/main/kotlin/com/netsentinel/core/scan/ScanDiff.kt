package com.netsentinel.core.scan

import com.netsentinel.core.model.Device
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.PortState
import com.netsentinel.core.model.ScanResult
import com.netsentinel.core.model.ServiceInfo
import kotlinx.serialization.Serializable

@Serializable
data class PortChange(val deviceKey: String, val deviceLabel: String, val ip: String?, val port: Int, val protocol: String, val service: String?)

@Serializable
data class ScanComparison(
    val olderId: Long,
    val newerId: Long,
    val olderDate: Long,
    val newerDate: Long,
    val newDevices: List<String>,
    val removedDevices: List<String>,
    val newOpenPorts: List<PortChange>,
    val closedPorts: List<PortChange>,
    val newFindings: List<Finding>,
    val resolvedFindings: List<Finding>,
    val newCves: List<String>,
    val resolvedCves: List<String>,
    val scoreBefore: Int?,
    val scoreAfter: Int?,
) {
    val scoreDelta: Int? get() = if (scoreBefore != null && scoreAfter != null) scoreAfter - scoreBefore else null
    val isEmpty: Boolean get() = newDevices.isEmpty() && removedDevices.isEmpty() && newOpenPorts.isEmpty() && closedPorts.isEmpty() && newFindings.isEmpty() && resolvedFindings.isEmpty()
}

/** Compares two scans (devices by stable key, ports per device, findings by fingerprint). */
object ScanDiff {

    private fun label(d: Device) = "${d.displayName} (${d.primaryAddress})"

    fun compare(older: ScanResult, newer: ScanResult): ScanComparison {
        val oldDevices = older.devices.associateBy { it.key }
        val newDevices = newer.devices.associateBy { it.key }
        fun openPorts(d: Device): Set<String> = d.services.filter { it.state == PortState.OPEN }.map { it.key }.toSet()
        fun change(d: Device, s: ServiceInfo) = PortChange(d.key, d.displayName, d.primaryAddress, s.port, s.protocol.name, s.name)
        val opened = ArrayList<PortChange>()
        val closed = ArrayList<PortChange>()
        for ((k, nd) in newDevices) {
            val od = oldDevices[k] ?: continue
            val before = openPorts(od)
            val after = openPorts(nd)
            nd.services.filter { it.state == PortState.OPEN && it.key !in before }.forEach { opened += change(nd, it) }
            od.services.filter { it.state == PortState.OPEN && it.key !in after }.forEach { closed += change(od, it) }
        }
        val oldF = older.findings.associateBy { it.id }
        val newF = newer.findings.associateBy { it.id }
        val comparableDevices = oldDevices.keys intersect newDevices.keys
        val newFindings = newer.findings.filter { it.id !in oldF }
        // a finding is only "resolved" if its device was scanned again
        val resolved = older.findings.filter { it.id !in newF && (it.deviceKey == null || it.deviceKey in comparableDevices) }
        return ScanComparison(
            olderId = older.id, newerId = newer.id, olderDate = older.startedAt, newerDate = newer.startedAt,
            newDevices = newDevices.filterKeys { it !in oldDevices }.values.map { label(it) },
            removedDevices = oldDevices.filterKeys { it !in newDevices }.values.map { label(it) },
            newOpenPorts = opened, closedPorts = closed,
            newFindings = newFindings, resolvedFindings = resolved,
            newCves = newFindings.mapNotNull { it.cveId }.distinct(),
            resolvedCves = resolved.mapNotNull { it.cveId }.distinct().filter { c -> newer.findings.none { it.cveId == c } },
            scoreBefore = older.score?.value, scoreAfter = newer.score?.value,
        )
    }
}
