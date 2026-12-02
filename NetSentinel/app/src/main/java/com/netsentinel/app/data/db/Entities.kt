package com.netsentinel.app.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/** Scan header + compressed JSON snapshot (encrypted at rest by SQLCipher). */
@Entity(tableName = "scans", indices = [Index("startedAt")])
data class ScanEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val startedAt: Long,
    val finishedAt: Long?,
    val mode: String,
    val status: String,
    val scope: String,
    val score: Int?,
    val coverage: Int?,
    val devices: Int,
    val openPorts: Int,
    val findings: Int,
    val criticalCves: Int,
    val kevCount: Int,
    val networkLabel: String?,
    val label: String? = null,
    @ColumnInfo(typeAffinity = ColumnInfo.BLOB) val snapshot: ByteArray,
)

/** Lightweight projection for lists (without the snapshot blob). */
data class ScanSummary(
    val id: Long,
    val startedAt: Long,
    val finishedAt: Long?,
    val mode: String,
    val status: String,
    val scope: String,
    val score: Int?,
    val coverage: Int?,
    val devices: Int,
    val openPorts: Int,
    val findings: Int,
    val criticalCves: Int,
    val kevCount: Int,
    val networkLabel: String?,
    val label: String?,
)

@Entity(tableName = "known_devices")
data class KnownDeviceEntity(
    @PrimaryKey val key: String,
    val firstSeen: Long,
    val lastSeen: Long,
    val lastIp: String?,
    val mac: String?,
    val vendor: String?,
    val type: String?,
    val label: String? = null,
    val trusted: Boolean = false,
)

@Entity(tableName = "finding_states")
data class FindingStateEntity(
    @PrimaryKey val findingId: String,
    val state: String,
    val note: String?,
    val updatedAt: Long,
)

@Entity(tableName = "audit_log", indices = [Index("ts")])
data class AuditEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long,
    val category: String,
    val message: String,
    val detail: String? = null,
    val success: Boolean = true,
)

@Entity(tableName = "scopes")
data class ScopeEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val target: String,
    val note: String?,
    val confirmedAt: Long,
)

@Entity(tableName = "cve", indices = [Index("severity")])
data class CveEntity(
    @PrimaryKey val id: String,
    val published: String?,
    val lastModified: String?,
    val description: String,
    val cvss: Double?,
    val cvssVersion: String?,
    val vector: String?,
    val severity: String?,
    val cwes: String,
    val refsJson: String,
    val edb: String,
    val epss: Double?,
    val epssPercentile: Double?,
    val source: String,
)

@Entity(tableName = "cve_match", indices = [Index("productId"), Index("cveId")])
data class CveMatchEntity(
    @PrimaryKey(autoGenerate = true) val rowId: Long = 0,
    val cveId: String,
    val productId: String,
    val cpe: String,
    val version: String?,
    val updateVal: String?,
    val si: String?,
    val se: String?,
    val ei: String?,
    val ee: String?,
    val ctx: String?,
)

@Entity(tableName = "kev")
data class KevEntity(
    @PrimaryKey val cveId: String,
    val vendor: String,
    val product: String,
    val name: String,
    val added: String,
    val description: String,
    val action: String,
    val due: String?,
    val ransomware: String?,
    val notes: String?,
    val epss: Double?,
)

@Entity(tableName = "meta")
data class MetaEntity(@PrimaryKey val key: String, val value: String)

/** Cached online enrichment (MITRE/GHSA/OSV) for a CVE. */
@Entity(tableName = "cve_enrichment")
data class EnrichmentEntity(@PrimaryKey val cveId: String, val json: String, val fetchedAt: Long)

/**
 * Documented authorisation for a security test (client, reference, scope, validity). Linked to scans via the
 * scope note, shown in reports – the written proof professional penetration tests require.
 */
@Entity(tableName = "authorizations")
data class AuthorizationEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    /** Client / owner of the network, e.g. "Muster GmbH" or "Eigenes Heimnetz". */
    val title: String,
    val contact: String? = null,
    /** Order number, ticket or contract reference. */
    val reference: String? = null,
    /** Authorised targets (CIDR, IPs, ranges), separated by line breaks or commas. */
    val scope: String,
    /** Optional Wi-Fi network the authorisation applies to. */
    val ssid: String? = null,
    val validFrom: Long? = null,
    val validUntil: Long? = null,
    val note: String? = null,
    val confirmedAt: Long,
)
