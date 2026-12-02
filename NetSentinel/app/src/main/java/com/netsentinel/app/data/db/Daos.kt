package com.netsentinel.app.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanDao {
    @Insert
    suspend fun insert(scan: ScanEntity): Long

    @Query("UPDATE scans SET snapshot = :snapshot, score = :score, findings = :findings WHERE id = :id")
    suspend fun updateSnapshot(id: Long, snapshot: ByteArray, score: Int?, findings: Int)

    @Query("SELECT id, startedAt, finishedAt, mode, status, scope, score, coverage, devices, openPorts, findings, criticalCves, kevCount, networkLabel, label FROM scans ORDER BY startedAt DESC")
    fun observeSummaries(): Flow<List<ScanSummary>>

    @Query("SELECT id, startedAt, finishedAt, mode, status, scope, score, coverage, devices, openPorts, findings, criticalCves, kevCount, networkLabel, label FROM scans ORDER BY startedAt DESC")
    suspend fun summaries(): List<ScanSummary>

    @Query("SELECT * FROM scans WHERE id = :id")
    suspend fun get(id: Long): ScanEntity?

    @Query("SELECT * FROM scans WHERE mode != 'PASSIVE' ORDER BY startedAt DESC LIMIT 1")
    suspend fun latest(): ScanEntity?

    @Query("SELECT * FROM scans WHERE startedAt < :before AND mode != 'PASSIVE' ORDER BY startedAt DESC LIMIT 1")
    suspend fun previous(before: Long): ScanEntity?

    @Query("DELETE FROM scans WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("DELETE FROM scans")
    suspend fun deleteAll()

    @Query("UPDATE scans SET label = :label WHERE id = :id")
    suspend fun setLabel(id: Long, label: String?)
}

@Dao
interface KnownDeviceDao {
    @Upsert
    suspend fun upsert(list: List<KnownDeviceEntity>)

    @Query("SELECT * FROM known_devices")
    suspend fun all(): List<KnownDeviceEntity>

    @Query("SELECT * FROM known_devices")
    fun observe(): Flow<List<KnownDeviceEntity>>

    @Query("SELECT key FROM known_devices")
    suspend fun keys(): List<String>

    @Query("UPDATE known_devices SET label = :label WHERE key = :key")
    suspend fun setLabel(key: String, label: String?)

    @Query("UPDATE known_devices SET trusted = :trusted WHERE key = :key")
    suspend fun setTrusted(key: String, trusted: Boolean)

    @Query("DELETE FROM known_devices")
    suspend fun deleteAll()
}

@Dao
interface FindingStateDao {
    @Upsert
    suspend fun upsert(s: FindingStateEntity)

    @Query("SELECT * FROM finding_states")
    suspend fun all(): List<FindingStateEntity>

    @Query("SELECT * FROM finding_states")
    fun observe(): Flow<List<FindingStateEntity>>

    @Query("DELETE FROM finding_states WHERE findingId = :id")
    suspend fun delete(id: String)
}

@Dao
interface AuditDao {
    @Insert
    suspend fun insert(e: AuditEntity)

    @Query("SELECT * FROM audit_log ORDER BY ts DESC LIMIT :limit")
    fun observe(limit: Int = 1000): Flow<List<AuditEntity>>

    @Query("SELECT * FROM audit_log ORDER BY ts DESC LIMIT :limit")
    suspend fun recent(limit: Int = 5000): List<AuditEntity>

    @Query("DELETE FROM audit_log WHERE ts < :before")
    suspend fun prune(before: Long)

    @Query("DELETE FROM audit_log")
    suspend fun deleteAll()
}

@Dao
interface ScopeDao {
    @Insert
    suspend fun insert(s: ScopeEntity): Long

    @Query("SELECT * FROM scopes ORDER BY confirmedAt DESC")
    fun observe(): Flow<List<ScopeEntity>>

    @Query("DELETE FROM scopes WHERE id = :id")
    suspend fun delete(id: Long)
}

@Dao
interface AuthorizationDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(a: AuthorizationEntity): Long

    @Query("SELECT * FROM authorizations ORDER BY confirmedAt DESC")
    fun observe(): Flow<List<AuthorizationEntity>>

    @Query("SELECT * FROM authorizations WHERE id = :id")
    suspend fun get(id: Long): AuthorizationEntity?

    @Query("DELETE FROM authorizations WHERE id = :id")
    suspend fun delete(id: Long)
}

@Dao
interface CveDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertCves(list: List<CveEntity>)

    @Insert
    suspend fun insertMatches(list: List<CveMatchEntity>)

    @Query("DELETE FROM cve_match WHERE cveId = :id AND productId = :productId")
    suspend fun deleteMatchesFor(id: String, productId: String)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertKev(list: List<KevEntity>)

    @Query("SELECT c.* FROM cve c WHERE c.id IN (SELECT DISTINCT cveId FROM cve_match WHERE productId = :productId)")
    suspend fun cvesForProduct(productId: String): List<CveEntity>

    @Query("SELECT * FROM cve_match WHERE productId = :productId")
    suspend fun matchesForProduct(productId: String): List<CveMatchEntity>

    @Query("SELECT * FROM cve_match WHERE cveId = :id")
    suspend fun matchesForCve(id: String): List<CveMatchEntity>

    @Query("SELECT * FROM cve WHERE id = :id")
    suspend fun cve(id: String): CveEntity?

    @Query("SELECT * FROM kev WHERE cveId = :id")
    suspend fun kev(id: String): KevEntity?

    @Query("SELECT * FROM kev WHERE cveId IN (:ids)")
    suspend fun kevFor(ids: List<String>): List<KevEntity>

    @Query("SELECT COUNT(*) FROM cve")
    suspend fun cveCount(): Int

    @Query("SELECT COUNT(*) FROM kev")
    suspend fun kevCount(): Int

    @Query("SELECT id FROM cve")
    suspend fun allIds(): List<String>

    @Query("UPDATE cve SET epss = :epss, epssPercentile = :pct WHERE id = :id")
    suspend fun updateEpss(id: String, epss: Double, pct: Double)

    @Query("UPDATE cve SET edb = :edb WHERE id = :id")
    suspend fun updateEdb(id: String, edb: String)

    @Query("DELETE FROM cve")
    suspend fun clearCves()

    @Query("DELETE FROM cve_match")
    suspend fun clearMatches()

    @Query("DELETE FROM kev")
    suspend fun clearKev()

    @Upsert
    suspend fun putEnrichment(e: EnrichmentEntity)

    @Query("SELECT * FROM cve_enrichment WHERE cveId = :id")
    suspend fun enrichment(id: String): EnrichmentEntity?
}

@Dao
interface MetaDao {
    @Upsert
    suspend fun put(m: MetaEntity)

    @Query("SELECT value FROM meta WHERE `key` = :key")
    suspend fun get(key: String): String?

    @Query("SELECT * FROM meta")
    fun observe(): Flow<List<MetaEntity>>
}
