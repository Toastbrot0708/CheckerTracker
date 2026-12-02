package com.netsentinel.app

import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.netsentinel.app.data.db.AppDatabase
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * Updating the app must keep the user's scan history: version 1 → 2 only adds the authorisations table.
 * Room validates the migrated schema against the exported schema 2.json.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = FreshTestApp::class)
class DatabaseMigrationTest {
    @get:Rule
    val helper = MigrationTestHelper(InstrumentationRegistry.getInstrumentation(), AppDatabase::class.java)

    @Test fun migrate1To2KeepsScans() {
        helper.createDatabase("migration-test", 1).apply {
            execSQL(
                "INSERT INTO scans (id, startedAt, finishedAt, mode, status, scope, score, coverage, devices, openPorts, findings, criticalCves, kevCount, networkLabel, label, snapshot) " +
                    "VALUES (7, 1700000000000, 1700000100000, 'STANDARD', 'COMPLETED', '192.168.1.0/24', 81, 95, 12, 30, 9, 1, 0, 'HomeNet', NULL, x'00')",
            )
            execSQL("INSERT INTO audit_log (ts, category, message, detail, success) VALUES (1700000000000, 'Scan', 'Scan gestartet', NULL, 1)")
            close()
        }
        val db = helper.runMigrationsAndValidate("migration-test", 2, true, AppDatabase.MIGRATION_1_2)
        db.query("SELECT id, score, networkLabel FROM scans").use { c ->
            assertEquals(1, c.count); c.moveToFirst()
            assertEquals(7L, c.getLong(0)); assertEquals(81, c.getInt(1)); assertEquals("HomeNet", c.getString(2))
        }
        db.query("SELECT COUNT(*) FROM audit_log").use { c -> c.moveToFirst(); assertEquals(1, c.getInt(0)) }
        db.execSQL("INSERT INTO authorizations (title, scope, confirmedAt) VALUES ('Muster GmbH', '10.0.0.0/24', 1700000000000)")
        db.query("SELECT title, ssid FROM authorizations").use { c -> c.moveToFirst(); assertEquals("Muster GmbH", c.getString(0)) }
        db.close()
    }
}
