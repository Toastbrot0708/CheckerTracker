package com.netsentinel.app.data.db

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Database(
    entities = [
        ScanEntity::class, KnownDeviceEntity::class, FindingStateEntity::class, AuditEntity::class, ScopeEntity::class,
        CveEntity::class, CveMatchEntity::class, KevEntity::class, MetaEntity::class, EnrichmentEntity::class, AuthorizationEntity::class,
    ],
    version = 2,
    exportSchema = true,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun scans(): ScanDao
    abstract fun knownDevices(): KnownDeviceDao
    abstract fun findingStates(): FindingStateDao
    abstract fun audit(): AuditDao
    abstract fun scopes(): ScopeDao
    abstract fun cve(): CveDao
    abstract fun meta(): MetaDao
    abstract fun authorizations(): AuthorizationDao

    companion object {
        const val NAME = "netsentinel.db"

        /** 1 → 2: table for documented authorisations (existing scans and settings are kept). */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(CREATE_AUTHORIZATIONS)
            }
        }

        const val CREATE_AUTHORIZATIONS = "CREATE TABLE IF NOT EXISTS `authorizations` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
            "`title` TEXT NOT NULL, `contact` TEXT, `reference` TEXT, `scope` TEXT NOT NULL, `ssid` TEXT, `validFrom` INTEGER, " +
            "`validUntil` INTEGER, `note` TEXT, `confirmedAt` INTEGER NOT NULL)"

        fun open(context: Context, keys: SecretStore): AppDatabase {
            System.loadLibrary("sqlcipher")
            fun build(): AppDatabase = Room.databaseBuilder(context, AppDatabase::class.java, NAME)
                .openHelperFactory(SupportOpenHelperFactory(keys.databasePassphrase()))
                .addMigrations(MIGRATION_1_2)
                .fallbackToDestructiveMigration(dropAllTables = true)
                .build()
            val db = build()
            return try {
                db.openHelper.writableDatabase // verify the key (e.g. after a Keystore reset)
                db
            } catch (e: Exception) {
                // The encrypted database cannot be opened with the stored key → start with a fresh database.
                runCatching { db.close() }
                context.deleteDatabase(NAME)
                keys.resetDatabasePassphrase()
                build()
            }
        }

        /** Unencrypted in-memory database for JVM tests (Robolectric has no SQLCipher/Keystore). */
        fun inMemory(context: Context): AppDatabase = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).allowMainThreadQueries().build()
    }
}

/**
 * Secrets protected by the Android Keystore (hardware-backed where available):
 *  - the random 256-bit SQLCipher database passphrase,
 *  - optional API keys (e.g. NVD API key).
 * Secrets are encrypted with AES-256-GCM using a non-exportable Keystore key and stored in private preferences.
 */
class SecretStore(context: Context) {
    private val prefs = context.getSharedPreferences("netsentinel_secrets", Context.MODE_PRIVATE)
    private val alias = "netsentinel_master_key"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    private fun encrypt(plain: ByteArray): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val ct = c.doFinal(plain)
        return Base64.encodeToString(c.iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP)
    }

    private fun decrypt(s: String): ByteArray {
        val (iv, ct) = s.split(':', limit = 2)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
        return c.doFinal(Base64.decode(ct, Base64.NO_WRAP))
    }

    @Synchronized
    fun databasePassphrase(): ByteArray {
        prefs.getString("db_pass", null)?.let { stored ->
            runCatching { return decrypt(stored) }
        }
        val pass = ByteArray(32).also { SecureRandom().nextBytes(it) }
        // Hex-encode so the passphrase contains no NUL bytes
        val hex = pass.joinToString("") { "%02x".format(it) }.toByteArray()
        prefs.edit().putString("db_pass", encrypt(hex)).commit() // synchronous: losing this key would make the DB unreadable
        return hex
    }

    @Synchronized
    fun resetDatabasePassphrase() { prefs.edit().remove("db_pass").commit() }

    fun putSecret(name: String, value: String?) {
        if (value.isNullOrBlank()) prefs.edit().remove("s_$name").apply()
        else prefs.edit().putString("s_$name", encrypt(value.toByteArray())).apply()
    }

    fun getSecret(name: String): String? = prefs.getString("s_$name", null)?.let { runCatching { String(decrypt(it)) }.getOrNull() }
}
