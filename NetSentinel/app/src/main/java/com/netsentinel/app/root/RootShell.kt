package com.netsentinel.app.root

import android.content.Context
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.core.model.RootSolution
import com.netsentinel.core.root.RootCommand
import com.netsentinel.core.root.RootParsers
import com.netsentinel.core.scan.NeighborEntry
import com.netsentinel.core.scan.NmapRunner
import com.netsentinel.core.scan.NmapSupport
import com.netsentinel.core.scan.PrivilegedOps
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.UUID
import java.util.concurrent.TimeUnit

data class RootResult(val exitCode: Int, val output: String, val durationMs: Long, val timedOut: Boolean = false) {
    val ok: Boolean get() = exitCode == 0 && !timedOut
}

/**
 * Persistent root shell (one `su` process) executing only [RootCommand]s from the whitelist.
 * Every execution is recorded in the audit log (command label + rendered command + exit code + duration).
 */
class RootShell(private val audit: AuditLogger?, val shellCommand: List<String> = listOf("su")) {
    private val mutex = Mutex()
    private var process: Process? = null
    private var writer: OutputStreamWriter? = null
    private var reader: BufferedReader? = null

    private fun start(): Boolean {
        stop()
        return runCatching {
            val p = ProcessBuilder(shellCommand).redirectErrorStream(true).start()
            process = p
            writer = OutputStreamWriter(p.outputStream, Charsets.UTF_8)
            reader = BufferedReader(InputStreamReader(p.inputStream, Charsets.UTF_8))
            true
        }.getOrDefault(false)
    }

    /** Reads what a terminated shell printed (bounded in time and size). */
    private fun drain(r: BufferedReader, timeoutMs: Long): String {
        val sb = StringBuffer() // thread-safe: the reader thread may still be running after the timeout
        val t = Thread { runCatching { while (sb.length < 8000) { val l = r.readLine() ?: break; sb.append(l).append('\n') } } }
        t.start(); t.join(timeoutMs)
        return sb.toString().trim()
    }

    fun stop() {
        runCatching { writer?.write("exit\n"); writer?.flush() }
        runCatching { process?.destroy() }
        process = null; writer = null; reader = null
    }

    suspend fun exec(cmd: RootCommand, timeoutMs: Long = 15_000): RootResult = mutex.withLock {
        withContext(Dispatchers.IO) {
            val rendered = cmd.render()
            val started = System.currentTimeMillis()
            if (process?.isAlive != true && !start()) {
                audit?.log(AuditLogger.ROOT, "su konnte nicht gestartet werden: ${cmd.label}", rendered, success = false)
                return@withContext RootResult(-1, "", 0)
            }
            val marker = "__NS_END_" + UUID.randomUUID().toString().replace("-", "")
            val w = writer!!
            val r = reader!!
            try {
                // capture the command's exit status before any further command overwrites $?
                w.write("$rendered\n__ns_rc=\$?\necho \"\"\necho \"$marker \$__ns_rc\"\n")
                w.flush()
            } catch (e: Exception) {
                // the shell already exited (e.g. su denied or option unsupported) – keep its message for the caller
                val early = drain(r, 1500)
                stop()
                return@withContext RootResult(-1, early.ifBlank { e.message ?: "" }, System.currentTimeMillis() - started)
            }
            val out = StringBuilder()
            var exit = -1
            var timedOut = false
            val reading = Thread {
                try {
                    while (true) {
                        val line = r.readLine() ?: break
                        if (line.startsWith(marker)) { exit = line.substringAfter(' ').trim().toIntOrNull() ?: -1; break }
                        if (out.length < 4_000_000) out.append(line).append('\n')
                    }
                } catch (_: Exception) {
                }
            }
            reading.start()
            reading.join(timeoutMs)
            if (reading.isAlive) {
                timedOut = true
                stop() // kills the shell and the running command; restarted on next use
                reading.join(1000)
            }
            val res = RootResult(exit, out.toString().trimEnd(), System.currentTimeMillis() - started, timedOut)
            audit?.log(AuditLogger.ROOT, "${cmd.label} (Exit ${res.exitCode}${if (timedOut) ", Timeout" else ""}, ${res.durationMs} ms)", rendered, res.ok)
            res
        }
    }
}

data class RootState(
    val checked: Boolean = false,
    val suFound: Boolean = false,
    val granted: Boolean = false,
    val solution: RootSolution = RootSolution.NONE,
    val version: String? = null,
    val managerPackage: String? = null,
    val message: String = "Root-Status wird geprüft …",
    val nmapPath: String? = null,
    val nmapVersion: String? = null,
    /** true = root shell runs in the global mount namespace, false = in the app's own one, null = no root shell. */
    val globalNamespace: Boolean? = null,
)

/** Root detection (Magisk, KernelSU, APatch, others), permission request and privileged operations. */
class RootManager(
    private val context: Context,
    private val audit: AuditLogger,
    private val suGlobal: List<String> = SU_GLOBAL_NAMESPACE,
    private val suPlain: List<String> = SU_APP_NAMESPACE,
) {
    /**
     * The root shell runs in the global mount namespace (`su --mount-master`; Magisk, KernelSU, APatch, SuperSU).
     * Since Android 11 every app – and a root shell that inherits the app's namespace – only sees its own data
     * directory, so e.g. Termux' nmap below /data/data/com.termux would be invisible. Read-only: nothing is mounted.
     */
    @Volatile var shell = RootShell(audit, suGlobal)
        private set
    private val _state = MutableStateFlow(RootState())
    val state: StateFlow<RootState> = _state.asStateFlow()

    private val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su", "/vendor/bin/su", "/data/adb/ksu/bin/su", "/debug_ramdisk/su")
    private val managers = mapOf(
        "com.topjohnwu.magisk" to RootSolution.MAGISK, "io.github.huskydg.magisk" to RootSolution.MAGISK,
        "me.weishu.kernelsu" to RootSolution.KERNELSU, "me.bmax.apatch" to RootSolution.APATCH, "eu.chainfire.supersu" to RootSolution.SUPERSU,
    )

    /** Passive detection without triggering a permission prompt. */
    suspend fun detect() = withContext(Dispatchers.IO) {
        val suFile = suPaths.firstOrNull { runCatching { File(it).exists() }.getOrDefault(false) }
        val pm = context.packageManager
        val manager = managers.keys.firstOrNull { pkg ->
            runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)
        }
        // `su -v` does not require a grant with Magisk/KernelSU and reveals the implementation.
        val version = runCatching {
            val p = ProcessBuilder("su", "-v").redirectErrorStream(true).start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) { p.destroy(); null } else p.inputStream.bufferedReader().readText().trim().take(80)
        }.getOrNull()?.takeIf { it.isNotEmpty() }
        val solution = when {
            version?.contains("MAGISK", true) == true -> RootSolution.MAGISK
            version?.contains("KernelSU", true) == true || version?.contains("ksu", true) == true -> RootSolution.KERNELSU
            version?.contains("APatch", true) == true -> RootSolution.APATCH
            version?.contains("SUPERSU", true) == true -> RootSolution.SUPERSU
            manager != null -> managers[manager]!!
            suFile != null || version != null -> RootSolution.OTHER
            else -> RootSolution.NONE
        }
        val found = suFile != null || version != null
        _state.value = _state.value.copy(
            checked = true, suFound = found, solution = solution, version = version, managerPackage = manager,
            message = when {
                !found -> "Kein Root gefunden – NetSentinel arbeitet im eingeschränkten Modus ohne privilegierte Funktionen."
                _state.value.granted -> "Root-Zugriff erteilt (${solution.label})."
                else -> "${solution.label} erkannt – Root-Zugriff noch nicht angefordert."
            },
        )
    }

    /**
     * Requests root (Magisk/KernelSU show their grant dialog unless a decision is remembered there).
     * [preferredNmap] – user-configured nmap path, checked before the standard locations.
     * [restore] – silent restoration of an earlier grant when the app is opened again (only for the audit log).
     */
    suspend fun requestAccess(preferredNmap: String? = null, restore: Boolean = false): Boolean {
        var res = shell.exec(RootCommand.Id, 30_000)
        var granted = res.ok && res.output.contains("uid=0")
        if (!granted && shell.shellCommand == suGlobal && !res.timedOut && !res.output.contains("denied", ignoreCase = true)) {
            // su without --mount-master support (an explicit denial is respected and not asked again)
            audit.log(AuditLogger.ROOT, "su ohne --mount-master-Unterstützung – Root-Shell im App-Namespace", res.output.take(200), false)
            shell.stop()
            shell = RootShell(audit, suPlain)
            res = shell.exec(RootCommand.Id, 30_000)
            granted = res.ok && res.output.contains("uid=0")
        }
        _state.value = _state.value.copy(
            granted = granted,
            globalNamespace = if (granted) shell.shellCommand == suGlobal else null,
            message = if (granted) "Root-Zugriff erteilt (${_state.value.solution.label})." else "Root-Zugriff wurde verweigert oder ist nicht verfügbar.",
        )
        val event = when {
            granted && restore -> "Root-Sitzung beim Öffnen der App wiederhergestellt"
            granted -> "Root-Zugriff erteilt"
            restore -> "Root-Sitzung konnte nicht wiederhergestellt werden"
            else -> "Root-Zugriff verweigert"
        }
        audit.log(AuditLogger.ROOT, event, res.output.take(200), granted)
        if (granted) locateNmap(preferredNmap)
        return granted
    }

    fun revoke() {
        shell.stop()
        _state.value = _state.value.copy(granted = false, globalNamespace = null, message = "Root-Nutzung in NetSentinel deaktiviert.")
    }

    suspend fun locateNmap(preferred: String? = null): String? {
        if (!_state.value.granted) return null
        val candidates = listOfNotNull(preferred) + NmapSupport.CANDIDATE_PATHS
        for (p in candidates.filter { NmapSupport.isSafeBinaryPath(it) }) {
            val r = shell.exec(RootCommand.TestFile(p), 5000)
            if (r.output.trim().endsWith("yes")) {
                val v = shell.exec(RootCommand.Nmap(p, listOf("--version")), 15_000).output.lineSequence().firstOrNull { it.contains("Nmap version") }
                _state.value = _state.value.copy(nmapPath = p, nmapVersion = v?.substringAfter("Nmap version")?.trim()?.substringBefore(' '))
                return p
            }
        }
        _state.value = _state.value.copy(nmapPath = null, nmapVersion = null)
        return null
    }

    fun privilegedOps(): PrivilegedOps? = if (_state.value.granted) AndroidPrivilegedOps(this) else null

    fun nmapRunner(): NmapRunner? {
        val s = _state.value
        val path = s.nmapPath ?: return null
        if (!s.granted) return null
        return object : NmapRunner {
            override val version: String? = s.nmapVersion
            override suspend fun run(args: List<String>, timeoutMs: Long): String? {
                val r = shell.exec(RootCommand.Nmap(path, args), timeoutMs)
                return r.output.takeIf { it.contains("<nmaprun") }?.let { it.substring(it.indexOf("<?xml").coerceAtLeast(0)) }
            }
        }
    }

    companion object {
        val SU_GLOBAL_NAMESPACE = listOf("su", "--mount-master")
        val SU_APP_NAMESPACE = listOf("su")
    }
}

/** PrivilegedOps backed by the whitelisted root shell. */
class AndroidPrivilegedOps(private val root: RootManager) : PrivilegedOps {
    override val solution: RootSolution get() = root.state.value.solution

    override suspend fun neighborTable(): List<NeighborEntry> {
        val v4 = root.shell.exec(RootCommand.NeighborsV4).output
        val v6 = root.shell.exec(RootCommand.NeighborsV6).output
        val parsed = RootParsers.parseIpNeigh(v4) + RootParsers.parseIpNeigh(v6)
        return parsed.ifEmpty { RootParsers.parseProcArp(root.shell.exec(RootCommand.ProcArp).output) }
    }

    override suspend fun routes(): List<String> = root.shell.exec(RootCommand.Routes).output.lines().filter { it.isNotBlank() }.take(200)

    override suspend fun listeningSockets(): List<String> = root.shell.exec(RootCommand.Listening).output.lines()
        .filter { it.contains("LISTEN") || it.startsWith("udp") || it.contains("UNCONN") }.map { it.trim().replace(Regex("\\s+"), " ") }.take(80)

    override suspend fun traceroute(ip: String, maxHops: Int): List<String> =
        RootParsers.parseTraceroute(root.shell.exec(RootCommand.Traceroute(ip, maxHops), 30_000).output)

    suspend fun getprop(name: String): String? = root.shell.exec(RootCommand.GetProp(name)).output.trim().ifEmpty { null }
    suspend fun selinux(): String? = root.shell.exec(RootCommand.GetEnforce).output.trim().ifEmpty { null }
    suspend fun interfaceMac(iface: String): String? = root.shell.exec(RootCommand.InterfaceMac(iface)).output.trim().ifEmpty { null }
}
