package com.netsentinel.app

import com.netsentinel.app.root.RootShell
import com.netsentinel.core.root.RootCommand
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Verifies the persistent-shell protocol (marker, output capture, exit codes, reuse) with /bin/sh instead of su. */
class RootShellProtocolTest {
    @Test fun executesWhitelistedCommandsAndCapturesExitCodes() = runBlocking {
        assumeTrue(File("/bin/sh").canExecute())
        val shell = RootShell(null, listOf("/bin/sh"))
        val id = shell.exec(RootCommand.Id)
        assertEquals(0, id.exitCode)
        assertTrue(id.output, id.output.contains("uid="))
        // second command on the same shell process
        val test = shell.exec(RootCommand.TestFile("/data/local/tmp/nmap"))
        assertEquals("no", test.output.trim())
        // command that does not exist on a Linux build host → non-zero exit code must be reported
        val missing = shell.exec(RootCommand.GetEnforce)
        assertNotEquals(0, missing.exitCode)
        // quoting keeps arguments literal
        val ping = RootCommand.Ping("127.0.0.1").render()
        assertTrue(ping.endsWith("'127.0.0.1'"))
        shell.stop()
    }
}
