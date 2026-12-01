package com.netsentinel.app

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.netsentinel.app.root.RootManager
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.File

/**
 * Root shell selection: the global mount namespace (`su --mount-master`) is preferred because a root shell in the
 * app's own namespace cannot see other apps' data on Android 11+ (e.g. Termux' nmap). The su binary is simulated
 * by a small POSIX script that reports uid 0 and evaluates the protocol lines like a real root shell.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = FreshTestApp::class)
class RootManagerNamespaceTest {
    private lateinit var fakeSu: File
    private val app get() = ApplicationProvider.getApplicationContext<NetSentinelApp>()

    @Before fun setUp() {
        assumeTrue(File("/bin/sh").canExecute())
        fakeSu = File.createTempFile("fake-su", ".sh").apply {
            writeText("#!/bin/sh\nid() { echo 'uid=0(root) gid=0(root) context=u:r:magisk:s0'; }\nwhile IFS= read -r line; do eval \"\$line\"; done\n")
            setExecutable(true)
            deleteOnExit()
        }
    }

    @After fun tearDown() { if (::fakeSu.isInitialized) fakeSu.delete() }

    private fun manager(global: List<String>, plain: List<String>) = RootManager(app, app.container.audit, global, plain)

    @Test fun usesGlobalNamespaceWhenSupported() = runBlocking {
        val rm = manager(listOf(fakeSu.absolutePath), listOf("/bin/false"))
        assertTrue(rm.requestAccess())
        assertEquals(true, rm.state.value.globalNamespace)
        assertEquals(listOf(fakeSu.absolutePath), rm.shell.shellCommand)
        rm.shell.stop()
    }

    @Test fun fallsBackWhenMountMasterIsUnsupported() = runBlocking {
        val unsupported = listOf("/bin/sh", "-c", "echo 'su: invalid option -- mount-master'; exit 2")
        val rm = manager(unsupported, listOf(fakeSu.absolutePath))
        assertTrue(rm.requestAccess())
        assertEquals(false, rm.state.value.globalNamespace)
        assertEquals(listOf(fakeSu.absolutePath), rm.shell.shellCommand)
        rm.shell.stop()
    }

    @Test fun explicitDenialIsNotAskedTwice() = runBlocking {
        val denied = listOf("/bin/sh", "-c", "echo 'Permission denied'; exit 1")
        val rm = manager(denied, listOf(fakeSu.absolutePath))
        assertFalse(rm.requestAccess())
        assertEquals(denied, rm.shell.shellCommand)
        assertNull(rm.state.value.globalNamespace)
    }
}
