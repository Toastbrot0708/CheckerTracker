package com.netsentinel.app

import android.content.ClipboardManager
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.printToString
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.netsentinel.core.report.ClaudeBrief
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Starts the real MainActivity (Robolectric) with a pre-loaded scan and walks through every screen.
 * Verifies that all screens compose without crashing and that key information is displayed.
 */
abstract class UiTestBase {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    protected fun settle(ms: Long = 1500) { rule.mainClock.advanceTimeBy(ms); rule.waitForIdle() }

    /** Advances the (paused) Compose clock frame by frame until [cond] holds – infinite animations never idle. */
    protected fun pumpUntil(timeoutMs: Long = 15_000, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            rule.mainClock.advanceTimeBy(100); rule.waitForIdle()
            if (cond()) return
            Thread.sleep(10)
        }
        throw AssertionError("Bedingung nicht erfüllt nach $timeoutMs ms; Baum:\n" + rule.onRoot(useUnmergedTree = true).printToString(maxDepth = 8).take(3000))
    }

    /** Scroll actions need real frames: let the clock auto-advance briefly (only on screens without endless animations). */
    protected fun scrollTo(text: String) {
        rule.mainClock.autoAdvance = true
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(text, substring = true))
        rule.mainClock.autoAdvance = false
        settle(300)
    }

    protected fun waitText(text: String, substring: Boolean = true) =
        pumpUntil { rule.onAllNodesWithText(text, substring = substring, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = TestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UiSmokeTest : UiTestBase() {
    @Test fun walksThroughAllScreens() {
        rule.mainClock.autoAdvance = false
        settle()
        // Dashboard
        waitText("Security Score")
        rule.onNodeWithText("Neuen Scan starten").assertExists()
        scrollTo("Veränderungen seit")
        waitText("Veränderungen seit")
        scrollTo("Wichtigste Handlungsempfehlungen")
        waitText("Telnet deaktivieren")
        // Topology
        rule.onNodeWithText("Netzwerk").performClick(); settle()
        waitText("nachgewiesen")
        rule.onNodeWithText("Mit Befunden").performClick(); settle()
        // Devices + detail
        rule.onNodeWithText("Geräte").performClick(); settle()
        waitText("DiskStation")
        rule.onNodeWithText("DiskStation").performClick(); settle()
        waitText("Identifikation")
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        // Findings + detail
        rule.onNodeWithText("Befunde").performClick(); settle()
        waitText("CVE-2021-41773 in Apache")
        rule.onNodeWithText("CVE-2021-41773 in Apache", substring = true).performClick(); settle()
        waitText("CISA Known Exploited Vulnerability")
        scrollTo("Behebung")
        rule.onNodeWithText("Behebung").assertExists()
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        // Reports + Claude brief to clipboard
        rule.onNodeWithText("Berichte").performClick(); settle()
        waitText("Claude Remediation Brief")
        rule.onNodeWithText("In Zwischenablage kopieren").performClick()
        settle(3000)
        val cm = ApplicationProvider.getApplicationContext<android.content.Context>().getSystemService(ClipboardManager::class.java)
        pumpUntil { cm.primaryClip?.getItemAt(0)?.text?.isNotEmpty() == true }
        val clip = cm.primaryClip!!.getItemAt(0).text.toString()
        assertTrue(clip.startsWith(ClaudeBrief.PROMPT))
        assertTrue(clip.contains("CVE-2021-41773"))
        // History + comparison
        rule.onNodeWithContentDescription("Verlauf").performClick(); settle()
        waitText("Zwei Scans für einen Vergleich")
        // Settings, database, audit log, licenses
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        rule.onNodeWithContentDescription("Einstellungen").performClick(); settle()
        waitText("Root-Zugriff")
        scrollTo("Lizenzen & Datenquellen")
        rule.onNodeWithText("Lizenzen & Datenquellen").performClick(); settle()
        waitText("SQLCipher", substring = true)
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        rule.onNodeWithText("Protokoll").performClick(); settle()
        waitText("Transparenzprotokoll")
    }

}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = TestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ScanSetupTest : UiTestBase() {
    @Test fun scanSetupValidatesScope() {
        rule.mainClock.autoAdvance = false
        settle()
        waitText("Neuen Scan starten")
        rule.onNodeWithText("Neuen Scan starten").performClick(); settle()
        waitText("Scan-Modus")
        scrollTo("Autorisierter Scanbereich")
        rule.onNodeWithText("Ziele (CIDR, IP, Bereich)").performTextReplacement("8.8.8.0/24"); settle()
        waitText("kein privater bzw. lokaler Adressbereich")
        rule.onNodeWithText("Ziele (CIDR, IP, Bereich)").performTextReplacement("192.168.178.0/24"); settle()
        waitText("254 IPv4-Adressen im Bereich")
    }
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = FreshTestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OnboardingTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    private fun pumpUntil(cond: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < end) { rule.mainClock.advanceTimeBy(100); rule.waitForIdle(); if (cond()) return; Thread.sleep(10) }
        throw AssertionError("timeout")
    }

    @Test fun showsOnboarding() {
        rule.mainClock.autoAdvance = false
        pumpUntil { rule.onAllNodesWithText("Sicherheitsanalyse für Ihr eigenes Netzwerk", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText("Ich verwende NetSentinel nur für eigene bzw. ausdrücklich autorisierte Netzwerke.").performClick()
        rule.mainClock.advanceTimeBy(500); rule.waitForIdle()
        rule.onNodeWithText("Weiter").performClick()
        pumpUntil { rule.onAllNodesWithText("Root-Zugriff", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
    }
}
