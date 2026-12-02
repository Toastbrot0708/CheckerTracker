package com.netsentinel.app

import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Tools catalog + a real tool run, environment screen, and documented authorisations incl. use in the scan dialog. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = TestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ToolsAndEnvironmentUiTest : UiTestBase() {
    @Test fun runsSubnetCalculatorAndShowsEnvironment() {
        rule.mainClock.autoAdvance = false
        settle()
        waitText("Security Score")
        // Tools catalog → subnet calculator → real calculation
        rule.onNodeWithContentDescription("Werkzeuge").performClick(); settle()
        waitText("Diagnose-Werkzeuge senden einzelne")
        scrollTo("Subnetzrechner")
        rule.onNodeWithText("Subnetzrechner").performClick(); settle()
        waitText("Berechnen")
        rule.onNodeWithText("Adresse/Präfix oder Adresse + Maske").performTextReplacement("10.20.30.40/22"); settle()
        rule.onNodeWithText("Berechnen").performClick()
        waitText("10.20.28.0/22")
        waitText("255.255.252.0")
        waitText("1022")
        // Environment survey screen (no scan started: permissions are not granted in tests)
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        waitText("Security Score")
        rule.onNodeWithContentDescription("Umgebung").performClick(); settle()
        waitText("Umgebung scannen")
        waitText("Keine WLAN-Netze")
        rule.onNodeWithText("Rechtlicher Rahmen & Datenschutz").performClick(); settle()
        waitText("Videostreams werden nie geöffnet")
        rule.onNodeWithText("Kameras (", substring = true).performClick(); settle()
        waitText("Kamera-Finder")
    }
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = TestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AuthorizationUiTest : UiTestBase() {
    @Test fun documentsAuthorizationAndUsesItInScanDialog() {
        rule.mainClock.autoAdvance = false
        settle()
        waitText("Security Score")
        rule.onNodeWithContentDescription("Einstellungen").performClick(); settle()
        waitText("Root-Zugriff")
        scrollTo("Aufträge & Freigaben")
        rule.onNodeWithText("Aufträge & Freigaben").performClick(); settle()
        waitText("Noch keine Aufträge")
        rule.onNodeWithText("Auftrag dokumentieren").performClick(); settle()
        waitText("Neuer Auftrag")
        rule.onNodeWithText("Auftraggeber / Netzbetreiber *").performTextReplacement("Muster GmbH"); settle()
        rule.onNodeWithText("Auftrags-/Ticketnummer").performTextReplacement("PT-2026-17"); settle()
        rule.onNodeWithText("Freigegebener Bereich *").performTextReplacement("8.8.8.0/24"); settle()
        waitText("kein privater bzw. lokaler Adressbereich")
        rule.onNodeWithText("Freigegebener Bereich *").performTextReplacement("192.168.178.0/24"); settle()
        scrollTo("Mir liegt eine Beauftragung")
        rule.onNodeWithText("Mir liegt eine Beauftragung", substring = true).performClick(); settle()
        scrollTo("Speichern")
        rule.onNodeWithText("Speichern").performClick(); settle()
        waitText("PT-2026-17")
        // The documented authorisation fills the scope in the scan dialog and is shown as proof
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        rule.onNodeWithContentDescription("Zurück").performClick(); settle()
        waitText("Neuen Scan starten")
        rule.onNodeWithText("Neuen Scan starten").performClick(); settle()
        waitText("Scan-Modus")
        scrollTo("Dokumentierten Auftrag wählen")
        scrollTo("Muster GmbH · unbefristet")
        rule.onNodeWithText("Muster GmbH · unbefristet").performClick(); settle()
        waitText("Auftrag: Muster GmbH")
        waitText("Auftrag/Freigabe: Muster GmbH · Ref. PT-2026-17")
        waitText("254 IPv4-Adressen im Bereich")
    }
}
