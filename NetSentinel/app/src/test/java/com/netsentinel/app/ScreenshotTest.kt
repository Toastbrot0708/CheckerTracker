package com.netsentinel.app

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * Renders real screenshots of the app for the documentation (docs/screenshots).
 * Only runs when the environment variable NS_SCREENSHOTS=1 is set.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = TestApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ScreenshotTest : UiTestBase() {

    private fun shot(name: String) {
        settle(2500)
        var bmp: Bitmap? = null
        rule.activityRule.scenario.onActivity { act ->
            val v = act.window.decorView
            val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888)
            v.draw(Canvas(b))
            bmp = b
        }
        val full = bmp ?: error("no bitmap")
        val scaled = Bitmap.createScaledBitmap(full, full.width / 2, full.height / 2, true)
        val dir = File("../docs/screenshots").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use { scaled.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun tab(label: String) =
        rule.onNode(androidx.compose.ui.test.hasText(label) and androidx.compose.ui.test.hasClickAction()).performSemanticsAction(SemanticsActions.OnClick)

    @Test fun captureScreens() {
        assumeTrue(System.getenv("NS_SCREENSHOTS") == "1")
        rule.mainClock.autoAdvance = false
        waitText("Security Score")
        shot("dashboard")
        tab("Geräte"); waitText("DiskStation")
        shot("devices")
        tab("Netzwerk"); waitText("nachgewiesen")
        shot("topology")
        tab("Befunde"); waitText("CVE-2021-41773 in Apache")
        shot("findings")
        rule.onNode(androidx.compose.ui.test.hasClickAction() and androidx.compose.ui.test.hasText("CVE-2021-41773 in Apache", substring = true)).performSemanticsAction(SemanticsActions.OnClick); waitText("CISA Known Exploited Vulnerability")
        shot("finding")
        rule.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
        settle()
        tab("Berichte"); waitText("Claude Remediation Brief")
        shot("reports")
    }
}
