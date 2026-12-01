package com.netsentinel.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Priority
import com.netsentinel.core.model.RiskLevel
import com.netsentinel.core.model.Severity

object NsColors {
    val Background = Color(0xFF0E1116)
    val Surface = Color(0xFF151A21)
    val SurfaceHigh = Color(0xFF1B222B)
    val SurfaceHighest = Color(0xFF222B36)
    val Outline = Color(0xFF2A3542)
    val OnSurface = Color(0xFFE6EDF3)
    val Muted = Color(0xFF8FA3B8)
    val Cyan = Color(0xFF00E5FF)
    val Green = Color(0xFF39FF88)
    val Violet = Color(0xFFB388FF)
    val Magenta = Color(0xFFFF4FD8)
    val Amber = Color(0xFFFFC400)
    val Red = Color(0xFFFF5370)

    val RiskNone = Color(0xFF2ECC71)
    val RiskLow = Color(0xFFF4D03F)
    val RiskMedium = Color(0xFFFF9F1A)
    val RiskHigh = Color(0xFFFF4D4D)
    val RiskCritical = Color(0xFFB44CFF)
    val RiskUnknown = Color(0xFF7F8C9A)
    val Info = Color(0xFF5DADE2)
}

fun RiskLevel.color(): Color = when (this) {
    RiskLevel.NONE -> NsColors.RiskNone
    RiskLevel.LOW -> NsColors.RiskLow
    RiskLevel.MEDIUM -> NsColors.RiskMedium
    RiskLevel.HIGH -> NsColors.RiskHigh
    RiskLevel.CRITICAL -> NsColors.RiskCritical
    RiskLevel.UNKNOWN -> NsColors.RiskUnknown
}

fun Severity.color(): Color = if (this == Severity.INFO) NsColors.Info else RiskLevel.fromSeverity(this).color()

fun AffectedStatus.color(): Color = when (this) {
    AffectedStatus.CONFIRMED -> NsColors.Red
    AffectedStatus.PROBABLE -> NsColors.RiskMedium
    AffectedStatus.POTENTIAL -> NsColors.Amber
    AffectedStatus.UNVERIFIABLE -> NsColors.Muted
    AffectedStatus.NOT_AFFECTED -> NsColors.RiskNone
}

fun Priority.color(): Color = when (this) {
    Priority.P1 -> NsColors.RiskCritical
    Priority.P2 -> NsColors.RiskHigh
    Priority.P3 -> NsColors.RiskMedium
    Priority.P4 -> NsColors.Info
}

fun scoreColor(score: Int?): Color = when {
    score == null -> NsColors.RiskUnknown
    score >= 90 -> NsColors.Green
    score >= 75 -> Color(0xFFA3E635)
    score >= 50 -> NsColors.RiskMedium
    score >= 25 -> NsColors.RiskHigh
    else -> NsColors.RiskCritical
}

private val scheme = darkColorScheme(
    primary = NsColors.Cyan,
    onPrimary = Color(0xFF00141A),
    primaryContainer = Color(0xFF00363F),
    onPrimaryContainer = Color(0xFFB3F5FF),
    secondary = NsColors.Green,
    onSecondary = Color(0xFF00210F),
    secondaryContainer = Color(0xFF0B3B24),
    onSecondaryContainer = Color(0xFFB9FFD3),
    tertiary = NsColors.Violet,
    onTertiary = Color(0xFF1E0B3D),
    tertiaryContainer = Color(0xFF2E1A55),
    background = NsColors.Background,
    onBackground = NsColors.OnSurface,
    surface = NsColors.Surface,
    onSurface = NsColors.OnSurface,
    surfaceVariant = NsColors.SurfaceHigh,
    onSurfaceVariant = NsColors.Muted,
    surfaceContainer = NsColors.Surface,
    surfaceContainerLow = Color(0xFF12171D),
    surfaceContainerHigh = NsColors.SurfaceHigh,
    surfaceContainerHighest = NsColors.SurfaceHighest,
    outline = NsColors.Outline,
    outlineVariant = Color(0xFF1F2832),
    error = NsColors.Red,
    onError = Color(0xFF2A0008),
)

val Mono = FontFamily.Monospace

private val typography = Typography().let { t ->
    t.copy(
        headlineLarge = t.headlineLarge.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.5).sp),
        headlineMedium = t.headlineMedium.copy(fontWeight = FontWeight.Bold),
        headlineSmall = t.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
        titleLarge = t.titleLarge.copy(fontWeight = FontWeight.SemiBold),
        titleMedium = t.titleMedium.copy(fontWeight = FontWeight.SemiBold),
        labelSmall = t.labelSmall.copy(letterSpacing = 0.6.sp),
    )
}

val MonoSmall = TextStyle(fontFamily = Mono, fontSize = 12.sp)

@Composable
fun NetSentinelTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = scheme, typography = typography, content = content)
}
