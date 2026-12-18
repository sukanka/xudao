package io.xudao.android.app

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Day = lightColorScheme(
    primary = Color(0xFF006C60), onPrimary = Color.White,
    primaryContainer = Color(0xFFAAF2DE), onPrimaryContainer = Color(0xFF00493F),
    secondary = Color(0xFF446269), onSecondary = Color.White,
    secondaryContainer = Color(0xFFD1E9EC), onSecondaryContainer = Color(0xFF203F46),
    tertiary = Color(0xFF5059B3), onTertiary = Color.White,
    tertiaryContainer = Color(0xFFE1E3FF), onTertiaryContainer = Color(0xFF313A90),
    background = Color(0xFFF1F6F6), onBackground = Color(0xFF152327),
    surface = Color(0xFFFCFEFE), onSurface = Color(0xFF152327),
    surfaceVariant = Color(0xFFDEE8E8), onSurfaceVariant = Color(0xFF4A5E62),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color(0xFFF6FAFA),
    surfaceContainer = Color(0xFFEBF1F2), surfaceContainerHigh = Color(0xFFE4EDEE),
    surfaceContainerHighest = Color(0xFFDCE7E8), surfaceTint = Color(0xFF006C60),
    outline = Color(0xFF6E8082), outlineVariant = Color(0xFFC3D1D2),
    inverseSurface = Color(0xFF29373B), inverseOnSurface = Color(0xFFF0F6F6),
    inversePrimary = Color(0xFF74DBC3),
)

private val Night = darkColorScheme(
    primary = Color(0xFF74DBC3), onPrimary = Color(0xFF00382F),
    primaryContainer = Color(0xFF005046), onPrimaryContainer = Color(0xFFAAF2DE),
    secondary = Color(0xFFB1CDD2), onSecondary = Color(0xFF15353A),
    secondaryContainer = Color(0xFF2B494F), onSecondaryContainer = Color(0xFFD1E9EC),
    tertiary = Color(0xFFBFC4FF), onTertiary = Color(0xFF1A226F),
    tertiaryContainer = Color(0xFF363E89), onTertiaryContainer = Color(0xFFE1E3FF),
    background = Color(0xFF0C1419), onBackground = Color(0xFFE3EEF0),
    surface = Color(0xFF172228), onSurface = Color(0xFFE3EEF0),
    surfaceVariant = Color(0xFF39484E), onSurfaceVariant = Color(0xFFB3C6CA),
    surfaceContainerLowest = Color(0xFF091116), surfaceContainerLow = Color(0xFF131E24),
    surfaceContainer = Color(0xFF1C292F), surfaceContainerHigh = Color(0xFF243238),
    surfaceContainerHighest = Color(0xFF2D3B41), surfaceTint = Color(0xFF74DBC3),
    outline = Color(0xFF8B9DA0), outlineVariant = Color(0xFF3E4E54),
    inverseSurface = Color(0xFFDCE8EA), inverseOnSurface = Color(0xFF233238),
    inversePrimary = Color(0xFF006C60),
)

private val Type = Typography().run {
    copy(
        headlineSmall = headlineSmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.4).sp),
        titleLarge = titleLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp),
        titleMedium = titleMedium.copy(fontWeight = FontWeight.SemiBold),
        labelLarge = labelLarge.copy(letterSpacing = 0.sp),
    )
}

private val Corners = Shapes(
    small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp), extraLarge = RoundedCornerShape(28.dp),
)

@Composable
internal fun XudaoTheme(preferences: AppPreferences, content: @Composable () -> Unit) {
    val dark = when (preferences.theme) {
        AppTheme.SYSTEM -> isSystemInDarkTheme()
        AppTheme.LIGHT -> false
        AppTheme.DARK -> true
    }
    val colors = if (preferences.dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        val context = LocalContext.current
        remember(context, dark) { if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context) }
    } else if (dark) Night else Day
    MaterialTheme(colorScheme = colors, typography = Type, shapes = Corners, content = content)
}
