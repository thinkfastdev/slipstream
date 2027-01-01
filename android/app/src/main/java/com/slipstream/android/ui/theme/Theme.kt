package com.slipstream.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val EmeraldLight = Color(0xFF047857)
val EmeraldDark = Color(0xFF10B981)
val CyanAccent = Color(0xFF06B6D4)

private val SlipstreamDarkColors = darkColorScheme(
    primary = EmeraldDark,
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF064E3B),
    onPrimaryContainer = Color(0xFF6EE7B7),
    secondary = CyanAccent,
    onSecondary = Color(0xFF083344),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF422006),
    background = Color(0xFF0B111B),
    onBackground = Color(0xFFE2E8F0),
    surface = Color(0xFF121A28),
    onSurface = Color(0xFFE2E8F0),
    surfaceVariant = Color(0xFF1A2436),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF263449),
    error = Color(0xFFF87171),
    errorContainer = Color(0xFF450A0A),
)

private val SlipstreamLightColors = lightColorScheme(
    primary = EmeraldLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD1FAE5),
    onPrimaryContainer = Color(0xFF065F46),
    secondary = Color(0xFF0891B2),
    onSecondary = Color.White,
    tertiary = Color(0xFFB45309),
    onTertiary = Color.White,
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color.White,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    error = Color(0xFFB91C1C),
    errorContainer = Color(0xFFFEE2E2),
)

@Composable
fun SlipstreamTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) SlipstreamDarkColors else SlipstreamLightColors,
        content = content,
    )
}
