// Theme tokens lifted from the desktop Fluent preset
// (crates/veyhost-app/src/theme.rs) so mobile reads as the same
// product: canvas/sidebar/surface layering, accent #4cc2ff spent on
// selection/primary action/focus only.
import 'package:flutter/material.dart';

class VeyhostTokens extends ThemeExtension<VeyhostTokens> {
  const VeyhostTokens({
    required this.canvas,
    required this.surface,
    required this.raised,
    required this.inset,
    required this.textSecondary,
    required this.textMuted,
    required this.success,
    required this.warning,
    required this.danger,
    required this.stroke,
  });
  final Color canvas;
  final Color surface;
  final Color raised;
  final Color inset;
  final Color textSecondary;
  final Color textMuted;
  final Color success;
  final Color warning;
  final Color danger;
  final Color stroke;

  static const dark = VeyhostTokens(
    canvas: Color(0xFF1C1C1C),
    surface: Color(0xFF2B2B2B),
    raised: Color(0xFF323232),
    inset: Color(0xFF1F1F1F),
    textSecondary: Color(0xFFC9C9C9),
    textMuted: Color(0xFF9A9A9A),
    success: Color(0xFF6CCB5F),
    warning: Color(0xFFFFC83D),
    danger: Color(0xFFFF8A75),
    stroke: Color(0x14FFFFFF),
  );

  static const light = VeyhostTokens(
    canvas: Color(0xFFF3F3F3),
    surface: Color(0xFFFFFFFF),
    raised: Color(0xFFF9F9F9),
    inset: Color(0xFFE6E6E6),
    textSecondary: Color(0xFF3B3B3B),
    textMuted: Color(0xFF5C5C5C),
    success: Color(0xFF107C10),
    warning: Color(0xFF8A6D00),
    danger: Color(0xFFC42B1C),
    stroke: Color(0x14000000),
  );

  @override
  VeyhostTokens copyWith({
    Color? canvas,
    Color? surface,
    Color? raised,
    Color? inset,
    Color? textSecondary,
    Color? textMuted,
    Color? success,
    Color? warning,
    Color? danger,
    Color? stroke,
  }) => VeyhostTokens(
    canvas: canvas ?? this.canvas,
    surface: surface ?? this.surface,
    raised: raised ?? this.raised,
    inset: inset ?? this.inset,
    textSecondary: textSecondary ?? this.textSecondary,
    textMuted: textMuted ?? this.textMuted,
    success: success ?? this.success,
    warning: warning ?? this.warning,
    danger: danger ?? this.danger,
    stroke: stroke ?? this.stroke,
  );

  @override
  VeyhostTokens lerp(VeyhostTokens? other, double t) {
    if (other == null) return this;
    Color c(Color a, Color b) => Color.lerp(a, b, t)!;
    return VeyhostTokens(
      canvas: c(canvas, other.canvas),
      surface: c(surface, other.surface),
      raised: c(raised, other.raised),
      inset: c(inset, other.inset),
      textSecondary: c(textSecondary, other.textSecondary),
      textMuted: c(textMuted, other.textMuted),
      success: c(success, other.success),
      warning: c(warning, other.warning),
      danger: c(danger, other.danger),
      stroke: c(stroke, other.stroke),
    );
  }
}

extension TokensX on BuildContext {
  VeyhostTokens get tokens => Theme.of(this).extension<VeyhostTokens>()!;
}

ThemeData veyhostTheme(Brightness brightness) {
  final dark = brightness == Brightness.dark;
  final tokens = dark ? VeyhostTokens.dark : VeyhostTokens.light;
  const accent = Color(0xFF4CC2FF);
  final scheme = ColorScheme.fromSeed(seedColor: accent, brightness: brightness)
      .copyWith(
        primary: dark ? accent : const Color(0xFF1F6FB8),
        onPrimary: dark ? const Color(0xFF0B2A3F) : Colors.white,
        surface: tokens.surface,
        onSurface: dark ? const Color(0xFFF3F3F3) : const Color(0xFF1B1B1B),
        error: tokens.danger,
      );
  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: tokens.canvas,
    extensions: [tokens],
    appBarTheme: AppBarTheme(
      backgroundColor: tokens.canvas,
      foregroundColor: scheme.onSurface,
      elevation: 0,
      scrolledUnderElevation: 0,
    ),
    cardTheme: CardThemeData(
      color: tokens.surface,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: tokens.stroke),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: tokens.inset,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: tokens.stroke),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: tokens.stroke),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: scheme.primary),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size.fromHeight(48),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: tokens.surface,
      indicatorColor: scheme.primary.withValues(alpha: 0.18),
    ),
    chipTheme: ChipThemeData(
      side: BorderSide(color: tokens.stroke),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
    ),
  );
}
