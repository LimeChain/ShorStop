import { Platform } from 'react-native';

const palette = {
  obsidian: '#121317',
  obsidianDeep: '#0d0e12',
  graphite: '#1e1f23',
  graphiteHigh: '#292a2e',
  graphiteHighest: '#343539',
  bone: '#e3e2e7',
  boneMuted: '#d1c6ab',
  steel: '#2f3034',
  steelMuted: '#bab8b7',
  ivory: '#f4f2ee',
  outline: '#9a9078',
  outlineDim: '#4d4632',
  yellow: '#facc15',
  yellowSoft: '#ffecb9',
  yellowDeep: '#3c2f00',
  errorDark: '#ffb4ab',
  errorLight: '#690005',
  onErrorDark: '#690005',
  onErrorLight: '#ffdad6',
  glassFillDark: 'rgba(255,255,255,0.10)',
  glassBorderDark: 'rgba(255,255,255,0.18)',
  glassFillLight: 'rgba(0,0,0,0.06)',
  glassBorderLight: 'rgba(0,0,0,0.12)',
  yellowGlow: 'rgba(250,204,21,0.30)',
  yellowGlowSoft: 'rgba(250,204,21,0.18)',
  errorMutedDark: 'rgba(255,180,171,0.12)',
  errorGlowDark: 'rgba(255,180,171,0.32)',
  errorMutedLight: 'rgba(105,0,5,0.10)',
  errorGlowLight: 'rgba(105,0,5,0.22)',
  success: '#22c55e',
  successMutedDark: 'rgba(34,197,94,0.12)',
  successBorderDark: 'rgba(34,197,94,0.35)',
  successMutedLight: 'rgba(34,197,94,0.08)',
  successBorderLight: 'rgba(34,197,94,0.30)',
} as const;

export const Colors = {
  dark: {
    /** Page-level background canvas the rest of the UI sits on. */
    background: palette.obsidian,
    /** Elevated surfaces (cards, trays, sheets) — one tonal step above background. */
    backgroundElevated: palette.graphite,
    /** Inline secondary surface for chips, list rows, list-item cells. */
    backgroundElement: palette.graphite,
    /** Highlighted / pressed / selected surface state on a list or row. */
    backgroundSelected: palette.graphiteHigh,
    /** Input field fill — intentionally darker than surface to recess into the page. */
    backgroundInput: palette.obsidianDeep,
    /** Primary foreground text against `background`. */
    text: palette.bone,
    /** Muted text for captions, hints, secondary labels. */
    textSecondary: palette.outline,
    /** Text on inverted-tone surfaces (e.g. light chip on dark theme). */
    textInverse: palette.steel,
    /** Brand accent — primary buttons, focus, active technical states. */
    primary: palette.yellow,
    /** Foreground on top of `primary` (button label, icon inside a primary surface). */
    onPrimary: palette.obsidianDeep,
    /** Lower-emphasis primary tint — disabled primary state, faded brand contexts. */
    primaryMuted: palette.yellowSoft,
    /** Default border / divider color. */
    border: palette.outlineDim,
    /** Semi-transparent fill for glassmorphism surfaces (cards, navigation bars). */
    glassFill: palette.glassFillDark,
    /** Subtle border on glass-style surfaces — paired with `glassFill`. */
    glassBorder: palette.glassBorderDark,
    /** Low-opacity primary tint for halo shadows around active/critical elements. */
    primaryGlow: palette.yellowGlow,
    /** Even softer primary tint — ambient glow / outer halo. */
    primaryGlowSoft: palette.yellowGlowSoft,
    /** Foreground error color for error text and icons. */
    error: palette.errorDark,
    /** Foreground on top of error-filled surfaces. */
    onError: palette.onErrorDark,
    /** Low-opacity error fill for error chips and banners. */
    errorMuted: palette.errorMutedDark,
    /** Error-tinted border / shadow color for elevated error states. */
    errorGlow: palette.errorGlowDark,
    /** Success / confirmed state color. */
    success: palette.success,
    /** Low-opacity success fill for success chips and banners. */
    successMuted: palette.successMutedDark,
    /** Success-tinted border color. */
    successBorder: palette.successBorderDark,
  },
  light: {
    /** Page-level background canvas the rest of the UI sits on. */
    background: palette.bone,
    /** Elevated surfaces (cards, trays, sheets) — one tonal step above background. */
    backgroundElevated: palette.ivory,
    /** Inline secondary surface for chips, list rows, list-item cells. */
    backgroundElement: palette.ivory,
    /** Highlighted / pressed / selected surface state on a list or row. */
    backgroundSelected: palette.steelMuted,
    /** Input field fill — intentionally distinct from surface to recess into the page. */
    backgroundInput: palette.ivory,
    /** Primary foreground text against `background`. */
    text: palette.steel,
    /** Muted text for captions, hints, secondary labels. */
    textSecondary: palette.outline,
    /** Text on inverted-tone surfaces (e.g. dark chip on light theme). */
    textInverse: palette.bone,
    /** Brand accent — primary buttons, focus, active technical states. */
    primary: palette.yellow,
    /** Foreground on top of `primary` (button label, icon inside a primary surface). */
    onPrimary: palette.obsidianDeep,
    /** Lower-emphasis primary tint — disabled primary state, faded brand contexts. */
    primaryMuted: palette.yellowDeep,
    /** Default border / divider color. */
    border: palette.outline,
    /** Semi-transparent fill for glassmorphism surfaces (cards, navigation bars). */
    glassFill: palette.glassFillLight,
    /** Subtle border on glass-style surfaces — paired with `glassFill`. */
    glassBorder: palette.glassBorderLight,
    /** Low-opacity primary tint for halo shadows around active/critical elements. */
    primaryGlow: palette.yellowGlow,
    /** Even softer primary tint — ambient glow / outer halo. */
    primaryGlowSoft: palette.yellowGlowSoft,
    /** Foreground error color for error text and icons. */
    error: palette.errorLight,
    /** Foreground on top of error-filled surfaces. */
    onError: palette.onErrorLight,
    /** Low-opacity error fill for error chips and banners. */
    errorMuted: palette.errorMutedLight,
    /** Error-tinted border / shadow color for elevated error states. */
    errorGlow: palette.errorGlowLight,
    /** Success / confirmed state color. */
    success: palette.success,
    /** Low-opacity success fill for success chips and banners. */
    successMuted: palette.successMutedLight,
    /** Success-tinted border color. */
    successBorder: palette.successBorderLight,
  },
} as const;

export const Fonts = Platform.select({
  ios: {
    sans: 'Inter',
    display: 'Space Grotesk',
    mono: 'Space Grotesk',
  },
  android: {
    sans: 'Inter',
    display: 'SpaceGrotesk',
    mono: 'SpaceGrotesk',
  },
  default: {
    sans: 'Inter, system-ui, sans-serif',
    display: '"Space Grotesk", system-ui, sans-serif',
    mono: '"Space Grotesk", ui-monospace, monospace',
  },
}) as { sans: string; display: string; mono: string };

export const Typography = {
  display: {
    fontFamily: Fonts.display,
    fontSize: 34,
    fontWeight: '700',
    lineHeight: 41,
    letterSpacing: -0.68,
  },
  title: {
    fontFamily: Fonts.display,
    fontSize: 36,
    fontWeight: '700',
    lineHeight: 44,
    letterSpacing: 3,
  },
  subtitle: {
    fontFamily: Fonts.sans,
    fontSize: 17,
    fontWeight: '400',
    lineHeight: 24,
    letterSpacing: -0.4,
  },
  body: {
    fontFamily: Fonts.sans,
    fontSize: 17,
    fontWeight: '400',
    lineHeight: 22,
    letterSpacing: -0.4,
  },
  bodySmall: {
    fontFamily: Fonts.sans,
    fontSize: 15,
    fontWeight: '400',
    lineHeight: 20,
    letterSpacing: -0.2,
  },
  label: {
    fontFamily: Fonts.display,
    fontSize: 12,
    fontWeight: '700',
    lineHeight: 16,
    letterSpacing: 0.96,
    textTransform: 'uppercase',
  },
  button: {
    fontFamily: Fonts.display,
    fontSize: 14,
    fontWeight: '600',
    lineHeight: 18,
    letterSpacing: 0.2,
  } as const,
  mono: {
    fontFamily: Fonts.mono,
    fontSize: 14,
    fontWeight: '500',
    lineHeight: 18,
    letterSpacing: 0,
  },
} as const;

export const Spacing = {
  /** Hairline gap between adjacent inline elements (icon-to-label nudge). */
  xs: 4,
  /** Tight intra-component spacing (icon-to-label gap, button inner padding). */
  sm: 8,
  /** Default content padding inside cards, rows, list items. */
  md: 16,
  /** Generous breathing room inside containers; section vertical rhythm. */
  lg: 24,
  /** Gap between major content blocks on a screen ("information-overload" guard from the design spec). */
  xl: 32,
  /** Hero / landing spacing — splash sections, top-of-screen drop. */
  xxl: 64,
  /** Standard horizontal margin from the screen edge (off-grid by design — pulled from Theme.md). */
  margin: 20,
  /** Internal gap between related items grouped inside a single card. */
  gutter: 12,
} as const;

export const Radius = {
  sm: 4,
  md: 12,
  lg: 16,
  xl: 22,
  full: 9999,
} as const;

export const BottomTabInset = Platform.select({ ios: 50, android: 80 }) ?? 0;

const lightTheme = {
  colors: Colors.light,
  fonts: Typography,
  spacing: Spacing,
  radius: Radius,
} as const;

const darkTheme = {
  colors: Colors.dark,
  fonts: Typography,
  spacing: Spacing,
  radius: Radius,
} as const;

export const appThemes = {
  light: lightTheme,
  dark: darkTheme,
} as const;
