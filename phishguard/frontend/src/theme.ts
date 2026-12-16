export const COLORS = {
  baseBg:         '#0b1220',
  neonCyan:       '#38bdf8',
  neonAmber:      '#fbbf24',
  neonCrimson:    '#f87171',
  neonGreen:      '#34d399',
  glass:          '#111a2e',
  glassBorder:    '#24334f',
  glassShadow:    '0 1px 2px rgba(2, 6, 16, 0.4), 0 4px 16px rgba(2, 6, 16, 0.25)',
  text:           '#e6edf7',
  textMuted:      '#93a1b8',
} as const

export const FONTS = {
  body:    "'Inter', system-ui, sans-serif",
  heading: "'Inter', system-ui, sans-serif",
  mono:    "'JetBrains Mono', ui-monospace, monospace",
} as const

export const DURATIONS = {
  arcFill:        1200,   // ms — ThreatMeter arc ease-out fill
  barFill:        800,    // ms — EnginePanel bar fill
  barStagger:     150,    // ms — delay between each bar
  scanLine:       1200,   // ms — loading scan-line sweep loop
  spinner:        900,    // ms — loading arc rotation
  particleMin:    0.2,    // px/frame — slowest particle drift
  particleMax:    1.0,    // px/frame — fastest particle drift
  badgePulse:     1500,   // ms — phishing ThreatBadge glow pulse
  systemPulse:    2000,   // ms — core system status nav pulse
  xaiStagger:     80,     // ms — XAI list item fade-in delay
  xaiFade:        300,    // ms — each XAI item fade duration
  statusCycle:    1000,   // ms — loading status message rotation
} as const

export const SIZES = {
  navHeight:      64,     // px
  scannerMaxW:    680,    // px
  historyMax:     20,     // entries
  urlTruncate:    50,     // characters
  imageSizeLimit: 10 * 1024 * 1024,  // 10 MB in bytes
} as const

// Risk level → accent color mapping
export const RISK_COLORS: Record<string, string> = {
  safe:       COLORS.neonGreen,
  low:        COLORS.neonCyan,
  medium:     COLORS.neonAmber,
  high:       COLORS.neonCrimson,
  suspicious: COLORS.neonAmber,
  phishing:   COLORS.neonCrimson,
  unavailable: COLORS.textMuted,
}
