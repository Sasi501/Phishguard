import type { RiskLevel, AnalysisStatus } from '../types/api'
import './VerdictAction.css'

interface Props {
  riskLevel: RiskLevel
  analysisStatus?: AnalysisStatus | string | null
}

const GUIDANCE: Record<string, { title: string; body: string; tone: 'safe' | 'warn' | 'danger' | 'neutral' }> = {
  safe: {
    title: 'Recommended action',
    body: 'No significant phishing indicators were detected. You may proceed, but stay cautious with unfamiliar sites and never enter credentials on pages you reached through unexpected links.',
    tone: 'safe',
  },
  low: {
    title: 'Recommended action',
    body: 'Risk appears low. Verify the destination matches what you expected before continuing, especially if you arrived via email or message.',
    tone: 'safe',
  },
  medium: {
    title: 'Recommended action',
    body: 'Some risk signals were detected. Confirm the site is legitimate — check the domain carefully and avoid entering passwords or payment details until you are sure.',
    tone: 'warn',
  },
  suspicious: {
    title: 'Recommended action',
    body: 'This page shows suspicious characteristics. Do not enter credentials or personal information. Verify the destination through an independent channel before proceeding.',
    tone: 'warn',
  },
  high: {
    title: 'Recommended action',
    body: 'Strong phishing indicators were detected. Leave this page, do not enter any credentials, and report the link to your security team or the impersonated organization.',
    tone: 'danger',
  },
  phishing: {
    title: 'Recommended action',
    body: 'This page matches known phishing patterns. Do not interact with it further, never enter credentials, and report it to your security team.',
    tone: 'danger',
  },
  unavailable: {
    title: 'Assessment incomplete',
    body: 'The analysis could not produce a reliable verdict. Treat this link with caution and try scanning again later.',
    tone: 'neutral',
  },
}

const TONE_ICON = {
  safe: 'M20 6 9 17l-5-5',
  warn: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  danger: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  neutral: 'M12 8v4M12 16h.01M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z',
} as const

export default function VerdictAction({ riskLevel, analysisStatus }: Props) {
  const partial = typeof analysisStatus === 'string' && /partial|degraded|incomplete/i.test(analysisStatus)
  const key = partial && riskLevel !== 'unavailable' ? riskLevel : (riskLevel in GUIDANCE ? riskLevel : 'unavailable')
  const g = GUIDANCE[key]
  const tone = partial && g.tone === 'safe' ? 'warn' : g.tone

  return (
    <section className={`verdict-action verdict-action--${tone}`} aria-label={g.title}>
      <span className="verdict-action__icon" aria-hidden="true">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d={TONE_ICON[tone]} />
        </svg>
      </span>
      <div className="verdict-action__body">
        <div className="verdict-action__title">{g.title}{partial && ' — partial assessment'}</div>
        <p className="verdict-action__text">{g.body}</p>
      </div>
    </section>
  )
}
