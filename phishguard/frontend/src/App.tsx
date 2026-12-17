import { Suspense, lazy, useState, useEffect, useRef } from 'react'
import useAnalysis from './hooks/useAnalysis'
import type { ScanEntry, AnalyzeRequest } from './types/api'
import { SIZES } from './theme'
import { usePathname, navigate } from './router'
import { matchRoute } from './routes'
import NavigationBar from './components/NavigationBar'
import TopBar from './components/TopBar'
import ErrorBanner from './components/ErrorBanner'
import ErrorBoundary from './components/ErrorBoundary'
import ConnectionBanner from './components/ConnectionBanner'
import NotFound from './components/NotFound'
import Footer from './components/Footer'
import { useOnlineStatus } from './hooks/useOnlineStatus'
import { SESSION_EXPIRED_EVENT } from './lib/http'

// F04 — route-level code splitting: every page panel loads on demand so the
// initial bundle stays small. Only the app shell ships eagerly.
const ScannerPanel = lazy(() => import('./components/ScannerPanel'))
const ThreatMeter = lazy(() => import('./components/ThreatMeter'))
const RiskAssessmentCard = lazy(() => import('./components/RiskAssessmentCard'))
const BasicDetectionSummary = lazy(() => import('./components/BasicDetectionSummary'))
const URLAnatomy = lazy(() => import('./components/URLAnatomy'))
const XAIPanel = lazy(() => import('./components/XAIPanel'))
const EngineSignalCard = lazy(() => import('./components/EngineSignalCard'))
const ModelRegistryPanel = lazy(() => import('./components/ModelRegistryPanel'))
const ModelEvaluationCenter = lazy(() => import('./components/ModelEvaluationCenter'))
const EvidenceMatrix = lazy(() => import('./components/EvidenceMatrix'))
const VisualIntelPanel = lazy(() => import('./components/VisualIntelPanel'))
const ScanAnalytics = lazy(() => import('./components/ScanAnalytics'))
const CampaignPanel = lazy(() => import('./components/CampaignPanel'))
const PhaseIIPanel = lazy(() => import('./components/PhaseIIPanel'))
const GraphPanel = lazy(() => import('./components/GraphPanel'))
const IntelPanel = lazy(() => import('./components/IntelPanel'))
const EmailPanel = lazy(() => import('./components/EmailPanel'))
const SocPanel = lazy(() => import('./components/SocPanel'))
const InvestigationsPanel = lazy(() => import('./components/InvestigationsPanel'))
const HuntPanel = lazy(() => import('./components/HuntPanel'))
const CompliancePanel = lazy(() => import('./components/CompliancePanel'))
const EarlyWarnPanel = lazy(() => import('./components/EarlyWarnPanel'))
const GlobalDashboard = lazy(() => import('./components/GlobalDashboard'))
const ScanHistory = lazy(() => import('./components/ScanHistory'))
const HITLLabelingPanel = lazy(() => import('./components/HITLLabelingPanel'))
const EngineStatus = lazy(() => import('./components/EngineStatus'))
const HeroDashboard = lazy(() => import('./components/HeroDashboard'))
const VerdictAction = lazy(() => import('./components/VerdictAction'))
const SettingsPanel = lazy(() => import('./components/SettingsPanel'))
const HelpPage = lazy(() => import('./components/HelpPage'))
import './App.css'

function App() {
  const path = usePathname()
  const analysis = useAnalysis()
  const [history, setHistory] = useState<ScanEntry[]>([])
  const [activeEntry, setActiveEntry] = useState<ScanEntry | null>(null)
  const lastUrlRef = useRef<string>('')
  const lastInputRef = useRef({ hasText: false, hasImage: false })
  const [latestResultAt, setLatestResultAt] = useState<Date | null>(null)
  const [viewMode, setViewMode] = useState<'basic' | 'advanced'>('basic')
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const online = useOnlineStatus()
  const [sessionExpired, setSessionExpired] = useState(false)

  // F09 — any authenticated API call returning 401 broadcasts this event.
  useEffect(() => {
    const onExpired = () => setSessionExpired(true)
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired)
  }, [])

  // Route metadata → document title; reset scroll on navigation.
  useEffect(() => {
    const meta = matchRoute(path)
    document.title = meta ? `${meta.title} — PhishGuard` : 'Page not found — PhishGuard'
    window.scrollTo(0, 0)
    setMobileOpen(false)
  }, [path])

  // Close the mobile drawer on Escape
  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMobileOpen(false) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mobileOpen])




  // When a new result arrives, prepend to history
  useEffect(() => {
    if (!analysis.result) return
    const timestamp = new Date()
    const entry: ScanEntry = {
      id: crypto.randomUUID(),
      timestamp,
      url: lastUrlRef.current,
      result: analysis.result,
      ...lastInputRef.current,
    }
    setLatestResultAt(timestamp)
    setHistory(prev => [entry, ...prev].slice(0, SIZES.historyMax))
  }, [analysis.result])

  const handleSubmit = (req: AnalyzeRequest) => {
    setActiveEntry(null)
    lastUrlRef.current = req.url
    lastInputRef.current = { hasText: Boolean(req.text?.trim()), hasImage: Boolean(req.image) }
    analysis.analyze(req)
  }

  const handleHistorySelect = (entry: ScanEntry) => {
    setActiveEntry(entry)
    navigate('/scan')
  }

  const handleBackToDashboard = () => {
    setActiveEntry(null)
    analysis.reset()
    navigate('/')
  }

  const displayResult = activeEntry?.result ?? analysis.result
  const resultUrl = activeEntry?.url ?? lastUrlRef.current
  const goGuestHome = () => navigate('/')

  const renderResults = () => displayResult && (
    <div className="app-results">
      <div className="app-results__overview">
        <RiskAssessmentCard
          score={displayResult.ensemble_score_percent}
          riskLevel={displayResult.ensemble_risk_level}
          url={resultUrl}
        />
        <ThreatMeter
          score={displayResult.ensemble_score_percent}
          riskLevel={displayResult.ensemble_risk_level}
        />
      </div>

      <VerdictAction
        riskLevel={displayResult.ensemble_risk_level}
        analysisStatus={displayResult.analysis_status}
      />

      {viewMode === 'basic' ? (
        <BasicDetectionSummary
          result={displayResult}
          onViewDetails={() => setViewMode('advanced')}
        />
      ) : (
        <>
          {displayResult.xai?.engine_signals && (
            <section className="engine-signals-section glass-card" aria-labelledby="engine-signals-heading">
              <header className="engine-signals-section__header">
                <h2 id="engine-signals-heading" className="engine-signals-section__title">Individual Engine Signals</h2>
                <p>Each signal is an individual evidence input, not the final ensemble score.</p>
              </header>
              <div className="engine-signals-section__grid">
                {displayResult.xai.engine_signals
                  .filter(signal => signal.score_type === 'engine_signal')
                  .map((signal, index) => (
                    <EngineSignalCard key={`${signal.source ?? signal.engine}-${index}`} signal={signal} />
                  ))}
              </div>
            </section>
          )}

          <URLAnatomy url={resultUrl} />
          <XAIPanel
            summary={displayResult.xai_summary}
            reasons={displayResult.reasons ?? []}
            xai={displayResult.xai ?? null}
            ensembleScore={displayResult.ensemble_score_percent}
            ensembleRiskLevel={displayResult.ensemble_risk_level}
            submittedUrl={resultUrl}
            receivedAt={activeEntry?.timestamp ?? latestResultAt ?? undefined}
            submittedText={activeEntry ? activeEntry.hasText ?? false : lastInputRef.current.hasText}
            submittedImage={activeEntry ? activeEntry.hasImage ?? false : lastInputRef.current.hasImage}
            analysisStatus={displayResult.analysis_status}
            engineStatus={displayResult.engine_status}
          />
          <EvidenceMatrix result={displayResult} />

          {displayResult.thumbnail_base64 && (
            <div className="app-thumbnail glass-card">
              <h3>Page Thumbnail</h3>
              <img src={`data:image/jpeg;base64,${displayResult.thumbnail_base64}`} alt="Page thumbnail" />
            </div>
          )}

          {(displayResult.visual_intel || displayResult.visual_intelligence) && (
            <VisualIntelPanel intel={displayResult.visual_intel ?? displayResult.visual_intelligence} />
          )}
        </>
      )}
    </div>
  )

  const renderPage = () => {
    switch (path) {
      case '/':
        return <HeroDashboard onStartScan={() => navigate('/scan')} history={history} onSelectEntry={handleHistorySelect} />
      case '/scan':
        return (
          <>
            {analysis.error && !activeEntry && (
              <ErrorBanner
                message={analysis.error}
                onDismiss={analysis.reset}
                onRetry={() => { void analysis.retry() }}
              />
            )}
            <div className="app-scanner-wrapper">
              <ScannerPanel loading={analysis.loading} onSubmit={handleSubmit} />
              {!analysis.loading && displayResult && (
                <button className="app-back-btn" onClick={handleBackToDashboard} type="button">
                  ← Back to Command Center
                </button>
              )}
            </div>
            {renderResults()}
            {history.length > 0 && (
              <ScanHistory entries={history} onSelect={handleHistorySelect} />
            )}
            {viewMode === 'advanced' && <EngineStatus />}
          </>
        )
      case '/history':
        return history.length > 0
          ? <ScanHistory entries={history} onSelect={handleHistorySelect} defaultExpanded />
          : (
            <div className="pg-empty pg-card">
              <div className="pg-empty__title">No scans yet</div>
              <div className="pg-empty__hint">Scan a URL to build your session history.</div>
              <button type="button" className="pg-btn pg-btn--primary" onClick={() => navigate('/scan')}>
                Open URL Scanner
              </button>
            </div>
          )
      case '/analysis/deep-scan': return <PhaseIIPanel />
      case '/analysis/email': return <EmailPanel />
      case '/analysis/threat-intelligence': return <IntelPanel />
      case '/analysis/campaigns': return <CampaignPanel />
      case '/analysis/graph': return <GraphPanel />
      case '/analysis/analytics': return <ScanAnalytics entries={history} />
      case '/security/dashboard': return <GlobalDashboard onGuest={goGuestHome} />
      case '/security/soc': return <SocPanel onGuest={goGuestHome} />
      case '/security/investigations': return <InvestigationsPanel onGuest={goGuestHome} />
      case '/security/threat-hunting': return <HuntPanel onGuest={goGuestHome} />
      case '/security/compliance': return <CompliancePanel onGuest={goGuestHome} />
      case '/security/early-warning': return <EarlyWarnPanel onGuest={goGuestHome} />
      case '/models/evaluation': return <ModelEvaluationCenter />
      case '/models/registry': return <ModelRegistryPanel />
      case '/models/hitl': return <HITLLabelingPanel />
      case '/settings':
        return (
          <div className="settings-page">
            <SettingsPanel onClose={() => navigate('/')} />
          </div>
        )
      case '/help': return <HelpPage />
      default: return <NotFound />
    }
  }

  return (
    <div className="pg-shell">
      <NavigationBar
        path={path}
        onNavigate={navigate}
        viewMode={viewMode}
        onViewModeChange={setViewMode}
        collapsed={collapsed}
        onCollapsedChange={setCollapsed}
        mobileOpen={mobileOpen}
        onMobileClose={() => setMobileOpen(false)}
      />
      <div className="pg-content">
        {mobileOpen && (
          <div className="pg-scrim" onClick={() => setMobileOpen(false)} aria-hidden="true" />
        )}
        <TopBar path={path} onMenuToggle={() => setMobileOpen(o => !o)} />
        <ConnectionBanner
          online={online}
          sessionExpired={sessionExpired}
          onDismissSession={() => setSessionExpired(false)}
        />
        <main className={`app-main ${viewMode === 'advanced' ? 'app-main--advanced' : ''}`}>
          {/* F09 — key by route so a crash in one panel never takes down the
              shell, and navigating away remounts the boundary fresh. */}
          <ErrorBoundary key={path}>
            <Suspense fallback={<div className="pg-route-loading" aria-busy="true" />}>
              {renderPage()}
            </Suspense>
          </ErrorBoundary>
        </main>
        <Footer />
      </div>
    </div>
  )
}

export default App
