import { matchRoute } from '../routes'
import './TopBar.css'

type Props = {
  path: string
  onMenuToggle: () => void
}

export default function TopBar({ path, onMenuToggle }: Props) {
  const meta = matchRoute(path)
  const isHome = path === '/'

  return (
    <header className="pg-topbar">
      <button
        type="button"
        className="pg-topbar__menu"
        onClick={onMenuToggle}
        aria-label="Open navigation menu"
        aria-expanded="false"
      >
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
          <path d="M4 6h16M4 12h16M4 18h16" />
        </svg>
      </button>

      <nav className="pg-topbar__crumbs" aria-label="Breadcrumb">
        <span className="pg-topbar__crumb">PhishGuard</span>
        {!isHome && meta && (
          <>
            <span className="pg-topbar__sep" aria-hidden="true">/</span>
            <span className="pg-topbar__crumb pg-topbar__crumb--current" aria-current="page">
              {meta.title}
            </span>
          </>
        )}
        {!isHome && !meta && (
          <>
            <span className="pg-topbar__sep" aria-hidden="true">/</span>
            <span className="pg-topbar__crumb pg-topbar__crumb--current" aria-current="page">Page not found</span>
          </>
        )}
      </nav>

      {meta?.description && (
        <span className="pg-topbar__desc">{meta.description}</span>
      )}
    </header>
  )
}
