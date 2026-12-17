import { navigate } from '../router'
import './NotFound.css'

export default function NotFound() {
  return (
    <div className="pg-notfound">
      <img src="/logo.svg" alt="PhishGuard" width="56" height="56" className="pg-notfound__logo" />
      <div className="pg-notfound__code">404</div>
      <h1 className="pg-notfound__title">Page not found</h1>
      <p className="pg-notfound__text">
        The page you requested does not exist or may have been moved.
      </p>
      <button type="button" className="pg-btn pg-btn--primary" onClick={() => navigate('/')}>
        Return to Command Center
      </button>
    </div>
  )
}
