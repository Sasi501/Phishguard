import './ConnectionBanner.css'

interface ConnectionBannerProps {
  online: boolean
  sessionExpired: boolean
  onDismissSession: () => void
}

/**
 * F09 — persistent connectivity/session notices. Offline is shown while the
 * browser reports no connectivity; session expiry appears when any API call
 * returns 401 (the fetch guard broadcasts it).
 */
export default function ConnectionBanner({
  online,
  sessionExpired,
  onDismissSession,
}: ConnectionBannerProps) {
  if (online && !sessionExpired) return null
  return (
    <div className="conn-banner" role="status" aria-live="polite">
      {!online && (
        <p className="conn-banner__msg">
          You are offline. Scans and data refreshes will fail until your
          connection returns — previously loaded results remain available.
        </p>
      )}
      {sessionExpired && (
        <p className="conn-banner__msg">
          Your session expired. Sign in again to continue using protected
          features.
          <button
            type="button"
            className="conn-banner__action"
            onClick={onDismissSession}
          >
            Dismiss
          </button>
        </p>
      )}
    </div>
  )
}
