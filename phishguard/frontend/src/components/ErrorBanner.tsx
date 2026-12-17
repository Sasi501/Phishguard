import './ErrorBanner.css'

interface ErrorBannerProps {
  message: string
  onDismiss: () => void
  /** Optional recovery action (e.g. retry the failed request). */
  onRetry?: () => void
}

export default function ErrorBanner({ message, onDismiss, onRetry }: ErrorBannerProps) {
  return (
    <div role="alert" className="error-banner">
      <p className="error-banner__message">{message}</p>
      <div className="error-banner__actions">
        {onRetry && (
          <button
            className="error-banner__retry"
            onClick={onRetry}
            type="button"
          >
            Retry
          </button>
        )}
        <button
          className="error-banner__dismiss"
          onClick={onDismiss}
          aria-label="Dismiss error"
          type="button"
        >
          ×
        </button>
      </div>
    </div>
  )
}
