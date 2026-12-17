import { Component, type ReactNode } from 'react'
import './ErrorBoundary.css'

interface Props {
  children: ReactNode
}

interface State {
  hasError: boolean
}

/**
 * F09 — route-level error boundary. A render crash in any lazy panel shows a
 * recoverable fallback instead of unmounting the whole app shell. App mounts
 * it with `key={path}` so navigating to another route remounts it fresh.
 */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false }

  static getDerivedStateFromError(): State {
    return { hasError: true }
  }

  private retry = () => this.setState({ hasError: false })

  private reload = () => window.location.reload()

  render() {
    if (!this.state.hasError) return this.props.children
    return (
      <div className="error-boundary pg-card" role="alert">
        <h2 className="error-boundary__title">This panel failed to load</h2>
        <p className="error-boundary__text">
          Something went wrong while rendering this page. Your data is safe —
          try again or reload the application.
        </p>
        <div className="error-boundary__actions">
          <button type="button" className="pg-btn pg-btn--primary" onClick={this.retry}>
            Try again
          </button>
          <button type="button" className="pg-btn" onClick={this.reload}>
            Reload app
          </button>
        </div>
      </div>
    )
  }
}
