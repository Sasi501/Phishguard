import './AccessGate.css'

interface AccessGateProps {
  title: string
  description: string
  username: string
  password: string
  onUsernameChange: (value: string) => void
  onPasswordChange: (value: string) => void
  onLogin: () => void
  authError?: string | null
  /** Optional permission-denied notice (e.g. authenticated but wrong role). */
  deniedMessage?: string | null
  /** Called when the user chooses to continue without signing in. */
  onGuest?: () => void
}

/**
 * Shared "Access Required" gate for analyst/org-restricted modules.
 * Public modules never render this — guest scanning stays uninterrupted.
 */
export default function AccessGate({
  title,
  description,
  username,
  password,
  onUsernameChange,
  onPasswordChange,
  onLogin,
  authError,
  deniedMessage,
  onGuest,
}: AccessGateProps) {
  const canSubmit = Boolean(username.trim() && password)
  return (
    <section className="access-gate glass-card" aria-labelledby="access-gate-title">
      <div className="access-gate__icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
             strokeLinecap="round" strokeLinejoin="round" width="26" height="26">
          <rect x="4" y="10" width="16" height="10" rx="2" />
          <path d="M8 10V7a4 4 0 0 1 8 0v3" />
        </svg>
      </div>
      <p className="access-gate__eyebrow">RESTRICTED MODULE</p>
      <h2 id="access-gate-title" className="access-gate__title">{title}</h2>
      <p className="access-gate__badge">Authentication Required</p>
      <p className="access-gate__desc">{description}</p>

      <div className="access-gate__form">
        <input
          className="pg-input"
          placeholder="Username"
          aria-label="Username"
          autoComplete="username"
          value={username}
          onChange={e => onUsernameChange(e.target.value)}
        />
        <input
          className="pg-input"
          placeholder="Password"
          type="password"
          aria-label="Password"
          autoComplete="current-password"
          value={password}
          onChange={e => onPasswordChange(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && canSubmit && onLogin()}
        />
        <button
          className="pg-btn pg-btn--primary access-gate__signin"
          onClick={onLogin}
          disabled={!canSubmit}
        >
          Sign In
        </button>
      </div>

      {authError && <p className="access-gate__error" role="alert">{authError}</p>}
      {deniedMessage && <p className="access-gate__denied" role="alert">{deniedMessage}</p>}

      {onGuest && (
        <button type="button" className="access-gate__guest" onClick={onGuest}>
          Continue as Guest
        </button>
      )}
    </section>
  )
}
