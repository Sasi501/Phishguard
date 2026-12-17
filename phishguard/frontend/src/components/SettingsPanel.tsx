import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import './SettingsPanel.css'

interface SettingsPanelProps {
  onClose: () => void
}

type Theme = 'dark' | 'light'

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme
  try { localStorage.setItem('pg-theme', theme) } catch { /* storage unavailable */ }
}

export default function SettingsPanel({ onClose }: SettingsPanelProps) {
  const { t, i18n } = useTranslation()
  const [reducedMotion, setReducedMotion] = useState(
    localStorage.getItem('reducedMotion') === 'true'
  )
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem('pg-theme')
    return saved === 'light' ? 'light' : 'dark'
  })

  const handleLanguageChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    i18n.changeLanguage(e.target.value)
    localStorage.setItem('language', e.target.value)
  }

  const handleMotionToggle = () => {
    const newMotion = !reducedMotion
    setReducedMotion(newMotion)
    document.documentElement.classList.toggle('reduced-motion', newMotion)
    localStorage.setItem('reducedMotion', String(newMotion))
  }

  const handleThemeChange = (next: Theme) => {
    setTheme(next)
    applyTheme(next)
  }

  useEffect(() => {
    const savedLang = localStorage.getItem('language')
    if (savedLang && savedLang !== i18n.language) {
      void i18n.changeLanguage(savedLang)
    }
    document.documentElement.classList.toggle('reduced-motion', reducedMotion)
    applyTheme(theme)
  }, [i18n, reducedMotion, theme])

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  return (
    <aside className="settings-panel glass-card" aria-labelledby="settings-panel-title">
      <div className="settings-panel__header">
        <h2 id="settings-panel-title">{t('settings.title')}</h2>
        <button className="settings-panel__close" onClick={onClose} aria-label={t('settings.close')}>✕</button>
      </div>

      <div className="settings-panel__content">
        <section className="settings-section" aria-labelledby="settings-appearance">
          <h3 id="settings-appearance" className="settings-section__title">Appearance</h3>

          <div className="settings-panel__group">
            <span className="settings-panel__group-label" id="settings-theme-label">Theme</span>
            <div className="settings-theme" role="radiogroup" aria-labelledby="settings-theme-label">
              <button
                type="button"
                role="radio"
                aria-checked={theme === 'dark'}
                className={`settings-theme__btn ${theme === 'dark' ? 'settings-theme__btn--active' : ''}`}
                onClick={() => handleThemeChange('dark')}
              >
                Dark
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={theme === 'light'}
                className={`settings-theme__btn ${theme === 'light' ? 'settings-theme__btn--active' : ''}`}
                onClick={() => handleThemeChange('light')}
              >
                Light
              </button>
            </div>
          </div>

          <div className="settings-panel__group">
            <label className="settings-panel__checkbox-label">
              <input
                type="checkbox"
                checked={reducedMotion}
                onChange={handleMotionToggle}
              />
              {t('settings.reduced_motion')}
            </label>
            <span className="settings-panel__hint">Reduce animations and transitions across the interface.</span>
          </div>
        </section>

        <section className="settings-section" aria-labelledby="settings-general">
          <h3 id="settings-general" className="settings-section__title">General</h3>
          <div className="settings-panel__group">
            <label htmlFor="settings-language">{t('settings.language')}</label>
            <select id="settings-language" value={i18n.language} onChange={handleLanguageChange} className="settings-panel__select">
              <option value="en">English</option>
              <option value="hi">हिंदी (Hindi)</option>
              <option value="ta">தமிழ் (Tamil)</option>
              <option value="fr">Français (French)</option>
            </select>
          </div>
        </section>

        <section className="settings-section" aria-labelledby="settings-about">
          <h3 id="settings-about" className="settings-section__title">About</h3>
          <div className="settings-panel__group">
            <span className="settings-panel__hint">
              PhishGuard AI — multi-modal phishing detection ensemble.
              Preferences are stored locally in your browser.
            </span>
          </div>
        </section>
      </div>
    </aside>
  )
}
