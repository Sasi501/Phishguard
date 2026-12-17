import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import './i18n'
import { installFetchGuard } from './lib/http'

// F09 — every fetch gets a default timeout; 401s broadcast session expiry.
installFetchGuard()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
