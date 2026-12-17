import { useRef, useState } from 'react'
import type { AnalyzeRequest, AnalyzeResponse, UseAnalysisState } from '../types/api'
import { normalizeAnalyzeResponse } from './analysisResponse'
import { isTimeoutError } from '../lib/http'

const API_URL = '/api/analyze-ensemble/'

const NETWORK_ERROR_MSG =
  'Unable to reach the analysis server. Check your connection and try again.'
const TIMEOUT_ERROR_MSG =
  'The analysis request timed out. The server may be busy — try again.'

interface State {
  loading: boolean
  result: AnalyzeResponse | null
  error: string | null
}

const INITIAL_STATE: State = {
  loading: false,
  result: null,
  error: null,
}

export default function useAnalysis(): UseAnalysisState {
  const [state, setState] = useState<State>(INITIAL_STATE)
  const inFlight = useRef(false)
  const lastRequest = useRef<AnalyzeRequest | null>(null)

  const run = async (req: AnalyzeRequest): Promise<void> => {
    lastRequest.current = req
    setState({ loading: true, result: null, error: null })

    const formData = new FormData()
    formData.append('url', req.url)
    if (req.text)  formData.append('text', req.text)
    if (req.image) formData.append('image', req.image)

    // 60-second deadline — the global fetch guard composes with this signal.
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 60_000)

    try {
      const resp = await fetch(API_URL, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      })
      clearTimeout(timer)

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}))
        throw new Error((err as Record<string, string>).detail ?? `Server error ${resp.status}`)
      }

      const payload: unknown = await resp.json()
      const data = normalizeAnalyzeResponse(payload)
      if (!data) throw new Error('Analysis server returned an invalid response.')

      setState({ loading: false, result: data, error: null })
    } catch (e: unknown) {
      clearTimeout(timer)

      // Classify transport failures; TimeoutError comes from the global
      // fetch guard when a request exceeds its deadline.
      const isNetwork =
        isTimeoutError(e) ||
        (e instanceof DOMException && e.name === 'AbortError') ||
        (e instanceof TypeError && e.message.toLowerCase().includes('fetch'))

      const message = isTimeoutError(e)
        ? TIMEOUT_ERROR_MSG
        : isNetwork
          ? NETWORK_ERROR_MSG
          : (e instanceof Error ? e.message : 'Unexpected error')

      setState({ loading: false, result: null, error: message })
    } finally {
      inFlight.current = false
    }
  }

  const analyze = async (req: AnalyzeRequest): Promise<void> => {
    // Duplicate-submit guard: one analysis at a time. ScannerPanel also
    // disables its submit button while loading — this is the second layer.
    if (inFlight.current) return
    inFlight.current = true
    await run(req)
  }

  const retry = async (): Promise<void> => {
    const req = lastRequest.current
    if (!req || inFlight.current) return
    inFlight.current = true
    await run(req)
  }

  const reset = (): void => {
    lastRequest.current = null
    setState(INITIAL_STATE)
  }

  return { ...state, analyze, retry, reset }
}
