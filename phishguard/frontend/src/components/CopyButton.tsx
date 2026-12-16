import { useRef, useState } from 'react'

interface Props {
  text: string
  label?: string
  className?: string
  ariaLabel?: string
}

/** Compact copy-to-clipboard control with transient feedback. */
export default function CopyButton({ text, label = 'Copy', className, ariaLabel }: Props) {
  const [state, setState] = useState<'idle' | 'ok' | 'fail'>('idle')
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setState('ok')
    } catch {
      setState('fail')
    }
    if (timer.current) clearTimeout(timer.current)
    timer.current = setTimeout(() => setState('idle'), 1600)
  }

  return (
    <button
      type="button"
      className={`copy-btn ${className ?? ''}`}
      onClick={copy}
      aria-label={ariaLabel ?? `Copy ${label.toLowerCase()}`}
      title={state === 'ok' ? 'Copied' : state === 'fail' ? 'Copy failed' : `Copy ${label.toLowerCase()}`}
    >
      {state === 'ok' ? '✓ Copied' : state === 'fail' ? '✗ Failed' : label}
    </button>
  )
}
