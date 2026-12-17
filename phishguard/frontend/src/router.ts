import { useSyncExternalStore } from 'react'

/* ---------------------------------------------------------------------------
   Minimal history-API router — no external dependency.
   navigate() pushes state and notifies subscribers; popstate handles
   browser back/forward. Path is always normalized (no trailing slash).
   --------------------------------------------------------------------------- */

const listeners = new Set<() => void>()

function emit() {
  listeners.forEach(l => l())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  window.addEventListener('popstate', listener)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('popstate', listener)
  }
}

function getSnapshot(): string {
  const p = window.location.pathname
  return p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p
}

export function navigate(to: string) {
  const target = to.length > 1 && to.endsWith('/') ? to.slice(0, -1) : to
  if (target === getSnapshot()) return
  window.history.pushState({}, '', target)
  emit()
}

export function usePathname(): string {
  return useSyncExternalStore(subscribe, getSnapshot)
}
