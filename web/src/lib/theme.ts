// Two visual modes, dark and light. The default follows the system
// (`prefers-color-scheme`); a manual choice is remembered in localStorage.
//
// The mode is applied as `data-theme` on <html>. With no attribute the
// stylesheet's `color-scheme: light dark` lets the browser pick, and every
// surface is derived from CSS system colours (see styles/tokens.css).
import { useCallback, useEffect, useState } from 'react'

export type ThemeMode = 'system' | 'light' | 'dark'
export type Scheme = 'light' | 'dark'

const STORAGE_KEY = 'microclaw_appearance'
const darkQuery = () => window.matchMedia('(prefers-color-scheme: dark)')

export function readThemeMode(): ThemeMode {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    return saved === 'light' || saved === 'dark' ? saved : 'system'
  } catch {
    return 'system'
  }
}

export function applyThemeMode(mode: ThemeMode): void {
  const root = document.documentElement
  if (mode === 'system') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', mode)
}

function saveThemeMode(mode: ThemeMode): void {
  try {
    if (mode === 'system') localStorage.removeItem(STORAGE_KEY)
    else localStorage.setItem(STORAGE_KEY, mode)
  } catch {
    // storage unavailable (private mode): the choice lasts for this page only
  }
}

export function useTheme() {
  const [mode, setModeState] = useState<ThemeMode>(readThemeMode)
  const [systemDark, setSystemDark] = useState<boolean>(() => darkQuery().matches)

  useEffect(() => {
    const query = darkQuery()
    const onChange = () => setSystemDark(query.matches)
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  }, [])

  const setMode = useCallback((next: ThemeMode) => {
    applyThemeMode(next)
    saveThemeMode(next)
    setModeState(next)
  }, [])

  const scheme: Scheme = mode === 'system' ? (systemDark ? 'dark' : 'light') : mode
  const toggle = useCallback(() => setMode(scheme === 'dark' ? 'light' : 'dark'), [scheme, setMode])

  return { mode, scheme, setMode, toggle }
}
