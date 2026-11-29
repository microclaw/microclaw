// Dark/light toggle shown in every page header. The current mode comes from
// the app-level theme context.
import { createContext, useContext } from 'react'
import type { useTheme } from '../lib/theme'
import { Button } from './index'
import { MoonIcon, SunIcon } from './icons'

export const ThemeContext = createContext<ReturnType<typeof useTheme> | null>(null)

export function useThemeContext() {
  const theme = useContext(ThemeContext)
  if (!theme) throw new Error('ThemeContext is missing')
  return theme
}

export function ThemeToggle() {
  const { scheme, toggle } = useThemeContext()
  const next = scheme === 'dark' ? 'light' : 'dark'
  return (
    <Button variant="ghost" icon onClick={toggle} aria-label={`Switch to ${next} mode`} data-testid="theme-toggle">
      {scheme === 'dark' ? <SunIcon /> : <MoonIcon />}
    </Button>
  )
}
