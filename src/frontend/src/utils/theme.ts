export type ThemeName = 'dark' | 'light'

const KEY = 'buque-theme'

export function readTheme(): ThemeName {
  try {
    return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

export function applyTheme(theme: ThemeName, persist = false) {
  const root = document.documentElement
  root.classList.toggle('dark', theme === 'dark')
  root.classList.toggle('light', theme === 'light')
  if (persist) {
    try {
      localStorage.setItem(KEY, theme)
    } catch {
      /* ignore private mode */
    }
  }
  window.dispatchEvent(new CustomEvent('buque-theme', { detail: theme }))
}

export function chartPalette() {
  const style = getComputedStyle(document.documentElement)
  const pick = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback
  return {
    text: pick('--muted', '#8b9bb0'),
    line: pick('--border', '#243041'),
    accent: pick('--accent', '#2dd4bf'),
    danger: pick('--danger', '#f87171'),
    tooltipBg: pick('--dialog-bg', '#121821'),
    tooltipText: pick('--text', '#e6edf5'),
  }
}
