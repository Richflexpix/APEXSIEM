/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg:       '#0a0e1a',
          surface:  '#111827',
          surface2: '#1a2235',
          border:   '#1f2d45',
          text:     '#e2e8f0',
          muted:    '#6b7280',
          accent:   '#3b82f6',
        },
        severity: {
          critical: '#ef4444',
          high:     '#f97316',
          medium:   '#eab308',
          low:      '#22c55e',
          info:     '#6366f1',
        },
      },
      fontFamily: { mono: ['JetBrains Mono', 'Fira Code', 'monospace'] },
    },
  },
  plugins: [],
}
