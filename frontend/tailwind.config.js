/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        void: 'var(--bg-main)',
        sidebar: 'var(--bg-sidebar)',
        card: 'var(--bg-card)',
        elevated: 'var(--bg-elevated)',
        neon: 'var(--accent-primary)',
        forest: 'var(--accent-secondary)',
        softgreen: 'var(--accent-soft)',
        ink: 'var(--text-main)',
        muted: 'var(--text-secondary)',
        edge: 'var(--border-color)',
        danger: '#FF493D',
        warn: '#E6A23C',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        sm: '2px',
        DEFAULT: '3px',
        md: '4px',
        lg: '5px',
      },
    },
  },
  plugins: [],
};
