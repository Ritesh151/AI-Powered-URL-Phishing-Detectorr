/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#0f172a',
          green: '#00ff88',
          blue: '#00d4ff',
          purple: '#8b5cf6',
        },
      },
      animation: {
        'scan': 'scan 2s linear infinite',
        'glow': 'glow 2s ease-in-out infinite alternate',
      },
      keyframes: {
        scan: {
          '0%': { transform: 'translateX(-100%)' },
          '100%': { transform: 'translateX(100%)' },
        },
        glow: {
          from: { boxShadow: '0 0 20px #00ff88' },
          to: { boxShadow: '0 0 30px #00d4ff' },
        },
      },
    },
  },
  plugins: [],
}
