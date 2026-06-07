export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        cyber: {
          black: '#0a0a0a',
          dark: '#0f0f0f',
          darker: '#050505',
          surface: '#141414',
          'surface-2': '#1a1a1a',
          border: '#1f1f1f',
          red: '#ff0040',
          'red-dark': '#cc0033',
          'red-light': '#ff3366',
          'red-glow': '#ff0040',
          blue: '#0040ff',
          'blue-dark': '#0033cc',
          'blue-light': '#3366ff',
          'blue-glow': '#0040ff',
          purple: '#6600ff',
          green: '#00ff41',
          'green-dim': '#00cc33',
          text: '#c0c0c0',
          'text-dim': '#606060',
          'text-bright': '#ffffff',
        },
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', '"Share Tech Mono"', 'monospace'],
        display: ['"Orbitron"', '"JetBrains Mono"', 'monospace'],
        sans: ['"JetBrains Mono"', '"Share Tech Mono"', 'monospace'],
      },
      animation: {
        'matrix-rain': 'matrixRain 20s linear infinite',
        'pulse-red': 'pulseRed 2s ease-in-out infinite',
        'pulse-blue': 'pulseBlue 2s ease-in-out infinite',
        'glow-rotate': 'glowRotate 4s linear infinite',
        'scan-line': 'scanLine 8s linear infinite',
        'fade-in': 'fadeIn 0.5s ease-out forwards',
        'slide-up': 'slideUp 0.4s ease-out forwards',
        'terminal-blink': 'terminalBlink 1s step-end infinite',
        'data-stream': 'dataStream 3s linear infinite',
        'border-pulse': 'borderPulse 3s ease-in-out infinite',
      },
      keyframes: {
        matrixRain: {
          '0%': { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(100vh)' },
        },
        pulseRed: {
          '0%, 100%': { boxShadow: '0 0 5px rgba(255,0,64,0.3), 0 0 20px rgba(255,0,64,0.1)' },
          '50%': { boxShadow: '0 0 15px rgba(255,0,64,0.6), 0 0 40px rgba(255,0,64,0.2)' },
        },
        pulseBlue: {
          '0%, 100%': { boxShadow: '0 0 5px rgba(0,64,255,0.3), 0 0 20px rgba(0,64,255,0.1)' },
          '50%': { boxShadow: '0 0 15px rgba(0,64,255,0.6), 0 0 40px rgba(0,64,255,0.2)' },
        },
        glowRotate: {
          '0%': { filter: 'hue-rotate(0deg)' },
          '100%': { filter: 'hue-rotate(360deg)' },
        },
        scanLine: {
          '0%': { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(100vh)' },
        },
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        slideUp: {
          '0%': { opacity: '0', transform: 'translateY(20px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        terminalBlink: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0' },
        },
        dataStream: {
          '0%': { backgroundPosition: '0% 0%' },
          '100%': { backgroundPosition: '0% 200%' },
        },
        borderPulse: {
          '0%, 100%': { borderColor: 'rgba(255,0,64,0.3)' },
          '50%': { borderColor: 'rgba(0,64,255,0.6)' },
        },
      },
      backgroundImage: {
        'cyber-grid': 'linear-gradient(rgba(255,0,64,0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(255,0,64,0.03) 1px, transparent 1px)',
        'cyber-grid-blue': 'linear-gradient(rgba(0,64,255,0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0,64,255,0.03) 1px, transparent 1px)',
        'gradient-red': 'linear-gradient(135deg, #ff0040, #cc0033)',
        'gradient-blue': 'linear-gradient(135deg, #0040ff, #0033cc)',
        'gradient-red-blue': 'linear-gradient(135deg, #ff0040, #0040ff)',
      },
      boxShadow: {
        'cyber-red': '0 0 10px rgba(255,0,64,0.3), 0 0 30px rgba(255,0,64,0.1)',
        'cyber-blue': '0 0 10px rgba(0,64,255,0.3), 0 0 30px rgba(0,64,255,0.1)',
        'cyber-red-lg': '0 0 20px rgba(255,0,64,0.4), 0 0 60px rgba(255,0,64,0.15)',
        'cyber-blue-lg': '0 0 20px rgba(0,64,255,0.4), 0 0 60px rgba(0,64,255,0.15)',
      },
    },
  },
  plugins: [],
};
