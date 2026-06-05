export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          blue: '#1e3c72',
          darkblue: '#2a5298',
          accent: '#007BFF',
          primary: '#667eea',
          secondary: '#764ba2',
          green: '#11998e',
          'green-light': '#38ef7d',
          orange: '#f093fb',
          'orange-light': '#f5576c',
          red: '#fa709a',
          'red-light': '#fee140',
        },
      },
      fontFamily: {
        sans: ['"Segoe UI"', 'Tahoma', 'Geneva', 'Verdana', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Fira Code"', 'monospace'],
      },
      animation: {
        'fadeInUp': 'fadeInUp 0.5s ease-out forwards',
        'fadeInScale': 'fadeInScale 0.4s ease-out forwards',
        'slideInRight': 'slideInRight 0.4s ease-out forwards',
        'shimmer': 'shimmer 2s linear infinite',
        'dotPulse': 'dotPulse 1.5s ease-in-out infinite',
        'skeletonPulse': 'skeletonPulse 1.5s ease-in-out infinite',
        'ping-slow': 'ping 3s cubic-bezier(0, 0, 0.2, 1) infinite',
      },
      keyframes: {
        fadeInUp: {
          '0%': { opacity: '0', transform: 'translateY(16px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        fadeInScale: {
          '0%': { opacity: '0', transform: 'scale(0.95)' },
          '100%': { opacity: '1', transform: 'scale(1)' },
        },
        slideInRight: {
          '0%': { opacity: '0', transform: 'translateX(16px)' },
          '100%': { opacity: '1', transform: 'translateX(0)' },
        },
        shimmer: {
          '0%': { backgroundPosition: '200% 0' },
          '100%': { backgroundPosition: '-200% 0' },
        },
        dotPulse: {
          '0%, 100%': { opacity: '0.4' },
          '50%': { opacity: '1' },
        },
        skeletonPulse: {
          '0%': { backgroundPosition: '200% 0' },
          '100%': { backgroundPosition: '-200% 0' },
        },
      },
      backgroundImage: {
        'gradient-radial': 'radial-gradient(var(--tw-gradient-stops))',
        'gradient-primary': 'linear-gradient(135deg, #667eea, #764ba2)',
        'gradient-green': 'linear-gradient(135deg, #11998e, #38ef7d)',
        'gradient-orange': 'linear-gradient(135deg, #f093fb, #f5576c)',
        'gradient-red': 'linear-gradient(135deg, #fa709a, #fee140)',
      },
    },
  },
  plugins: [],
};
