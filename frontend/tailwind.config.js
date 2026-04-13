/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        brand: {
          50: '#e8eaf6',
          100: '#c5cae9',
          500: '#3949ab',
          600: '#3035a8',
          700: '#283593',
          800: '#1a237e',
          900: '#0d1757',
        },
      },
    },
  },
  plugins: [],
}
