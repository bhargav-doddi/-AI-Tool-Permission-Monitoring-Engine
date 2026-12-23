module.exports = {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        ink: '#07111f', panel: '#0c1828', line: '#1d3045', muted: '#91a1b4',
        cyan: '#45d6dc', mint: '#57d4a2', amber: '#f3bc65', rose: '#fa7b86'
      },
      boxShadow: { soft: '0 18px 50px rgba(0,0,0,.24)' },
    },
  },
  plugins: [],
}
