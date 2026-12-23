import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

const securityHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}

function productionCsp(apiBaseUrl) {
  let apiSource = "'self'"
  if (!apiBaseUrl.startsWith('/')) {
    let apiUrl
    try {
      apiUrl = new URL(apiBaseUrl)
    } catch {
      throw new Error('VITE_API_BASE_URL must be a relative path or HTTPS URL for production builds')
    }
    if (apiUrl.protocol !== 'https:' || !apiUrl.hostname) {
      throw new Error('VITE_API_BASE_URL must use HTTPS for production builds')
    }
    apiSource += ` ${apiUrl.origin}`
  }
  return [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    `connect-src ${apiSource}`,
  ].join('; ')
}

function cspMetaPlugin(policy) {
  return {
    name: 'project072-production-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace(
        '</head>',
        `  <meta http-equiv="Content-Security-Policy" content="${policy}" />\n  </head>`,
      )
    },
  }
}

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_')
  const devPort = Number.parseInt(process.env.P072_E2E_VITE_PORT || '5173', 10)
  const apiBaseUrl = env.VITE_API_BASE_URL || '/api/v1'
  const devApiOrigin = apiBaseUrl.startsWith('/')
    ? 'http://127.0.0.1:8000'
    : new URL(apiBaseUrl).origin
  const devCsp = [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    `connect-src 'self' ${devApiOrigin} ws://127.0.0.1:${devPort}`,
  ].join('; ')

  return {
    plugins: [
      react(),
      ...(command === 'build' ? [cspMetaPlugin(productionCsp(apiBaseUrl))] : []),
    ],
    server: {
      host: '127.0.0.1',
      port: devPort,
      strictPort: true,
      proxy: {
        '/api': { target: 'http://127.0.0.1:8000', changeOrigin: false },
      },
      headers: { ...securityHeaders, 'Content-Security-Policy': devCsp },
    },
  }
})
