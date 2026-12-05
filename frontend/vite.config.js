import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The launcher passes the token only to this server process. It is never a VITE_
// variable and never enters the bundle. Proxy is intentionally loopback-only.
const frontendPort = Number(process.env.AIRMON_GUI_FRONTEND_PORT || 5173)
const backendPort = Number(process.env.AIRMON_GUI_BACKEND_PORT || 8000)
const localHosts = new Set([`localhost:${frontendPort}`, `127.0.0.1:${frontendPort}`, `[::1]:${frontendPort}`])
const localOrigins = new Set([...localHosts].map(h => `http://${h}`))
export function localRequestAllowed(req) {
  const address = req.socket?.remoteAddress
  return ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(address) &&
    localHosts.has(req.headers.host) &&
    (!req.headers.origin || localOrigins.has(req.headers.origin)) &&
    (!req.headers['sec-fetch-site'] || ['same-origin', 'none'].includes(req.headers['sec-fetch-site']))
}
function localProxy() {
  return { name: 'local-auth-boundary', configureServer(server) {
    server.middlewares.use((req, res, next) => {
      if (!localRequestAllowed(req)) { res.statusCode = 403; res.end('Local origin required'); return }
      next()
    })
    // Vite handles upgrades separately from its HTTP middleware.
    server.httpServer?.prependListener('upgrade', (req, socket) => {
      if (!localRequestAllowed(req)) socket.destroy()
    })
  } }
}
const headers = process.env.AIRMON_GUI_AUTH_TOKEN ? { 'X-Auth-Token': process.env.AIRMON_GUI_AUTH_TOKEN } : {}
export default defineConfig({
  plugins: [localProxy(), vue()],
  server: {
    host: '127.0.0.1', port: frontendPort, strictPort: true,
    cors: { origin: [...localOrigins] },
    proxy: {
      '/api': { target: `http://127.0.0.1:${backendPort}`, headers },
      '/ws': { target: `ws://127.0.0.1:${backendPort}`, ws: true, headers },
    },
  },
})
