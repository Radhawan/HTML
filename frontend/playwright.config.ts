import { defineConfig } from '@playwright/test'

/** Runs against the real backend with a new, empty database. PYTHON selects the interpreter that has the backend installed. */
const port = Number(process.env.E2E_PORT ?? 8123)
export default defineConfig({
  testDir: 'e2e', timeout: 90_000, workers: 1, reporter: 'list',
  use: { baseURL: `http://localhost:${port}`, viewport: { width: 1360, height: 860 }, locale: 'en-GB' },
  webServer: { command: `bash e2e/server.sh ${port}`, url: `http://localhost:${port}/api/health`, timeout: 60_000, reuseExistingServer: false },
})
