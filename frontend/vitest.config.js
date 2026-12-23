import { configDefaults, defineConfig, mergeConfig } from 'vitest/config'
import viteConfig from './vite.config.js'

export default defineConfig(({ mode }) => mergeConfig(
  viteConfig({ command: 'serve', mode, isSsrBuild: false, isPreview: false }),
  {
    test: {
      // Keep Vitest's normal unit-test discovery, excluding only the independent
      // Playwright suite under e2e/.
      exclude: [...configDefaults.exclude, 'e2e/**'],
      environment: 'jsdom',
      setupFiles: './src/test/setup.js',
      css: true,
    },
  },
))
