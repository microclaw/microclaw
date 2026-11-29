// Installs the browsers the suite runs in: Chromium (every spec) and WebKit
// (layout, navigation and dark/light). On a Linux CI runner WebKit also needs
// system libraries, which `--with-deps` installs through the package manager.
import { spawnSync } from 'node:child_process'

const args = ['playwright', 'install']
if (process.env.CI && process.platform === 'linux') args.push('--with-deps')
args.push('chromium', 'webkit')
const result = spawnSync('npx', args, { stdio: 'inherit', shell: process.platform === 'win32' })
process.exit(result.status ?? 1)
