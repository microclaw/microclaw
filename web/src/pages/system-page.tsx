// System page: status and config self-check, appearance, password and
// sign-out, paired devices, API keys, a small usage card, and a read-only
// listing of everything that is edited in the config file.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText, post } from '../api/client'
import { paths } from '../api/paths'
import type { ConfigPayload, ConfigResponse, ConfigSelfCheck, SkillItem, UsageResponse } from '../api/types'
import { PasswordFields } from '../auth/auth-screens'
import type { AuthState } from '../auth/use-auth'
import type { ThemeMode } from '../lib/theme'
import { ActivityCard } from '../system/activity'
import { ApiKeysCard } from '../system/api-keys'
import { InnerLifeSection } from '../system/inner-life-section'
import { MemorySection } from '../system/memory-section'
import { PairedDevicesCard } from '../system/paired-devices'
import { ReadonlySettings } from '../system/readonly-settings'
import { StatusCard } from '../system/status-card'
import { UsageBudgetCard } from '../system/usage-budget'
import { Button, Card, Disclosure, KeyValues, Notice, PageHeader, SelectField } from '../ui'
import { ThemeToggle, useThemeContext } from '../ui/theme-toggle'

const THEME_OPTIONS: { value: ThemeMode; label: string }[] = [
  { value: 'system', label: 'System' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]

export function SystemPage({ auth, version, sessionKey, hasSession }: {
  auth: AuthState
  version: string
  sessionKey: string
  hasSession: boolean
}) {
  const theme = useThemeContext()
  const [check, setCheck] = useState<ConfigSelfCheck | null>(null)
  const [checkError, setCheckError] = useState('')
  const [config, setConfig] = useState<ConfigPayload | null>(null)
  const [configPath, setConfigPath] = useState('')
  const [skills, setSkills] = useState<SkillItem[]>([])
  const [skillError, setSkillError] = useState('')

  const loadSkills = useCallback(async () => {
    try {
      const data = await api<{ skills?: SkillItem[] }>(paths.skills())
      setSkills(Array.isArray(data.skills) ? data.skills : [])
    } catch (err) {
      setSkillError(errorText(err))
    }
  }, [])

  useEffect(() => {
    api<ConfigSelfCheck>(paths.configSelfCheck())
      .then(setCheck)
      .catch((err) => setCheckError(errorText(err)))
    api<ConfigResponse>(paths.config())
      .then((data) => {
        setConfig(data.config || {})
        setConfigPath(String(data.path || ''))
      })
      .catch(() => setConfig({}))
    void loadSkills()
  }, [loadSkills])

  const toggleSkill = async (name: string, enabled: boolean) => {
    setSkillError('')
    try {
      await post(paths.skillToggle(name, enabled))
      await loadSkills()
    } catch (err) {
      setSkillError(`Failed to ${enabled ? 'enable' : 'disable'} ${name}: ${errorText(err)}`)
    }
  }

  return (
    <div className="page">
      <PageHeader title="System">
        <ThemeToggle />
      </PageHeader>
      <div className="page-body">
        <StatusCard version={version} check={check} error={checkError} />

        <Card title="Appearance" testId="appearance">
          <SelectField
            label="Mode"
            help="System follows your device's light or dark setting."
            value={theme.mode}
            options={THEME_OPTIONS}
            onChange={(value) => theme.setMode(value as ThemeMode)}
          />
        </Card>

        <Card title="Password" description="The operator password for this console." testId="password">
          {auth.usingDefaultPassword ? (
            <Notice tone="warn">
              The default password <code>helloworld</code> is still in use.
            </Notice>
          ) : null}
          <Disclosure title="Change password" open={auth.usingDefaultPassword}>
            <PasswordFields auth={auth} />
          </Disclosure>
          <div className="row end">
            <Button onClick={() => void auth.logout()}>Sign out</Button>
          </div>
        </Card>

        <PairedDevicesCard />
        <ApiKeysCard />
        <UsageBudgetCard sessionKey={hasSession ? sessionKey : undefined} />
        <ActivityCard />
        <MemorySection />
        <InnerLifeSection />
        <ReadonlySettings
          config={config}
          path={configPath}
          skills={skills}
          skillError={skillError}
          onToggleSkill={(name, enabled) => void toggleSkill(name, enabled)}
        />

        <p className="muted small center">
          MicroClaw {version ? `v${version}` : ''} ·{' '}
          <a href="https://microclaw.org" target="_blank" rel="noreferrer">microclaw.org</a>
        </p>
      </div>
    </div>
  )
}
