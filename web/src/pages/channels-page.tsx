// Channels & Model page: enable/configure channels and the LLM provider.
// Saving writes the config file; the Server applies it on restart.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText } from '../api/client'
import { paths } from '../api/paths'
import type { ConfigResponse } from '../api/types'
import { ChannelSection, WebSection } from '../config/channel-section'
import { buildUpdate, draftFromConfig, isDirty, type ConfigDraft } from '../config/model'
import { ModelSection } from '../config/model-section'
import { CHANNELS } from '../config/schema'
import { Button, Card, Notice, PageHeader } from '../ui'
import { ThemeToggle } from '../ui/theme-toggle'

type Loaded = { draft: ConfigDraft; path: string; soulFiles: string[] }
type Status = { tone: 'ok' | 'danger'; text: string } | null

export function ChannelsPage() {
  const [loaded, setLoaded] = useState<Loaded | null>(null)
  const [loadError, setLoadError] = useState('')
  const [status, setStatus] = useState<Status>(null)
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    setLoadError('')
    try {
      const data = await api<ConfigResponse>(paths.config())
      setLoaded({
        draft: draftFromConfig(data.config || {}),
        path: String(data.path || 'microclaw.config.yaml'),
        soulFiles: Array.isArray(data.soul_files) ? data.soul_files.map(String) : [],
      })
    } catch (err) {
      setLoadError(errorText(err))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const update = useCallback((fn: (draft: ConfigDraft) => ConfigDraft) => {
    setStatus(null)
    setLoaded((prev) => (prev ? { ...prev, draft: fn(prev.draft) } : prev))
  }, [])

  const save = async () => {
    if (!loaded) return
    setSaving(true)
    setStatus(null)
    try {
      const body = buildUpdate(loaded.draft)
      await api(paths.config(), { method: 'PUT', body: JSON.stringify(body) })
      await load()
      setStatus({ tone: 'ok', text: 'Saved. Restart MicroClaw to apply the changes.' })
    } catch (err) {
      setStatus({ tone: 'danger', text: `Save failed: ${errorText(err)}` })
    } finally {
      setSaving(false)
    }
  }

  const discard = () => {
    setStatus(null)
    void load()
  }

  const dirty = loaded ? isDirty(loaded.draft) : false
  const context = loaded ? { profiles: loaded.draft.profiles, soulFiles: loaded.soulFiles } : null

  return (
    <div className="page">
      <PageHeader title="Channels & Model">
        <ThemeToggle />
      </PageHeader>
      <div className="page-body">
        {loadError ? <Notice tone="danger">Could not load the config: {loadError}</Notice> : null}
        {!loaded && !loadError ? <p className="muted">Loading config…</p> : null}
        {loaded && context ? (
          <>
            <ModelSection draft={loaded.draft} update={update} />
            <Card title="Channels" description="Open a channel to enable it and enter its credentials." testId="channels-card">
              {CHANNELS.map((def) =>
                def.custom ? (
                  <WebSection key={def.name} web={loaded.draft.web} update={update} />
                ) : (
                  <ChannelSection key={def.name} def={def} channel={loaded.draft.channels[def.name]} update={update} context={context} />
                ),
              )}
            </Card>
            <p className="muted small">
              Changes are written to <code>{loaded.path}</code>. Secrets are never shown; a blank secret keeps the stored value. Emptying any other field removes its key.
            </p>
          </>
        ) : null}
      </div>
      {loaded ? (
        <div className="save-bar" data-testid="save-bar">
          <div className="save-status">
            {status ? (
              <Notice tone={status.tone} testId="save-status">{status.text}</Notice>
            ) : (
              <span className="muted small">{dirty ? 'Unsaved changes.' : 'No changes.'}</span>
            )}
          </div>
          <Button onClick={discard} disabled={!dirty || saving}>Discard</Button>
          <Button variant="primary" onClick={() => void save()} disabled={!dirty || saving}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
        </div>
      ) : null}
    </div>
  )
}
