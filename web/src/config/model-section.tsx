// Model card of the Channels & Model page: global provider/model/API key,
// reusable provider profiles, and embedding settings.
import { Badge, Button, Card, Disclosure, SelectField, Switch, TextField } from '../ui'
import { nextProfileId, profileReferences, repointProfile, type ConfigDraft, type ModelDraft, type ProfileDraft } from './model'
import { MODEL_SUGGESTIONS, PROVIDER_SUGGESTIONS, defaultModelForProvider } from './schema'

type Props = {
  draft: ConfigDraft
  update: (fn: (draft: ConfigDraft) => ConfigDraft) => void
}

function providerOptions(current: string) {
  const all = Array.from(new Set([current.trim().toLowerCase(), ...PROVIDER_SUGGESTIONS].filter(Boolean)))
  return all.map((value) => ({ value, label: value }))
}

function ProfileEditor({ profile, index, draft, update }: Props & { profile: ProfileDraft; index: number }) {
  const refs = profileReferences(draft, profile.id)
  const patch = (changes: Partial<ProfileDraft>) =>
    update((d) => {
      let next: ConfigDraft = {
        ...d,
        profilesDirty: true,
        profiles: d.profiles.map((p, i) => (i === index ? { ...p, ...changes } : p)),
      }
      // Renaming a profile keeps the channels that point at it pointing at it.
      if (changes.id !== undefined) next = repointProfile(next, profile.id, changes.id)
      return next
    })
  const remove = () =>
    update((d) => ({
      ...repointProfile(d, profile.id, ''),
      profilesDirty: true,
      profiles: d.profiles.filter((_, i) => i !== index),
    }))
  const clone = () =>
    update((d) => ({
      ...d,
      profilesDirty: true,
      profiles: [...d.profiles, { ...profile, id: nextProfileId(d.profiles, profile.id), hasStoredKey: false, api_key: '' }],
    }))

  return (
    <div className="subcard" data-testid="provider-profile">
      <div className="row wrap between">
        <strong>{profile.id || `Profile ${index + 1}`}</strong>
        <span className="row wrap">
          <Badge tone={refs.length > 0 ? 'warn' : 'neutral'}>
            {refs.length > 0 ? `used by ${refs.join(', ')}` : 'unused'}
          </Badge>
          <Button small onClick={clone}>Clone</Button>
          <Button small variant="danger" onClick={remove}>
            {refs.length > 0 ? 'Reset refs + delete' : 'Delete'}
          </Button>
        </span>
      </div>
      <div className="grid">
        <TextField label="profile id" help='Unique id channels refer to. Not "main".' value={profile.id} onChange={(id) => patch({ id })} />
        <SelectField
          label="provider"
          value={profile.provider || 'anthropic'}
          options={providerOptions(profile.provider)}
          onChange={(provider) => patch({ provider, default_model: profile.default_model || defaultModelForProvider(provider) })}
        />
        <TextField
          label="api_key"
          type="password"
          autoComplete="new-password"
          help={profile.hasStoredKey ? 'A key is stored. Re-enter it when you change this profile.' : undefined}
          placeholder={profile.hasStoredKey ? '•••••••• (stored)' : 'sk-…'}
          value={profile.api_key}
          onChange={(api_key) => patch({ api_key })}
        />
        <TextField label="default_model" placeholder={defaultModelForProvider(profile.provider || 'anthropic')} value={profile.default_model} onChange={(default_model) => patch({ default_model })} />
        <TextField label="llm_base_url" placeholder="https://api.example.com/v1" value={profile.llm_base_url} onChange={(llm_base_url) => patch({ llm_base_url })} />
        <TextField label="llm_user_agent" value={profile.llm_user_agent} onChange={(llm_user_agent) => patch({ llm_user_agent })} />
      </div>
      <Switch label="show_thinking" checked={profile.show_thinking} onChange={(show_thinking) => patch({ show_thinking })} />
    </div>
  )
}

export function ModelSection({ draft, update }: Props) {
  const model = draft.model
  const provider = model.llm_provider.trim().toLowerCase()
  const set = (changes: Partial<ModelDraft>) => update((d) => ({ ...d, model: { ...d.model, ...changes, dirty: true } }))
  const suggestions = MODEL_SUGGESTIONS[provider] || []
  const addProfile = () =>
    update((d) => ({
      ...d,
      profilesDirty: true,
      profiles: [
        ...d.profiles,
        {
          id: nextProfileId(d.profiles),
          provider: 'anthropic',
          api_key: '',
          hasStoredKey: false,
          llm_base_url: '',
          llm_user_agent: '',
          default_model: defaultModelForProvider('anthropic'),
          show_thinking: false,
        },
      ],
    }))

  return (
    <Card title="Model" description="The global provider, model and API key. Channels use it unless they select a provider profile." testId="model-card">
      <div className="grid">
        <SelectField
          label="llm_provider"
          value={model.llm_provider || 'anthropic'}
          options={providerOptions(model.llm_provider)}
          onChange={(llm_provider) => set({ llm_provider })}
        />
        <TextField
          label="model"
          help={suggestions.length > 0 ? `Suggested: ${suggestions.join(', ')}` : 'Exact model id.'}
          list="model-suggestions"
          value={model.model}
          onChange={(value) => set({ model: value })}
        />
        <datalist id="model-suggestions">
          {suggestions.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
        <TextField
          label="api_key"
          type="password"
          autoComplete="new-password"
          disabled={provider === 'openai-codex'}
          help={provider === 'openai-codex' ? 'Ignored for openai-codex: configure ~/.codex/auth.json.' : 'Leave blank to keep the stored key.'}
          placeholder="•••••••• (stored)"
          value={model.api_key}
          onChange={(api_key) => set({ api_key })}
        />
        {provider === 'custom' ? (
          <TextField
            label="llm_base_url"
            help="Base URL of the OpenAI-compatible endpoint."
            placeholder="https://api.example.com/v1"
            value={model.llm_base_url}
            onChange={(llm_base_url) => set({ llm_base_url })}
          />
        ) : null}
        <TextField label="llm_user_agent" help="HTTP user agent for LLM requests." value={model.llm_user_agent} onChange={(llm_user_agent) => set({ llm_user_agent })} />
      </div>
      <Switch label="show_thinking" help="Show intermediate reasoning text in replies." checked={model.show_thinking} onChange={(show_thinking) => set({ show_thinking })} />

      <Disclosure title="Provider profiles" meta={<Badge>{draft.profiles.length}</Badge>} testId="profiles">
        <p className="muted small">Reusable provider settings that a channel or bot account can select instead of the global model.</p>
        {draft.profiles.map((profile, index) => (
          <ProfileEditor key={index} profile={profile} index={index} draft={draft} update={update} />
        ))}
        <Button small onClick={addProfile}>Add profile</Button>
      </Disclosure>

      <Disclosure title="Embedding" meta={<Badge>{model.embedding_provider || 'off'}</Badge>} testId="embedding">
        <p className="muted small">Optional, for semantic memory (needs a sqlite-vec build).</p>
        <div className="grid">
          <TextField label="embedding_provider" placeholder="openai or ollama" value={model.embedding_provider} onChange={(embedding_provider) => set({ embedding_provider })} />
          <TextField label="embedding_model" placeholder="text-embedding-3-small" value={model.embedding_model} onChange={(embedding_model) => set({ embedding_model })} />
          <TextField label="embedding_api_key" type="password" autoComplete="new-password" help="Leave blank to keep the stored key." value={model.embedding_api_key} onChange={(embedding_api_key) => set({ embedding_api_key })} />
          <TextField label="embedding_base_url" placeholder="https://api.openai.com/v1" value={model.embedding_base_url} onChange={(embedding_base_url) => set({ embedding_base_url })} />
          <TextField label="embedding_dim" inputMode="numeric" placeholder="1536" value={model.embedding_dim} onChange={(embedding_dim) => set({ embedding_dim })} />
        </div>
      </Disclosure>
    </Card>
  )
}
