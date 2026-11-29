// The console's small UI kit: plain elements + class names from
// styles/controls.css. No component library.
import { useId, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from 'react'
import { cx } from '../lib/format'

export type Tone = 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'default' | 'primary' | 'ghost' | 'danger'
  small?: boolean
  icon?: boolean
}

export function Button({ variant = 'default', small, icon, className, type = 'button', ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      className={cx('btn', variant !== 'default' && `btn-${variant}`, small && 'btn-small', icon && 'btn-icon', className)}
      {...rest}
    />
  )
}

export function Badge({ tone = 'neutral', children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={cx('badge', tone !== 'neutral' && `tone-${tone}`)} title={title}>
      {children}
    </span>
  )
}

export function Notice({ tone = 'neutral', children, testId }: { tone?: Tone; children: ReactNode; testId?: string }) {
  return (
    <div className={cx('notice', tone !== 'neutral' && `tone-${tone}`)} role={tone === 'danger' ? 'alert' : 'status'} data-testid={testId}>
      {children}
    </div>
  )
}

export function Card({ title, description, actions, children, testId }: {
  title?: ReactNode
  description?: ReactNode
  actions?: ReactNode
  children?: ReactNode
  testId?: string
}) {
  return (
    <section className="card" data-testid={testId}>
      {title || actions ? (
        <header className="card-head">
          <div className="card-titles">
            {title ? <h2>{title}</h2> : null}
            {description ? <p className="muted">{description}</p> : null}
          </div>
          {actions ? <div className="row">{actions}</div> : null}
        </header>
      ) : null}
      {children}
    </section>
  )
}

// Collapsible section built on <details>, so it works without script state.
export function Disclosure({ title, meta, children, open, testId }: {
  title: ReactNode
  meta?: ReactNode
  children: ReactNode
  open?: boolean
  testId?: string
}) {
  return (
    <details className="disclosure" open={open} data-testid={testId}>
      <summary>
        <span className="disclosure-title">{title}</span>
        {meta ? <span className="row">{meta}</span> : null}
      </summary>
      <div className="disclosure-body">{children}</div>
    </details>
  )
}

export function Field({ label, help, children }: { label: ReactNode; help?: ReactNode; children: (id: string) => ReactNode }) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id)}
      {help ? <p className="help">{help}</p> : null}
    </div>
  )
}

type TextFieldProps = Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange'> & {
  label: ReactNode
  help?: ReactNode
  onChange: (value: string) => void
}

export function TextField({ label, help, onChange, ...rest }: TextFieldProps) {
  return (
    <Field label={label} help={help}>
      {(id) => (
        <input
          id={id}
          className="input"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          {...rest}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
    </Field>
  )
}

type SelectFieldProps = Omit<SelectHTMLAttributes<HTMLSelectElement>, 'onChange'> & {
  label: ReactNode
  help?: ReactNode
  options: { value: string; label: string }[]
  onChange: (value: string) => void
}

export function SelectField({ label, help, options, onChange, ...rest }: SelectFieldProps) {
  return (
    <Field label={label} help={help}>
      {(id) => (
        <select id={id} className="input" {...rest} onChange={(e) => onChange(e.target.value)}>
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </Field>
  )
}

export function Switch({ label, help, checked, onChange, disabled }: {
  label: ReactNode
  help?: ReactNode
  checked: boolean
  onChange: (checked: boolean) => void
  disabled?: boolean
}) {
  return (
    <label className="switch">
      <span className="switch-text">
        <span>{label}</span>
        {help ? <span className="help">{help}</span> : null}
      </span>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    </label>
  )
}

// Key/value rows for read-only listings.
export function KeyValues({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {rows.map(([key, value]) => (
        <div key={key} className="kv-row">
          <dt>{key}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function PageHeader({ title, children }: { title: ReactNode; children?: ReactNode }) {
  return (
    <header className="page-head">
      <h1>{title}</h1>
      <div className="row">{children}</div>
    </header>
  )
}
