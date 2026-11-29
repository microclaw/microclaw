// Message composer: auto-growing textarea, Enter to send (Shift+Enter for a
// newline), and a stop button while a turn is running.
import { useLayoutEffect, useRef, useState } from 'react'
import { Button } from '../ui'
import { SendIcon, StopIcon } from '../ui/icons'

export const COMPOSER_PLACEHOLDER = 'Message MicroClaw...'

export function Composer({ running, disabled, disabledReason, onSend, onCancel }: {
  running: boolean
  disabled?: boolean
  disabledReason?: string
  onSend: (text: string) => Promise<boolean>
  onCancel: () => void
}) {
  const [value, setValue] = useState('')
  const ref = useRef<HTMLTextAreaElement | null>(null)

  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`
  }, [value])

  const submit = () => {
    const text = value.trim()
    if (!text || running || disabled) return
    setValue('')
    void onSend(text).then((accepted) => {
      if (!accepted) setValue((current) => current || text)
    })
  }

  return (
    <form
      className="composer"
      onSubmit={(e) => {
        e.preventDefault()
        submit()
      }}
    >
      <textarea
        ref={ref}
        rows={1}
        value={value}
        disabled={disabled}
        placeholder={disabled ? disabledReason || COMPOSER_PLACEHOLDER : COMPOSER_PLACEHOLDER}
        aria-label="Message"
        enterKeyHint="send"
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return
          e.preventDefault()
          submit()
        }}
      />
      {running ? (
        <Button variant="primary" icon onClick={onCancel} aria-label="Stop">
          <StopIcon />
        </Button>
      ) : (
        <Button variant="primary" icon type="submit" disabled={disabled || !value.trim()} aria-label="Send">
          <SendIcon />
        </Button>
      )}
    </form>
  )
}
