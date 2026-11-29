// Markdown renderer for assistant messages. Loaded lazily (see message.tsx)
// so react-markdown stays out of the first paint.
import { memo, useState, type ReactNode } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkBreaks from 'remark-breaks'
import remarkGfm from 'remark-gfm'
import { copyText } from '../lib/format'
import { CheckIcon, CopyIcon } from '../ui/icons'

const remarkPlugins = [remarkGfm, remarkBreaks]

function textOf(node: ReactNode): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(textOf).join('')
  if (node && typeof node === 'object' && 'props' in node) {
    return textOf((node as { props: { children?: ReactNode } }).props.children)
  }
  return ''
}

// Fenced code block with a language label and copy button.
function CodeBlock({ children }: { children?: ReactNode }) {
  const [copied, setCopied] = useState(false)
  const child = Array.isArray(children) ? children[0] : children
  const className = child && typeof child === 'object' && 'props' in child
    ? String((child as { props: { className?: string } }).props.className || '')
    : ''
  const language = /language-([\w+-]+)/.exec(className)?.[1] || ''
  const onCopy = () => {
    void copyText(textOf(children).replace(/\n$/, '')).then((ok) => {
      if (!ok) return
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
  }
  return (
    <div className="code-block">
      <div className="code-head">
        <span>{language}</span>
        <button type="button" className="btn btn-ghost btn-small btn-icon" onClick={onCopy} aria-label="Copy code">
          {copied ? <CheckIcon /> : <CopyIcon />}
        </button>
      </div>
      <pre>{children}</pre>
    </div>
  )
}

const components = {
  pre: ({ children }: { children?: ReactNode }) => <CodeBlock>{children}</CodeBlock>,
  a: ({ href, children }: { href?: string; children?: ReactNode }) => (
    <a href={href} target="_blank" rel="noreferrer">
      {children}
    </a>
  ),
  table: ({ children }: { children?: ReactNode }) => (
    <div className="table-wrap">
      <table>{children}</table>
    </div>
  ),
}

export default memo(function Markdown({ text }: { text: string }) {
  return (
    <ReactMarkdown remarkPlugins={remarkPlugins} components={components}>
      {text}
    </ReactMarkdown>
  )
})
