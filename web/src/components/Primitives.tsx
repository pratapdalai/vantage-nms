import { cloneElement, isValidElement, useId, type ReactElement, type ReactNode } from 'react'

export function Card({
  title, actions, note, children, bodyless,
}: {
  title?: ReactNode
  actions?: ReactNode
  note?: ReactNode
  children: ReactNode
  bodyless?: boolean
}) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className="card-head">
          {typeof title === 'string' ? <h2>{title}</h2> : title}
          {actions}
        </header>
      )}
      {bodyless ? (
        <>
          {/* A note belongs on screen whether or not the card wraps its body in
              padding. It used to be dropped on a bodyless card, which silently lost
              the one sentence that told the reader what the table was for. */}
          {note && <div className="card-note card-note-inset">{note}</div>}
          {children}
        </>
      ) : (
        <div className="card-body">
          {note && <div className="card-note" style={{ marginTop: 0, marginBottom: 12 }}>{note}</div>}
          {children}
        </div>
      )}
    </section>
  )
}

export function Stat({
  label, value, sub, tone, glyph,
}: {
  label: string
  value: ReactNode
  sub?: ReactNode
  tone?: 'good' | 'warning' | 'serious' | 'critical' | 'neutral'
  glyph?: string
}) {
  // The -ink variant, not the fill. A stat's value is text, and the fill colours are
  // chosen to read as marks: --warning on a light surface is 1.65:1, which is not a
  // readable number however large it is set.
  const color = tone && tone !== 'neutral' ? `var(--${tone}-ink)` : undefined
  return (
    <div className="stat">
      <div className="stat-label">
        {glyph && <span aria-hidden="true" style={{ color }}>{glyph}</span>}
        {label}
      </div>
      <div className="stat-value" style={{ color }}>{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  )
}

export function Banner({
  tone = 'info', children,
}: {
  tone?: 'info' | 'warn' | 'error' | 'good'
  children: ReactNode
}) {
  const glyph = tone === 'error' ? '✕' : tone === 'warn' ? '▲' : tone === 'good' ? '✓' : 'i'
  return (
    <div className={`banner banner-${tone}`} role={tone === 'error' ? 'alert' : undefined}>
      <span className="glyph" aria-hidden="true">{glyph}</span>
      <div>{children}</div>
    </div>
  )
}

export function Empty({
  title, children, action,
}: {
  title: string
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  )
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="row" style={{ gap: 9, color: 'var(--text-secondary)', padding: '18px 0' }}>
      <span className="spinner" />
      {label ?? 'Loading…'}
    </div>
  )
}

// The label belongs to the control, so that a click on it lands there and a screen reader
// says it. What is not a single control, such as a row of them, is a group with that name.
export function Field({
  label, hint, children,
}: {
  label: string
  hint?: ReactNode
  children: ReactNode
}) {
  const id = useId()
  const hintId = hint ? `${id}-hint` : undefined
  if (isValidElement(children) && typeof children.type === 'string' && ['input', 'select', 'textarea'].includes(children.type)) {
    const control = children as ReactElement<{ id?: string; 'aria-describedby'?: string }>
    const controlId = control.props.id ?? id
    return (
      <div className="field">
        <label htmlFor={controlId}>{label}</label>
        {cloneElement(control, { id: controlId, 'aria-describedby': control.props['aria-describedby'] ?? hintId })}
        {hint && <div className="field-hint" id={hintId}>{hint}</div>}
      </div>
    )
  }
  return (
    <div className="field" role="group" aria-labelledby={id} aria-describedby={hintId}>
      <label id={id}>{label}</label>
      {children}
      {hint && <div className="field-hint" id={hintId}>{hint}</div>}
    </div>
  )
}
