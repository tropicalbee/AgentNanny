import type { ReactNode } from "react"

// A row of plain words where one is chosen: the time window, or how a text is checked.
export function Seg<T extends string>({ options, value, onChange, label, disabled }: {
  options: Record<T, string>; value: T; onChange: (value: T) => void; label: string; disabled?: boolean
}) {
  return <div className="seg" role="group" aria-label={label}>
    {(Object.keys(options) as T[]).map((key) => <button key={key} type="button" aria-pressed={key === value} disabled={disabled}
      onClick={() => onChange(key)}>{options[key]}</button>)}
  </div>
}

// Every page but Evidence: a title, one line about it, and the work below. The live glass belongs to Evidence alone.
export function Frame({ title, note, actions, children }: { title: string; note: string; actions?: ReactNode; children: ReactNode }) {
  return <div className="frame">
    <header className="frame-head"><div><h1>{title}</h1><p className="soft">{note}</p></div>{actions}</header>
    {children}
  </div>
}

export function Empty({ title, children }: { title: string; children: ReactNode }) {
  return <div className="empty"><p><b>{title}</b></p><p className="soft">{children}</p></div>
}
