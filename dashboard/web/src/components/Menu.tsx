import { useState } from "react"
import { ChartColumn, FileClock, FlaskConical, PanelLeft, ScrollText, ShieldAlert, Wrench } from "lucide-react"
import { Logo } from "@/components/brand/Logo"

const items = [
  { id: "evidence", title: "Evidence", icon: ShieldAlert },
  { id: "approvals", title: "Approvals", icon: FileClock },
  { id: "tools", title: "Tools", icon: Wrench },
  { id: "audit", title: "Audit log", icon: ScrollText },
  { id: "traffic", title: "Traffic", icon: ChartColumn },
  { id: "try", title: "Try it", icon: FlaskConical },
] as const
export type Page = (typeof items)[number]["id"]

export function Menu({ page, onNavigate, pending, offline }: {
  page: Page; onNavigate: (page: Page) => void; pending: number; offline: boolean
}) {
  const [folded, setFolded] = useState(() => {
    try { return localStorage.getItem("agentnanny-menu") === "folded" } catch { return false }
  })
  function fold() {
    setFolded(!folded)
    try { localStorage.setItem("agentnanny-menu", folded ? "open" : "folded") } catch { /* storage may be blocked */ }
  }
  return <aside className="side" data-folded={folded}>
    <div className="side-top">
      <b><Logo size={24} plain />AgentNanny</b>
      <button type="button" className="side-fold" aria-label={folded ? "Open the menu" : "Fold the menu"}
        aria-expanded={!folded} onClick={fold}><PanelLeft aria-hidden="true" /></button>
    </div>
    <nav aria-label="Dashboard">
      {items.map(({ id, title, icon: Icon }) => <button key={id} type="button" data-title={title}
        aria-current={page === id ? "page" : undefined} onClick={() => onNavigate(id)}>
        <Icon aria-hidden="true" />
        <span className="side-title">{title}</span>
        {id === "approvals" && pending > 0 && <span className="side-count tabular">{pending}<span className="sr-only"> waiting</span></span>}
      </button>)}
    </nav>
    <p className="side-foot" role="status" data-offline={offline}>
      <b>{offline ? "Offline" : "Live"}</b>
      {offline ? "The audit log can't be read" : "Updates every 2 seconds"}
    </p>
  </aside>
}
