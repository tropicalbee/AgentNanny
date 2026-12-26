import { useState } from "react"
import { useKept, usePoll } from "@/api"
import { Empty, Frame } from "@/components/Controls"
import { RecordCard } from "@/components/Exhibit"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { formatDate, nameOf, verdictLabels, type EventRow, type Events, type Verdict, type WindowSize } from "@/data"

type Filter = "server" | "verdict" | "layer"
export type AuditFilters = Record<Filter, string> & { window: WindowSize | "" }
export const allEvents: AuditFilters = { verdict: "", server: "", layer: "", window: "" }
const windowNames: Record<WindowSize, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days" }
const pageSize = 60

function FilterMenu({ label, value, options, onChange }: {
  label: string; value: string; options: string[]; onChange: (value: string) => void
}) {
  const display = (option: string) => label === "Verdict" ? verdictLabels[option as Verdict] ?? option : option
  return <DropdownMenu>
    <DropdownMenuTrigger asChild>
      <button type="button" className="filter" data-on={Boolean(value)} aria-label={"Filter by " + label.toLowerCase()}>{value ? display(value) : label}</button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end">
      <DropdownMenuRadioGroup value={value} onValueChange={onChange}>
        <DropdownMenuRadioItem value="">Any {label.toLowerCase()}</DropdownMenuRadioItem>
        {options.map((option) => <DropdownMenuRadioItem key={option} value={option} dir="auto">{display(option)}</DropdownMenuRadioItem>)}
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>
}

export function Audit({ filters, onFilters }: { filters: AuditFilters; onFilters: (filters: AuditFilters) => void }) {
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<EventRow | null>(null)
  // Unset filters are left out: the API rejects an empty window.
  const params = new URLSearchParams({
    ...Object.fromEntries(Object.entries(filters).filter(([, value]) => value)),
    limit: String(pageSize), offset: String(offset),
  })
  const page = usePoll<Events>("/events?" + params)
  const events = useKept(page.data)
  const filtered = Object.values(filters).some(Boolean)
  function set(change: Partial<AuditFilters>) {
    setOffset(0)
    onFilters({ ...filters, ...change })
  }
  return <Frame title="Audit log" note="Every message AgentNanny checked, newest first."
    actions={<div className="filters" role="group" aria-label="Filters">
      {filtered && <button type="button" className="quiet" onClick={() => set(allEvents)}>Clear</button>}
      {filters.window && <button type="button" className="filter" data-on="true" aria-label="Show all time" onClick={() => set({ window: "" })}>{windowNames[filters.window]}</button>}
      <FilterMenu label="Verdict" value={filters.verdict} options={Object.keys(verdictLabels)} onChange={(verdict) => set({ verdict })} />
      <FilterMenu label="Server" value={filters.server} options={events?.filters.server ?? []} onChange={(server) => set({ server })} />
      <FilterMenu label="Check" value={filters.layer} options={events?.filters.layer ?? []} onChange={(layer) => set({ layer })} />
    </div>}>
    <div className="work" data-open={Boolean(open)}>
      <section className="slab" aria-label="Messages">
        <p className="catch entry entry-head" aria-hidden="true"><span>Tool</span><span className="wide">Server</span><span>Reason</span>
          <span className="wide">Checked by</span><span className="wide">Delay</span><span>Verdict</span><span>Time</span></p>
        {page.error && <p className="load-error" role="status">Dashboard data is temporarily unavailable. Retrying automatically.</p>}
        <div className="catches">
          {events?.events.length === 0 && <Empty title="No messages match">
            {filtered ? "Clear a filter to see more." : "Messages appear here as your agent uses its tools."}</Empty>}
          <ol>{events?.events.map((event) => <li key={event.id}><button type="button" className="catch entry" aria-pressed={open?.id === event.id}
            onClick={() => setOpen(open?.id === event.id ? null : event)}>
            <b dir="auto">{nameOf(event)}</b>
            <span className="soft wide" dir="auto">{event.server}</span>
            <span dir="auto">{event.reason}</span>
            <span className="soft wide">{event.layer === "passthrough" ? "" : event.layer}</span>
            <span className="soft wide tabular">{event.latency_ms === null ? "" : event.latency_ms.toFixed(1) + " ms"}</span>
            <em data-verdict={event.verdict}>{verdictLabels[event.verdict]}</em>
            <time className="tabular">{formatDate(event.ts)}</time>
          </button></li>)}</ol>
          {(offset > 0 || events?.more) && <div className="pages">
            <button type="button" className="older" disabled={!offset} onClick={() => setOffset(offset - pageSize)}>Newer</button>
            <button type="button" className="older" disabled={!events?.more} onClick={() => setOffset(offset + pageSize)}>Older</button>
          </div>}
        </div>
      </section>
      {open && <RecordCard key={open.id} row={open} onClose={() => setOpen(null)} />}
    </div>
  </Frame>
}
