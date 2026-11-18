import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react"
import {
  Activity, ArrowDown, ArrowLeft, ArrowRight, ChevronDown, FileClock, FlaskConical,
  Moon, ScrollText, ShieldAlert, Sun, Wrench,
} from "lucide-react"
import { AgentWallWordmark, BrickMascot } from "@/components/brand/AgentWallMark"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Separator } from "@/components/ui/separator"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import {
  Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel,
  SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuBadge, SidebarMenuButton, SidebarMenuItem,
  SidebarProvider, SidebarTrigger, useSidebar,
} from "@/components/ui/sidebar"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { Approvals } from "@/components/Approvals"
import { Exhibit, VerdictLabel } from "@/components/Exhibit"
import { Tools } from "@/components/Tools"
import { TryPage } from "@/components/TryPage"
import { usePoll } from "@/api"
import {
  eventPoint, formatDate, formatTime, verdictLabels, type Approvals as ApprovalData,
  type Counts, type EventDetail, type Events, type Summary, type Tool, type Verdict, type WindowSize,
} from "@/data"

const groups = [
  { label: "Inspect", items: [
    { id: "evidence", title: "Evidence", icon: ShieldAlert },
    { id: "audit", title: "Audit log", icon: ScrollText },
    { id: "try", title: "Try it", icon: FlaskConical },
  ] },
  { label: "Control", items: [
    { id: "approvals", title: "Approvals", icon: FileClock },
    { id: "tools", title: "Tools", icon: Wrench },
  ] },
  { label: "Overview", items: [
    { id: "traffic", title: "Traffic", icon: Activity },
  ] },
] as const
type Page = (typeof groups)[number]["items"][number]["id"]
const titles = Object.fromEntries(groups.flatMap((group) => group.items.map((item) => [item.id, item.title]))) as Record<Page, string>
const subtitles: Record<Page, string> = {
  evidence: "Every catch, quoted as evidence",
  audit: "Every message AgentWall inspected",
  try: "Inspect one piece of text with the live layers",
  approvals: "Calls and results waiting for a human decision",
  tools: "Pinned tool definitions and rug pulls",
  traffic: "Messages inspected over time",
}
type Filter = "server" | "verdict" | "layer"
type AuditFilters = Record<Filter, string> & { window: WindowSize | "" }
const allEvents: AuditFilters = { verdict: "", server: "", layer: "", window: "" }
const windows: WindowSize[] = ["1h", "24h", "7d"]
const windowNames: Record<WindowSize, string> = { "1h": "hour", "24h": "24 hours", "7d": "7 days" }
const pageSize = 60
const TrafficChart = lazy(() => import("@/components/TrafficChart"))
const metricLabels: Record<keyof Counts, string> = {
  messages: "Inspected", flagged: "Flagged", held: "Held", blocked: "Blocked",
  judge_calls: "Judge calls", pending_approvals: "Pending approvals",
}

function catches(counts?: Counts) {
  return counts ? counts.flagged + counts.held + counts.blocked : 0
}

function SidebarNav({ page, onNavigate, counts, offline, dark, onTheme }: {
  page: Page; onNavigate: (page: Page) => void; counts?: Counts; offline: boolean; dark: boolean; onTheme: () => void
}) {
  const { setOpenMobile } = useSidebar()
  return <Sidebar variant="inset">
    <SidebarHeader className="px-3 pt-4 pb-3"><AgentWallWordmark /></SidebarHeader>
    <SidebarContent>
      <nav aria-label="Dashboard">
        {groups.map((group) => <SidebarGroup key={group.label}>
          <SidebarGroupLabel>{group.label}</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map(({ id, title, icon: Icon }) => {
                const count = id === "evidence" ? catches(counts) : id === "approvals" ? counts?.pending_approvals : 0
                return <SidebarMenuItem key={id}>
                  <SidebarMenuButton isActive={page === id} aria-current={page === id ? "page" : undefined}
                    onClick={() => { onNavigate(id); setOpenMobile(false) }}>
                    <Icon /> <span>{title}</span>
                  </SidebarMenuButton>
                  {Boolean(count) && <SidebarMenuBadge className="tabular"
                    data-alert={id === "approvals" || undefined}>{count}</SidebarMenuBadge>}
                </SidebarMenuItem>
              })}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>)}
      </nav>
    </SidebarContent>
    <SidebarFooter className="gap-1 px-3 pb-4">
      <div className="connection" data-offline={offline}>
        <span className="connection-dot" aria-hidden="true" />
        <span>{offline ? "Audit log unreachable" : "Watching the audit log"}</span>
      </div>
      <Button variant="ghost" size="sm" className="justify-start text-muted-foreground" onClick={onTheme}>
        {dark ? <Sun /> : <Moon />}{dark ? "Light appearance" : "Dark appearance"}
      </Button>
    </SidebarFooter>
  </Sidebar>
}

function TimeWindow({ value, onChange }: { value: WindowSize; onChange: (value: WindowSize) => void }) {
  return <Tabs value={value} onValueChange={(next) => onChange(next as WindowSize)}>
    <TabsList aria-label="Time window" className="h-8">
      {windows.map((window) => <TabsTrigger key={window} value={window} className="px-3 text-xs">{window}</TabsTrigger>)}
    </TabsList>
  </Tabs>
}

function Metrics({ counts, keys, onMetric }: {
  counts?: Counts; keys: (keyof Counts)[]; onMetric: (metric: keyof Counts) => void
}) {
  return <dl className="metrics" style={{ "--cells": keys.length } as CSSProperties}>
    {keys.map((key) => {
      const value = counts?.[key]
      const clickable = counts && key !== "judge_calls" && key !== "messages"
      const body = <>
        <dt>{metricLabels[key]}</dt>
        <dd className="tabular" data-critical={key === "blocked" && Boolean(value)}>{value?.toLocaleString() ?? "–"}</dd>
      </>
      return clickable
        ? <button key={key} type="button" className="metric" onClick={() => onMetric(key)}
          aria-label={value + " " + metricLabels[key].toLowerCase() + ", show in audit log"}>{body}</button>
        : <div key={key} className="metric">{body}</div>
    })}
  </dl>
}

function Pending({ error, children }: { error?: Error; children: ReactNode }) {
  return <>
    {error && <p className="load-error" role="status">Dashboard data is temporarily unavailable. Retrying automatically.</p>}
    {children}
  </>
}

function Pagination({ offset, more, onPage }: { offset: number; more: boolean; onPage: (offset: number) => void }) {
  if (!offset && !more) return null
  return <div className="pagination">
    <Button variant="outline" size="sm" disabled={!offset} onClick={() => onPage(offset - pageSize)}>
      <ArrowLeft /> Newer
    </Button>
    <Button variant="outline" size="sm" disabled={!more} onClick={() => onPage(offset + pageSize)}>
      Older <ArrowRight />
    </Button>
  </div>
}

function EmptyCatches({ size, onWiden }: { size: WindowSize; onWiden?: () => void }) {
  return <div className="empty-hero">
    <BrickMascot className="w-40" />
    <p className="empty-title">Nothing caught in the last {windowNames[size]}</p>
    <p className="empty-text">Flagged, held, and blocked messages land here the moment AgentWall stops them.</p>
    {onWiden && <Button variant="outline" size="sm" onClick={onWiden}>Look further back</Button>}
  </div>
}

function Evidence({ size, setSize, summary, onMetric }: {
  size: WindowSize; setSize: (value: WindowSize) => void;
  summary: ReturnType<typeof usePoll<Summary>>; onMetric: (key: keyof Counts) => void
}) {
  const [offset, setOffset] = useState(0)
  const [selection, setSelection] = useState<number | null>()
  const exhibitPanel = useRef<HTMLDivElement>(null)
  const page = usePoll<Events>("/events?evidence=" + size + "&limit=" + pageSize + "&offset=" + offset)
  const selected = selection === undefined ? page.data?.events[0]?.id : selection
  const detail = usePoll<EventDetail>(selected ? "/events/" + selected : null)
  const tools = usePoll<{ tools: Tool[] }>(detail.data?.method === "tools/list" ? "/tools" : null)
  const wider = windows[windows.indexOf(size) + 1]
  const choose = (value: WindowSize) => { setSize(value); setOffset(0); setSelection(undefined) }

  return <div className="evidence-room">
    <section className="evidence-log" aria-label="Evidence log">
      <Metrics counts={summary.data?.counts} keys={["messages", "flagged", "held", "blocked"]} onMetric={onMetric} />
      <Pending error={page.error ?? summary.error}>
        {page.data ? <>
          {page.data.events.length === 0
            ? <EmptyCatches size={size} onWiden={wider ? () => choose(wider) : undefined} />
            : <ol>{page.data.events.map((event) => <li key={event.id}>
              <button type="button" className="evidence-row" data-verdict={event.verdict}
                aria-pressed={selected === event.id} onClick={() => {
                  setSelection(event.id)
                  if (window.matchMedia("(max-width: 900px)").matches) exhibitPanel.current?.scrollIntoView({ behavior: "smooth" })
                }}>
                <span className="exhibit-number">#{event.id}</span>
                <span className="row-title" dir="auto">{event.tool ?? eventPoint(event)}</span>
                <VerdictLabel verdict={event.verdict} />
                <span className="row-meta" dir="auto">{event.server} · {eventPoint(event)} · {formatTime(event.ts)}</span>
              </button>
            </li>)}</ol>}
          <Pagination offset={offset} more={page.data.more} onPage={(value) => { setOffset(value); setSelection(undefined) }} />
        </> : !page.error && <div className="skeleton-list" aria-label="Loading evidence">
          {[0, 1, 2, 3, 4].map((i) => <div key={i} className="skeleton-row" />)}
        </div>}
      </Pending>
    </section>
    <div className="exhibit-panel" ref={exhibitPanel}>
      <Pending error={detail.error ?? tools.error}>
        {detail.data ? <Exhibit key={detail.data.id} event={detail.data} tools={tools.data?.tools}
          onChanged={tools.refresh} onClose={() => setSelection(null)} />
          : !detail.error && <div className="exhibit-empty">
            <p>{selected ? "Opening exhibit…" : "Select a catch to open its exhibit."}</p>
          </div>}
      </Pending>
    </div>
  </div>
}

function FilterMenu({ label, value, options, onChange }: {
  label: string; value: string; options: string[]; onChange: (value: string) => void
}) {
  const display = (option: string) => label === "Verdict" ? verdictLabels[option as Verdict] ?? option : option
  return <DropdownMenu>
    <DropdownMenuTrigger asChild>
      <Button variant="outline" size="sm" aria-label={"Filter by " + label.toLowerCase()}>
        <span className="text-muted-foreground">{label}:</span> {value ? display(value) : "All"} <ChevronDown />
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="start">
      <DropdownMenuRadioGroup value={value} onValueChange={onChange}>
        <DropdownMenuRadioItem value="">All {label.toLowerCase()}s</DropdownMenuRadioItem>
        {options.map((option) => <DropdownMenuRadioItem key={option} value={option} dir="auto">
          {display(option)}
        </DropdownMenuRadioItem>)}
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>
}

function Audit({ filters, onFilters }: { filters: AuditFilters; onFilters: (filters: AuditFilters) => void }) {
  const [offset, setOffset] = useState(0)
  const [id, setId] = useState<number | null>(null)
  const params = new URLSearchParams({ ...filters, limit: String(pageSize), offset: String(offset) })
  const events = usePoll<Events>("/events?" + params)
  const detail = usePoll<EventDetail>(id ? "/events/" + id : null)
  function setFilter(filter: Filter, value: string) {
    setOffset(0)
    onFilters({ ...filters, [filter]: value })
  }
  return <div className="page-content">
    <div className="filters">
      <FilterMenu label="Verdict" value={filters.verdict} options={Object.keys(verdictLabels)}
        onChange={(value) => setFilter("verdict", value)} />
      <FilterMenu label="Server" value={filters.server} options={events.data?.filters.server ?? []}
        onChange={(value) => setFilter("server", value)} />
      <FilterMenu label="Layer" value={filters.layer} options={events.data?.filters.layer ?? []}
        onChange={(value) => setFilter("layer", value)} />
      {filters.window && <Button variant="ghost" size="sm" onClick={() => {
        setOffset(0); onFilters({ ...filters, window: "" })
      }}>Last {filters.window} · Show all time</Button>}
    </div>
    <Pending error={events.error}>
      {events.data ? <>
        {events.data.events.length === 0 ? <p className="empty-state">Matching audit events will appear here as traffic is recorded.</p>
          : <div className="table-frame"><Table>
            <TableHeader><TableRow>
              <TableHead className="pl-4"><ArrowDown className="inline size-3" /> Time</TableHead>
              <TableHead>Tool / message</TableHead><TableHead>Server</TableHead>
              <TableHead>Verdict</TableHead><TableHead>Layer</TableHead><TableHead>Action</TableHead>
              <TableHead className="pr-4 text-right">Latency</TableHead>
            </TableRow></TableHeader>
            <TableBody>{events.data.events.map((event) => <TableRow key={event.id}
              className="audit-row" data-verdict={event.verdict} onClick={() => setId(event.id)}>
              <TableCell className="tabular pl-4 text-muted-foreground">{formatDate(event.ts)}</TableCell>
              <TableCell><Button variant="link" className="audit-link" onClick={() => setId(event.id)}>
                <span dir="auto" className="font-medium">{event.tool ?? eventPoint(event)}</span>
                <span className="exhibit-number">#{event.id}</span>
              </Button></TableCell>
              <TableCell dir="auto" className="text-muted-foreground">{event.server}</TableCell>
              <TableCell><VerdictLabel verdict={event.verdict} /></TableCell>
              <TableCell className="capitalize text-muted-foreground">{event.layer}</TableCell>
              <TableCell className="capitalize text-muted-foreground">{event.action}</TableCell>
              <TableCell className="tabular pr-4 text-right text-muted-foreground">
                {event.latency_ms === null ? "–" : event.latency_ms.toFixed(1) + " ms"}
              </TableCell>
            </TableRow>)}</TableBody>
          </Table></div>}
        <Pagination offset={offset} more={events.data.more} onPage={setOffset} />
      </> : !events.error && <p className="empty-state">Loading the audit log…</p>}
    </Pending>
    <Sheet open={id !== null} onOpenChange={(open) => { if (!open) setId(null) }}>
      <SheetContent className="audit-sheet">
        <SheetHeader className="sr-only">
          <SheetTitle>Audit exhibit</SheetTitle>
          <SheetDescription>Recorded payload and inspection details.</SheetDescription>
        </SheetHeader>
        {detail.data ? <Exhibit event={detail.data} />
          : <p className="empty-state">{detail.error ? "Could not open this exhibit." : "Opening exhibit…"}</p>}
      </SheetContent>
    </Sheet>
  </div>
}

function Traffic({ summary, size, onMetric }: { summary?: Summary; size: WindowSize; onMetric: (key: keyof Counts) => void }) {
  return <div className="page-content">
    <Metrics counts={summary?.counts} keys={["messages", "flagged", "held", "blocked", "judge_calls", "pending_approvals"]} onMetric={onMetric} />
    <section className="panel">
      <header className="panel-header">
        <h2>Messages per bucket</h2>
        <p>Blocked messages are drawn in red.</p>
      </header>
      {summary && summary.counts.messages > 0
        ? <Suspense fallback={<p className="empty-state">Loading chart…</p>}>
          <TrafficChart series={summary.series} size={size} />
        </Suspense>
        : <p className="empty-state">{summary
          ? "Message volume will appear here when AgentWall records traffic in this window."
          : "Loading traffic…"}</p>}
    </section>
  </div>
}

export default function App() {
  const [page, setPage] = useState<Page>("evidence")
  const [windowSize, setWindowSize] = useState<WindowSize>("1h")
  const picked = useRef(false)
  const [filters, setFilters] = useState<AuditFilters>(allEvents)
  const [dark, setDark] = useState(() => {
    try { return localStorage.getItem("agentwall-theme") === "dark" } catch { return false }
  })
  const summary = usePoll<Summary>("/summary?window=" + windowSize)
  const approvals = usePoll<ApprovalData>(page === "approvals" ? "/approvals" : null)
  const tools = usePoll<{ tools: Tool[] }>(page === "tools" ? "/tools" : null)

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark)
    try { localStorage.setItem("agentwall-theme", dark ? "dark" : "light") } catch { /* storage may be blocked */ }
  }, [dark])

  // Open on the smallest window that has catches, so a fresh start never looks empty.
  useEffect(() => {
    const counts = summary.data?.counts
    if (picked.current || !counts) return
    const next = windows[windows.indexOf(windowSize) + 1]
    if (catches(counts) === 0 && next) setWindowSize(next)
    else picked.current = true
  }, [summary.data, windowSize])

  function chooseWindow(value: WindowSize) {
    picked.current = true
    setWindowSize(value)
  }

  function showMetric(metric: keyof Counts) {
    if (metric === "pending_approvals") { setPage("approvals"); return }
    const verdict = ({ flagged: "flag", held: "hold", blocked: "block" } as Partial<Record<keyof Counts, Verdict>>)[metric]
    setFilters({ ...allEvents, verdict: verdict ?? "", window: windowSize })
    setPage("audit")
  }

  return <TooltipProvider delayDuration={300}>
    <SidebarProvider style={{ "--sidebar-width": "15rem" } as CSSProperties}>
      <SidebarNav page={page} onNavigate={setPage} counts={summary.data?.counts}
        offline={Boolean(summary.error)} dark={dark} onTheme={() => setDark(!dark)} />
      <SidebarInset className="dashboard-main">
        <header className="topbar">
          <Tooltip>
            <TooltipTrigger asChild><SidebarTrigger className="-ml-1" /></TooltipTrigger>
            <TooltipContent>Toggle sidebar</TooltipContent>
          </Tooltip>
          <Separator orientation="vertical" className="mr-1 data-[orientation=vertical]:h-5" />
          <div className="min-w-0">
            <h1 className="topbar-title">{titles[page]}</h1>
            <p className="topbar-subtitle">{subtitles[page]}</p>
          </div>
          <div className="ml-auto flex items-center gap-3">
            {(page === "evidence" || page === "traffic") && <TimeWindow value={windowSize} onChange={chooseWindow} />}
            <span className="live" data-offline={Boolean(summary.error)}>
              <span className="live-dot" aria-hidden="true" />{summary.error ? "Offline" : "Live"}
            </span>
          </div>
        </header>
        {page === "evidence" && <Evidence size={windowSize} setSize={chooseWindow} summary={summary} onMetric={showMetric} />}
        {page !== "evidence" && <div className="dashboard-page">
          {page === "audit" && <Audit filters={filters} onFilters={setFilters} />}
          {page === "try" && <TryPage />}
          {page === "traffic" && <Pending error={summary.error}>
            <Traffic summary={summary.data} size={windowSize} onMetric={showMetric} />
          </Pending>}
          {page === "approvals" && <Pending error={approvals.error}>
            {approvals.data ? <Approvals data={approvals.data} onChanged={() => { approvals.refresh(); summary.refresh() }} />
              : !approvals.error && <p className="empty-state">Loading approvals…</p>}
          </Pending>}
          {page === "tools" && <Pending error={tools.error}>
            {tools.data ? <Tools tools={tools.data.tools} onChanged={tools.refresh} />
              : !tools.error && <p className="empty-state">Loading tools…</p>}
          </Pending>}
        </div>}
      </SidebarInset>
    </SidebarProvider>
  </TooltipProvider>
}
