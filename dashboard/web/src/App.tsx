import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react"
import {
  ArrowDown, ArrowLeft, ArrowRight, ChevronDown, FileClock, FlaskConical,
  Moon, Radio, ScrollText, ShieldAlert, Sun, WifiOff, Wrench,
} from "lucide-react"
import { AgentNannyWordmark } from "@/components/brand/AgentNannyMark"
import { EmptyHero } from "@/components/EmptyHero"
import { Button } from "@/components/ui/button"
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import {
  NavigationMenu, NavigationMenuContent, NavigationMenuItem, NavigationMenuLink, NavigationMenuList,
  NavigationMenuTrigger, navigationMenuTriggerStyle,
} from "@/components/ui/navigation-menu"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Toaster } from "@/components/ui/sonner"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { Approvals } from "@/components/Approvals"
import { Exhibit, VerdictLabel } from "@/components/Exhibit"
import { Tools } from "@/components/Tools"
import { TryPage } from "@/components/TryPage"
import { usePoll } from "@/api"
import { cn } from "@/lib/utils"
import {
  eventPoint, formatDate, formatTime, verdictLabels, type Approvals as ApprovalData,
  type Counts, type EventDetail, type Events, type Summary, type Tool, type Verdict, type WindowSize,
} from "@/data"

const groups = [
  { label: "Inspect", items: [
    { id: "evidence", title: "Evidence", icon: ShieldAlert, description: "Every catch, quoted as evidence" },
    { id: "audit", title: "Audit log", icon: ScrollText, description: "Every message AgentNanny inspected" },
    { id: "try", title: "Try it", icon: FlaskConical, description: "Inspect one piece of text with the live layers" },
  ] },
  { label: "Control", items: [
    { id: "approvals", title: "Approvals", icon: FileClock, description: "Calls and results waiting for a human decision" },
    { id: "tools", title: "Tools", icon: Wrench, description: "Pinned tool definitions and rug pulls" },
  ] },
] as const
const traffic = { id: "traffic", title: "Traffic", description: "Messages inspected over time" } as const
type Page = (typeof groups)[number]["items"][number]["id"] | typeof traffic.id
const pages = {} as Record<Page, { title: string; description: string }>
for (const item of [...groups.flatMap((group): readonly { id: Page; title: string; description: string }[] => group.items), traffic]) {
  pages[item.id] = item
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

function TopNav({ page, onNavigate, counts }: { page: Page; onNavigate: (page: Page) => void; counts?: Counts }) {
  const pending = counts?.pending_approvals ?? 0
  return <NavigationMenu viewport={false} className="top-nav" aria-label="Dashboard">
    <NavigationMenuList>
      {groups.map((group) => <NavigationMenuItem key={group.label}>
        <NavigationMenuTrigger className="nav-trigger"
          data-active={group.items.some((item) => item.id === page) ? "true" : undefined}>
          {group.label}
          {group.label === "Control" && pending > 0 && <span className="nav-count tabular"
            aria-label={pending + " pending " + (pending === 1 ? "approval" : "approvals")}>{pending}</span>}
        </NavigationMenuTrigger>
        <NavigationMenuContent className="nav-panel">
          <ul>{group.items.map(({ id, title, icon: Icon, description }) => {
            const count = id === "evidence" ? catches(counts) : id === "approvals" ? pending : 0
            return <li key={id}>
              <NavigationMenuLink asChild active={page === id}>
                <button type="button" className="nav-link" aria-current={page === id ? "page" : undefined}
                  onClick={() => onNavigate(id)}>
                  <Icon aria-hidden="true" />
                  <span>
                    <span className="nav-link-title">{title}{count > 0 && <span className="tabular">{count}</span>}</span>
                    <span className="nav-link-description">{description}</span>
                  </span>
                </button>
              </NavigationMenuLink>
            </li>
          })}</ul>
        </NavigationMenuContent>
      </NavigationMenuItem>)}
      <NavigationMenuItem>
        <NavigationMenuLink asChild active={page === traffic.id}>
          <button type="button" className={cn(navigationMenuTriggerStyle(), "nav-trigger")}
            data-active={page === traffic.id ? "true" : undefined}
            aria-current={page === traffic.id ? "page" : undefined} onClick={() => onNavigate(traffic.id)}>
            {traffic.title}
          </button>
        </NavigationMenuLink>
      </NavigationMenuItem>
    </NavigationMenuList>
  </NavigationMenu>
}

function TimeWindow({ value, onChange, className }: {
  value: WindowSize; onChange: (value: WindowSize) => void; className?: string
}) {
  return <Tabs value={value} onValueChange={(next) => onChange(next as WindowSize)} className={className}>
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
  return <EmptyHero title={"Nothing caught in the last " + windowNames[size]}
    text="Flagged, held, and blocked messages land here the moment AgentNanny stops them.">
    {onWiden && <Button variant="outline" size="sm" onClick={onWiden}>Look further back</Button>}
  </EmptyHero>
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
                <span className="row-meta">
                  <span dir="auto">{event.server}</span><span>{eventPoint(event)}</span><span>{formatTime(event.ts)}</span>
                </span>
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
  // Unset filters are left out: the API rejects an empty window.
  const params = new URLSearchParams({
    ...Object.fromEntries(Object.entries(filters).filter(([, value]) => value)),
    limit: String(pageSize), offset: String(offset),
  })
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
      {filters.window && <>
        <span className="filter-note">Showing the last {filters.window}</span>
        <Button variant="link" size="sm" onClick={() => { setOffset(0); onFilters({ ...filters, window: "" }) }}>
          Show all time
        </Button>
      </>}
    </div>
    <Pending error={events.error}>
      {events.data ? <>
        {events.data.events.length === 0 ? <EmptyHero small title="No matching events"
          text="Matching audit events will appear here as traffic is recorded." />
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
    <Card className="panel">
      <CardHeader className="panel-header">
        <CardTitle className="panel-title"><h2>Messages over time</h2></CardTitle>
        <CardDescription>Allowed, flagged, and held in grey; blocked in red.</CardDescription>
      </CardHeader>
      {summary && summary.counts.messages > 0
        ? <Suspense fallback={<p className="empty-state">Loading chart…</p>}>
          <TrafficChart series={summary.series} size={size} />
        </Suspense>
        : <p className="empty-state">{summary
          ? "Message volume will appear here when AgentNanny records traffic in this window."
          : "Loading traffic…"}</p>}
    </Card>
  </div>
}

export default function App() {
  const [page, setPage] = useState<Page>("evidence")
  const [windowSize, setWindowSize] = useState<WindowSize>("1h")
  const picked = useRef(false)
  const [filters, setFilters] = useState<AuditFilters>(allEvents)
  const [dark, setDark] = useState(() => {
    try { return localStorage.getItem("agentnanny-theme") === "dark" } catch { return false }
  })
  const summary = usePoll<Summary>("/summary?window=" + windowSize)
  const approvals = usePoll<ApprovalData>(page === "approvals" ? "/approvals" : null)
  const tools = usePoll<{ tools: Tool[] }>(page === "tools" ? "/tools" : null)

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light"
    try { localStorage.setItem("agentnanny-theme", dark ? "dark" : "light") } catch { /* storage may be blocked */ }
  }, [dark])

  // Open on the smallest window that has catches, so a fresh start never looks empty.
  useEffect(() => {
    const counts = summary.data?.counts
    if (picked.current || !counts) return
    const next = windows[windows.indexOf(windowSize) + 1]
    if (catches(counts) === 0 && next) setWindowSize(next)
    else picked.current = true
  }, [summary.data, windowSize])

  const offline = Boolean(summary.error)
  const timed = page === "evidence" || page === "traffic"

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

  const current = pages[page]
  return <TooltipProvider delayDuration={300}>
    <header className="appbar">
      <div className="appbar-inner">
        <button type="button" className="brand-link" aria-label="AgentNanny, open Evidence" onClick={() => setPage("evidence")}>
          <AgentNannyWordmark />
        </button>
        <TopNav page={page} onNavigate={setPage} counts={summary.data?.counts} />
        <div className="appbar-tools">
          {timed && <TimeWindow value={windowSize} onChange={chooseWindow} className="appbar-window" />}
          <span className="live" data-offline={offline} role="status">
            {offline ? <WifiOff aria-hidden="true" /> : <Radio aria-hidden="true" />}
            <span className="live-text">{offline ? "Offline" : "Live"}</span>
            <span className="sr-only">{offline ? ", the audit log is unreachable" : ", refreshing every 2 seconds"}</span>
          </span>
          <Tooltip>
            <TooltipTrigger asChild>
              <Button variant="ghost" size="icon" aria-label={dark ? "Use light appearance" : "Use dark appearance"}
                onClick={() => setDark(!dark)}>
                {dark ? <Sun /> : <Moon />}
              </Button>
            </TooltipTrigger>
            <TooltipContent>{dark ? "Light appearance" : "Dark appearance"}</TooltipContent>
          </Tooltip>
        </div>
      </div>
    </header>
    <main className="page" data-page={page}>
      <div className="page-head">
        <div>
          <h1>{current.title}</h1>
          <p>{current.description}</p>
        </div>
        {timed && <TimeWindow value={windowSize} onChange={chooseWindow} className="page-head-window" />}
      </div>
      {page === "evidence" && <Evidence size={windowSize} setSize={chooseWindow} summary={summary} onMetric={showMetric} />}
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
    </main>
    <Toaster theme={dark ? "dark" : "light"} position="bottom-right" />
  </TooltipProvider>
}
