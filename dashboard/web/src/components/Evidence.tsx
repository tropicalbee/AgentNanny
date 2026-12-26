import { useEffect, useState } from "react"
import { ChevronRight } from "lucide-react"
import { useKept, usePoll } from "@/api"
import { ApprovalCard, Countdown, stillWaiting } from "@/components/Approvals"
import { Bars, busiest } from "@/components/Bars"
import { Empty, Seg } from "@/components/Controls"
import { RecordCard } from "@/components/Exhibit"
import { Glass } from "@/components/Glass"
import {
  formatDate, formatShort, formatTime, nameOf, verdictLabels, windowLabels, type Approvals as ApprovalData, type Counts,
  type EventRow, type Events, type Glass as GlassData, type Summary, type WindowSize,
} from "@/data"

const figures = { messages: "Checked", blocked: "Blocked", held: "Held", flagged: "Flagged" } as const
type Figure = keyof typeof figures
type Chosen = { event: EventRow } | { approval: string } | { figure: Figure } | null
const pageSize = 60
const maxEvents = 480

const glassEnd = (glass: GlassData) => glass.ts + glass.width * glass.steps.length

// Round clock times along the glass: every 10 minutes, every 4 hours, or every midnight.
function ticks(glass: GlassData, size: WindowSize) {
  const step = { "1h": 600, "24h": 14400, "7d": 86400 }[size]
  const total = glassEnd(glass) - glass.ts
  const zone = -new Date(glass.ts * 1000).getTimezoneOffset() * 60
  const marks: { at: number; label: string }[] = []
  for (let ts = Math.ceil((glass.ts + zone) / step) * step - zone; ts < glassEnd(glass); ts += step) {
    const at = (ts - glass.ts) / total
    if (at < 0.04 || at > 0.93) continue
    marks.push({ at, label: size === "7d" ? new Date(ts * 1000).toLocaleDateString(undefined, { weekday: "short" }) : formatTime(ts) })
  }
  return marks
}

function FigureCard({ figure, summary, size, onAudit, onClose }: {
  figure: Figure; summary: Summary; size: WindowSize; onAudit: () => void; onClose: () => void
}) {
  return <section className="slab detail">
    <header className="detail-head">
      <p><span className="question">{summary.counts[figure].toLocaleString()} {figures[figure].toLowerCase()}</span><br />
        <span className="soft">{busiest(summary.series, figure, size) || "Nothing in this time"}</span></p>
      <button type="button" className="quiet" onClick={onClose}>Close</button>
    </header>
    <Bars series={summary.series} measure={figure} size={size} />
    <div className="act"><button type="button" className="btn" onClick={onAudit}>Open in audit log</button></div>
  </section>
}

export function Evidence({ size, setSize, summary, approvals, onChanged, onMetric, onAudit }: {
  size: WindowSize; setSize: (value: WindowSize) => void; summary: ReturnType<typeof usePoll<Summary>>
  approvals: ReturnType<typeof usePoll<ApprovalData>>; onChanged: () => void
  onMetric: (key: keyof Counts) => void; onAudit: () => void
}) {
  const [limit, setLimit] = useState(pageSize)
  const [chosen, setChosen] = useState<Chosen>(null)
  const other: WindowSize = size === "1h" ? "24h" : "1h"
  const page = usePoll<Events>("/events?evidence=" + size + "&limit=" + limit)
  const beside = useKept(usePoll<Summary>("/summary?window=" + other).data)
  const events = useKept(page.data)
  const shown = useKept(summary.data)
  const pending = stillWaiting(approvals.data?.pending ?? [])
  const counts = shown?.counts
  const caught = counts ? counts.flagged + counts.held + counts.blocked : 0
  const approval = chosen && "approval" in chosen ? pending.find((item) => item.id === chosen.approval) : undefined
  const next = pending.find((item) => item.id !== approval?.id)
  const close = () => setChosen(null)

  useEffect(() => {
    // A menu that used Escape for itself has already prevented the default.
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape" && !event.defaultPrevented) setChosen(null) }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [])

  const calls = pending.every((item) => item.kind === "call") ? "call" : "message"
  const status = pending.length ? `${pending.length} ${calls}${pending.length > 1 ? "s need" : " needs"} your approval` : "Nothing needs your approval"

  function describe(glass: GlassData, step: number) {
    const { messages, blocked } = glass.steps[step]
    const from = glass.ts + step * glass.width
    return `${size === "7d" ? formatDate(from) : formatTime(from)}, ${blocked ? `${blocked} blocked` : `${messages} checked`}`
  }
  function pick(glass: GlassData, step: number) {
    const from = glass.ts + step * glass.width
    const event = events?.events.find((item) => item.verdict === "block" && item.ts >= from && item.ts < from + glass.width)
    if (event) setChosen({ event })
  }
  function choose(next: NonNullable<Chosen>, same: boolean) { setChosen(same ? null : next) }

  return <div className="evidence">
    <section className="glass" aria-label="Traffic">
      {shown && <Glass data={shown.glass} fade={7} label={`Messages in the last ${windowLabels[size]}. Red light marks something blocked.`}
        describe={(step) => describe(shown.glass, step)} onPick={(step) => pick(shown.glass, step)} />}
      <div className="glass-over">
        <h1>{status}</h1>
        <div>
          <Seg options={windowLabels} value={size} label="Time window" onChange={(value) => { setSize(value); setLimit(pageSize); close() }} />
          <div className="figures" role="group" aria-label="Open a graph">
            {(Object.keys(figures) as Figure[]).map((key) => {
              const on = Boolean(chosen && "figure" in chosen && chosen.figure === key)
              return <button key={key} type="button" aria-pressed={on} disabled={!counts} onClick={() => choose({ figure: key }, on)}>
                <strong className="tabular">{counts?.[key].toLocaleString() ?? "–"}</strong><small>{figures[key]}</small>
              </button>
            })}
          </div>
        </div>
      </div>
      {shown && <p className="hours tabular" aria-hidden="true">
        {ticks(shown.glass, size).map(({ at, label }) => <span key={at} style={{ left: at * 100 + "%" }}>{label}</span>)}<span>Now</span>
      </p>}
    </section>

    <div className="work">
      <section className="slab" aria-label="Caught">
        <header className="slab-head"><h2>Caught</h2><span className="tally tabular">{caught.toLocaleString()}</span>
          <button type="button" className="quiet" onClick={onAudit}>See all</button></header>
        {(page.error || summary.error) && <p className="load-error" role="status">Dashboard data is temporarily unavailable. Retrying automatically.</p>}
        <div className="catches">
          {events?.events.length === 0 && <Empty title={`Nothing caught in the last ${windowLabels[size].replace("1 ", "")}`}>
            Flagged, held, and blocked messages land here the moment AgentNanny stops them.</Empty>}
          <ol>{events?.events.map((event) => {
            const on = Boolean(chosen && "event" in chosen && chosen.event.id === event.id)
            return <li key={event.id}><button type="button" className="catch" aria-pressed={on} onClick={() => choose({ event }, on)}>
              <b dir="auto">{nameOf(event)}</b>
              <span dir="auto">{event.reason}</span>
              <em data-verdict={event.verdict}>{verdictLabels[event.verdict]}</em>
              <time className="tabular" dateTime={new Date(event.ts * 1000).toISOString()}>{formatShort(event.ts)}</time>
            </button></li>
          })}</ol>
          {events?.more && <button type="button" className="older" onClick={() => limit < maxEvents ? setLimit(limit + pageSize) : onAudit()}>
            {limit < maxEvents ? "Show older" : "See older ones in the audit log"}</button>}
        </div>
      </section>

      <div className="beside">
        {approval ? <>
          <ApprovalCard key={approval.id} approval={approval} focus onClose={close} onDone={() => {
            setChosen(next ? { approval: next.id } : null)
            onChanged()
          }} />
          {next && <button type="button" className="next" onClick={() => setChosen({ approval: next.id })}>
            Next: <b dir="auto">{next.tool ?? "Message"}</b><Countdown approval={next} /><ChevronRight aria-hidden="true" />
          </button>}
        </>
          : chosen && "event" in chosen ? <RecordCard key={chosen.event.id} row={chosen.event} onClose={close} />
          : chosen && "figure" in chosen && shown ? <FigureCard figure={chosen.figure} summary={shown} size={size} onClose={close}
            onAudit={() => onMetric(chosen.figure)} />
          : <>
            {pending.length > 0 && <section className="slab" aria-label="Waiting for you">
              <header className="slab-head"><h2>Waiting for you</h2><span className="tally tabular">{pending.length}</span></header>
              <ol className="asks">{pending.map((item) => <li key={item.id}>
                <button type="button" className="catch ask" onClick={() => setChosen({ approval: item.id })}>
                  <p><b dir="auto">{item.tool ?? "Message"}</b><span dir="auto">{item.reason || item.summary}</span></p>
                  <Countdown approval={item} />
                </button></li>)}</ol>
            </section>}
            {beside && <section className="slab small-glass" aria-label={other === "1h" ? "Last hour" : "Last 24 hours"}>
              <header className="slab-head"><h2>{other === "1h" ? "Last hour" : "Last 24 hours"}</h2>
                <span className="small-glass-count tabular">{beside.counts.blocked} blocked</span></header>
              <Glass data={beside.glass} fade={5} label={`Messages in the last ${other === "1h" ? "hour" : "24 hours"}. Red light marks something blocked.`} />
              <p className="small-axis" aria-hidden="true"><span>{other === "1h" ? "60 min ago" : "24 hours ago"}</span><span>Now</span></p>
            </section>}
          </>}
      </div>
    </div>
  </div>
}
