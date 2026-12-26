import { useState, type ReactNode } from "react"
import { toast } from "sonner"
import { ApiError, post, usePoll } from "@/api"
import { formatDate, nameOf, verdictLabels, type EventDetail, type EventRow, type Tool } from "@/data"

const redactions = /\[REDACTED:([^\]\r\n]+)\]/g
const layerNames: Record<string, string> = { fingerprint: "Fingerprint", rules: "Rules", judge: "AI judge", policy: "Policy" }

export function VerdictLabel({ verdict }: Pick<EventRow, "verdict">) {
  return <span className="verdict-label" data-verdict={verdict}>{verdictLabels[verdict]}</span>
}

export function QuotedText({ text, spans = [], critical = false, known = "" }: {
  text: string; spans?: string[]; critical?: boolean; known?: string
}) {
  const ranges: [number, number][] = []
  for (const span of new Set(spans.filter(Boolean))) {
    let start = text.indexOf(span)
    while (start !== -1) {
      ranges.push([start, start + span.length])
      start = text.indexOf(span, start + span.length)
    }
  }
  ranges.sort((a, b) => a[0] - b[0])
  const merged: [number, number][] = []
  for (const [start, end] of ranges) {
    const previous = merged.at(-1)
    if (previous && start <= previous[1]) previous[1] = Math.max(previous[1], end)
    else merged.push([start, end])
  }

  const output: ReactNode[] = []
  let cursor = 0
  let rangeIndex = 0
  function appendUntil(end: number) {
    while (rangeIndex < merged.length) {
      const [start, stop] = merged[rangeIndex]
      if (stop <= cursor) {
        rangeIndex++
        continue
      }
      if (start >= end) break
      if (start > cursor) output.push(text.slice(cursor, start))
      const from = Math.max(start, cursor)
      cursor = Math.min(stop, end)
      output.push(<mark key={from}>{text.slice(from, cursor)}</mark>)
      if (stop <= cursor) rangeIndex++
      else break
    }
    if (cursor < end) output.push(text.slice(cursor, end))
    cursor = end
  }

  for (const match of text.matchAll(redactions)) {
    const start = match.index
    appendUntil(start)
    output.push(
      <span className="redaction" key={"redacted-" + start} role="img" aria-label={"Redacted: " + match[1]} />,
    )
    cursor = start + match[0].length
  }
  appendUntil(text.length)
  return <pre className="document" data-critical={critical} dir="auto">{known && <span className="known">{known}</span>}{output}</pre>
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>
}

function listedDefinitions(event: EventDetail) {
  if (event.method !== "tools/list") return []
  const tools = asRecord(asRecord(event.payload_json)?.result)?.tools
  return Array.isArray(tools) ? tools : []
}

function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => sameJson(item, b[i]))
  }
  const left = asRecord(a)
  const right = asRecord(b)
  return Boolean(left && right && Object.keys(left).length === Object.keys(right).length
    && Object.entries(left).every(([key, value]) => Object.hasOwn(right, key) && sameJson(value, right[key])))
}

// The hidden or changed tools whose current version is the one shown in this listing.
function eligibleTools(event: EventDetail, tools: Tool[]) {
  const definitions = listedDefinitions(event)
  return tools.filter((tool) => tool.server === event.server
    && (tool.status === "hidden" || tool.status === "changed")
    && definitions.some((definition) => sameJson(definition, tool.definition)))
}

function headline(event: EventDetail) {
  const subject = event.method === "tools/list" ? "Tool listing"
    : event.direction === "s2c" ? "Tool result" : event.tool ? "Tool call" : "Message"
  return subject + " " + verdictLabels[event.verdict].toLowerCase()
}

const outcomes: Record<string, string> = {
  hidden: "Your agent can't see it.",
  blocked: "It went no further.",
  rewritten: "Your agent got a warning in place of this result.",
  approved: "A person approved it, so it was forwarded.",
  denied: "A person denied it, so it never reached the server.",
  expired: "Nobody decided in time, so it was dropped.",
  cancelled: "The client disconnected while it waited, so it was dropped.",
}

const inJson = (span: string) => JSON.stringify(span).slice(1, -1)
const pretty = (value: unknown) => JSON.stringify(value, null, 2)

// The smallest readable part of the message that still holds every matched phrase.
function quote(event: EventDetail, spans: string[]) {
  const params = asRecord(asRecord(event.payload_json)?.params)
  const content = asRecord(asRecord(event.payload_json)?.result)?.content
  const texts = [
    ...listedDefinitions(event).map((tool) => asRecord(tool)?.description),
    ...(Array.isArray(content) ? content.map((part) => asRecord(part)?.text) : []),
  ].filter((value): value is string => typeof value === "string" && value !== "")
  const text = texts.find((value) => spans.length > 0 && spans.every((span) => value.includes(span)))
    ?? (texts.length === 1 && spans.length === 0 ? texts[0] : undefined)
  if (text !== undefined) return { text, spans, prose: true }
  const escaped = spans.map(inJson)
  const input = asRecord(params?.arguments)
  if (input && Object.keys(input).length && escaped.every((span) => pretty(input).includes(span))) {
    return { text: pretty(input), spans: escaped, prose: false }
  }
  return { text: event.truncated ? event.payload : pretty(event.payload_json) ?? event.payload, spans: escaped, prose: false }
}

export function ReallowButton({ tool, onChanged }: { tool: Tool; onChanged: () => void }) {
  const [pending, setPending] = useState(false)
  const [message, setMessage] = useState("")

  // The toast is the visible feedback; the status line keeps it for screen readers.
  function announce(text: string, failed = false) {
    setMessage(text)
    if (failed) toast.error(text)
    else toast(text)
  }

  async function reallow() {
    setPending(true)
    setMessage("")
    try {
      await post("/tools/reallow", { server: tool.server, tool: tool.tool, hash: tool.current_hash })
      announce("Tool version re-allowed.")
      onChanged()
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        announce("The tool version changed. Review its current definition before re-allowing.", true)
        onChanged()
      } else announce("Could not re-allow this tool version.", true)
    } finally {
      setPending(false)
    }
  }

  return <div>
    <button type="button" className="btn" disabled={pending} onClick={() => void reallow()}>
      {tool.status === "changed" ? "Allow new version" : `Allow ${tool.tool}`}
    </button>
    {message && <p className="sr-only" role="status">{message}</p>}
  </div>
}

// One inspected message: what happened, the words that caused it, and what to do. Who found it is one click away.
export function Exhibit({ event, tools = [], onChanged, onClose }: {
  event: EventDetail; tools?: Tool[]; onChanged?: () => void; onClose?: () => void
}) {
  const critical = event.verdict === "block"
  const spans = event.findings.map((finding) => finding.span).filter(Boolean)
  const quoted = quote(event, spans)
  const eligible = onChanged ? eligibleTools(event, tools) : []
  const tool = eligible.length === 1 ? eligible[0] : undefined
  const pinned = tool?.pinned_definition?.description
  const known = quoted.prose && typeof pinned === "string" && quoted.text.startsWith(pinned) ? pinned : ""
  const decider = event.findings.findIndex((finding) => finding.layer === event.layer)

  return <article className="slab detail" data-critical={critical}>
    <header className="detail-head">
      <p><b dir="auto">{tool?.tool ?? nameOf(event)}</b><br />
        <span className="soft"><VerdictLabel verdict={event.verdict} /><span dir="auto"> on {event.server} server</span>, {formatDate(event.ts)}</span></p>
      {onClose && <button type="button" className="quiet" onClick={onClose}>Close</button>}
    </header>
    <h2 className="question" dir="auto">{tool?.status === "changed" ? "Changed after you approved it" : event.reason || headline(event)}</h2>
    <div className={quoted.prose ? "prose" : "code"}>
      <QuotedText text={quoted.text.slice(known.length)} known={known} spans={quoted.spans} critical={critical} />
    </div>
    {outcomes[event.action] && <p className="soft">{outcomes[event.action]}</p>}
    {!!event.judge_unavailable && <p className="soft">The AI judge was unavailable for part or all of this inspection.</p>}

    <details className="more">
      <summary>Details</summary>
      <ul className="checks" aria-label="Checks">
        {decider < 0 && layerNames[event.layer] && <li data-deciding="true">
          <b>{layerNames[event.layer]}</b><span dir="auto">{event.reason || verdictLabels[event.verdict]}<small>Made the decision</small></span></li>}
        {event.findings.map((finding, i) => <li key={i} data-deciding={finding.layer === event.layer}>
          <b>{layerNames[finding.layer] ?? finding.layer}</b>
          <span dir="auto">{finding.reason}<small>{finding.rule_id}, {finding.severity}</small>{i === decider && <small>Made the decision</small>}</span>
        </li>)}
        {event.judge_reason && !event.findings.some((finding) => finding.layer === "judge") && <li><b>AI judge</b><span dir="auto">{event.judge_reason}</span></li>}
        {event.approvals.map((approval) => <li key={approval.id}><b>Approval</b><span dir="auto">{approval.summary}<small>{approval.status}</small></span></li>)}
        <li><b>Record</b><span className="tabular">{event.id}<small>{event.method ?? "No method"}, {event.action}{event.latency_ms !== null && `, ${event.latency_ms.toFixed(1)} ms`}</small></span></li>
      </ul>
      <div className="code"><QuotedText text={event.truncated ? event.payload : pretty(event.payload_json) ?? event.payload} spans={spans.map(inJson)} critical={critical} /></div>
      {!!event.truncated && <p className="soft">The audit log truncated this message.</p>}
    </details>

    {eligible.length > 0 && <div className="act">
      {onClose && tool && <button type="button" className="btn btn-main" onClick={onClose}>Keep hidden</button>}
      {eligible.map((item) => <ReallowButton key={item.current_hash} tool={item} onChanged={onChanged!} />)}
    </div>}
  </article>
}

// Loads one message from the log and shows it. The row fills the card until the rest arrives.
export function RecordCard({ row, onClose }: { row: EventRow; onClose: () => void }) {
  const detail = usePoll<EventDetail>("/events/" + row.id)
  const tools = usePoll<{ tools: Tool[] }>(row.method === "tools/list" ? "/tools" : null)
  if (detail.data) return <Exhibit event={detail.data} tools={tools.data?.tools} onChanged={tools.refresh} onClose={onClose} />
  return <section className="slab detail">
    <header className="detail-head"><p><b dir="auto">{nameOf(row)}</b><br /><span className="soft" dir="auto">{row.server} server, {formatDate(row.ts)}</span></p>
      <button type="button" className="quiet" onClick={onClose}>Close</button></header>
    <p className="soft" role="status">{detail.error ? "Could not open this message." : "Opening…"}</p>
  </section>
}
