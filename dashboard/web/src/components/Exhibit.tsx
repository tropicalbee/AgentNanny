import { useState, type ReactNode } from "react"
import { Check, FileCheck, Fingerprint, ListChecks, Scale, Shield, Undo2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { ApiError, post } from "@/api"
import { eventPoint, formatDate, verdictLabels, type EventDetail, type EventRow, type Tool } from "@/data"

const layers = ["fingerprint", "rules", "judge", "policy"]
const redactions = /\[REDACTED:([^\]\r\n]+)\]/g

export function VerdictLabel({ verdict }: Pick<EventRow, "verdict">) {
  return <span className="verdict-label" data-verdict={verdict}>{verdictLabels[verdict]}</span>
}

export function QuotedText({ text, spans = [], critical = false }: {
  text: string; spans?: string[]; critical?: boolean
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
  return <pre className="document" data-critical={critical} dir="auto">{output}</pre>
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

// The headline always leads with the verdict; what happened afterwards is a second line.
function headline(event: EventDetail) {
  if (event.action === "hidden") return "Tools hidden from the listing"
  if (event.action === "rewritten") return "Tool result withheld"
  const subject = eventPoint(event) === "Tool result" ? "Tool result"
    : event.method === "tools/list" ? "Tool listing" : event.tool ? "Tool call" : "Message"
  return subject + " " + verdictLabels[event.verdict].toLowerCase()
}

const outcomes: Record<string, string> = {
  approved: "A person approved it, so it was forwarded.",
  denied: "A person denied it, so it never reached the server.",
  expired: "Nobody decided in time, so it was dropped.",
  cancelled: "The client disconnected while it waited, so it was dropped.",
}

const layerIcons: Record<string, typeof Fingerprint> = {
  fingerprint: Fingerprint, rules: ListChecks, judge: Scale, policy: FileCheck,
}

function quote(event: EventDetail, spans: string[]) {
  if (event.truncated) return { text: event.payload, spans: jsonSpans(spans), description: false }
  const descriptions = listedDefinitions(event)
    .map((tool) => asRecord(tool)?.description)
    .filter((value): value is string => typeof value === "string" && spans.some((span) => value.includes(span)))
  if (descriptions.length === 1) return { text: descriptions[0], spans, description: true }
  return {
    text: JSON.stringify(event.payload_json, null, 2) ?? event.payload,
    spans: jsonSpans(spans),
    description: false,
  }
}

function jsonSpans(spans: string[]) {
  return spans.map((span) => JSON.stringify(span).slice(1, -1))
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
    <Button variant="outline" size="sm" disabled={pending} onClick={() => void reallow()}>
      <Undo2 /> Re-allow {tool.tool}
    </Button>
    {message && <p className="sr-only" role="status">{message}</p>}
  </div>
}

export function Exhibit({ event, tools = [], onChanged, onClose, tryText }: {
  event: EventDetail; tools?: Tool[]; onChanged?: () => void; onClose?: () => void; tryText?: string
}) {
  const critical = event.verdict === "block" || event.findings.some((finding) => finding.severity === "critical")
  const spans = event.findings.map((finding) => finding.span).filter(Boolean)
  const evidence = tryText === undefined
    ? quote(event, spans)
    : { text: tryText, spans, description: event.method === "tools/list" }
  const definitions = listedDefinitions(event)
  const eligible = tools.filter((tool) => tool.server === event.server
    && (tool.status === "hidden" || tool.status === "changed")
    && definitions.some((definition) => sameJson(definition, tool.definition)))
  const contained = ["hidden", "blocked", "rewritten"].includes(event.action)
  const category = event.findings.find((finding) => /^A[1-6]$/.test(finding.category))?.category
  const decidedOutsideChain = !layers.includes(event.layer) && event.layer !== "passthrough"

  return <article className="exhibit" data-critical={critical}>
    <header className="exhibit-header">
      <div>
        <h2>{headline(event)}</h2>
        {event.reason && <p className="exhibit-reason" dir="auto">{event.reason}</p>}
        {outcomes[event.action] && <p className="exhibit-outcome">{outcomes[event.action]}</p>}
      </div>
      <div className="exhibit-seal">
        <VerdictLabel verdict={event.verdict} />
        <p className="exhibit-number">{tryText === undefined ? "Exhibit" : "Try"} {event.id}{category && " / " + category}</p>
        <p dir="auto">{event.server}</p>
        <p dir="auto">{event.tool ?? eventPoint(event)}</p>
        <p><time dateTime={new Date(event.ts * 1000).toISOString()}>{formatDate(event.ts, true)}</time></p>
      </div>
    </header>

    <section aria-label="Chain of custody">
      <ol className="custody">
        {layers.map((layer, index) => {
          const finding = event.findings.find((item) => item.layer === layer)
          const deciding = event.layer === layer
          const Icon = layerIcons[layer]
          return <li key={layer} data-deciding={deciding}>
            <strong><Icon aria-hidden="true" /><span className="custody-step">{index + 1}</span>{layer}</strong>
            <span>{deciding && <span className="custody-deciding">Deciding layer</span>}
              {finding ? <code>{finding.rule_id}</code>
                : !deciding && (layer === "judge" && event.judge_unavailable ? "Unavailable" : "No finding recorded")}
            </span>
          </li>
        })}
      </ol>
      {decidedOutsideChain && <p className="status-message">Decided by {event.layer}.</p>}
    </section>

    <section aria-label="Quoted payload">
      <h3 className="section-label">Quoted {evidence.description ? "tool description" : event.method === "tools/list" ? "tool listing" : "payload"}</h3>
      <QuotedText text={evidence.text} spans={evidence.spans} critical={critical} />
      {!!event.truncated && <p className="status-message">The audit log truncated this payload.</p>}
    </section>

    <div className="exhibit-notes">
      <section>
        <h3 className="section-label">Findings</h3>
        {event.findings.length === 0 ? <p className="empty-inline">No findings recorded.</p>
          : <ul>{event.findings.map((finding, i) => <li className="finding" key={i}>
            <code>{finding.rule_id}</code>
            <span dir="auto">{finding.reason} <small>{finding.severity}</small></span>
          </li>)}</ul>}
      </section>
      <section>
        <h3 className="section-label"><Scale aria-hidden="true" className="inline size-3.5 -mt-0.5 mr-1" />LLM judge</h3>
        {!!event.judge_unavailable && <p>The judge was unavailable for part or all of this inspection.</p>}
        {event.judge_reason && <p dir="auto">{event.judge_reason}</p>}
        {!event.judge_unavailable && !event.judge_reason && <p className="empty-inline">No judge reason recorded.</p>}
      </section>
    </div>

    {event.approvals.length > 0 && <section>
      <h3 className="section-label">Approvals</h3>
      <ul>{event.approvals.map((approval) => <li key={approval.id} className="approval-record">
        <span dir="auto">{approval.summary}</span><strong>{approval.status}</strong>
      </li>)}</ul>
    </section>}
    {contained && onClose && onChanged && eligible.length > 0 && <section>
      <h3 className="section-label">Versions available to re-allow</h3>
      <ul className="ruled-list">{eligible.map((tool) => <li className="tool-detail" key={tool.current_hash}>
        <p dir="auto">{tool.tool}</p>
        <QuotedText text={JSON.stringify(tool.definition, null, 2)} />
        <ReallowButton tool={tool} onChanged={onChanged} />
      </li>)}</ul>
    </section>}
    {contained && onClose && <footer className="exhibit-actions">
      <Button onClick={onClose}>{event.verdict === "block" ? <Shield /> : <Check />}
        {event.verdict === "block" ? "Keep blocked" : "Keep hidden"}
      </Button>
    </footer>}
  </article>
}
