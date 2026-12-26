export type Verdict = "allow" | "flag" | "hold" | "block"
export type WindowSize = "1h" | "24h" | "7d"

export const verdictLabels: Record<Verdict, string> = {
  allow: "Allowed", flag: "Flagged", hold: "Held", block: "Blocked",
}

export type EventRow = {
  id: number
  ts: number
  server: string
  tool: string | null
  method: string | null
  direction: "c2s" | "s2c"
  verdict: Verdict
  layer: string
  action: string
  latency_ms: number | null
  reason: string
}

export type Finding = {
  layer: string
  rule_id: string
  category: string
  severity: string
  span: string
  field: string
  reason: string
  confidence: number | null
}

export type EventDetail = EventRow & {
  payload: string
  payload_json: unknown
  findings: Finding[]
  judge_reason: string | null
  judge_unavailable: number
  truncated: number
  mode: string
  approvals: ApprovalRecord[]
}

export type ApprovalRecord = {
  id: string
  kind: string
  reason: string
  summary: string
  status: string
  created_at: number
  expires_at: number
  decided_at: number | null
  decided_by: string | null
}

export type Approval = ApprovalRecord & {
  event_id: number | null
  server: string
  tool: string | null
}

export type Tool = {
  server: string
  tool: string
  status: string
  current_hash: string
  pinned_hash: string | null
  definition: Record<string, unknown>
  pinned_definition?: Record<string, unknown> | null
  diff: string | null
  reason: string
}

export type Counts = Record<
  "messages" | "flagged" | "held" | "blocked" | "judge_calls" | "pending_approvals", number
>
export type Glass = { ts: number; width: number; steps: { messages: number; blocked: number }[] }
export type Summary = { counts: Counts; series: (Counts & { ts: number })[]; glass: Glass }
export type Events = {
  events: EventRow[]
  more: boolean
  filters: Record<"verdict" | "server" | "layer", string[]>
}
export type Approvals = { pending: Approval[]; decided: Approval[] }

export type Placement = "description" | "arguments" | "result"
export type TryResult = Pick<EventDetail, "id" | "ts" | "verdict" | "layer" | "reason" | "findings" | "judge_reason"> & {
  placement: Placement
  text: string
  judge_called: boolean
  judge_unavailable: boolean
}

export function formatTime(ts: number, seconds = false) {
  return new Date(ts * 1000).toLocaleTimeString(undefined, {
    hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}),
  })
}

export function formatDate(ts: number, seconds = false) {
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}),
  })
}

export const windowLabels: Record<WindowSize, string> = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days" }

// What a row is called: the tool, or the kind of message when it has none.
export const nameOf = (event: EventRow) => event.tool ?? (event.method === "tools/list" ? "Tool listing" : eventPoint(event))

// The time for the last day, the date for anything older.
export function formatShort(ts: number) {
  return Date.now() / 1000 - ts < 86400 ? formatTime(ts)
    : new Date(ts * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" })
}

export function eventPoint(event: EventRow) {
  if (event.direction === "s2c" && event.method === "tools/call") return "Tool result"
  return event.method ?? (event.direction === "c2s" ? "Request" : "Response")
}
