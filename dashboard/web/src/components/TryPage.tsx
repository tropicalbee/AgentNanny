import { useState, type FormEvent } from "react"
import { ScanText } from "lucide-react"
import { ApiError, post, usePoll } from "@/api"
import { BrickMascot } from "@/components/brand/AgentWallMark"
import { Exhibit, VerdictLabel } from "@/components/Exhibit"
import { Button } from "@/components/ui/button"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { formatDate, type EventDetail, type Placement, type TryResult } from "@/data"

const placements: Record<Placement, string> = {
  description: "Description", arguments: "Call arguments", result: "Tool result",
}
const maxBytes = 8192

function exhibit(result: TryResult): EventDetail {
  return {
    ...result, server: "Tryout", tool: placements[result.placement], method: result.placement === "description" ? "tools/list" : "tools/call",
    direction: result.placement === "arguments" ? "c2s" : "s2c", action: "inspected", latency_ms: null,
    payload: result.text, payload_json: null, mode: "enforce", approvals: [], truncated: 0,
    judge_unavailable: Number(result.judge_unavailable),
  }
}

export function TryPage() {
  const [text, setText] = useState("")
  const [placement, setPlacement] = useState<Placement>("description")
  const [result, setResult] = useState<TryResult>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const history = usePoll<{ tries: TryResult[] }>("/try")
  const bytes = new TextEncoder().encode(text).length

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !text.trim() || bytes > maxBytes) return
    setBusy(true)
    setError("")
    try {
      setResult(await post<TryResult>("/try", { text, placement }))
      history.refresh()
    } catch (error) {
      setError(error instanceof ApiError && error.status === 409
        ? "An inspection is already running. Try again when it finishes."
        : "Could not run the inspection. Check the local AgentWall configuration and try again.")
    } finally {
      setBusy(false)
    }
  }

  return <div className="page-content try-page">
    <form className="try-form panel" onSubmit={(event) => void run(event)}>
      <header className="panel-header">
        <h2>Inspect one piece of text</h2>
        <p>It runs through the same fingerprint, rules, judge, and policy layers as live traffic, kept apart from the audit log.</p>
      </header>
      <Tabs value={placement} onValueChange={(value) => setPlacement(value as Placement)}>
        <TabsList aria-label="Inspect the text as">
          {Object.entries(placements).map(([value, label]) => (
            <TabsTrigger key={value} value={value} disabled={busy}>{label}</TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <label htmlFor="try-text">Text to inspect</label>
      <Textarea id="try-text" value={text} onChange={(event) => setText(event.currentTarget.value)}
        disabled={busy} aria-invalid={bytes > maxBytes} aria-describedby="try-length" dir="auto" />
      <div className="try-form-footer">
        <span id="try-length" className="section-label tabular">{bytes.toLocaleString()} / 8,192 bytes</span>
        <Button type="submit" disabled={busy || !text.trim() || bytes > maxBytes}>
          <ScanText /> {busy ? "Inspecting…" : "Run · At most one judge call"}
        </Button>
      </div>
      {error && <p role="alert" className="status-message">{error}</p>}
    </form>
    {result ? <section aria-label="Inspection result" className="try-result">
      <Exhibit event={exhibit(result)} tryText={result.text} />
      <p className="status-message try-judge-status">{result.judge_called
        ? "Judge called for this inspection."
        : "No judge call was made for this inspection."}</p>
    </section> : <div className="empty-hero empty-hero-small">
      <BrickMascot className="w-32" />
      <p className="empty-title">Brick is ready</p>
      <p className="empty-text">Paste a suspicious tool description, call argument, or tool result above and run it.</p>
    </div>}
    <section>
      <h2 className="section-label">Recent tries</h2>
      {history.error && <p className="status-message" role="status">Try history is temporarily unavailable.</p>}
      {history.data?.tries.length === 0 && <p className="empty-state">Your last 20 inspections will appear here.</p>}
      {!!history.data?.tries.length && <ul className="tool-list panel">{history.data.tries.map((trial) => (
        <li key={trial.id}>
          <Button variant="ghost" className="try-history-row" aria-pressed={result?.id === trial.id}
            onClick={() => setResult(trial)}>
            <span className="exhibit-number">Try {trial.id}</span>
            <span>{placements[trial.placement]}</span>
            <span className="text-muted-foreground">{formatDate(trial.ts)}</span>
            <VerdictLabel verdict={trial.verdict} />
          </Button>
        </li>
      ))}</ul>}
    </section>
  </div>
}
