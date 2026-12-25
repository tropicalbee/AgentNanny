import { useState, type FormEvent } from "react"
import { Copy, ScanText } from "lucide-react"
import { toast } from "sonner"
import { ApiError, post, usePoll } from "@/api"
import { EmptyHero } from "@/components/EmptyHero"
import { Exhibit, VerdictLabel } from "@/components/Exhibit"
import { Button } from "@/components/ui/button"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { formatDate, type EventDetail, type Placement, type TryResult } from "@/data"

const placements: Record<Placement, string> = {
  description: "Description", arguments: "Call arguments", result: "Tool result",
}
const placementHints: Record<Placement, string> = {
  description: "Checked as a tool description an MCP server lists.",
  arguments: "Checked as arguments the agent sends in a tool call.",
  result: "Checked as text a tool sends back to the agent.",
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

const unprintable = /[\p{C}\p{Zl}\p{Zp}\p{Zs}]/u

// Mirrors _try_field in agentnanny/cli.py: non-printable characters become \uXXXX.
function field(value: string) {
  return Array.from(value, (char) => unprintable.test(char) && char !== " "
    ? `\\u${char.codePointAt(0)!.toString(16).padStart(4, "0")}` : char).join("")
}

function terminalLines(result: TryResult) {
  const lines = [`${result.verdict} (${result.layer})`]
  if (result.reason) lines.push(field(result.reason))
  for (const finding of result.findings) {
    lines.push([field(finding.rule_id), finding.severity, field(finding.field), field(finding.span)].join("\t"))
  }
  if (result.judge_reason) lines.push(`Judge reason: ${field(result.judge_reason)}`)
  lines.push(`Judge called: ${result.judge_called ? "yes" : "no"}`)
  if (result.judge_unavailable) lines.push("Judge unavailable")
  return lines
}

function tryCommand(result: TryResult) {
  return `agentnanny try "${result.text.replace(/[\\"$`]/g, "\\$&")}" --as ${result.placement}`
}

async function copyCommand(command: string) {
  try {
    await navigator.clipboard.writeText(command)
    toast("Command copied.")
  } catch {
    toast.error("Could not copy the command.")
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
        : "Could not run the inspection. Check the local AgentNanny configuration and try again.")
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
      <p id="try-placement-hint" className="try-hint try-placement-hint">{placementHints[placement]}</p>
      <label htmlFor="try-text">Text to inspect</label>
      <Textarea id="try-text" value={text} onChange={(event) => setText(event.currentTarget.value)}
        disabled={busy} aria-invalid={bytes > maxBytes} aria-describedby="try-placement-hint try-length" dir="auto" />
      <div className="try-form-footer">
        <span className="try-hints">
          <span id="try-length" className="try-hint tabular">{bytes.toLocaleString()} / 8,192 bytes</span>
          <span className="try-hint">At most one judge call per run</span>
        </span>
        <Button type="submit" disabled={busy || !text.trim() || bytes > maxBytes}>
          <ScanText /> {busy ? "Inspecting…" : "Run"}
        </Button>
      </div>
      {error && <p role="alert" className="status-message">{error}</p>}
    </form>
    {result && result.placement !== placement && (
      <p className="try-hint">This result is for {placements[result.placement]}. Click Run to check the text as {placements[placement]}.</p>
    )}
    {result ? <section aria-label="Inspection result" className="try-result">
      <Exhibit event={exhibit(result)} tryText={result.text} />
      <p className="status-message try-judge-status">{result.judge_called
        ? "Judge called for this inspection."
        : "No judge call was made for this inspection."}</p>
      <section className="terminal" aria-label="Command line equivalent">
        <div className="terminal-head">
          <h3 className="terminal-title">Command line</h3>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button variant="ghost" size="sm" className="terminal-copy" onClick={() => void copyCommand(tryCommand(result))}>
                  <Copy /> Copy command
                </Button>
              </TooltipTrigger>
              <TooltipContent>Copy to the clipboard</TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>
        <pre className="terminal-body" dir="ltr">
          <span className="terminal-prompt" aria-hidden="true">$ </span>{tryCommand(result)}{"\n"}
          {terminalLines(result).map((line, index) => (
            <span key={index} className="terminal-line" data-critical={index === 0 && result.verdict === "block" ? "true" : undefined}>{line}{"\n"}</span>
          ))}
        </pre>
      </section>
    </section> : <EmptyHero small title="Brick is ready"
      text="Paste a suspicious tool description, call argument, or tool result above and run it." />}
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
