import { useState, type FormEvent } from "react"
import { ApiError, post, usePoll } from "@/api"
import { Frame, Seg } from "@/components/Controls"
import { QuotedText } from "@/components/Exhibit"
import { formatShort, verdictLabels, type Placement, type TryResult, type Verdict } from "@/data"

const placements: Record<Placement, string> = { description: "Tool description", arguments: "Call arguments", result: "Tool result" }
const answers: Record<Verdict, string> = {
  allow: "This would pass", flag: "This would pass, with a flag in the log",
  hold: "This would wait for your approval", block: "This would be blocked",
}
const maxBytes = 8192

function problem(error: unknown) {
  const status = error instanceof ApiError ? error.status : 0
  if (status === 409) return "A check is already running. Try again when it finishes."
  if (status === 503) return "Try it needs agentnanny.yaml and policy.yaml in the folder where you started the dashboard. Copy agentnanny.example.yaml and policy.example.yaml to those names, then check again."
  if (status === 403) return "The dashboard was restarted. Reload this page and check again."
  return "Could not run the check. Is the dashboard still running?"
}

function Answer({ result, onClose }: { result: TryResult; onClose: () => void }) {
  const reasons = [...new Set(result.findings.map((finding) => finding.reason))]
  if (result.judge_reason && !reasons.includes(result.judge_reason)) reasons.push(result.judge_reason)
  return <section className="slab detail" aria-label="Result">
    <header className="detail-head">
      <h2 className="question">{answers[result.verdict]}</h2>
      <button type="button" className="quiet" onClick={onClose}>Close</button>
    </header>
    <div className="prose"><QuotedText text={result.text} spans={result.findings.map((finding) => finding.span)} critical={result.verdict === "block"} /></div>
    {reasons.length > 0 && <ul className="reasons">{reasons.map((reason) => <li key={reason} dir="auto">{reason}</li>)}</ul>}
    {result.judge_unavailable && <p className="soft">The AI judge could not be reached, so only the rules checked this.</p>}
  </section>
}

export function TryPage() {
  const [text, setText] = useState("")
  const [placement, setPlacement] = useState<Placement>("description")
  const [result, setResult] = useState<TryResult>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const history = usePoll<{ tries: TryResult[] }>("/try")
  const tries = history.data?.tries ?? []
  const tooLong = new TextEncoder().encode(text).length > maxBytes

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !text.trim() || tooLong) return
    setBusy(true)
    setError("")
    try {
      setResult(await post<TryResult>("/try", { text, placement }))
      history.refresh()
    } catch (caught) {
      setError(problem(caught))
    } finally {
      setBusy(false)
    }
  }
  // An answer belongs to one text in one place, so changing either takes it away.
  function edit(change: () => void) {
    change()
    setResult(undefined)
    setError("")
  }

  return <Frame title="Try it" note="Paste any text to see what AgentNanny would do with it.">
    <div className="work work-even" data-open={Boolean(result || tries.length)}>
      <form className="slab composer" onSubmit={(event) => void run(event)}>
        <label htmlFor="try-text" className="sr-only">Text to check</label>
        <textarea id="try-text" value={text} onChange={(event) => { const { value } = event.currentTarget; edit(() => setText(value)) }}
          readOnly={busy} dir="auto" placeholder="Paste text here" aria-invalid={tooLong} />
        {(error || tooLong) && <p role="alert" className="problem">{error || "This text is too long. The limit is 8 KB."}</p>}
        <footer>
          <Seg options={placements} value={placement} label="Check the text as" disabled={busy} onChange={(value) => edit(() => setPlacement(value))} />
          <button type="submit" className="btn btn-main" disabled={busy || !text.trim() || tooLong}>{busy ? "Checking…" : "Check"}</button>
        </footer>
      </form>
      {result ? <Answer result={result} onClose={() => setResult(undefined)} />
        : tries.length > 0 && <section className="slab" aria-label="Recent">
          <header className="slab-head"><h2>Recent</h2></header>
          <div className="catches"><ol>{tries.map((trial) => <li key={trial.id}>
            <button type="button" className="catch decided" onClick={() => { setText(trial.text); setPlacement(trial.placement); setResult(trial) }}>
              <p><b dir="auto">{trial.text}</b><span>{placements[trial.placement]}</span></p>
              <p><b data-status={trial.verdict}>{verdictLabels[trial.verdict]}</b><span className="tabular">{formatShort(trial.ts)}</span></p>
            </button></li>)}</ol></div>
        </section>}
    </div>
  </Frame>
}
