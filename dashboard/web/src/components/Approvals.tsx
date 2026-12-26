import { useEffect, useRef, useState, type CSSProperties } from "react"
import { toast } from "sonner"
import { ApiError, post } from "@/api"
import { Empty, Frame } from "@/components/Controls"
import { formatDate, type Approval, type Approvals as ApprovalData } from "@/data"

// Time left on a waiting approval, ticking once a second.
function useRemaining(approval: Approval) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const interval = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(interval)
  }, [])
  const remaining = Math.max(0, Math.ceil(approval.expires_at - now / 1000))
  const total = Math.max(1, approval.expires_at - approval.created_at)
  return {
    remaining, fraction: Math.min(1, remaining / total),
    text: remaining ? Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0") : "Expired",
  }
}

export function Countdown({ approval }: { approval: Approval }) {
  return <time className="tabular">{useRemaining(approval).text}</time>
}

// An approval stays listed as pending when the proxy stopped before it could expire it.
export const stillWaiting = (approvals: Approval[]) => approvals.filter((item) => item.expires_at * 1000 > Date.now())

// One decision. onDone also runs when someone else decided first, so the list can catch up.
export function ApprovalCard({ approval, onDone, onClose, onStatus, focus = false }: {
  approval: Approval; onDone: () => void; onClose?: () => void; onStatus?: (message: string) => void; focus?: boolean
}) {
  const { remaining, fraction, text } = useRemaining(approval)
  const [busy, setBusy] = useState(false)
  const deny = useRef<HTMLButtonElement>(null)
  useEffect(() => { if (focus) deny.current?.focus({ preventScroll: true }) }, [focus])

  async function decide(approve: boolean) {
    setBusy(true)
    onStatus?.("")
    try {
      await post("/approvals/" + encodeURIComponent(approval.id), { approve })
      const message = approve ? "Approval recorded." : "Denial recorded."
      onStatus?.(message)
      toast(message)
      onDone()
    } catch (error) {
      const taken = error instanceof ApiError && error.status === 409
      const message = taken ? "This approval has already been decided or has expired." : "Could not record the decision. Try again."
      onStatus?.(message)
      toast.error(message)
      if (taken) onDone()
    } finally {
      setBusy(false)
    }
  }

  return <section className="slab detail">
    <header className="detail-head">
      <time className="ring tabular" style={{ "--left": fraction * 100 + "%" } as CSSProperties}>{text}</time>
      <p><b dir="auto">{approval.tool ?? "Message"}</b><br /><span className="soft" dir="auto">{approval.server} server</span></p>
      {onClose && <button type="button" className="quiet" onClick={onClose}>Close</button>}
    </header>
    <h2 className="question" dir="auto">{approval.kind === "result" ? "Let your agent read this result?" : `Let ${approval.tool ?? "this call"} run?`}</h2>
    {approval.reason && <p className="soft" dir="auto">{approval.reason}</p>}
    {approval.summary && <pre className="field" dir="auto">{approval.summary}</pre>}
    <p className="soft">If nobody answers in time, it is denied.</p>
    <div className="act">
      <button ref={deny} type="button" className="btn btn-main" disabled={busy || !remaining} onClick={() => void decide(false)}>Deny</button>
      <button type="button" className="btn" disabled={busy || !remaining} onClick={() => void decide(true)}>Allow once</button>
    </div>
  </section>
}

export function Approvals({ data, onChanged }: { data?: ApprovalData; onChanged: () => void }) {
  const [status, setStatus] = useState("")
  const waiting = stillWaiting(data?.pending ?? [])
  return <Frame title="Approvals" note="Risky calls stop here until a person decides.">
    <p className="sr-only" role="status">{status}</p>
    <div className="work work-even">
      <div className="stack">
        {waiting.map((approval) => <ApprovalCard key={approval.id} approval={approval} onDone={onChanged} onStatus={setStatus} />)}
        {data && waiting.length === 0 && <section className="slab"><Empty title="Nothing is waiting">
          When AgentNanny holds a call, you decide about it here.</Empty></section>}
      </div>
      <section className="slab" aria-label="Decided">
        <header className="slab-head"><h2>Decided</h2>{!!data?.decided.length && <span className="tally tabular">{data.decided.length}</span>}</header>
        <div className="catches">
          {data?.decided.length === 0 && <Empty title="No decisions yet">The last 50 appear here.</Empty>}
          <ol>{data?.decided.map((approval) => <li key={approval.id}><div className="catch decided">
            <p><b dir="auto">{approval.tool ?? approval.kind}</b><span dir="auto">{approval.server} server</span></p>
            <p><b data-status={approval.status}>{approval.status}</b>
              <span className="tabular">{approval.decided_at === null ? "Not recorded" : formatDate(approval.decided_at)}</span></p>
          </div></li>)}</ol>
        </div>
      </section>
    </div>
  </Frame>
}
