import { useEffect, useState } from "react"
import { Check, X } from "lucide-react"
import { BrickMascot } from "@/components/brand/AgentWallMark"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { ApiError, post } from "@/api"
import { formatDate, type Approval, type Approvals as ApprovalData } from "@/data"

function PendingApproval({ approval, onChanged, onStatus }: {
  approval: Approval; onChanged: () => void; onStatus: (message: string) => void
}) {
  const [now, setNow] = useState(Date.now)
  const [busy, setBusy] = useState(false)
  const remaining = Math.max(0, Math.ceil(approval.expires_at - now / 1000))
  const countdown = Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0")
  useEffect(() => {
    const interval = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(interval)
  }, [])

  async function decide(approve: boolean) {
    setBusy(true)
    onStatus("")
    try {
      await post("/approvals/" + encodeURIComponent(approval.id), { approve })
      onStatus(approve ? "Approval recorded." : "Denial recorded.")
      onChanged()
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        onStatus("This approval has already been decided or has expired.")
        onChanged()
      } else onStatus("Could not record the decision. Try again.")
    } finally {
      setBusy(false)
    }
  }

  const total = Math.max(1, approval.expires_at - approval.created_at)
  return <li className="pending-approval">
    <div className="pending-body">
      <p className="pending-kicker" dir="auto">{approval.server} · {approval.kind}</p>
      <h3 dir="auto">{approval.tool ?? approval.kind}</h3>
      <p className="pending-summary" dir="auto">{approval.summary}</p>
      {approval.reason && <p className="empty-inline" dir="auto">{approval.reason}</p>}
    </div>
    <div className="approval-decision">
      <span className="tabular countdown">{remaining ? countdown : "Expired"}</span>
      <div className="flex gap-2">
        <Button variant="outline" size="sm" disabled={busy || remaining === 0} onClick={() => void decide(false)}>
          <X /> Deny
        </Button>
        <Button size="sm" disabled={busy || remaining === 0} onClick={() => void decide(true)}>
          <Check /> Approve
        </Button>
      </div>
    </div>
    <div className="countdown-track" aria-hidden="true">
      <span style={{ width: Math.min(100, (remaining / total) * 100) + "%" }} />
    </div>
  </li>
}

export function Approvals({ data, onChanged }: { data: ApprovalData; onChanged: () => void }) {
  const [status, setStatus] = useState("")
  return <div className="page-content">
    <section>
      <h2 className="section-label">Waiting for you</h2>
      <p className="status-message" role="status">{status}</p>
      {data.pending.length === 0 ? <div className="empty-hero empty-hero-small">
        <BrickMascot className="w-28" />
        <p className="empty-title">Nothing is waiting</p>
        <p className="empty-text">When a risky call is held, it waits here until you approve or deny it.</p>
      </div>
        : <ul className="pending-list">{data.pending.map((approval) => (
          <PendingApproval key={approval.id} approval={approval} onChanged={onChanged} onStatus={setStatus} />
        ))}</ul>}
    </section>
    <section>
      <h2 className="section-label">Recent decisions</h2>
      {data.decided.length === 0 ? <p className="empty-state">The last 50 approval decisions will appear here.</p>
        : <div className="table-frame"><Table>
          <TableHeader><TableRow>
            <TableHead>Tool</TableHead><TableHead>Server</TableHead><TableHead>Decision</TableHead>
            <TableHead>Decided by</TableHead><TableHead>Time</TableHead>
          </TableRow></TableHeader>
          <TableBody>{data.decided.map((approval) => <TableRow key={approval.id}>
            <TableCell dir="auto">{approval.tool ?? approval.kind}</TableCell>
            <TableCell dir="auto">{approval.server}</TableCell>
            <TableCell className="capitalize">{approval.status}</TableCell>
            <TableCell>{approval.decided_by ?? "—"}</TableCell>
            <TableCell>{approval.decided_at === null ? "—" : formatDate(approval.decided_at)}</TableCell>
          </TableRow>)}</TableBody>
        </Table></div>}
    </section>
  </div>
}
