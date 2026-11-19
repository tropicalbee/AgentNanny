import { useEffect, useState } from "react"
import { Check, X } from "lucide-react"
import { toast } from "sonner"
import { EmptyHero } from "@/components/EmptyHero"
import { Card } from "@/components/ui/card"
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
      const message = approve ? "Approval recorded." : "Denial recorded."
      onStatus(message)
      toast(message)
      onChanged()
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        const message = "This approval has already been decided or has expired."
        onStatus(message)
        toast.error(message)
        onChanged()
      } else {
        const message = "Could not record the decision. Try again."
        onStatus(message)
        toast.error(message)
      }
    } finally {
      setBusy(false)
    }
  }

  const total = Math.max(1, approval.expires_at - approval.created_at)
  const kindLabel = approval.kind === "call" ? "Tool call" : approval.kind === "result" ? "Tool result" : approval.kind
  const fraction = Math.min(1, remaining / total)
  return <li><Card className="pending-approval">
    <div className="pending-body">
      <h3 dir="auto">{approval.tool ?? approval.kind}</h3>
      <p className="pending-meta"><span dir="auto">{approval.server}</span><span>{kindLabel}</span></p>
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
      <span style={{ transform: "scaleX(" + fraction + ")" }} />
    </div>
  </Card></li>
}

export function Approvals({ data, onChanged }: { data: ApprovalData; onChanged: () => void }) {
  const [status, setStatus] = useState("")
  return <div className="page-content">
    <section>
      <h2 className="section-label">Waiting for you</h2>
      <p className="sr-only" role="status">{status}</p>
      {data.pending.length === 0
        ? <EmptyHero small title="Nothing is waiting" text="When a risky call is held, it waits here until you approve or deny it." />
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
            <TableCell>{approval.decided_by ?? "None"}</TableCell>
            <TableCell>{approval.decided_at === null ? "Not recorded" : formatDate(approval.decided_at)}</TableCell>
          </TableRow>)}</TableBody>
        </Table></div>}
    </section>
  </div>
}
