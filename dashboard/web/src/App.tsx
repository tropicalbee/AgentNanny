import { useEffect, useRef, useState } from "react"
import { Approvals } from "@/components/Approvals"
import { allEvents, Audit, type AuditFilters } from "@/components/Audit"
import { Evidence } from "@/components/Evidence"
import { Menu, type Page } from "@/components/Menu"
import { Tools } from "@/components/Tools"
import { Traffic } from "@/components/Traffic"
import { TryPage } from "@/components/TryPage"
import { Toaster } from "@/components/ui/sonner"
import { usePoll } from "@/api"
import type { Approvals as ApprovalData, Counts, Summary, Tool, Verdict, WindowSize } from "@/data"

const windows: WindowSize[] = ["1h", "24h", "7d"]

function catches(counts?: Counts) {
  return counts ? counts.flagged + counts.held + counts.blocked : 0
}

export default function App() {
  const [page, setPage] = useState<Page>("evidence")
  const [windowSize, setWindowSize] = useState<WindowSize>("1h")
  const picked = useRef(false)
  const [filters, setFilters] = useState<AuditFilters>(allEvents)
  const summary = usePoll<Summary>("/summary?window=" + windowSize)
  const approvals = usePoll<ApprovalData>(page === "approvals" || page === "evidence" ? "/approvals" : null)
  const tools = usePoll<{ tools: Tool[] }>(page === "tools" ? "/tools" : null)

  // Open on the smallest window that has catches, so a fresh start never looks empty.
  useEffect(() => {
    const counts = summary.data?.counts
    if (picked.current || !counts) return
    const next = windows[windows.indexOf(windowSize) + 1]
    if (catches(counts) === 0 && next) setWindowSize(next)
    else picked.current = true
  }, [summary.data, windowSize])

  const offline = Boolean(summary.error)

  function chooseWindow(value: WindowSize) {
    picked.current = true
    setWindowSize(value)
  }

  function showMetric(metric: keyof Counts) {
    if (metric === "pending_approvals") { setPage("approvals"); return }
    const verdict = ({ flagged: "flag", held: "hold", blocked: "block" } as Partial<Record<keyof Counts, Verdict>>)[metric]
    setFilters({ ...allEvents, verdict: verdict ?? "", window: windowSize })
    setPage("audit")
  }

  const refreshApprovals = () => { approvals.refresh(); summary.refresh() }
  function openAudit() {
    setFilters({ ...allEvents, window: windowSize })
    setPage("audit")
  }

  return <>
    <Menu page={page} onNavigate={setPage} pending={summary.data?.counts.pending_approvals ?? 0} offline={offline} />
    <main key={page}>
      {page === "evidence" && <Evidence size={windowSize} setSize={chooseWindow} summary={summary} approvals={approvals}
        onChanged={refreshApprovals} onMetric={showMetric} onAudit={openAudit} />}
      {page === "approvals" && <Approvals data={approvals.data} onChanged={refreshApprovals} />}
      {page === "tools" && <Tools tools={tools.data?.tools} onChanged={tools.refresh} />}
      {page === "audit" && <Audit filters={filters} onFilters={setFilters} />}
      {page === "traffic" && <Traffic summary={summary.data} size={windowSize} onSize={chooseWindow} onMetric={showMetric} />}
      {page === "try" && <TryPage />}
    </main>
    <Toaster theme="dark" position="bottom-center" />
  </>
}
