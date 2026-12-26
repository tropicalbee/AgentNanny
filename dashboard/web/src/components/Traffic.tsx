import { useState } from "react"
import { useKept } from "@/api"
import { Bars, busiest } from "@/components/Bars"
import { Frame, Seg } from "@/components/Controls"
import { windowLabels, type Counts, type Summary, type WindowSize } from "@/data"

const measures: Record<keyof Counts, string> = {
  messages: "Checked", blocked: "Blocked", held: "Held", flagged: "Flagged", judge_calls: "AI judge calls", pending_approvals: "Waiting for approval",
}

export function Traffic({ summary, size, onSize, onMetric }: {
  summary?: Summary; size: WindowSize; onSize: (size: WindowSize) => void; onMetric: (key: keyof Counts) => void
}) {
  const [measure, setMeasure] = useState<keyof Counts>("messages")
  const shown = useKept(summary)
  return <Frame title="Traffic" note="How much your agent asked for, and how much was stopped."
    actions={<Seg options={windowLabels} value={size} onChange={onSize} label="Time window" />}>
    <div className="work">
      <section className="slab detail" aria-label={measures[measure]}>
        <header className="detail-head">
          <p><span className="total tabular">{shown?.counts[measure].toLocaleString() ?? "–"}</span><br />
            <span className="soft">{measures[measure]}. {shown && (busiest(shown.series, measure, size) || "Nothing in this time")}
              {measure === "messages" && <><br /><b className="blue">Blue</b> is checked, <b className="red">red</b> is blocked</>}</span></p>
          {measure !== "judge_calls" && <button type="button" className="quiet" onClick={() => onMetric(measure)}>
            {measure === "pending_approvals" ? "Open approvals" : "Open in audit log"}</button>}
        </header>
        {shown && <Bars series={shown.series} measure={measure} size={size} />}
      </section>
      <section className="slab measures" role="group" aria-label="Choose what the graph shows">
        {(Object.keys(measures) as (keyof Counts)[]).map((key) => <button key={key} type="button" className="catch measure"
          aria-pressed={key === measure} onClick={() => setMeasure(key)}>
          <span>{measures[key]}</span><strong className="tabular">{shown?.counts[key].toLocaleString() ?? "–"}</strong>
        </button>)}
      </section>
    </div>
  </Frame>
}
