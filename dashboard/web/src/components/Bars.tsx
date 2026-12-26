import { formatDate, formatTime, type Counts, type Summary, type WindowSize } from "@/data"

const timeOf = (ts: number, size: WindowSize) => size === "7d" ? formatDate(ts) : formatTime(ts)

export function busiest(series: Summary["series"], measure: keyof Counts, size: WindowSize) {
  const values = series.map((step) => step[measure])
  const most = Math.max(0, ...values)
  if (!most || series.length < 2) return ""
  const from = series[values.lastIndexOf(most)].ts
  return `Busiest from ${timeOf(from, size)} to ${timeOf(from + series[1].ts - series[0].ts, size)}`
}

// One measure over time. For all messages, the blocked share of each bar is red.
export function Bars({ series, measure, size }: { series: Summary["series"]; measure: keyof Counts; size: WindowSize }) {
  const values = series.map((step) => step[measure])
  const most = Math.max(0, ...values)
  const peak = values.lastIndexOf(most)
  const marks = [0, 0.25, 0.5, 0.75].map((at) => series[Math.floor(series.length * at)].ts)
  return <>
    <div className="graph" data-critical={measure === "blocked"} role="img"
      aria-label={series.map((step) => `${timeOf(step.ts, size)}: ${step[measure]}`).join("; ")}>
      {values.map((value, n) => <span key={n} title={`${timeOf(series[n].ts, size)}, ${value}`}>
        {value > 0 && <i style={{ height: value / Math.max(most, 3) * 100 + "%" }}>
          {n === peak && <b className="tabular">{value}</b>}
          {measure === "messages" && series[n].blocked > 0 && <u style={{ height: series[n].blocked / value * 100 + "%" }} />}
        </i>}
      </span>)}
    </div>
    <p className="axis tabular" aria-hidden="true">{marks.map((ts) => <span key={ts}>
      {size === "7d" ? new Date(ts * 1000).toLocaleDateString(undefined, { weekday: "short" }) : formatTime(ts)}</span>)}<span>Now</span></p>
  </>
}
