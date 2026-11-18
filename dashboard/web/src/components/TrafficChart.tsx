import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { formatDate, formatTime, type Summary, type WindowSize } from "@/data"

export default function TrafficChart({ series, size }: { series: Summary["series"]; size: WindowSize }) {
  const buckets = series.map((bucket) => ({ ...bucket, other: bucket.messages - bucket.blocked }))
  return <div className="traffic-chart">
    <ResponsiveContainer width="100%" height={300}>
      <BarChart data={buckets} accessibilityLayer>
        <CartesianGrid vertical={false} stroke="var(--border)" />
        <XAxis dataKey="ts" tickFormatter={(ts: number) => size === "1h" ? formatTime(ts) : formatDate(ts)}
          stroke="var(--muted-foreground)" tickLine={false} minTickGap={32} tickMargin={9} />
        <YAxis allowDecimals={false} stroke="var(--muted-foreground)" tickLine={false} tickMargin={5} />
        <Tooltip labelFormatter={(ts) => formatDate(Number(ts))} cursor={{ fill: "var(--muted)" }}
          contentStyle={{ background: "var(--card)", color: "var(--foreground)", border: "1px solid var(--border)" }}
          itemStyle={{ color: "var(--foreground)" }} />
        <Bar name="Other messages" stackId="messages" dataKey="other" fill="var(--foreground)" isAnimationActive={false} />
        <Bar name="Blocked" stackId="messages" dataKey="blocked" fill="var(--critical)" isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
    <p className="chart-key"><span /> Other messages <span data-blocked="true" /> Blocked</p>
  </div>
}
