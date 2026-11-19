import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts"
import {
  ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig,
} from "@/components/ui/chart"
import { formatDate, formatTime, type Summary, type WindowSize } from "@/data"

const config = {
  allowed: { label: "Allowed", color: "var(--chart-allowed)" },
  flagged: { label: "Flagged", color: "var(--chart-flagged)" },
  held: { label: "Held", color: "var(--chart-held)" },
  blocked: { label: "Blocked", color: "var(--chart-blocked)" },
} satisfies ChartConfig

const layers = [
  { key: "allowed", opacity: 0.35 },
  { key: "flagged", opacity: 0.35 },
  { key: "held", opacity: 0.35 },
  { key: "blocked", opacity: 0.55 },
] as const

export default function TrafficChart({ series, size }: { series: Summary["series"]; size: WindowSize }) {
  const buckets = series.map((bucket) => ({
    ts: bucket.ts,
    allowed: Math.max(0, bucket.messages - bucket.flagged - bucket.held - bucket.blocked),
    flagged: bucket.flagged,
    held: bucket.held,
    blocked: bucket.blocked,
  }))
  return <ChartContainer config={config} aria-label="Messages over time by verdict"
    className="traffic-chart aspect-auto h-[300px] w-full">
    <AreaChart data={buckets} accessibilityLayer>
      <CartesianGrid vertical={false} />
      <XAxis dataKey="ts" tickFormatter={(ts: number) => size === "1h" ? formatTime(ts) : formatDate(ts)}
        tickLine={false} axisLine={false} tickMargin={8} minTickGap={32} />
      <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} />
      <ChartTooltip content={<ChartTooltipContent indicator="line"
        labelFormatter={(_label, payload) => formatDate(Number(payload?.[0]?.payload?.ts ?? _label))} />} />
      {layers.map(({ key, opacity }) => <Area key={key} dataKey={key} type="monotone" stackId="traffic"
        fill={`var(--color-${key})`} fillOpacity={opacity} stroke={`var(--color-${key})`} strokeWidth={1.5}
        isAnimationActive={false} />)}
      <ChartLegend content={<ChartLegendContent />} />
    </AreaChart>
  </ChartContainer>
}
