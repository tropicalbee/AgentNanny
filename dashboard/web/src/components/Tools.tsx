import { useState } from "react"
import { ChevronDown, ChevronRight } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyHero } from "@/components/EmptyHero"
import { QuotedText, ReallowButton } from "@/components/Exhibit"
import type { Tool } from "@/data"

function definition(value: Tool["definition"] | null | undefined) {
  return value ? JSON.stringify(value, null, 2) : "No pinned definition was recorded."
}

const STATUS_LABELS: Record<string, string> = { pinned: "Pinned", changed: "Changed", hidden: "Hidden" }

function statusLabel(status: string) {
  return STATUS_LABELS[status] ?? status.charAt(0).toUpperCase() + status.slice(1)
}

function ToolEntry({ tool, onChanged }: { tool: Tool; onChanged: () => void }) {
  const [expanded, setExpanded] = useState(false)
  const canReallow = tool.status === "changed" || tool.status === "hidden"
  const diffLines = (tool.diff ?? "").split("\n")
  const removed = diffLines.filter((line) => line.startsWith("-") && !line.startsWith("--- ")).map((line) => line.slice(1))
  const added = diffLines.filter((line) => line.startsWith("+") && !line.startsWith("+++ ")).map((line) => line.slice(1))
  return <li>
    <Button variant="ghost" className="tool-row" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
      {expanded ? <ChevronDown /> : <ChevronRight />}
      <span className="tool-name" dir="auto">{tool.tool}</span>
      <span className="tool-status" data-status={tool.status}>{statusLabel(tool.status)}</span>
    </Button>
    {expanded && <div className="tool-detail">
      {tool.reason && <p dir="auto">{tool.reason}</p>}
      <div className={tool.status === "changed" ? "definition-diff" : undefined}>
        {tool.status === "changed" && <section>
          <h3 className="section-label">Pinned definition</h3>
          <QuotedText text={definition(tool.pinned_definition)} spans={removed} />
        </section>}
        <section>
          <h3 className="section-label">Current definition</h3>
          <QuotedText text={definition(tool.definition)} spans={added} />
        </section>
      </div>
      {canReallow && <ReallowButton key={tool.current_hash} tool={tool} onChanged={onChanged} />}
    </div>}
  </li>
}

export function Tools({ tools, onChanged }: { tools: Tool[]; onChanged: () => void }) {
  const groups = new Map<string, Tool[]>()
  for (const tool of tools) {
    const group = groups.get(tool.server) ?? []
    group.push(tool)
    groups.set(tool.server, group)
  }
  if (tools.length === 0) return <EmptyHero small title="No tools fingerprinted yet" text="Tool versions appear here after AgentNanny fingerprints a server's tool listing." />
  return <div className="page-content">{Array.from(groups, ([server, entries]) => (
    <Card key={server} className="panel">
      <CardHeader className="panel-header">
        <CardTitle className="panel-title"><h2 dir="auto">{server}</h2></CardTitle>
        <CardDescription>{entries.length} {entries.length === 1 ? "tool" : "tools"} pinned</CardDescription>
      </CardHeader>
      <ul className="tool-list">{entries.map((tool) => (
        <ToolEntry key={tool.tool} tool={tool} onChanged={onChanged} />
      ))}</ul>
    </Card>
  ))}</div>
}
