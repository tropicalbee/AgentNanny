import { useState } from "react"
import { Empty, Frame } from "@/components/Controls"
import { QuotedText, ReallowButton } from "@/components/Exhibit"
import type { Tool } from "@/data"

const statusNames: Record<string, string> = { pinned: "Approved", changed: "Changed", hidden: "Hidden" }
const order = ["changed", "hidden"]
const rank = (tool: Tool) => order.includes(tool.status) ? order.indexOf(tool.status) : order.length

// The part of `now` that is not in `old`, cut at whole words.
export function changedPart(old: string, now: string) {
  let start = 0
  while (start < old.length && start < now.length && old[start] === now[start]) start++
  if (start < now.length && !/\s/.test(now[start])) while (start > 0 && !/\s/.test(now[start - 1])) start--
  let end = 0
  while (end < old.length - start && end < now.length - start && old[old.length - 1 - end] === now[now.length - 1 - end]) end++
  while (end > 0 && !/\s/.test(now[now.length - end])) end--
  return now.slice(start, now.length - end).trim()
}

function lines(diff: string | null, sign: "-" | "+") {
  return (diff ?? "").split("\n").filter((line) => line.startsWith(sign) && !line.startsWith(sign.repeat(3) + " ")).map((line) => line.slice(1).trim())
}

function ToolCard({ tool, onChanged, onClose }: { tool: Tool; onChanged: () => void; onClose: () => void }) {
  const now = tool.definition.description
  const old = tool.pinned_definition?.description
  const changed = tool.status === "changed"
  const reworded = changed && typeof old === "string" && typeof now === "string" && old !== now
  return <section className="slab detail">
    <header className="detail-head">
      <p><b dir="auto">{tool.tool}</b><br /><span className="soft" dir="auto">{tool.server} server</span></p>
      <button type="button" className="quiet" onClick={onClose}>Close</button>
    </header>
    <h2 className="question">{changed ? "Changed after you approved it" : tool.status === "hidden" ? "Hidden from your agent" : "Approved"}</h2>
    {tool.status === "hidden" && tool.reason && <p className="soft" dir="auto">{tool.reason}</p>}
    {reworded ? <div className="compare">
      <section><h3>You approved</h3><div className="prose"><QuotedText text={old} spans={[changedPart(now, old)]} /></div></section>
      <section><h3>It says now</h3><div className="prose"><QuotedText text={now} spans={[changedPart(old, now)]} critical /></div></section>
    </div> : changed && tool.pinned_definition ? <div className="compare">
      <section><h3>You approved</h3><div className="code"><QuotedText text={JSON.stringify(tool.pinned_definition, null, 2)} spans={lines(tool.diff, "-")} /></div></section>
      <section><h3>It is now</h3><div className="code"><QuotedText text={JSON.stringify(tool.definition, null, 2)} spans={lines(tool.diff, "+")} critical /></div></section>
    </div> : typeof now === "string" && now && <div className="prose"><QuotedText text={now} /></div>}
    <details className="more">
      <summary>Full definition</summary>
      <div className="code"><QuotedText text={JSON.stringify(tool.definition, null, 2)} spans={changed ? lines(tool.diff, "+") : []} critical /></div>
    </details>
    {(changed || tool.status === "hidden") && <div className="act">
      <button type="button" className="btn btn-main" onClick={onClose}>{changed ? "Keep the old one" : "Keep hidden"}</button>
      <ReallowButton key={tool.current_hash} tool={tool} onChanged={onChanged} />
    </div>}
  </section>
}

export function Tools({ tools, onChanged }: { tools?: Tool[]; onChanged: () => void }) {
  const [chosen, setChosen] = useState("")
  const keyOf = (tool: Tool) => tool.server + "\n" + tool.tool
  const sorted = [...tools ?? []].sort((a, b) => rank(a) - rank(b) || a.server.localeCompare(b.server) || a.tool.localeCompare(b.tool))
  const open = sorted.find((tool) => keyOf(tool) === chosen)
  const changed = sorted.filter((tool) => tool.status === "changed").length
  return <Frame title="Tools" note={changed ? `${changed} changed after you approved ${changed === 1 ? "it" : "them"}.` : "Every tool your agent can see, held to the version you approved."}>
    <div className="work" data-open={Boolean(open)}>
      <section className="slab" aria-label="Tools">
        <header className="slab-head"><h2>All tools</h2><span className="tally tabular">{sorted.length}</span></header>
        <div className="catches">
          {tools?.length === 0 && <Empty title="No tools yet">They appear after a server lists its tools through AgentNanny.</Empty>}
          <ol>{sorted.map((tool) => <li key={keyOf(tool)}><button type="button" className="catch tool" aria-pressed={tool === open}
            onClick={() => setChosen(tool === open ? "" : keyOf(tool))}>
            <b dir="auto">{tool.tool}</b>
            <span className="soft" dir="auto">{typeof tool.definition.description === "string" ? tool.definition.description : ""}</span>
            <span className="soft wide" dir="auto">{tool.server} server</span>
            <em data-verdict={tool.status === "pinned" ? "allow" : "block"}>{statusNames[tool.status] ?? tool.status}</em>
          </button></li>)}</ol>
        </div>
      </section>
      {open && <ToolCard key={chosen + open.current_hash} tool={open} onChanged={onChanged} onClose={() => setChosen("")} />}
    </div>
  </Frame>
}
