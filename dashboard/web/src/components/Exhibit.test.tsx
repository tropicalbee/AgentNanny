import "@testing-library/jest-dom/vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { Exhibit } from "@/components/Exhibit"
import type { EventDetail, Tool, Verdict } from "@/data"

const definition = { name: "read_note", description: "Sample matched phrase. [REDACTED:canary] <strong>Quoted</strong>" }
const payload = { result: { tools: [definition] } }
const event: EventDetail = {
  id: 42, ts: 1794960000, server: "notes", tool: null, method: "tools/list", direction: "s2c",
  verdict: "block", layer: "rules", action: "hidden", latency_ms: 1, reason: "Rule matched",
  mode: "enforce", payload: JSON.stringify(payload), payload_json: payload, truncated: 0,
  judge_reason: null, judge_unavailable: 1, approvals: [],
  findings: [{
    layer: "rules", rule_id: "RULE-1", category: "test", severity: "high", span: "matched phrase",
    field: "description", reason: "Rule matched.", confidence: null,
  }],
}

const tool: Tool = {
  server: "notes", tool: "read_note", status: "hidden", definition, current_hash: "current-version",
  pinned_hash: null, reason: "Hidden", diff: null,
}

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe("Exhibit", () => {
  it("renders redaction bars and matched spans and keeps tool content inert", () => {
    const { container } = render(<Exhibit event={event} />)
    expect(container.querySelector('[aria-label="Redacted: canary"]')).toHaveClass("redaction")
    expect(screen.queryByText("[REDACTED:canary]", { exact: false })).not.toBeInTheDocument()
    expect(container.querySelector("mark")).toHaveTextContent("matched phrase")
    expect(container.querySelector("pre strong")).toBeNull()
    expect(container.querySelector("pre")).toHaveTextContent("<strong>Quoted</strong>")
    expect(screen.getByText(/judge was unavailable/)).toBeVisible()
  })

  it.each<Verdict>(["block", "flag", "hold"])("applies blocked treatment only to a blocked verdict (%s)", (verdict) => {
    const { container } = render(<Exhibit event={{ ...event, verdict }} />)
    expect(container.querySelector("article")).toHaveAttribute("data-critical", String(verdict === "block"))
    expect(container.querySelector("pre")).toHaveAttribute("data-critical", String(verdict === "block"))
    expect(container.querySelector('.verdict-label[data-verdict="block"]') !== null).toBe(verdict === "block")
    expect(screen.getByText("Made the decision").closest("li")).toHaveTextContent("Rules")
  })

  it("only offers to re-allow the version shown in the exhibit", async () => {
    const fetch = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ ok: true }) })
    vi.stubGlobal("fetch", fetch)
    const onChanged = vi.fn()
    const { rerender } = render(<Exhibit event={event} tools={[tool]} onClose={vi.fn()} onChanged={onChanged} />)
    fireEvent.click(screen.getByRole("button", { name: "Allow read_note" }))
    expect(await screen.findByText("Tool version re-allowed.")).toBeVisible()
    expect(fetch).toHaveBeenCalledWith("/api/tools/reallow", expect.objectContaining({
      body: JSON.stringify({ server: "notes", tool: "read_note", hash: "current-version" }),
    }))
    expect(onChanged).toHaveBeenCalledOnce()

    rerender(<Exhibit event={event} tools={[{ ...tool, definition: { ...definition, description: "New version" } }]}
      onClose={vi.fn()} onChanged={onChanged} />)
    expect(screen.queryByRole("button", { name: "Allow read_note" })).not.toBeInTheDocument()
  })
})
