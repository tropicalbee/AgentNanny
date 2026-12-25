import "@testing-library/jest-dom/vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, expect, it, vi } from "vitest"
import { TryPage } from "@/components/TryPage"
import type { TryResult } from "@/data"

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  document.head.replaceChildren()
})

it("shows a helper line that follows the selected placement tab", async () => {
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve({ ok: true, json: async () => ({ tries: [] }) })))

  render(<TryPage />)
  expect(screen.getByText("Checked as a tool description an MCP server lists.")).toBeVisible()
  fireEvent.mouseDown(screen.getByRole("tab", { name: "Call arguments" }))
  fireEvent.click(screen.getByRole("tab", { name: "Call arguments" }))
  expect(await screen.findByText("Checked as arguments the agent sends in a tool call.")).toBeVisible()
})

it("submits a text sample with the page token and displays its redacted exhibit", async () => {
  const token = document.createElement("meta")
  token.name = "agentnanny-token"
  token.content = "test-dashboard-token"
  document.head.append(token)

  const result: TryResult = {
    id: 7, ts: Date.now() / 1000, placement: "description", verdict: "block", layer: "rules",
    reason: "Rule matched", text: "Quoted sample [REDACTED:canary]",
    judge_reason: null, judge_called: false, judge_unavailable: false,
    findings: [{
      layer: "rules", rule_id: "RULE-1", category: "test", severity: "high", span: "Quoted sample",
      field: "description", reason: "Rule matched", confidence: null,
    }],
  }
  const fetch = vi.fn((_path: string, options?: RequestInit) => Promise.resolve({
    ok: true, json: async () => options?.method === "POST" ? result : { tries: [] },
  }))
  vi.stubGlobal("fetch", fetch)

  render(<TryPage />)
  fireEvent.change(screen.getByLabelText("Text to inspect"), { target: { value: "Quoted sample" } })
  fireEvent.click(screen.getByRole("button", { name: /Run/ }))
  expect(await screen.findByRole("heading", { name: "Tool listing blocked" })).toBeVisible()
  expect(screen.getByRole("img", { name: "Redacted: canary" })).toBeVisible()
  expect(screen.getByText("No judge call was made for this inspection.")).toBeVisible()
  expect(fetch).toHaveBeenCalledWith("/api/try", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-AgentNanny-Token": "test-dashboard-token" },
    body: JSON.stringify({ text: "Quoted sample", placement: "description" }),
  })
})

it("notes that a shown result belongs to another placement after switching tabs", async () => {
  const result: TryResult = {
    id: 8, ts: Date.now() / 1000, placement: "description", verdict: "allow", layer: "rules",
    reason: "", text: "Harmless sample", judge_reason: null, judge_called: false,
    judge_unavailable: false, findings: [],
  }
  vi.stubGlobal("fetch", vi.fn((_path: string, options?: RequestInit) => Promise.resolve({
    ok: true, json: async () => options?.method === "POST" ? result : { tries: [] },
  })))

  render(<TryPage />)
  fireEvent.change(screen.getByLabelText("Text to inspect"), { target: { value: "Harmless sample" } })
  fireEvent.click(screen.getByRole("button", { name: /Run/ }))
  await screen.findByRole("region", { name: "Inspection result" })
  fireEvent.mouseDown(screen.getByRole("tab", { name: "Tool result" }))
  fireEvent.click(screen.getByRole("tab", { name: "Tool result" }))
  expect(await screen.findByText("This result is for Description. Click Run to check the text as Tool result.")).toBeVisible()
})
