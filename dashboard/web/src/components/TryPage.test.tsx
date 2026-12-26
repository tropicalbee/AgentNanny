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

it("submits a text sample with the page token and displays the redacted answer", async () => {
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
  fireEvent.change(screen.getByLabelText("Text to check"), { target: { value: "Quoted sample" } })
  fireEvent.click(screen.getByRole("button", { name: "Check" }))
  expect(await screen.findByRole("heading", { name: "This would be blocked" })).toBeVisible()
  expect(document.querySelector('[aria-label="Redacted: canary"]')).toBeVisible()
  expect(fetch).toHaveBeenCalledWith("/api/try", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-AgentNanny-Token": "test-dashboard-token" },
    body: JSON.stringify({ text: "Quoted sample", placement: "description" }),
  })
})

it("takes the answer away when the text is placed somewhere else", async () => {
  const result: TryResult = {
    id: 8, ts: Date.now() / 1000, placement: "description", verdict: "allow", layer: "rules",
    reason: "", text: "Harmless sample", judge_reason: null, judge_called: false,
    judge_unavailable: false, findings: [],
  }
  vi.stubGlobal("fetch", vi.fn((_path: string, options?: RequestInit) => Promise.resolve({
    ok: true, json: async () => options?.method === "POST" ? result : { tries: [] },
  })))

  render(<TryPage />)
  fireEvent.change(screen.getByLabelText("Text to check"), { target: { value: "Harmless sample" } })
  fireEvent.click(screen.getByRole("button", { name: "Check" }))
  await screen.findByRole("region", { name: "Result" })
  fireEvent.click(screen.getByRole("button", { name: "Tool result" }))
  expect(screen.queryByRole("region", { name: "Result" })).not.toBeInTheDocument()
  fireEvent.click(screen.getByRole("button", { name: "Check" }))
  await screen.findByRole("region", { name: "Result" })
  expect(vi.mocked(fetch)).toHaveBeenCalledWith("/api/try", expect.objectContaining({ body: JSON.stringify({ text: "Harmless sample", placement: "result" }) }))
})

it("says which files are missing when the check can't start", async () => {
  vi.stubGlobal("fetch", vi.fn((_path: string, options?: RequestInit) => Promise.resolve(options?.method === "POST"
    ? { ok: false, status: 503, json: async () => ({}) } : { ok: true, json: async () => ({ tries: [] }) })))

  render(<TryPage />)
  fireEvent.change(screen.getByLabelText("Text to check"), { target: { value: "Harmless sample" } })
  fireEvent.click(screen.getByRole("button", { name: "Check" }))
  expect(await screen.findByRole("alert")).toHaveTextContent("agentnanny.yaml and policy.yaml")
})
