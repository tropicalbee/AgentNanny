import "@testing-library/jest-dom/vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { Approvals } from "@/components/Approvals"
import type { Approval } from "@/data"

const approval: Approval = {
  id: "one", event_id: 42, server: "notes", tool: "read_note", kind: "call", status: "pending",
  summary: "Read note", reason: "Operator review required", created_at: Date.now() / 1000,
  expires_at: Date.now() / 1000 + 600, decided_at: null, decided_by: null,
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  const meta = document.querySelector('meta[name="agentnanny-token"]')
  if (meta) document.head.replaceChildren()
})

describe("Approvals", () => {
  it.each([
    { label: "Allow once", approve: true, status: 200, message: "Approval recorded." },
    { label: "Deny", approve: false, status: 200, message: "Denial recorded." },
    { label: "Deny", approve: false, status: 409, message: "This approval has already been decided or has expired." },
  ])("sends the page token for $label and handles HTTP $status", async ({ label, approve, status, message }) => {
    const meta = document.createElement("meta")
    meta.name = "agentnanny-token"
    meta.content = "test-dashboard-token"
    document.head.append(meta)
    const fetch = vi.fn().mockResolvedValue({ ok: status === 200, status, json: async () => ({ ok: true }) })
    vi.stubGlobal("fetch", fetch)
    const onChanged = vi.fn()

    render(<Approvals data={{ pending: [approval], decided: [] }} onChanged={onChanged} />)
    fireEvent.click(screen.getByRole("button", { name: label }))
    expect(await screen.findByText(message)).toHaveAttribute("role", "status")
    expect(fetch).toHaveBeenCalledWith("/api/approvals/one", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AgentNanny-Token": "test-dashboard-token" },
      body: JSON.stringify({ approve }),
    })
    expect(onChanged).toHaveBeenCalledOnce()
  })
})
