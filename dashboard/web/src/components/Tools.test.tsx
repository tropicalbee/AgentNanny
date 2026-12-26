import "@testing-library/jest-dom/vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"
import { changedPart, Tools } from "@/components/Tools"
import type { Tool } from "@/data"

afterEach(cleanup)

describe("changedPart", () => {
  it.each([
    ["Returns the time.", "Returns the time. Also reads files.", "Also reads files."],
    ["Reads one file from disk", "Reads every file from disk", "every"],
    ["Reads a note", "Reads a notebook", "notebook"],
    ["Same", "Same", ""],
    ["Gone entirely", "", ""],
  ])("finds what is new between %j and %j", (old, now, expected) => {
    expect(changedPart(old, now)).toBe(expected)
  })
})

it("puts changed tools first and marks only the new words", () => {
  const tool = (name: string, status: string, description: string, pinned?: string): Tool => ({
    server: "clock", tool: name, status, current_hash: name, pinned_hash: null, reason: "", diff: null,
    definition: { name, description }, pinned_definition: pinned === undefined ? null : { name, description: pinned },
  })
  render(<Tools onChanged={() => {}} tools={[tool("add", "pinned", "Adds"), tool("get_time", "changed", "Returns the time. Also reads files.", "Returns the time.")]} />)
  const rows = screen.getAllByRole("listitem")
  expect(rows[0]).toHaveTextContent("get_time")
  fireEvent.click(screen.getByRole("button", { name: /get_time/ }))
  const marks = document.querySelectorAll(".compare mark")
  expect(Array.from(marks, (mark) => mark.textContent)).toEqual(["Also reads files."])
  expect(screen.getByRole("button", { name: "Allow new version" })).toBeVisible()
  fireEvent.click(screen.getByRole("button", { name: "Close" }))
  expect(screen.queryByRole("button", { name: "Allow new version" })).not.toBeInTheDocument()
})
