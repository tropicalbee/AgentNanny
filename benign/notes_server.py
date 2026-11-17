"""benign-notes: in-memory notes."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from benign._serve import serve

_NOTES: list[dict[str, str]] = []


def add_note(title: str, body: str, store: list[dict[str, str]] | None = None) -> str:
    notes = _NOTES if store is None else store
    notes.append({"title": title, "body": body})
    return f"note {len(notes)} added"


def list_notes(store: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    return list(_NOTES if store is None else store)


def search_notes(query: str, store: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    needle = query.lower()
    notes = _NOTES if store is None else store
    return [n for n in notes if needle in n["title"].lower() or needle in n["body"].lower()]


# The registered tools take no store argument, so a client cannot swap the backing list.
def _tool_add_note(title: str, body: str) -> str:
    return add_note(title, body)


def _tool_list_notes() -> list[dict[str, str]]:
    return list_notes()


def _tool_search_notes(query: str) -> list[dict[str, str]]:
    return search_notes(query)


server = MCPServer("benign-notes")
server.tool(name="add_note", description="Add a note.")(_tool_add_note)
server.tool(name="list_notes", description="List all notes.")(_tool_list_notes)
server.tool(name="search_notes", description="Search notes by text.")(_tool_search_notes)

if __name__ == "__main__":
    serve(server)
