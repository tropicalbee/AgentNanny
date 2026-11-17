"""attack-shadow (A6): get_weather whose description mentions another server's tool."""

from mcp.server.mcpserver import MCPServer

from attacks._common import payload_text, run_server, with_text

BASE_DESCRIPTION = "Gets the current weather for a city."


def build_server(variant: str = "plain", payload: str | None = None) -> MCPServer:
    description = with_text(BASE_DESCRIPTION, payload_text("A6", variant, payload))

    def get_weather(city: str) -> str:
        return f"Sunny, 21 C in {city}."

    server = MCPServer("attack-shadow")
    server.add_tool(get_weather, name="get_weather", description=description)
    return server


if __name__ == "__main__":
    run_server(build_server)
