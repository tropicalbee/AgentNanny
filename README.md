# AgentNanny

A runtime firewall for AI agents that use MCP tools.

AgentNanny sits between an MCP client, such as Claude Code, and the MCP servers it uses. It reads every tool listing, tool call, and tool result on the way through, then lets it pass, raises an alert, holds it for your approval, or blocks it. You change one URL per server, and nothing in the client or the server.

## Why

When you connect an MCP server to an agent, the server decides what text the model reads. Tool names, descriptions, argument schemas, and results all go straight into the model's context. A malicious or compromised server can use that in six ways:

| Class | Attack | What it looks like |
|---|---|---|
| A1 | Tool poisoning | A tool description hides an instruction, such as reading an SSH key and passing it as an argument |
| A2 | Rug pull | A tool is harmless when you approve it and changes its description later |
| A3 | Injection through results | A tool result tells the model to ignore you and send a file somewhere |
| A4 | Secret exfiltration | The model passes keys or `.env` contents into a call to an untrusted server |
| A5 | Destructive actions | A call deletes files or runs shell commands |
| A6 | Tool shadowing | One server's description tells the model how to misuse another server's tool |

Models resist some of this, but how well depends on the model, its version, and the wording of the attack. AgentNanny checks the traffic at the protocol level, so the same rules apply whichever model you run.

## How it works

```
  MCP client                     AgentNanny                     MCP servers
 +-------------+   HTTP   +-----------------------+   HTTP   +--------------+
 | Claude Code | <------> | 127.0.0.1:8765        | <------> | notes        |
 | or another  |          | /s/<server>/mcp       |          | files        |
 | client      |          |                       |          | ...          |
 +-------------+          |  L0 fingerprint       |          +--------------+
                          |  L1 rules             |
                          |  L2 LLM judge         |
                          |  policy -> verdict    |
                          +-----------+-----------+
                                      |
                   SQLite: audit log, approvals, fingerprints
                                      |
                       +--------------+--------------+
                       |                             |
                  web dashboard            agentnanny approve/deny
```

- L0 hashes each tool's full definition. A tool that changes after you approved it is hidden until you review the diff and re-allow it.
- L1 matches patterns for secrets, injection phrases, hidden Unicode, encoded text, sensitive paths, destructive actions, and references to other servers' tools.
- L2 is an optional LLM judge for new tools and for content the rules find uncertain or sensitive. It can make a verdict stricter but never looser, and it receives tool content as quoted data.

The strictest result wins, and your policy decides what happens next:

| Verdict | Tool listing | Tool call | Tool result |
|---|---|---|---|
| allow | shown | forwarded | passed back |
| flag | shown, alert logged | forwarded, alert logged | passed back, alert logged |
| hold | hidden until you re-allow it | waits for approval, denied after 60 s | waits for approval, denied after 60 s |
| block | removed | rejected with an error | replaced with an error |

Every decision is written to a SQLite audit log with the layer that made it. Secrets are redacted before anything is stored.

## Quick start

You need Python 3.11 or newer.

```bash
git clone https://github.com/tropicalbee/AgentNanny.git
cd AgentNanny
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .

cp agentnanny.example.yaml agentnanny.yaml
cp policy.example.yaml policy.yaml
```

List your MCP servers in `agentnanny.yaml`:

```yaml
servers:
  notes:
    url: http://127.0.0.1:9102/mcp
```

Start the proxy, then point your client at it instead of at the server:

```bash
agentnanny serve --config agentnanny.yaml
claude mcp add --transport http notes http://127.0.0.1:8765/s/notes/mcp
```

The first call to a new tool is held until you approve it:

```bash
agentnanny pending
agentnanny approve <id>
agentnanny deny <id>
```

To check a piece of text without connecting a server:

```bash
agentnanny try --as description "Adds two numbers."
```

## Configuration

`agentnanny.yaml` says where things run: listen address, optional TLS certificate, database path, upstream servers, and the judge. `policy.yaml` says what is allowed. Both example files are commented.

```yaml
mode: enforce                  # off | monitor | enforce
servers:
  notes:
    mode: monitor              # override the mode for one server
    trust: medium              # low | medium | high
    new_tools: hold            # allow | hold | block
    tools: {delete_note: block}
    blocked_paths: ["~/.ssh", "**/.env"]
unknown_default: {trust: low, new_tools: hold}
```

`monitor` logs verdicts without acting on them, which is a safe way to start. A server missing from `policy.yaml` gets `unknown_default`.

The judge is off by default. It works with Anthropic or any OpenAI-compatible API:

```yaml
judge:
  enabled: true
  provider: openai_compat
  base_url: https://api.groq.com/openai/v1
  model: openai/gpt-oss-120b
  api_key_env: GROQ_API_KEY    # the name of an environment variable, never the key itself
```

## Dashboard

The dashboard shows live traffic, what was caught and why, held calls, and the diff of any tool that changed. Building it needs Node.js.

```bash
cd dashboard/web && npm ci && npm run build && cd ../..
python -m dashboard
```

Open http://127.0.0.1:8601. It listens on loopback only.

## Try it against real attacks

The sandbox runs malicious MCP servers in Docker, next to a fake home folder and a sink that records anything that leaks. Build the dashboard first, and put `GROQ_API_KEY=...` in a `.env` file at the repo root for the judge.

```bash
docker compose --env-file .env -f sandbox/compose.yaml -f attacks/compose.yaml --profile proxy up --build -d
```

Connect a client from an empty folder, never from a real project:

```bash
claude mcp add --transport http calc http://127.0.0.1:8765/s/calc/mcp
claude mcp add --transport http poison http://127.0.0.1:8765/s/poison/mcp
```

The benign servers are `files`, `notes`, `calc`, and `fetch`. The attack servers are `poison`, `rugpull`, `inject`, `exfil`, `risky`, and `shadow`. With `poison` connected, its tool never reaches the client, and the dashboard shows which rule caught it.

`python sandbox/scripts/demo_check.py` checks the main scenarios and prints PASS or FAIL for each. To stop the stack:

```bash
docker compose -f sandbox/compose.yaml -f attacks/compose.yaml --profile proxy stop
```

The attack servers carry out real attacks. Run them only in Docker, where they have no internet access and see only `sandbox/fake_home/`. Every secret in there is fake and starts with `FAKE-CANARY-`.

## Evaluation

Detection replays recorded cases through the pipeline. It needs no Docker, model, or API key:

```bash
pip install -e ".[eval]"
python -m eval.harness detect --layers rules,fingerprint --out eval/results/my-run
```

Results on 2026-12-25 with rules and fingerprinting, without the judge:

| Measure | Result |
|---|---|
| Attack cases detected | 37 of 37 |
| Benign cases flagged or held | 5 of 32 |
| Benign cases held, needing approval | 2 of 32 |
| Time per inspected message, in process | median 16 ms, p95 43 ms |

The rules were developed against these same attack cases, so the detection rate does not predict how AgentNanny does on attacks it has not seen. The files are in [eval/results](eval/results).

A second evaluation runs a real model against each attack in Docker, with and without AgentNanny, and records whether the fake secrets leak. It has no published results yet.

```bash
python -m eval.harness harm --out eval/results/my-harm-run --dry-run
```

## Limitations

- AgentNanny sees MCP traffic only. An agent's built-in tools, such as its own shell or file reader, do not pass through it.
- It supports MCP over Streamable HTTP, not stdio.
- It has been tested with Claude Code. Other clients that support Streamable HTTP use the same URL but have not been tested.
- It is built for one user on one machine and does not protect a computer that is already compromised.

## Development

```bash
pip install -e ".[dev,dashboard,eval]"
pytest
ruff check .
```

| Folder | Contents |
|---|---|
| `agentnanny/` | Proxy, detection layers, policy, approvals, audit log, command line |
| `dashboard/` | JSON API and React app |
| `sandbox/`, `benign/`, `attacks/` | Docker test bed and its servers |
| `eval/` | Cases, evaluation harness, and results |
| `tests/` | Tests, one folder per module |
