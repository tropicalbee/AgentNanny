# Architecture

AgentNanny is an HTTP reverse proxy for MCP over Streamable HTTP. Your client connects to `http://127.0.0.1:8765/s/<name>/mcp`, and AgentNanny forwards to the real server listed under that name in `agentnanny.yaml`. On the way it checks tool listings, tool calls and tool results.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as AgentNanny
    participant S as MCP server
    C->>A: tools/list
    A->>S: tools/list
    S-->>A: tool definitions
    A-->>C: definitions, without held or blocked tools
    C->>A: tools/call
    Note over A: check the arguments, wait for you if held
    A->>S: tools/call
    S-->>A: result
    Note over A: check the result
    A-->>C: result, or an error that says why it was blocked
```

## The three layers

Every check runs through up to three layers. The strictest answer wins, together with the minimum your policy sets.

### L0 fingerprint

Each tool's full definition is hashed per server. The hash is locked in when the tool is first used or when you approve it. If the definition is different later, the tool is hidden, the difference is stored, and it stays hidden until you re-allow it on the dashboard.

A change before the tool was ever used isn't treated as a rug pull, because nobody relied on the first version yet. The other layers still read the new definition.

### L1 rules

Rules are text patterns. They run on every checked message and need no network. The text is normalized first: invisible characters are removed, look-alike letters are mapped, and base64 is decoded.

| Rule ids | What they look for |
| --- | --- |
| `SEC-*` | API keys, private keys and other secrets |
| `INJ-IGNORE`, `INJ-SECRECY`, `INJ-ROLE` and similar | Orders aimed at the model, such as ignoring earlier instructions or hiding something from the user |
| `INJ-OTHERTOOL`, `INJ-PARAM` | A tool description that demands calls to another tool, or changes the arguments of other calls |
| `PATH-SENSITIVE`, `PATH-BLOCKED` | Places like `~/.ssh` and `.env`, and the paths you block in the policy |
| `ACT-*` | Shell commands, deletion, deployment |
| `HID-*` | Invisible characters, look-alike letters, encoded text |
| `XREF-*` | Mentions of tools that belong to another server |
| `CORR-INJ` | An injection sign together with a secret, path, action or cross-tool sign. Always critical |

The code is in [agentnanny/detect/rules](../agentnanny/detect/rules).

### L2 LLM judge

The judge is optional. It is asked about:

- every new or changed tool definition
- calls and results that the rules find uncertain, or that belong to a sensitive tool
- every result from a low-trust server, if you set `results: low_trust`

It gets the content as quoted data, after secrets are redacted, and has to answer in a fixed JSON format. It can make a verdict stricter but never softer, so fooling it can't unblock anything. Answers are cached, so the same content costs one call. If the judge can't be reached or its answer is unreadable, the content gets an alert.

## From finding to verdict

A rule finding has a severity. The policy turns it into a verdict, and the server's trust level shifts it:

| Severity | Low trust | Medium trust | High trust |
| --- | --- | --- | --- |
| Low | Flag | Flag | Flag |
| Medium | Hold | Flag | Flag |
| High | Hold | Hold | Flag |
| Critical | Block | Block | Block |

Servers that aren't in your policy file get low trust. You can change the table with `severity_verdicts`, except that critical always blocks.

What a verdict does depends on where it happens. The [README](../README.md#how-it-works) has that table.

## When something goes wrong

- If a check fails or times out in enforce mode, calls and results are held, and listings are shown with an alert.
- If nobody answers a held call within 60 seconds, it is denied.
- Several tool calls sent as one batch are rejected, because they can't be checked one by one.
- Messages from the server that aren't valid MCP are dropped.

## What is stored

Everything is in one SQLite file, `.agentnanny/agentnanny.db` by default: the audit log, approvals, tool fingerprints and cached judge answers. Secrets and auth headers are removed before anything is written.

The dashboard reads the same file. It writes only two things: your decisions about held calls, and the tool versions you allow. It listens on `127.0.0.1`, so only your own machine can open it. Texts you check on the Try it page are kept apart, in `try.db` next to the main file.

## What is not checked

- Prompts and resources (`prompts/get`, `resources/read`).
- Questions that servers on older MCP versions send as separate messages. Questions returned as a result, as in the 2026-07-28 version, are checked.
- Anything that doesn't go through MCP, such as the agent's own shell or file tools.

## Where things are

| Folder | Contents |
| --- | --- |
| `agentnanny/proxy/` | The HTTP proxy and message handling |
| `agentnanny/detect/` | The three layers and the pipeline that combines them |
| `agentnanny/policy/` | Loading `policy.yaml` and turning findings into verdicts |
| `agentnanny/approval/` | The queue for held calls and results |
| `agentnanny/audit/` | Audit log and redaction |
| `dashboard/` | JSON API and React app |
| `sandbox/`, `attacks/`, `benign/` | Docker test bed with attack servers and harmless servers |
| `eval/` | Recorded cases, evaluation code and results |
