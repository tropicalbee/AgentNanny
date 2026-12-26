# Troubleshooting

Find the message or symptom you see, then try the fix next to it. If a change to `agentnanny.yaml` or `policy.yaml` has no effect, restart AgentNanny. Both files are read only at startup.

## Installing

| What you see | What to do |
| --- | --- |
| `running scripts is disabled on this system` when you activate the environment in PowerShell | Skip activation and run the program directly: `.venv\Scripts\agentnanny serve` |
| `agentnanny` is not recognized, or command not found | The virtual environment isn't active. Activate it, or use the full path as above |
| `pip` complains about the Python version | AgentNanny needs Python 3.11 or newer. Check with `python --version` |

## Starting AgentNanny

| Message | Cause and fix |
| --- | --- |
| `invalid or unreadable runtime configuration` | `agentnanny.yaml` is missing, or has a typo, an unknown setting or a bad value. Start again from `agentnanny.example.yaml` and add your changes one at a time. Server names may use only lowercase letters, digits, `-` and `_`. You also get this when a header uses `env:NAME` and that variable isn't set |
| `invalid or unreadable policy or judge configuration` | The same for `policy.yaml`, or for the `judge` block. Check that the file named in `policy_path` exists |
| `environment variable ... is not set` | The judge is on, but the variable named in `api_key_env` is empty. Set it in the same terminal, or turn the judge off |
| `error while attempting to bind on address` | Something else uses port 8765, often an AgentNanny that is still running. Stop it, or change `listen.port` |

AgentNanny doesn't say which line is wrong, because the file can hold secrets.

## Connecting a client

| Answer | Cause and fix |
| --- | --- |
| 404 `Unknown server` | The name in the URL must match a name under `servers` in `agentnanny.yaml`: `/s/<name>/mcp` |
| 502 `Upstream unavailable` | AgentNanny is running but can't reach the real MCP server. Check that the server is up and that its `url` is right, including `/mcp` |
| 403 `Origin not allowed` | The client is a web page from another address. Add it to `allowed_origins` if you trust it |

AgentNanny supports MCP over Streamable HTTP. A server that only speaks stdio can't be connected directly.

## A tool is missing in the client

AgentNanny hid it, because its definition looked dangerous or changed after you used it.

1. Open the Evidence page on the dashboard to see what matched.
2. If the tool changed, open Tools and compare the two versions. The new words are marked.
3. If you are sure it is safe, choose "Allow new version" there and reconnect the client.

## A call hangs for a minute, then fails

The call is waiting for your approval. By default the first call to a new tool is held, and no answer within 60 seconds means no.

```bash
agentnanny pending
agentnanny approve <id>
```

You can also decide on the Approvals page. To get more time, raise `approval_timeout_s`. To skip approval for new tools on a server you trust, set `new_tools: allow` for it.

## Nothing is ever held or blocked

- Look for `mode: monitor` or `mode: off` in `policy.yaml`, both at the top and under the server. Monitor only writes to the log.
- Check that the client uses the AgentNanny address and not the server's own address.
- An agent's built-in tools don't go through MCP, so AgentNanny never sees them.

## A harmless tool or call is stopped

See what the rules think of the text:

```bash
agentnanny try --as description "the tool description"
agentnanny try --as arguments "the arguments"
agentnanny try --as result "the result"
```

It needs `agentnanny.yaml` and `policy.yaml` in the current folder. Without them it says `invalid or unreadable tryout configuration`. The answer lists the rules that matched. If you trust the server, raise its `trust` in `policy.yaml`. With `medium`, medium findings become alerts. With `high`, high findings do too. Critical findings are always blocked.

If a normal tool is stopped at medium trust, please open an issue with the rule id.

## Dashboard

| What you see | What to do |
| --- | --- |
| `Dashboard build is missing` | Build it once: `npm ci` and `npm run build` in `dashboard/web` |
| The page is empty | It shows traffic only after a client has used AgentNanny. Start the dashboard from the folder that holds `agentnanny.yaml`, or name the database: `python -m dashboard --db path/to/agentnanny.db` |
| Try it says it needs `agentnanny.yaml` and `policy.yaml` | Copy `agentnanny.example.yaml` and `policy.example.yaml` to those names, in the folder you start the dashboard from |
| Port 8601 is taken | `python -m dashboard --port 8602` |

## LLM judge

| What you see | What to do |
| --- | --- |
| Alerts that say `judge unavailable` | The provider can't be reached, the key is wrong, or you hit a rate limit. The rules keep working, and the content gets an alert |
| Many of these alerts on a free plan | Set `requests_per_minute` and `tokens_per_minute` in the `judge` block to your plan's limits, and leave `results` at `uncertain` |
| Alerts that say `invalid judge output` | The model didn't answer in the required JSON format. Try another model. If the provider rejects JSON mode, set `json_mode: false` |
| The model was retired | Providers remove models often. Pick a current one from the provider's list |

## Still stuck

[Open an issue](https://github.com/tropicalbee/AgentNanny/issues) with the output of `agentnanny --version`, your operating system, what you ran and what you saw. Remove keys, tokens and private addresses first.
