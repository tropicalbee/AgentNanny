import type { ReactNode } from "react"

// Copied from guide/troubleshooting.md and guide/architecture.md. Change both when one changes.
type Entry = readonly [question: string, answer: ReactNode]

export const fixes: readonly (readonly [group: string, entries: readonly Entry[]])[] = [
  ["Installing", [
    ["PowerShell says “running scripts is disabled on this system”", <>Skip activation and run the program directly: <code>.venv\Scripts\agentnanny serve</code></>],
    ["The agentnanny command isn’t found", <>The virtual environment isn’t active. Activate it, or use the full path <code>.venv\Scripts\agentnanny</code>.</>],
    ["pip complains about the Python version", <>AgentNanny needs Python 3.11 or newer. Check yours with <code>python --version</code>.</>],
  ]],
  ["Starting", [
    ["“invalid or unreadable runtime configuration”", <><code>agentnanny.yaml</code> is missing, or has a typo, an unknown setting or a bad value. Start again from <code>agentnanny.example.yaml</code> and add your changes one at a time. Server names may use only lowercase letters, digits, <code>-</code> and <code>_</code>.</>],
    ["“invalid or unreadable policy or judge configuration”", <>The same, for <code>policy.yaml</code> or the <code>judge</code> block. Check that the file named in <code>policy_path</code> exists.</>],
    ["“environment variable ... is not set”", <>The judge is on, but the variable named in <code>api_key_env</code> is empty. Set it in the same terminal, or turn the judge off.</>],
    ["“error while attempting to bind on address”", <>Something else uses port 8765, often an AgentNanny that is still running. Stop it, or change <code>listen.port</code>.</>],
    ["A change to a settings file has no effect", <>Restart AgentNanny. It reads <code>agentnanny.yaml</code> and <code>policy.yaml</code> only when it starts.</>],
  ]],
  ["Connecting", [
    ["404 “Unknown server”", <>The name in the address must match a name under <code>servers</code> in <code>agentnanny.yaml</code>: <code>/s/&lt;name&gt;/mcp</code>.</>],
    ["502 “Upstream unavailable”", <>AgentNanny runs, but can’t reach the real server. Check that the server is up and that its <code>url</code> is right, including <code>/mcp</code>.</>],
    ["403 “Origin not allowed”", <>The client is a web page from another address. Add it to <code>allowed_origins</code> if you trust it.</>],
  ]],
  ["While using it", [
    ["A tool is missing in my client", <>AgentNanny hid it, because its definition looked dangerous or changed after you used it. Open Evidence on the dashboard to see what matched. If you are sure the tool is safe, open it under Tools, choose “Allow new version” and reconnect the client.</>],
    ["A call hangs for a minute, then fails", <>It is waiting for your approval. The first call to a new tool is held, and no answer within 60 seconds means no. Run <code>agentnanny pending</code>, then <code>agentnanny approve &lt;id&gt;</code>. To get more time, raise <code>approval_timeout_s</code>.</>],
    ["Nothing is ever held or blocked", <>Look for <code>mode: monitor</code> or <code>mode: off</code> in <code>policy.yaml</code>, at the top and under the server. Also check that the client uses the AgentNanny address and not the server’s own.</>],
    ["A harmless tool is stopped", <>Run <code>agentnanny try --as description "the tool description"</code> to see which rule matched. If you trust the server, raise its <code>trust</code> in <code>policy.yaml</code>. Critical findings are always blocked.</>],
  ]],
  ["Dashboard and AI judge", [
    ["“Dashboard build is missing”", <>Build it once: run <code>npm ci</code> and <code>npm run build</code> in <code>dashboard/web</code>.</>],
    ["The dashboard is empty", <>It shows traffic only after a client has used AgentNanny. Start it from the folder that holds <code>agentnanny.yaml</code>.</>],
    ["Try it says it needs two files", <>Copy <code>agentnanny.example.yaml</code> to <code>agentnanny.yaml</code> and <code>policy.example.yaml</code> to <code>policy.yaml</code>, in the folder you start the dashboard from.</>],
    ["Alerts say “judge unavailable”", <>The provider can’t be reached, the key is wrong, or you hit a rate limit. The rules keep working. On a free plan, set <code>requests_per_minute</code> and <code>tokens_per_minute</code> to your plan’s limits.</>],
    ["Alerts say “invalid judge output”", <>The model didn’t answer in the required format. Try another model. If the provider rejects JSON mode, set <code>json_mode: false</code>.</>],
  ]],
]

export const questions: readonly Entry[] = [
  ["Which clients does it work with?", <>Any client that supports MCP over Streamable HTTP can use the AgentNanny address. It has been tested with Claude Code.</>],
  ["Can I use it with stdio servers?", <>Not directly. AgentNanny supports MCP over Streamable HTTP.</>],
  ["Does anything leave my machine?", <>Not with the judge off, or with a local model. A cloud judge sends the content it reviews to the provider you choose.</>],
  ["Will it slow my agent down?", <>The rules take 17 ms for a typical message. A new item that goes to the AI judge takes as long as your model needs, and repeated content comes from a cache.</>],
  ["Can a malicious tool fool the AI judge?", <>It may fool the judge, but that can’t unblock anything. The judge can only make an answer stricter.</>],
  ["What happens if a check fails?", <>Calls and results are held for you, and tool lists are shown with an alert.</>],
  ["Does it watch my agent’s own shell and files?", <>No. It sees everything that goes through MCP. An agent’s built-in tools don’t.</>],
  ["Can I try it without blocking anything?", <>Yes. Set <code>mode: monitor</code> in <code>policy.yaml</code>. AgentNanny then only writes down what it would do.</>],
  ["Can someone else open my dashboard?", <>No. It runs on your computer and only your computer can reach it. This website has no connection to it.</>],
  ["Where is my data kept?", <>In one SQLite file on your machine, <code>.agentnanny/agentnanny.db</code>. Secrets are removed before anything is written.</>],
  ["Is it free?", <>Yes. It is open source under the Apache 2.0 license.</>],
]
