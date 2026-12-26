import { useEffect, useState, type ReactNode } from "react"
import { Check, ChevronDown, Copy } from "lucide-react"
import { Logo } from "@/components/brand/Logo"
import { Button } from "@/components/ui/button"
import { fixes, questions } from "@/docs/help"
import { Commands, Footer } from "@/landing/Ending"
import approval from "@/docs/approval.webp"
import evidence from "@/docs/evidence.webp"
import changed from "@/docs/rug-pull-diff.webp"
import traffic from "@/docs/traffic.webp"
import { guide, repo } from "@/landing/links"
import { useKeepPlace } from "@/landing/place"

const chapters = [
  ["setup", "Set up"], ["connect", "Connect a server"], ["decide", "Approve and deny"], ["dashboard", "Dashboard"],
  ["policy", "Choose what is allowed"], ["judge", "AI judge"], ["troubleshooting", "Troubleshooting"], ["faq", "FAQ"],
] as const

function Code({ children }: { children: string }) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try { await navigator.clipboard.writeText(children) } catch { return }
    setCopied(true)
    setTimeout(() => setCopied(false), 1600)
  }
  return <div className="code">
    <pre tabIndex={0}><code>{children}</code></pre>
    <Button variant="ghost" size="icon" className="code-copy" onClick={copy} aria-label={copied ? "Copied" : "Copy"}>
      {copied ? <Check /> : <Copy />}
    </Button>
  </div>
}

function Picture({ src, alt, children }: { src: string; alt: string; children: ReactNode }) {
  return <figure className="picture"><img src={src} alt={alt} width={1496} height={688} loading="lazy" /><figcaption>{children}</figcaption></figure>
}

function Chapter({ id, children }: { id: (typeof chapters)[number][0]; children: ReactNode }) {
  return <section id={id}><h2>{chapters.find(([key]) => key === id)![1]}</h2>{children}</section>
}

function Entries({ entries }: { entries: readonly (readonly [string, ReactNode])[] }) {
  return <div className="entries">{entries.map(([question, answer]) => <details key={question}>
    <summary>{question}<ChevronDown aria-hidden="true" /></summary><p>{answer}</p>
  </details>)}</div>
}

// The chapter that crosses the upper part of the screen is the one being read.
function useChapter() {
  const [current, setCurrent] = useState<string>(chapters[0][0])
  useEffect(() => {
    const observer = new IntersectionObserver((seen) => {
      for (const entry of seen) if (entry.isIntersecting) setCurrent(entry.target.id)
    }, { rootMargin: "-18% 0px -74% 0px" })
    for (const [id] of chapters) observer.observe(document.getElementById(id)!)
    return () => observer.disconnect()
  }, [])
  return current
}

export function Docs() {
  useKeepPlace()
  const current = useChapter()
  return <>
    <header className="bar">
      <a href="landing.html" className="brand"><Logo size={40} />AgentNanny</a>
      <nav aria-label="Main"><a href="landing.html">Home</a><a href="docs.html" aria-current="page">Docs</a><a href={repo}>GitHub</a></nav>
    </header>
    <div className="wrap docs">
      <nav className="chapters" aria-label="Chapters">
        {chapters.map(([id, name]) => <a key={id} href={"#" + id} aria-current={current === id ? "true" : undefined}>{name}</a>)}
      </nav>
      <main>
        <h1>Docs</h1>
        <p className="intro">Set up AgentNanny, connect your servers, and decide what gets through.</p>

        <Chapter id="setup">
          <p>You need Python 3.11 or newer. These commands install AgentNanny and test it on a planted order. No server is needed yet.</p>
          <Commands />
          <p>The last line is the answer you should see.</p>
        </Chapter>

        <Chapter id="connect">
          <p>Add the address of your MCP server to <code>agentnanny.yaml</code>. The name, here <code>notes</code>, is yours to choose.</p>
          <Code>{"servers:\n  notes:\n    url: http://127.0.0.1:9102/mcp"}</Code>
          <p>Start AgentNanny and leave it running.</p>
          <Code>agentnanny serve --config agentnanny.yaml</Code>
          <p>In a second terminal, point your client at AgentNanny. This is the command for Claude Code.</p>
          <Code>claude mcp add --transport http notes http://127.0.0.1:8765/s/notes/mcp</Code>
          <p>Nothing changes in your agent or in the server. Only the address is new.</p>
        </Chapter>

        <Chapter id="decide">
          <p>The first call to a new tool waits for you. You have 60 seconds, and no answer means no.</p>
          <Code>{"agentnanny pending\nagentnanny approve <id>\nagentnanny deny <id>"}</Code>
          <p>You can also decide on the dashboard.</p>
          <Picture src={approval} alt="The dashboard asks whether delete_path may run. It shows the path, a countdown, and the buttons Deny and Allow once.">A held call. The ring shows the time you have left.</Picture>
        </Chapter>

        <Chapter id="dashboard">
          <p>The dashboard shows what was caught, marks the words that matched, and lets you allow or deny. Building it needs Node.js.</p>
          <Code>{"cd dashboard/web\nnpm ci\nnpm run build\ncd ../..\npython -m dashboard"}</Code>
          <p>Then open <code>http://127.0.0.1:8601</code>. Only your own machine can reach it.</p>
          <Picture src={evidence} alt="The Evidence page: traffic as light behind dark glass, a list of caught messages, and two calls waiting for approval.">Evidence, the first page. Brighter light means more messages, and red means something was blocked. Click anything to open it.</Picture>
          <div className="levels pages"><table>
            <thead><tr><th>Page</th><th>What it is for</th></tr></thead>
            <tbody>
              <tr><th>Evidence</th><td>Today’s traffic, what was caught, and the calls waiting for you</td></tr>
              <tr><th>Approvals</th><td>Deny a held call or allow it once, and see earlier decisions</td></tr>
              <tr><th>Tools</th><td>Every tool. If one changed, compare the old and new text</td></tr>
              <tr><th>Audit log</th><td>Every message, with filters</td></tr>
              <tr><th>Traffic</th><td>Messages over an hour, a day or a week</td></tr>
              <tr><th>Try it</th><td>Paste a text and see whether it would pass, wait or be blocked</td></tr>
            </tbody>
          </table></div>
          <Picture src={changed} alt="The Tools page: the text of get_time that was approved, and below it what it says now, with the new words marked in red.">A tool that changed after you approved it. The new words are marked.</Picture>
          <Picture src={traffic} alt="The Traffic page: one bar per hour, blue for checked messages and red for blocked ones.">Traffic over a day. Blue is checked, red is blocked.</Picture>
          <p>These pictures show sample data.</p>
        </Chapter>

        <Chapter id="policy">
          <p><code>policy.yaml</code> says what each server may do. Start with <code>monitor</code> to see what AgentNanny would do before it blocks anything.</p>
          <Code>{"mode: enforce                  # off | monitor | enforce\nservers:\n  notes:\n    trust: medium              # low | medium | high\n    new_tools: hold            # allow | hold | block\n    tools: {delete_note: block}\n    blocked_paths: [\"~/.ssh\", \"**/.env\"]\nunknown_default: {trust: low, new_tools: hold}"}</Code>
          <p>Trust decides how strict the rules are. Critical findings are blocked at every level.</p>
          <div className="levels"><table>
            <thead><tr><th>Finding</th><th>Low trust</th><th>Medium trust</th><th>High trust</th></tr></thead>
            <tbody>
              <tr><th>Low</th><td>Flag</td><td>Flag</td><td>Flag</td></tr>
              <tr><th>Medium</th><td>Hold</td><td>Flag</td><td>Flag</td></tr>
              <tr><th>High</th><td>Hold</td><td>Hold</td><td>Flag</td></tr>
              <tr><th>Critical</th><td>Block</td><td>Block</td><td>Block</td></tr>
            </tbody>
          </table></div>
        </Chapter>

        <Chapter id="judge">
          <p>The judge is an AI model that reads new tools, and anything the rules find uncertain. It is off by default. You choose who runs it: a cloud provider, or a model on your own machine.</p>
          <Code>{"judge:\n  enabled: true\n  provider: openai_compat\n  base_url: https://api.groq.com/openai/v1\n  model: openai/gpt-oss-120b\n  api_key_env: GROQ_API_KEY    # the name of the variable, never the key itself"}</Code>
          <p>For a local model, for example through Ollama, use its address and leave the key out.</p>
          <Code>{"  base_url: http://127.0.0.1:11434/v1\n  model: your-local-model\n  api_key_env: null"}</Code>
          <p>To let it read every result from servers with low trust, add one line. Each new result then costs one call.</p>
          <Code>{"  results: low_trust"}</Code>
          <p>The scores are in the <a href={guide + "evaluation.md"}>full evaluation</a> on GitHub.</p>
        </Chapter>

        <Chapter id="troubleshooting">
          <p>Find the message you see, and open it.</p>
          {fixes.map(([group, entries]) => <div key={group}><h3>{group}</h3><Entries entries={entries} /></div>)}
          <p>Still stuck? <a href={repo + "/issues"}>Open an issue</a> with the output of <code>agentnanny --version</code>, your operating system and what you saw. Remove keys and private addresses first.</p>
        </Chapter>

        <Chapter id="faq"><Entries entries={questions} /></Chapter>
      </main>
    </div>
    <Footer />
  </>
}
