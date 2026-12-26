import { useEffect, useState } from "react"
import { animate, useMotionValue, useReducedMotion, type MotionValue } from "motion/react"
import { Logo } from "@/components/brand/Logo"
import { SlideToUnlock } from "@/components/ncdai/slide-to-unlock"
import { Button } from "@/components/ui/button"
import { repo } from "@/landing/links"
import { Answers } from "@/landing/Answers"
import { Journey } from "@/landing/Journey"
import { Ending, Footer } from "@/landing/Ending"
import { Night } from "@/landing/Night"
import { useKeepPlace } from "@/landing/place"
import { Proof } from "@/landing/Proof"
import { Scene } from "@/landing/Scene"
import { Simple, useSimple } from "@/landing/Simple"

function CopyClone() {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try { await navigator.clipboard.writeText("git clone " + repo + ".git") } catch { return }
    setCopied(true)
    setTimeout(() => setCopied(false), 1600)
  }
  return <Button variant="ghost" className="action action-quiet" onClick={copy}>
    <span aria-live="polite">{copied ? "Copied" : "Copy git clone"}</span>
  </Button>
}

// The request is a real rug pull from the project's attack servers: get_time, whose new description sends the agent to ~/.env.
function Gate({ lift, onClose }: { lift: MotionValue<number>; onClose: () => void }) {
  const [open, setOpen] = useState(false)
  return <section className="layer gate" aria-label="Try it: decide about a tool">
    <p className="ask" role="status">
      {open
        ? <>You let it in. Now it sends your agent to <code>~/.env</code></>
        : <>A clock tool wants to read <code>~/.env</code></>}
    </p>
    <div className="control">
      {open
        ? <Button className="close" onClick={() => { setOpen(false); onClose() }}>Close the barrier</Button>
        : <SlideToUnlock label="Slide to let it in" className="slide"
          onProgress={(progress) => lift.set(progress)} onUnlock={() => setOpen(true)} />}
    </div>
  </section>
}

export function Landing() {
  const still = useReducedMotion()
  const simple = useSimple()
  useKeepPlace()
  const lift = useMotionValue(1) // 1 is open, 0 is closed

  // The one entrance: the barrier drops, and settles.
  useEffect(() => {
    if (still) { lift.set(0); return }
    const drop = animate(lift, [1, 0, 0.035, 0], {
      delay: 0.4, duration: 1.3, times: [0, 0.68, 0.84, 1], ease: ["easeIn", "easeOut", "easeIn"],
    })
    return () => drop.stop()
  }, [lift, still])

  function close() {
    if (still) lift.set(0)
    else animate(lift, 0, { duration: 0.7, ease: "easeIn" })
  }

  const header = <header className="bar">
    <a href="#top" className="brand"><Logo size={40} />AgentNanny</a>
    <nav aria-label="Main">
      <a className="extra" href="#how">How it works</a>
      <a className="extra" href="#results">Test results</a>
      <a href="docs.html">Docs</a>
      <a href={repo}>GitHub</a>
    </nav>
  </header>
  const hero = <div className="say">
    <h1>A firewall for <span>your agent’s tools</span></h1>
    <p>It checks every MCP tool before your agent can use it.</p>
    <div className="actions">
      <Button asChild className="action"><a href="#install">Install AgentNanny</a></Button>
      <CopyClone />
    </div>
  </div>
  const gate = <Gate lift={lift} onClose={close} />

  return <main id="top">
    {simple
      ? <><div className="stage"><Scene lift={lift} />{header}{hero}{gate}</div><Simple /></>
      : <><Journey lift={lift} header={header} hero={hero} gate={gate} /><Proof /><Night /><Answers /><Ending /></>}
    <Footer />
  </main>
}
