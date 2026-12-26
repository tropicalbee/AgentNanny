import { useSyncExternalStore } from "react"
import { Button } from "@/components/ui/button"
import { added, answers, facts, original, tricks, withIt, without } from "@/landing/content"
import { Commands } from "@/landing/Ending"
import { guide } from "@/landing/links"
import arm from "@/landing/arm.webp"

// Phones and small tablets get a short page that scrolls fast. So does anyone who asked their device for less motion.
const query = window.matchMedia("(max-width: 980px), (prefers-reduced-motion: reduce)")
export const useSimple = () => useSyncExternalStore(
  (changed) => { query.addEventListener("change", changed); return () => query.removeEventListener("change", changed) },
  () => query.matches,
)

export function Simple() {
  return <div className="simple">
    <section>
      <h2>Six tricks it looks for</h2>
      <ul>{tricks.map(([name, text]) => <li key={name} className="sign-face"><h3>{name}</h3><p>{text}</p></li>)}</ul>
    </section>
    <section id="results">
      <h2>The same six attacks, on two AI models</h2>
      <dl className="simple-pair">
        <div><dt>{without}</dt><dd>worked without AgentNanny</dd></div>
        <div><dt>{withIt}</dt><dd>worked with AgentNanny</dd></div>
      </dl>
      <img className="simple-arm" src={arm} alt="" loading="lazy" />
      <dl className="simple-rows">{facts.map(([value, text]) => <div key={value}><dt>{value}</dt><dd>{text}</dd></div>)}</dl>
      <Button asChild className="close pill-light"><a href={guide + "evaluation.md"}>See the full evaluation</a></Button>
    </section>
    <section className="simple-night">
      <h2>A tool can change after you trust it</h2>
      <div className="plate"><h3>get_time</h3><p>{original}</p></div>
      <div className="plate plate-added"><p>{added}</p></div>
      <p>AgentNanny holds it until you see the change.</p>
    </section>
    <section id="how">
      <h2>Every message gets one answer</h2>
      <dl className="simple-rows answers-rows">{answers.map(([name, text]) => <div key={name} data-answer={name}><dt>{name}</dt><dd>{text}</dd></div>)}</dl>
    </section>
    <section id="install">
      <h2>Set it up</h2>
      <p>Python 3.11 or newer. It runs on your own machine. The <a href="docs.html#connect">docs</a> show how to connect a server.</p>
      <Commands />
    </section>
  </div>
}
