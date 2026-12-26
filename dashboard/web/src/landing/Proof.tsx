import { motion, useTransform, type MotionValue } from "motion/react"
import { Button } from "@/components/ui/button"
import { ease, ramp, shown } from "@/landing/camera"
import { facts, withIt, without } from "@/landing/content"
import { guide } from "@/landing/links"
import { Scene } from "@/landing/Scene"
import { Shot } from "@/landing/Shot"

function Beats({ t }: { t: MotionValue<number> }) {
  const lift = useTransform(t, (now) => 1 - ramp(now, 118, 150) ** 2)
  const zoom = useTransform(t, (now) => 1.32 - 0.32 * ease(ramp(now, 0, 95)))
  const first = useTransform(t, (now) => ramp(now, 42, 64) * (1 - ramp(now, 222, 240)))
  const firstY = useTransform(t, (now) => 50 * (1 - ramp(now, 42, 70)) ** 2 - 60 * ramp(now, 216, 240) ** 2)
  const roll = useTransform(t, (now) => `${-50 * ease(ramp(now, 142, 176))}%`)
  const before = useTransform(t, (now) => 1 - ramp(now, 138, 152))
  const after = useTransform(t, (now) => ramp(now, 162, 178))
  const second = useTransform(t, (now) => ramp(now, 246, 270) * (1 - ramp(now, 335, 358)))
  const secondY = useTransform(t, (now) => 50 * (1 - ramp(now, 246, 280)) ** 2)
  const secondShown = useTransform(second, shown)
  return <>
    <Scene lift={lift} zoom={zoom} />
    <div className="layer words"><motion.div className="beat" style={{ opacity: first, y: firstY }}>
      <p className="beat-top">Two AI models. The same six attacks.</p>
      <p className="sr-only">{without} of attacks worked without AgentNanny. {withIt} worked with it.</p>
      <div className="count" aria-hidden="true">
        <span className="reel"><motion.span style={{ y: roll }}><b>{without}</b><b>{withIt}</b></motion.span></span>
      </div>
      <div className="count-label" aria-hidden="true">
        <motion.p style={{ opacity: before }}>of attacks worked without AgentNanny</motion.p>
        <motion.p style={{ opacity: after }}>of attacks worked with AgentNanny</motion.p>
      </div>
    </motion.div></div>
    <div className="layer words"><motion.dl className="beat facts" style={{ opacity: second, y: secondY, visibility: secondShown }}>
      {facts.map(([value, text]) => <div key={value}><dt>{value}</dt><dd>{text}</dd></div>)}
    </motion.dl></div>
    <motion.div className="layer gate" style={{ opacity: second, visibility: secondShown }}>
      <div className="control">
        <Button asChild className="close pill-light"><a href={guide + "evaluation.md"}>See the full evaluation</a></Button>
      </div>
    </motion.div>
  </>
}

// The six signs were six attacks. Here they meet the barrier: it closes, and the number rolls to zero.
export function Proof() {
  return <Shot id="results" at={82} length={435} label="Test results">{(t) => <Beats t={t} />}</Shot>
}
