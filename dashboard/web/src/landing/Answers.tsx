import { motion, useTransform, type MotionValue } from "motion/react"
import { ramp } from "@/landing/camera"
import { answers } from "@/landing/content"
import { Scene } from "@/landing/Scene"
import { Shot } from "@/landing/Shot"

const FIRST = 48
const EACH = 58

function Answer({ t, index, name, text }: { t: MotionValue<number>; index: number; name: string; text: string }) {
  const from = FIRST + index * EACH, leave = index === answers.length - 1 ? 287 : from + EACH - 10
  const opacity = useTransform(t, (now) => ramp(now, from, from + 11) * (now < leave ? 1 : 1 - ramp(now, leave, leave + 10)))
  const y = useTransform(t, (now) => 60 * (1 - ramp(now, from, from + 18)) ** 2 - (now < leave ? 0 : 60 * ramp(now, leave, leave + 10) ** 2))
  return <motion.div className="beat" data-answer={name} style={{ opacity, y }}><dt>{name}</dt><dd>{text}</dd></motion.div>
}

function Barrier({ t }: { t: MotionValue<number> }) {
  const hold = FIRST + 2 * EACH
  const lift = useTransform(t, (now) => 1 - ramp(now, hold - 12, hold + 8) ** 2)
  const zoom = useTransform(t, (now) => 1.22 - 0.22 * ramp(now, 0, 60))
  const title = useTransform(t, (now) => ramp(now, 28, 46) * (1 - ramp(now, 287, 303)))
  return <>
    <Scene lift={lift} zoom={zoom} />
    <div className="layer words"><motion.h2 className="beat-title" style={{ opacity: title }}>Every message gets one answer</motion.h2></div>
    <dl className="layer words answers">{answers.map(([name, text], index) => <Answer key={name} t={t} index={index} name={name} text={text} />)}</dl>
  </>
}

// Dawn, back at the barrier. The arm acts out each answer: up for allow and flag, down for hold and block.
export function Answers() {
  return <Shot id="how" length={385} label="Every message gets one answer">{(t) => <Barrier t={t} />}</Shot>
}
